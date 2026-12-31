//! GitTorrent daemon — the `gittorrentd` equivalent (upstream:
//! docs/STUDY.md section 3, publish side).
//!
//! Behavior:
//!   1. Scan `root` for repos marked `git-daemon-export-ok`
//!      (`root/<name>.git` bare, or `root/<name>/.git` worktree).
//!   2. `git ls-remote` each exported repo; announce HEADs on the DHT
//!      with the peer-wire TCP port; build the user profile.
//!   3. Publish the sharded signed profile (BEP 44) and keep the items
//!      in our own store so late joiners can resolve them.
//!   4. Serve peer-wire connections. An `ask` for an announced sha is
//!      answered with `sendTorrent`; pieces serve from the pack cache
//!      on DISK via positional reads (the M9 storage path): the pack
//!      is built by `git pack-objects` straight into
//!      `<pack_cache_dir>/gt-<sha>.pack` and never occupies memory, so
//!      seeder RSS is independent of pack size.
//!
//! Only repos carrying the export marker are ever announced. Announcing
//! a commit hash discloses possession, so the marker is the entire
//! privacy story — enforced by the suite.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const dht_mod = @import("dht.zig");
const wire = @import("wire.zig");
const oid = @import("git_oid.zig");
const hex = @import("hex.zig");
const bencode = @import("bencode.zig");
const bep44 = @import("bep44.zig");
const profile_mod = @import("profile.zig");
const publish_mod = @import("publish.zig");
const packdriver = @import("packdriver.zig");
const metainfo_mod = @import("metainfo.zig");
const privacy = @import("privacy.zig");

pub const Options = struct {
    root: []const u8,
    only_repo: ?[]const u8 = null,
    listed: bool = false,
    dht_port: u16 = 0,
    /// Extra rescan diagnostics (binary sets it from GT_RESCAN_TRACE).
    rescan_trace: bool = false,
    ipv6: bool = false,
    local_only: bool = false,
    peer_port: u16 = 0,
    advertised_port: ?u16 = null,
    bootstrap: []const dht_mod.Addr = &.{},
    identity: *const bep44.Identity,
    seq_store: *profile_mod.SeqStore,
    /// Directory for the regenerable pack cache (created if missing;
    /// files `gt-<sha40>.pack`). Default sits next to the sequence
    /// store, in the daemon's working directory.
    pack_cache_dir: []const u8 = ".gt-packs",
    /// Optional Hubnot actor identity (raw ed25519 seed): the same
    /// profile is ALSO published under the actor key itself, so its
    /// root sits at sha1(actor public key) and consumers holding only
    /// the actor's public key can discover every listed repo (T1,
    /// docs/HUBNOT-INTEGRATION.md). Costs one extra shard-chain
    /// publication per scan. Null keeps the artifact/user key only.
    actor: ?*const bep44.ActorProfile = null,
    /// Pusher allowlist (ed25519 pubkeys, T2): empty refuses every
    /// publication; attachPushPolicy builds the seeder from it.
    push_keys: []const [32]u8 = &.{},
    /// Private-swarm inputs (M10, docs/PRIVATE-SWARMS.md). When set,
    /// the file at `capability_file` replaces the export-ok marker for
    /// its repository (presence alone would be refused as a plain
    /// unmarked repo), and `share_file` names the shares list.
    capability_file: []const u8 = "",
    share_file: []const u8 = "",
    /// Sequence store for the "keyring" namespace: its own file (and
    /// its own key domain — sha1(pubkey(keeper_seed))), so a keyring
    /// rotation can never burn a profile shard's sequence.
    keyring_seq_store: ?*profile_mod.SeqStore = null,
};

pub const Repo = struct {
    dir: []u8,
};

/// One capability (private) repository, R1: the repository's entire
/// public identity is derived from the capability secret; no commit
/// sha is ever announced for it and it enters no profile. Entries are
/// heap-owned (the rendezvous-keyed map stores pointers) and shared
/// between the scan thread and serve threads under `mu`.
pub const PrivateEntry = struct {
    /// Owned repository directory.
    repo_dir: []u8,
    /// The capability identifies the swarm independently of membership.
    secret: [privacy.secret_len]u8,
    /// SHA-1("gittorrent/rendezvous" || S): announce target + the
    /// peer-wire handshake infohash of the swarm.
    rendezvous: [20]u8,
    /// HMAC key for the R4 handshake proof.
    wire_mac: [32]u8,
    /// The keeper identity: signs the keyring item.
    keeper_seed: [32]u8,
    keeper_item_key: [20]u8,
    // Each published snapshot gets an independently random content key.
    generation: u32 = 0,
    content_key: [32]u8 = @splat(0),
    snapshot: ?[32]u8 = null,
    // Serve state (built on demand, all owned):
    pack_path: ?[]u8 = null,
    /// The sealed torrentMeta frame (flag 0x01 + ciphertext + tag).
    sealed_meta: ?[]u8 = null,
    /// The plaintext metainfo (piece hashes etc.), daemon-side only.
    plain_meta: ?metainfo_mod.Metainfo = null,
    plain_total: usize = 0,
};

pub fn freePrivateEntry(d: *Daemon, entry: *PrivateEntry) void {
    const fs = Dir.cwd();
    if (entry.pack_path) |p| {
        fs.deleteFile(d.io, p) catch {};
        d.alloc.free(p);
    }
    if (entry.sealed_meta) |m| d.alloc.free(m);
    if (entry.plain_meta) |*m| m.free(d.alloc);
    d.alloc.free(entry.repo_dir);
    std.crypto.secureZero(u8, &entry.content_key);
    d.alloc.destroy(entry);
}

pub const Daemon = struct {
    alloc: std.mem.Allocator,
    io: Io,
    opts: Options,
    dht: dht_mod.Dht,
    server: net.Server,
    /// Announced Git object IDs -> repo dir, both owned.
    announced: std.AutoHashMapUnmanaged(oid.Id, []u8) = .empty,
    /// Disk-backed pack cache; single-threaded accept loop owns it
    /// (the re-announce thread only reads under the mutex).
    cache: std.ArrayList(CacheEntry) = .empty,
    /// Shas that came from tag refs: their cached packs are pinned
    /// (not FIFO-evicted) so release magnets keep finding a seeder.
    tag_shas: std.AutoHashMapUnmanaged(oid.Id, void) = .empty,
    /// Guards the shared maps (announced, tag_shas, cache) between the
    /// serve threads and the periodic re-announce/rescan thread.
    mu: Io.Mutex = .init,
    /// Serializes pack BUILDS only (cold-cache `git pack-objects` runs
    /// off `mu`, so serving and announcing never stall behind a multi-GB
    /// build); lock order is build_mu -> mu.
    build_mu: Io.Mutex = .init,
    /// Periodic re-announce + rescan cadence (0 disables the thread).
    reannounce_ms: u64 = 900_000,
    reannounce_thread: ?std.Thread = null,
    publish_busy: std.atomic.Value(bool) = .init(false),
    dht_io_holder: ?*std.Io.Threaded = null,
    reannounce_thread_io: ?std.Io.Threaded = null,
    /// Per-connection serve threads (each connection is served
    /// concurrently; `max_serve_threads` bounds the set). Spawned only
    /// by the accept loop, joined by stopAndJoin.
    serve_threads: std.ArrayList(std.Thread) = .empty,
    active_serves: std.atomic.Value(u32) = .init(0),
    root_key_hex: ?[40]u8 = null,
    /// Actor-keyed profile root (only meaningful with `actor` set).
    actor_key_hex: [40]u8 = undefined,
    actor_published: bool = false,
    /// The T2 write path (docs/PUSH-PATH.md); null = fetch-only.
    push_seeder: ?*publish_mod.Seeder = null,
    /// Capability (private) repositories, keyed by their rendezvous
    /// (R1): never announced by sha, never in a profile.
    private_repos: std.AutoHashMapUnmanaged([20]u8, *PrivateEntry) = .empty,
    running: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    started: bool = false,

    fn listenAddress(opts: Options, port: u16) net.IpAddress {
        if (opts.ipv6) return .{ .ip6 = net.Ip6Address.unspecified(port) };
        return .{ .ip4 = if (opts.local_only) net.Ip4Address.loopback(port) else net.Ip4Address.unspecified(port) };
    }

    pub fn init(alloc: std.mem.Allocator, io: Io, opts: Options) !Daemon {
        setRescanTrace(opts.rescan_trace);
        const bind = listenAddress(opts, opts.dht_port);
        // The DHT runs on a DEDICATED Io worker pool: every rpcCall's
        // timeout must be enforced even when the shared pool the serve
        // threads drain is wedged. A DHT whose timeouts do not fire stops
        // refreshing items, and peers then resolve a decayed swarm.
        const dht_io_holder = try alloc.create(std.Io.Threaded);
        errdefer alloc.destroy(dht_io_holder);
        dht_io_holder.* = std.Io.Threaded.init(alloc, .{ .argv0 = .empty });
        errdefer dht_io_holder.deinit();
        var dht_node = try dht_mod.Dht.init(alloc, dht_io_holder.io(), bind, .{});
        errdefer dht_node.deinit();
        const peer_addr = listenAddress(opts, opts.peer_port);
        var server = try net.IpAddress.listen(&peer_addr, io, .{ .reuse_address = true });
        errdefer server.deinit(io);
        // The pack cache is a cache, but it is expected to exist while
        // we run; a failing directory create is an operator-visible
        // startup problem, not a per-request error.
        try Dir.cwd().createDirPath(io, opts.pack_cache_dir);
        return .{
            .alloc = alloc,
            .io = io,
            .opts = opts,
            .dht = dht_node,
            .dht_io_holder = dht_io_holder,
            .server = server,
        };
    }

    pub fn deinit(self: *Daemon) void {
        self.server.deinit(self.io);
        var it = self.announced.iterator();
        while (it.next()) |e| self.alloc.free(e.value_ptr.*);
        self.announced.deinit(self.alloc);
        var pit = self.private_repos.iterator();
        while (pit.next()) |e| freePrivateEntry(self, e.value_ptr.*);
        self.private_repos.deinit(self.alloc);
        if (self.push_seeder) |s| self.alloc.destroy(s);
        for (self.cache.items) |*entry| {
            // The cache is regenerable: unlink what we created so a
            // stopped daemon leaves no stale pack files behind.
            Dir.cwd().deleteFile(self.io, entry.path) catch {};
            self.alloc.free(entry.path);
            if (entry.meta) |*m| m.free(self.alloc);
        }
        self.cache.deinit(self.alloc);
        self.tag_shas.deinit(self.alloc);
        self.serve_threads.deinit(self.alloc);
        self.dht.deinit();
        if (self.dht_io_holder) |pool| {
            pool.deinit();
            self.alloc.destroy(pool);
        }
    }
};

/// Disk pack-cache entry: the packfile lives in `path`, `total_len`
/// bytes of it; the metainfo (piece hashes etc.) is the only sizable
/// RAM cost and is bounded by pieceLenFor (~81 KiB worst case).
/// Mutations happen exclusively under d.mu; readers (serve threads)
/// copy what they need while holding it.
const CacheEntry = struct {
    object_id: oid.Id,
    path: []u8,
    total_len: usize,
    meta: ?metainfo_mod.Metainfo = null,
};

/// The file-backed serve handle (one per active serve): owns the open
/// descriptor and a private metainfo copy, so cache eviction (which
/// unlinks and frees) cannot invalidate a serve in progress — unlinked
/// files stay readable through an open descriptor on POSIX.
const PackFileSrc = struct {
    alloc: std.mem.Allocator,
    io: Io,
    file: Io.File,
    info_bencoded: []u8,

    fn readAt(src_any: *anyopaque, buf: []u8, offset: usize) wire.ReadAtError!void {
        const self: *PackFileSrc = @ptrCast(@alignCast(src_any));
        const got = self.file.readPositionalAll(self.io, buf, offset) catch return error.Io;
        if (got != buf.len) return error.Io;
    }

    fn deinit(src_any: *anyopaque) void {
        const self: *PackFileSrc = @ptrCast(@alignCast(src_any));
        self.file.close(self.io);
        self.alloc.free(self.info_bencoded);
        self.alloc.destroy(self);
    }
};

pub const DaemonError = wire.ConnError || packdriver.DriverError || profile_mod.Error || error{ OutOfMemory, Io };

// ---------------------------------------------------------------------------
// Runtime (file-level functions over *Daemon)
// ---------------------------------------------------------------------------

const Dir = std.Io.Dir;

/// True when `root/<dir_name>/.git/git-daemon-export-ok` exists
/// (worktree repos) or `root/<dir_name>/git-daemon-export-ok` for an
/// already-bare `root/<dir_name>.git`.
fn isExported(d: *Daemon, dir: *Dir, name: []const u8) bool {
    var buf: [512]u8 = undefined;
    const inner = std.fmt.bufPrint(&buf, "{s}/.git/git-daemon-export-ok", .{name}) catch return false;
    _ = dir.statFile(d.io, inner, .{}) catch {
        // bare repo form: the exported marker may sit next to HEAD
        var bare_buf: [512]u8 = undefined;
        const bare = std.fmt.bufPrint(&bare_buf, "{s}/git-daemon-export-ok", .{name}) catch return false;
        _ = dir.statFile(d.io, bare, .{}) catch return false;
        return true;
    };
    return true;
}

fn isGitDir(d: *Daemon, dir: *Dir, name: []const u8) bool {
    var buf: [512]u8 = undefined;
    const git = std.fmt.bufPrint(&buf, "{s}/.git", .{name}) catch return false;
    _ = dir.statFile(d.io, git, .{}) catch {
        var head_buf: [512]u8 = undefined;
        const head = std.fmt.bufPrint(&head_buf, "{s}/HEAD", .{name}) catch return false;
        _ = dir.statFile(d.io, head, .{}) catch return false;
        return true;
    };
    return true;
}

fn statFileExists(d: *Daemon, dir: *Dir, sub: []const u8) bool {
    _ = dir.statFile(d.io, sub, .{}) catch return false;
    return true;
}

fn isBareRepository(d: *Daemon, dir: *Dir, name: []const u8) bool {
    var buf: [512]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "{s}/HEAD", .{name}) catch return false;
    if (!statFileExists(d, dir, head)) return false;
    const objects = std.fmt.bufPrint(&buf, "{s}/objects", .{name}) catch return false;
    return statFileExists(d, dir, objects);
}

fn exportedRepoDirs(d: *Daemon, out: *std.ArrayList([]u8)) !void {
    const fs = Dir.cwd();
    var dir = try fs.openDir(d.io, d.opts.root, .{ .iterate = true });
    defer dir.close(d.io);
    var it = dir.iterate();
    while (try it.next(d.io)) |entry| {
        if (entry.kind != .directory) continue;
        if (d.opts.only_repo) |name_filter| {
            if (!std.mem.eql(u8, name_filter, entry.name)) continue;
        }
        if (out.items.len >= 64) break; // bounded scan
        const is_bare = isBareRepository(d, &dir, entry.name);
        if (!is_bare) {
            var inner_buf: [256]u8 = undefined;
            const inner = std.fmt.bufPrint(&inner_buf, "{s}/.git", .{entry.name}) catch continue;
            if (!statFileExists(d, &dir, inner)) continue;
        }
        const mark = try joinName(d, entry.name, if (is_bare) exported_marker_name else ".git/git-daemon-export-ok");
        defer d.alloc.free(mark);
        if (!statFileExists(d, &dir, mark)) continue;
        const full = try joinName(d, d.opts.root, entry.name);
        defer d.alloc.free(full);
        const repo_dir = try d.alloc.dupe(u8, full);
        try out.append(d.alloc, repo_dir);
    }
}

const exported_marker_name = "git-daemon-export-ok";
const capability_marker_name = "gittorrent-capability";
const shares_file_name = "gittorrent-shares";

/// True when the repo carries the capability marker (worktree form
/// `dir/.git/gittorrent-capability`, bare form `dir/gittorrent-capability`).
fn isCapability(d: *Daemon, dir: *Dir, name: []const u8) bool {
    var buf: [512]u8 = undefined;
    const inner = std.fmt.bufPrint(&buf, "{s}/.git/{s}", .{ name, capability_marker_name }) catch return false;
    _ = dir.statFile(d.io, inner, .{}) catch {
        var bare_buf: [512]u8 = undefined;
        const bare = std.fmt.bufPrint(&bare_buf, "{s}/{s}", .{ name, capability_marker_name }) catch return false;
        _ = dir.statFile(d.io, bare, .{}) catch return false;
        return true;
    };
    return true;
}

/// The repository directory an explicitly configured per-repo file
/// (capability or shares) belongs to: the directory two levels up for
/// the worktree form (`<repo>/.git/<file>`), one for bare
/// (`<repo>.git/<file>`).
fn envFileRepoDir(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |last_slash| {
        const parent = path[0..last_slash];
        if (std.mem.lastIndexOfScalar(u8, parent, '/')) |prev_slash| {
            if (std.mem.eql(u8, parent[prev_slash + 1 ..], ".git")) {
                return path[0..prev_slash];
            }
        }
        return parent;
    }
    return path;
}

/// The capability marker path for a repo dir, when it exists — the
/// conventional per-repo file, or the explicitly configured
/// `GT_CAPABILITY_FILE` when it names this same repository.
fn capabilityFileFor(d: *Daemon, repo_dir: []const u8, buf: []u8) ?[]const u8 {
    if (d.opts.capability_file.len > 0 and
        std.mem.eql(u8, envFileRepoDir(d.opts.capability_file), repo_dir))
    {
        return d.opts.capability_file;
    }
    const inner = std.fmt.bufPrint(buf, "{s}/.git/{s}", .{ repo_dir, capability_marker_name }) catch return null;
    _ = Dir.cwd().statFile(d.io, inner, .{}) catch {
        const bare = std.fmt.bufPrint(buf, "{s}/{s}", .{ repo_dir, capability_marker_name }) catch return null;
        _ = Dir.cwd().statFile(d.io, bare, .{}) catch return null;
        return bare;
    };
    return inner;
}

/// The shares file path for a repo dir (worktree form first, then
/// bare), or the explicitly configured `GT_SHARE_FILE` when it names
/// this same repository. Missing file = zero members, not an error.
fn sharesFileFor(d: *Daemon, repo_dir: []const u8, buf: []u8) ?[]const u8 {
    if (d.opts.share_file.len > 0 and
        std.mem.eql(u8, envFileRepoDir(d.opts.share_file), repo_dir))
    {
        return d.opts.share_file;
    }
    const inner = std.fmt.bufPrint(buf, "{s}/.git/{s}", .{ repo_dir, shares_file_name }) catch return null;
    _ = Dir.cwd().statFile(d.io, inner, .{}) catch {
        const bare = std.fmt.bufPrint(buf, "{s}/{s}", .{ repo_dir, shares_file_name }) catch return null;
        _ = Dir.cwd().statFile(d.io, bare, .{}) catch return null;
        return bare;
    };
    return inner;
}

/// Repo directories that carry the capability marker.
fn privateRepoDirs(d: *Daemon, out: *std.ArrayList([]u8)) !void {
    const fs = Dir.cwd();
    var dir = try fs.openDir(d.io, d.opts.root, .{ .iterate = true });
    defer dir.close(d.io);
    var it = dir.iterate();
    while (try it.next(d.io)) |entry| {
        if (entry.kind != .directory) continue;
        if (d.opts.only_repo) |name_filter| {
            if (!std.mem.eql(u8, name_filter, entry.name)) continue;
        }
        if (out.items.len >= 64) break; // bounded scan
        const name = entry.name;
        // A repo is a candidate only when it is a gitdir at all; the
        // capability decision is `isCapability`.
        const is_bare = isBareRepository(d, &dir, name);
        if (!is_bare) {
            var inner_buf: [256]u8 = undefined;
            const inner = std.fmt.bufPrint(&inner_buf, "{s}/.git", .{name}) catch continue;
            if (!statFileExists(d, &dir, inner)) continue;
        }
        if (!isCapability(d, &dir, name)) continue;
        const full = try joinName(d, d.opts.root, name);
        defer d.alloc.free(full);
        try appendPrivateRepo(d, out, full);
    }
    // The operator may name a capability file directly. Worktree form
    // `.../<repo>/.git/gittorrent-capability` points at `<repo>`;
    // bare form `.../<repo>.git/gittorrent-capability` points at
    // `<repo>.git`.
    const cap = d.opts.capability_file;
    if (cap.len > 0 and d.opts.only_repo == null) {
        if (std.mem.lastIndexOfScalar(u8, cap, '/')) |last_slash| {
            const parent = cap[0..last_slash];
            if (std.mem.lastIndexOfScalar(u8, parent, '/')) |prev_slash| {
                const parent_base = parent[prev_slash + 1 ..];
                const repo_dir = if (std.mem.eql(u8, parent_base, ".git"))
                    cap[0..prev_slash] // worktree: drop the `.git`
                else
                    cap[0..last_slash]; // bare (or already a .git dir)
                try appendPrivateRepo(d, out, repo_dir);
            }
        }
    }
}

/// Adds `full` to `out` unless an equivalent directory is present.
fn appendPrivateRepo(d: *Daemon, out: *std.ArrayList([]u8), full: []const u8) !void {
    // The bound shared with the directory scan.
    if (out.items.len >= 64) return;
    for (out.items) |have| {
        if (std.mem.eql(u8, have, full)) return;
    }
    const copy = try d.alloc.dupe(u8, full);
    errdefer d.alloc.free(copy);
    try out.append(d.alloc, copy);
}

pub fn advertisedPort(d: *Daemon) u16 {
    return d.opts.advertised_port orelse ownPeerPortOf(d);
}

pub fn ownPeerPortOf(d: *Daemon) u16 {
    return switch (d.server.socket.address) {
        .ip4 => |a| a.port,
        .ip6 => |a| a.port,
    };
}

fn basename(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, path, '/') orelse 0;
    return if (i > 0) path[i + 1 ..] else path;
}

fn joinName(d: *Daemon, base: []const u8, sub: []const u8) ![]const u8 {
    return std.fmt.allocPrint(d.alloc, "{s}/{s}", .{ base, sub }) catch return error.OutOfMemory;
}

pub fn privateCountOf(d: *Daemon) usize {
    var n: usize = 0;
    var it = d.private_repos.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.*.snapshot != null) n += 1;
    }
    return n;
}

pub fn privateCount(self: *Daemon) usize {
        var n: usize = 0;
        var it = self.private_repos.iterator();
        while (it.next()) |_| n += 1;
        return n;
    }

var rescan_trace = false;

pub fn setRescanTrace(value: bool) void {
    rescan_trace = value;
}

fn rescanTraceEnabled(io: Io) bool {
    _ = io;
    return rescan_trace;
}

fn rescanTrace(io: Io, comptime fmt: []const u8, args: anytype) void {
    if (!rescanTraceEnabled(io)) return;
    var tb: [128]u8 = undefined;
    const line = std.fmt.bufPrint(&tb, "gt: rescan: " ++ fmt ++ "\n", args) catch "gt: rescan\n";
    Io.File.writeStreamingAll(Io.File.stderr(), io, line) catch {};
}

pub fn scanAndAnnounce(d: *Daemon) !usize {
    return scanAndAnnounceOpt(d, true);
}

/// `publish_items=false` runs ONLY the announce side (commit shas,
/// rendezvous) - the discovery-critical half of the rescan. The
/// profile / keyring item publishes (the side that can stall on DHT
/// writes) are gated behind the flag and run on the publish thread.
pub fn scanAndAnnounceOpt(d: *Daemon, publish_items: bool) !usize {
    // Announcements themselves (DHT RPCs) run unlocked; the shared
    // maps below take d.mu per touch so serving never stalls behind a
    // slow announce.
    var repo_dirs: std.ArrayList([]u8) = .empty;
    defer {
        for (repo_dirs.items) |r| d.alloc.free(r);
        repo_dirs.deinit(d.alloc);
    }
    var private_dirs: std.ArrayList([]u8) = .empty;
    defer {
        for (private_dirs.items) |p| d.alloc.free(p);
        private_dirs.deinit(d.alloc);
    }
    try exportedRepoDirs(d, &repo_dirs);
    try privateRepoDirs(d, &private_dirs);
    rescanTrace(d.io, "public {d} private {d}", .{ repo_dirs.items.len, private_dirs.items.len });

    // Everything below lives in one per-call arena (element slices are
    // arena-backed, so only the arena frees — never the gpa).
    var arena_state = std.heap.ArenaAllocator.init(d.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var profile_repos: std.ArrayList(profile_mod.RepoEntry) = .empty;

    var announced_n: usize = 0;
    for (repo_dirs.items) |repo_dir| {
        // Conflicting visibility (a repo that carries BOTH markers):
        // refuse with an explicit operator message, serve nothing,
        // publish nothing.
        var cap_buf: [1024]u8 = undefined;
        if (capabilityFileFor(d, repo_dir, &cap_buf) != null) {
            const msg = try std.fmt.allocPrint(
                arena,
                "gt: refusing {s}: conflicting visibility (git-daemon-export-ok and gittorrent-capability); serving nothing\n",
                .{repo_dir},
            );
            Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
            continue;
        }
        rescanTrace(d.io, "profiling {s}", .{basename(repo_dir)});
        const refs = packdriver.lsRemote(d.alloc, d.io, repo_dir, ".") catch {
            rescanTrace(d.io, "lsRemote failed for {s}", .{repo_dir});
            continue;
        };
        rescanTrace(d.io, "refs {d}", .{refs.len});
        defer {
            for (refs) |r| {
                d.alloc.free(r.name);
                d.alloc.free(r.sha_hex);
            }
            d.alloc.free(refs);
        }
        for (refs) |ref| {
            // HEAD, branches, and tags all announce now: tags are what
            // release magnets resolve against, branches make the
            // profile honestly multi-ref. Upstream stopped at heads;
            // the profile map is refname-keyed either way, so old
            // consumers read it without caring.
            const object_id = oid.Id.parse(ref.sha_hex) catch continue;
            _ = d.dht.announcePeer(object_id.rendezvous(), advertisedPort(d)) catch 0;
            d.mu.lockUncancelable(d.io);
            defer d.mu.unlock(d.io);
            if (!d.announced.contains(object_id)) {
                const dir_copy = try d.alloc.dupe(u8, repo_dir);
                errdefer d.alloc.free(dir_copy);
                try d.announced.put(d.alloc, object_id, dir_copy);
                announced_n += 1;
            }
            // Tag-seeded packs must stay seedable past the FIFO:
            // release magnets are only honest if the release keeps
            // seeding.
            if (std.mem.startsWith(u8, ref.name, "refs/tags/")) {
                try d.tag_shas.put(d.alloc, object_id, {});
            }
        }
        // Profile entry for this repo (name = basename of the dir).
        const base = basename(repo_dir);
        var repo_entry_refs: std.ArrayList(profile_mod.RefEntry) = .empty;
        for (refs) |ref| {
            try repo_entry_refs.append(arena, .{ .name = try arena.dupe(u8, ref.name), .sha_hex = try arena.dupe(u8, ref.sha_hex) });
        }
        if (repo_entry_refs.items.len > 0) {
            try profile_repos.append(arena, .{ .name = try arena.dupe(u8, base), .refs = try repo_entry_refs.toOwnedSlice(arena) });
        }
    }

    if (!publish_items) return announced_n;
    rescanTrace(d.io, "publishing profile entries {d}", .{profile_repos.items.len});
    if (profile_repos.items.len == 0) d.dht.listProfile(null);
    if (profile_repos.items.len > 0) {
        const result = try profile_mod.publishProfileWithVisibility(&d.dht, d.opts.identity, d.alloc, profile_repos.items, &seqNext, @ptrCast(d.opts.seq_store), &seqRecord, d.opts.listed);
        if (d.opts.listed) d.dht.listProfile(result.root_key);
        defer d.alloc.free(result.shard_keys);
        defer d.alloc.free(result.seqs);
        // putItem already kept local copies of every shard (the
        // fetcher resolves them via our `get`); remember the root key
        // for the operator banner.
        var root_key_hex: [40]u8 = undefined;
        hex.encodeBytes20(&root_key_hex, &result.root_key);
        d.mu.lockUncancelable(d.io);
        d.root_key_hex = root_key_hex;
        d.mu.unlock(d.io);

        // The actor-keyed publication mirrors the same repos under the
        // actor identity. Best-effort: a failure (DHT hiccup, seq
        // conflict) must not take down the artifact profile, but it is
        // operator-visible so a silent discovery gap is impossible.
        if (d.opts.actor) |actor| actor_pub: {
            const actor_result = profile_mod.publishProfile(&d.dht, actor, d.alloc, profile_repos.items, &seqNext, @ptrCast(d.opts.seq_store), &seqRecord) catch |e| {
                var eb: [128]u8 = undefined;
                const warning = std.fmt.bufPrint(&eb, "gt: actor profile publish failed: {any}\n", .{e}) catch "gt: actor profile publish failed\n";
                Io.File.writeStreamingAll(Io.File.stderr(), d.io, warning) catch {};
                break :actor_pub;
            };
            defer d.alloc.free(actor_result.shard_keys);
            defer d.alloc.free(actor_result.seqs);
            hex.encodeBytes20(&d.actor_key_hex, &actor_result.root_key);
            d.actor_published = true;
        }
    }

    // Private (capability) repositories: announce the RENDEZVOUS, never
    // a commit sha; publish nothing into any profile (R1); keep the
    // keyring item current (R3).
    for (private_dirs.items) |repo_dir| {
        handlePrivateRepo(d, repo_dir) catch |e| {
            var eb: [192]u8 = undefined;
            const msg = std.fmt.bufPrint(&eb, "gt: private repo {s} failed: {any}\n", .{ repo_dir, e }) catch "gt: private repo failed\n";
            Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
        };
    }
    return announced_n;
}

/// Builds the push seeder for a non-empty allowlist; a no-op without
/// one (the shipped default posture is fetch-only). Called once after
/// Daemon.init, before serving starts.
pub fn attachPushPolicy(d: *Daemon, keys: []const [32]u8) !void {
    if (keys.len == 0) return;
    const seeder = try d.alloc.create(publish_mod.Seeder);
    seeder.* = .{
        .alloc = d.alloc,
        .io = d.io,
        .policy = .{ .keys = keys },
        .resolver = .{ .ctx = d, .dirFor = dirForExported },
        .on_adopted = pushAdopted,
    };
    d.push_seeder = seeder;
}

/// Repo-name resolver for the push path: GT_ROOT, export markers only.
/// The same gate announcements honor — an unmarked repo accepts no
/// push, period.
fn dirForExported(ctx: *anyopaque, repo: []const u8, buf: []u8) ?[]const u8 {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    var dirs: std.ArrayList([]u8) = .empty;
    defer {
        for (dirs.items) |x| d.alloc.free(x);
        dirs.deinit(d.alloc);
    }
    exportedRepoDirs(d, &dirs) catch return null;
    for (dirs.items) |dir| {
        if (!std.mem.eql(u8, basename(dir), repo)) continue;
        if (buf.len < dir.len) return null;
        @memcpy(buf[0..dir.len], dir);
        return buf[0..dir.len];
    }
    return null;
}

/// Adopted hook: announce every new sha the publication just landed
/// and rescan/reannounce, so fetchers and profile readers see the
/// accepted state immediately. Runs on the serve thread that finished
/// the push; announcements and the scan unlocked exactly like
/// reannounceLoop's.
fn pushAdopted(seeder: *publish_mod.Seeder, updates: []const publish_mod.Update) void {
    const d: *Daemon = @ptrCast(@alignCast(seeder.resolver.ctx));
    const own_peer = advertisedPort(d);
    for (updates) |*u| {
        const object_id = oid.Id.parse(u.sha_hex) catch continue;
        _ = d.dht.announcePeer(object_id.rendezvous(), own_peer) catch 0;
    }
    _ = scanAndAnnounce(d) catch 0;
}

// ---------------------------------------------------------------------------
// Capability (private) repositories — R1 announce + R3 keyring
// ---------------------------------------------------------------------------

/// One private repository per scan gate: load the capability, announce
/// its rendezvous (never a sha), and run the keyring publish gate.
pub fn handlePrivateRepo(d: *Daemon, repo_dir: []const u8) !void {
    var cap_buf: [1024]u8 = undefined;
    // The conflict rule applies to the private side as well: a repo
    // with both markers is refused in both directions.
    var exported_buf: [1024]u8 = undefined;
    {
        const public_marker = std.fmt.bufPrint(&exported_buf, "{s}/.git/git-daemon-export-ok", .{repo_dir}) catch return;
        const is_public = blk: {
            if (Dir.cwd().statFile(d.io, public_marker, .{})) |_| break :blk true else |_| {}
            var b2: [1024]u8 = undefined;
            const bare = std.fmt.bufPrint(&b2, "{s}/git-daemon-export-ok", .{repo_dir}) catch break :blk false;
            if (Dir.cwd().statFile(d.io, bare, .{})) |_| break :blk true else |_| {}
            break :blk false;
        };
        if (is_public) {
            var arena_state = std.heap.ArenaAllocator.init(d.alloc);
            defer arena_state.deinit();
            const msg = std.fmt.allocPrint(arena_state.allocator(), "gt: refusing {s}: conflicting visibility (git-daemon-export-ok and gittorrent-capability); serving nothing\n", .{repo_dir}) catch return;
            Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
            return;
        }
    }
    const cap_path = capabilityFileFor(d, repo_dir, &cap_buf) orelse return;
    var secret: [privacy.secret_len]u8 = undefined;
    if (!readCapabilitySecret(d, cap_path, &secret)) {
        var eb: [192]u8 = undefined;
        const msg = std.fmt.bufPrint(&eb, "gt: refusing {s}: capability file must be exactly 32 raw bytes\n", .{repo_dir}) catch "gt: malformed capability file\n";
        Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
        return;
    }

    const rend = privacy.rendezvous(&secret);
    const wire_mac = privacy.wireMac(&secret);
    const keeper_seed = privacy.keeperSeed(&secret);
    const keeper_item_key = privacy.keeperItemKey(&keeper_seed);

    // Insert or refresh the entry (under mu; the serve threads read it).
    var pe: *PrivateEntry = undefined;
    {
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);
        if (d.private_repos.get(rend)) |existing| {
            pe = existing;
        } else {
            pe = try addPrivateEntry(d, repo_dir, secret, rend, wire_mac, keeper_seed, keeper_item_key);
            d.private_repos.put(d.alloc, pe.rendezvous, pe) catch {
                freePrivateEntry(d, pe);
                return error.OutOfMemory;
            };
        }
    }

    // R1: the private announce says only "this swarm has a seeder";
    // announce_peer(rendezvous, port), no payload, no sha.
    rescanTrace(d.io, "private announce + keyring gate {d}", .{pe.generation});
    _ = d.dht.announcePeer(rend, advertisedPort(d)) catch 0;

    rescanTrace(d.io, "private announce done", .{});
    try keyringPublish(d, pe);
    rescanTrace(d.io, "keyring publish done", .{});
}

/// Drop the on-demand pack/meta bundle so the next request rebuilds it
/// from the repository's current refs. Cheap: the pack itself rebuilds
/// from git on demand.
// Called with d.mu held. Active readers own their file and metadata copy.
fn privateDropBundle(d: *Daemon, pe: *PrivateEntry) void {
    const fs = Dir.cwd();
    if (pe.sealed_meta) |m| {
        d.alloc.free(m);
        pe.sealed_meta = null;
    }
    if (pe.plain_meta) |*m| {
        m.free(d.alloc);
        pe.plain_meta = null;
    }
    if (pe.pack_path) |pp| {
        fs.deleteFile(d.io, pp) catch {};
        d.alloc.free(pp);
        pe.pack_path = null;
    }
}

fn addPrivateEntry(
    d: *Daemon,
    repo_dir: []const u8,
    secret: [privacy.secret_len]u8,
    rend: [20]u8,
    wire_mac: [32]u8,
    keeper_seed: [32]u8,
    keeper_item_key: [20]u8,
) !*PrivateEntry {
    const pe = try d.alloc.create(PrivateEntry);
    errdefer d.alloc.destroy(pe);
    pe.* = .{
        .repo_dir = try d.alloc.dupe(u8, repo_dir),
        .secret = secret,
        .rendezvous = rend,
        .wire_mac = wire_mac,
        .keeper_seed = keeper_seed,
        .keeper_item_key = keeper_item_key,
    };
    return pe;
}

/// Reads the raw 32-byte capability. Wrong length is a refusal, never
/// a truncation.
fn readCapabilitySecret(d: *Daemon, path: []const u8, out: *[privacy.secret_len]u8) bool {
    const f = Dir.cwd().openFile(d.io, path, .{ .mode = .read_only }) catch return false;
    defer f.close(d.io);
    var buf: [256]u8 = undefined;
    var r = f.reader(d.io, &buf);
    const got = r.interface.allocRemaining(d.alloc, .limited(1024)) catch return false;
    defer d.alloc.free(got);
    if (got.len != privacy.secret_len) return false;
    @memcpy(out, got[0..privacy.secret_len]);
    return true;
}

/// Loads the members list; a missing file is zero members (the
/// unshared private swarm), malformed lines are skipped.
fn loadShares(d: *Daemon, repo_dir: []const u8, arena: std.mem.Allocator) ![]const [32]u8 {
    var buf: [1024]u8 = undefined;
    const path = sharesFileFor(d, repo_dir, &buf) orelse return &.{};
    const meta = Dir.cwd().statFile(d.io, path, .{}) catch return &.{};
    if (meta.size == 0) return &.{};
    const f = Dir.cwd().openFile(d.io, path, .{ .mode = .read_only }) catch return &.{};
    defer f.close(d.io);
    var read_buf: [4096]u8 = undefined;
    var r = f.reader(d.io, &read_buf);
    const bytes = r.interface.allocRemaining(arena, .limited(256 * 1024)) catch return &.{};
    return privacy.parseShares(arena, bytes) catch &.{};
}

// Hash the actual membership and ref contents. An atomic replacement
// can keep both the same file size and the same timestamp.
fn snapshotId(refs: []const packdriver.Ref, members: []const [32]u8) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(std.mem.sliceAsBytes(members));
    hash.update(&.{0});
    for (refs) |ref| {
        hash.update(ref.name);
        hash.update(&.{0});
        hash.update(ref.sha_hex);
        hash.update(&.{0});
    }
    return hash.finalResult();
}

// Serialize membership changes with pack creation. Invalidate the old
// bundle before attempting publication. Failed publication stays closed.
fn keyringPublish(d: *Daemon, pe: *PrivateEntry) !void {
    d.build_mu.lockUncancelable(d.io);
    defer d.build_mu.unlock(d.io);
    var arena_state = std.heap.ArenaAllocator.init(d.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Capture refs before membership so a removal cannot grant the old
    // list access to a later commit.
    const refs = try packdriver.lsRemote(arena, d.io, pe.repo_dir, ".");
    const members = try loadShares(d, pe.repo_dir, arena);
    const snapshot = snapshotId(refs, members);
    if (pe.snapshot) |previous| {
        if (std.mem.eql(u8, &previous, &snapshot)) return;
    }
    d.mu.lockUncancelable(d.io);
    privateDropBundle(d, pe);
    pe.snapshot = null;
    std.crypto.secureZero(u8, &pe.content_key);
    d.mu.unlock(d.io);

    const seq_store = d.opts.keyring_seq_store orelse d.opts.seq_store;
    const seq = seq_store.claim(&pe.keeper_item_key);
    const generation = std.math.cast(u32, seq) orelse return error.GenerationOverflow;
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try d.io.randomSecure(&key);
    const wraps = try privacy.wrapKey(arena, d.io, &key, members);
    const rotated = try iso8601Timestamp(arena, d.io);
    const keeper = privacy.keeperKeyPair(&pe.keeper_seed);
    const pub_bytes = keeper.public_key.toBytes();

    try seq_store.record(&pe.keeper_item_key, seq);
    const value = try @import("keyring.zig").publishPages(&d.dht, arena, pe.keeper_seed, generation, wraps, rotated);
    var scratch: [privacy.keyring_value_max + 32]u8 = undefined;
    const sig = try bep44.signSeqValue(&keeper, seq, value, &scratch);
    _ = d.dht.putItem(&pub_bytes, seq, value, &sig) catch |e| {
        // A DHT rejection is operator-visible; the local copy is
        // already stored, and the next gate retries with a new seq.
        var eb: [128]u8 = undefined;
        const msg = std.fmt.bufPrint(&eb, "gt: keyring publish failed: {any}\n", .{e}) catch "gt: keyring publish failed\n";
        Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
        return e;
    };
    {
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);
        pe.content_key = key;
        pe.generation = generation;
        pe.snapshot = snapshot;
    }
}

/// RFC 3339 / ISO-8601 UTC timestamp for the `rotated` field.
fn iso8601Timestamp(arena: std.mem.Allocator, io: Io) ![]const u8 {
    const secs = Io.Timestamp.now(io, .real).toSeconds();
    const days: i64 = @divFloor(secs, 86_400);
    const day_secs: u32 = @intCast(secs - days * 86_400);
    const ed = std.time.epoch.EpochDay{ .day = @intCast(@max(days, 0)) };
    const year_day = ed.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const hour: u32 = day_secs / 3600;
    const minute: u32 = (day_secs % 3600) / 60;
    const second: u32 = day_secs % 60;
    return std.fmt.allocPrint(arena, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        hour,
        minute,
        second,
    });
}

fn seqNext(key: *const [20]u8, ctx: ?*anyopaque) u64 {
    const store: *profile_mod.SeqStore = @ptrCast(@alignCast(ctx.?));
    return store.nextSeq(key);
}

fn seqRecord(key: *const [20]u8, seq: u64, ctx: ?*anyopaque) void {
    const store: *profile_mod.SeqStore = @ptrCast(@alignCast(ctx.?));
    store.record(key, seq) catch {};
}

/// Starts the DHT, announces, then serves; call on a detached/joinable
/// thread. `bootstraps` pings the configured nodes first.
pub fn run(d: *Daemon, bootstraps: []const dht_mod.Addr) !void {
    try d.dht.start();
    if (bootstraps.len > 0) _ = try d.dht.bootstrap(bootstraps);
    _ = scanAndAnnounce(d) catch 0;
    serveLoop(d);
}

/// Ensures the disk-cache entry for `sha_hex` exists, building the
/// pack into the cache when absent. Builds run OFF `mu` (a cold
/// multi-GB `git pack-objects` must not stall serving or announcing);
/// `build_mu` only serializes them, lock order build_mu -> mu. Returns
/// whether an entry is cached afterwards.
fn ensureCachedPack(d: *Daemon, object_id: oid.Id) bool {
    const cached = struct {
        fn check(dd: *Daemon, id: oid.Id) bool {
            dd.mu.lockUncancelable(dd.io);
            defer dd.mu.unlock(dd.io);
            for (dd.cache.items) |*entry| {
                if (std.meta.eql(entry.object_id, id)) return true;
            }
            return false;
        }
    }.check;
    if (cached(d, object_id)) return true;
    const repo_dir = blk: {
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);
        break :blk d.announced.get(object_id) orelse return false;
    };
    d.build_mu.lockUncancelable(d.io);
    defer d.build_mu.unlock(d.io);
    // Re-check: another cold ask built it while we queued.
    if (cached(d, object_id)) return true;
    buildPackEntry(d, repo_dir, object_id) catch return false;
    return cached(d, object_id);
}

const BuildError = error{
    BuildFailed,
    MetaUnavailable,
    OutOfMemory,
};

/// Builds the pack for `sha_hex` into the disk cache and installs the
/// entry. The pack bytes never enter memory: pack-objects streams into
/// the cache file, and metainfo hashing reads it back one piece at a
/// time. Any failure removes the partial file (a rebuilt pack is
/// always generated fresh; a cache file is never trusted from an
/// earlier attempt).
fn buildPackEntry(d: *Daemon, repo_dir: []const u8, object_id: oid.Id) BuildError!void {
    const sha_hex = object_id.text();
    const fs = Dir.cwd();
    const path = std.fmt.allocPrint(d.alloc, "{s}/gt-{s}.pack", .{ d.opts.pack_cache_dir, sha_hex }) catch return error.OutOfMemory;
    errdefer {
        fs.deleteFile(d.io, path) catch {};
        d.alloc.free(path);
    }

    // git streams the complete pack straight into the file.
    {
        const f = fs.createFile(d.io, path, .{ .truncate = true }) catch return error.BuildFailed;
        defer f.close(d.io);
        packdriver.packToFile(d.io, repo_dir, sha_hex, f) catch return error.BuildFailed;
    }
    const total_len = totalLenOf(d, path);
    if (total_len == 0) return error.BuildFailed;

    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "gt-{s}.pack", .{sha_hex[0..12]}) catch "pack";
    const meta: metainfo_mod.Metainfo = blk: {
        const f = fs.openFile(d.io, path, .{ .mode = .read_only }) catch return error.BuildFailed;
        defer f.close(d.io);
        break :blk metainfo_mod.buildFromFile(d.alloc, d.io, name, f, total_len, metainfo_mod.pieceLenFor(total_len)) catch return error.MetaUnavailable;
    };

    {
        // Final eviction + insert under mu; the build itself ran free.
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);

        if (d.cache.items.len >= 8) {
            // Evict the oldest unpinned entry. Pinned (tag-seeded) packs
            // stay; the pinned set is bounded by the repo's tag count.
            var victim: ?usize = null;
            for (d.cache.items, 0..) |*entry, i| {
                if (!d.tag_shas.contains(entry.object_id)) {
                    victim = i;
                    break;
                }
            }
            if (victim) |vi| {
                var oldest = d.cache.orderedRemove(vi);
                // Unlink, not just free: the disk file is the storage.
                // An active serve keeps its open descriptor readable.
                fs.deleteFile(d.io, oldest.path) catch {};
                d.alloc.free(oldest.path);
                if (oldest.meta) |*m| m.free(d.alloc);
            }
            // All slots pinned: keep appending anyway. The cache then
            // holds every tag pack plus the FIFO tail; documented.
        }

        d.cache.append(d.alloc, .{
            .object_id = object_id,
            .path = path,
            .total_len = total_len,
            .meta = meta,
        }) catch return error.OutOfMemory;
    }

    // The pack torrent is a real torrent: announce it so plain DHT
    // consumers (magnet clones, eventually third-party clients) can
    // find the seeder by its infohash. Unlocked: a slow announce must
    // not hold the cache.
    const own_peer = advertisedPort(d);
    _ = d.dht.announcePeer(meta.infohash, own_peer) catch 0;
}

fn totalLenOf(d: *Daemon, path: []const u8) usize {
    const st = Dir.cwd().statFile(d.io, path, .{}) catch return 0;
    return @intCast(st.size);
}

/// Cheap pre-handshake lookup (BEP 9 metadata_size, publisher): no
/// file open, no serve handle.
pub fn torrentMetaFor(d: *Daemon, infohash: *const [20]u8) ?struct { info_len: usize, publisher_hex: ?[40]u8 } {
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    for (d.cache.items) |*entry| {
        const m = entry.meta orelse continue;
        if (std.mem.eql(u8, &m.infohash, infohash)) {
            return .{ .info_len = m.info_bencoded.len, .publisher_hex = d.root_key_hex };
        }
    }
    return null;
}

/// The M6 torrent source: matches a pack-torrent connection's
/// rendezvous infohash against the cached metainfo entries, then
/// opens the pack file for positional serving. The returned handle
/// owns its open descriptor and a private metainfo copy, so cache
/// eviction (unlink + free) cannot invalidate a serve in progress —
/// unlinked files stay readable through an open descriptor on POSIX.
pub fn torrentPackFor(d: *Daemon, infohash: *const [20]u8) ?wire.TorrentPack {
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    for (d.cache.items) |*entry| {
        const m = entry.meta orelse continue;
        if (std.mem.eql(u8, &m.infohash, infohash)) {
            const file = Dir.cwd().openFile(d.io, entry.path, .{ .mode = .read_only }) catch return null;
            const info_copy = d.alloc.dupe(u8, m.info_bencoded) catch {
                file.close(d.io);
                return null;
            };
            const src = d.alloc.create(PackFileSrc) catch {
                d.alloc.free(info_copy);
                file.close(d.io);
                return null;
            };
            src.* = .{
                .alloc = d.alloc,
                .io = d.io,
                .file = file,
                .info_bencoded = info_copy,
            };
            return .{
                .info_bencoded = info_copy,
                .total_len = entry.total_len,
                .publisher_hex = d.root_key_hex,
                .src = src,
                .readAt = PackFileSrc.readAt,
                .deinit = PackFileSrc.deinit,
            };
        }
    }
    return null;
}

fn torrentSourceForInfohash(ctx: *anyopaque, infohash: *const [20]u8) ?wire.TorrentPack {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    return torrentPackFor(d, infohash);
}

/// sendTorrent for `sha_hex`: builds/caches the pack + metainfo
/// (disk-backed), answers with the pack torrent's infohash. The build
/// runs off mu (this thread may block for minutes on a cold big-pack
/// build); the meta read after it is a locked, by-value lookup.
fn torrentForSha(ctx: *anyopaque, sha_hex: []const u8) ?wire.TorrentHandle {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    const object_id = oid.Id.parse(sha_hex) catch return null;
    if (!ensureCachedPack(d, object_id)) return null;
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    for (d.cache.items) |*entry| {
        if (std.meta.eql(entry.object_id, object_id)) {
            const m = entry.meta orelse return null;
            var ih_hex: [40]u8 = undefined;
            hex.encodeBytes20(&ih_hex, &m.infohash);
            return .{ .infohash_hex = ih_hex };
        }
    }
    return null;
}

/// Periodic maintenance: rescan (so tags/branches created after
/// startup get announced) and re-announce everything currently
/// served, including cached pack torrents. Announcements are one-shot
/// in the BitTorrent DHT; swarms decay, so this loop is what keeps a
/// long-lived seeded repo actually discoverable.
pub fn reannounceLoop(d: *Daemon, loop_io: Io) void {
    while (d.running.load(.acquire)) {
        var waited: u64 = 0;
        while (waited < d.reannounce_ms and d.running.load(.acquire)) {
            loop_io.sleep(
                .{ .nanoseconds = 250 * std.time.ns_per_ms },
                .awake,
            ) catch {};
            waited += 250;
        }
        if (!d.running.load(.acquire)) return;
        // Swarm refreshes FIRST, publishes second: an announce loop that
        // stops refreshing is how long-lived windows quietly rot (stored
        // items expire, every later peer resolves an empty swarm). The
        // heavy per-tick publishes (profile shards, keyring items) run at
        // the end of the scan; if one of them ever wedges, the cheap
        // announces here still flowed on every later tick.
        d.mu.lockUncancelable(d.io);
        var pack_ihs: [8][20]u8 = undefined;
        var n_packs: usize = 0;
        for (d.cache.items) |*entry| {
            if (entry.meta) |*m| {
                if (n_packs < pack_ihs.len) {
                    pack_ihs[n_packs] = m.infohash;
                    n_packs += 1;
                }
            }
        }
        // Previously announced commit shas (capped) — the fetcher's
        // get_peers source — re-announced before any item publish can
        // stall the scan.
        var sha_ihs: [64][20]u8 = undefined;
        var n_shas: usize = 0;
        var it_announced = d.announced.iterator();
        while (it_announced.next()) |entry| {
            if (n_shas == sha_ihs.len) break;
            sha_ihs[n_shas] = entry.key_ptr.rendezvous();
            n_shas += 1;
        }
        // Private swarm rendezvous: keeps `announce_peer(rendezvous, port)`
        // alive for long-lived capability windows.
        var rend_ihs: [8][20]u8 = undefined;
        var n_rends: usize = 0;
        var it_private = d.private_repos.iterator();
        while (it_private.next()) |entry| {
            if (n_rends == rend_ihs.len) break;
            rend_ihs[n_rends] = entry.key_ptr.*;
            n_rends += 1;
        }
        d.mu.unlock(d.io);
        const own_peer = advertisedPort(d);
        for (pack_ihs[0..n_packs]) |ih| {
            _ = d.dht.announcePeer(ih, own_peer) catch 0;
        }
        for (sha_ihs[0..n_shas]) |ih| {
            _ = d.dht.announcePeer(ih, own_peer) catch 0;
        }
        for (rend_ihs[0..n_rends]) |ih| {
            _ = d.dht.announcePeer(ih, own_peer) catch 0;
        }
        // Rescan: announces new commits and new tags; the profile
        // republishes with a strictly greater seq from the store.
        // A serve path that parks while holding `d.mu` must never wedge
        // the rescan cadence: announces decaying quietly is the failure
        // mode every peer later sees as an empty swarm. If the shared map
        // lock is contended, skip this tick and let the next one take it
        // (the loop still re-announces cached pack infohashes above).
        if (!d.mu.tryLock()) continue;
        d.mu.unlock(d.io);
                // The announce refresh is the fetch path's ONLY discovery source
        // and must never queue behind an item publish that can stall; the
        // profile / keyring publishes run in a bounded side-thread below.
        const rescanned: usize = scanAndAnnounceOpt(d, false) catch |e| {
            // A silent rescan failure is how long-lived windows quietly
            // rot: announces stop refreshing, stored items expire, and
            // every later fetch sees an empty swarm. Surface it.
            const tick_err = std.fmt.bufPrint(&tick_buf, "gt: rescan failed: {any}\n", .{e}) catch "gt: rescan failed\n";
            Io.File.writeStreamingAll(Io.File.stderr(), d.io, tick_err) catch {};
            continue;
        };
        _ = rescanned;
        if (!d.publish_busy.swap(true, .acquire)) {
            const publisher = std.Thread.spawn(.{}, reannouncePublish, .{d}) catch {
                d.publish_busy.store(false, .release);
                continue;
            };
            publisher.detach();
        }
    }
}

var tick_buf: [96]u8 = undefined;

/// Spawns the re-announce/rescan thread when cadence is enabled.
/// Runs the item-publishing half of a rescan (profile shards, keyring
/// item) so a stalled DHT write can never stop the announce refresh.
fn reannouncePublish(d: *Daemon) void {
    defer d.publish_busy.store(false, .release);
    _ = scanAndAnnounceOpt(d, true) catch |e| {
        const tick_err = std.fmt.bufPrint(&tick_buf, "gt: publish failed: {any}\n", .{e}) catch "gt: publish failed\n";
        Io.File.writeStreamingAll(Io.File.stderr(), d.io, tick_err) catch {};
    };
}

test "reannounce starts before the accept loop is scheduled" {
    const identity = bep44.Identity{ .master_seed = @splat(5) };
    var store = profile_mod.SeqStore.init(testing.allocator, testing.io, "unused-seqs");
    defer store.map.deinit(testing.allocator);
    var d = try Daemon.init(testing.allocator, testing.io, .{
        .identity = &identity,
        .seq_store = &store,
        .local_only = true,
        .root = ".",
    });
    defer d.deinit();
    // Hold back serveLoop entirely. No scheduler timing should be required
    // for the refresh worker to observe a live daemon on its first load.
    startReannounce(&d);
    defer {
        d.running.store(false, .release);
        if (d.reannounce_thread) |thread| thread.join();
        if (d.reannounce_thread_io) |*pool| pool.deinit();
    }
    try testing.expect(d.reannounce_thread != null);
    try testing.expect(d.running.load(.acquire));
}

pub fn startReannounce(d: *Daemon) void {
    if (d.reannounce_ms == 0) return;
    // The re-announce loop gets a PRIVATE Io worker pool: it must never
    // contend with the shared pool the serve threads drain (a wedged
    // serve-side op must not cost this thread its announce cadence —
    // that decay is the failure every peer later sees as an empty swarm).
    const thread_io = std.Io.Threaded.init(d.alloc, .{ .argv0 = .empty });
    d.reannounce_thread_io = thread_io;
    // The worker may execute its first acquire before spawn returns.
    // Waiting for serveLoop to mark us running loses every future rescan.
    d.running.store(true, .release);
    d.reannounce_thread = std.Thread.spawn(.{}, reannounceLoop, .{ d, d.reannounce_thread_io.?.io() }) catch |e| {
        // A daemon whose re-announce loop failed to start decays silently:
        // stored announces expire, every later peer resolves an empty swarm.
        // Loud refusal beats a window that looks alive while it rots.
        const msg = std.fmt.allocPrint(d.alloc, "gt: re-announce loop failed to start ({any}); seeding will decay\n", .{e}) catch "gt: re-announce loop failed to start; seeding will decay\n";
        Io.File.writeStreamingAll(Io.File.stderr(), d.io, msg) catch {};
        return;
    };
}

/// Bound on concurrently served connections. A hostile swarm cannot
/// farm threads past this; beyond it, incoming connections are closed
/// (peers retry, exactly as with a busy seeder).
pub const max_serve_threads: usize = 64;

/// Per-connection body; runs on its own thread so a slow client — or a
/// cold multi-GB pack build triggered by its ask — cannot wedge the
/// accept loop or the other serve threads.
/// Builds the complete-history pack for a private entry into the disk
/// cache (`gt-priv-<rendezvous>.pack`), the sealed-metainfo frame, and
/// the plaintext metainfo, storing all three into the entry. The build
/// runs off `mu` under `build_mu` (same discipline as the public
/// cache); a failed build removes its partial file.
fn ensurePrivatePack(d: *Daemon, pe: *PrivateEntry) bool {
    {
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);
        if (pe.sealed_meta != null) return true;
    }
    d.build_mu.lockUncancelable(d.io);
    defer d.build_mu.unlock(d.io);
    // Re-check after queuing (another serve may have built it).
    {
        d.mu.lockUncancelable(d.io);
        defer d.mu.unlock(d.io);
        if (pe.sealed_meta != null) return true;
    }
    const published = pe.snapshot orelse return false;
    var arena = std.heap.ArenaAllocator.init(d.alloc);
    defer arena.deinit();
    const refs = packdriver.lsRemote(arena.allocator(), d.io, pe.repo_dir, ".") catch return false;
    const members = loadShares(d, pe.repo_dir, arena.allocator()) catch return false;
    const current = snapshotId(refs, members);
    if (!std.mem.eql(u8, &published, &current)) return false;
    return buildPrivatePack(d, pe, refs);
}

fn buildPrivatePack(d: *Daemon, pe: *PrivateEntry, ls_refs: []const packdriver.Ref) bool {
    const fs = Dir.cwd();
    var rend_hex: [40]u8 = undefined;
    hex.encodeBytes20(&rend_hex, &pe.rendezvous);
    const path = std.fmt.allocPrint(d.alloc, "{s}/gt-priv-{s}.pack", .{ d.opts.pack_cache_dir, rend_hex }) catch return false;
    var installed = false;
    defer if (!installed) {
        fs.deleteFile(d.io, path) catch {};
        d.alloc.free(path);
    };
    // Pack only the exact IDs checked above, even if a ref advances now.
    const wants = d.alloc.alloc([]const u8, ls_refs.len) catch return false;
    defer d.alloc.free(wants);
    for (ls_refs, wants) |ref, *want| want.* = ref.sha_hex;
    {
        const f = fs.createFile(d.io, path, .{ .truncate = true, .permissions = @enumFromInt(0o600) }) catch return false;
        defer f.close(d.io);
        packdriver.packToFileMulti(d.io, pe.repo_dir, wants, f) catch return false;
    }
    const total_len = totalLenOf(d, path);
    if (total_len == 0) return false;
    // profile.RefEntry form for the metainfo builder (both fields
    // copied, so the metainfo does not alias the ls-remote names).
    const refs = d.alloc.alloc(profile_mod.RefEntry, ls_refs.len) catch return false;
    defer d.alloc.free(refs);
    for (ls_refs, 0..) |r, i| {
        refs[i] = .{ .name = r.name, .sha_hex = r.sha_hex };
    }

    var meta: metainfo_mod.Metainfo = blk: {
        const f = fs.openFile(d.io, path, .{ .mode = .read_only }) catch return false;
        defer f.close(d.io);
        var name_buf: [256]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "{s}.pack", .{basename(pe.repo_dir)}) catch "history.pack";
        break :blk metainfo_mod.buildPrivateFromFile(d.alloc, d.io, name, f, total_len, metainfo_mod.pieceLenFor(total_len), refs) catch return false;
    };
    defer if (!installed) meta.free(d.alloc);
    const sealed = privacy.sealMeta(d.alloc, meta.info_bencoded, &pe.content_key) catch return false;
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    installed = true;
    pe.plain_meta = meta;
    pe.plain_total = total_len;
    pe.pack_path = path;
    pe.sealed_meta = sealed;
    return true;
}

/// The per-connection serve handle for a private entry: the open pack
/// file plus a private copy of the sealed frame, so an entry rebuild
/// (none happens in practice) or teardown cannot invalidate a serve.
const PrivatePackSrc = struct {
    alloc: std.mem.Allocator,
    io: Io,
    file: Io.File,
    info_bencoded: []u8,

    fn readAt(src_any: *anyopaque, buf: []u8, offset: usize) wire.ReadAtError!void {
        const self: *PrivatePackSrc = @ptrCast(@alignCast(src_any));
        const got = self.file.readPositionalAll(self.io, buf, offset) catch return error.Io;
        if (got != buf.len) return error.Io;
    }

    fn deinit(src_any: *anyopaque) void {
        const self: *PrivatePackSrc = @ptrCast(@alignCast(src_any));
        self.file.close(self.io);
        self.alloc.free(self.info_bencoded);
        self.alloc.destroy(self);
    }
};

/// torrent-mode source for a private rendezvous: serves the sealed
/// frame as BEP 9 metadata and ciphertext pieces per R2.
fn privatePackSource(ctx: *anyopaque, infohash: *const [20]u8) ?wire.TorrentPack {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    const pe = d.private_repos.get(infohash.*) orelse return null;
    const sealed = pe.sealed_meta orelse return null;
    const file = Dir.cwd().openFile(d.io, pe.pack_path.?, .{ .mode = .read_only }) catch return null;
    const sealed_copy = d.alloc.dupe(u8, sealed) catch {
        file.close(d.io);
        return null;
    };
    const src = d.alloc.create(PrivatePackSrc) catch {
        d.alloc.free(sealed_copy);
        file.close(d.io);
        return null;
    };
    src.* = .{
        .alloc = d.alloc,
        .io = d.io,
        .file = file,
        .info_bencoded = sealed_copy,
    };
    // `total_len` is the WIRE length: plaintext total + one tag per
    // piece.
    return .{
        .info_bencoded = sealed_copy,
        .total_len = pe.plain_total + pe.plain_meta.?.piece_hashes.len * privacy.aead_tag_len,
        .publisher_hex = null,
        .src = src,
        .readAt = PrivatePackSrc.readAt,
        .deinit = PrivatePackSrc.deinit,
        .privacy = .{ .content_key = pe.content_key, .generation = pe.generation },
    };
}

fn serveOne(d: *Daemon, stream: net.Stream) void {
    defer _ = d.active_serves.fetchSub(1, .release);
    // Handshake first: the rendezvous infohash tells us which pack is
    // requested, and its metadata size must already be in the BEP 10
    // handshake for magnet-only clients (BEP 9).
    var conn = wire.Conn.acceptBeginInto(d.alloc, d.io, .{}, stream) catch {
        stream.close(d.io);
        return;
    };
    d.mu.lockUncancelable(d.io);
    const priv: ?*PrivateEntry = blk: {
        if (d.private_repos.get(conn.rendezvous_infohash)) |pe| {
            break :blk pe;
        }
        break :blk null;
    };
    d.mu.unlock(d.io);

    if (priv) |pe| {
        // R4: the capability swarm serves nothing before the `mp`
        // proof verifies. Missing or wrong proofs are answered with
        // NOTHING for a drip-fed 1-2 s (a failed probe is
        // indistinguishable from a slow peer), then dropped.
        conn.exchangeExtensions() catch {
            conn.close();
            return;
        };
        if (!wire.privacyProofOk(&conn, &pe.wire_mac)) {
            d.io.sleep(.{ .nanoseconds = private_drop_delay_ns }, .awake) catch {};
            conn.close();
            return;
        }
        if (!ensurePrivatePack(d, pe)) {
            conn.close();
            return;
        }
        wire.serveTorrentConn(&conn, .{ .ctx = d, .packForInfohash = privatePackSource }) catch {};
        conn.close();
        return;
    }

    const served = torrentMetaFor(d, &conn.rendezvous_infohash);
    if (served) |ti| {
        conn.metadata_size = ti.info_len;
        conn.publisher_hex = ti.publisher_hex;
    }
    conn.exchangeExtensions() catch {
        conn.close();
        return;
    };
    if (served != null) {
        wire.serveTorrentConn(&conn, .{ .ctx = d, .packForInfohash = torrentSourceForInfohash }) catch {};
    } else {
        serveConnIgnoring(&conn, d);
    }
    conn.close();
}

/// The R4 drip-fed delay: 1.5 s sits inside the contract's 1–2 s
/// window.
const private_drop_delay_ns: u64 = 1_500_000_000;

/// Accept loop; call on a dedicated thread (or inline for tests). Each
/// accepted connection gets a serve thread (capped at
/// max_serve_threads) — a download or build on one connection never
/// delays another's handshake, which upstream's serialized loop could
/// not promise.
pub fn serveLoop(d: *Daemon) void {
    if (d.reannounce_thread == null) d.running.store(true, .release);
    while (d.running.load(.acquire)) {
        const stream = d.server.accept(d.io) catch {
            if (!d.running.load(.acquire)) return;
            continue;
        };
        if (!d.running.load(.acquire)) {
            stream.close(d.io);
            return;
        }
        if (d.active_serves.load(.acquire) >= max_serve_threads) {
            // Serve set full: refuse rather than farm threads.
            stream.close(d.io);
            continue;
        }
        _ = d.active_serves.fetchAdd(1, .acq_rel);
        const t = std.Thread.spawn(.{}, serveOne, .{ d, stream }) catch {
            _ = d.active_serves.fetchSub(1, .release);
            stream.close(d.io);
            continue;
        };
        d.serve_threads.append(d.alloc, t) catch {
            // No slot to remember the handle for joining: detach this
            // one (its own deadlines still bound it) and let serveOne
            // own the active counter.
            t.detach();
        };
    }
}

/// The daemon is a torrent-only seeder: `ask` is answered with
/// `sendTorrent` (the disk cache holds no pack buffer to stream
/// directly), which is wire-compatible with every peer we interop
/// with. A plain-BEP-10 client that never asks receives nothing. When
/// a push policy is attached, the same connection carries the
/// publication dialogue (docs/PUSH-PATH.md) through the seeder.
fn daemonPushAdapter(
    ctx: *anyopaque,
    descriptor: []const u8,
    session: *wire.PushSession,
) wire.PushDecision {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    const seeder = d.push_seeder orelse {
        session.reason = publish_mod.reasons.disabled;
        return .refuse;
    };
    return seeder.gate1(descriptor, session);
}

fn serveConnIgnoring(conn: *wire.Conn, d: *Daemon) void {
    _ = wire.serveConn(conn, .{
        .ctx = d,
        .torrentFor = torrentForSha,
        .onPush = daemonPushAdapter,
    }) catch {};
}

/// Signals the accept loop to stop and wakes the blocked accept with a
/// self-connection so a join terminates promptly.
pub fn stopAndJoin(d: *Daemon) void {
    d.running.store(false, .release);
    {
        const dest = d.selfIp().socket();
        if (net.IpAddress.connect(&dest, d.io, .{ .mode = .stream })) |_| {
            // Accepted (and dropped) by our own loop; wake complete.
        } else |_| {}
    }
    d.thread.join();
    // Serve threads wind down on peer disconnect or their own read
    // deadlines (every read carries one; a served download ends when
    // the client hangs up). No cache mutation happens here: the joins
    // precede deinit, which frees paths and unlinks cache files.
    for (d.serve_threads.items) |t| t.join();
    d.serve_threads.clearRetainingCapacity();
}

fn selfIp(d: *Daemon) dht_mod.Addr {
    return switch (d.server.socket.address) {
        .ip4 => |a| .{ .ip = a.bytes, .port = a.port },
        .ip6 => |a| .{ .ip6 = a.bytes, .port = a.port },
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn runGit(alloc: std.mem.Allocator, io: Io, argv: []const []const u8) !void {
    const res = try std.process.run(alloc, io, .{ .argv = argv });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    try checkTermGit(res.term);
}

fn checkTermGit(term: std.process.Child.Term) !void {
    switch (term) {
        .exited => |code| if (code != 0) return error.GitFailed,
        else => return error.GitFailed,
    }
}

fn gitRepoFixture(alloc: std.mem.Allocator, io: Io, root: []const u8, name: []const u8, marker: []const u8) !void {
    var path_buf: [512]u8 = undefined;
    var argv_buf: [512]u8 = undefined;
    const repo = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ root, name });
    try runGit(alloc, io, &.{ "git", "init", "-q", repo });
    try runGit(alloc, io, &.{ "git", "-C", repo, "config", "user.email", "t@example.com" });
    try runGit(alloc, io, &.{ "git", "-C", repo, "config", "user.name", "t" });
    const file_path = try std.fmt.bufPrint(&argv_buf, "{s}/f.txt", .{repo});
    const fs = Dir.cwd();
    {
        const f = try fs.createFile(io, file_path, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, marker);
    }
    try runGit(alloc, io, &.{ "git", "-C", repo, "add", "f.txt" });
    try runGit(alloc, io, &.{ "git", "-C", repo, "commit", "-qm", "m10 seed" });
}

// The capability seam: a private repo announces its rendezvous and
// publishes the gen-1 keyring (member wraps decrypt to the random
// content key), announces no commit sha, enters no profile, and a
// repo with BOTH markers is refused outright.
test "capability repo: rendezvous announce, gen-1 keyring, no sha, conflict refused" {
    const io = testing.io;
    const alloc = testing.allocator;

    var dir_buf: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    var hexs: [12]u8 = undefined;
    const digits = "0123456789abcdef";
    for (rnd, 0..) |b, i| {
        hexs[i * 2] = digits[b >> 4];
        hexs[i * 2 + 1] = digits[b & 0xf];
    }
    var name_buf: [32]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "tmp-m10-{s}", .{hexs[0..10]});
    const fs = Dir.cwd();
    fs.createDirPath(io, name) catch {};
    const root = try alloc.dupe(u8, name);
    defer alloc.free(root);
    try fs.createDirPath(io, root);
    defer fs.deleteTree(io, root) catch {};

    // The public repo (export marker), the private repo (capability +
    // one member), and a conflicting repo (BOTH markers).
    try gitRepoFixture(alloc, io, root, "pub", "pub fixture\n");
    try gitRepoFixture(alloc, io, root, "priv", "priv fixture\n");
    try gitRepoFixture(alloc, io, root, "conflict", "conflict fixture\n");
    try fs.createDirPath(io, try std.fmt.bufPrint(&dir_buf, "{s}/pub/.git", .{root}));
    {
        const f = try fs.createFile(io, try std.fmt.bufPrint(&dir_buf, "{s}/pub/.git/git-daemon-export-ok", .{root}), .{ .truncate = true });
        defer f.close(io);
    }
    const test_secret = [_]u8{0x51} ** privacy.secret_len;
    {
        const f = try fs.createFile(io, try std.fmt.bufPrint(&dir_buf, "{s}/priv/.git/gittorrent-capability", .{root}), .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, &test_secret);
        // One member: the X25519 key of a fixed actor seed (0x77).
        const member = try privacy.x25519FromEd25519Seed(&[_]u8{0x77} ** 32);
        var line: [privacy.share_line_len]u8 = undefined;
        privacy.shareLine(&line, &member.public_key);
        const f2 = try fs.createFile(io, try std.fmt.bufPrint(&dir_buf, "{s}/priv/.git/gittorrent-shares", .{root}), .{ .truncate = true });
        defer f2.close(io);
        try Io.File.writeStreamingAll(f2, io, &line);
    }
    {
        const f = try fs.createFile(io, try std.fmt.bufPrint(&dir_buf, "{s}/conflict/.git/gittorrent-capability", .{root}), .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, &test_secret);
        const f2 = try fs.createFile(io, try std.fmt.bufPrint(&dir_buf, "{s}/conflict/.git/git-daemon-export-ok", .{root}), .{ .truncate = true });
        defer f2.close(io);
    }

    // The private repo's HEAD sha, to prove no sha is announced for it.
    var priv_sha: [40]u8 = undefined;
    {
        var path_buf: [512]u8 = undefined;
        const repo = try std.fmt.bufPrint(&path_buf, "{s}/priv", .{root});
        const res = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "rev-parse", "HEAD" } });
        defer alloc.free(res.stdout);
        defer alloc.free(res.stderr);
        @memcpy(&priv_sha, res.stdout[0..40]);
    }
    var conflict_sha: [40]u8 = priv_sha; // placeholder; fixed below
    {
        var path_buf: [512]u8 = undefined;
        const repo = try std.fmt.bufPrint(&path_buf, "{s}/conflict", .{root});
        const res = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "rev-parse", "HEAD" } });
        defer alloc.free(res.stdout);
        defer alloc.free(res.stderr);
        @memcpy(&conflict_sha, res.stdout[0..40]);
    }

    var identity = bep44.Identity{ .master_seed = [_]u8{5} ** 32 };
    var store = profile_mod.SeqStore.init(alloc, io, try std.fmt.bufPrint(&dir_buf, "{s}/seqs", .{root}));
    defer store.map.deinit(alloc);
    var keyring_store = profile_mod.SeqStore.init(alloc, io, try std.fmt.bufPrint(&dir_buf, "{s}/seqs.keyring", .{root}));
    defer keyring_store.map.deinit(alloc);

    var d = try Daemon.init(alloc, io, .{
        .root = root,
        .identity = &identity,
        .seq_store = &store,
        .keyring_seq_store = &keyring_store,
        .pack_cache_dir = try std.fmt.allocPrint(alloc, "{s}/packs", .{root}),
    });
    defer d.deinit();
    defer alloc.free(d.opts.pack_cache_dir);
    try d.dht.start();
    _ = try scanAndAnnounce(&d);

    // A second scan must refresh without recursively taking the daemon mutex.
    _ = try scanAndAnnounce(&d);

    // R1: the private repo's entry exists under its rendezvous.
    const secret = test_secret;
    const rend = privacy.rendezvous(&secret);
    d.mu.lockUncancelable(io);
    const pe = d.private_repos.get(rend);
    d.mu.unlock(io);
    try testing.expect(pe != null);

    // R1: no commit sha of the private or the conflicting repo was
    // announced; the public repo's sha is.
    d.mu.lockUncancelable(io);
    const priv_announced = d.announced.contains(try oid.Id.parse(&priv_sha));
    const conflict_announced = d.announced.contains(try oid.Id.parse(&conflict_sha));
    d.mu.unlock(io);
    try testing.expect(!priv_announced);
    try testing.expect(!conflict_announced);
    // The public repo contributes exactly one announced sha (its
    // HEAD and its only branch are the same commit).
    try testing.expectEqual(@as(usize, 1), d.announced.count());

    // R3: the keyring item is where derivation puts it, at generation
    // 1, and the member unwrap recovers the random content key.
    const keeper_seed = privacy.keeperSeed(&secret);
    const item_key = privacy.keeperItemKey(&keeper_seed);
    const item = (try d.dht.getItem(&item_key)) orelse return error.TestUnexpectedResult;
    defer bep44.freeItem(item, d.dht.alloc);
    try testing.expectEqual(@as(u64, 1), item.seq);

    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const payload = try privacy.parseKeyringValue(arena_state.allocator(), item.v);
    try testing.expectEqual(@as(u32, 1), payload.generation);
    try testing.expectEqual(@as(usize, 1), payload.wraps.len); // exactly the listed member
    const member = try privacy.x25519FromEd25519Seed(&[_]u8{0x77} ** 32);
    const recovered = try privacy.unwrapKey(payload.wraps, &member.secret_key);
    try testing.expectEqualSlices(u8, &pe.?.content_key, &recovered);

    // A fixed non-member fails closed on the published item.
    const outsider = try privacy.x25519FromEd25519Seed(&[_]u8{0x99} ** 32);
    try testing.expectError(error.NoWrapOpens, privacy.unwrapKey(payload.wraps, &outsider.secret_key));

    // Retain the old key as a real prior reader would. The replacement
    // member alone must receive the new key, even on an immediate rescan.
    try testing.expect(ensurePrivatePack(&d, pe.?));
    const shares = try std.fmt.bufPrint(&dir_buf, "{s}/priv/.git/gittorrent-shares", .{root});
    {
        const f = try fs.createFile(io, shares, .{ .truncate = true });
        defer f.close(io);
        var line: [privacy.share_line_len]u8 = undefined;
        privacy.shareLine(&line, &outsider.public_key);
        try f.writeStreamingAll(io, &line);
    }
    _ = try scanAndAnnounce(&d);
    const next = (try d.dht.getItem(&item_key)) orelse return error.TestUnexpectedResult;
    defer bep44.freeItem(next, d.dht.alloc);
    const updated = try privacy.parseKeyringValue(arena_state.allocator(), next.v);
    try testing.expect(updated.generation > payload.generation);
    try testing.expectError(error.NoWrapOpens, privacy.unwrapKey(updated.wraps, &member.secret_key));
    const current = try privacy.unwrapKey(updated.wraps, &outsider.secret_key);
    try testing.expect(!std.mem.eql(u8, &current, &recovered));
    try testing.expect(ensurePrivatePack(&d, pe.?));
    const frame = pe.?.sealed_meta.?;
    try testing.expectError(error.AuthenticationFailed, privacy.openMetaFrame(arena_state.allocator(), frame, &recovered, false));
    _ = try privacy.openMetaFrame(arena_state.allocator(), frame, &current, false);
    const plain = "post-removal";
    var cipher: [plain.len]u8 = undefined;
    var tag: [privacy.aead_tag_len]u8 = undefined;
    privacy.sealPiece(&cipher, &tag, plain, &current, updated.generation, 0);
    var decoded: [plain.len]u8 = undefined;
    try testing.expectError(error.AuthenticationFailed, privacy.openPiece(&decoded, &cipher, tag, &recovered, updated.generation, 0));
    try privacy.openPiece(&decoded, &cipher, tag, &current, updated.generation, 0);
    try testing.expectEqualSlices(u8, plain, &decoded);

    // The conflicting repo is in neither map (refused entirely).
    d.mu.lockUncancelable(io);
    var it = d.private_repos.valueIterator();
    var refused_everywhere = true;
    while (it.next()) |entry| {
        if (std.mem.endsWith(u8, entry.*.repo_dir, "conflict")) refused_everywhere = false;
    }
    d.mu.unlock(io);
    try testing.expect(refused_everywhere);
}
