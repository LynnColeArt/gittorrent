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

pub const Options = struct {
    root: []const u8,
    dht_port: u16 = 0,
    peer_port: u16 = 0,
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
};

pub const Repo = struct {
    dir: []u8,
};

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
    running: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    started: bool = false,

    pub fn init(alloc: std.mem.Allocator, io: Io, opts: Options) !Daemon {
        const bind = net.IpAddress{ .ip4 = net.Ip4Address.unspecified(opts.dht_port) };
        var dht_node = try dht_mod.Dht.init(alloc, io, bind, .{});
        errdefer dht_node.deinit();
        const peer_addr = net.IpAddress{ .ip4 = net.Ip4Address.unspecified(opts.peer_port) };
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
            .server = server,
        };
    }

    pub fn deinit(self: *Daemon) void {
        self.server.deinit(self.io);
        var it = self.announced.iterator();
        while (it.next()) |e| self.alloc.free(e.value_ptr.*);
        self.announced.deinit(self.alloc);
        if (self.push_seeder) |s| self.alloc.destroy(s);
        for (self.cache.items) |entry| {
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

fn exportedRepoDirs(d: *Daemon, out: *std.ArrayList([]u8)) !void {
    const fs = Dir.cwd();
    var dir = try fs.openDir(d.io, d.opts.root, .{ .iterate = true });
    defer dir.close(d.io);
    var it = dir.iterate();
    while (try it.next(d.io)) |entry| {
        if (entry.kind != .directory) continue;
        if (out.items.len >= 64) break; // bounded scan
        const is_bare = std.mem.endsWith(u8, entry.name, ".git") and
            statFileExists(d, &dir, try joinName(d, entry.name, exported_marker_name));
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

pub fn ownPeerPortOf(d: *Daemon) u16 {
    return switch (d.server.socket.address) {
        .ip4 => |a| a.port,
        .ip6 => return 0,
    };
}

fn basename(path: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, path, '/') orelse 0;
    return if (i > 0) path[i + 1 ..] else path;
}

fn joinName(d: *Daemon, base: []const u8, sub: []const u8) ![]const u8 {
    return std.fmt.allocPrint(d.alloc, "{s}/{s}", .{ base, sub }) catch return error.OutOfMemory;
}

/// Announces every exported repo's HEAD and publishes the profile.
/// Returns the number of announced repos.
pub fn scanAndAnnounce(d: *Daemon) !usize {
    // Announcements themselves (DHT RPCs) run unlocked; the shared
    // maps below take d.mu per touch so serving never stalls behind a
    // slow announce.
    var repo_dirs: std.ArrayList([]u8) = .empty;
    defer {
        for (repo_dirs.items) |r| d.alloc.free(r);
        repo_dirs.deinit(d.alloc);
    }
    try exportedRepoDirs(d, &repo_dirs);

    // Everything below lives in one per-call arena (element slices are
    // arena-backed, so only the arena frees — never the gpa).
    var arena_state = std.heap.ArenaAllocator.init(d.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var profile_repos: std.ArrayList(profile_mod.RepoEntry) = .empty;

    var announced_n: usize = 0;
    for (repo_dirs.items) |repo_dir| {
        const refs = packdriver.lsRemote(d.alloc, d.io, repo_dir, ".") catch continue;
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
            _ = d.dht.announcePeer(object_id.rendezvous(), ownPeerPortOf(d)) catch 0;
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

    if (profile_repos.items.len > 0) {
        const result = try profile_mod.publishProfile(&d.dht, d.opts.identity, d.alloc, profile_repos.items, &seqNext, @ptrCast(d.opts.seq_store), &seqRecord);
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
    const own_peer = ownPeerPortOf(d);
    for (updates) |*u| {
        const object_id = oid.Id.parse(u.sha_hex) catch continue;
        _ = d.dht.announcePeer(object_id.rendezvous(), own_peer) catch 0;
    }
    _ = scanAndAnnounce(d) catch 0;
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
    const own_peer = ownPeerPortOf(d);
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
pub fn reannounceLoop(d: *Daemon) void {
    while (d.running.load(.acquire)) {
        var waited: u64 = 0;
        while (waited < d.reannounce_ms and d.running.load(.acquire)) {
            d.io.sleep(
                .{ .nanoseconds = 250 * std.time.ns_per_ms },
                .awake,
            ) catch {};
            waited += 250;
        }
        if (!d.running.load(.acquire)) return;
        // PackTorrent re-announcements: one announce per cached pack.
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
        const own_peer = ownPeerPortOf(d);
        d.mu.unlock(d.io);
        for (pack_ihs[0..n_packs]) |ih| {
            _ = d.dht.announcePeer(ih, own_peer) catch 0;
        }
        // Rescan: announces new commits and new tags; the profile
        // republishes with a strictly greater seq from the store.
        _ = scanAndAnnounce(d) catch 0;
    }
}

/// Spawns the re-announce/rescan thread when cadence is enabled.
pub fn startReannounce(d: *Daemon) void {
    if (d.reannounce_ms == 0) return;
    d.reannounce_thread = std.Thread.spawn(.{}, reannounceLoop, .{d}) catch null;
}

/// Bound on concurrently served connections. A hostile swarm cannot
/// farm threads past this; beyond it, incoming connections are closed
/// (peers retry, exactly as with a busy seeder).
pub const max_serve_threads: usize = 64;

/// Per-connection body; runs on its own thread so a slow client — or a
/// cold multi-GB pack build triggered by its ask — cannot wedge the
/// accept loop or the other serve threads.
fn serveOne(d: *Daemon, stream: net.Stream) void {
    defer _ = d.active_serves.fetchSub(1, .release);
    // Handshake first: the rendezvous infohash tells us which pack is
    // requested, and its metadata size must already be in the BEP 10
    // handshake for magnet-only clients (BEP 9).
    var conn = wire.Conn.acceptBeginInto(d.alloc, d.io, .{}, stream) catch {
        stream.close(d.io);
        return;
    };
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

/// Accept loop; call on a dedicated thread (or inline for tests). Each
/// accepted connection gets a serve thread (capped at
/// max_serve_threads) — a download or build on one connection never
/// delays another's handshake, which upstream's serialized loop could
/// not promise.
pub fn serveLoop(d: *Daemon) void {
    d.running.store(true, .release);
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
        const dest = net.IpAddress{ .ip4 = .{ .bytes = d.selfIp().ip, .port = ownPeerPortOf(d) } };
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
        .ip6 => .{ .ip = .{ 0, 0, 0, 0 }, .port = ownPeerPortOf(d) },
    };
}
