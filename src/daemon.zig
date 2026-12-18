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
//!   4. Serve peer-wire connections: an `ask` for an announced sha is
//!      answered with a packfile `git pack-objects --stdout` produces.
//!
//! Only repos carrying the export marker are ever announced. Announcing
//! a commit hash discloses possession, so the marker is the entire
//! privacy story — enforced by the suite.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const dht_mod = @import("dht.zig");
const wire = @import("wire.zig");
const bencode = @import("bencode.zig");
const bep44 = @import("bep44.zig");
const profile_mod = @import("profile.zig");
const packdriver = @import("packdriver.zig");
const metainfo_mod = @import("metainfo.zig");

pub const Options = struct {
    root: []const u8,
    dht_port: u16 = 0,
    peer_port: u16 = 0,
    bootstrap: []const dht_mod.Addr = &.{},
    identity: *const bep44.Identity,
    seq_store: *profile_mod.SeqStore,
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
    /// Announced HEAD shas (40 hex chars) -> repo dir, both owned.
    announced: std.AutoHashMapUnmanaged([40]u8, []u8) = .empty,
    /// Simple FIFO pack cache; single-threaded accept loop owns it.
    cache: std.ArrayList(CacheEntry) = .empty,
    /// Shas that came from tag refs: their cached packs are pinned
    /// (not FIFO-evicted) so release magnets keep finding a seeder.
    tag_shas: std.AutoHashMapUnmanaged([40]u8, void) = .empty,
    /// Guards the shared maps (announced, tag_shas, cache) between the
    /// accept loop and the periodic re-announce/rescan thread.
    mu: Io.Mutex = .init,
    /// Periodic re-announce + rescan cadence (0 disables the thread).
    reannounce_ms: u64 = 900_000,
    reannounce_thread: ?std.Thread = null,
    root_key_hex: [40]u8 = undefined,
    running: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    started: bool = false,

    pub fn init(alloc: std.mem.Allocator, io: Io, opts: Options) !Daemon {
        const bind = net.IpAddress{ .ip4 = net.Ip4Address.unspecified(opts.dht_port) };
        var dht_node = try dht_mod.Dht.init(alloc, io, bind, .{});
        errdefer dht_node.deinit();
        const peer_addr = net.IpAddress{ .ip4 = net.Ip4Address.unspecified(opts.peer_port) };
        const server = try net.IpAddress.listen(&peer_addr, io, .{ .reuse_address = true });
        errdefer server.deinit(io);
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
        for (self.cache.items) |entry| self.alloc.free(entry.pack);
        self.cache.deinit(self.alloc);
        self.tag_shas.deinit(self.alloc);
        self.dht.deinit();
    }
};
/// In-memory pack cache entry (with the M6 metainfo once built).
const CacheEntry = struct {
    sha_hex: [40]u8,
    pack: []u8,
    meta: ?metainfo_mod.Metainfo = null,
};

pub const DaemonError = wire.ConnError || packdriver.DriverError || profile_mod.Error || error{ OutOfMemory, Io };

// ---------------------------------------------------------------------------
// Runtime (file-level functions over *Daemon)
// ---------------------------------------------------------------------------

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn hexDecode20(out: *[20]u8, hex: []const u8) error{BadHex}!void {
    if (hex.len != 40) return error.BadHex;
    for (0..20) |i| {
        const hi = hexDigit(hex[i * 2]) orelse return error.BadHex;
        const lo = hexDigit(hex[i * 2 + 1]) orelse return error.BadHex;
        out[i] = (hi << 4) | lo;
    }
}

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

fn encodeHex40(out: *[40]u8, raw: *const [20]u8) void {
    const digits = "0123456789abcdef";
    for (raw, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
}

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
            var sha20: [20]u8 = undefined;
            hexDecode20(&sha20, ref.sha_hex) catch continue;
            const own_peer = ownPeerPortOf(d);
            _ = d.dht.announcePeer(sha20, own_peer) catch 0;
            var hex40: [40]u8 = undefined;
            @memcpy(&hex40, ref.sha_hex);
            d.mu.lockUncancelable(d.io);
            defer d.mu.unlock(d.io);
            if (!d.announced.contains(hex40)) {
                const dir_copy = try d.alloc.dupe(u8, repo_dir);
                errdefer d.alloc.free(dir_copy);
                try d.announced.put(d.alloc, hex40, dir_copy);
                announced_n += 1;
            }
            // Tag-seeded packs must stay seedable past the FIFO:
            // release magnets are only honest if the release keeps
            // seeding.
            if (std.mem.startsWith(u8, ref.name, "refs/tags/")) {
                try d.tag_shas.put(d.alloc, hex40, {});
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
        encodeHex40(&d.root_key_hex, &result.root_key);
    }
    return announced_n;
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

/// The wire PackSource: looks in the cache, falls back to
/// `git pack-objects --stdout --revs`, then caches (FIFO, bounded).
/// Callers hold d.mu.
fn packSourceFor(ctx: *anyopaque, sha_hex: *const [40]u8) ?[]const u8 {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    _ = ensureCachedPack(d, sha_hex);
    for (d.cache.items) |entry| {
        if (std.mem.eql(u8, &entry.sha_hex, sha_hex)) return entry.pack;
    }
    return null;
}

/// LRU-ish: builds the pack for `sha_hex` and its metainfo, caches.
/// Callers hold d.mu.
fn ensureCachedPack(d: *Daemon, sha_hex: *const [40]u8) ?*CacheEntry {
    for (d.cache.items) |*entry| {
        if (std.mem.eql(u8, &entry.sha_hex, sha_hex)) return entry;
    }
    const dir = d.announced.get(sha_hex.*) orelse return null;
    const pack = packdriver.packFor(d.alloc, d.io, dir, sha_hex) catch return null;
    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "gt-{s}.pack", .{sha_hex[0..12]}) catch "pack";
    const meta = metainfo_mod.build(d.alloc, name, pack, metainfo_mod.default_piece_len) catch null;
    if (d.cache.items.len >= 8) {
        // Evict the oldest unpinned entry. Pinned (tag-seeded) packs
        // stay; the pinned set is bounded by the repo's tag count.
        var victim: ?usize = null;
        for (d.cache.items, 0..) |*entry, i| {
            if (!d.tag_shas.contains(entry.sha_hex)) {
                victim = i;
                break;
            }
        }
        if (victim) |vi| {
            var oldest = d.cache.orderedRemove(vi);
            d.alloc.free(oldest.pack);
            if (oldest.meta) |*m| m.free(d.alloc);
        }
        // All slots pinned: keep appending anyway. The cache then
        // holds every tag pack plus the FIFO tail; documented.
    }
    d.cache.append(d.alloc, .{ .sha_hex = sha_hex.*, .pack = pack }) catch return null;
    const new_entry = &d.cache.items[d.cache.items.len - 1];
    new_entry.meta = meta;
    // The pack torrent is a real torrent: announce it so plain DHT
    // consumers (magnet clones, eventually third-party clients) can
    // find the seeder by its infohash.
    if (meta) |*m| {
        const own_peer = ownPeerPortOf(d);
        _ = d.dht.announcePeer(m.infohash, own_peer) catch 0;
    }
    return new_entry;
}

/// The M6 torrent source: matches a pack-torrent connection's
/// rendezvous infohash against the cached metainfo entries.
pub fn torrentPackFor(d: *Daemon, infohash: *const [20]u8) ?wire.TorrentPack {
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    for (d.cache.items) |*entry| {
        const m = entry.meta orelse continue;
        if (std.mem.eql(u8, &m.infohash, infohash)) {
            return .{ .bytes = entry.pack, .info_bencoded = m.info_bencoded, .publisher_hex = d.root_key_hex };
        }
    }
    return null;
}

fn torrentSourceForInfohash(ctx: *anyopaque, infohash: *const [20]u8) ?wire.TorrentPack {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    return torrentPackFor(d, infohash);
}

/// sendTorrent for `sha_hex`: builds/caches the pack + metainfo.
fn torrentForSha(ctx: *anyopaque, sha_hex: *const [40]u8) ?wire.TorrentHandle {
    const d: *Daemon = @ptrCast(@alignCast(ctx));
    d.mu.lockUncancelable(d.io);
    defer d.mu.unlock(d.io);
    const entry_ptr = ensureCachedPack(d, sha_hex) orelse return null;
    const m = entry_ptr.meta orelse return null;
    var ih_hex: [40]u8 = undefined;
    encodeHex40(&ih_hex, &m.infohash);
    return .{ .infohash_hex = ih_hex, .info_bencoded = m.info_bencoded, .bytes = entry_ptr.pack };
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

/// Accept loop; call on a dedicated thread (or inline for tests).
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
        // Handshake first: the rendezvous infohash tells us which
        // pack is requested, and its metadata size must already be in
        // the BEP 10 handshake for magnet-only clients (BEP 9).
        var conn = wire.Conn.acceptBeginInto(d.alloc, d.io, .{}, stream) catch {
            stream.close(d.io);
            continue;
        };
        const tp = torrentPackFor(d, &conn.rendezvous_infohash);
        if (tp != null) {
            conn.metadata_size = tp.?.info_bencoded.len;
            conn.publisher_hex = tp.?.publisher_hex;
        }
        conn.exchangeExtensions() catch {
            conn.close();
            continue;
        };
        if (tp != null) {
            wire.serveTorrentConn(&conn, .{ .ctx = d, .packForInfohash = torrentSourceForInfohash }) catch {};
        } else {
            serveConnIgnoring(&conn, d);
        }
        conn.close();
    }
}

fn serveConnIgnoring(conn: *wire.Conn, d: *Daemon) void {
    _ = wire.serveConn(conn, .{
        .ctx = d,
        .packFor = packSourceFor,
        .torrentFor = torrentForSha,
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
}

fn selfIp(d: *Daemon) dht_mod.Addr {
    return switch (d.server.socket.address) {
        .ip4 => |a| .{ .ip = a.bytes, .port = a.port },
        .ip6 => .{ .ip = .{ 0, 0, 0, 0 }, .port = ownPeerPortOf(d) },
    };
}
