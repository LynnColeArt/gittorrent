//! Magnet-URI distribution for GitTorrent repositories.
//!
//! Every packfile this project serves is already a real content-
//! addressed torrent (metainfo built from the pack bytes, BEP 3 piece
//! transfer over the shared DHT), so a magnet form falls out almost
//! for free. Two distribution shapes share that machinery:
//!
//!   * Release magnets are immutable by construction: the torrent is
//!     the pack of a tagged commit, content-addressed, printed once.
//!   * Latest magnets are the content-addressed pointer to HEAD *at
//!     print time*. The stable resolver for "latest" is NOT a magnet
//!     URL -- a torrent infohash is content-derived, so any payload
//!     change changes the link -- it is the publisher's signed BEP 44
//!     profile (`gittorrent://<user-key>/<repo>` already does this).
//!     Print a new latest magnet after every push; that is the honest
//!     shape of a mutable torrent link.
//!
//! Provenance rides in `x.gt.u=<40-hex user key>`: `gt magnet-clone`
//! fetches the signed profile over the DHT and confirms the repo and
//! commit belong to that publisher before transferring. Without
//! `x.gt.u` the download is still integrity-checked (pieces ->
//! infohash -> pack -> git), but the publisher is unverifiable --
//! anonymous mirrors are a feature, and stated as one.
//!
//! v1 scope: consumers are this stack (`gt magnet-clone`); discovery is
//! DHT-only with `x.pe` hints as fallback. Plain third-party BitTorrent
//! clients additionally need a ut_metadata server and bitfield
//! conformance on our seeder -- tracked in docs/MAGNETS.md as
//! follow-up work, not silently claimed here.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;

const bencode = @import("bencode.zig");
const dht_mod = @import("dht.zig");
const wire = @import("wire.zig");
const packdriver = @import("packdriver.zig");
const helper = @import("helper.zig");

const hex_len: usize = 40; // sha1 hex form
const id_len: usize = 20;

pub const MagnetError = error{
    BadMagnet,
    UnknownPublisher,
    PublisherMismatch,
    NoPeers,
    NoValue,
    NotATorrent,
    BadBootstrap,
    GitFailed,
} || dht_mod.RpcError || wire.ConnError || packdriver.DriverError || error{Io, OutOfMemory};

// ---------------------------------------------------------------------------
// URI codec
// ---------------------------------------------------------------------------

/// Builds a magnet URI for a pack torrent. `refname` is the full ref
/// (`refs/heads/main`, `refs/tags/v1.0`); `user_key_hex` is the
/// publisher (null = unverified mirror). The caller owns the result;
/// it is allocated from `arena`.
pub fn build(
    arena: std.mem.Allocator,
    infohash_hex: *const [hex_len]u8,
    opts: struct {
        repo: []const u8,
        refname: []const u8,
        head_hex: ?*const [hex_len]u8,
        user_key_hex: ?*const [hex_len]u8,
        display: ?[]const u8 = null,
    },
) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, "magnet:?xt=urn:btih:");
    try out.appendSlice(arena, infohash_hex);
    try out.appendSlice(arena, "&dn=");
    try appendEncoded(arena, &out, opts.display orelse opts.repo);
    if (opts.user_key_hex) |u| {
        try out.appendSlice(arena, "&x.gt.u=");
        try out.appendSlice(arena, u);
    }
    try out.appendSlice(arena, "&x.gt.r=");
    try appendEncoded(arena, &out, opts.repo);
    if (opts.head_hex) |h| {
        try out.appendSlice(arena, "&x.gt.h=");
        try out.appendSlice(arena, h);
    }
    try out.appendSlice(arena, "&x.gt.b=");
    try appendEncoded(arena, &out, opts.refname);
    return out.items;
}

pub const Params = struct {
    infohash_hex: [hex_len]u8,
    publisher_hex: ?[hex_len]u8 = null,
    repo: ?[]const u8 = null,
    head_hex: ?[hex_len]u8 = null,
    refname: ?[]const u8 = null,
    /// Direct peer hints (`x.pe=<host>:port`). DHT peers win; these are
    /// fallbacks.
    peer_hints: []const []const u8 = &.{},
};

/// Parses `magnet:?xt=urn:btih:<hex>[&...]`. Recognizes `x.gt.u/r/h/b`
/// and `x.pe` hints; unknown keys are ignored (magnet extension rules).
/// Returned strings are arena-backed.
pub fn parse(arena: std.mem.Allocator, uri: []const u8) MagnetError!Params {
    const prefix = "magnet:?xt=urn:btih:";
    if (uri.len < prefix.len or !std.ascii.eqlIgnoreCase(uri[0..prefix.len], prefix)) {
        return error.BadMagnet;
    }
    const rest = uri[prefix.len..];
    const xt_end = std.mem.indexOfScalar(u8, rest, '&') orelse rest.len;
    const xt_value = rest[0..xt_end];
    if (xt_value.len != hex_len) return error.BadMagnet;

    var params = Params{ .infohash_hex = undefined };
    // infohash_hex carries hex CHARACTERS (same as build's input), not
    // raw digest bytes; DHT consumers hex-decode locally.
    for (xt_value, 0..) |c, i| {
        _ = hexDigit(c) orelse return error.BadMagnet;
        params.infohash_hex[i] = c;
    }

    const tail: []const u8 = if (xt_end == rest.len) "" else rest[xt_end + 1 ..];
    var hints: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, tail, '&');
    while (it.next()) |kv| {
        if (kv.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        const key = kv[0..eq];
        const value = kv[eq + 1 ..];
        if (key.len == 0) continue;
        if (std.mem.eql(u8, key, "x.gt.u")) {
            if (value.len != hex_len) return error.BadMagnet;
            var u: [hex_len]u8 = undefined;
            for (value, 0..) |c, i| {
                _ = hexDigit(c) orelse return error.BadMagnet;
                u[i] = c;
            }
            params.publisher_hex = u;
        } else if (std.mem.eql(u8, key, "x.gt.r")) {
            params.repo = try percentDecode(arena, value);
        } else if (std.mem.eql(u8, key, "x.gt.h")) {
            if (value.len != hex_len) return error.BadMagnet;
            var h: [hex_len]u8 = undefined;
            for (value, 0..) |c, i| {
                _ = hexDigit(c) orelse return error.BadMagnet;
                h[i] = c;
            }
            params.head_hex = h;
        } else if (std.mem.eql(u8, key, "x.gt.b")) {
            params.refname = try percentDecode(arena, value);
        } else if (std.mem.eql(u8, key, "x.pe")) {
            try hints.append(arena, try arena.dupe(u8, value));
        }
        // Everything else is ignored, as magnet extensions allow.
    }
    params.peer_hints = hints.items;
    return params;
}

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

fn encodeHex40(out: *[hex_len]u8, bytes: *const [id_len]u8) void {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
}

fn appendEncoded(arena: std.mem.Allocator, out: *std.ArrayList(u8), raw: []const u8) error{OutOfMemory}!void {
    for (raw) |c| {
        const unreserved = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '-' or c == '.' or c == '_' or c == '~';
        if (unreserved) {
            try out.append(arena, c);
        } else {
            var buf: [3]u8 = undefined;
            _ = std.fmt.bufPrint(&buf, "%{X:0>2}", .{c}) catch return error.OutOfMemory;
            try out.appendSlice(arena, &buf);
        }
    }
}

fn percentDecode(arena: std.mem.Allocator, raw: []const u8) MagnetError![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '%' and i + 2 < raw.len) {
            const hi = hexDigit(raw[i + 1]) orelse return error.BadMagnet;
            const lo = hexDigit(raw[i + 2]) orelse return error.BadMagnet;
            try out.append(arena, hi * 16 + lo);
            i += 3;
        } else {
            try out.append(arena, raw[i]);
            i += 1;
        }
    }
    return out.items;
}

// ---------------------------------------------------------------------------
// Publishing: resolve a profile entry into a printable magnet
// ---------------------------------------------------------------------------

pub const PublishResult = struct {
    /// Arena-owned; print and hand out.
    magnet: []const u8,
    infohash_hex: [hex_len]u8,
    head_hex: [hex_len]u8,
    refname: []const u8, // arena-owned
};

/// Resolves `<user-key>/<repo>` through the DHT profile, negotiates the
/// pack torrent from a live seeder -- which forces the seeder to build,
/// cache, and announce that pack -- and returns a printable magnet.
/// `want_ref` matches a full refname; null prefers HEAD, then a branch,
/// then a tag.
pub fn publish(
    alloc: std.mem.Allocator,
    io: Io,
    arena: std.mem.Allocator,
    user_key_hex: *const [hex_len]u8,
    repo: []const u8,
    want_ref: ?[]const u8,
    bootstrap_raw: []const u8,
) MagnetError!PublishResult {
    var slot: ?*dht_mod.Dht = null;
    defer if (slot) |n| {
        n.stop();
        n.deinit();
        alloc.destroy(n);
    };
    try helper.ensureNode(alloc, io, &slot, bootstrap_raw);
    const node = slot.?;

    const refs = try helper.resolveProfileRepo(node, arena, user_key_hex, repo);
    const chosen = pickRef(refs, want_ref) orelse return error.NoValue;
    const refname = chosen.key;
    if (chosen.val != .str or chosen.val.str.len != hex_len) return error.NoValue;
    var head_hex: [hex_len]u8 = undefined;
    @memcpy(&head_hex, chosen.val.str);

    var sha20: [id_len]u8 = undefined;
    var sha_hex: [hex_len]u8 = undefined;
    @memcpy(&sha_hex, &head_hex);
    for (head_hex, 0..) |c, i| {
        sha20[i] = hexDigit(c) orelse return error.NoValue;
    }

    // Ask the seeder for the pack torrent's infohash. This also makes
    // the daemon build, cache, and announce the pack, so the printed
    // magnet has something live behind it.
    const res = try node.getPeers(sha20, true);
    defer node.freeResult(res);

    var pack_ih: ?[id_len]u8 = null;
    for (res.peers) |peer| {
        const dest = dht_mod.Addr{ .ip = peer.addr.ip, .port = peer.addr.port };
        var conn = wire.Conn.dial(alloc, io, .{ .msg_timeout_ms = 3_000 }, dest, sha20) catch continue;
        defer conn.close();
        pack_ih = wire.requestPackTorrent(&conn, &sha_hex) catch |e| {
            if (e == error.NotATorrent) return error.NotATorrent;
            continue;
        };
        break;
    }
    const ih = pack_ih orelse return error.NoPeers;

    var ih_hex: [hex_len]u8 = undefined;
    encodeHex40(&ih_hex, &ih);

    const display = try std.fmt.allocPrint(arena, "{s}@{s}", .{ repo, head_hex[0..7] });
    const magnet = try build(arena, &ih_hex, .{
        .repo = repo,
        .refname = refname,
        .head_hex = &head_hex,
        .user_key_hex = user_key_hex,
        .display = display,
    });
    return .{ .magnet = magnet, .infohash_hex = ih_hex, .head_hex = head_hex, .refname = refname };
}

/// Picks one ref from a profile entry's refs dict.
fn pickRef(refs: []const bencode.KV, want_ref: ?[]const u8) ?bencode.KV {
    if (want_ref) |want| {
        for (refs) |kv| {
            if (std.mem.eql(u8, kv.key, want)) return kv;
        }
        return null;
    }
    for (refs) |kv| {
        if (std.mem.eql(u8, kv.key, "HEAD")) return kv;
    }
    for (refs) |kv| {
        if (std.mem.startsWith(u8, kv.key, "refs/heads/")) return kv;
    }
    for (refs) |kv| {
        if (std.mem.startsWith(u8, kv.key, "refs/tags/")) return kv;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Cloning: magnet -> pack torrent -> git repository
// ---------------------------------------------------------------------------

pub const CloneOutcome = struct {
    /// True when x.gt.u was present and the signed profile confirmed
    /// repo + commit. Without x.gt.u this stays false (unverified
    /// publisher; bytes are still git-integrity-checked).
    publisher_verified: bool,
    head_hex: ?[hex_len]u8,
    refname: ?[]const u8,
};

/// Fetches a pack torrent by magnet and lands it as a git repository
/// at `target_dir` (which must not exist). Integrity chain: piece
/// sha1s vs metainfo, pack accepted by `git index-pack`, the announced
/// commit resolves, and -- when the magnet carries `x.gt.u` -- the
/// signed profile cross-check.
pub fn cloneFromMagnet(
    alloc: std.mem.Allocator,
    io: Io,
    arena: std.mem.Allocator,
    uri: []const u8,
    target_dir: []const u8,
    bootstrap_raw: []const u8,
) MagnetError!CloneOutcome {
    const params = try parse(arena, uri);

    var slot: ?*dht_mod.Dht = null;
    defer if (slot) |n| {
        n.stop();
        n.deinit();
        alloc.destroy(n);
    };
    try helper.ensureNode(alloc, io, &slot, bootstrap_raw);
    const node = slot.?;

    // Publisher cross-check before any transfer when we have a key.
    var verified = false;
    if (params.publisher_hex != null and params.repo != null) {
        const u_hex = params.publisher_hex.?;
        const refs = helper.resolveProfileRepo(node, arena, &u_hex, params.repo.?) catch {
            return error.UnknownPublisher;
        };
        var present = false;
        if (params.head_hex) |head| {
            for (refs) |kv| {
                if (kv.val != .str or kv.val.str.len != hex_len) continue;
                if (std.mem.eql(u8, kv.val.str, &head)) {
                    present = true;
                    break;
                }
            }
        } else {
            present = true; // no head claim; repo presence is the check
        }
        if (!present) return error.PublisherMismatch;
        verified = true;
    }

    const pack = try fetchPack(alloc, io, node, arena, params);

    // Git plumbing: fresh repository, index the pack, place the refs.
    {
        const fs = Io.Dir.cwd();
        try fs.createDirPath(io, target_dir);
    }
    try runPlainGit(alloc, io, &.{ "init", "-q", target_dir });
    const pack_rel = try std.fmt.allocPrint(arena, "{s}/.git/objects/pack", .{target_dir});
    {
        const fs = Io.Dir.cwd();
        try fs.createDirPath(io, pack_rel);
        const pack_path = try std.fmt.allocPrint(arena, "{s}/gt-magnet.pack", .{pack_rel});
        const f = try fs.createFile(io, pack_path, .{ .truncate = true });
        defer f.close(io);
        try std.Io.File.writeStreamingAll(f, io, pack);
    }
    alloc.free(pack);
    const pack_path = try std.fmt.allocPrint(arena, "{s}/.git/objects/pack/gt-magnet.pack", .{target_dir});
    try runGit(alloc, io, target_dir, &.{ "index-pack", pack_path });

    var head_out: ?[hex_len]u8 = null;
    if (params.head_hex) |head| {
        const refname = params.refname orelse "refs/heads/main";
        var rev_buf: [64]u8 = undefined;
        const rev = std.fmt.bufPrint(&rev_buf, "{s}^{{commit}}", .{&head}) catch return error.BadMagnet;
        if (std.mem.startsWith(u8, refname, "refs/heads/")) {
            try runGit(alloc, io, target_dir, &.{ "update-ref", refname, &head });
            try runGit(alloc, io, target_dir, &.{ "symbolic-ref", "HEAD", refname });
            try runGit(alloc, io, target_dir, &.{ "checkout", "-q", "-f" });
        } else {
            try runGit(alloc, io, target_dir, &.{ "update-ref", refname, &head });
            try runGit(alloc, io, target_dir, &.{ "checkout", "-q", "--detach", &head });
        }
        // Integrity gate: the announced commit must actually resolve.
        try runGit(alloc, io, target_dir, &.{ "rev-parse", "-q", "--verify", rev });
        head_out = head;
    }

    return .{
        .publisher_verified = verified,
        .head_hex = head_out,
        .refname = params.refname,
    };
}

/// DHT discovery first (the seeder announces its pack torrents),
/// `x.pe` hints as fallback. Transfer via the standard piece engine.
fn fetchPack(
    alloc: std.mem.Allocator,
    io: Io,
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    params: Params,
) MagnetError![]u8 {
    var ih20: [id_len]u8 = undefined;
    for (params.infohash_hex, 0..) |c, i| {
        ih20[i] = hexDigit(c) orelse return error.BadMagnet;
    }

    var addrs: std.ArrayList(dht_mod.Addr) = .empty;
    defer addrs.deinit(arena);

    const res = try node.getPeers(ih20, true);
    defer node.freeResult(res);
    for (res.peers) |peer| {
        try addrs.append(arena, .{ .ip = peer.addr.ip, .port = peer.addr.port });
    }
    // x.pe hints as fallback when the DHT came up empty for us.
    if (addrs.items.len == 0) {
        for (params.peer_hints) |hint| {
            const colon = std.mem.lastIndexOfScalar(u8, hint, ':') orelse continue;
            const port = std.fmt.parseInt(u16, hint[colon + 1 ..], 10) catch continue;
            const ip4 = net.Ip4Address.parse(hint[0..colon], port) catch continue;
            try addrs.append(arena, .{ .ip = ip4.bytes, .port = ip4.port });
        }
    }
    if (addrs.items.len == 0) return error.NoPeers;

    for (addrs.items) |addr| {
        const pack = wire.torrentDownload(alloc, io, addr, &ih20, 5_000) catch continue;
        return pack;
    }
    return error.NoPeers;
}

/// Runs git against the freshly built repository. `--git-dir`/`--work-
/// tree` are explicit so no cwd fiddling is needed.
fn runGit(alloc: std.mem.Allocator, io: Io, target_dir: []const u8, argv: []const []const u8) MagnetError!void {
    var full: std.ArrayList([]const u8) = .empty;
    defer full.deinit(alloc);
    const git_dir = try std.fmt.allocPrint(alloc, "{s}/.git", .{target_dir});
    defer alloc.free(git_dir);
    try full.append(alloc, "git");
    try full.append(alloc, "--git-dir");
    try full.append(alloc, git_dir);
    try full.append(alloc, "--work-tree");
    try full.append(alloc, target_dir);
    for (argv) |a| try full.append(alloc, a);
    const res = try std.process.run(alloc, io, .{ .argv = full.items });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    switch (res.term) {
        .exited => |code| if (code != 0) return error.GitFailed,
        else => return error.GitFailed,
    }
}

/// Like runGit, but without repository context (used for `git init`).
fn runPlainGit(alloc: std.mem.Allocator, io: Io, argv: []const []const u8) MagnetError!void {
    const res = try std.process.run(alloc, io, .{ .argv = argv });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    switch (res.term) {
        .exited => |code| if (code != 0) return error.GitFailed,
        else => return error.GitFailed,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "magnet build + parse roundtrip" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ih_str = "0123456789abcdef0123456789abcdef01234567";
    const key_str = "0987654321fedcba0987654321fedcba09876543";
    const head_str = "abcdef0123456789abcdef0123456789abcdef01";

    // build() carries the hex characters as a byte array.
    var ih: [hex_len]u8 = ih_str[0..hex_len].*;
    var key: [hex_len]u8 = key_str[0..hex_len].*;
    var head: [hex_len]u8 = head_str[0..hex_len].*;

    const magnet = try build(arena, &ih, .{
        .repo = "my/repo name",
        .refname = "refs/tags/v1.0",
        .head_hex = &head,
        .user_key_hex = &key,
    });
    const params = try parse(arena, magnet);
    try testing.expectEqualStrings(ih_str, params.infohash_hex[0..]);
    try testing.expect(params.publisher_hex != null);
    try testing.expectEqualStrings(key_str, params.publisher_hex.?[0..]);
    try testing.expectEqualStrings("my/repo name", params.repo.?);
    try testing.expectEqualStrings(head_str, params.head_hex.?[0..]);
    try testing.expectEqualStrings("refs/tags/v1.0", params.refname.?);
}

test "magnet parse ignores unknown keys and collects x.pe hints" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567" ++
        "&dn=somewhere%20else&tr=udp%3A%2F%2Ftracker.example%3A1337" ++
        "&x.pe=192.0.2.10:30001&x.pe=192.0.2.11:30002";
    const params = try parse(arena, uri);
    try testing.expectEqual(@as(usize, 2), params.peer_hints.len);
    try testing.expectEqualStrings("192.0.2.10:30001", params.peer_hints[0]);
    try testing.expect(params.repo == null);
}

test "magnet parse rejects wrong scheme and short infohash" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectError(error.BadMagnet, parse(arena, "http://example.org/magnet"));
    try testing.expectError(error.BadMagnet, parse(arena, "magnet:?xt=urn:btih:abcd"));
}

test "pickRef prefers HEAD then branch then tag" {
    const refs = [_]bencode.KV{
        .{ .key = "refs/tags/v1.0", .val = .{ .str = "bbbb" } },
        .{ .key = "refs/heads/main", .val = .{ .str = "aaaa" } },
        .{ .key = "HEAD", .val = .{ .str = "aaaa" } },
        .{ .key = "refs/tags/v2.0", .val = .{ .str = "cccc" } },
    };
    const head = pickRef(&refs, null).?;
    try testing.expectEqualStrings("HEAD", head.key);
    const tag = pickRef(&refs, "refs/tags/v2.0").?;
    try testing.expectEqualStrings("cccc", tag.val.str);
}
