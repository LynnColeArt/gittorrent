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
const oid = @import("git_oid.zig");
const hex = @import("hex.zig");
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
        head_hex: ?[]const u8,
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
    head_hex: ?[]const u8 = null,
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
        if (!hex.isHexChar(c)) return error.BadMagnet;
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
                if (!hex.isHexChar(c)) return error.BadMagnet;
                u[i] = c;
            }
            params.publisher_hex = u;
        } else if (std.mem.eql(u8, key, "x.gt.r")) {
            params.repo = try percentDecode(arena, value);
        } else if (std.mem.eql(u8, key, "x.gt.h")) {
            if (params.head_hex != null) return error.BadMagnet;
            _ = oid.format(value) catch return error.BadMagnet;
            params.head_hex = try std.ascii.allocLowerString(arena, value);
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

/// 40 hex characters -> 20 bytes. False on a non-hex character.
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
            const hi = hex.charValue(raw[i + 1]) orelse return error.BadMagnet;
            const lo = hex.charValue(raw[i + 2]) orelse return error.BadMagnet;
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
    head_hex: []const u8,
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
    // ensureNode's inferred error set includes DHT-init specifics
    // (address in use, thread quota, bootstrap parse shape); the magnet
    // surface reports them as Io.
    helper.ensureNode(alloc, io, &slot, bootstrap_raw) catch return error.Io;
    const node = slot.?;

    // Key/repo failures from the profile walk surface as NoValue; the
    // caller cannot distinguish better from outside anyway.
    const refs = helper.resolveProfileRepo(node, arena, user_key_hex, repo) catch return error.NoValue;
    const chosen = pickRef(refs, want_ref) orelse return error.NoValue;
    if (chosen.val != .str) return error.NoValue;
    const id = oid.Id.parse(chosen.val.str) catch return error.NoValue;
    const head_hex = try arena.dupe(u8, id.text());
    // A magnet clone checks out a branch or a tag. "HEAD" alone cannot
    // be symbolic-ref'd (HEAD -> HEAD is a loop), so prefer a branch
    // that points at the same commit; HEAD falls through to a detached
    // checkout on the clone side.
    const refname: []const u8 = blk: {
        if (!std.mem.eql(u8, chosen.key, "HEAD")) break :blk chosen.key;
        for (refs) |kv| {
            if (kv.val != .str or kv.val.str.len != head_hex.len) continue;
            if (std.mem.eql(u8, kv.val.str, head_hex) and std.mem.startsWith(u8, kv.key, "refs/heads/")) {
                break :blk kv.key;
            }
        }
        break :blk chosen.key;
    };

    const sha20 = id.rendezvous();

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
        pack_ih = wire.requestPackTorrent(&conn, head_hex) catch |e| {
            if (e == error.NotATorrent) return error.NotATorrent;
            continue;
        };
        break;
    }
    const ih = pack_ih orelse return error.NoPeers;

    var ih_hex: [hex_len]u8 = undefined;
    hex.encodeBytes20(&ih_hex, &ih);

    const display = try std.fmt.allocPrint(arena, "{s}@{s}", .{ repo, head_hex[0..7] });
    const magnet = try build(arena, &ih_hex, .{
        .repo = repo,
        .refname = refname,
        .head_hex = head_hex,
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
    head_hex: ?[]const u8,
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
    // ensureNode's inferred error set includes DHT-init specifics
    // (address in use, thread quota, bootstrap parse shape); the magnet
    // surface reports them as Io.
    helper.ensureNode(alloc, io, &slot, bootstrap_raw) catch return error.Io;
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
                if (kv.val != .str or kv.val.str.len != head.len) continue;
                if (std.mem.eql(u8, kv.val.str, head)) {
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

    // Git plumbing: fresh repository, then the pack is fetched by the
    // multi-seeder spool path and fed into `git index-pack --stdin`.
    // The profile cross-check above runs FIRST, so a publisher
    // mismatch never downloads anything.
    {
        const fs = Io.Dir.cwd();
        fs.createDirPath(io, target_dir) catch return error.Io;
    }
    const algorithm = if (params.head_hex) |head| oid.format(head) catch return error.BadMagnet else .sha1;
    const format_arg = try std.fmt.allocPrint(arena, "--object-format={s}", .{@tagName(algorithm)});
    try runPlainGit(alloc, io, &.{ "init", "-q", format_arg, target_dir });
    try fetchPackMagnet(alloc, io, node, arena, params, target_dir);

    var head_out: ?[]const u8 = null;
    if (params.head_hex) |head| {
        const refname = params.refname orelse "refs/heads/main";
        var rev_buf: [80]u8 = undefined;
        const rev = std.fmt.bufPrint(&rev_buf, "{s}^{{commit}}", .{head}) catch return error.BadMagnet;
        if (std.mem.startsWith(u8, refname, "refs/heads/")) {
            // Branch: set the branch, point HEAD at it, materialize the
            // work tree.
            try runGit(alloc, io, target_dir, &.{ "update-ref", refname, head });
            try runGit(alloc, io, target_dir, &.{ "symbolic-ref", "HEAD", refname });
            try runGit(alloc, io, target_dir, &.{ "checkout", "-q", "-f" });
        } else if (std.mem.eql(u8, refname, "HEAD")) {
            // Unknown branch layout: detached checkout only. update-ref
            // on HEAD would loop the symbolic ref.
            try runGit(alloc, io, target_dir, &.{ "checkout", "-q", "--detach", head });
        } else {
            // Tag (or any non-branch ref): record it, detached checkout.
            try runGit(alloc, io, target_dir, &.{ "update-ref", refname, head });
            try runGit(alloc, io, target_dir, &.{ "checkout", "-q", "--detach", head });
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
/// `x.pe` hints as fallback. Verified pieces stream into `w` in pack
/// order (stage-2 fetcher feeds `git index-pack --stdin`; nothing
/// pack-sized in memory).
/// Fetches the pack torrent behind `params` into the target pack file
/// (persistent spool: multi-seeder piece retrieval with resume), then
/// feeds it into `git index-pack --stdin` via fetch.fetchPackToGit.
fn fetchPackMagnet(
    alloc: std.mem.Allocator,
    io: Io,
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    params: Params,
    target_dir: []const u8,
) MagnetError!void {
    var addrs: std.ArrayList(dht_mod.Addr) = .empty;
    defer addrs.deinit(arena);
    try gatherAddrs(node, arena, params, &addrs);
    if (addrs.items.len == 0) return error.NoPeers;

    var ih20: [id_len]u8 = undefined;
    hex.decodeBytes20(&ih20, &params.infohash_hex) catch return error.BadMagnet;

    const git_dir = try std.fmt.allocPrint(arena, "{s}/.git", .{target_dir});
    const part_path = try std.fmt.allocPrint(arena, "{s}/.git/objects/pack/gt-magnet.pack.part", .{target_dir});
    const index_argv = try arena.dupe([]const u8, &[_][]const u8{ "git", "--git-dir", git_dir, "index-pack", "--stdin" });
    const fetch_mod = @import("fetch.zig");
    fetch_mod.fetchPackToGit(
        alloc,
        io,
        addrs.items,
        &ih20,
        index_argv,
        part_path,
        fetch_mod.default_state_suffix,
        5_000,
    ) catch |e| return switch (e) {
        error.NoPeers => error.NoPeers,
        else => error.Io,
    };
}

/// Candidate seeders for one pack torrent: DHT discovery first (the
/// seeder announces its pack torrents), `x.pe` hints as fallback.
/// Deduplicated; capped only by the swarm.
fn gatherAddrs(
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    params: Params,
    out: *std.ArrayList(dht_mod.Addr),
) MagnetError!void {
    var ih20: [id_len]u8 = undefined;
    hex.decodeBytes20(&ih20, &params.infohash_hex) catch return error.BadMagnet;

    const res = try node.getPeers(ih20, true);
    defer node.freeResult(res);
    for (res.peers) |peer| {
        var dup = false;
        for (out.items) |a| {
            dup = std.mem.eql(u8, &a.ip, &peer.addr.ip) and a.port == peer.addr.port;
            if (dup) break;
        }
        if (!dup) try out.append(arena, .{ .ip = peer.addr.ip, .port = peer.addr.port });
    }
    // x.pe hints as fallback when the DHT came up empty for us.
    if (out.items.len == 0) {
        for (params.peer_hints) |hint| {
            const colon = std.mem.lastIndexOfScalar(u8, hint, ':') orelse continue;
            const port = std.fmt.parseInt(u16, hint[colon + 1 ..], 10) catch continue;
            const ip4 = net.Ip4Address.parse(hint[0..colon], port) catch continue;
            var dup = false;
            for (out.items) |a| {
                dup = std.mem.eql(u8, &a.ip, &ip4.bytes) and a.port == ip4.port;
                if (dup) break;
            }
            if (!dup) try out.append(arena, .{ .ip = ip4.bytes, .port = ip4.port });
        }
    }
}

/// Runs git against the freshly built repository. `--git-dir`/`--work-
/// tree` are explicit so no cwd fiddling is needed. Failing steps
/// forward git's stderr before mapping to GitFailed.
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
        .exited => |code| if (code != 0) {
            if (res.stderr.len > 0) {
                std.Io.File.writeStreamingAll(Io.File.stderr(), io, res.stderr) catch {};
            }
            return error.GitFailed;
        },
        else => return error.GitFailed,
    }
}

/// Like runGit, but without repository context (used for `git init`).
fn runPlainGit(alloc: std.mem.Allocator, io: Io, argv: []const []const u8) MagnetError!void {
    var full: std.ArrayList([]const u8) = .empty;
    defer full.deinit(alloc);
    try full.append(alloc, "git");
    for (argv) |a| try full.append(alloc, a);
    const res = try std.process.run(alloc, io, .{ .argv = full.items });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    switch (res.term) {
        .exited => |code| if (code != 0) {
            if (res.stderr.len > 0) {
                std.Io.File.writeStreamingAll(Io.File.stderr(), io, res.stderr) catch {};
            }
            return error.GitFailed;
        },
        else => return error.GitFailed,
    }
}
