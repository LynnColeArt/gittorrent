//! git-remote-gittorrent — the git remote-helper (upstream
//! `git-remote-gittorrent`, see docs/STUDY.md section 3 fetch side).
//!
//! git drives us on stdin/stdout with the v1 helper dialect:
//!   `capabilities`   -> `fetch\n\n` (the only capability we advertise)
//!   `list`           -> `<sha> <refname>` per line, then an empty line
//!   `fetch <sha> <ref>` at least once, then an empty line
//! Objects reach git by running `git index-pack` over the received
//! packfile inside the repo's object store — as upstream did via
//! `git index-pack --stdin`; refs are updated by git itself from the
//! `list` output.
//!
//! URL forms (upstream-compatible):
//!   gittorrent://<hex40>/<repo> — the hex40 is the BEP 44 profile root
//!   key; the profile is fetched, verified, and the repo's refs listed.
//!   gittorrent://<host>/<path>  — resolve with a real `git ls-remote
//!   git://<host>/<path>` (CDN mode; the download is still decentralized).
//!
//! `GT_BOOTSTRAP` (comma-separated ip:port) joins us to the swarm.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const dht_mod = @import("dht.zig");
const wire = @import("wire.zig");
const bencode = @import("bencode.zig");
const profile_mod = @import("profile.zig");
const hex = @import("hex.zig");
const packdriver = @import("packdriver.zig");

const FsError = std.Io.Dir.CreateDirPathError || std.Io.Dir.OpenError || std.Io.File.OpenError || std.Io.File.Writer.Error;

const hex_len = 40;

pub const HelperError = dht_mod.RpcError || packdriver.DriverError || error{
    BadUrl,
    BadBootstrap,
    UnknownRepo,
    NoPeers,
    OutOfMemory,
    Io,
};

/// Parses "a.b.c.d:port,..." into addresses.
pub fn parseBootstrap(alloc: std.mem.Allocator, raw: []const u8) HelperError![]dht_mod.Addr {
    var addrs: std.ArrayList(dht_mod.Addr) = .empty;
    errdefer addrs.deinit(alloc);
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) continue;
        const colon = std.mem.lastIndexOfScalar(u8, part, ':') orelse return error.BadBootstrap;
        const port = std.fmt.parseInt(u16, part[colon + 1 ..], 10) catch return error.BadBootstrap;
        const ip4 = net.Ip4Address.parse(part[0..colon], port) catch return error.BadBootstrap;
        try addrs.append(alloc, .{ .ip = ip4.bytes, .port = ip4.port });
    }
    if (addrs.items.len == 0) return error.BadBootstrap;
    return addrs.toOwnedSlice(alloc);
}

const UrlKind = union(enum) {
    /// BEP 44 profile: root item key hex -> repo.
    profile: struct { root_hex: [hex_len]u8, repo: []const u8 },
    /// Plain git:// passthrough for ref discovery.
    git: []const u8,
};

pub fn parseUrl(rest: []const u8) HelperError!UrlKind {
    // git passes the full URL; strip the scheme when present.
    var after_scheme = rest;
    if (std.mem.startsWith(u8, rest, "gittorrent://")) {
        after_scheme = rest["gittorrent://".len..];
    }
    // <40-hex>/<repo> selects the profile form.
    if (after_scheme.len > hex_len and after_scheme[hex_len] == '/') blk: {
        var root_hex: [hex_len]u8 = undefined;
        @memcpy(&root_hex, after_scheme[0..hex_len]);
        for (root_hex) |c| {
            switch (c) {
                '0'...'9', 'a'...'f' => {},
                else => break :blk,
            }
        }
        return .{ .profile = .{ .root_hex = root_hex, .repo = after_scheme[hex_len + 1 ..] } };
    }
    // Otherwise: git:// passthrough of the remainder.
    return .{ .git = after_scheme };
}
// ---------------------------------------------------------------------------
// DHT fetch plumbing
// ---------------------------------------------------------------------------

/// Resolves the refs of one repo from the profile at `root_hex`.
/// Everything returned aliases `arena`. `error.UnknownRepo` when the
/// profile does not list it.
pub fn resolveProfileRepo(
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    root_hex: *const [hex_len]u8,
    repo: []const u8,
) HelperError![]const bencode.KV {
    var key: [20]u8 = undefined;
    hex.decodeBytes20(&key, root_hex) catch return error.BadUrl;
    const merged = profile_mod.fetchProfile(node, arena, &key, profile_mod.max_shard_pages) catch return error.Io;
    for (merged) |kv| {
        if (std.mem.eql(u8, kv.key, repo)) {
            const refs = kv.val;
            if (refs != .dict) return error.Io;
            return refs.dict;
        }
    }
    return error.UnknownRepo;
}

/// Fetches one commit's pack over the peer wire and lands it in the
/// repo's object store. cwd must be the repository (git guarantees
/// that for remote helpers).
/// Fetches one commit's pack over the peer wire and lands it in the
/// repo's object store. The pack streams into `git index-pack --stdin`,
/// which inherits GIT_DIR from git (helpers run with it set; during
/// `git clone` the helper's cwd is the caller's — irrelevant here).
fn fetchSha(
    alloc: std.mem.Allocator,
    io: Io,
    node: *dht_mod.Dht,
    sha_hex: []const u8,
) (HelperError || FsError)!void {
    if (sha_hex.len != hex_len) return error.BadUrl;
    var sha20: [20]u8 = undefined;
    hex.decodeBytes(&sha20, sha_hex) catch return error.BadUrl;

    // Discovery: get_peers under the commit hash. The fetch path only
    // needs a peer, not full iterative convergence: stop on values.
    const res = try node.getPeers(sha20, true);
    defer node.freeResult(res);
    if (res.peers.len == 0) return error.NoPeers;

    for (res.peers) |peer| {
        const dest_addr = dht_mod.Addr{ .ip = peer.addr.ip, .port = peer.addr.port };
        var conn = wire.Conn.dial(alloc, io, .{ .msg_timeout_ms = 3000 }, dest_addr, sha20) catch continue;
        defer conn.close();

        // The pack streams into `git index-pack --stdin` while pieces
        // verify (stage-2 fetcher: nothing pack-sized in helper memory,
        // and git starts indexing as bytes arrive). git sets GIT_DIR
        // for helpers (including during `git clone`, where the helper's
        // cwd is the caller's, not the destination), so the plain argv
        // form lands the pack in the right object store. git commits
        // the pack + .idx only on a clean stream end — a broken or
        // mismatched transfer leaves the repo untouched.
        var wbuf: [8192]u8 = undefined;
        const argv = [_][]const u8{ "git", "index-pack", "--stdin" };
        var ip = packdriver.indexPackStdinStart(io, &argv) catch {
            Io.File.writeStreamingAll(Io.File.stderr(), io, "gt-helper: index-pack failed to start\n") catch {};
            continue;
        };
        var w = ip.child.stdin.?.writer(io, &wbuf);
        const StdinSink = struct {
            w: *std.Io.Writer,

            fn bytes(ctx: *anyopaque, data: []const u8) error{SinkFailed}!void {
                const s: *@This() = @ptrCast(@alignCast(ctx));
                s.w.writeAll(data) catch return error.SinkFailed;
            }
        };
        var sink = StdinSink{ .w = &w.interface };
        _ = wire.requestPackInto(&conn, sha_hex[0..hex_len], .{ .ctx = &sink, .bytes = StdinSink.bytes }) catch |e| {
            // Remote-helper stderr is operator-visible (git passes it
            // through); a masked failure here cost a debugging session.
            var eb: [96]u8 = undefined;
            const line = std.fmt.bufPrint(&eb, "gt-helper: peer {d}.{d}.{d}.{d}:{d} failed: {any}\n", .{
                peer.addr.ip[0], peer.addr.ip[1], peer.addr.ip[2], peer.addr.ip[3], peer.addr.port, e,
            }) catch "gt-helper: peer failed\n";
            Io.File.writeStreamingAll(Io.File.stderr(), io, line) catch {};
            ip.abandon(io);
            continue;
        };
        ip.finish(io, &w.interface) catch {
            Io.File.writeStreamingAll(Io.File.stderr(), io, "gt-helper: index-pack rejected the transferred pack\n") catch {};
            continue;
        };
        return;
    }
    return error.NoPeers;
}

// ---------------------------------------------------------------------------
// Remote-helper main loop
// ---------------------------------------------------------------------------

/// Runs the helper protocol over our own stdio. `argv` is the url the
/// user cloned (the remote name is irrelevant here).
/// Runs the helper protocol over our own stdio. `argv` is the url the
/// user cloned (the remote name is irrelevant here).
pub fn runHelperMain(alloc: std.mem.Allocator, io: Io, url: []const u8, bootstrap_raw: []const u8) anyerror!void {
    const stdout = Io.File.stdout();
    const stdin = Io.File.stdin();

    const kind = try parseUrl(url);

    // DHT node for the fetch path (created on demand).
    var node: ?*dht_mod.Dht = null;
    defer if (node) |n| {
        n.stop();
        n.deinit();
        alloc.destroy(n);
    };

    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();

    var in_buf: [4096]u8 = undefined;
    var reader = stdin.reader(io, &in_buf);

    while (true) {
        const line = reader.interface.takeDelimiterInclusive('\n') catch |err| switch (err) {
            error.EndOfStream => return,
            else => return error.Io,
        };
        const trimmed = std.mem.trim(u8, line, " \r\n\t");
        if (trimmed.len == 0) {
            // git flush: with the v1 fetch dialect, we are done.
            try writeOut(stdout, io, "\n");
            return;
        }
        if (std.mem.eql(u8, trimmed, "capabilities")) {
            try writeOut(stdout, io, "fetch\n\n");
            continue;
        }
        if (std.mem.eql(u8, trimmed, "list")) {
            const refs = try listRefs(alloc, io, &arena_state, kind, bootstrap_raw, &node);
            for (refs) |kv| {
                const out_line = try std.fmt.allocPrint(arena_state.allocator(), "{s} {s}\n", .{ kv.val.str, kv.key });
                try writeOut(stdout, io, out_line);
            }
            try writeOut(stdout, io, "\n");
            continue;
        }
        if (std.mem.startsWith(u8, trimmed, "fetch ")) {
            const rest = trimmed["fetch ".len..];
            const space = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const sha = rest[0..space];
            try ensureNode(alloc, io, &node, bootstrap_raw);
            try fetchSha(alloc, io, node.?, sha);
            try writeOut(stdout, io, "\n");
            continue;
        }
        // Unknown commands (option, push, ...) are ignored; git does not
        // depend on acks for them in this dialect.
    }
}

fn writeOut(file: Io.File, io: Io, data: []const u8) HelperError!void {
    std.Io.File.writeStreamingAll(file, io, data) catch return error.Io;
}

/// `list`: resolves refs for the URL kind.
fn listRefs(
    alloc: std.mem.Allocator,
    io: Io,
    arena_state: *std.heap.ArenaAllocator,
    kind: UrlKind,
    bootstrap_raw: []const u8,
    node: *?*dht_mod.Dht,
) anyerror![]const bencode.KV {
    switch (kind) {
        .profile => |p| {
            try ensureNode(alloc, io, node, bootstrap_raw);
            const bootstrap = try parseBootstrap(alloc, bootstrap_raw);
            defer alloc.free(bootstrap);
            const resolved = try resolveProfileRepo(node.*.?, arena_state.allocator(), &p.root_hex, p.repo);
            return resolved;
        },
        .git => |rest| {
            var argv_buf: [512]u8 = undefined;
            const git_url = std.fmt.bufPrint(&argv_buf, "git://{s}", .{rest}) catch return error.BadUrl;
            const refs = try packdriver.lsRemote(alloc, io, ".", git_url);
            defer {
                for (refs) |r| {
                    alloc.free(r.name);
                    alloc.free(r.sha_hex);
                }
                alloc.free(refs);
            }
            var out: std.ArrayList(bencode.KV) = .empty;
            for (refs) |r| {
                try out.append(arena_state.allocator(), .{
                    .key = try arena_state.allocator().dupe(u8, r.name),
                    .val = .{ .str = try arena_state.allocator().dupe(u8, r.sha_hex) },
                });
            }
            return out.toOwnedSlice(arena_state.allocator());
        },
    }
}

pub fn ensureNode(alloc: std.mem.Allocator, io: Io, slot: *?*dht_mod.Dht, bootstrap_raw: []const u8) !void {
    if (slot.* != null) return;
    const bootstrap = try parseBootstrap(alloc, bootstrap_raw);
    defer alloc.free(bootstrap);
    const n = try alloc.create(dht_mod.Dht);
    errdefer alloc.destroy(n);
    n.* = try dht_mod.Dht.init(alloc, io, net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, .{
        .rpc_timeout_ms = 2000,
        .recv_drain_ms = 100,
        .rpc_poll_ms = 4,
    });
    try n.start();
    if (bootstrap.len > 0) {
        _ = try n.bootstrap(bootstrap);
    }
    slot.* = n;
}
