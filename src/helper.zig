//! git-remote-gittorrent — the git remote-helper (upstream
//! `git-remote-gittorrent`, see docs/STUDY.md section 3 fetch side).
//!
//! git drives us on stdin/stdout with the v1 helper dialect:
//!   `capabilities`   -> `fetch\n\n` (the only capability we advertise)
//!   `list`           -> `<sha> <refname>` per line, then an empty line
//!   `fetch <sha> <ref>` at least once, then an empty line: the helper
//!                      serves every fetch line in the batch and answers
//!                      ONCE, after the batch's empty line — a multi-ref
//!                      (Hubnot, `--atomic`) batch is one transaction
//!                      to git, so per-line acks would have git run its
//!                      connectivity check mid-batch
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
const publish_mod = @import("publish.zig");
const bep44 = @import("bep44.zig");
const oid = @import("git_oid.zig");
const hex = @import("hex.zig");
const packdriver = @import("packdriver.zig");
const metainfo_mod = @import("metainfo.zig");
const privacy = @import("privacy.zig");

const FsError = std.Io.Dir.CreateDirPathError || std.Io.Dir.OpenError || std.Io.File.OpenError || std.Io.File.Writer.Error;
const hex_len = 40;

/// The profile-URL payload: a BEP 44 root key plus a repo name.
pub const UrlProfile = struct { root_hex: [hex_len]u8, repo: []const u8 };

/// One `push <src>:<dst>` line of a v1 push batch, as git sent it.
const PushLine = struct {
    /// Local ref name git resolved for us ("" = a deletion request).
    src: []const u8,
    /// Remote ref name to update.
    dst: []const u8,
    /// `+`-prefixed line: a forced update is requested. Refused.
    force: bool = false,
};

pub const HelperError = dht_mod.RpcError || packdriver.DriverError || error{
    BadUrl,
    ObjectFormatMismatch,
    BadBootstrap,
    UnknownRepo,
    NoPeers,
    /// The keyring exists but none of its wraps opens with the
    /// member's key (or no member key is configured): fail closed.
    NoMembership,
    /// The keyring item is missing or unacceptable.
    NoKeyring,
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
    profile: UrlProfile,
    /// Private swarm: the 32-byte capability secret -> repo (R1).
    private: privacy.CapabilityUrl,
    /// Plain git:// passthrough for ref discovery.
    git: []const u8,
};

pub fn parseUrl(rest: []const u8) HelperError!UrlKind {
    // A gittorrents:// URL is refused whole when its shape is wrong:
    // it is OUR scheme, never a git:// passthrough (docs/PRIVATE-
    // SWARMS.md: bad URL shapes are refused before any network or file
    // access).
    if (std.mem.startsWith(u8, rest, "gittorrents://")) {
        // The boundary is unambiguous for git: any bad gittorrents://
        // shape is error.BadUrl. The granular refusals live in
        // privacy.parseCapabilityUrl (and its tests).
        const parsed = privacy.parseCapabilityUrl(rest) catch return error.BadUrl;
        return .{ .private = parsed };
    }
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
/// repo's object store. Flow: candidate seeders -> `ask`/`sendTorrent`
/// (a cold seeder may build the pack first; the first reply carries a
/// long deadline) -> concurrent multi-peer piece retrieval into a
/// persistent spool -> `git index-pack --stdin`. GIT_DIR must be set
/// (git does this for helpers; during `git clone` the helper's cwd is
/// the caller's, which is irrelevant).
fn fetchSha(
    alloc: std.mem.Allocator,
    io: Io,
    node: *dht_mod.Dht,
    sha_hex: []const u8,
    git_dir_env: []const u8,
    bootstrap_raw: []const u8,
) (HelperError || FsError)!void {
    const id = oid.Id.parse(sha_hex) catch return error.BadUrl;
    if (id.algorithm != try packdriver.objectFormat(alloc, io, ".")) return error.ObjectFormatMismatch;
    const sha20 = id.rendezvous();

    // Discovery: get_peers under the commit hash. The fetch path only
    // needs a peer, not full iterative convergence: stop on values.
    const res = try node.getPeers(sha20, true);
    defer node.freeResult(res);

    // Deduplicated candidate seeders; every failure moves to the next.
    var addrs: [8]dht_mod.Addr = undefined;
    var n_addrs: usize = 0;
    for (res.peers) |peer| {
        var dup = false;
        for (addrs[0..n_addrs]) |a| {
            dup = std.mem.eql(u8, &a.ip, &peer.addr.ip) and a.port == peer.addr.port;
            if (dup) break;
        }
        if (dup) continue;
        addrs[n_addrs] = .{ .ip = peer.addr.ip, .port = peer.addr.port };
        n_addrs += 1;
        if (n_addrs == addrs.len) break;
    }
    // A DHT swarm can outlive its announcements (stored values expire
    // under churn; a seeder's re-announce can stall behind a slow
    // publish). When discovery returns nothing, the operator-provided
    // bootstrap is a candidate seeder by definition - it is what the
    // operator named. Dial it directly instead of declaring the swarm
    // empty; a wrong guess costs one bounded handshake (the same budget
    // any dead cached peer pays).
    if (n_addrs == 0 and bootstrap_raw.len > 0) {
        const boot_addrs = parseBootstrap(alloc, bootstrap_raw) catch &[_]dht_mod.Addr{};
        for (boot_addrs) |boot| {
            if (std.mem.eql(u8, &boot.ip, &[_]u8{ 127, 0, 0, 1 }) or std.mem.eql(u8, &boot.ip, &[_]u8{ 0, 0, 0, 0 })) {
                addrs[n_addrs] = .{ .ip = .{ 127, 0, 0, 1 }, .port = boot.port };
            } else {
                addrs[n_addrs] = boot;
            }
            n_addrs += 1;
            if (n_addrs == addrs.len) break;
        }
    }
    if (n_addrs == 0) return error.NoPeers;

    // The rendezvous `ask`: a seeder that must build the pack first
    // (disk-backed, possibly minutes) answers sendTorrent within the
    // first-reply window; failures move to the next seeder.
    var pack_ih: ?[wire.id_len]u8 = null;
    for (addrs[0..n_addrs]) |addr| {
        var conn = wire.Conn.dial(alloc, io, .{ .msg_timeout_ms = 3000 }, addr, sha20) catch {
            if (dht_mod.trace_on) {
                var tb3: [96]u8 = undefined;
                const l3 = std.fmt.bufPrint(&tb3, "gt-helper: dial failed port {d}\n", .{addr.port}) catch "gt-helper: dial failed\n";
                Io.File.writeStreamingAll(Io.File.stderr(), io, l3) catch {};
            }
            continue;
        };
        defer conn.close();
        pack_ih = wire.requestPackTorrent(&conn, id.text()) catch |e| {
            var eb: [96]u8 = undefined;
            const line = std.fmt.bufPrint(&eb, "gt-helper: peer {d}.{d}.{d}.{d}:{d} failed: {any}\n", .{
                addr.ip[0], addr.ip[1], addr.ip[2], addr.ip[3], addr.port, e,
            }) catch "gt-helper: peer failed\n";
            Io.File.writeStreamingAll(Io.File.stderr(), io, line) catch {};
            continue;
        };
        break;
    }
    const ih = pack_ih orelse return error.NoPeers;

    // Fetch + land: multi-seeder piece retrieval into the spool, fed
    // into git's indexer as it completes.
    var path_buf: [512]u8 = undefined;
    const pack_dir = if (git_dir_env.len > 0)
        std.fmt.bufPrint(&path_buf, "{s}/objects/pack", .{git_dir_env}) catch return error.Io
    else
        ".git/objects/pack";
    var part_buf: [570]u8 = undefined;
    const part_path = std.fmt.bufPrint(&part_buf, "{s}/gt-{s}.pack.part", .{ pack_dir, sha_hex }) catch return error.Io;
    const index_argv = [_][]const u8{ "git", "index-pack", "--stdin" };
    const fetch_mod = @import("fetch.zig");
    fetch_mod.fetchPackToGit(
        alloc,
        io,
        addrs[0..n_addrs],
        &ih,
        &index_argv,
        part_path,
        fetch_mod.default_state_suffix,
        3000,
    ) catch |e| return switch (e) {
        error.NoPeers => error.NoPeers,
        error.GitFailed, error.Io, error.OutOfMemory => error.Io,
        else => error.Io,
    };
}
// Private swarms (docs/PRIVATE-SWARMS.md): capability fetch flow
// ---------------------------------------------------------------------------

/// The member's X25519 key pair from GT_X25519_KEY_FILE (32 raw bytes:
/// the member's ed25519 actor seed, converted exactly the way hubnot
/// converts when it lists members). Missing or truncated file = the
/// member cannot open the keyring (fail closed).
fn loadMemberKey(io: Io, path: []const u8) HelperError![32]u8 {
    if (path.len == 0) return error.NoMembership;
    const f = Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch return error.NoMembership;
    defer f.close(io);
    var rbuf: [64]u8 = undefined;
    var r = f.reader(io, &rbuf);
    var seed: [32]u8 = undefined;
    const got = r.interface.take(32) catch return error.NoMembership;
    if (got.len != 32) return error.NoMembership;
    @memcpy(&seed, got[0..32]);
    const kp = privacy.x25519FromEd25519Seed(&seed) catch return error.NoMembership;
    return kp.secret_key;
}

/// Derives the fetch plan from the capability: rendezvous, wire MAC,
/// keeper item key -> keyring item (signature verified by getItem) ->
/// unwrap the content key with the member's key. Only the member wrap supplies
/// the content key. The capability is independent of that key.
fn privatePlanOf(
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    pu: *const privacy.CapabilityUrl,
    member_secret: *const [32]u8,
) HelperError!wire.PrivatePlan {
    const keeper_seed = privacy.keeperSeed(&pu.secret);
    const item_key = privacy.keeperItemKey(&keeper_seed);
    const item = (node.getItem(&item_key) catch return error.NoKeyring) orelse return error.NoKeyring;
    defer bep44.freeItem(item, node.alloc);
    const payload = @import("keyring.zig").open(node, arena, keeper_seed, item.seq, item.v, member_secret) catch |err| switch (err) {
        error.NoWrapOpens => return error.NoMembership,
        else => return error.NoKeyring,
    };
    return .{
        .content_key = payload.key,
        .generation = payload.generation,
        .wire_mac = privacy.wireMac(&pu.secret),
    };
}

/// Candidate seeders under the swarm's rendezvous (get_peers, dedup,
/// bounded).
fn privatePeersOf(node: *dht_mod.Dht, alloc: std.mem.Allocator, rend: *const [20]u8, bootstrap: []const dht_mod.Addr) ![]dht_mod.Addr {
    const res = try node.getPeers(rend.*, true);
    defer node.freeResult(res);
    var addrs: std.ArrayList(dht_mod.Addr) = .empty;
    errdefer addrs.deinit(alloc);
    for (res.peers) |peer| {
        var dup = false;
        for (addrs.items) |have| {
            dup = std.mem.eql(u8, &have.ip, &peer.addr.ip) and have.port == peer.addr.port;
            if (dup) break;
        }
        if (dup) continue;
        try addrs.append(alloc, .{ .ip = peer.addr.ip, .port = peer.addr.port });
        if (addrs.items.len == 8) break;
    }
    // Discovery can return nothing while a seeder's announce refresh
    // stalls; the operator-named bootstrap is a candidate seeder anyway
    // (same contract as the fetch path).
    if (addrs.items.len == 0) {
        for (bootstrap) |boot| {
            if (std.mem.eql(u8, &boot.ip, &[_]u8{ 127, 0, 0, 1 }) or std.mem.eql(u8, &boot.ip, &[_]u8{ 0, 0, 0, 0 })) {
                try addrs.append(alloc, .{ .ip = .{ 127, 0, 0, 1 }, .port = boot.port });
            } else {
                try addrs.append(alloc, .{ .ip = boot.ip, .port = boot.port });
            }
            if (addrs.items.len == 8) break;
        }
    }
    return addrs.toOwnedSlice(alloc);
}

/// Fetches the private swarm's complete-history pack and lands it in
/// the repo's object store (`git index-pack --stdin`). The pack is the
/// WHOLE repo (every ref), so one fetch per session is all git needs:
/// `*fetched` short-circuits repeat fetch lines of the same batch.
/// Everything derives from the capability; no commit sha is uttered on
/// the DHT or the wire.
fn fetchPrivateSha(
    alloc: std.mem.Allocator,
    io: Io,
    node: *dht_mod.Dht,
    pu: *const privacy.CapabilityUrl,
    member_key_path: []const u8,
    git_dir_env: []const u8,
    fetched: *bool,
    bootstrap_raw: []const u8,
) (HelperError || FsError)!void {
    if (fetched.*) return;
    const member_secret = try loadMemberKey(io, member_key_path);
    var rend = privacy.rendezvous(&pu.secret);
    _ = &rend;

    var plan_arena = std.heap.ArenaAllocator.init(alloc);
    defer plan_arena.deinit();
    const plan = try privatePlanOf(node, plan_arena.allocator(), pu, &member_secret);

    const bootstrap = parseBootstrap(alloc, bootstrap_raw) catch &[_]dht_mod.Addr{};
    const addrs = privatePeersOf(node, alloc, &rend, bootstrap) catch return error.NoPeers;
    defer alloc.free(addrs);
    if (addrs.len == 0) return error.NoPeers;

    var path_buf: [512]u8 = undefined;
    const pack_dir = if (git_dir_env.len > 0)
        std.fmt.bufPrint(&path_buf, "{s}/objects/pack", .{git_dir_env}) catch return error.Io
    else
        ".git/objects/pack";
    var rend_hex: [40]u8 = undefined;
    hex.encodeBytes20(&rend_hex, &rend);
    var part_buf: [570]u8 = undefined;
    const part_path = std.fmt.bufPrint(&part_buf, "{s}/gt-priv-{s}.pack.part", .{ pack_dir, rend_hex }) catch return error.Io;
    const index_argv = [_][]const u8{ "git", "index-pack", "--stdin" };
    const fetch_mod = @import("fetch.zig");
    fetch_mod.fetchPrivatePackToGit(
        alloc,
        io,
        addrs,
        &rend,
        &plan,
        &index_argv,
        part_path,
        fetch_mod.default_state_suffix,
        3000,
    ) catch |e| return switch (e) {
        error.NoPeers => error.NoPeers,
        else => error.Io,
    };
    fetched.* = true;
}


/// Runs the helper protocol over our own stdio. `argv` is the url the
/// user cloned (the remote name is irrelevant here). The push path
/// (T2 slice 2, docs/PUSH-PATH.md) needs `GT_PUSHER_KEY_FILE` — the
/// raw 32-byte ed25519 seed the publications are signed with — and
/// keeps its monotonic sequence in `<that file>.seqs`.
pub fn runHelperMain(
    alloc: std.mem.Allocator,
    io: Io,
    url: []const u8,
    bootstrap_raw: []const u8,
    git_dir_env: []const u8,
    env_map: *const std.process.Environ.Map,
) anyerror!void {
    {
        if (env_map.get("GT_RESCAN_TRACE")) |v| dht_mod.trace_on = (v.len != 0 and v[0] != '0');
    }
    const stdout = Io.File.stdout();
    const stdin = Io.File.stdin();

    const kind = try parseUrl(url);
    const pusher_key_path: []const u8 = if (env_map.get("GT_PUSHER_KEY_FILE")) |v| v else "";
    const member_key_path: []const u8 = if (env_map.get("GT_X25519_KEY_FILE")) |v| v else "";

    var report_format = false;

    // DHT node for the fetch path (created on demand).
    var node: ?*dht_mod.Dht = null;
    defer if (node) |n| {
        n.stop();
        n.deinit();
        alloc.destroy(n);
    };

    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();

    // One complete-history pack per private session, like git's own
    // "everything at once" negotiation: repeat fetch lines cost
    // nothing.
    var priv_fetched: bool = false;

    // Push batch under collection (v1 push dialog: `push <src>:<dst>`
    // lines, terminated by a blank line; status comes after it).
    var pending: std.ArrayList(PushLine) = .empty;
    defer pending.deinit(alloc);

    // Raw fd reads for the line protocol, matching the raw writes:
    // the dispatcher's read path parked forever in the same dialog.
    const stdin_fd = stdin.handle;
    var backlog: std.ArrayList(u8) = .empty; // arena-owned with the lines

    while (true) {
        const line_raw = takeLineRaw(arena_state.allocator(), &backlog, stdin_fd) orelse {
            std.debug.print("gt-helper: EOF, pending={d}\n", .{pending.items.len});
            return;
        };
        const trimmed = std.mem.trim(u8, line_raw, " \r\n\t");
        if (trimmed.len == 0) {
            // git's batch delimiter. With no push batch collected this
            // is the v1 fetch ack: exactly one reply, after EVERY fetch
            // line in the batch has been served, so git's post-batch
            // connectivity check sees all objects (per-line acks made
            // `git fetch --atomic` check mid-batch and fail). A closed
            // stdout (git already gave up on us) hangs up quietly.
            if (pending.items.len > 0) {
                runPushBatch(
                    alloc,
                    io,
                    stdout,
                    &arena_state,
                    &node,
                    kind,
                    bootstrap_raw,
                    pending.items,
                    git_dir_env,
                    pusher_key_path,
                ) catch |e| {
                    const msg = std.fmt.allocPrint(arena_state.allocator(), "gt-helper: push batch failed: {any}\n", .{e}) catch "gt-helper: push batch failed\n";
                    Io.File.writeStreamingAll(Io.File.stderr(), io, msg) catch {};
                };
                // The push dialog ends with the batch's status report:
                // returning here closes our end so git's disconnect (a
                // waitpid on us) cannot deadlock against a second read
                // that git will not answer.
                return;
            }
            writeOut(stdout, io, "\n") catch return;
            return;
        }
        if (std.mem.eql(u8, trimmed, "capabilities")) {
            writeOut(stdout, io, "fetch\npush\noption\nobject-format\n\n") catch return;
            continue;
        }
        if (std.mem.eql(u8, trimmed, "option object-format") or std.mem.eql(u8, trimmed, "option object-format true")) {
            report_format = true;
            writeOut(stdout, io, "ok\n") catch return;
            continue;
        }
        // Git sends object-format only to helpers advertising "option".
        // Every other option (including progress) also needs a response.
        if (std.mem.startsWith(u8, trimmed, "option ")) {
            writeOut(stdout, io, "unsupported\n") catch return;
            continue;
        }
        if (std.mem.startsWith(u8, trimmed, "list")) {
            const refs = try listRefs(alloc, io, &arena_state, kind, bootstrap_raw, &node, member_key_path);
            var format: ?oid.Format = null;
            for (refs) |kv| {
                if (kv.val != .str) return error.BadUrl;
                const algorithm = oid.format(kv.val.str) catch return error.BadUrl;
                if (format != null and format.? != algorithm) return error.ObjectFormatMismatch;
                format = algorithm;
            }
            if (report_format) {
                const algorithm = format orelse .sha1;
                try writeOut(stdout, io, if (algorithm == .sha256) ":object-format sha256\n" else ":object-format sha1\n");
            }
            for (refs) |kv| {
                const out_line = try std.fmt.allocPrint(arena_state.allocator(), "{s} {s}\n", .{ kv.val.str, kv.key });
                writeOut(stdout, io, out_line) catch return;
            }
            writeOut(stdout, io, "\n") catch return;
            continue;
        }
        if (std.mem.startsWith(u8, trimmed, "push ")) {
            // v1 push dialog line: `push +<src>:<dst>` (empty src =
            // deletion). Collected; validated and executed at batch end.
            var body = trimmed["push ".len..];
            var force = false;
            if (body.len > 0 and body[0] == '+') {
                force = true;
                body = body[1..];
            }
            const colon = std.mem.indexOfScalar(u8, body, ':');
            const item = PushLine{
                .src = if (colon) |c| body[0..c] else body,
                .dst = if (colon) |c| body[c + 1 ..] else "",
                .force = force,
            };
            const arena = arena_state.allocator();
            try pending.append(alloc, .{
                .src = try arena.dupe(u8, item.src),
                .dst = try arena.dupe(u8, item.dst),
                .force = force,
            });
            continue;
        }
        if (std.mem.startsWith(u8, trimmed, "fetch ")) {
            const rest = trimmed["fetch ".len..];
            const space = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const sha = rest[0..space];
            try ensureNode(alloc, io, &node, bootstrap_raw);
            switch (kind) {
                .private => |pu| {
                    // The complete-history pack: one fetch per session,
                    // whatever the batch's ref count.
                    try fetchPrivateSha(alloc, io, node.?, &pu, member_key_path, git_dir_env, &priv_fetched, bootstrap_raw);
                },
                else => try fetchSha(alloc, io, node.?, sha, git_dir_env, bootstrap_raw),
            }
            // No reply here: the batch ack answers once, above.
            continue;
        }
        // Unknown commands (option, ...) are ignored; git does not
        // depend on acks for them in this dialect.
    }
}

/// Reads one `\n`-terminated line from the raw fd, keeping the
/// delimiter (the buffered backlog carries bytes read ahead). Null =
/// clean EOF with an empty tail.
fn takeLineRaw(
    alloc: std.mem.Allocator,
    backlog: *std.ArrayList(u8),
    fd: std.posix.fd_t,
) ?[]const u8 {
    while (std.mem.indexOfScalar(u8, backlog.items, '\n') == null) {
        var chunk: [4096]u8 = undefined;
        const n: usize = blk: {
            while (true) {
                const rc = std.posix.system.read(fd, &chunk, chunk.len);
                const err = std.posix.errno(rc);
                switch (err) {
                    .SUCCESS => break :blk @intCast(rc),
                    .INTR => continue,
                    .AGAIN => continue, // no O_NONBLOCK here; defensive
                    else => return null, // treat unexpected IO as EOF
                }
            }
        };
        if (n == 0) {
            // EOF: flush whatever tail remains as a final line.
            if (backlog.items.len == 0) return null;
            const tail = alloc.dupe(u8, backlog.items) catch return null;
            backlog.clearRetainingCapacity();
            return tail;
        }
        backlog.appendSlice(alloc, chunk[0..n]) catch return null;
    }
    const end = std.mem.indexOfScalar(u8, backlog.items, '\n').? + 1;
    const line = alloc.dupe(u8, backlog.items[0..end]) catch return null;
    const rest_len = backlog.items.len - end;
    std.mem.copyForwards(u8, backlog.items[0..rest_len], backlog.items[end..]);
    backlog.shrinkRetainingCapacity(rest_len);
    return line;
}

/// RAW fd writes, bypassing the threaded-Io dispatcher. The helper
/// pipe is git's line protocol — bytes in, bytes out — and `git push`
/// (rarely but reproducibly) left a dispatcher write parked forever
/// instead of copying 70 bytes into a pipe git was actively reading.
/// SIGPIPE is ignored at process start; a dead git surfaces as EPIPE.
fn writeOut(file: Io.File, io: Io, data: []const u8) HelperError!void {
    _ = io;
    var off: usize = 0;
    while (off < data.len) {
        const rc = std.posix.system.write(file.handle, data[off..].ptr, data.len - off);
        if (std.posix.errno(rc) != .SUCCESS) return error.Io;
        off += @intCast(rc);
    }
}

/// `list`: resolves refs for the URL kind.
fn listRefs(
    alloc: std.mem.Allocator,
    io: Io,
    arena_state: *std.heap.ArenaAllocator,
    kind: UrlKind,
    bootstrap_raw: []const u8,
    node_slot: *?*dht_mod.Dht,
    member_key_path: []const u8,
) anyerror![]const bencode.KV {
    switch (kind) {
        .private => |pu| {
            // Private swarm: refs come OUT OF the sealed metainfo
            // (`gt-refs`, docs/PRIVATE-SWARMS.md R2), decrypted with
            // the content key the member unwrapped from the keyring.
            // A non-member resolves nothing at all (fail closed). The
            // node is created on demand exactly like the profile path.
            try ensureNode(alloc, io, node_slot, bootstrap_raw);
            const node = node_slot.* orelse return error.Io;
            const member_secret = try loadMemberKey(io, member_key_path);
            var rend = privacy.rendezvous(&pu.secret);
            _ = &rend;
            const arena = arena_state.allocator();
            const plan = try privatePlanOf(node, arena, &pu, &member_secret);
            const bootstrap_lb = parseBootstrap(alloc, bootstrap_raw) catch &[_]dht_mod.Addr{};
            const addrs = try privatePeersOf(node, alloc, &rend, bootstrap_lb);
            defer alloc.free(addrs);
            if (addrs.len == 0) return error.NoPeers;
            var meta = wire.torrentFetchMeta(alloc, io, addrs, &rend, 3000, &plan) orelse return error.NoPeers;
            defer meta.free(alloc);
            const plain = try privacy.openMetaFrame(arena, meta.bytes, &plan.content_key, false);
            return metainfo_mod.privateRefs(arena, plain);
        },
        .profile => |p| {
            try ensureNode(alloc, io, node_slot, bootstrap_raw);
            const bootstrap = try parseBootstrap(alloc, bootstrap_raw);
            defer alloc.free(bootstrap);
            const resolved = try resolveProfileRepo(node_slot.*.?, arena_state.allocator(), &p.root_hex, p.repo);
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
    const local = for (bootstrap) |addr| {
        if (addr.ip[0] != 127) break false;
    } else true;
    const bind = if (local) net.Ip4Address.loopback(0) else net.Ip4Address.unspecified(0);
    n.* = try dht_mod.Dht.init(alloc, io, net.IpAddress{ .ip4 = bind }, .{
        .read_only = true,
        .rpc_timeout_ms = 2000,
        .recv_drain_ms = 100,
        .rpc_poll_ms = 4,
    });
    errdefer n.deinit();
    try n.start();
    // A UDP packet can vanish even on loopback: retry the bootstrap a
    // bounded number of times. The node functions regardless (each RPC
    // re-resolves), but a warm start keeps profile walks to one hop.
    if (bootstrap.len > 0) {
        var attempt: usize = 0;
        while (attempt < 3) : (attempt += 1) {
            const reached = try n.bootstrap(bootstrap);
            if (reached > 0) break;
        }
    }
    slot.* = n;
}

// ---------------------------------------------------------------------------
// Push batch (v1 push dialog; T2 slice 2, docs/PUSH-PATH.md)
// ---------------------------------------------------------------------------

fn writePushStatus(file: Io.File, io: Io, arena: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const line = std.fmt.allocPrint(arena, fmt ++ "\n", args) catch return;
    writeOut(file, io, line) catch {};
}

/// Executes one collected burst of `push` lines (docs/PUSH-PATH.md).
/// The whole batch is ONE publication: git's per-ref status lines are
/// then all-ok or all-rejected, which mirrors the atomic transaction at
/// the seeder. Seeder candidates come from the profile's advertised
/// shas (get_peers under each); a seeder-level refusal or rejection
/// falls through to the next candidate, and the last reason wins if
/// every candidate declines.
fn repoOf(kind: UrlKind) []const u8 {
    return switch (kind) {
        .git => "",
        .profile => |p| p.repo,
        .private => "",
    };
}

fn runPushBatch(
    alloc: std.mem.Allocator,
    io: Io,
    stdout: Io.File,
    arena_state: *std.heap.ArenaAllocator,
    node_slot: *?*dht_mod.Dht,
    kind: UrlKind,
    bootstrap_raw: []const u8,
    pushes: []const PushLine,
    git_dir_env_unused: []const u8,
    pusher_key_path: []const u8,
) !void {
    _ = git_dir_env_unused;
    const arena = arena_state.allocator();

    // The pusher key is the batch's prerequisite: without it nothing
    // can be signed, and an unconfigured push must say so loudly.
    var pusher_seed: [32]u8 = undefined;
    var have_pusher = false;
    if (pusher_key_path.len > 0) {
        if (Io.Dir.cwd().openFile(io, pusher_key_path, .{ .mode = .read_only })) |f| {
            defer f.close(io);
            var rbuf: [64]u8 = undefined;
            var r = f.reader(io, &rbuf);
            if (r.interface.take(32)) |got| {
                if (got.len == 32) {
                    @memcpy(&pusher_seed, got[0..32]);
                    have_pusher = true;
                }
            } else |_| {}
        } else |_| {}
    }
    if (!have_pusher or pushes.len == 0) {
        for (pushes) |p| {
            writePushStatus(stdout, io, arena, "error {s} no pusher key configured (GT_PUSHER_KEY_FILE)", .{p.dst});
        }
        writeOut(stdout, io, "\n") catch {};
        return;
    }

    // Resolve every local src and validate the batch locally, exactly
    // one status line per push line, in order.
    var updates: std.ArrayList(publish_mod.Update) = .empty;
    var statuses: std.ArrayList(struct { dst: []const u8, ok: bool, why: []const u8 }) = .empty;
    for (pushes) |p| {
        if (p.force) {
            try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "force pushes refused" });
            continue;
        }
        if (p.dst.len == 0) {
            try statuses.append(arena, .{ .dst = p.src, .ok = false, .why = "malformed push line" });
            continue;
        }
        if (p.src.len == 0) {
            try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "deletions not supported" });
            continue;
        }
        const res = std.process.run(alloc, io, .{
            .argv = &.{ "git", "rev-parse", "--verify", "--quiet", p.src },
        }) catch {
            try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "unresolvable source" });
            continue;
        };
        defer alloc.free(res.stdout);
        defer alloc.free(res.stderr);
        const sha = std.mem.trimEnd(u8, res.stdout, "\r\n");
        if (res.term != .exited or res.term.exited != 0) {
            try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "unresolvable source" });
            continue;
        }
        _ = oid.format(sha) catch {
            try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "unresolvable source" });
            continue;
        };
        switch (kind) {
            // Push makes sense only against a profile URL (nothing to
            // discover by under the git:// passthrough).
            .git => try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "push needs a profile URL (gittorrent://<key>/<repo>)" }),
            .private => try statuses.append(arena, .{ .dst = p.dst, .ok = false, .why = "push to a private capability is not supported" }),
            .profile => {
                try updates.append(arena, .{ .refname = try arena.dupe(u8, p.dst), .sha_hex = try arena.dupe(u8, sha) });
                try statuses.append(arena, .{ .dst = p.dst, .ok = true, .why = "" });
            },
        }
    }
    if (updates.items.len == 0) {
        for (statuses.items) |*s| {
            writePushStatus(stdout, io, arena, "error {s} {s}", .{ s.dst, s.why });
        }
        writeOut(stdout, io, "\n") catch {};
        return;
    }

    // Sequence: one monotonic timeline per pusher seed, persisted next
    // to it, recorded only on adoption (an unpublished sequence burns
    // nothing).
    var pubkey: [32]u8 = undefined;
    var seq_key: [20]u8 = undefined;
    {
        const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(pusher_seed) catch {
            for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pusher key unusable", .{u.refname});
            writeOut(stdout, io, "\n") catch {};
            return;
        };
        pubkey = kp.public_key.toBytes();
        bep44.itemKeyForBytes(&seq_key, &pubkey);
    }
    var state_path_buf: [512]u8 = undefined;
    const state_path = std.fmt.bufPrint(&state_path_buf, "{s}.seqs", .{pusher_key_path}) catch {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pusher state path too long", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };
    var seq_store = profile_mod.SeqStore.init(alloc, io, state_path);
    seq_store.load() catch {};
    defer seq_store.map.deinit(alloc);
    const seq = seq_store.claim(&seq_key);
    defer seq_store.record(&seq_key, seq) catch {};

    const value = publish_mod.encodeValue(arena, repoOf(kind), seq, updates.items) catch {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} descriptor encode failed", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };
    var scratch: [publish_mod.sig_scratch_len]u8 = undefined;
    const signed = publish_mod.signDescriptor(arena, &pusher_seed, seq, value, &scratch) catch {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} descriptor sign failed", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };

    // Pack ALL the pushed objects into one packfile (multi-want revs).
    // Run git exactly the way the fetch path does — plain cwd, GIT_DIR
    // env honored — never `-C` into the GIT_DIR path itself.
    const repo_dir: []const u8 = ".";
    const fs = Io.Dir.cwd();
    var rndn: [8]u8 = undefined;
    io.random(&rndn);
    var tag_buf: [16]u8 = undefined;
    const hexd = "0123456789abcdef";
    for (rndn, 0..) |b, i| {
        tag_buf[i * 2] = hexd[b >> 4];
        tag_buf[i * 2 + 1] = hexd[b & 0xf];
    }
    var pack_path_buf: [512]u8 = undefined;
    const pack_path = std.fmt.bufPrint(&pack_path_buf, "{s}/gt-push-{s}.tmp", .{ repo_dir, tag_buf[0..16] }) catch {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pack path too long", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };
    var want_arrays = try arena.alloc([]const u8, updates.items.len);
    var pack_len: usize = 0;
    {
        for (updates.items, 0..) |*u, i| {
            want_arrays[i] = u.sha_hex;
        }
        const f = fs.createFile(io, pack_path, .{ .truncate = true }) catch {
            for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pack staging failed", .{u.refname});
            writeOut(stdout, io, "\n") catch {};
            return;
        };
        defer f.close(io);
        packdriver.packToFileMulti(io, repo_dir, want_arrays, f) catch {
            fs.deleteFile(io, pack_path) catch {};
            for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pack build failed", .{u.refname});
            writeOut(stdout, io, "\n") catch {};
            return;
        };
    }
    {
        const st = fs.statFile(io, pack_path, .{}) catch {
            fs.deleteFile(io, pack_path) catch {};
            for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pack staging failed", .{u.refname});
            writeOut(stdout, io, "\n") catch {};
            return;
        };
        pack_len = @intCast(st.size);
        if (pack_len == 0) {
            fs.deleteFile(io, pack_path) catch {};
            for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} pack build failed", .{u.refname});
            writeOut(stdout, io, "\n") catch {};
            return;
        }
    }
    defer fs.deleteFile(io, pack_path) catch {};

    // Seeder discovery: the profile's advertised shas are where seeders
    // announce. Probe a bounded set of shas, dedupe seeders, and try
    // each; a seeder-level refusal or rejection falls through.
    try ensureNode(alloc, io, node_slot, bootstrap_raw);
    const node = node_slot.* orelse {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} no DHT node", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };
    const p: UrlProfile = switch (kind) {
        .profile => |pp| pp,
        .git => return,
        // The per-line statuses above already refused a private
        // capability (push to one is not supported); nothing to do.
        .private => return,
    };
    const refs = resolveProfileRepo(node, arena, &p.root_hex, p.repo) catch {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} profile unreachable for repo", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    };

    const Candidate = struct { addr: dht_mod.Addr, sha: [20]u8 };
    var candidates: std.ArrayList(Candidate) = .empty;
    var probe: usize = 0;
    for (refs) |kv| {
        if (probe >= 6 or candidates.items.len >= 8) break;
        if (kv.val != .str) continue;
        const id = oid.Id.parse(kv.val.str) catch continue;
        const sha20 = id.rendezvous();
        const res = node.getPeers(sha20, true) catch continue;
        defer node.freeResult(res);
        for (res.peers) |peer| {
            var dup = false;
            for (candidates.items) |*c| {
                if (std.mem.eql(u8, &c.addr.ip, &peer.addr.ip) and c.addr.port == peer.addr.port) dup = true;
            }
            if (dup) continue;
            try candidates.append(arena, .{ .addr = peer.addr, .sha = sha20 });
            if (candidates.items.len >= 8) break;
        }
        probe += 1;
    }
    if (candidates.items.len == 0) {
        for (updates.items) |*u| writePushStatus(stdout, io, arena, "error {s} no seeder reachable", .{u.refname});
        writeOut(stdout, io, "\n") catch {};
        return;
    }

    var last_why: []const u8 = "no seeder accepted";
    var req_arena_state = try alloc.create(std.heap.ArenaAllocator);
    req_arena_state.* = std.heap.ArenaAllocator.init(alloc);
    defer {
        req_arena_state.deinit();
        alloc.destroy(req_arena_state);
    }
    for (candidates.items) |*c| {
        var conn = wire.Conn.dial(alloc, io, .{
            .first_reply_timeout_ms = 120_000,
            .msg_timeout_ms = 30_000,
        }, c.addr, c.sha) catch continue;
        defer conn.close();
        const pack_file = fs.openFile(io, pack_path, .{ .mode = .read_only }) catch continue;
        defer pack_file.close(io);
        const outcome = publish_mod.requestPushFromFile(io, &conn, req_arena_state, signed.item, pack_file, pack_len) catch continue;
        switch (outcome) {
            .adopted => {
                for (statuses.items) |*s| {
                    if (s.ok) {
                        writePushStatus(stdout, io, arena, "ok {s}", .{s.dst});
                    } else {
                        writePushStatus(stdout, io, arena, "error {s} {s}", .{ s.dst, s.why });
                    }
                }
                writeOut(stdout, io, "\n") catch {};


                return;
            },
            .refused => |why| {
                last_why = try arena.dupe(u8, why);
                req_arena_state.deinit();
                req_arena_state.* = std.heap.ArenaAllocator.init(alloc);
            },
            .rejected => |why| {
                last_why = try arena.dupe(u8, why);
                req_arena_state.deinit();
                req_arena_state.* = std.heap.ArenaAllocator.init(alloc);
            },
        }
    }
    for (statuses.items) |*s| {
        if (s.ok) {
            writePushStatus(stdout, io, arena, "error {s} {s}", .{ s.dst, last_why });
        } else {
            writePushStatus(stdout, io, arena, "error {s} {s}", .{ s.dst, s.why });
        }
    }
    writeOut(stdout, io, "\n") catch {};
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

// The capability boundary in this file: a malformed gittorrents:// URL
// is refused whole (never smuggled into the git:// passthrough), and
// before any network, DHT, or file access happens.
test "gittorrents URL: bad shapes refused at the helper boundary" {
    // Wrong shapes.
    try testing.expectError(error.BadUrl, parseUrl("gittorrents://"));
    try testing.expectError(error.BadUrl, parseUrl("gittorrents://51"));
    try testing.expectError(
        error.BadUrl,
        parseUrl("gittorrents://" ++ "51" ** 32 ++ "/repo?q=1"),
    );
    try testing.expectError(
        error.BadUrl,
        parseUrl("gittorrents://" ++ "51" ** 32 ++ "/repo#f"),
    );
    try testing.expectError(
        error.BadUrl,
        parseUrl("gittorrents://" ++ "AZ" ** 32 ++ "/repo"),
    );
    try testing.expectError(
        error.BadUrl,
        parseUrl("gittorrents://" ++ "51" ** 32 ++ "/.hidden"),
    );
    // The public scheme is untouched (profile form).
    const pub_url = try parseUrl("gittorrent://" ++ "ab" ** 20 ++ "/repo");
    try testing.expect(pub_url == .profile);
    // A well-formed capability URL parses private.
    const ok = try parseUrl("gittorrents://" ++ "51" ** 32 ++ "/repo");
    try testing.expect(ok == .private);
    try testing.expectEqualStrings("repo", ok.private.repo);
}
