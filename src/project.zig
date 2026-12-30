//! Hubnot project identity: signed project descriptors over BEP 44.
//!
//! Two identities with different lifetimes (see docs/PROJECT-IDENTITY.md):
//!
//!   * a torrent infohash identifies one distribution artifact -- the
//!     pack torrent a release magnet points at -- immutable and
//!     content-addressed;
//!   * a project identity is a persistent ed25519 key whose signed,
//!     sequence-monotonic descriptor ("head: <commit>, packs: {...}")
//!     evolves with the project. Ordinary BitTorrent infrastructure
//!     distributes the artifacts and stays completely ignorant of any
//!     of this; discovery/verification happens through the DHT's
//!     mutable-item layer, which anyone can read -- project indexes
//!     are independently implementable services over the same data.
//!
//! Descriptor shape (bencode, carried as a purpose-keyed mutable item
//! value; the item's BEP 44 signature + monotonic seq provide the
//! authenticity and freshness that a "signature"/"sequence" field
//! would otherwise fake):
//!
//!   {proto: "hubnot-project", ver: 1, name: <str>, head: <40-hex>,
//!    packs: {<refname>: <40-hex infohash>...}, vis: <public|unlisted|private>}
//!
//! Trust note (explicit): a valid signature proves the descriptor was
//! authorized by its signing key. It does NOT prove the project is
//! trustworthy or that its claimed name is legitimate -- name/reputation
//! handling belongs to the consumer (e.g. Workbox), not this layer.

const std = @import("std");
const Io = std.Io;

const bencode = @import("bencode.zig");
const bep44 = @import("bep44.zig");
const dht_mod = @import("dht.zig");
const profile_mod = @import("profile.zig");
const hex = @import("hex.zig");

pub const purpose_label = "hubnot-project-descriptor-v1";
pub const proto_name = "hubnot-project";
pub const version = 1;

pub const Visibility = enum {
    public,
    unlisted,
    private,

    pub fn str(self: Visibility) []const u8 {
        return @tagName(self);
    }

    pub fn parse(raw: []const u8) ?Visibility {
        inline for (std.meta.fields(Visibility)) |f| {
            if (std.mem.eql(u8, raw, f.name)) return @enumFromInt(f.value);
        }
        return null;
    }
};

pub const PackRef = struct {
    /// Full refname, e.g. `refs/heads/main` or the branch the magnet was
    /// cut from.
    refname: []const u8,
    /// The pack torrent's infohash, hex characters.
    infohash_hex: [40]u8,
};

pub const ProjectError = error{
    BadDescriptor,
    UnknownProject,
    OutOfMemory,
} || dht_mod.RpcError || error{Io};

/// Encodes the descriptor value from its parts. The returned `v` bytes
/// carry no signature of their own -- the BEP 44 item envelope (sig
/// over bencode(seq)+v) is the authenticity layer.
pub fn encodeValue(
    arena: std.mem.Allocator,
    handle: []const u8,
    name: []const u8,
    head_hex: *const [40]u8,
    packs: []const PackRef,
    vis: Visibility,
) error{OutOfMemory, NestedTooDeep}![]const u8 {
    var kvs: std.ArrayList(bencode.KV) = .empty;
    try kvs.append(arena, .{ .key = "proto", .val = .{ .str = proto_name } });
    try kvs.append(arena, .{ .key = "ver", .val = .{ .int = version } });
    try kvs.append(arena, .{ .key = "handle", .val = .{ .str = handle } });
    try kvs.append(arena, .{ .key = "name", .val = .{ .str = name } });
    try kvs.append(arena, .{ .key = "head", .val = .{ .str = head_hex[0..] } });
    var pack_kvs: std.ArrayList(bencode.KV) = .empty;
    for (packs) |p| {
        try pack_kvs.append(arena, .{
            .key = p.refname,
            .val = .{ .str = p.infohash_hex[0..] },
        });
    }
    try kvs.append(arena, .{ .key = "packs", .val = .{ .dict = pack_kvs.items } });
    try kvs.append(arena, .{ .key = "vis", .val = .{ .str = vis.str() } });
    const value: bencode.Value = .{ .dict = try kvs.toOwnedSlice(arena) };
    return bencode.encode(arena, value, false);
}

pub const Published = struct {
    /// The BEP 44 lookup key in hex: the project's public identifier
    /// (gittorrent://-style URLs would carry this).
    project_hex: [40]u8,
    seq: u64,
};

/// Publishes (or updates) the project descriptor. `identity` is the
/// master seed (the same file gittorrentd loads); `seq_store` must be
/// shared with everything else signing under this identity so item
/// sequences stay monotonic (BEP 44 rejects stale sequences).
pub fn publish(
    identity: *const bep44.Identity,
    seq_store: *profile_mod.SeqStore,
    node: *dht_mod.Dht,
    handle: []const u8,
    name: []const u8,
    head_hex: *const [40]u8,
    packs: []const PackRef,
    vis: Visibility,
    alloc: std.mem.Allocator,
) ProjectError!Published {
    // The derivation context is per-PROJECT (handle), not per
    // publisher: N projects under one master seed get N independent
    // keypairs, each with its own item key and its own sequence
    // timeline. The handle is carried in the descriptor so ownership
    // transfer stories (a future version re-signed under new keys that
    // reference the old derivation context) remain possible without
    // making the current protocol unable to express them.
    var buf: [256]u8 = undefined;
    const label = std.fmt.bufPrint(&buf, "{s}:{s}", .{ purpose_label, handle }) catch return error.BadDescriptor;

    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const key = identity.purposeItemKey(label);
    const pk = identity.purposePubBytes(label);
    // Recovery: if local state was lost (or restored from an older
    // backup), adopting the DHT-observed level first prevents both
    // stale reuse and permanent lock-out. getItem authenticates the
    // observed sequence before we trust it.
    if (node.getItem(&key) catch null) |it| {
        seq_store.observe(&key, it.seq);
        bep44.freeItem(it, alloc);
    }
    const seq = seq_store.claim(&key);
    const value = try encodeValue(arena, handle, name, head_hex, packs, vis);
    if (value.len > bep44.value_max) return error.BadDescriptor; // descriptor too large
    const sig = identity.signPurpose(label, seq, value) catch return error.BadDescriptor;
    _ = node.putItem(&pk, seq, value, &sig) catch return error.Io;
    seq_store.record(&key, seq) catch {};

    var out: [40]u8 = undefined;
    hex.encodeBytes20(&out, &key);
    return .{ .project_hex = out, .seq = seq };
}

pub const FetchedDescriptor = struct {
    handle: []const u8, // arena-owned
    name: []const u8, // arena-owned
    head_hex: [40]u8,
    packs: []PackRef, // arena-owned entries
    vis: Visibility,
    seq: u64,
    /// 40-hex of the item key (echoed for convenience).
    project_hex: [40]u8,
};

/// Fetches and verifies a project descriptor. getItem authenticates the
/// tuple (pubkey hashes to key, signature covers seq+v); decode enforces
/// the shape.
pub fn fetch(
    node: *dht_mod.Dht,
    arena: std.mem.Allocator,
    project_hex: *const [40]u8,
    alloc: std.mem.Allocator,
) ProjectError!FetchedDescriptor {
    var key: [20]u8 = undefined;
    hex.decodeBytes20(&key, project_hex) catch return error.BadDescriptor;
    const item = (try node.getItem(&key)) orelse return error.UnknownProject;
    defer bep44.freeItem(item, node.alloc);
    _ = alloc;

    const parsed = bencode.decode(arena, item.v) catch return error.BadDescriptor;
    const proto = strOf(parsed, "proto") orelse return error.BadDescriptor;
    if (!std.mem.eql(u8, proto, proto_name)) return error.BadDescriptor;
    const ver = intOf(parsed, "ver") orelse return error.BadDescriptor;
    if (ver != version) return error.BadDescriptor;
    // Returned strings must be arena copies: `parsed` aliases item.v,
    // which the deferred freeItem releases at function exit.
    const handle = arena.dupe(u8, strOf(parsed, "handle") orelse return error.BadDescriptor) catch return error.OutOfMemory;
    const name = arena.dupe(u8, strOf(parsed, "name") orelse return error.BadDescriptor) catch return error.OutOfMemory;
    const head_raw = strOf(parsed, "head") orelse return error.BadDescriptor;
    if (head_raw.len != 40) return error.BadDescriptor;
    var head_hex: [40]u8 = undefined;
    @memcpy(&head_hex, head_raw);
    const vis_raw = strOf(parsed, "vis") orelse return error.BadDescriptor;
    const vis = Visibility.parse(vis_raw) orelse return error.BadDescriptor;

    const packs_val = intDictOf(parsed, "packs") orelse return error.BadDescriptor;
    var packs: std.ArrayList(PackRef) = .empty;
    for (packs_val) |kv| {
        if (kv.val != .str or kv.val.str.len != 40) return error.BadDescriptor;
        var ih: [40]u8 = undefined;
        var i: usize = 0;
        // infohash_hex carries hex CHARACTERS (like magnet.zig), not
        // decoded digits; validate and copy verbatim.
        for (kv.val.str) |c| {
            if (!hex.isHexChar(c)) return error.BadDescriptor;
            ih[i] = c;
            i += 1;
        }
        try packs.append(arena, .{ .refname = try arena.dupe(u8, kv.key), .infohash_hex = ih });
    }

    var out_hex: [40]u8 = undefined;
    hex.encodeBytes20(&out_hex, &key);
    return .{
        .handle = handle,
        .name = name,
        .head_hex = head_hex,
        .packs = packs.items,
        .vis = vis,
        .seq = item.seq,
        .project_hex = out_hex,
    };
}

// ------------------------------------------------------------------
// helpers
// ------------------------------------------------------------------

fn strOf(dict: bencode.Value, key: []const u8) ?[]const u8 {
    for (dict.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key) and kv.val == .str) return kv.val.str;
    }
    return null;
}

fn intOf(dict: bencode.Value, key: []const u8) ?i64 {
    for (dict.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key) and kv.val == .int) return kv.val.int;
    }
    return null;
}

fn intDictOf(dict: bencode.Value, key: []const u8) ?[]const bencode.KV {
    for (dict.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key) and kv.val == .dict) return kv.val.dict;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "descriptor value encode + decode shape" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var head: [40]u8 = [_]u8{'6'} ** 40;
    const ih: [40]u8 = [_]u8{'a'} ** 40;
    const packs = [_]PackRef{.{ .refname = "refs/heads/main", .infohash_hex = ih }};
    const value = try encodeValue(arena, "stickman", "stickman", &head, &packs, .public);
    try testing.expect(value.len <= 900);

    var fetched = try fetch_test_decode(arena, value);
    try testing.expectEqualStrings("stickman", fetched.name);
    try testing.expectEqualSlices(u8, head[0..], fetched.head_hex[0..]);
    try testing.expectEqual(@as(usize, 1), fetched.packs.len);
    try testing.expectEqual(Visibility.public, fetched.vis);
}

// Test-local decode that bypasses the DHT: getItem's verification is
// covered by the two-node test; here we exercise the shape parser.
fn fetch_test_decode(arena: std.mem.Allocator, value: []const u8) !FetchedDescriptor {
    const parsed = bencode.decode(arena, value) catch return error.BadDescriptor;
    // Reuse fetch's shape enforcement by temporarily standing in an
    // item wrapper is overkill here: parse the fields directly.
    const strOfF = struct {
        fn go(dv: bencode.Value, key: []const u8) ?[]const u8 {
            for (dv.dict) |kv| {
                if (std.mem.eql(u8, kv.key, key) and kv.val == .str) return kv.val.str;
            }
            return null;
        }
    }.go;
    var head_hex: [40]u8 = undefined;
    @memcpy(&head_hex, strOfF(parsed, "head") orelse return error.BadDescriptor);
    var packs: std.ArrayList(PackRef) = .empty;
    for (parsed.dict) |kv| {
        if (std.mem.eql(u8, kv.key, "packs") and kv.val == .dict) {
            for (kv.val.dict) |pkv| {
                var ih: [40]u8 = undefined;
                @memcpy(&ih, pkv.val.str);
                try packs.append(arena, .{ .refname = pkv.key, .infohash_hex = ih });
            }
        }
    }
    var vis = Visibility.parse(strOfF(parsed, "vis") orelse return error.BadDescriptor) orelse return error.BadDescriptor;
    _ = &vis;
    return .{
        .handle = strOfF(parsed, "handle") orelse return error.BadDescriptor,
        .name = strOfF(parsed, "name") orelse return error.BadDescriptor,
        .head_hex = head_hex,
        .packs = packs.items,
        .vis = vis,
        .seq = 0,
        .project_hex = undefined,
    };
}

test "two nodes: project descriptor publish, fetch (cross-node), verify, and sequence monotonicity" {
    const io = testing.io;
    const alloc = testing.allocator;
    const net = std.Io.net;

    var node_a = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_a.deinit();
    var node_b = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    const b_addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    try testing.expectEqual(@as(usize, 1), try node_a.bootstrap(&[_]dht_mod.Addr{b_addr}));

    const identity = bep44.Identity{ .master_seed = [_]u8{11} ** 32 };
    var store = profile_mod.SeqStore.init(alloc, io, "tmp-project-seqs.txt");
    defer std.Io.Dir.cwd().deleteFile(io, "tmp-project-seqs.txt") catch {};
    defer store.map.deinit(alloc);

    var head1: [40]u8 = [_]u8{'6'} ** 40;
    var head2: [40]u8 = [_]u8{'7'} ** 40;
    const ih1: [40]u8 = [_]u8{'a'} ** 40;
    const ih2: [40]u8 = [_]u8{'b'} ** 40;
    const packs1 = [_]PackRef{
        .{ .refname = "refs/heads/main", .infohash_hex = ih1 },
        .{ .refname = "refs/tags/v1.0", .infohash_hex = ih1 },
    };
    const packs2 = [_]PackRef{
        .{ .refname = "refs/heads/main", .infohash_hex = ih2 },
        .{ .refname = "refs/tags/v1.0", .infohash_hex = ih1 },
        .{ .refname = "refs/tags/v1.1", .infohash_hex = ih2 },
    };

    const pub1 = try publish(&identity, &store, &node_a, "stickman", "stickman", &head1, &packs1, .public, alloc);
    try testing.expectEqual(@as(u64, 1), pub1.seq);

    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();

    // Cross-node: node B (which received no put) resolves the item.
    var fetched1 = try fetch(&node_b, arena_state.allocator(), &pub1.project_hex, alloc);
    try testing.expectEqualStrings("stickman", fetched1.handle);
    try testing.expectEqualStrings("stickman", fetched1.name);
    try testing.expectEqualSlices(u8, head1[0..], fetched1.head_hex[0..]);
    try testing.expectEqual(@as(usize, 2), fetched1.packs.len);
    try testing.expectEqual(Visibility.public, fetched1.vis);
    try testing.expectEqual(pub1.seq, fetched1.seq);

    const pub2 = try publish(&identity, &store, &node_a, "stickman", "stickman", &head2, &packs2, .public, alloc);
    try testing.expectEqual(pub1.seq + 1, pub2.seq);

    var fetched2 = try fetch(&node_b, arena_state.allocator(), &pub2.project_hex, alloc);
    try testing.expectEqualSlices(u8, head2[0..], fetched2.head_hex[0..]);
    try testing.expectEqual(@as(usize, 3), fetched2.packs.len);
    try testing.expectEqual(pub2.seq, fetched2.seq);

    // An unknown project key fails loudly, not silently.
    var bad: [40]u8 = pub1.project_hex;
    bad[0] = if (bad[0] == 'f') 'e' else 'f';
    try testing.expectError(error.UnknownProject, fetch(&node_b, arena_state.allocator(), &bad, alloc));
}

test "projects under one seed derive independent, stable identities" {
    const identity = bep44.Identity{ .master_seed = [_]u8{5} ** 32 };
    const k1 = identity.purposeItemKey(purpose_label ++ ":alpha");
    const k2 = identity.purposeItemKey(purpose_label ++ ":beta");
    try testing.expect(!std.mem.eql(u8, k1[0..], k2[0..]));
    // The derivation is stable: the same handle re-derives the same key.
    const k1b = identity.purposeItemKey(purpose_label ++ ":alpha");
    try testing.expectEqualSlices(u8, k1[0..], k1b[0..]);
}

test "concurrent publishers claim distinct sequences without reuse" {
    const io = testing.io;
    const alloc = testing.allocator;
    var store = profile_mod.SeqStore.init(alloc, io, "tmp-concurrent-seqs.txt");
    defer store.map.deinit(alloc);
    const key: [20]u8 = [_]u8{13} ** 20;

    const Worker = struct {
        fn run(st: *profile_mod.SeqStore, k: *const [20]u8, n: usize, out: *[12]u64) void {
            for (0..n) |i| out[i] = st.claim(k);
        }
    };
    var out_a: [12]u64 = undefined;
    var out_b: [12]u64 = undefined;
    const ta = try std.Thread.spawn(.{}, Worker.run, .{ &store, &key, 12, &out_a });
    const tb = try std.Thread.spawn(.{}, Worker.run, .{ &store, &key, 12, &out_b });
    ta.join();
    tb.join();

    var seen = [_]u64{0} ** 24;
    for (out_a, 0..) |v, i| seen[i] = v;
    for (out_b, 0..) |v, i| seen[12 + i] = v;
    std.mem.sort(u64, seen[0..], {}, std.sort.asc(u64));
    for (seen, 0..) |v, i| {
        try testing.expectEqual(@as(u64, @intCast(i + 1)), v);
    }
}

test "lost local state recovers from the DHT-observed sequence" {
    const io = testing.io;
    const alloc = testing.allocator;
    const net = std.Io.net;

    var node_a = try dht_mod.Dht.init(alloc, io, net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 });
    defer node_a.deinit();
    var node_b = try dht_mod.Dht.init(alloc, io, net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 });
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();
    const b_addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    try testing.expectEqual(@as(usize, 1), try node_a.bootstrap(&[_]dht_mod.Addr{b_addr}));

    const identity = bep44.Identity{ .master_seed = [_]u8{21} ** 32 };
    var store_a = profile_mod.SeqStore.init(alloc, io, "tmp-lost-seqs.txt");
    defer std.Io.Dir.cwd().deleteFile(io, "tmp-lost-seqs.txt") catch {};
    defer store_a.map.deinit(alloc);

    var head3: [40]u8 = [_]u8{'c'} ** 40;
    var head4: [40]u8 = [_]u8{'d'} ** 40;
    const ih: [40]u8 = [_]u8{'e'} ** 40;
    const packs = [_]PackRef{.{ .refname = "refs/heads/main", .infohash_hex = ih }};

    _ = try publish(&identity, &store_a, &node_a, "handle-lost", "stickman", &head3, &packs, .public, alloc);
    const pub2 = try publish(&identity, &store_a, &node_a, "handle-lost", "stickman", &head3, &packs, .public, alloc);
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (0..20) |_| {
        // extra publishes so the DHT level runs ahead of any backup
        _ = try publish(&identity, &store_a, &node_a, "handle-lost", "stickman", &head3, &packs, .public, alloc);
    }
    const fetched = try fetch(&node_b, arena, &pub2.project_hex, alloc);
    try testing.expectEqualStrings("handle-lost", fetched.handle);

    // The publisher loses its local state entirely (fresh store).
    var store_lost = profile_mod.SeqStore.init(alloc, io, "tmp-lost-seqs-2.txt");
    defer std.Io.Dir.cwd().deleteFile(io, "tmp-lost-seqs-2.txt") catch {};
    defer store_lost.map.deinit(alloc);
    // Stale backup variant: an old backup claims seq 1 for this key.
    const stale_key = identity.purposeItemKey(purpose_label ++ ":handle-lost");
    store_lost.observe(&stale_key, 1);
    const recovered = try publish(&identity, &store_lost, &node_b, "handle-lost", "stickman", &head4, &packs, .public, alloc);
    try testing.expect(recovered.seq > fetched.seq);
    var fetched2 = try fetch(&node_b, arena_state.allocator(), &recovered.project_hex, alloc);
    try testing.expectEqualSlices(u8, head4[0..], fetched2.head_hex[0..]);
}
