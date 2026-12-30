//! A signed index points to sorted, independently signed recipient pages.
//! The DHT sequence is the generation. Two banks keep the previous index
//! usable during publication, without accumulating an item per generation.
const std = @import("std");
const bep44 = @import("bep44.zig");
const Dht = @import("dht.zig").Dht;
const privacy = @import("privacy.zig");
const Wrap = privacy.WrappedKey;
const magic = "hn/private-keyring/3\x00";
const page_magic = "hn/private-wraps/3\x00";
const width = 32 + 32 + privacy.wrapped_ct_len;
const per_page = 8;
const pages = privacy.max_wraps / per_page;
const prefix = 24;

comptime {
    if (magic.len + 2 + pages * prefix > bep44.value_max or
        page_magic.len + per_page * width > bep44.value_max) @compileError("keyring exceeds BEP 44 limit");
}

fn slot(generation: u32, index: usize) u32 {
    return @intCast((generation % 2) * pages + index);
}

fn less(_: void, a: Wrap, b: Wrap) bool {
    return std.mem.lessThan(u8, &a.pk, &b.pk);
}

pub fn publishPages(node: *Dht, arena: std.mem.Allocator, seed: [32]u8, generation: u32, wraps: []Wrap, rotated: []const u8) ![]const u8 {
    if (wraps.len <= 3) return privacy.encodeKeyringValue(arena, generation, wraps, rotated);
    if (wraps.len > privacy.max_wraps) return error.TooManyMembers;
    std.mem.sort(Wrap, wraps, {}, less);
    const identity = bep44.Identity{ .master_seed = seed };
    const count = std.math.divCeil(usize, wraps.len, per_page) catch unreachable;
    const root = try arena.alloc(u8, magic.len + 2 + count * prefix);
    @memcpy(root[0..magic.len], magic);
    std.mem.writeInt(u16, root[magic.len..][0..2], @intCast(wraps.len), .big);
    for (0..count) |i| {
        const page = wraps[i * per_page .. @min((i + 1) * per_page, wraps.len)];
        var buf: [bep44.value_max]u8 = undefined;
        @memcpy(buf[0..page_magic.len], page_magic);
        for (page, 0..) |*w, j| {
            const record = buf[page_magic.len + j * width ..][0..width];
            @memcpy(record[0..32], &w.pk);
            @memcpy(record[32..64], &w.epk);
            @memcpy(record[64..], &w.ct);
        }
        const value = buf[0 .. page_magic.len + page.len * width];
        const id = slot(generation, i);
        const pubkey = identity.shardPubBytes(id);
        const sig = try identity.signShard(id, generation, value);
        _ = try node.putItem(&pubkey, generation, value, &sig);
        @memcpy(root[magic.len + 2 + i * prefix ..][0..prefix], page[page.len - 1].pk[0..prefix]);
    }
    return root;
}

pub const Opened = struct { generation: u32, key: [32]u8 };

pub fn open(node: *Dht, arena: std.mem.Allocator, seed: [32]u8, seq: u64, root: []const u8, secret: *const [32]u8) !Opened {
    if (!std.mem.startsWith(u8, root, magic)) {
        const payload = try privacy.parseKeyringValue(arena, root);
        return .{ .generation = payload.generation, .key = try privacy.unwrapKey(payload.wraps, secret) };
    }
    const generation = std.math.cast(u32, seq) orelse return error.BadGeneration;
    if (generation == 0 or root.len < magic.len + 2) return error.BadPayload;
    const total: usize = std.mem.readInt(u16, root[magic.len..][0..2], .big);
    if (total <= 3 or total > privacy.max_wraps) return error.BadPayload;
    const count = std.math.divCeil(usize, total, per_page) catch unreachable;
    const bounds = root[magic.len + 2 ..];
    if (bounds.len != count * prefix) return error.BadPayload;
    const identity = bep44.Identity{ .master_seed = seed };
    const pk = try privacy.x25519PubFromSecret(secret);
    for (0..count) |i| {
        const upper = bounds[i * prefix ..][0..prefix];
        if (std.mem.lessThan(u8, upper, pk[0..prefix])) continue;
        const target = identity.shardItemKey(slot(generation, i));
        const item = (try node.getItem(&target)) orelse return error.MissingPage;
        defer bep44.freeItem(item, node.alloc);
        if (item.seq != seq) return error.BadGeneration;
        const n: usize = @min(per_page, total - i * per_page);
        if (item.v.len != page_magic.len + n * width or !std.mem.startsWith(u8, item.v, page_magic)) return error.BadPayload;
        for (0..n) |j| {
            const record = item.v[page_magic.len + j * width ..][0..width];
            if (!std.mem.eql(u8, record[0..32], &pk)) continue;
            const w = Wrap{ .pk = pk, .epk = record[32..64].*, .ct = record[64..].* };
            return .{ .generation = generation, .key = try privacy.unwrapKey(&.{w}, secret) };
        }
        // Equal prefixes may straddle two or more pages.
        if (!std.mem.eql(u8, upper, pk[0..prefix])) break;
    }
    return error.NoWrapOpens;
}

test "all 256 members, truncated index, missing pages and stale banks" {
    const t = std.testing;
    var memory = std.heap.ArenaAllocator.init(t.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var node = try Dht.init(t.allocator, t.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .{});
    defer node.deinit();
    const seed = [_]u8{21} ** 32;
    const key = [_]u8{42} ** 32;
    var members: [privacy.max_wraps][32]u8 = undefined;
    var secrets: [privacy.max_wraps][32]u8 = undefined;
    for (&members, &secrets, 0..) |*pk, *secret, i| {
        const pair = try privacy.x25519FromEd25519Seed(&([_]u8{@intCast(i)} ** 32));
        pk.* = pair.public_key;
        secret.* = pair.secret_key;
    }
    const wraps = try privacy.wrapKey(arena, t.io, &key, &members);
    const root = try publishPages(&node, arena, seed, 1, wraps, "");
    try t.expect(root.len <= bep44.value_max);
    for (&secrets) |*secret| {
        const result = try open(&node, arena, seed, 1, root, secret);
        try t.expectEqualSlices(u8, &key, &result.key);
    }
    try t.expectError(error.BadPayload, open(&node, arena, seed, 1, root[0 .. root.len - 1], &secrets[0]));
    try t.expectError(error.MissingPage, open(&node, arena, seed, 2, root, &secrets[0]));
    try t.expectError(error.BadGeneration, open(&node, arena, seed, 3, root, &secrets[0]));
    const overflow = try arena.alloc(Wrap, privacy.max_wraps + 1);
    try t.expectError(error.TooManyMembers, publishPages(&node, arena, seed, 2, overflow, ""));
}
