//! Single-file torrent metainfo for packfiles (BEP 3), the piece layer
//! of M6. The daemon generates one metainfo per packfile; its infohash
//! becomes a real, content-derived BitTorrent infohash (unlike the
//! commit-hash rendezvous in the announce swarm, where the commit SHA
//! is merely a discovery key).
//!
//! Info dict: {"length", "name", "piece length", "pieces"} — the
//! canonical single-file form, infohash = sha1(bencode(info)).

const std = @import("std");
const bencode = @import("bencode.zig");

pub const default_piece_len: usize = 16 * 1024;

pub const Metainfo = struct {
    /// The bencoded `info` dict bytes; infohash is sha1 of exactly this.
    info_bencoded: []u8,
    infohash: [20]u8,
    piece_len: usize,
    /// sha1 per piece, `pieces` field in wire order (owned by caller
    /// through `free`).
    piece_hashes: [][20]u8,
    total_len: usize,
    /// The metainfo file name (owned).
    name: []u8,

    pub fn free(self: *Metainfo, alloc: std.mem.Allocator) void {
        alloc.free(self.info_bencoded);
        alloc.free(self.piece_hashes);
        alloc.free(self.name);
    }

    /// Number of pieces.
    pub fn pieceCount(self: *const Metainfo) usize {
        return self.piece_hashes.len;
    }

    /// Byte range [start, end) of piece `index` in the stream.
    pub fn pieceRange(self: *const Metainfo, index: usize) struct { start: usize, end: usize } {
        const start = index * self.piece_len;
        return .{ .start = start, .end = @min(start + self.piece_len, self.total_len) };
    }
};

pub const MetaError = error{ EmptyPack, OutOfMemory } || bencode.EncodeError;

/// Builds single-file metainfo from the raw pack bytes.
pub fn build(
    alloc: std.mem.Allocator,
    name: []const u8,
    data: []const u8,
    piece_len_in: usize,
) MetaError!Metainfo {
    if (data.len == 0) return error.EmptyPack;
    const piece_len = @max(piece_len_in, 1);
    const n_pieces = (data.len + piece_len - 1) / piece_len;

    const piece_hashes = try alloc.alloc([20]u8, n_pieces);
    errdefer alloc.free(piece_hashes);
    var off: usize = 0;
    for (piece_hashes) |*h| {
        const chunk = data[off..@min(off + piece_len, data.len)];
        std.crypto.hash.Sha1.hash(chunk, h, .{});
        off += piece_len;
    }

    const name_copy = try alloc.dupe(u8, name);
    errdefer alloc.free(name_copy);

    // info dict: canonical key order is automatic with the canonical
    // encoder; values reference pieces' first n bytes...
    const pieces_len = n_pieces * 20;
    const pieces_flattened = try alloc.alloc(u8, pieces_len);
    defer alloc.free(pieces_flattened);
    for (piece_hashes, 0..) |h, i| {
        @memcpy(pieces_flattened[i * 20 ..][0..20], &h);
    }

    // The info dict itself is throwaway (only its encoding ships);
    // build it in a local arena so the KV scaffolding never leaks.
    var sa_state = std.heap.ArenaAllocator.init(alloc);
    defer sa_state.deinit();
    const sa = sa_state.allocator();
    var info: bencode.Value = undefined;
    {
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(sa, .{ .key = @constCast("length"), .val = .{ .int = @intCast(data.len) } });
        try kvs.append(sa, .{ .key = @constCast("name"), .val = .{ .str = name_copy } });
        try kvs.append(sa, .{ .key = @constCast("piece length"), .val = .{ .int = @intCast(piece_len) } });
        try kvs.append(sa, .{ .key = @constCast("pieces"), .val = .{ .str = pieces_flattened } });
        info = .{ .dict = try kvs.toOwnedSlice(sa) };
    }
    const info_bytes = try bencode.encodeCanonical(alloc, info);
    var infohash: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(info_bytes, &infohash, .{});

    return .{
        .info_bencoded = info_bytes,
        .infohash = infohash,
        .piece_len = piece_len,
        .piece_hashes = piece_hashes,
        .total_len = data.len,
        .name = name_copy,
    };
}

const testing = std.testing;

test "metainfo: infohash matches sha1 of the canonical info dict" {
    const a = testing.allocator;
    var m = try build(a, "p.pack", "hello peer wire", 4);
    defer m.free(a);

    try testing.expectEqual(@as(usize, 4), m.pieceCount());
    // 16 bytes / 4-byte pieces = 4 pieces exactly.
    var da = std.heap.ArenaAllocator.init(a);
    defer da.deinit();
    const info_dict = try bencode.decode(da.allocator(), m.info_bencoded);
    try testing.expect(info_dict == .dict);
    // recompute the infohash from the canonical bytes
    var h: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(m.info_bencoded, &h, .{});
    try testing.expectEqualSlices(u8, &h, &m.infohash);
    // piece ranges tile the stream
    var covered: usize = 0;
    for (0..m.pieceCount()) |i| {
        const r = m.pieceRange(i);
        try testing.expectEqual(covered, r.start);
        covered = r.end;
    }
    try testing.expectEqual(m.total_len, covered);
}

test "metainfo: partial last piece" {
    const a = testing.allocator;
    var m = try build(a, "p.pack", "abc", 8);
    defer m.free(a);
    try testing.expectEqual(@as(usize, 1), m.pieceCount());
    try testing.expectEqual(@as(usize, 3), m.total_len);
    const r = m.pieceRange(0);
    try testing.expectEqual(@as(usize, 3), r.end - r.start);
}
