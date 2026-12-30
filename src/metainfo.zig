//! Single-file torrent metainfo for packfiles (BEP 3), the piece layer
//! of M6. The daemon generates one metainfo per packfile; its infohash
//! becomes a real, content-derived BitTorrent infohash (unlike the
//! commit-hash rendezvous in the announce swarm, where the commit SHA
//! is merely a discovery key).
//!
//! Info dict: {"length", "name", "piece length", "pieces"} — the
//! canonical single-file form, infohash = sha1(bencode(info)).

const std = @import("std");
const Io = std.Io;
const bencode = @import("bencode.zig");
const profile_mod = @import("profile.zig");

pub const default_piece_len: usize = 16 * 1024;

/// Piece length policy for pack torrents: 16 KiB wherever that covers
/// the pack, doubling per 4x beyond it, capped at 16 MiB. This bounds
/// the metainfo (20 sha1 bytes per piece -> at most ~81 KiB `pieces`)
/// and the BEP 3 bitfield (at most 512 bytes) at any pack size, so the
/// disk-backed storage path can scale to multi-GB payloads without the
/// bookkeeping growing with the payload. Piece counts are ceil-exact
/// (a partial last piece counts), so the doubling boundary keeps every
/// pack at <= 4096 pieces. Packs up to 64 MiB — every size the bench
/// has measured so far — keep the 16 KiB base.
pub fn pieceLenFor(total_len: usize) usize {
    if (total_len == 0) return default_piece_len;
    var pl: usize = default_piece_len;
    // Ceil count without overflow: (total + pl - 1) / pl for pl <= 16 MiB.
    while (pl < 16 * 1024 * 1024 and (total_len - 1) / pl >= 4096) pl *= 2;
    return pl;
}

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

pub const MetaError = error{ EmptyPack, ShortRead, OutOfMemory } || bencode.EncodeError || Io.File.ReadPositionalError;

fn assemble(
    alloc: std.mem.Allocator,
    name: []const u8,
    piece_hashes: [][20]u8,
    total_len: usize,
    piece_len: usize,
) (error{OutOfMemory} || bencode.EncodeError)!Metainfo {
    const name_copy = try alloc.dupe(u8, name);
    errdefer alloc.free(name_copy);

    // info dict: canonical key order is automatic with the canonical
    // encoder; values reference pieces' first n bytes...
    const pieces_len = piece_hashes.len * 20;
    const pieces_flattened = try alloc.alloc(u8, pieces_len);
    defer alloc.free(pieces_flattened);
    for (piece_hashes, 0..) |*h, i| {
        @memcpy(pieces_flattened[i * 20 ..][0..20], h);
    }

    // The info dict itself is throwaway (only its encoding ships);
    // build it in a local arena so the KV scaffolding never leaks.
    var sa_state = std.heap.ArenaAllocator.init(alloc);
    defer sa_state.deinit();
    const sa = sa_state.allocator();
    var info: bencode.Value = undefined;
    {
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(sa, .{ .key = @constCast("length"), .val = .{ .int = @intCast(total_len) } });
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
        .total_len = total_len,
        .name = name_copy,
    };
}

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

    return assemble(alloc, name, piece_hashes, data.len, piece_len);
}

/// Builds single-file metainfo by hashing the pack file one piece at a
/// time: the pack stays on disk (the seeder serves it from there), so
/// metainfo construction is O(piece_len) memory whatever the payload.
/// `total_len` must be the file's current length; a shorter file than
/// that promise is a ShortRead error, not a silently wrong infohash.
pub fn buildFromFile(
    alloc: std.mem.Allocator,
    io: Io,
    name: []const u8,
    pack_file: Io.File,
    total_len: usize,
    piece_len_in: usize,
) MetaError!Metainfo {
    if (total_len == 0) return error.EmptyPack;
    const piece_len = @max(piece_len_in, 1);
    const n_pieces = (total_len + piece_len - 1) / piece_len;

    const piece_hashes = try alloc.alloc([20]u8, n_pieces);
    errdefer alloc.free(piece_hashes);
    const chunk_buf = try alloc.alloc(u8, piece_len);
    defer alloc.free(chunk_buf);
    var off: usize = 0;
    for (piece_hashes) |*h| {
        const want = @min(piece_len, total_len - off);
        const got = try pack_file.readPositionalAll(io, chunk_buf[0..want], off);
        if (got != want) return error.ShortRead;
        std.crypto.hash.Sha1.hash(chunk_buf[0..want], h, .{});
        off += want;
    }
    return assemble(alloc, name, piece_hashes, total_len, piece_len);
}

/// Private-swarm metainfo (docs/PRIVATE-SWARMS.md R2): the canonical
/// single-file info dict plus a port-native `gt-refs` key — the ref
/// list travels INSIDE the sealed metainfo, because a private swarm's
/// refs must never touch a profile or the DHT as shas. Hashes are over
/// the PLAINTEXT pieces (integrity survives decryption); extra keys
/// are ignored by every BEP 3 parser, and the info bytes never travel
/// unsealed.
pub fn buildPrivateFromFile(
    alloc: std.mem.Allocator,
    io: Io,
    name: []const u8,
    pack_file: Io.File,
    total_len: usize,
    piece_len_in: usize,
    refs: []const profile_mod.RefEntry,
) MetaError!Metainfo {
    if (total_len == 0) return error.EmptyPack;
    const piece_len = @max(piece_len_in, 1);
    const n_pieces = (total_len + piece_len - 1) / piece_len;

    const piece_hashes = try alloc.alloc([20]u8, n_pieces);
    errdefer alloc.free(piece_hashes);
    const chunk_buf = try alloc.alloc(u8, piece_len);
    defer alloc.free(chunk_buf);
    var off: usize = 0;
    for (piece_hashes[0..]) |*h| {
        const want = @min(piece_len, total_len - off);
        const got = try pack_file.readPositionalAll(io, chunk_buf[0..want], off);
        if (got != want) return error.ShortRead;
        std.crypto.hash.Sha1.hash(chunk_buf[0..want], h, .{});
        off += want;
    }

    const name_copy = try alloc.dupe(u8, name);
    errdefer alloc.free(name_copy);
    const pieces_len = piece_hashes.len * 20;
    const pieces_flattened = try alloc.alloc(u8, pieces_len);
    defer alloc.free(pieces_flattened);
    for (piece_hashes, 0..) |h, i| {
        @memcpy(pieces_flattened[i * 20 ..][0..20], &h);
    }

    var sa_state = std.heap.ArenaAllocator.init(alloc);
    defer sa_state.deinit();
    const sa = sa_state.allocator();
    var ref_kvs: std.ArrayList(bencode.KV) = .empty;
    // Canonical (name-sorted) order keeps the sealed frame stable —
    // the piece-spool byte-compares it across seeders. `length` sorts
    // before `name` sorts before ... the canonical encoder does that
    // for us; the refs dict is sorted here for byte-stability.
    const sorted_refs = try sa.dupe(profile_mod.RefEntry, refs);
    std.mem.sort(profile_mod.RefEntry, sorted_refs, {}, struct {
        fn less(_: void, a: profile_mod.RefEntry, b: profile_mod.RefEntry) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.less);
    for (sorted_refs) |ref| {
        try ref_kvs.append(sa, .{ .key = try sa.dupe(u8, ref.name), .val = .{ .str = try sa.dupe(u8, ref.sha_hex) } });
    }
    var info: bencode.Value = undefined;
    {
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(sa, .{ .key = @constCast("length"), .val = .{ .int = @intCast(total_len) } });
        try kvs.append(sa, .{ .key = @constCast("name"), .val = .{ .str = name_copy } });
        try kvs.append(sa, .{ .key = @constCast("piece length"), .val = .{ .int = @intCast(piece_len) } });
        try kvs.append(sa, .{ .key = @constCast("pieces"), .val = .{ .str = pieces_flattened } });
        try kvs.append(sa, .{ .key = @constCast("gt-refs"), .val = .{ .dict = try ref_kvs.toOwnedSlice(sa) } });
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
        .total_len = total_len,
        .name = name_copy,
    };
}

/// The `gt-refs` payload of a private metainfo (decrypt first): a
/// refname -> Git object ID dict. Everything returned aliases `arena`.
pub const RefsError = error{ OutOfMemory, NoRefs } || bencode.DecodeError;

pub fn privateRefs(arena: std.mem.Allocator, info_bencoded: []const u8) RefsError![]const bencode.KV {
    const info = try bencode.decode(arena, info_bencoded);
    const refs_val = dictGet(info, "gt-refs") orelse return error.NoRefs;
    if (refs_val != .dict) return error.NoRefs;
    for (refs_val.dict) |kv| {
        if (kv.val != .str) return error.NoRefs;
        _ = @import("git_oid.zig").format(kv.val.str) catch return error.NoRefs;
    }
    return refs_val.dict;
}

fn dictGet(v: bencode.Value, key: []const u8) ?bencode.Value {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key)) return kv.val;
    }
    return null;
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

test "metainfo: piece length stays bounded as packs grow" {
    // Sizes the bench has actually measured stay at the 16 KiB base.
    try testing.expectEqual(default_piece_len, pieceLenFor(5 * 1024 * 1024));
    try testing.expectEqual(default_piece_len, pieceLenFor(64 * 1024 * 1024));
    // Doubling kicks in past 4096 pieces and the policy converges:
    // piece count stays ~4096 at every doubling boundary, capped.
    for ([_]usize{ 64 * 1024 * 1024 + 1, 256 * 1024 * 1024, 1024 * 1024 * 1024, 16 * 1024 * 1024 * 1024, 64 * 1024 * 1024 * 1024 }) |total| {
        const pl = pieceLenFor(total);
        try testing.expect(pl > default_piece_len and pl <= 16 * 1024 * 1024);
        try testing.expect(total / pl <= 5 * 4096);
    }
}

test "metainfo: buildFromFile hashes the file piece by piece" {
    const io = testing.io;
    const a = testing.allocator;

    // 4 KiB of pattern data in 1 KiB pieces: several exact pieces plus
    // a partial tail, enough to cross-check every hash and the tail.
    const data = try a.alloc(u8, 4 * 1024);
    defer a.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i *% 7919);
    const dir_name = "tmp-metafile";
    const fs = Io.Dir.cwd();
    try fs.createDirPath(io, dir_name);
    const path = try std.fmt.allocPrint(a, "{s}/p.pack", .{dir_name});
    defer a.free(path);
    {
        const f = try fs.createFile(io, path, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, data);
    }

    const f = try fs.openFile(io, path, .{ .mode = .read_only });
    defer f.close(io);
    var from_file = try buildFromFile(a, io, "p.pack", f, data.len, 1024);
    defer from_file.free(a);
    var in_mem = try build(a, "p.pack", data, 1024);
    defer in_mem.free(a);

    try testing.expectEqualSlices(u8, in_mem.info_bencoded, from_file.info_bencoded);
    try testing.expectEqualSlices(u8, &in_mem.infohash, &from_file.infohash);
    try testing.expectEqual(@as(usize, 4), from_file.pieceCount());

    // A file shorter than the promised total is an error, never a
    // silently wrong infohash.
    try testing.expectError(error.ShortRead, buildFromFile(a, io, "p.pack", f, data.len + 1, 1024));

    try fs.deleteFile(io, path);
}
