//! Bencode — the wire encoding used by BitTorrent (BEP 3) and by
//! GitTorrent's extensions: DHT KRPC messages (BEP 5), DHT stored
//! values and signatures (BEP 44), and peer-wire extension messages
//! (BEP 10), including upstream's `ut_gittorrent` payloads.
//!
//! Wire rules (BEP 3 "bencoding"):
//!   integers:  `i<digits>e`, e.g. `i42e`. No leading zeros, no `-0`.
//!   strings:   `<len>:<bytes>` — byte oriented; bytes may contain
//!              NULs and need not be valid UTF-8.
//!   lists:     `l<value>*e`.
//!   dicts:     `d<key><value>*e`; keys are byte strings. Canonical
//!              dicts — the ones used to compute infohashes and BEP 44
//!              signatures — list keys in lexicographic byte order
//!              without duplicates.
//!
//! The decoder is deliberately lenient about dict key ordering, since
//! real-world torrents routinely violate canonical ordering; the
//! encoder takes a `canonical` flag that sorts dict keys, so hash and
//! signature computations stay deterministic.

const std = @import("std");

/// Deepest nesting the decoder and encoder will follow. Keeps hostile
/// wire input from blowing the call stack (bencode has no depth limit
/// intrinsic — every real implementation must draw one).
pub const max_depth: usize = 64;

pub const DecodeError = error{
    UnexpectedEnd,
    UnexpectedByte,
    ExpectedE,
    ExpectedColon,
    LeadingZero,
    NegativeZero,
    InvalidInt,
    InvalidStringLen,
    DictKeyNotString,
    TrailingBytes,
    NestedTooDeep,
    OutOfMemory,
};

pub const EncodeError = error{
    NestedTooDeep,
    OutOfMemory,
};

/// One bencode value. `str` slices are raw bytes (not UTF-8
/// guaranteed); decoded values alias the caller's input buffer.
pub const Value = union(enum) {
    int: i64,
    str: []const u8,
    list: []const Value,
    dict: []const KV,
};

pub const KV = struct {
    key: []const u8,
    val: Value,
};

/// Decodes exactly one complete bencode value covering all of `input`.
/// The returned value aliases `input`.
pub fn decode(allocator: std.mem.Allocator, input: []const u8) DecodeError!Value {
    var d = Decoder{ .allocator = allocator, .input = input };
    const v = try d.decodeValue(0);
    if (d.pos != input.len) return error.TrailingBytes;
    return v;
}

const Decoder = struct {
    allocator: std.mem.Allocator,
    input: []const u8,
    pos: usize = 0,

    fn decodeValue(self: *Decoder, depth: usize) DecodeError!Value {
        if (depth > max_depth) return error.NestedTooDeep;
        if (self.pos >= self.input.len) return error.UnexpectedEnd;
        switch (self.input[self.pos]) {
            'i' => return self.decodeInt(),
            '0'...'9' => return self.decodeStr(),
            'l' => return self.decodeList(depth),
            'd' => return self.decodeDict(depth),
            else => return error.UnexpectedByte,
        }
    }

    fn findByteFrom(self: *Decoder, start: usize, byte: u8) ?usize {
        var i = start;
        while (i < self.input.len) : (i += 1) {
            if (self.input[i] == byte) return i;
        }
        return null;
    }

    /// `i<digits>e`; digits may carry a single leading `-`.
    fn decodeInt(self: *Decoder) DecodeError!Value {
        const end = self.findByteFrom(self.pos + 1, 'e') orelse return error.ExpectedE;
        const body = self.input[self.pos + 1 .. end];
        self.pos = end + 1;

        if (body.len == 0) return error.InvalidInt;
        if (body[0] == '+') return error.InvalidInt; // parseInt would accept it; BEP 3 does not
        const negative = body[0] == '-';
        const digits = if (negative) body[1..] else body;
        if (digits.len == 0) return error.InvalidInt;
        if (digits[0] == '0') {
            // "i0e" is the only legal zero form.
            if (digits.len > 1) return error.LeadingZero;
            if (negative) return error.NegativeZero;
            return .{ .int = 0 };
        }
        const mag = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidInt;
        if (negative) {
            if (mag > @as(u64, 1) << 63) return error.InvalidInt;
            if (mag == @as(u64, 1) << 63) return .{ .int = std.math.minInt(i64) };
            return .{ .int = -@as(i64, @intCast(mag)) };
        }
        if (mag > std.math.maxInt(i64)) return error.InvalidInt;
        return .{ .int = @intCast(mag) };
    }

    /// `<len>:<bytes>`
    fn decodeStr(self: *Decoder) DecodeError!Value {
        const colon = self.findByteFrom(self.pos, ':') orelse return error.ExpectedColon;
        const digits = self.input[self.pos..colon];
        if (digits.len == 0) return error.InvalidStringLen;
        if (digits.len > 1 and digits[0] == '0') return error.LeadingZero;
        const n = std.fmt.parseInt(usize, digits, 10) catch return error.InvalidStringLen;
        // Bounds check in subtraction form: `colon + 1 + n` could wrap for a
        // huge declared length.
        const avail = self.input.len - (colon + 1);
        if (n > avail) return error.UnexpectedEnd;
        const bytes = self.input[colon + 1 .. colon + 1 + n];
        self.pos = colon + 1 + n;
        return .{ .str = bytes };
    }

    fn decodeList(self: *Decoder, depth: usize) DecodeError!Value {
        self.pos += 1; // consume 'l'
        var items: std.ArrayList(Value) = .empty;
        errdefer items.deinit(self.allocator);
        while (true) {
            if (self.pos >= self.input.len) return error.UnexpectedEnd;
            if (self.input[self.pos] == 'e') {
                self.pos += 1;
                return .{ .list = try items.toOwnedSlice(self.allocator) };
            }
            try items.append(self.allocator, try self.decodeValue(depth + 1));
        }
    }

    fn decodeDict(self: *Decoder, depth: usize) DecodeError!Value {
        self.pos += 1; // consume 'd'
        var kvs: std.ArrayList(KV) = .empty;
        errdefer kvs.deinit(self.allocator);
        while (true) {
            if (self.pos >= self.input.len) return error.UnexpectedEnd;
            if (self.input[self.pos] == 'e') {
                self.pos += 1;
                return .{ .dict = try kvs.toOwnedSlice(self.allocator) };
            }
            const key = try self.decodeValue(depth + 1);
            if (key != .str) return error.DictKeyNotString;
            const val = try self.decodeValue(depth + 1);
            try kvs.append(self.allocator, .{ .key = key.str, .val = val });
        }
    }
};

/// Encodes `value` into freshly owned memory. With `canonical = true`
/// dict keys are emitted in lexicographic byte order (required for
/// infohashes and BEP 44 signatures); otherwise dict order is
/// preserved as given.
pub fn encode(allocator: std.mem.Allocator, value: Value, canonical: bool) EncodeError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try encodeValue(allocator, &out, value, 0, canonical);
    return out.toOwnedSlice(allocator);
}

/// Convenience wrapper for the canonical forms the protocol layer needs.
pub fn encodeCanonical(allocator: std.mem.Allocator, value: Value) EncodeError![]u8 {
    return encode(allocator, value, true);
}

fn encodeValue(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: Value,
    depth: usize,
    canonical: bool,
) EncodeError!void {
    if (depth > max_depth) return error.NestedTooDeep;
    switch (value) {
        .int => |x| {
            try out.append(allocator, 'i');
            var buf: [24]u8 = undefined; // fits any i64 plus sign
            const s = std.fmt.bufPrint(&buf, "{d}", .{x}) catch unreachable;
            try out.appendSlice(allocator, s);
            try out.append(allocator, 'e');
        },
        .str => |s| try encodeStr(allocator, out, s),
        .list => |items| {
            try out.append(allocator, 'l');
            for (items) |item| try encodeValue(allocator, out, item, depth + 1, canonical);
            try out.append(allocator, 'e');
        },
        .dict => |entries| {
            try out.append(allocator, 'd');
            if (canonical and entries.len > 1) {
                const sorted = try allocator.dupe(KV, entries);
                defer allocator.free(sorted);
                std.mem.sort(KV, sorted, {}, kvLess);
                for (sorted) |kv| {
                    try encodeStr(allocator, out, kv.key);
                    try encodeValue(allocator, out, kv.val, depth + 1, canonical);
                }
            } else {
                for (entries) |kv| {
                    try encodeStr(allocator, out, kv.key);
                    try encodeValue(allocator, out, kv.val, depth + 1, canonical);
                }
            }
            try out.append(allocator, 'e');
        },
    }
}

fn encodeStr(allocator: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) EncodeError!void {
    var buf: [20]u8 = undefined; // usize decimal: at most 20 digits on 64-bit
    const len_digits = std.fmt.bufPrint(&buf, "{d}", .{s.len}) catch unreachable;
    try out.appendSlice(allocator, len_digits);
    try out.append(allocator, ':');
    try out.appendSlice(allocator, s);
}

fn kvLess(_: void, a: KV, b: KV) bool {
    return std.mem.order(u8, a.key, b.key) == .lt;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "roundtrip and canonical dict ordering" {
    const a = testing.allocator;
    const raw = "d1:bi1e1:ali2eee"; // unsorted keys, nested list
    const v = try decode(a, raw);
    defer {
        a.free(v.dict[1].val.list); // inner list owns a slice
        a.free(v.dict);
    }

    const canon = try encodeCanonical(a, v);
    defer a.free(canon);
    try testing.expectEqualStrings("d1:ali2ee1:bi1ee", canon);

    const plain = try encode(a, v, false);
    defer a.free(plain);
    try testing.expectEqualStrings(raw, plain);
}

test "integers" {
    const a = testing.allocator;
    // legal extremes survive a roundtrip
    const vmax = try decode(a, "i9223372036854775807e");
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), vmax.int);
    const vmin = try decode(a, "i-9223372036854775808e");
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), vmin.int);
    const zero = try decode(a, "i0e");
    try testing.expectEqual(@as(i64, 0), zero.int);

    try testing.expectError(error.LeadingZero, decode(a, "i00e"));
    try testing.expectError(error.LeadingZero, decode(a, "i01e"));
    try testing.expectError(error.NegativeZero, decode(a, "i-0e"));
    try testing.expectError(error.InvalidInt, decode(a, "ie"));
    try testing.expectError(error.InvalidInt, decode(a, "i- e"));
    try testing.expectError(error.InvalidInt, decode(a, "i+1e"));
    try testing.expectError(error.InvalidInt, decode(a, "i9223372036854775808e"));
    try testing.expectError(error.ExpectedE, decode(a, "i12"));
}

test "strings" {
    const a = testing.allocator;
    const s = try decode(a, "5:hello");
    try testing.expectEqualStrings("hello", s.str);
    const empty = try decode(a, "0:");
    try testing.expectEqual(@as(usize, 0), empty.str.len);
    // bytes are not UTF-8 in general
    const raw_bytes = try decode(a, "3:\x00\xff\x01");
    try testing.expectEqual(@as(usize, 3), raw_bytes.str.len);

    try testing.expectError(error.UnexpectedEnd, decode(a, "4:abc"));
    try testing.expectError(error.LeadingZero, decode(a, "04:abc"));
    // a non-digit where the length belongs never even reaches the length parser
    try testing.expectError(error.UnexpectedByte, decode(a, "-1:abc"));
    try testing.expectError(error.ExpectedColon, decode(a, "12x"));
    // a length that does not even fit in usize maps to InvalidStringLen…
    try testing.expectError(error.InvalidStringLen, decode(a, "999999999999999999999:ab"));
    // …while one that fits but exceeds the input must not wrap the bounds check
    try testing.expectError(error.UnexpectedEnd, decode(a, "18446744073709551615:ab"));
}

test "lists and dicts" {
    const a = testing.allocator;
    const v = try decode(a, "l1:al2:abee");
    defer {
        a.free(v.list[1].list);
        a.free(v.list);
    }
    try testing.expectEqual(@as(usize, 2), v.list.len);
    try testing.expectEqual(@as(usize, 1), v.list[1].list.len);
    try testing.expectEqualStrings("ab", v.list[1].list[0].str);

    // Build the dict programmatically (bencode literals are easy to mistype).
    const entries = [_]KV{
        .{ .key = "key", .val = .{ .int = 42 } },
        .{ .key = "ab", .val = .{ .str = "s" } },
    };
    const enc = try encodeCanonical(a, .{ .dict = &entries });
    defer a.free(enc);
    try testing.expectEqualStrings("d2:ab1:s3:keyi42ee", enc);

    const d = try decode(a, enc);
    defer a.free(d.dict);
    try testing.expectEqual(@as(usize, 2), d.dict.len);
    try testing.expectEqualStrings("ab", d.dict[0].key);
    try testing.expectEqualStrings("s", d.dict[0].val.str);
    try testing.expectEqualStrings("key", d.dict[1].key);
    try testing.expectEqual(@as(i64, 42), d.dict[1].val.int);

    try testing.expectError(error.DictKeyNotString, decode(a, "di1ei2ee"));
    try testing.expectError(error.UnexpectedEnd, decode(a, "l1:a"));
    try testing.expectError(error.TrailingBytes, decode(a, "i1ei2e"));
    try testing.expectError(error.UnexpectedByte, decode(a, "x"));
    try testing.expectError(error.UnexpectedEnd, decode(a, ""));
}

test "deep nesting is rejected" {
    const a = testing.allocator;
    // 66 open lists push the decoder one level past max_depth.
    var buf: [220]u8 = undefined;
    for (0..max_depth + 2) |i| buf[i] = 'l';
    for (max_depth + 2..2 * max_depth + 4) |i| buf[i] = 'e';
    const v = buf[0 .. 2 * max_depth + 4];
    try testing.expectError(error.NestedTooDeep, decode(a, v));
}

test "encode basics" {
    const a = testing.allocator;
    const out = try encodeCanonical(a, .{ .list = &[_]Value{
        .{ .int = -3 },
        .{ .str = "hi" },
        .{ .list = &[_]Value{} },
        .{ .dict = &[_]KV{} },
    } });
    defer a.free(out);
    try testing.expectEqualStrings("li-3e2:hiledee", out);
}

test "golden vectors generated by the python reference" {
    // tools/gen_bencode_vectors.py encodes a corpus with an independent
    // bencode implementation; both must agree byte-for-byte on canonical
    // output, and '!' vectors must be rejected by the decoder.
    const raw = @embedFile("bencode_vectors.txt");
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var lines = std.mem.splitScalar(u8, raw, '\n');
    var checked: usize = 0;
    while (lines.next()) |line_full| {
        const line = std.mem.trim(u8, line_full, " \t\r");
        if (line.len == 0) continue;
        var invalid = false;
        var body = line;
        if (line[0] == '#') continue;
        if (line[0] == '!') {
            invalid = true;
            body = line[1..];
        }
        const hash_at = std.mem.indexOfScalar(u8, body, '#') orelse return error.TestUnexpectedResult;
        const hex = std.mem.trim(u8, body[0..hash_at], " \t");
        var buf: [4096]u8 = undefined;
        if (hex.len % 2 != 0 or hex.len / 2 > buf.len) return error.TestUnexpectedResult;
        const wire = buf[0 .. hex.len / 2];
        _ = std.fmt.hexToBytes(wire, hex) catch return error.TestUnexpectedResult;
        checked += 1;

        if (invalid) {
            const maybe = decode(arena, wire);
            if (maybe) |_| return error.TestExpectedError else |_| {}
        } else {
            const v = try decode(arena, wire);
            const canonical = try encodeCanonical(arena, v);
            try testing.expectEqualSlices(u8, wire, canonical);
        }
    }
    try testing.expect(checked > 30);
}

test "decoder survives structurally-biased fuzzing" {
    // Arbitrary network traffic must never panic, hang, or unbound the
    // decoder. The alphabet is biased toward bencode structural bytes.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var rng_state: u64 = 0x853c49e6748fea9b;
    var round: usize = 0;
    while (round < 4000) : (round += 1) {
        var buf: [512]u8 = undefined;
        const len: usize = @intCast((nextFuzzRand(&rng_state) % 300) + 1);
        const alphabet = "idel0123456789:-e";
        for (buf[0..len]) |*c| {
            c.* = alphabet[nextFuzzRand(&rng_state) % alphabet.len];
        }
        const maybe = decode(arena, buf[0..len]);
        if (maybe) |v| {
            // A successful decode must always re-encode: the decoder's
            // depth cap and the encoder's match by construction.
            const re = try encodeCanonical(arena, v);
            try testing.expect(re.len > 0);
        } else |_| {}
    }
}

fn nextFuzzRand(state: *u64) u64 {
    var x = state.*;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state.* = x;
    return x *% 0x2545F4914F6CDD1D;
}
