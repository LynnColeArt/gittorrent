//! The hexadecimal codec for this project. There is exactly one of it.
//!
//! History justifying the module: four independent per-file hex
//! implementations produced four instances of the same paired-decode
//! bug class (char count confused with byte count, or digit values
//! stored where characters belonged). Centralized, tested with
//! round trips, malformed inputs, fixed-length hashes, and randomized
//! byte sequences, it stays dead.

const std = @import("std");

pub const Error = error{
    BadHexCharacter,
    BadHexLength,
};

/// True when `c` is a hex digit (either case).
/// Single hex digit -> value, null on anything else.
pub fn charValue(c: u8) ?u8 {
    return digit(c);
}

pub fn isHexChar(c: u8) bool {
    return digit(c) != null;
}

fn digit(c: u8) ?u8 {
    return std.fmt.charToDigit(c, 16) catch null;
}

/// Decodes hex characters `src` (any even length, either case) into
/// `out` (len == src.len / 2). Fails on odd length, non-hex
/// characters, or a destination whose byte count disagrees.
pub fn decodeCharsToBytes(out: []u8, src: []const u8) Error!void {
    if (src.len % 2 != 0 or out.len * 2 != src.len) return error.BadHexLength;
    for (src, 0..) |c, i| {
        const d = digit(c) orelse return error.BadHexCharacter;
        if (i % 2 == 0) {
            out[i / 2] = d << 4;
        } else {
            out[i / 2] |= d;
        }
    }
}

/// Encodes `src` as lowercase hex into `dst` (len == src.len * 2).
pub fn encodeBytesToChars(dst: []u8, src: []const u8) void {
    std.debug.assert(dst.len == src.len * 2);
    const digits = "0123456789abcdef";
    for (src, 0..) |b, i| {
        dst[i * 2] = digits[b >> 4];
        dst[i * 2 + 1] = digits[b & 0xf];
    }
}

/// Fixed-length helper: decodes exactly 20 bytes of content from a 40
/// hex-character slice.
pub fn decodeBytes20(out: *[20]u8, chars: *const [40]u8) Error!void {
    return decodeCharsToBytes(out, chars);
}

/// Fixed-length helper: decodes exactly `out.len` bytes from a hex
/// slice whose length must equal 2 * out.len.
pub fn decodeBytes(out: []u8, chars: []const u8) Error!void {
    return decodeCharsToBytes(out, chars);
}

/// Fixed-length helper: encodes 20 bytes into 40 lowercase hex chars.
pub fn encodeBytes20(dst: *[40]u8, src: *const [20]u8) void {
    encodeBytesToChars(dst, src);
}

/// Fixed-length helper: encodes bytes into exactly 2 * bytes.len hex
/// characters, by return value, allocated from `arena`.
pub fn encode(arena: std.mem.Allocator, src: []const u8) error{OutOfMemory}![]const u8 {
    const out = try arena.alloc(u8, src.len * 2);
    encodeBytesToChars(out, src);
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "roundtrip: fixed 20-byte vectors" {
    const vectors = [_][20]u8{
        [_]u8{0} ** 20,
        [_]u8{0xff} ** 20,
        [_]u8{0x01, 0x23} ++ [_]u8{0} ** 18,
        [_]u8{0xde, 0xad, 0xbe, 0xef} ++ [_]u8{0} ** 16,
    };
    for (vectors) |v| {
        var chars: [40]u8 = undefined;
        encodeBytes20(&chars, &v);
        var back: [20]u8 = undefined;
        try decodeBytes20(&back, &chars);
        try testing.expectEqualSlices(u8, v[0..], back[0..]);
        // decode is case-insensitive
        var upper = chars;
        var i: usize = 0;
        while (i < 40) : (i += 2) {
            if (upper[i] >= 'a') upper[i] -= 32;
        }
        var back2: [20]u8 = undefined;
        try decodeBytes20(&back2, &upper);
        try testing.expectEqualSlices(u8, v[0..], back2[0..]);
    }
}

test "malformed inputs" {
    var out: [4]u8 = undefined;
    try testing.expectError(error.BadHexLength, decodeBytes(&out, "01234567 8")); // length mismatch
    try testing.expectError(error.BadHexLength, decodeBytes(&out, "0123456")); // odd
    try testing.expectError(error.BadHexLength, decodeBytes(&out, "")); // empty
    try testing.expectError(error.BadHexCharacter, decodeBytes(&out, "0123zz67")); // non-hex
    try testing.expectError(error.BadHexCharacter, decodeBytes(&out, "zz234567"));
}

test "randomized roundtrip (deterministic LCG)" {
    var v: u32 = 0x123456;
    var buf: [64]u8 = undefined;
    var chars: [128]u8 = undefined;
    var back: [64]u8 = undefined;
    var round: usize = 0;
    while (round < 50) : (round += 1) {
        for (buf[0..]) |*b| {
            v = (v *% 1103515245 +% 12345) % 2147483648;
            b.* = @truncate(v >> 7);
        }
        encodeBytesToChars(chars[0..], buf[0..]);
        try decodeCharsToBytes(back[0..], chars[0..]);
        try testing.expectEqualSlices(u8, buf[0..], back[0..]);
    }
}

test "encode helper allocates lowercase" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const s = try encode(arena_state.allocator(), &[_]u8{ 0x0a, 0xbc, 0xff });
    try testing.expectEqualStrings("0abcff", s);
}
