const std = @import("std");
const hex = @import("hex.zig");

pub const Format = enum {
    sha1,
    sha256,

    pub fn width(self: Format) usize {
        return switch (self) {
            .sha1 => 40,
            .sha256 => 64,
        };
    }
};

pub fn format(value: []const u8) error{InvalidObjectId}!Format {
    const algorithm: Format = switch (value.len) {
        40 => .sha1,
        64 => .sha256,
        else => return error.InvalidObjectId,
    };
    for (value) |byte| if (!std.ascii.isHex(byte)) return error.InvalidObjectId;
    return algorithm;
}

pub const Id = struct {
    bytes: [64]u8 = @splat(0),
    algorithm: Format,

    pub fn parse(value: []const u8) error{InvalidObjectId}!Id {
        var result: Id = .{ .algorithm = try format(value) };
        for (value, 0..) |byte, i| result.bytes[i] = std.ascii.toLower(byte);
        return result;
    }

    pub fn text(self: *const Id) []const u8 {
        return self.bytes[0..self.algorithm.width()];
    }

    /// DHT and peer-wire handshakes identify a rendezvous, not a Git object.
    /// Keep legacy SHA-1 rendezvous keys and use a separate 160-bit routing
    /// key for SHA-256. The subsequent ask and all Git checks use the full ID.
    pub fn rendezvous(self: *const Id) [20]u8 {
        if (self.algorithm == .sha1) {
            var key: [20]u8 = undefined;
            hex.decodeBytes20(&key, self.bytes[0..40]) catch unreachable;
            return key;
        }
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("gittorrent:git-sha256\x00");
        hash.update(self.text());
        return hash.finalResult()[0..20].*;
    }
};
