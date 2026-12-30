//! Opt-in NAT-PMP leases for a publisher's DHT and peer-wire listeners.
const std = @import("std");
const Io = std.Io;
const net = Io.net;

const Lease = struct {
    port: u16,
    seconds: u32,
};

fn response(bytes: []const u8, op: u8, local: u16) !Lease {
    if (bytes.len != 16 or bytes[0] != 0 or bytes[1] != op + 128 or
        std.mem.readInt(u16, bytes[8..10], .big) != local) return error.InvalidMapping;
    if (std.mem.readInt(u16, bytes[2..4], .big) != 0) return error.MappingDenied;
    const port = std.mem.readInt(u16, bytes[10..12], .big);
    const seconds = std.mem.readInt(u32, bytes[12..16], .big);
    if (port == 0 or seconds < 10) return error.InvalidMapping;
    return .{ .port = port, .seconds = seconds };
}

fn request(io: Io, gateway: net.IpAddress, op: u8, local: u16, preferred: u16) !Lease {
    const socket = try net.IpAddress.bind(&.{ .ip4 = net.Ip4Address.unspecified(0) }, io, .{ .mode = .dgram });
    defer socket.close(io);
    var packet = [_]u8{0} ** 12;
    packet[1] = op;
    std.mem.writeInt(u16, packet[4..6], local, .big);
    std.mem.writeInt(u16, packet[6..8], preferred, .big);
    std.mem.writeInt(u32, packet[8..12], 120, .big);
    var buf: [64]u8 = undefined;
    for ([_]u32{ 250, 500, 1000, 2000 }) |ms| {
        try socket.send(io, &gateway, &packet);
        const msg = socket.receiveTimeout(io, &buf, .{ .duration = .{ .raw = Io.Duration.fromMilliseconds(ms), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        if (!msg.from.eql(&gateway)) continue;
        return response(msg.data, op, local);
    }
    return error.MappingTimeout;
}

pub const Ports = struct { udp: u16, tcp: u16 };

pub fn start(io: Io, address: []const u8, local: Ports) !Ports {
    const gateway = net.IpAddress{ .ip4 = try net.Ip4Address.parse(address, 5351) };
    const udp = try request(io, gateway, 1, local.udp, 0);
    const tcp = try request(io, gateway, 2, local.tcp, 0);
    const external = Ports{ .udp = udp.port, .tcp = tcp.port };
    const worker = try std.Thread.spawn(.{}, renew, .{ io, gateway, local, external, @min(udp.seconds, tcp.seconds) });
    worker.detach();
    return external;
}

// A changed endpoint requires a new publication banner. Fail closed
// instead of continuing to advertise a port now assigned to another host.
fn renew(io: Io, gateway: net.IpAddress, local: Ports, external: Ports, lifetime: u32) void {
    var seconds = lifetime;
    while (true) {
        io.sleep(.fromMilliseconds(@as(i64, seconds) * 500), .awake) catch break;
        const udp = request(io, gateway, 1, local.udp, external.udp) catch break;
        const tcp = request(io, gateway, 2, local.tcp, external.tcp) catch break;
        if (udp.port != external.udp or tcp.port != external.tcp) break;
        seconds = @min(udp.seconds, tcp.seconds);
    }
    std.log.err("NAT-PMP lease lost or reassigned, stopping seeder", .{});
    std.process.exit(1);
}

test "mapping response must acknowledge the correct protocol and port" {
    const t = std.testing;
    var bytes = [_]u8{ 0, 129, 0, 0, 0, 0, 0, 0, 0, 80, 1, 0, 0, 0, 0, 120 };
    try t.expectEqual(@as(u16, 256), (try response(&bytes, 1, 80)).port);
    try t.expectError(error.InvalidMapping, response(&bytes, 2, 80));
    try t.expectError(error.InvalidMapping, response(&bytes, 1, 81));
    bytes[3] = 2;
    try t.expectError(error.MappingDenied, response(&bytes, 1, 80));
}
