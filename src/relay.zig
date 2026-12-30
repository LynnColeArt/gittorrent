//! One outbound SSH session per seeder. The remote can reach only the
//! peer listener and the read-only DHT handler. No repository is staged.
const std = @import("std");
const Dht = @import("dht.zig").Dht;
const Io = std.Io;
const bridge = @embedFile("relay.py");
const Ports = @import("nat_pmp.zig").Ports;

pub fn start(alloc: std.mem.Allocator, io: Io, node: *Dht, host: []const u8, local_port: u16, ports: Ports) !Ports {
    if (host.len == 0 or host[0] == '-') return error.BadRelay;
    @setEvalBranchQuota(10000);
    comptime std.debug.assert(std.mem.indexOfScalar(u8, bridge, '\'') == null);
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const path = try std.fmt.allocPrint(alloc, "/tmp/hav-{s}.sock", .{std.fmt.bytesToHex(nonce, .lower)});
    defer alloc.free(path);
    const forward = try std.fmt.allocPrint(alloc, "{s}:127.0.0.1:{d}", .{ path, local_port });
    defer alloc.free(forward);
    const cmd = try std.fmt.allocPrint(alloc, "python3 -I -u -c '{s}' {s} {d} {d}", .{ bridge, path, ports.udp, ports.tcp });
    defer alloc.free(cmd);
    var child = try std.process.spawn(io, .{
        .argv = &.{ "ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oExitOnForwardFailure=yes", "-oConnectTimeout=5", "-oServerAliveInterval=15", "-oServerAliveCountMax=2", "-oControlPath=none", "-R", forward, "--", host, cmd },
        .stdin = .pipe,
        .stdout = .pipe,
    });
    errdefer child.kill(io);
    var banner: [4]u8 = undefined;
    var reader = child.stdout.?.readerStreaming(io, &.{});
    try reader.interface.readSliceAll(&banner);
    const assigned = Ports{ .udp = std.mem.readInt(u16, banner[0..2], .big), .tcp = std.mem.readInt(u16, banner[2..4], .big) };
    if (assigned.udp == 0 or assigned.tcp == 0 or
        (ports.udp != 0 and assigned.udp != ports.udp) or (ports.tcp != 0 and assigned.tcp != ports.tcp)) return error.BadRelay;
    const thread = try std.Thread.spawn(.{}, pump, .{ node, io, child });
    thread.detach();
    return assigned;
}

fn pump(node: *Dht, io: Io, child: std.process.Child) void {
    var buffer: [8192]u8 = undefined;
    var reader = child.stdout.?.readerStreaming(io, &buffer);
    var data: [4096]u8 = undefined;
    var header: [2]u8 = undefined;
    while (true) {
        reader.interface.readSliceAll(&header) catch break;
        const size = std.mem.readInt(u16, &header, .big);
        if (size > data.len) break;
        reader.interface.readSliceAll(data[0..size]) catch break;
        var arena = std.heap.ArenaAllocator.init(node.alloc);
        defer arena.deinit();
        const result = node.relayReply(arena.allocator(), data[0..size]) catch &.{};
        std.mem.writeInt(u16, &header, @intCast(result.len), .big);
        child.stdin.?.writeStreamingAll(io, &header) catch break;
        if (result.len > 0) child.stdin.?.writeStreamingAll(io, result) catch break;
    }
    std.log.err("relay disconnected, stopping seeder", .{});
    std.process.exit(1);
}
