//! gt — GitTorrent, ported to Zig.
//!
//! A native reimplementation of cjb/GitTorrent v0.1.9: peer-to-peer
//! sharing of git repositories announced on the BitTorrent mainline
//! DHT. See docs/STUDY.md for the protocol analysis and docs/PLAN.md
//! for the milestone plan.

const std = @import("std");
const bencode = @import("bencode.zig");

pub const version = "0.1.0";

const usage_text =
    \\gt — GitTorrent, ported to Zig (upstream: cjb/GitTorrent, MIT)
    \\
    \\subcommands:
    \\  help       show this text
    \\  version    print the version
    \\  daemon     serve local git repos over GitTorrent (planned: M5)
    \\  fetch      fetch a repo over GitTorrent (planned: M5)
    \\
;

fn emit(io: std.Io, file: std.Io.File, data: []const u8) void {
    std.Io.File.writeStreamingAll(file, io, data) catch {};
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();

    const io = init.io;
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();

    if (!args.skip()) {
        emit(io, stdout, usage_text);
        return;
    }
    const argv1 = args.next();
    const cmd: []const u8 = argv1 orelse "";

    if (cmd.len == 0 or std.mem.eql(u8, cmd, "help")) {
        emit(io, stdout, usage_text);
        return;
    }
    if (std.mem.eql(u8, cmd, "version")) {
        emit(io, stdout, "gt " ++ version ++ "\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "daemon") or std.mem.eql(u8, cmd, "fetch")) {
        var buf: [160]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &buf,
            "gt: subcommand '{s}' is not implemented yet; see docs/PLAN.md\n",
            .{cmd},
        ) catch "gt: subcommand not implemented yet; see docs/PLAN.md\n";
        emit(io, stderr, msg);
        std.process.exit(2);
    }

    var buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &buf,
        "gt: unknown subcommand '{s}'\n\n{s}",
        .{ cmd, usage_text },
    ) catch usage_text;
    emit(io, stderr, msg);
    std.process.exit(1);
}

test {
    // Pull in modules so their unit tests run with `zig build test`.
    _ = bencode;
    _ = @import("dht.zig");
    _ = @import("wire.zig");
    _ = @import("bep44.zig");
    _ = @import("packdriver.zig");
    _ = @import("metainfo.zig");
    _ = @import("profile.zig");
    // The library root runs the same test corpus from the lib entry.
    _ = @import("lib.zig");
}
