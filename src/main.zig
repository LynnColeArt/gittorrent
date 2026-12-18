//! gt — GitTorrent, ported to Zig.
//!
//! A native reimplementation of cjb/GitTorrent v0.1.9: peer-to-peer
//! sharing of git repositories announced on the BitTorrent mainline
//! DHT. See docs/STUDY.md for the protocol analysis and docs/PLAN.md
//! for the milestone plan.

const std = @import("std");
const bencode = @import("bencode.zig");
const magnet = @import("magnet.zig");

pub const version = "0.1.0";

const usage_text =
    \\gt — GitTorrent, ported to Zig (upstream: cjb/GitTorrent, MIT)
    \\
    \\subcommands:
    \\  help            show this text
    \\  version         print the version
    \\  daemon          serve local git repos over GitTorrent (planned: M5)
    \\  fetch           fetch a repo over GitTorrent (planned: M5)
    \\  magnet latest   print the current magnet for a served repo
    \\                  gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]
    \\  magnet release  print a release magnet for a tag
    \\                  gt magnet release <user-key> <repo> <tag> [--via host:port]
    \\  magnet-clone    clone a pack torrent by magnet
    \\                  gt magnet-clone <magnet> <target-dir>
    \\
    \\Magnet clones bootstrap via GT_BOOTSTRAP (or --via). A magnet with
    \\x.gt.u=<publisher key> is cross-verified against that publisher's
    \\signed profile before anything transfers.
    \\
;

fn emit(io: std.Io, file: std.Io.File, data: []const u8) void {
    std.Io.File.writeStreamingAll(file, io, data) catch {};
}

/// `gt magnet latest|release ...` and `gt magnet-clone <magnet> <dir>`.
/// Publish forms print exactly one magnet line on stdout; diagnostics
/// go to stderr so pipelines stay clean.
fn magnetMain(init: std.process.Init, cmd: []const u8, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();
    const alloc = init.gpa;
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var positionals: std.ArrayList([]const u8) = .empty;
    var via: ?[]const u8 = null;
    var refname: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--via")) {
            via = args.next() orelse return failUsage(io, "--via needs a host:port");
            continue;
        }
        if (std.mem.eql(u8, arg, "--ref")) {
            refname = args.next() orelse return failUsage(io, "--ref needs a refname");
            continue;
        }
        positionals.append(arena, arg) catch return error.OutOfMemory;
    }
    const bootstrap_raw: []const u8 = via orelse (if (init.environ_map.get("GT_BOOTSTRAP")) |v| v else "");

    if (std.mem.eql(u8, cmd, "magnet-clone")) {
        if (positionals.items.len != 2) {
            return failUsage(io, "usage: gt magnet-clone <magnet-uri> <target-dir>");
        }
        const outcome = magnet.cloneFromMagnet(alloc, io, arena, positionals.items[0], positionals.items[1], bootstrap_raw) catch |e| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "gt: magnet-clone failed: {any}\n", .{e}) catch "gt: magnet-clone failed\n";
            emit(io, stderr, msg);
            std.process.exit(1);
        };
        if (outcome.publisher_verified) {
            emit(io, stderr, "gt: magnet-clone ok (publisher verified against signed profile)\n");
        } else {
            emit(io, stderr, "gt: magnet-clone ok (publisher unverified; bytes git-checked, origin anonymous)\n");
        }
        if (outcome.head_hex) |h| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "gt: head {s} at {s}\n", .{
                outcome.refname orelse "?", h[0..],
            }) catch "";
            emit(io, stderr, msg);
        }
        return;
    }

    // The form word is the first positional after the `magnet` command.
    if (positionals.items.len < 1) {
        return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]\n       gt magnet release <user-key> <repo> <tag> [--via host:port]");
    }
    const form = positionals.items[0];
    if (std.mem.eql(u8, form, "magnet-clone")) {
        return failUsage(io, "usage: gt magnet-clone <magnet-uri> <target-dir>");
    }
    if (positionals.items.len < 3) {
        return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]\n       gt magnet release <user-key> <repo> <tag> [--via host:port]");
    }
    const key_arg = positionals.items[1];
    if (key_arg.len != 40) {
        return failUsage(io, "user key must be 40 hex characters");
    }
    for (key_arg) |c| {
        if (!std.ascii.isHex(c)) return failUsage(io, "user key must be 40 hex characters");
    }
    // The profile layer wants the 40 hex characters themselves.
    var key_hex: [40]u8 = key_arg[0..40].*;
    const repo = positionals.items[2];

    var chosen_ref: ?[]const u8 = null;
    if (std.mem.eql(u8, form, "release")) {
        if (positionals.items.len != 4) {
            return failUsage(io, "usage: gt magnet release <user-key> <repo> <tag>");
        }
        chosen_ref = std.fmt.allocPrint(arena, "refs/tags/{s}", .{positionals.items[3]}) catch return error.OutOfMemory;
    } else if (std.mem.eql(u8, form, "latest")) {
        if (positionals.items.len != 3) {
            return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]");
        }
        chosen_ref = refname; // may be null: HEAD, then branches, then tags
    } else {
        return failUsage(io, "gt magnet form must be 'latest' or 'release'");
    }
    if (bootstrap_raw.len == 0) {
        return failUsage(io, "no bootstrap: pass --via host:port or set GT_BOOTSTRAP");
    }

    const res = magnet.publish(alloc, io, arena, &key_hex, repo, chosen_ref, bootstrap_raw) catch |e| {
        var buf: [96]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "gt: magnet publish failed: {any}\n", .{e}) catch "gt: magnet publish failed\n";
        emit(io, stderr, msg);
        std.process.exit(1);
    };
    // stdout: exactly one line.
    emit(io, stdout, res.magnet);
    emit(io, stdout, "\n");
    var buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "gt: magnet ready head={s} ref={s} xt={s}\n", .{
        res.head_hex[0..], res.refname, res.infohash_hex[0..],
    }) catch "";
    emit(io, stderr, msg);
}

fn failUsage(io: std.Io, message: []const u8) error{UsageFailed} {
    const stderr = std.Io.File.stderr();
    emit(io, stderr, message);
    emit(io, stderr, "\n");
    std.process.exit(2);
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

    if (std.mem.eql(u8, cmd, "magnet") or std.mem.eql(u8, cmd, "magnet-clone")) {
        return magnetMain(init, cmd, &args);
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
    _ = @import("magnet.zig");
    // The library root runs the same test corpus from the lib entry.
    _ = @import("lib.zig");
}
