//! git-remote-gittorrent — drop-in replacement for upstream's helper.
//! git invokes: git-remote-gittorrent <remote-name> <url>
//! Requires GT_BOOTSTRAP (via env) to join the DHT.

const std = @import("std");
const helper = @import("core").helper;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const url = blk: {
        var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
        defer args.deinit();
        _ = args.skip(); // argv0
        _ = args.skip(); // remote name (unused)
        break :blk args.next() orelse return error.BadHelperArgs;
    };
    const raw_bootstrap: []const u8 = if (init.environ_map.get("GT_BOOTSTRAP")) |v| v else "";
    // The spawned `git index-pack --stdin` inherits GIT_DIR straight
    // from git; no path handling of our own.
    try helper.runHelperMain(init.gpa, io, url, raw_bootstrap);
}
