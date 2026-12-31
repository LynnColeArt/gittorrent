//! Local search over signed public profiles learned during a DHT walk.
const std = @import("std");
const dht = @import("dht.zig");
const helper = @import("helper.zig");
const profile = @import("profile.zig");
const oid = @import("git_oid.zig");

const Project = struct {
    name: []const u8,
    publisher: []const u8,
    object_format: []const u8,
    live_magnet: []const u8,

    fn less(_: void, a: Project, b: Project) bool {
        const order = std.mem.order(u8, a.name, b.name);
        if (order == .eq) return std.mem.lessThan(u8, a.publisher, b.publisher);
        return order == .lt;
    }
};

pub fn run(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    var query: ?[]const u8 = null;
    var via = init.environ_map.get("GT_BOOTSTRAP") orelse "";
    var json = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, arg, "--via")) {
            via = args.next() orelse return error.MissingBootstrap;
        } else if (std.mem.eql(u8, arg, "--help")) {
            return std.Io.File.stdout().writeStreamingAll(init.io, "discover [QUERY] [--json] [--via IP:PORT,...]\n");
        } else if (query == null and !std.mem.startsWith(u8, arg, "-")) {
            query = arg;
        } else return error.InvalidArguments;
    }
    if (via.len == 0) {
        std.debug.print("Set GT_BOOTSTRAP or use --via IP:PORT to reach a discovery peer.\n", .{});
        return error.MissingBootstrap;
    }
    const arena = init.arena.allocator();
    var slot: ?*dht.Dht = null;
    try helper.ensureNode(init.gpa, init.io, &slot, via);
    const node = slot.?;
    defer {
        node.deinit();
        init.gpa.destroy(node);
    }
    const walk = try node.getPeers(dht.catalog_target, false);
    defer node.freeResult(walk);
    if (walk.responders.len == 0) return error.NoDiscoveryPeers;
    var seen: std.AutoHashMapUnmanaged(dht.NodeId, void) = .empty;
    var projects: std.ArrayList(Project) = .empty;
    for (walk.responders) |peer| {
        const root = peer.profile orelse continue;
        if (seen.count() == 32) break;
        if ((try seen.getOrPut(arena, root)).found_existing) continue;
        // Hints are untrusted. The signed root itself must opt into listing.
        var scratch = std.heap.ArenaAllocator.init(init.gpa);
        defer scratch.deinit();
        const repos = profile.fetchProfileFrom(node, scratch.allocator(), &root, 16, true, peer.addr) catch continue;
        const publisher = try arena.dupe(u8, &std.fmt.bytesToHex(root, .lower));
        repo: for (repos) |repo| {
            if (!@import("publish.zig").repoNameAllowed(repo.key)) continue;
            if (std.ascii.findIgnoreCase(repo.key, query orelse "") == null) continue;
            var format: ?oid.Format = null;
            for (repo.val.dict) |ref| {
                const f = oid.format(ref.val.str) catch continue :repo;
                if (format != null and format.? != f) continue :repo;
                format = f;
            }
            try projects.append(arena, .{
                .name = try arena.dupe(u8, repo.key),
                .publisher = publisher,
                .object_format = @tagName(format orelse continue),
                .live_magnet = try std.fmt.allocPrint(arena, "magnet:?xt=urn:gittorrent:{s}&x.gt.r={s}", .{ publisher, repo.key }),
            });
        }
    }
    std.mem.sort(Project, projects.items, {}, Project.less);
    var buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buf);
    const writer = &out.interface;
    if (json) {
        try std.json.Stringify.value(.{ .ok = true, .data = .{ .projects = projects.items } }, .{}, writer);
        try writer.writeByte('\n');
    } else {
        for (projects.items) |project| try writer.print("{s}\t{s}\t{s}\n", .{ project.name, project.object_format, project.live_magnet });
    }
    try writer.flush();
}
