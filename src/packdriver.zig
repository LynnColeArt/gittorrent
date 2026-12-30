//! Git plumbing drivers — the subprocess bridge between GitTorrent and
//! git itself. Ports upstream's subprocess-based approach faithfully:
//! `gittorrentd` (JS) drove `git ls-remote` and `git-upload-pack`; the
//! remote helper fed downloaded packs to `git index-pack --stdin`.
//! This port drives `git pack-objects --stdout --revs` (a complete,
//! deliberately non-thin pack, per the v0.x divergence in docs/PLAN.md)
//! and `git index-pack <file>` for receipt. Git subprocesses stay the
//! integration boundary on purpose: object identity (SHA-1/SHA-256),
//! storage, and validity checks remain git's job, exactly as upstream
//! chose.

const std = @import("std");
const Io = std.Io;

pub const max_lsremote_ref: usize = 4096;

const oid = @import("git_oid.zig");

pub const Ref = struct {
    name: []u8,
    sha_hex: []u8,
};

pub const Driver = struct {
    alloc: std.mem.Allocator,
    io: Io,
};

pub const DriverError = std.process.RunError || std.process.SpawnError || std.Io.Reader.Error || error{
    GitFailed,
    Io,
    OutOfMemory,
    Timeout,
};

/// Runs `git -C <dir> ls-remote <url|dir>` and parses `sha<TAB>ref`.
/// Returned refs are arena-heap owned by `alloc` (names and hashes).
pub fn lsRemote(
    alloc: std.mem.Allocator,
    io: Io,
    dir_or_url: []const u8,
    query: []const u8,
) DriverError![]Ref {
    const res = try std.process.run(alloc, io, .{
        .argv = &.{ "git", "-C", dir_or_url, "ls-remote", query },
    });
    defer alloc.free(res.stderr);
    defer alloc.free(res.stdout);
    try checkTerm(res.term);

    var refs: std.ArrayList(Ref) = .empty;
    var it = std.mem.splitScalar(u8, res.stdout, '\n');
    while (it.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \r\t\n");
        if (line.len < 42) continue;
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse continue;
        const sha = line[0..tab];
        const name = line[tab + 1 ..];
        _ = oid.format(sha) catch continue;
        const name_copy = try alloc.dupe(u8, name);
        errdefer alloc.free(name_copy);
        const sha_copy = try alloc.dupe(u8, sha);
        errdefer alloc.free(sha_copy);
        try refs.append(alloc, .{ .name = name_copy, .sha_hex = sha_copy });
    }
    return refs.toOwnedSlice(alloc);
}

pub fn objectFormat(alloc: std.mem.Allocator, io: Io, dir: []const u8) DriverError!oid.Format {
    const res = try std.process.run(alloc, io, .{
        .argv = &.{ "git", "-C", dir, "rev-parse", "--show-object-format" },
    });
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    try checkTerm(res.term);
    return std.meta.stringToEnum(oid.Format, std.mem.trimEnd(u8, res.stdout, "\r\n")) orelse error.GitFailed;
}

fn checkTerm(term: std.process.Child.Term) DriverError!void {
    switch (term) {
        .exited => |code| if (code != 0) return error.GitFailed,
        else => return error.GitFailed,
    }
}

/// Produces a complete (non-thin) packfile containing the objects
/// reachable from `want_hex`, writing DIRECTLY to `out`:
/// `git pack-objects --stdout --revs` with stdout bound to an open file.
/// The pack never occupies memory on the producing side — git streams
/// it into the caller's file, which the caller created truncated.
/// Disk is bounded by the repo's own history size; a failed child
/// typically leaves a partial file, so callers delete on error.
pub fn packToFile(
    io: Io,
    repo_dir: []const u8,
    want_hex_bytes: []const u8,
    out: Io.File,
) DriverError!void {
    _ = oid.format(want_hex_bytes) catch return error.GitFailed;
    var child = try std.process.spawn(io, .{
        .argv = &.{ "git", "-C", repo_dir, "pack-objects", "--stdout", "--revs", "--quiet" },
        .stdin = .pipe,
        .stdout = .{ .file = out },
        .stderr = .ignore,
    });
    {
        // Feed the revision list and close stdin so git packs it.
        var wbuf: [256]u8 = undefined;
        var w = child.stdin.?.writer(io, &wbuf);
        w.interface.writeAll(want_hex_bytes) catch return error.Io;
        w.interface.writeAll("\n") catch return error.Io;
        w.interface.flush() catch return error.Io;
        child.stdin.?.close(io);
        child.stdin = null;
    }
    const term = try child.wait(io);
    try checkTerm(term);
}

/// Packs every object reachable from ALL the want shas into `out`:
/// one want line per sha over `git pack-objects --stdout --revs` —
/// the shape a set of publication updates needs (code refs and
/// `refs/hn/*` chains in one pack). Same thin-pack semantics as
/// `packToFile`.
pub fn packToFileMulti(
    io: Io,
    repo_dir: []const u8,
    wants: []const []const u8,
    out: Io.File,
) DriverError!void {
    for (wants) |want| _ = oid.format(want) catch return error.GitFailed;
    var child = try std.process.spawn(io, .{
        .argv = &.{ "git", "-C", repo_dir, "pack-objects", "--stdout", "--revs", "--quiet" },
        .stdin = .pipe,
        .stdout = .{ .file = out },
        .stderr = .inherit,
    });
    {
        var wbuf: [256]u8 = undefined;
        var w = child.stdin.?.writer(io, &wbuf);
        for (wants) |want| {
            w.interface.writeAll(want) catch return error.Io;
            w.interface.writeAll("\n") catch return error.Io;
        }
        w.interface.flush() catch return error.Io;
        child.stdin.?.close(io);
        child.stdin = null;
    }
    const term = try child.wait(io);
    try checkTerm(term);
}

/// Packs every object reachable from ALL refs into `out` — the
/// complete-history pack a private swarm serves (docs/PRIVATE-SWARMS.md
/// R2): the fetcher never names a want (commit shas never travel), so
/// the pack is the whole repo, built once, seeded under the
/// rendezvous. Non-thin like `packToFile` (a private fetch needs no
/// upload-pack either); `--all` expands every ref without a want list.
pub fn packAllToFile(
    io: Io,
    repo_dir: []const u8,
    out: Io.File,
) DriverError!void {
    var child = try std.process.spawn(io, .{
        .argv = &.{ "git", "-C", repo_dir, "pack-objects", "--stdout", "--all", "--quiet" },
        .stdin = .ignore,
        .stdout = .{ .file = out },
        .stderr = .inherit,
    });
    const term = try child.wait(io);
    try checkTerm(term);
}

/// Runs `git index-pack <pack>` (creates the .idx next to the pack).
pub fn indexPack(alloc: std.mem.Allocator, io: Io, pack_path: []const u8) DriverError!void {
    const res = try std.process.run(alloc, io, .{ .argv = &.{ "git", "index-pack", pack_path } });
    defer alloc.free(res.stderr);
    defer alloc.free(res.stdout);
    try checkTerm(res.term);
}

/// Streaming form: `git index-pack --stdin` running while the pack is
/// still on the wire. The caller spawns (`indexPackStdinStart`), builds
/// a writer over `entry.child.stdin` with a buffer the caller owns,
/// feeds verified pieces through it as they verify, then calls
/// `finish` (flush + close + wait + exit check). git writes the pack +
/// .idx into its object store only on SUCCESS — a broken or truncated
/// stream fails cleanly and leaves the repo untouched, so the
/// interrupted-transfer guarantee stays git's own. `argv` is
/// caller-owned and must outlive `wait`; typically
/// `git index-pack --stdin`, optionally `--git-dir`-prefixed.
pub const IndexPackStdin = struct {
    child: std.process.Child,

    pub fn finish(self: *IndexPackStdin, io: Io, writer: *Io.Writer) DriverError!void {
        const stdin = self.child.stdin orelse return error.GitFailed;
        writer.flush() catch return error.Io;
        stdin.close(io);
        self.child.stdin = null;
        const term = try self.child.wait(io);
        try checkTerm(term);
    }

    /// Error path for the caller: cut the stream so git fails cleanly
    /// (and reaps), never leaving a wedged child or unverified objects.
    /// Idempotent: after a waited-out child this does nothing.
    pub fn abandon(self: *IndexPackStdin, io: Io) void {
        if (self.child.stdin) |stdin| {
            stdin.close(io);
            self.child.stdin = null;
        }
        if (self.child.id == null) return; // already reaped by finish()
        if (self.child.wait(io)) |_| {} else |_| {}
    }
};

/// Starts `git index-pack --stdin` with `argv` (caller-owned; must
/// outlive the child). The child's stderr is inherited so failures are
/// operator-visible.
pub fn indexPackStdinStart(io: Io, argv: []const []const u8) DriverError!IndexPackStdin {
    const child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .inherit,
    });
    return .{ .child = child };
}

/// Runs `git index-pack --verify <pack>`.
pub fn verifyPack(alloc: std.mem.Allocator, io: Io, pack_path: []const u8) DriverError!void {
    const res = try std.process.run(alloc, io, .{ .argv = &.{ "git", "index-pack", "--verify", pack_path } });
    defer alloc.free(res.stderr);
    defer alloc.free(res.stdout);
    try checkTerm(res.term);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "ls-remote + packFor + index-pack roundtrip on a real repo" {
    const io = testing.io;
    const alloc = testing.allocator;

    var dir_buf: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    var hex: [12]u8 = undefined;
    const digits = "0123456789abcdef";
    for (rnd, 0..) |b, i| {
        hex[i * 2] = digits[b >> 4];
        hex[i * 2 + 1] = digits[b & 0xf];
    }
    const dir = try std.fmt.bufPrint(&dir_buf, "tmp-m5-{s}", .{hex[0..10]});
    const fs = std.Io.Dir.cwd();
    try fs.createDirPath(io, dir);
    defer fs.deleteTree(io, dir) catch {};

    var arg1: [96]u8 = undefined;
    const repo = try std.fmt.bufPrint(&arg1, "{s}/r", .{dir});
    {
        const res = try std.process.run(alloc, io, .{ .argv = &.{ "git", "init", "-q", repo } });
        alloc.free(res.stdout);
        alloc.free(res.stderr);
    }
    {
        var msg_buf: [256]u8 = undefined;
        const argv_2 = try std.fmt.bufPrint(&msg_buf, "config", .{});
        _ = argv_2;
        // identity config, file content, add, commit via git -C repo
        const res_c = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "config", "user.email", "t@example.com" } });
        alloc.free(res_c.stdout);
        alloc.free(res_c.stderr);
        const res_n = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "config", "user.name", "t" } });
        alloc.free(res_n.stdout);
        alloc.free(res_n.stderr);
        const path = try std.fmt.allocPrint(alloc, "{s}/f.txt", .{repo});
        defer alloc.free(path);
        const f = try fs.createFile(io, path, .{ .truncate = true });
        defer f.close(io);
        try std.Io.File.writeStreamingAll(f, io, "packdriver fixture\n");
        const res_a = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "add", "f.txt" } });
        alloc.free(res_a.stdout);
        alloc.free(res_a.stderr);
        const res_c2 = try std.process.run(alloc, io, .{ .argv = &.{ "git", "-C", repo, "commit", "-qm", "m5" } });
        alloc.free(res_c2.stdout);
        alloc.free(res_c2.stderr);
    }

    // ls-remote: HEAD must come back with a 40-char sha.
    const refs = try lsRemote(alloc, io, repo, ".");
    defer {
        for (refs) |r| {
            alloc.free(r.name);
            alloc.free(r.sha_hex);
        }
        alloc.free(refs);
    }
    var want_sha: ?[40]u8 = null;
    for (refs) |r| {
        try testing.expectEqual(@as(usize, 40), r.sha_hex.len);
        if (std.mem.eql(u8, r.name, "HEAD")) {
            var sha: [40]u8 = undefined;
            @memcpy(&sha, r.sha_hex);
            want_sha = sha;
        }
    }
    const want = want_sha orelse return error.GitFailed;

    // pack-objects against the wanted commit streams straight to disk;
    // index-pack then verifies the file git produced.
    const pack_dir = try std.fmt.allocPrint(alloc, "{s}/.git/objects/pack", .{repo});
    defer alloc.free(pack_dir);
    try fs.createDirPath(io, pack_dir);
    var pack_path_buf: [256]u8 = undefined;
    const pack_rel = try std.fmt.bufPrint(&pack_path_buf, "{s}/p.pack", .{pack_dir});
    {
        const f = try fs.createFile(io, pack_rel, .{ .truncate = true });
        defer f.close(io);
        try packToFile(io, repo, &want, f);
    }
    const st = try fs.statFile(io, pack_rel, .{});
    if (st.size == 0) return error.GitFailed;
    try indexPack(alloc, io, pack_rel);
    try verifyPack(alloc, io, pack_rel);
}
