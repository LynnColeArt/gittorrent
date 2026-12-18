const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "gt",
        .root_module = root_module,
    });
    b.installArtifact(exe);

    // The core is consumable as a library, independent of the gt binary.
    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    const lib = b.addLibrary(.{
        .name = "gittorrent",
        .root_module = lib_mod,
    });
    b.installArtifact(lib);

    // Upstream-compatible binaries. They import the shared core via
    // a sibling module (bin sources only see their own module root).
    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    const daemon_main = b.createModule(.{
        .root_source_file = b.path("src/bin/gittorrentd.zig"),
        .target = target,
        .optimize = optimize,
    });
    daemon_main.addImport("core", core_mod);
    const gittorrentd = b.addExecutable(.{ .name = "gittorrentd", .root_module = daemon_main });
    b.installArtifact(gittorrentd);

    const helper_main = b.createModule(.{
        .root_source_file = b.path("src/bin/git-remote-gittorrent.zig"),
        .target = target,
        .optimize = optimize,
    });
    helper_main.addImport("core", core_mod);
    const helper_bin = b.addExecutable(.{ .name = "git-remote-gittorrent", .root_module = helper_main });
    b.installArtifact(helper_bin);

    // The gittorrents:// capability scheme (M10, docs/PRIVATE-SWARMS.md)
    // looks up the helper under its own scheme-derived name; the same
    // core serves both schemes.
    const helper_main_s = b.createModule(.{
        .root_source_file = b.path("src/bin/git-remote-gittorrent.zig"),
        .target = target,
        .optimize = optimize,
    });
    helper_main_s.addImport("core", core_mod);
    const helper_bin_s = b.addExecutable(.{ .name = "git-remote-gittorrents", .root_module = helper_main_s });
    b.installArtifact(helper_bin_s);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run the gt CLI");
    run_step.dependOn(&run_cmd.step);

    const unit_tests = b.addTest(.{
        .root_module = root_module,
    });
    const run_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);

    // Full end-to-end: real git clone through real binaries.
    const e2e = b.step("e2e", "Run the end-to-end git clone harness");
    const e2e_run = b.addSystemCommand(&.{ "sh", "e2e.sh" });
    e2e_run.step.dependOn(b.getInstallStep());
    e2e.dependOn(&e2e_run.step);

    const bench = b.step("bench", "Baseline benchmark harness (sizes, startup, idle RSS)");
    const bench_run = b.addSystemCommand(&.{ "sh", "tools/bench.sh" });
    bench_run.step.dependOn(b.getInstallStep());
    bench.dependOn(&bench_run.step);

    const release = b.step("release", "Install ReleaseFast binaries via tools/release.sh");
    const release_run = b.addSystemCommand(&.{ "sh", "tools/release.sh" });
    release_run.step.dependOn(b.getInstallStep());
    release.dependOn(&release_run.step);
}
