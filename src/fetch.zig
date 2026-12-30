//! Pack-torrent fetch orchestration: metainfo discovery across
//! candidate seeders, the piece spool (resume-ready), the concurrent
//! multi-peer retrieval, and the handoff into `git index-pack --stdin`.
//! Used by both the remote helper (ask/negotiation first) and the
//! magnet clone (infohash from the magnet). The private-swarm variant
//! (docs/PRIVATE-SWARMS.md R2/R3) is `fetchPrivatePackToGit`: the
//! metainfo arrives sealed and every piece arrives ciphertext.

const std = @import("std");
const Io = std.Io;
const wire = @import("wire.zig");
const packdriver = @import("packdriver.zig");

const id_len = wire.id_len;
const hex_len = 2 * id_len;

/// Sidecar name suffix for the piece spool.
pub const default_state_suffix = ".gtstate";

pub const FetchError = wire.ConnError || packdriver.DriverError || Io.File.ReadPositionalError || error{
    Io,
    GitFailed,
    NoPeers,
    OutOfMemory,
};

/// Fetches the pack torrent `pack_infohash` from `addrs` completely
/// into a persistent spool at `part_path`, then feeds the verified
/// bytes into `git index-pack --stdin` (`index_argv`, caller-built so
/// GIT_DIR/--git-dir strategies stay with the caller). Interrupted
/// fetches leave the spool behind and resume on the next call with the
/// same infohash; a fully successful run discards the spool artifacts.
pub fn fetchPackToGit(
    alloc: std.mem.Allocator,
    io: Io,
    addrs: []const dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    index_argv: []const []const u8,
    part_path: []const u8,
    state_suffix: []const u8,
    timeout_ms: u64,
) FetchError!void {
    const meta = wire.torrentFetchMeta(alloc, io, addrs, pack_infohash, timeout_ms, null) orelse return error.NoPeers;
    var spool = wire.PieceSpool.open(alloc, io, part_path, state_suffix, meta, pack_infohash) catch return error.Io;
    defer spool.deinit();

    try wire.torrentDownloadMulti(alloc, addrs, pack_infohash, timeout_ms, &spool);
    try feedSpoolToGit(io, &spool, index_argv);
}

/// Private-swarm fetch (R2): the metainfo travels SEALED (flag 0x01)
/// and is decrypted with the capability-derived content key; pieces
/// travel ciphertext under per-piece derived nonces and are verified
/// (AEAD, then plaintext SHA-1) inside the engine. `part_path` is the
/// spool file for the PLAINTEXT pack; the spool sidecar pins the
/// sealed frame byte-exactly, so resume and cross-seeder comparison
/// never trust unsealed bytes.
pub fn fetchPrivatePackToGit(
    alloc: std.mem.Allocator,
    io: Io,
    addrs: []const dht_mod.Addr,
    rendezvous: *const [id_len]u8,
    plan: *const wire.PrivatePlan,
    index_argv: []const []const u8,
    part_path: []const u8,
    state_suffix: []const u8,
    timeout_ms: u64,
) FetchError!void {
    const meta = wire.torrentFetchMeta(alloc, io, addrs, rendezvous, timeout_ms, plan) orelse return error.NoPeers;
    var spool = wire.PieceSpool.open(alloc, io, part_path, state_suffix, meta, rendezvous) catch return error.Io;
    defer spool.deinit();

    try wire.torrentDownloadMulti(alloc, addrs, rendezvous, timeout_ms, &spool);
    try feedSpoolToGit(io, &spool, index_argv);
}

/// The shared tail: the completed spool IS the pack, byte for byte
/// (plaintext; a private swarm's engine already decrypted it). Feed it
/// to git sequentially; git commits pack + .idx only on a clean
/// stream end.
fn feedSpoolToGit(io: Io, spool: *wire.PieceSpool, index_argv: []const []const u8) FetchError!void {
    var ip = try packdriver.indexPackStdinStart(io, index_argv);
    var done = false;
    defer if (!done) ip.abandon(io);
    var wbuf: [8192]u8 = undefined;
    var w = ip.child.stdin.?.writer(io, &wbuf);

    var rbuf: [16384]u8 = undefined;
    var off: usize = 0;
    while (off < spool.total_len) {
        const want = @min(rbuf.len, spool.total_len - off);
        const got = try spool.file.readPositionalAll(io, rbuf[0..want], off);
        if (got != want) return error.Io;
        w.interface.writeAll(rbuf[0..got]) catch return error.GitFailed;
        off += got;
    }
    w.interface.flush() catch return error.GitFailed;
    try ip.finish(io, &w.interface);
    spool.discardFiles();
    done = true;
}

const dht_mod = @import("dht.zig");
