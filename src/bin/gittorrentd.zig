//! gittorrentd — drop-in replacement for upstream's daemon.
//!
//! Environment:
//!   GT_LISTED        1 opts open repositories into public discovery
//!   GT_ONLY_REPO     restrict scans to this one directory name under GT_ROOT
//!   GT_ROOT          where to scan for exported repos (default ".")
//!   GT_STATE_FILE    sequence numbers file (default ".gt-seqs.txt")
//!   GT_IDENTITY_FILE 32-byte master seed (created if missing)
//!   GT_PACK_CACHE    pack cache directory (default ".gt-packs"); serves
//!                    packs from disk via pread — seeder RSS is flat
//!                    whatever the payload
//!   GT_BOOTSTRAP     optional "ip:port,..." DHT bootstrap nodes
//!   GT_DHT_PORT      UDP listen port (default: ephemeral)
//!   GT_IPV6          1 selects an IPv6 listener
//!   GT_RELAY_SSH     SSH destination for relay-only or NAT-PMP fallback
//!   GT_NAT_PMP_GATEWAY   opt into NAT-PMP at this IPv4 gateway
//!   GT_PEER_PORT     TCP peer-wire port (default: ephemeral)
//!   GT_REANNOUNCE_MS  rescan + DHT re-announce cadence (default 900000; 0 off)
//!   GT_ACTOR_KEY_FILE 32-byte Hubnot actor ed25519 seed (MUST already
//!                      exist: it is the actor's own key, never minted
//!                      here). When set, the profile is also published
//!                      actor-keyed: its root sits at sha1(actor public
//!                      key), discoverable from the actor's pubkey alone
//!   GT_PUSH_KEYS     comma-separated 64-hex ed25519 public keys that
//!                      may push publications to this daemon's exported
//!                      repos (T2, docs/PUSH-PATH.md). Unset or empty =
//!                      fetch-only (the default; every push refused)
//!   GT_CAPABILITY_FILE  private-swarm input (M10,
//!                      docs/PRIVATE-SWARMS.md): names a repo's
//!                      gittorrent-capability file — that repo becomes
//!                      a private swarm (announced only at its
//!                      rendezvous; no commit sha, no profile)
//!   GT_SHARE_FILE      the repo's gittorrent-shares list; the keyring
//!                      item republishes whenever its mtime changes
//!
//! On startup it prints discovery lines for operators/scripts:
//!   `dht-port <n>`, `user-key <40 hex>`, `actor-key <40 hex>` (when
//!   GT_ACTOR_KEY_FILE is set), `push-keys <n>` (when GT_PUSH_KEYS is
//!   set), and `peer-port <n>`

const std = @import("std");
const Io = std.Io;
const daemon_mod = @import("core").daemon;
const bep44 = @import("core").bep44;
const profile_mod = @import("core").profile;
const dht_mod = @import("core").dht;

/// Parses "64-hex,64-hex,..." into 32-byte public keys. Whitespace is
/// tolerated around entries; anything malformed is a startup error.
pub fn parsePushKeys(alloc: std.mem.Allocator, raw: []const u8) ![]const [32]u8 {
    var keys: std.ArrayList([32]u8) = .empty;
    errdefer keys.deinit(alloc);
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t\r\n");
        if (part.len == 0) continue;
        if (part.len != 64) return error.BadPushKeys;
        var key: [32]u8 = undefined;
        const core = @import("core");
        core.hex.decodeBytes(&key, part) catch return error.BadPushKeys;
        try keys.append(alloc, key);
    }
    if (keys.items.len == 0) return error.BadPushKeys;
    return keys.toOwnedSlice(alloc);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    const map = init.environ_map;
    var opt_root: []const u8 = ".";
    var opt_state: []const u8 = ".gt-seqs.txt";
    var opt_identity: []const u8 = ".gt-identity";
    var opt_pack_cache: []const u8 = ".gt-packs";
    var opt_dht_port: u16 = 0;
    var opt_peer_port: u16 = 0;
    var opt_bootstrap: []const u8 = "";
    var opt_reannounce_ms: u64 = 900_000;

    if (map.get("GT_ROOT")) |v| opt_root = v;
    if (map.get("GT_STATE_FILE")) |v| opt_state = v;
    if (map.get("GT_IDENTITY_FILE")) |v| opt_identity = v;
    if (map.get("GT_PACK_CACHE")) |v| opt_pack_cache = v;
    if (map.get("GT_BOOTSTRAP")) |v| opt_bootstrap = v;
    if (map.get("GT_REANNOUNCE_MS")) |v| opt_reannounce_ms = std.fmt.parseInt(u64, v, 10) catch 900_000;
    const rescan_trace_opt = if (map.get("GT_RESCAN_TRACE")) |v| (v.len != 0 and v[0] != '0') else false;
    if (rescan_trace_opt) dht_mod.trace_on = true;
    if (map.get("GT_DHT_PORT")) |v| opt_dht_port = std.fmt.parseInt(u16, v, 10) catch 0;
    if (map.get("GT_PEER_PORT")) |v| opt_peer_port = std.fmt.parseInt(u16, v, 10) catch 0;

    // Identity: load or create the 32-byte master seed.
    const fs = Io.Dir.cwd();
    var seed: [32]u8 = undefined;
    if (fs.openFile(io, opt_identity, .{ .mode = .read_only })) |f| {
        defer f.close(io);
        var rbuf: [64]u8 = undefined;
        var r = f.reader(io, &rbuf);
        const got = r.interface.take(32) catch return error.BadIdentityFile;
        if (got.len != seed.len) return error.BadIdentityFile;
        @memcpy(&seed, got);
    } else |_| {
        io.random(&seed);
        const f = try fs.createFile(io, opt_identity, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, &seed);
    }
    const identity = try alloc.create(bep44.Identity);
    identity.* = .{ .master_seed = seed };

    // Actor identity: never minted. The file is externally owned (a
    // Hubnot actor's raw ed25519 seed); a random one would announce
    // possession under a nobody's identity, which is worse than
    // refusing to start.
    var actor: ?*const bep44.ActorProfile = null;
    if (map.get("GT_ACTOR_KEY_FILE")) |actor_path| {
        const f = fs.openFile(io, actor_path, .{ .mode = .read_only }) catch |err| switch (err) {
            error.FileNotFound => {
                Io.File.writeStreamingAll(
                    Io.File.stderr(),
                    io,
                    "gt: GT_ACTOR_KEY_FILE does not exist; the actor key is never minted here\n",
                ) catch {};
                return error.BadActorKeyFile;
            },
            else => return err,
        };
        defer f.close(io);
        var rbuf: [64]u8 = undefined;
        var r = f.reader(io, &rbuf);
        const got = r.interface.take(32) catch return error.BadActorKeyFile;
        if (got.len != 32) return error.BadActorKeyFile;
        const actor_profile = try alloc.create(bep44.ActorProfile);
        actor_profile.* = .{ .actor_seed = got[0..32].* };
        actor = actor_profile;
    }

    // Push policy: parse the allowlist up front so a malformed key
    // fails startup loudly, not at push time.
    var push_keys: []const [32]u8 = &.{};
    if (map.get("GT_PUSH_KEYS")) |raw| {
        if (raw.len > 0) push_keys = try parsePushKeys(alloc, raw);
    }

    const seq_store = try alloc.create(profile_mod.SeqStore);
    seq_store.* = profile_mod.SeqStore.init(alloc, io, opt_state);
    try seq_store.load();

    // The keyring namespace keeps its own sequence file so a private
    // swarm's rotations never touch the profile shard sequences.
    var keyring_state_buf: [512]u8 = undefined;
    const keyring_state = std.fmt.bufPrint(&keyring_state_buf, "{s}.keyring", .{opt_state}) catch return error.BadStatePath;
    const keyring_seq_store = try alloc.create(profile_mod.SeqStore);
    keyring_seq_store.* = profile_mod.SeqStore.init(alloc, io, keyring_state);
    try keyring_seq_store.load();

    var bootstrap: []dht_mod.Addr = &.{};
    if (opt_bootstrap.len > 0) bootstrap = try dht_mod.parseAddrList(alloc, opt_bootstrap);

    const ipv6 = std.mem.eql(u8, map.get("GT_IPV6") orelse "", "1") or (bootstrap.len > 0 and bootstrap[0].ip6 != null);
    if (ipv6 and (map.get("GT_NAT_PMP_GATEWAY") != null or (bootstrap.len > 0 and bootstrap[0].ip6 == null))) return error.BadAddressFamily;
    const relay = map.get("GT_RELAY_SSH");
    const gateway = map.get("GT_NAT_PMP_GATEWAY");
    if (relay != null and (ipv6 or bootstrap.len != 0)) return error.RelayNeedsIsolatedIPv4;
    const relay_only = relay != null and gateway == null;
    var d = try daemon_mod.Daemon.init(alloc, io, .{
        .ipv6 = ipv6,
        .local_only = relay_only,
        .rescan_trace = rescan_trace_opt,
        .root = opt_root,
        .only_repo = map.get("GT_ONLY_REPO"),
        .listed = std.mem.eql(u8, map.get("GT_LISTED") orelse "", "1"),
        .dht_port = if (relay_only) 0 else opt_dht_port,
        .peer_port = if (relay_only) 0 else opt_peer_port,
        .bootstrap = bootstrap,
        .identity = identity,
        .seq_store = seq_store,
        .pack_cache_dir = opt_pack_cache,
        .actor = actor,
        .push_keys = push_keys,
        .keyring_seq_store = keyring_seq_store,
        .capability_file = if (map.get("GT_CAPABILITY_FILE")) |v| v else "",
        .share_file = if (map.get("GT_SHARE_FILE")) |v| v else "",
    });
    try daemon_mod.attachPushPolicy(&d, push_keys);
    var dht_port = d.dht.self_addr.port;
    const local_peer = daemon_mod.ownPeerPortOf(&d);
    const mapped = if (gateway) |addr| @import("core").nat_pmp.start(io, addr, .{ .udp = dht_port, .tcp = local_peer }) catch |err| blk: {
        if (relay == null) return err;
        std.log.warn("NAT-PMP unavailable ({t}), trying SSH relay", .{err});
        break :blk null;
    } else null;
    if (mapped) |ports| {
        dht_port = ports.udp;
        d.opts.advertised_port = ports.tcp;
        try Io.File.writeStreamingAll(Io.File.stdout(), io, "gt: nat-pmp\n");
    } else if (relay) |host| {
        const ports = try @import("core").relay.start(alloc, io, &d.dht, host, local_peer, .{ .udp = opt_dht_port, .tcp = opt_peer_port });
        dht_port = ports.udp;
        d.opts.advertised_port = ports.tcp;
        try Io.File.writeStreamingAll(Io.File.stdout(), io, "gt: ssh-relay\n");
    }
    try d.dht.start();
    if (bootstrap.len > 0) _ = try d.dht.bootstrap(bootstrap);
    const announced_n = daemon_mod.scanAndAnnounce(&d) catch |e| {
        var eb: [128]u8 = undefined;
        const msg = std.fmt.bufPrint(&eb, "gt: announce failed: {t}\n", .{e}) catch "gt: announce failed\n";
        Io.File.writeStreamingAll(Io.File.stderr(), io, msg) catch {};
        return e;
    };
    {
        var ob: [64]u8 = undefined;
        const msg2 = std.fmt.bufPrint(&ob, "gt: repos {d}\n", .{announced_n}) catch "gt: repos ?\n";
        Io.File.writeStreamingAll(Io.File.stdout(), io, msg2) catch {};
        const private_n = daemon_mod.privateCountOf(&d);
        if (private_n > 0) {
            const msg3 = std.fmt.bufPrint(&ob, "gt: private {d}\n", .{private_n}) catch "gt: private ?\n";
            Io.File.writeStreamingAll(Io.File.stdout(), io, msg3) catch {};
        }
    }

    // Discovery lines for operators and the e2e harness.
    var line_buf: [128]u8 = undefined;
    try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: dht-port {d}\n", .{dht_port}));
    if (d.root_key_hex) |key| {
        try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: user-key {s}\n", .{key}));
    }
    if (d.actor_published) {
        try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: actor-key {s}\n", .{d.actor_key_hex}));
    }
    if (push_keys.len > 0) {
        try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: push-keys {d}\n", .{push_keys.len}));
    }
    try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: peer-port {d}\n", .{daemon_mod.advertisedPort(&d)}));
    try Io.File.writeStreamingAll(Io.File.stdout(), io, try std.fmt.bufPrint(&line_buf, "gt: serving\n", .{}));
    // Periodic rescan + re-announce keeps long-lived repos and their
    // pack torrents discoverable (and picks up tags made after start).
    d.reannounce_ms = opt_reannounce_ms;
    daemon_mod.startReannounce(&d);
    daemon_mod.serveLoop(&d);
}
