//! GitTorrent peer wire: BEP 3 handshake + framing over TCP, BEP 10
//! extension negotiation, and the `ut_gittorrent` extension messages.
//!
//! Wire fidelity notes (upstream studied in docs/STUDY.md):
//!   - The BEP 3 `infohash` field carries the *git commit SHA-1* during
//!     rendezvous — it is a discovery key, not a content hash.
//!   - Peer ids are `"-WW<pkgver>-" + 12 random chars`, matching
//!     upstream's `-WW` client code.
//!   - The `ut_gittorrent` extension (name `ut_gittorrent` in the BEP 10
//!     `m` map) sends payloads shaped `d10:gittorrent d<key> <value> e e`:
//!       ask:          {gittorrent: {sha: <40-char lowercase hex>}}
//!       sendTorrent:  {gittorrent: {infoHash: <40-char hex>}}   (M6)
//!     Both sides are byte strings of ASCII hex, not raw bytes. Git
//!     hashes travel as hex for compatibility with upstream's JSON-ish
//!     encoding habits, raw 20-byte values only in the BEP 3 handshake.
//!   - v0.x divergence (documented in docs/PLAN.md): the packfile itself
//!     streams over this connection as
//!       pack chunks: {gittorrent: {pack: <raw bytes>}}
//!       terminator:  {gittorrent: {packEnd: {sha1: <hex of packfile>,
//!                                             size: <total bytes>}}}
//!     M6 replaces this with real torrent semantics (piece engine).
//!
//! All socket reads take a deadline (`posix.poll`-based) so a hostile or
//! silent peer cannot park a connection.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const posix = std.posix;
const bencode = @import("bencode.zig");
const hex = @import("hex.zig");
const dht = @import("dht.zig");
const dht_mod = dht;
const metainfo = @import("metainfo.zig");
const privacy = @import("privacy.zig");

pub const id_len = dht.node_id_len;
pub const hex_len = 2 * id_len;
pub const handshake_len = 1 + 19 + 8 + 2 * id_len;
pub const protocol_name = "BitTorrent protocol";

/// Upstream's client code byte pair in peer ids; kept for wire fidelity.
pub const client_code = "-WW0101-";

/// BEP 10 reserved-byte flags we set: extension protocol (byte 5, 0x10)
/// and DHT-capable (byte 0, 0x01).
pub const reserved_flags: [8]u8 = .{ 0x01, 0, 0, 0, 0, 0x10, 0, 0 };

pub const ext_msg_id: u8 = 20; // BEP 10 "extended" message id
pub const keepalive_id: u8 = 0xff; // internal: length-0 frame

pub const Config = struct {
    /// Deadline for the BEP 3 handshake exchange.
    handshake_timeout_ms: u64 = 2_000,
    /// Deadline per subsequent frame read.
    msg_timeout_ms: u64 = 2_000,
    /// Cap on one BEP-3 frame payload (pack chunks included).
    max_frame: usize = 64 * 1024,
    /// v0.x direct-pack chunk size.
    pack_chunk_len: usize = 16 * 1024,
    /// Per-write deadline on peer-wire writes (each frame is bounded,
    /// and each flush waits for writability under this deadline).
    write_timeout_ms: u64 = 5_000,
    /// Deadline for the first reply after an `ask`. The seeder builds
    /// the pack before answering (disk-backed build: `git pack-objects`
    /// streams multi-GB packs straight to the cache file), so the first
    /// reply legitimately takes minutes for huge packs; every later
    /// frame stays on `msg_timeout_ms`.
    first_reply_timeout_ms: u64 = 120_000,
    /// Hard cap on one transferred packfile.
    max_pack_bytes: usize = 256 * 1024 * 1024,
    /// Client string advertised in the BEP 10 `v` field.
    client_name: []const u8 = "gt-zig/0.1.0",
};

pub const ConnError = net.IpAddress.ConnectError || bencode.EncodeError || std.mem.Allocator.Error || error{
    Timeout,
    Closed,
    Io,
    HandshakeMalformed,
    HandshakeMismatch,
    FrameTooLarge,
    NotSupported,
    ProtocolMalformed,
    SizeLimit,
    HashMismatch,
    SinkFailed,
    NoPeers,
};

/// Git commit SHA in GitTorrent's wire form: 40 lowercase hex chars.
pub fn hexEncode(out: *[hex_len]u8, raw: *const [id_len]u8) void {
    hex.encodeBytes20(out, raw);
}



pub fn hexDecode(out: *[id_len]u8, hex_chars: []const u8) error{BadHex}!void {
    // Single shared implementation (src/hex.zig): this wrapper keeps
    // wire's public API stable.
    hex.decodeBytes20(out, hex_chars[0..40]) catch return error.BadHex;
}

/// Peer id of the form "-WW<pkgver>-<12 random chars>".
pub fn makePeerId(io: Io) [id_len]u8 {
    var ent: [6]u8 = undefined;
    io.random(&ent);
    var out: [id_len]u8 = undefined;
    @memcpy(out[0..client_code.len], client_code);
    const digits = "0123456789abcdef";
    for (ent, 0..) |b, i| {
        out[client_code.len + i * 2] = digits[b >> 4];
        out[client_code.len + i * 2 + 1] = digits[b & 0xf];
    }
    return out;
}

pub const Handshake = struct {
    infohash: [id_len]u8,
    peer_id: [id_len]u8,
};

pub fn encodeHandshake(h: Handshake, out: *[handshake_len]u8) void {
    out[0] = 19;
    @memcpy(out[1..20], protocol_name);
    @memcpy(out[20..28], &reserved_flags);
    @memcpy(out[28..48], &h.infohash);
    @memcpy(out[48..68], &h.peer_id);
}

pub fn decodeHandshake(bytes: *const [handshake_len]u8) error{HandshakeMalformed}!Handshake {
    if (bytes[0] != 19) return error.HandshakeMalformed;
    if (!std.mem.eql(u8, bytes[1..20], protocol_name)) return error.HandshakeMalformed;
    // Refuse peers that cannot speak BEP 10 extensions.
    if (bytes[25] & 0x10 == 0) return error.HandshakeMalformed;
    return .{
        .infohash = bytes[28..48].*,
        .peer_id = bytes[48 .. 48 + id_len].*,
    };
}

pub fn appendFrame(arena: std.mem.Allocator, out: *std.ArrayList(u8), msg_id: u8, payload: []const u8) bencode.EncodeError!void {
    if (payload.len > std.math.maxInt(u32) - 1) return error.NestedTooDeep; // unreachable in practice
    const len = 1 + payload.len;
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(len), .big);
    try out.appendSlice(arena, &prefix);
    try out.append(arena, msg_id);
    try out.appendSlice(arena, payload);
}

pub fn appendKeepalive(arena: std.mem.Allocator, out: *std.ArrayList(u8)) error{OutOfMemory}!void {
    try out.appendSlice(arena, &.{ 0, 0, 0, 0 });
}

pub const Frame = struct {
    msg_id: u8,
    payload: []const u8,
};

// ---------------------------------------------------------------------------
// ut_gittorrent message payloads (shared shapes for both roles)
// ---------------------------------------------------------------------------

fn gittorrentEnvelope(arena: std.mem.Allocator, inner_key: []const u8, inner_val: bencode.Value) bencode.EncodeError!bencode.Value {
    const inner_k = try arena.dupe(u8, inner_key);
    const env_k = @constCast("gittorrent");
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = env_k, .val = .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
            .{ .key = inner_k, .val = inner_val },
        }) } },
    }) };
}

fn hexValue(arena: std.mem.Allocator, hex_str: *const [hex_len]u8) bencode.EncodeError!bencode.Value {
    return .{ .str = try arena.dupe(u8, hex_str) };
}

pub fn askPayload(arena: std.mem.Allocator, sha_hex: *const [hex_len]u8) bencode.EncodeError!bencode.Value {
    return gittorrentEnvelope(arena, "sha", try hexValue(arena, sha_hex));
}

pub fn sendTorrentPayload(arena: std.mem.Allocator, infohash_hex: *const [hex_len]u8) bencode.EncodeError!bencode.Value {
    return gittorrentEnvelope(arena, "infoHash", try hexValue(arena, infohash_hex));
}

pub fn packChunkPayload(arena: std.mem.Allocator, chunk: []const u8) bencode.EncodeError!bencode.Value {
    return gittorrentEnvelope(arena, "pack", .{ .str = try arena.dupe(u8, chunk) });
}

pub const PackEnd = struct {
    sha1_hex: [hex_len]u8,
    size: usize,
};

pub fn packEndPayload(arena: std.mem.Allocator, pack_end: PackEnd) bencode.EncodeError!bencode.Value {
    const sha1_hex = try arena.dupe(u8, &pack_end.sha1_hex);
    const inner: bencode.Value = .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "sha1", .val = .{ .str = sha1_hex } },
        .{ .key = "size", .val = .{ .int = @intCast(pack_end.size) } },
    }) };
    return gittorrentEnvelope(arena, "packEnd", inner);
}

/// The push path (docs/PUSH-PATH.md): a publication travels the same
/// rendezvous connection fetch `ask`s do, with the pack streaming in
/// the REVERSE direction — pusher to seeder — through the identical
/// `pack`/`packEnd` chunk shapes, verified by the same incremental
/// sha1 + size terminator before anything commits. One push per
/// connection; the verdict closes it, exactly like the discovery
/// channel's post-`sendTorrent` hangup.
///
/// Message order: {push: {v, seq, key, sig}} -> {pushAck: {ok, max,
/// why?}} -> {pack}* {packEnd} -> {pushed: {ok, why?}}.
pub fn pushEnvelope(arena: std.mem.Allocator, descriptor: []const u8) bencode.EncodeError!bencode.Value {
    return gittorrentEnvelope(arena, "push", .{ .str = try arena.dupe(u8, descriptor) });
}

pub fn pushAckEnvelope(
    arena: std.mem.Allocator,
    ok: bool,
    why: []const u8,
    max_bytes: usize,
) bencode.EncodeError!bencode.Value {
    var inner_kvs: std.ArrayList(bencode.KV) = .empty;
    try inner_kvs.append(arena, .{ .key = @constCast("ok"), .val = .{ .int = if (ok) 1 else 0 } });
    if (ok) {
        try inner_kvs.append(arena, .{ .key = @constCast("max"), .val = .{ .int = @intCast(max_bytes) } });
    } else if (why.len > 0) {
        try inner_kvs.append(arena, .{ .key = @constCast("why"), .val = .{ .str = try arena.dupe(u8, why) } });
    }
    return gittorrentEnvelope(arena, "pushAck", .{ .dict = try inner_kvs.toOwnedSlice(arena) });
}

pub fn pushedEnvelope(arena: std.mem.Allocator, ok: bool, why: []const u8) bencode.EncodeError!bencode.Value {
    var inner_kvs: std.ArrayList(bencode.KV) = .empty;
    try inner_kvs.append(arena, .{ .key = @constCast("ok"), .val = .{ .int = if (ok) 1 else 0 } });
    if (!ok and why.len > 0) {
        try inner_kvs.append(arena, .{ .key = @constCast("why"), .val = .{ .str = try arena.dupe(u8, why) } });
    }
    return gittorrentEnvelope(arena, "pushed", .{ .dict = try inner_kvs.toOwnedSlice(arena) });
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

pub const Conn = struct {
    alloc: std.mem.Allocator,
    io: Io,
    cfg: Config,
    stream: net.Stream,
    /// Our own peer id, announced in the BEP 3 handshake we send.
    self_peer_id: [id_len]u8,
    /// The remote's locally-assigned id for `ut_gittorrent`, set after
    /// the BEP 10 exchange (0 until then).
    their_gittorrent_id: u8 = 0,
    /// BEP 9: our advertised ids for ut_metadata incoming, and the
    /// peer's advertised id to use outgoing (0 = peer advertised
    /// nothing). Extension ids are instructions to the peer: incoming
    /// frames carry OUR id, outgoing frames carry theirs -- the
    /// dominant implementation convention (bittorrent-protocol,
    /// qBittorrent), which the two-self symmetry had masked.
    our_ut_metadata_id: u8 = 2,
    /// BEP 9: the blob size advertised in the extended handshake
    /// (magnet-only clients plan their ut_metadata fetch from it).
    metadata_size: u64 = 0,
    /// Publisher identity advertised as the x_gittorrent field of the
    /// extended handshake (40 hex user key); null = anonymous serve.
    publisher_hex: ?[40]u8 = null,
    their_ut_metadata_id: u8 = 0,
    /// Our locally-assigned id for `ut_gittorrent` (constant).
    our_gittorrent_id: u8 = 1,
    closed: bool = false,
    /// BEP 10 extension handshake `mp` (docs/PRIVATE-SWARMS.md R4):
    /// what WE send (client side, set before the exchange for
    /// gittorrents:// URLs) and what THEY sent (server side), verified
    /// right after the exchange against the swarm's wire MAC.
    our_mp: ?[privacy.proof_len]u8 = null,
    their_mp: ?[privacy.proof_len]u8 = null,
    /// The remote's handshake fields (server side): the R4 proof is
    /// computed over exactly the bytes the remote sent, so the server
    /// recomputes it from these.
    their_reserved: [8]u8 = [_]u8{0} ** 8,
    their_peer_id: [id_len]u8 = [_]u8{0} ** id_len,
    /// The infohash the remote dialed us with (server side), or the
    /// infohash we dialed for (client side). For pack-torrent
    /// connections this is the real, content-derived infohash.
    rendezvous_infohash: [id_len]u8 = [_]u8{0} ** id_len,
    /// The address we dialed (client side); torrent downloads open a
    /// second connection to it.
    peer_addr: ?dht_mod.Addr = null,

    // Buffered stream wrappers. Conn is returned by value from
    // dial/acceptInto, so the buffers are HEAP-OWNED: the Io.Reader /
    // Io.Writer interfaces hold pointers into them, and those pointers
    // must survive the struct copy. Buffers are freed in `close`.
    /// Owned, allocated in `initSockIo`.
    read_buf: []u8 = &.{},
    /// Owned, allocated in `initSockIo`.
    write_buf: []u8 = &.{},
    sock_reader: net.Stream.Reader = undefined,
    sock_writer: net.Stream.Writer = undefined,

    /// After construction (i.e., on the caller's copy), attach the
    /// buffered reader/writer. Call once.
    fn initSockIo(self: *Conn) error{OutOfMemory}!void {
        self.read_buf = try self.alloc.alloc(u8, sock_buf_len);
        errdefer self.alloc.free(self.read_buf);
        self.write_buf = try self.alloc.alloc(u8, sock_buf_len);
        self.sock_reader = self.stream.reader(self.io, self.read_buf);
        self.sock_writer = self.stream.writer(self.io, self.write_buf);
        // BitTorrent peers run request/response-heavy conversations; with
        // Nagle enabled every round trip can stall on a delayed ACK (this
        // dominated multi-piece pack transfers in the upstream bench).
        // Upstream's bittorrent-swarm also sets noDelay on peer sockets.
        // Best effort: peer transfer works without it.
        posix.setsockopt(
            self.stream.socket.handle,
            posix.IPPROTO.TCP,
            posix.TCP.NODELAY,
            &std.mem.toBytes(@as(c_int, 1)),
        ) catch {};
    }

    const sock_buf_len = 8192;

    pub fn close(self: *Conn) void {
        if (self.closed) return;
        self.closed = true;
        self.stream.close(self.io);
        self.alloc.free(self.read_buf);
        self.read_buf = &.{};
        self.alloc.free(self.write_buf);
        self.write_buf = &.{};
    }

    pub fn dial(
        alloc: std.mem.Allocator,
        io: Io,
        cfg: Config,
        addr: dht.Addr,
        infohash: [id_len]u8,
    ) ConnError!Conn {
        return dialCommon(alloc, io, cfg, addr, infohash, null);
    }

    /// Client-side dial for a private swarm (gittorrents://, R4): the
    /// extension handshake carries `mp` —
    /// HMAC-SHA256(wire_mac, rendezvous || reserved || our handshake
    /// bytes) — computed over exactly the handshake we are about to
    /// send. Public swarms must not send `mp` (possession there is
    /// public); dial() does not.
    pub fn dialPrivate(
        alloc: std.mem.Allocator,
        io: Io,
        cfg: Config,
        addr: dht.Addr,
        rendezvous: [id_len]u8,
        wire_mac: *const [32]u8,
    ) ConnError!Conn {
        return dialCommon(alloc, io, cfg, addr, rendezvous, wire_mac);
    }

    fn dialCommon(
        alloc: std.mem.Allocator,
        io: Io,
        cfg: Config,
        addr: dht.Addr,
        infohash: [id_len]u8,
        wire_mac: ?*const [32]u8,
    ) ConnError!Conn {
        const dest = net.IpAddress{ .ip4 = .{ .bytes = addr.ip, .port = addr.port } };
        const stream = try net.IpAddress.connect(&dest, io, .{ .mode = .stream });
        var conn = Conn{
            .peer_addr = addr,
            .alloc = alloc,
            .io = io,
            .cfg = cfg,
            .stream = stream,
            .self_peer_id = makePeerId(io),
        };
        try conn.initSockIo();
        if (wire_mac) |mac| {
            conn.our_mp = privacy.macProof(mac, &infohash, &reserved_flags, &conn.self_peer_id);
        }
        errdefer conn.close();
        try conn.exchangeHandshake(.{ .client = infohash });
        try conn.exchangeExtensions();
        return conn;
    }

    /// Server-side counterpart: the stream is already accepted; the
    /// remote's handshake is read and verified against `expected_infohash`
    /// before we answer.
    pub fn acceptInto(
        alloc: std.mem.Allocator,
        io: Io,
        cfg: Config,
        stream: net.Stream,
        expected_infohash: [id_len]u8,
    ) ConnError!Conn {
        var conn = Conn{
            .alloc = alloc,
            .io = io,
            .cfg = cfg,
            .stream = stream,
            .self_peer_id = makePeerId(io),
        };
        try conn.initSockIo();
        errdefer conn.close();
        try conn.exchangeHandshake(.{ .server = expected_infohash });
        try conn.exchangeExtensions();
        return conn;
    }

    /// Server-side open variant: verifies the peer's handshake
    /// structurally (protocol name, BEP 10 bit) and records which
    /// infohash they dialed, but the application decides (via the
    /// pack source) whether it actually serves it.
    /// Handshake half of the accept path: reads the peer's handshake and
    /// answers, leaving `rendezvous_infohash` known so callers can look
    /// up per-torrent facts (like the BEP 9 metadata size) before the
    /// extension handshake goes out. Finish with `exchangeExtensions`.
    pub fn acceptBeginInto(alloc: std.mem.Allocator, io: Io, cfg: Config, stream: net.Stream) ConnError!Conn {
        var conn = Conn{ .alloc = alloc, .io = io, .cfg = cfg, .stream = stream, .self_peer_id = makePeerId(io) };
        try conn.initSockIo();
        errdefer conn.close();
        try conn.exchangeOpenHandshake();
        return conn;
    }

    pub fn acceptOpenInto(alloc: std.mem.Allocator, io: Io, cfg: Config, stream: net.Stream) ConnError!Conn {
        var conn = try acceptBeginInto(alloc, io, cfg, stream);
        errdefer conn.close();
        try conn.exchangeExtensions();
        return conn;
    }

    const HandshakeRole = union(enum) {
        client: [id_len]u8, // infohash we are dialing for
        server: [id_len]u8, // infohash we are supposed to receive
    };

    fn exchangeOpenHandshake(self: *Conn) ConnError!void {
        var remote: [handshake_len]u8 = undefined;
        try self.readExact(&remote, self.cfg.handshake_timeout_ms);
        const parsed = decodeHandshake(&remote) catch return error.HandshakeMalformed;
        self.rendezvous_infohash = remote[28..48].*;
        self.their_reserved = remote[20..28].*;
        self.their_peer_id = parsed.peer_id;
        var hs_buf: [handshake_len]u8 = undefined;
        encodeHandshake(.{ .infohash = self.rendezvous_infohash, .peer_id = self.self_peer_id }, &hs_buf);
        try self.writeAll(&hs_buf);
    }

    fn exchangeHandshake(self: *Conn, role: HandshakeRole) ConnError!void {
        var hs_buf: [handshake_len]u8 = undefined;
        switch (role) {
            .client => |infohash| {
                encodeHandshake(.{ .infohash = infohash, .peer_id = self.self_peer_id }, &hs_buf);
                try self.writeAll(&hs_buf);
                // The client must also verify the peer's handshake: a
                // mismatched infohash is the seeders' way of refusing.
                var remote: [handshake_len]u8 = undefined;
                try self.readExact(&remote, self.cfg.handshake_timeout_ms);
                const got = decodeHandshake(&remote) catch return error.HandshakeMalformed;
                if (!std.mem.eql(u8, &got.infohash, &infohash)) return error.HandshakeMismatch;
                self.rendezvous_infohash = got.infohash;
            },
            .server => |expected| {
                // Server reads first, validates, then answers.
                var remote: [handshake_len]u8 = undefined;
                try self.readExact(&remote, self.cfg.handshake_timeout_ms);
                const got = decodeHandshake(&remote) catch return error.HandshakeMalformed;
                if (!std.mem.eql(u8, &got.infohash, &expected)) return error.HandshakeMismatch;
                self.rendezvous_infohash = got.infohash;
                self.their_reserved = remote[20..28].*;
                self.their_peer_id = got.peer_id;
                encodeHandshake(.{ .infohash = got.infohash, .peer_id = self.self_peer_id }, &hs_buf);
                try self.writeAll(&hs_buf);
            },
        }
    }

    pub fn exchangeExtensions(self: *Conn) ConnError!void {
        {
            var arena_state = std.heap.ArenaAllocator.init(self.alloc);
            defer arena_state.deinit();
            const arena = arena_state.allocator();

            const m_dict: bencode.Value = .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
                .{ .key = @constCast("ut_gittorrent"), .val = .{ .int = self.our_gittorrent_id } },
                .{ .key = @constCast("ut_metadata"), .val = .{ .int = self.our_ut_metadata_id } },
            }) };
            const v_str = try arena.dupe(u8, self.cfg.client_name);
            var kvs: std.ArrayList(bencode.KV) = .empty;
            try kvs.append(arena, .{ .key = @constCast("m"), .val = m_dict });
            if (self.our_mp) |*proof| {
                try kvs.append(arena, .{ .key = @constCast("mp"), .val = .{ .str = try arena.dupe(u8, proof) } });
            }
            if (self.metadata_size != 0) {
                try kvs.append(arena, .{ .key = @constCast("metadata_size"), .val = .{ .int = @intCast(self.metadata_size) } });
            }
            if (self.publisher_hex) |ph| {
                try kvs.append(arena, .{ .key = @constCast("x_gittorrent"), .val = .{ .str = try arena.dupe(u8, ph[0..]) } });
            }
            try kvs.append(arena, .{ .key = @constCast("v"), .val = .{ .str = v_str } });
            const dict: bencode.Value = .{ .dict = try kvs.toOwnedSlice(arena) };

            var payload: std.ArrayList(u8) = .empty;
            defer payload.deinit(arena);
            try payload.append(arena, 0); // ext handshake carries local id 0
            const bytes = try bencode.encode(arena, dict, false);
            try payload.appendSlice(arena, bytes);

            var frame_out: std.ArrayList(u8) = .empty;
            defer frame_out.deinit(arena);
            try appendFrame(arena, &frame_out, ext_msg_id, payload.items);
            try self.writeAll(frame_out.items);
        }
        // Read the remote's BEP 10 handshake.
        {
            var arena_state = std.heap.ArenaAllocator.init(self.alloc);
            defer arena_state.deinit();
            const arena = arena_state.allocator();

            const frame = try self.readFrame(arena, self.cfg.handshake_timeout_ms);
            const f = frame orelse return error.HandshakeMalformed;
            if (f.msg_id != ext_msg_id) return error.HandshakeMalformed;
            if (f.payload.len == 0 or f.payload[0] != 0) return error.HandshakeMalformed;

            const dict = bencode.decode(arena, f.payload[1..]) catch return error.HandshakeMalformed;
            const m = dictGet(dict, "m") orelse return error.NotSupported;
            // Both extensions are optional now: plain BitTorrent
            // clients advertise neither, and they must be able to
            // complete our magnets (ut_metadata -> pieces).
            if (dictGet(m, "ut_gittorrent")) |their_id_val| {
                if (their_id_val == .int) {
                    self.their_gittorrent_id = std.math.cast(u8, their_id_val.int) orelse 0;
                }
            }
            if (dictGet(m, "ut_metadata")) |their_um_val| {
                if (their_um_val == .int) {
                    self.their_ut_metadata_id = std.math.cast(u8, their_um_val.int) orelse 0;
                }
            }
            // R4: the capability proof rides this same handshake. A
            // missing or non-32-byte `mp` stays null; the server drops
            // such connections with the drip-fed delay (no reply).
            if (dictStr(dict, "mp")) |proof_bytes| {
                if (proof_bytes.len == privacy.proof_len) {
                    self.their_mp = proof_bytes[0..privacy.proof_len].*;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Byte transport over the stream wrappers, with poll-based deadlines
    // for reads. Writes are frame-bounded (max `pack_chunk_len` + small
    // overhead); a select()-based writer with per-write deadlines lands
    // with the M7 hardening pass.
    // ------------------------------------------------------------------

    fn nowMs(self: *Conn) i64 {
        return Io.Timestamp.now(self.io, .awake).toMilliseconds();
    }

    fn remainingMs(self: *Conn, deadline: i64) error{Timeout}!i32 {
        const left = deadline - self.nowMs();
        if (left <= 0) return error.Timeout;
        return @intCast(@min(left, std.math.maxInt(i32)));
    }

    fn waitReadable(self: *Conn, deadline: i64) ConnError!void {
        const ms = self.remainingMs(deadline) catch return error.Timeout;
        var fds = [_]posix.pollfd{.{ .fd = self.stream.socket.handle, .events = posix.POLL.IN, .revents = 0 }};
        const n = posix.poll(&fds, ms) catch return error.Io;
        if (n == 0) return error.Timeout;
        const rev = fds[0].revents;
        if (rev & posix.POLL.IN == 0) {
            return if (rev & posix.POLL.HUP != 0) error.Closed else error.Io;
        }
    }

    /// Maps the stream wrapper's recorded socket error into our result.
    fn mapSockRead(self: *Conn) ConnError {
        const err = self.sock_reader.err orelse return error.Io;
        return switch (err) {
            error.Timeout => error.Timeout,
            error.ConnectionResetByPeer, error.SocketUnconnected => error.Closed,
            else => error.Io,
        };
    }

    pub fn readExact(self: *Conn, buf: []u8, timeout_ms: u64) ConnError!void {
        const deadline = self.nowMs() + @as(i64, @intCast(timeout_ms));
        var off: usize = 0;
        while (off < buf.len) {
            if (self.sock_reader.interface.bufferedLen() == 0) {
                try self.waitReadable(deadline);
            }
            const chunk = self.sock_reader.interface.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => return error.Closed,
                error.ReadFailed => return self.mapSockRead(),
            };
            const take_len = @min(chunk.len, buf.len - off);
            const taken = self.sock_reader.interface.take(take_len) catch return self.mapSockRead();
            @memcpy(buf[off .. off + take_len], taken[0..take_len]);
            off += take_len;
        }
    }

    /// Bounded writes: wait for writability under the write deadline,
    /// then push one buffer-sized chunk and flush. `Io.Writer` exposes
    /// no per-operation timeout, so this poll guard is the deadline
    /// mechanism (a full kernel buffer against a dead peer cannot park
    /// us beyond `write_timeout_ms`).
    pub fn writeAll(self: *Conn, bytes: []const u8) ConnError!void {
        const deadline = self.nowMs() + @as(i64, @intCast(self.cfg.write_timeout_ms));
        var off: usize = 0;
        while (off < bytes.len) {
            const ms = self.remainingMs(deadline) catch return error.Timeout;
            var fds = [_]posix.pollfd{.{ .fd = self.stream.socket.handle, .events = posix.POLL.OUT, .revents = 0 }};
            const n = posix.poll(&fds, ms) catch return error.Io;
            if (n == 0) return error.Timeout;
            if (fds[0].revents & (posix.POLL.HUP | posix.POLL.ERR) != 0) return error.Closed;
            const chunk_len = @min(bytes.len - off, self.write_buf.len);
            self.sock_writer.interface.writeAll(bytes[off .. off + chunk_len]) catch |err| switch (err) {
                error.WriteFailed => return self.mapSockWrite(),
            };
            self.sock_writer.interface.flush() catch return self.mapSockWrite();
            off += chunk_len;
        }
    }

    fn mapSockWrite(self: *Conn) ConnError {
        const err = self.sock_writer.err orelse return error.Io;
        return switch (err) {
            error.ConnectionResetByPeer, error.ConnectionRefused, error.SocketUnconnected, error.SocketNotBound => error.Closed,
            else => error.Io,
        };
    }

    /// BEP 3 framing: 4-byte big-endian length (excluding the prefix,
    /// including the message id). A zero-length frame is a keepalive.
    /// Returns null for keepalives.
    pub fn readFrame(self: *Conn, arena: std.mem.Allocator, timeout_ms: u64) ConnError!?Frame {
        if (self.closed) return error.Closed;
        var len_buf: [4]u8 = undefined;
        try self.readExact(&len_buf, timeout_ms);
        const len = std.mem.readInt(u32, &len_buf, .big);
        if (len == 0) return null; // keepalive
        if (len - 1 > self.cfg.max_frame) return error.FrameTooLarge;
        const payload_full = try arena.alloc(u8, len);
        try self.readExact(payload_full, timeout_ms);
        return .{ .msg_id = payload_full[0], .payload = payload_full[1..] };
    }

    pub fn sendFrame(self: *Conn, arena: std.mem.Allocator, msg_id: u8, payload: []const u8) ConnError!void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(arena);
        try appendFrame(arena, &out, msg_id, payload);
        try self.writeAll(out.items);
    }

    /// Sends one `ut_gittorrent` message: our local id byte + envelope.
    pub fn sendGittorrent(self: *Conn, arena: std.mem.Allocator, value: bencode.Value) ConnError!void {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(arena);
        try payload.append(arena, self.their_gittorrent_id);
        const bytes = try bencode.encode(arena, value, false);
        try payload.appendSlice(arena, bytes);
        try self.sendFrame(arena, ext_msg_id, payload.items);
    }
};

// ---------------------------------------------------------------------------
// Shared KRPC-style dict access over bencode values
// ---------------------------------------------------------------------------

fn dictGet(v: bencode.Value, key: []const u8) ?bencode.Value {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key)) return kv.val;
    }
    return null;
}

fn dictStr(v: bencode.Value, key: []const u8) ?[]const u8 {
    const got = dictGet(v, key) orelse return null;
    if (got != .str) return null;
    return got.str;
}

// ---------------------------------------------------------------------------
// Server role: answer `ask` by streaming a packfile
// ---------------------------------------------------------------------------

/// Where the seeder finds packfile bytes for a requested commit.
/// M3 keeps this in-memory; M5 swaps in a streaming source backed by
/// `git-upload-pack`.
/// Metainfo-bearing handle for the M6 torrent path.
pub const TorrentHandle = struct {
    infohash_hex: [hex_len]u8,
};

pub const PackSource = struct {
    ctx: *anyopaque,
    /// Legacy v0.x direct pack stream (packfile in one buffer). Null =
    /// torrent-only seeder. The built-in daemon is torrent-only since
    /// its disk cache (stage 1 of the M9 storage path): a seeder that
    /// streams pieces from disk has no pack buffer to hand back, and
    /// answering `ask` with `sendTorrent` is wire-compatible with every
    /// BEP 10 peer we actually interop with.
    packFor: ?*const fn (ctx: *anyopaque, sha_hex: *const [hex_len]u8) ?[]const u8 = null,
    /// When present and non-null for a sha, an `ask` is answered with
    /// `sendTorrent` and the packfile travels as a real torrent; the
    /// v0.x direct pack stream remains the fallback for peers that
    /// predate it or when the seeder has no metainfo.
    torrentFor: ?*const fn (ctx: *anyopaque, sha_hex: *const [hex_len]u8) ?TorrentHandle = null,
    /// Push policy (docs/PUSH-PATH.md). Null — the default — means
    /// this seeder has no write side at all: a `push` message is
    /// dropped like any unknown key. When non-null, the callback is
    /// gate 1: it verifies the descriptor under its own policy and
    /// either refuses (with `session.reason` set) or fills the session
    /// so the transport can consume the reverse pack stream and report
    /// the verdict the seeder's gates produce.
    onPush: ?*const fn (
        ctx: *anyopaque,
        descriptor: []const u8,
        session: *PushSession,
    ) PushDecision = null,
};

/// Verdict of gate 1.
pub const PushDecision = enum { proceed, refuse };

/// The per-publication seeder state the transport drives. Filled by
/// the policy's gate-1 callback; `finish` runs after the pack
/// terminator has been verified (or was not), and its return value —
/// empty means adopted — becomes the `pushed` verdict's reason.
/// All strings must be static or owned by the session (the
/// per-connection arena outlives this dialogue).
pub const PushSession = struct {
    ctx: *anyopaque,
    /// Byte budget for the reverse pack stream.
    max_bytes: usize,
    /// Refusal / failure reason for the verdict envelopes.
    reason: []const u8 = "refused",
    /// Receives the verified in-order pack stream (index-pack --stdin).
    sink: PackSink,
    /// Post-stream verdict: flushes + reaps the indexer, runs the
    /// object/ref gates, adopts or not. Empty return = adopted.
    finish: *const fn (ctx: *anyopaque, terminator_ok: bool, size: usize) []const u8,
    /// Frees the session's state AFTER the final envelope is sent and
    /// its reason string copied into the connection arena.
    deinit: ?*const fn (ctx: *anyopaque) void = null,
};

/// Handles one connection to completion: expects an `ask`, streams the
/// packfile as chunked extension frames plus a verified terminator,
/// then keeps serving further `ask`s until the peer disconnects or a
/// protocol error occurs.
pub fn serveConn(self: *Conn, source: PackSource) ConnError!void {
    var arena_state = std.heap.ArenaAllocator.init(self.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    while (true) {
        const frame = self.readFrame(arena, self.cfg.msg_timeout_ms) catch |err| switch (err) {
            error.Closed => return, // peer disconnect: clean end of service
            else => |e| return e,
        };
        const f = frame orelse continue; // keepalive
        if (f.msg_id != ext_msg_id) continue; // uninterested in other msg types (M6: extended handshake refresh, etc.)
        if (f.payload.len == 0) continue;
        if (f.payload[0] != self.our_gittorrent_id) continue;

        const dict = bencode.decode(arena, f.payload[1..]) catch return;
        const envelope = dictGet(dict, "gittorrent") orelse return;
        if (dictStr(envelope, "sha")) |sha_hex| {
            var sha20: [id_len]u8 = undefined;
            hexDecode(&sha20, sha_hex) catch return;
            // M6: when the source carries metainfo, answer sendTorrent
            // and let the fetcher run the piece engine.
            if (source.torrentFor) |tf| {
                if (tf(source.ctx, sha_hex[0..hex_len])) |t| {
                    const env = try gittorrentEnvelope(arena, "infoHash", .{ .str = try arena.dupe(u8, &t.infohash_hex) });
                    try self.sendGittorrent(arena, env);
                    // Upstream closes the discovery channel here: the
                    // fetcher opens the torrent's own connection next.
                    // Parking on this conn would deadlock our serialized
                    // accept loop.
                    return;
                }
            }
            // The direct pack path exists only where a seeder keeps
            // pack bytes (tests, embedding callers); a torrent-only
            // seeder never reaches it.
            const pack = (if (source.packFor) |pf| pf(source.ctx, sha_hex[0..hex_len]) else null) orelse return; // unknown sha: drop (upstream ignores too)
            try streamPack(self, pack);
        }
        if (dictGet(envelope, "push")) |push_val| {
            // One push per connection (docs/PUSH-PATH.md). The
            // transport owns framing and streams only; every gate is
            // the policy's business, reached through the hook.
            const hook = source.onPush orelse return;
            if (push_val != .str) return;
            var session: PushSession = undefined;
            switch (hook(source.ctx, push_val.str, &session)) {
                .refuse => {
                    try self.sendGittorrent(arena, try pushAckEnvelope(arena, false, session.reason, 0));
                    return;
                },
                .proceed => try self.sendGittorrent(arena, try pushAckEnvelope(arena, true, "", session.max_bytes)),
            }
            // Reverse pack stream: bounded chunks until the terminator;
            // incremental sha1 mirrors requestPackInto's verification.
            var hasher = std.crypto.hash.Sha1.init(.{});
            var sunk: usize = 0;
            var terminator_ok = false;
            stream: while (true) {
                const pframe = self.readFrame(arena, self.cfg.msg_timeout_ms) catch break;
                const pf = pframe orelse continue;
                if (pf.msg_id != ext_msg_id) continue;
                if (pf.payload.len == 0) continue;
                if (pf.payload[0] != self.our_gittorrent_id) continue;
                const pd = bencode.decode(arena, pf.payload[1..]) catch break;
                const pe = dictGet(pd, "gittorrent") orelse break;
                if (dictGet(pe, "pack")) |chunk| {
                    if (chunk != .str or chunk.str.len == 0) break;
                    if (sunk + chunk.str.len > session.max_bytes) break;
                    session.sink.bytes(session.sink.ctx, chunk.str) catch break;
                    hasher.update(chunk.str);
                    sunk += chunk.str.len;
                    _ = arena_state.reset(.retain_capacity);
                    continue :stream;
                }
                if (dictGet(pe, "packEnd")) |end| {
                    if (end != .dict) break;
                    const sha1_hex = dictStr(end, "sha1") orelse break;
                    if (sha1_hex.len != hex_len) break;
                    const size_val = dictGet(end, "size") orelse break;
                    if (size_val != .int or size_val.int < 0) break;
                    var digest: [id_len]u8 = undefined;
                    hasher.final(&digest);
                    var got_hex: [hex_len]u8 = undefined;
                    hexEncode(&got_hex, &digest);
                    terminator_ok = sunk == @as(usize, @intCast(size_val.int)) and
                        std.mem.eql(u8, &got_hex, sha1_hex[0..hex_len]);
                    break :stream;
                }
            }
            const verdict = session.finish(session.ctx, terminator_ok, sunk);
            try self.sendGittorrent(arena, try pushedEnvelope(arena, verdict.len == 0, verdict));
            if (session.deinit) |fin| fin(session.ctx);
            return;
        }
        // Other `gittorrent` keys are ignored the way upstream does.
        // Per-arena churn is bounded: each datagram decodes and frees in
        // the per-connection arena.
    }
}

fn streamPack(self: *Conn, pack: []const u8) ConnError!void {
    var arena_state = std.heap.ArenaAllocator.init(self.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var off: usize = 0;
    while (off < pack.len) {
        const chunk_len = @min(self.cfg.pack_chunk_len, pack.len - off);
        try self.sendGittorrent(arena, try packChunkPayload(arena, pack[off .. off + chunk_len]));
        off += chunk_len;
        _ = arena_state.reset(.retain_capacity);
    }

    var digest: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(pack, &digest, .{});
    var sha_hex: [hex_len]u8 = undefined;
    hexEncode(&sha_hex, &digest);
    try self.sendGittorrent(arena, try packEndPayload(arena, .{
        .sha1_hex = sha_hex,
        .size = pack.len,
    }));
}

// ---------------------------------------------------------------------------
// Client role: ask for a commit, reassemble the packfile
// ---------------------------------------------------------------------------
/// Sends `ask` for `sha_hex` and consumes the streamed pack. Returns the
/// packfile bytes (caller owns) after verifying the terminator's sha1.
/// Sends `ask` for `sha_hex` and waits only for the seeder's
/// `sendTorrent` reply, returning the pack torrent's infohash without
/// downloading anything. This is the step magnet printing needs: the
/// infohash is what a magnet URI carries (`xt=urn:btih:<hex>`).
/// Errors with `NotATorrent` when the seeder answers with the M5
/// direct pack stream (nothing to point a magnet at).
pub fn requestPackTorrent(
    self: *Conn,
    sha_hex: *const [hex_len]u8,
) (ConnError || error{NotATorrent})![id_len]u8 {
    var arena_state = std.heap.ArenaAllocator.init(self.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try self.sendGittorrent(arena, try askPayload(arena, sha_hex));

    var out_ih: [id_len]u8 = undefined;
    var replied = false;
    var done = false;
    while (!done) {
        // The seeder answers sendTorrent only after building the pack
        // (disk backed: possibly minutes for a huge pack) — the first
        // reply carries the whole wait; later frames are quick.
        const frame = try self.readFrame(arena, if (replied) self.cfg.msg_timeout_ms else self.cfg.first_reply_timeout_ms);
        const f = frame orelse continue; // keepalive
        if (f.msg_id == ext_msg_id and f.payload.len > 0 and f.payload[0] == self.our_gittorrent_id) replied = true;
        if (f.msg_id != ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != self.our_gittorrent_id) continue;

        const dict = bencode.decode(arena, f.payload[1..]) catch return error.ProtocolMalformed;
        const envelope = dictGet(dict, "gittorrent") orelse return error.ProtocolMalformed;
        if (dictStr(envelope, "infoHash")) |ih_str| {
            if (ih_str.len != hex_len) return error.ProtocolMalformed;
            hexDecode(&out_ih, ih_str) catch return error.ProtocolMalformed;
            done = true;
        } else if (dictGet(envelope, "pack") != null or dictGet(envelope, "packEnd") != null) {
            return error.NotATorrent;
        }
        _ = arena_state.reset(.retain_capacity);
    }
    return out_ih;
}

/// Receiver for pack bytes: the pack travels as verified pieces (the
/// torrent path) or bounded chunks (the legacy direct stream), always
/// in order. The stage-2 fetcher streams to disk through this — no
/// caller needs the whole pack in memory.
pub const PackSink = struct {
    ctx: *anyopaque,
    /// Appends the next in-order run of pack bytes.
    bytes: *const fn (ctx: *anyopaque, data: []const u8) error{SinkFailed}!void,
};

/// Sends `ask` for `sha_hex` and streams the pack into `sink`. The
/// torrent path runs the piece engine (`torrentDownloadCore`) into the
/// sink per verified piece and answers no terminator (null); the legacy
/// direct path verifies the terminator's sha1/size incrementally before
/// returning. `max_pack_bytes` bounds the legacy stream only — torrent
/// packs are bounded by metainfo (and disk), not by this process's RAM.
pub fn requestPackInto(
    self: *Conn,
    sha_hex: *const [hex_len]u8,
    sink: PackSink,
) ConnError!?PackEnd {
    var arena_state = std.heap.ArenaAllocator.init(self.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try self.sendGittorrent(arena, try askPayload(arena, sha_hex));

    var received: usize = 0;
    var sha1_state = std.crypto.hash.Sha1.init(.{});
    var replied = false;
    while (true) {
        // Same first-reply window as requestPackTorrent: the seeder
        // may build the pack before answering (disk-backed build).
        const frame = try self.readFrame(arena, if (replied) self.cfg.msg_timeout_ms else self.cfg.first_reply_timeout_ms);
        const f = frame orelse continue; // keepalive
        if (f.msg_id == ext_msg_id and f.payload.len > 0 and f.payload[0] == self.our_gittorrent_id) replied = true;
        if (f.msg_id != ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != self.our_gittorrent_id) continue;

        const dict = bencode.decode(arena, f.payload[1..]) catch return error.ProtocolMalformed;
        const envelope = dictGet(dict, "gittorrent") orelse return error.ProtocolMalformed;
        if (dictStr(envelope, "infoHash")) |ih_str| {
            // M6 path: the seeder pointed us at a real torrent; open a
            // second connection to the same peer with that infohash and
            // run the piece engine straight into the sink. The core
            // hands pieces over in index order, so the adapter is a
            // pure append to the same stream the legacy path appends to.
            if (ih_str.len != hex_len) return error.ProtocolMalformed;
            if (self.peer_addr == null) return error.NotSupported;
            var pack_ih: [id_len]u8 = undefined;
            hexDecode(&pack_ih, ih_str) catch return error.ProtocolMalformed;
            const Append = struct {
                sink: *const PackSink,
                appended: usize = 0,

                fn writeAt(ctx: *anyopaque, offset: usize, bytes: []const u8) error{SinkFailed}!void {
                    const a: *@This() = @ptrCast(@alignCast(ctx));
                    if (offset != a.appended) return error.SinkFailed;
                    a.sink.bytes(a.sink.ctx, bytes) catch return error.SinkFailed;
                    a.appended += bytes.len;
                }
            };
            var adapter = Append{ .sink = &sink };
            try torrentDownloadCore(self.alloc, self.io, self.peer_addr.?, &pack_ih, self.cfg.msg_timeout_ms, .{ .ctx = &adapter, .writeAt = Append.writeAt });
            return null;
        }
        if (dictGet(envelope, "pack")) |chunk| {
            if (chunk != .str) return error.ProtocolMalformed;
            if (received + chunk.str.len > self.cfg.max_pack_bytes) return error.SizeLimit;
            sink.bytes(sink.ctx, chunk.str) catch return error.SinkFailed;
            sha1_state.update(chunk.str);
            received += chunk.str.len;
        } else if (dictGet(envelope, "packEnd")) |end| {
            if (end != .dict) return error.ProtocolMalformed;
            const sha1_hex = dictStr(end, "sha1") orelse return error.ProtocolMalformed;
            if (sha1_hex.len != hex_len) return error.ProtocolMalformed;
            var expected: [hex_len]u8 = undefined;
            @memcpy(&expected, sha1_hex);
            const size_val = dictGet(end, "size") orelse return error.ProtocolMalformed;
            if (size_val != .int or size_val.int < 0) return error.ProtocolMalformed;
            const expected_size: usize = @intCast(size_val.int);
            if (received != expected_size) return error.SizeLimit;
            var digest: [id_len]u8 = undefined;
            sha1_state.final(&digest);
            var got_hex: [hex_len]u8 = undefined;
            hexEncode(&got_hex, &digest);
            if (!std.mem.eql(u8, &got_hex, &expected)) return error.HashMismatch;
            return .{ .sha1_hex = expected, .size = expected_size };
        } else {
            // Unknown gittorrent key: upstream ignores extras; so do we.
        }
        _ = arena_state.reset(.retain_capacity);
    }
    return null;
}

pub fn requestPack(
    self: *Conn,
    sha_hex: *const [hex_len]u8,
    out: *std.ArrayList(u8),
) ConnError!void {
    const Ctx = struct {
        alloc: std.mem.Allocator,
        out: *std.ArrayList(u8),

        fn bytes(ctx: *anyopaque, data: []const u8) error{SinkFailed}!void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            c.out.appendSlice(c.alloc, data) catch return error.SinkFailed;
        }
    };
    var c = Ctx{ .alloc = self.alloc, .out = out };
    _ = try requestPackInto(self, sha_hex, .{ .ctx = &c, .bytes = Ctx.bytes });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn wireHex(bytes: *const [8]u8, out: *[8 * 2]u8) void {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
}

test "handshake codec roundtrip and flags" {
    var infohash: [id_len]u8 = [_]u8{0x2a} ++ [_]u8{0} ** 19;
    const peer_id = makePeerId(testing.io);
    var bytes: [handshake_len]u8 = undefined;
    encodeHandshake(.{ .infohash = infohash, .peer_id = peer_id }, &bytes);
    try testing.expectEqual(@as(u8, 19), bytes[0]);
    try testing.expectEqualStrings(protocol_name, bytes[1..20]);
    try testing.expect(bytes[25] & 0x10 != 0); // BEP 10 capable
    try testing.expect(bytes[20] & 0x01 != 0); // DHT capable
    const got = try decodeHandshake(&bytes);
    try testing.expectEqualSlices(u8, &infohash, &got.infohash);
    try testing.expectEqualStrings(&peer_id, &got.peer_id);

    infohash[0] ^= 0xff;
    var bad: [handshake_len]u8 = undefined;
    encodeHandshake(.{ .infohash = infohash, .peer_id = peer_id }, &bad);
    bad[0] = 17; // wrong length byte
    try testing.expectError(error.HandshakeMalformed, decodeHandshake(&bad));
}

test "frame and envelope codecs" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    try appendFrame(arena, &out, ext_msg_id, "hi");
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 3, ext_msg_id, 'h', 'i' }, out.items);
    try appendKeepalive(arena, &out);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, out.items[7..]);

    // ask envelope decodes as {gittorrent: {sha: <40 hex>}}
    var sha20: [id_len]u8 = [_]u8{0xcd} ++ [_]u8{7} ** 19;
    var sha_hex: [hex_len]u8 = undefined;
    hexEncode(&sha_hex, &sha20);
    const ask = try askPayload(arena, &sha_hex);
    const bytes = try bencode.encode(arena, ask, false);
    const v = try bencode.decode(arena, bytes);
    const gt = dictGet(v, "gittorrent").?;
    try testing.expectEqualStrings(&sha_hex, dictStr(gt, "sha").?);

    try hexDecode(&sha20, &sha_hex);
    try testing.expectEqual(@as(u8, 0xcd), sha20[0]);

    const packed_end = try packEndPayload(arena, .{ .sha1_hex = sha_hex, .size = 4096 });
    const end_bytes = try bencode.encode(arena, packed_end, false);
    const ev = try bencode.decode(arena, end_bytes);
    const gt_end = dictGet(ev, "gittorrent").?;
    const inner = dictGet(gt_end, "packEnd").?;
    try testing.expectEqualStrings(&sha_hex, dictStr(inner, "sha1").?);
    try testing.expectEqual(@as(i64, 4096), dictGet(inner, "size").?.int);
}

const SrcCtx = struct {
    pack: []const u8,
    calls: usize = 0,
};

fn srcPackFor(ctx: *anyopaque, sha_hex: *const [hex_len]u8) ?[]const u8 {
    const self: *SrcCtx = @ptrCast(@alignCast(ctx));
    // The test asks for one specific commit; hash strings arrive as
    // ASCII hex, so decode before comparing raw bytes.
    var raw: [id_len]u8 = undefined;
    hexDecode(&raw, sha_hex) catch return null;
    if (raw[0] != 0xcd) return null;
    self.calls += 1;
    return self.pack;
}

fn acceptServe(
    io: Io,
    alloc: std.mem.Allocator,
    server: *net.Server,
    infohash: [id_len]u8,
    src_ctx: *SrcCtx,
    result: *?ConnError,
) void {
    const stream = server.accept(io) catch {
        return; // the thread's result stays null; the client dial times out
    };
    var conn = Conn.acceptInto(alloc, io, .{ .msg_timeout_ms = 2_000 }, stream, infohash) catch |e| {
        result.* = e;
        stream.close(io);
        return;
    };
    defer conn.close();
    serveConn(&conn, .{ .ctx = src_ctx, .packFor = srcPackFor }) catch |e| {
        result.* = e;
    };
}

test "two nodes: a real git packfile crosses the peer wire" {
    const io = testing.io;
    const alloc = testing.allocator;

    // Stand up a real git repository and pack its history.
    var dir_name_buf: [64]u8 = undefined;
    var rnd: [8]u8 = undefined;
    io.random(&rnd);
    var hex_buf: [16]u8 = undefined;
    wireHex(&rnd, &hex_buf);
    const dir_name = try std.fmt.bufPrint(&dir_name_buf, "tmp-m3-{s}", .{hex_buf[0..12]});
    const fs = std.Io.Dir.cwd();
    try fs.createDirPath(io, dir_name);
    var deleted = false;
    defer {
        if (!deleted) fs.deleteTree(io, dir_name) catch {};
    }

    const run_step = struct {
        fn gitRun(gpa: std.mem.Allocator, io_arg: Io, argv: []const []const u8) !void {
            const res = try std.process.run(gpa, io_arg, .{ .argv = argv });
            defer gpa.free(res.stdout);
            defer gpa.free(res.stderr);
            switch (res.term) {
                .exited => |code| if (code != 0) {
                    return error.GitFailed;
                },
                else => return error.GitFailed,
            }
        }
    }.gitRun;

    try run_step(alloc, io, &.{ "git", "init", "-q", dir_name });
    try run_step(alloc, io, &.{ "git", "-C", dir_name, "config", "user.email", "t@example.com" });
    try run_step(alloc, io, &.{ "git", "-C", dir_name, "config", "user.name", "gt-test" });
    const file_path = try std.fmt.allocPrint(alloc, "{s}/f.txt", .{dir_name});
    defer alloc.free(file_path);
    {
        const f = try fs.createFile(io, file_path, .{ .truncate = true });
        defer f.close(io);
        const payload = "peer-wire round trip content\n";
        try std.Io.File.writeStreamingAll(f, io, payload);
    }
    try run_step(alloc, io, &.{ "git", "-C", dir_name, "add", "f.txt" });
    try run_step(alloc, io, &.{ "git", "-C", dir_name, "commit", "-q", "-m", "m3 fixture" });
    try run_step(alloc, io, &.{ "git", "-C", dir_name, "repack", "-adf" });

    // Locate the pack+idx pair that repack produced.
    const pack_dir_path = try std.fmt.allocPrint(alloc, "{s}/.git/objects/pack", .{dir_name});
    defer alloc.free(pack_dir_path);
    var pack_name: ?[]u8 = null;
    defer if (pack_name) |p| alloc.free(p);
    {
        var pack_dir = try fs.openDir(io, pack_dir_path, .{ .iterate = true });
        defer pack_dir.close(io);
        var it = pack_dir.iterate();
        while (try it.next(io)) |e| {
            if (e.kind != .file) continue;
            if (std.mem.endsWith(u8, e.name, ".pack")) {
                pack_name = try alloc.dupe(u8, e.name);
                break;
            }
        }
    }
    const pack_name_ptr = pack_name orelse return error.TestUnexpectedResult;
    const pack_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ pack_dir_path, pack_name_ptr });
    defer alloc.free(pack_path);
    const pack_file = try fs.openFile(io, pack_path, .{ .mode = .read_only });
    defer pack_file.close(io);
    var pack_reader = pack_file.reader(io, &.{});
    const pack = try pack_reader.interface.allocRemaining(alloc, .limited(16 * 1024 * 1024));
    defer alloc.free(pack);
    try testing.expect(pack.len > 0);

    // The rendezvous infohash is some commit SHA; GitTorrent dials with
    // it in the handshake and asks for its hex form over the extension.
    var sha20: [id_len]u8 = undefined;
    io.random(&sha20);
    sha20[0] = 0xcd; // the test's pack source recognizes this marker byte
    var sha_hex: [hex_len]u8 = undefined;
    hexEncode(&sha_hex, &sha20);

    var addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server = try net.IpAddress.listen(&addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port: u16 = switch (server.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };

    var src_ctx = SrcCtx{ .pack = pack };
    var serve_result: ?ConnError = null;
    const server_thread = try std.Thread.spawn(.{}, acceptServe, .{ io, alloc, &server, sha20, &src_ctx, &serve_result });

    var conn = Conn.dial(alloc, io, .{ .msg_timeout_ms = 2_000 }, .{
        .ip = .{ 127, 0, 0, 1 },
        .port = port,
    }, sha20) catch |e| {
        server_thread.join();
        return e;
    };
    defer conn.close();

    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(alloc);
    try requestPack(&conn, &sha_hex, &received);
    conn.close(); // end of service: the seeder observes EOF, not a timeout
    server_thread.join();

    try testing.expectEqual(@as(usize, 1), src_ctx.calls);
    if (serve_result) |e| {
        // serveConn ends with error.Closed when the client disconnects;
        // anything else is a failure worth re-raising.
        if (e != error.Closed) return e;
    }

    // Git-level verification of the transferred packfile.
    const recv_dir = try std.fmt.allocPrint(alloc, "{s}-recv", .{dir_name});
    defer alloc.free(recv_dir);
    try run_step(alloc, io, &.{ "git", "init", "-q", recv_dir });
    const recv_pack_path = try std.fmt.allocPrint(alloc, "{s}/received.pack", .{recv_dir});
    defer alloc.free(recv_pack_path);
    {
        const f = try fs.createFile(io, recv_pack_path, .{ .truncate = true });
        defer f.close(io);
        try std.Io.File.writeStreamingAll(f, io, received.items);
    }
    // index-pack derives an .idx; --verify then confirms consistency.
    try run_step(alloc, io, &.{ "git", "index-pack", recv_pack_path });
    try run_step(alloc, io, &.{ "git", "index-pack", "--verify", recv_pack_path });

    deleted = true;
    fs.deleteTree(io, dir_name) catch {};
    fs.deleteTree(io, recv_dir) catch {};
}

// ---------------------------------------------------------------------------
// M6: pack-torrent mode (real BitTorrent piece exchange)
// ---------------------------------------------------------------------------
// After `ask`/`sendTorrent` negotiation the fetcher opens a SECOND
// connection whose BEP 3 infohash is the packfile's real metainfo
// infohash. On that connection:
//
//   * metainfo travels as extension payloads (replacing upstream's
//     `ut_metadata` channel, since we control both sides):
//       {gittorrent: {requestMeta: 1}}                  -> fetcher
//       {gittorrent: {torrentMeta: <bencoded info>}}    <- seeder
//   * then standard BEP 3 ids over the same framing:
//       1=unchoke (sent by the seeder once), 5=bitfield, 6=request,
//       7=piece. We skip choke states otherwise: both peers are ours,
//       and the fetcher never requests more than the bitfield covers
//       (the metainfo pins exact piece bounds).

pub const pack_piece_len: usize = 16 * 1024;

/// Requests kept in flight while downloading a pack torrent. Counts
/// BLOCKS (fetchers request <= pack_block_len per BEP 3 request, the
/// ordinary-client convention; whole-piece requests would need frames
/// larger than the wire's 64 KiB cap once pieceLenFor grows pieces).
/// 16 blocks x 16 KiB = the same 256 KiB outstanding the piece window
/// ever promised, so loopback stays snappy and a WAN link stays busy.
pub const pack_piece_window: usize = 16;

/// Block size the fetcher requests within a piece (BEP 3 `begin/length`
/// inside one piece), bounded so a piece frame always fits max_frame.
pub const pack_block_len: usize = 16 * 1024;

const PieceRequest = struct {
    index: usize,
    begin: usize,
    length: usize,
};

const PieceBlock = struct {
    index: usize,
    begin: usize,
    data: []const u8,
};

const PieceGrid = struct {
    piece_len: usize,
    total_len: usize,
    n_pieces: usize,
};

fn appendPieceRequest(arena: std.mem.Allocator, out: *std.ArrayList(u8), r: PieceRequest) bencode.EncodeError!void {
    var payload: [12]u8 = undefined;
    std.mem.writeInt(u32, payload[0..4], @intCast(r.index), .big);
    std.mem.writeInt(u32, payload[4..8], @intCast(r.begin), .big);
    std.mem.writeInt(u32, payload[8..12], @intCast(r.length), .big);
    try appendFrame(arena, out, 6, &payload);
}

fn appendPieceBlock(arena: std.mem.Allocator, out: *std.ArrayList(u8), b: PieceBlock) bencode.EncodeError!void {
    // payload = [index u32 BE][begin u32 BE][data...]
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(arena);
    try payload.appendSlice(arena, &[_]u8{0} ** 8);
    std.mem.writeInt(u32, payload.items[0..4], @intCast(b.index), .big);
    std.mem.writeInt(u32, payload.items[4..8], @intCast(b.begin), .big);
    try payload.appendSlice(arena, b.data);
    try appendFrame(arena, out, 7, payload.items);
}

fn appendInterested(arena: std.mem.Allocator, out: *std.ArrayList(u8)) bencode.EncodeError!void {
    try appendFrame(arena, out, 2, &.{});
}

fn appendUnchoke(arena: std.mem.Allocator, out: *std.ArrayList(u8)) bencode.EncodeError!void {
    try appendFrame(arena, out, 1, &.{});
}

fn appendBitfield(arena: std.mem.Allocator, out: *std.ArrayList(u8), n_pieces: usize) bencode.EncodeError!void {
    // All-ones bitfield for `n_pieces` bits.
    const n_bytes = (n_pieces + 7) / 8;
    const bits = try arena.alloc(u8, n_bytes);
    @memset(bits, 0xff);
    const rem = n_bytes * 8 - n_pieces;
    if (rem > 0) {
        bits[n_bytes - 1] &= (@as(u8, 0xff) << @intCast(rem));
    }
    try appendFrame(arena, out, 5, bits);
}

/// SEEDER side for pack-torrent connections (M6). Serves metainfo and
/// pieces for the pack whose bytes the caller supplies.
pub const TorrentSource = struct {
    ctx: *anyopaque,
    /// Returns a pack reader + its metainfo for the dialed infohash;
    /// null when this daemon does not hold it.
    packForInfohash: *const fn (ctx: *anyopaque, infohash: *const [id_len]u8) ?TorrentPack,
};

pub const ReadAtError = error{Io};

/// Read handle for one pack torrent serve. The pack LIVES ON DISK (the
/// M9 storage path): requests resolve through `readAt`, a positional
/// read independent per call — pread semantics, no shared cursor — so
/// a seeder's memory is one piece buffer per connection, whatever the
/// payload size. `src` must out-own the daemon's cache: the open file
/// and the metainfo copy handed over here survive cache eviction (an
/// unlinked file stays readable through an open descriptor), so a
/// serve never aliases state the cache may free.
pub const TorrentPack = struct {
    /// Metainfo for the pack (stable per pack; also the BEP 9 blob).
    info_bencoded: []const u8,
    /// Total packfile length; must agree with the metainfo.
    total_len: usize,
    /// Publisher identity for the extended handshake's x_gittorrent
    /// field (40 hex user key); null = anonymous serve.
    publisher_hex: ?[40]u8 = null,
    /// Source object backing reads (owned file handle or memory).
    src: *anyopaque,
    /// Reads exactly `buf.len` bytes at `offset` from the pack stream.
    readAt: *const fn (src: *anyopaque, buf: []u8, offset: usize) ReadAtError!void,
    /// Releases `src` (close fd, free memory); null for borrowed src.
    deinit: ?*const fn (src: *anyopaque) void = null,
    /// Private-swarm serving plan (docs/PRIVATE-SWARMS.md R2). When
    /// set, `info_bencoded` is the SEALED torrentMeta frame
    /// (`0x01 || ct || tag`): the metainfo travels sealed and every
    /// piece serves as ciphertext (`plain piece || tag`) under its
    /// derived nonce. The pack file itself stays plaintext; only the
    /// wire is sealed. `total_len` is the WIRE length.
    privacy: ?ServePrivacy = null,
};

/// The R4 gate (docs/PRIVATE-SWARMS.md): true when the connection's
/// extension handshake carried a valid `mp` proof for this swarm —
/// computed over exactly the bytes the client's handshake carried
/// (rendezvous dialed, reserved field, peer id), keyed by the wire MAC
/// the seeder derived from the capability. Serves everything only when
/// true; the caller drip-delays and drops on false.
pub fn privacyProofOk(conn: *const Conn, wire_mac: *const [32]u8) bool {
    const expected = privacy.macProof(wire_mac, &conn.rendezvous_infohash, &conn.their_reserved, &conn.their_peer_id);
    const got = conn.their_mp orelse return false;
    return privacy.proofEql(&got, &expected);
}

/// The private-swarm serve parameters (R2). The content key and
/// generation are all that both roles need: every piece nonce is
/// derived locally, no nonce travels.
pub const ServePrivacy = struct {
    content_key: [32]u8,
    generation: u32,
};

/// Torrent-mode serve loop: requestMeta -> torrentMeta; BEP 3 piece
/// requests -> pieces. Runs until the peer disconnects.
pub fn serveTorrentConn(
    self: *Conn,
    source: TorrentSource,
) ConnError!void {
    const pack = source.packForInfohash(source.ctx, &self.rendezvous_infohash) orelse return;
    defer if (pack.deinit) |df| df(pack.src);

    var arena_state = std.heap.ArenaAllocator.init(self.alloc);
    defer arena_state.deinit();

    // Requests address bytes as (index, begin) pairs per BEP 3; resolve
    // them against the metainfo's piece grid. The upstream comparison
    // bench found this: a pack larger than one piece had every index
    // served from its `begin` offset, because only single-piece packs
    // ever ran through here before.
    //
    // For a private swarm (R2) the metainfo travels SEALED, so the
    // wire carries a ciphertext piece grid: piece i is
    // plain_len_i + 16 bytes (plain piece || tag). The grid below is
    // parsed from the DECRYPTED info; the wire length re-pads the
    // total for the BEP 3 request bounds.
    const serve_privacy: ?ServePrivacy = pack.privacy;
    var plain_total: usize = 0;
    const grid: PieceGrid = blk: {
        var info_bytes: []const u8 = pack.info_bencoded;
        if (pack.privacy) |sp| {
            // The sealed frame must decrypt with the exact key the
            // seeder configured: anything else would betray R2.
            info_bytes = privacy.openMetaFrame(arena_state.allocator(), pack.info_bencoded, &sp.content_key, false) catch return error.ProtocolMalformed;
            const meta = bencode.decode(arena_state.allocator(), info_bytes) catch return error.ProtocolMalformed;
            const len_field = dictGet(meta, "length") orelse return error.ProtocolMalformed;
            if (len_field != .int) return error.ProtocolMalformed;
            plain_total = @intCast(len_field.int);
        }
        const info = bencode.decode(arena_state.allocator(), info_bytes) catch return error.ProtocolMalformed;
        const len_field = dictGet(info, "length") orelse return error.ProtocolMalformed;
        const plen_field = dictGet(info, "piece length") orelse return error.ProtocolMalformed;
        if (len_field != .int or plen_field != .int) return error.ProtocolMalformed;
        const piece_len: usize = @intCast(plen_field.int);
        var total_len: usize = @intCast(len_field.int);
        if (piece_len == 0 or total_len == 0) return error.ProtocolMalformed;
        if (pack.privacy != null) {
            // Wire accounting: every piece carries +16 bytes of tag.
            const n_pieces = (total_len + piece_len - 1) / piece_len;
            total_len += n_pieces * privacy.aead_tag_len;
        } else if (total_len != pack.total_len) return error.ProtocolMalformed;
        break :blk .{
            .piece_len = piece_len,
            .total_len = total_len,
            .n_pieces = (total_len + piece_len - 1) / piece_len,
        };
    };

    // One piece-sized buffer per connection, whatever the transport
    // does; every request read lands in it. This is the seeder's
    // entire pack-related memory cost.
    const piece_buf = try self.alloc.alloc(u8, grid.piece_len);
    defer self.alloc.free(piece_buf);
    // Private swarms also keep one ciphertext assembly buffer (the
    // wire piece is `plain || tag`, built here per request).
    const enc_buf: ?[]u8 = if (serve_privacy != null)
        try self.alloc.alloc(u8, grid.piece_len + privacy.aead_tag_len)
    else
        null;
    defer if (enc_buf) |eb| self.alloc.free(eb);

    // Keep the connection simple: one unchoke after the handshake (we
    // are never choked ourselves; send unchoke proactively), plus a
    // full bitfield so standards-conforming clients know immediately
    // that we are a seed. Our own fetcher ignores id 5.
    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(arena_state.allocator());
        try appendUnchoke(arena_state.allocator(), &out);
        try appendBitfield(arena_state.allocator(), &out, grid.n_pieces);
        try self.writeAll(out.items);
    }

    // BEP 9: the metadata payload is the bencoded info dict, VERBATIM
    // -- its sha1 must equal the magnet's xt, because magnet-only
    // clients verify exactly that. Identity fields do NOT belong here
    // (they would break the hash); they ride the extended handshake.
    const meta_blob: []const u8 = pack.info_bencoded;

    while (true) {
        const frame = self.readFrame(arena_state.allocator(), self.cfg.msg_timeout_ms) catch |err| switch (err) {
            error.Closed => return,
            else => |e| return e,
        };
        const f = frame orelse continue; // keepalive
        switch (f.msg_id) {
            ext_msg_id => {
                if (f.payload.len == 0) continue;
                // BEP 9 ut_metadata: requests are bencode dicts
                // {msg_type:0, piece:N}; we answer with
                // {msg_type:1, piece:N, total_size:T} + the chunk
                // appended after the dict, or {msg_type:2, piece:N}
                // when the piece is out of range. Their frames carry
                // their advertised id, per the BEP 10 convention used
                // throughout this file.
                if (f.payload[0] == self.our_ut_metadata_id) {
                    const d = arena_state.allocator();
                    const um = bencode.decode(d, f.payload[1..]) catch {
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    };
                    const mt = dictGet(um, "msg_type") orelse {
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    };
                    const piece = dictGet(um, "piece") orelse {
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    };
                    if (mt != .int or piece != .int or mt.int != 0) {
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    }
                    // Arena-owned, deliberately no deinit: the frame
                    // arena resets wholesale between iterations, after
                    // the bytes are on the wire.
                    var reply: std.ArrayList(u8) = .empty;
                    try reply.append(d, self.their_ut_metadata_id);
                    const offset = std.math.cast(usize, piece.int) orelse {
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    };
                    if (offset * 16 * 1024 >= meta_blob.len) {
                        const reject: bencode.Value = .{ .dict = try d.dupe(bencode.KV, &[_]bencode.KV{
                            .{ .key = @constCast("msg_type"), .val = .{ .int = 2 } },
                            .{ .key = @constCast("piece"), .val = piece },
                        }) };
                        const bytes = try bencode.encode(d, reject, false);
                        try reply.appendSlice(d, bytes);
                        try self.sendFrame(d, ext_msg_id, reply.items);
                        _ = arena_state.reset(.retain_capacity);
                        continue;
                    }
                    const begin = offset * 16 * 1024;
                    const end = @min(begin + 16 * 1024, meta_blob.len);
                    const data_reply: bencode.Value = .{ .dict = try d.dupe(bencode.KV, &[_]bencode.KV{
                        .{ .key = @constCast("msg_type"), .val = .{ .int = 1 } },
                        .{ .key = @constCast("piece"), .val = piece },
                        .{ .key = @constCast("total_size"), .val = .{ .int = @intCast(meta_blob.len) } },
                    }) };
                    const bytes = try bencode.encode(d, data_reply, false);
                    try reply.appendSlice(d, bytes);
                    try reply.appendSlice(d, meta_blob[begin..end]);
                    try self.sendFrame(d, ext_msg_id, reply.items);
                    _ = arena_state.reset(.retain_capacity);
                    continue;
                }
                if (f.payload[0] != self.our_gittorrent_id) continue;
                // Decode and answer in a private arena: resetting the
                // frame arena here would free `f`'s payload while we are
                // still decoding it (the benchmark's multi-piece pack
                // test caught this as flaky decode failures / timeouts).
                var case_arena = std.heap.ArenaAllocator.init(self.alloc);
                defer case_arena.deinit();
                const d = case_arena.allocator();
                const dict = bencode.decode(d, f.payload[1..]) catch continue;
                const env = dictGet(dict, "gittorrent") orelse continue;
                if (dictGet(env, "requestMeta") != null) {
                    const meta_env = try gittorrentEnvelope(d, "torrentMeta", .{ .str = try d.dupe(u8, pack.info_bencoded) });
                    var payload: std.ArrayList(u8) = .empty;
                    defer payload.deinit(d);
                    try payload.append(d, self.their_gittorrent_id);
                    const bytes = try bencode.encode(d, meta_env, false);
                    try payload.appendSlice(d, bytes);
                    try self.sendFrame(d, ext_msg_id, payload.items);
                }
            },
            6 => { // request(index, begin, len)
                if (f.payload.len < 12) return;
                const req = PieceRequest{
                    .index = std.mem.readInt(u32, f.payload[0..4], .big),
                    .begin = std.mem.readInt(u32, f.payload[4..8], .big),
                    .length = std.mem.readInt(u32, f.payload[8..12], .big),
                };
                // One arena per request (decode + reply); the piece
                // buffer below is reused across requests.
                if (req.index >= grid.n_pieces) return;

                if (serve_privacy) |sp| {
                    // R2: the wire piece is the ENCRYPTED piece (plain
                    // piece || tag), built fresh here — the plaintext
                    // never leaves the process, and no nonce is stored
                    // or travels (both roles derive it). Blocks address
                    // the ciphertext blob: (index, begin, len) must
                    // stay inside its wire piece.
                    const plain_len = @min(grid.piece_len, plain_total - req.index * grid.piece_len);
                    const wire_len = plain_len + privacy.aead_tag_len;
                    if (req.begin + req.length > wire_len) return;
                    pack.readAt(pack.src, piece_buf[0..plain_len], req.index * grid.piece_len) catch return error.Io;
                    var tag: [privacy.aead_tag_len]u8 = undefined;
                    privacy.sealPiece(enc_buf.?[0..plain_len], &tag, piece_buf[0..plain_len], &sp.content_key, sp.generation, @intCast(req.index));
                    @memcpy(enc_buf.?[plain_len..][0..privacy.aead_tag_len], tag[0..]);
                    var arena_state2 = std.heap.ArenaAllocator.init(self.alloc);
                    defer arena_state2.deinit();
                    var out: std.ArrayList(u8) = .empty;
                    defer out.deinit(arena_state2.allocator());
                    try appendPieceBlock(arena_state2.allocator(), &out, .{
                        .index = req.index,
                        .begin = req.begin,
                        .data = enc_buf.?[req.begin..][0..req.length],
                    });
                    try self.writeAll(out.items);
                    _ = arena_state.reset(.retain_capacity);
                    continue;
                }

                // Public bounds per BEP 3: the (index, begin, length)
                // triple must stay inside its own piece and inside the
                // pack, so a hostile peer cannot make us serve
                // cross-piece or out-of-range bytes.
                if (req.begin + req.length > grid.piece_len) return;
                const start = req.index * grid.piece_len + req.begin;
                const end = start + req.length;
                if (end > grid.total_len) return;
                // Positional read: no cursor, no offsets to keep in
                // step across pipelined requests — each request names
                // exactly the bytes it wants.
                pack.readAt(pack.src, piece_buf[0..req.length], start) catch return error.Io;
                var arena_state2 = std.heap.ArenaAllocator.init(self.alloc);
                defer arena_state2.deinit();
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(arena_state2.allocator());
                try appendPieceBlock(arena_state2.allocator(), &out, .{
                    .index = req.index,
                    .begin = req.begin,
                    .data = piece_buf[0..req.length],
                });
                try self.writeAll(out.items);
            },
            else => {},
        }
        _ = arena_state.reset(.retain_capacity);
    }
}

/// Destination for one pack torrent download: verified pieces land at
/// their pack offset (`r0`), in index order (single-peer conns deliver
/// in order). Stage-2 fetchers stream to disk; tests and small flows
/// use the RAM wrapper.
pub const PieceWriter = struct {
    ctx: *anyopaque,
    writeAt: *const fn (ctx: *anyopaque, offset: usize, bytes: []const u8) error{SinkFailed}!void,
};

/// Fetcher side of the pack torrent: connects to `peer_addr`, fetches
/// metainfo via `requestMeta`, and downloads every piece, verifying
/// each piece's sha1 against the metainfo before handing it to `w`.
/// Memory cost is one piece buffer (+ metainfo), whatever the pack.
pub fn torrentDownloadCore(
    alloc: std.mem.Allocator,
    io: Io,
    peer_addr: dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    w: PieceWriter,
) ConnError!void {
    var conn = try Conn.dial(alloc, io, .{ .msg_timeout_ms = timeout_ms }, peer_addr, pack_infohash.*);
    defer conn.close();

    const meta_keep = (try torrentMetaExchange(&conn, timeout_ms)) orelse return error.ProtocolMalformed;
    defer alloc.free(meta_keep);

    // Parse the metainfo: length, piece length, pieces. `info` aliases
    // `meta_keep` and stays valid for the rest of this function.
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const meta_raw: []const u8 = meta_keep;
    const info = bencode.decode(arena_state.allocator(), meta_raw) catch return error.ProtocolMalformed;
    const length_field = dictGet(info, "length") orelse return error.ProtocolMalformed;
    const plen_field = dictGet(info, "piece length") orelse return error.ProtocolMalformed;
    const pieces_field = dictGet(info, "pieces") orelse return error.ProtocolMalformed;
    if (length_field != .int or plen_field != .int or pieces_field != .str) return error.ProtocolMalformed;
    if (length_field.int <= 0 or plen_field.int <= 0) return error.ProtocolMalformed;
    const total_len: usize = @intCast(length_field.int);
    const piece_len: usize = @intCast(plen_field.int);
    if (pieces_field.str.len % 20 != 0) return error.ProtocolMalformed;
    const n_pieces = pieces_field.str.len / 20;
    if (n_pieces != (total_len + piece_len - 1) / piece_len) return error.ProtocolMalformed;

    // One piece-sized landing buffer; pieces stream to `w` at their
    // pack offset as soon as they verify.
    const piece_recv = try alloc.alloc(u8, piece_len);
    defer alloc.free(piece_recv);
    var expected_piece: usize = 0; // first piece with outstanding blocks
    var piece_have: usize = 0; // bytes of expected_piece received

    // Pipelined retrieval. Requests are BLOCKS within pieces (<= 16 KiB
    // each, the ordinary BT client convention — a whole-piece request
    // would blow the 64 KiB frame cap as soon as pieceLenFor grows the
    // pieces past it). The seeder answers frames in order, so pieces
    // complete in index order; the in-order checks below are the
    // protocol promise this implementation relies on, stated outright.
    const done = try alloc.alloc(bool, n_pieces);
    defer alloc.free(done);
    @memset(done, false);
    var remaining = n_pieces;

    // Request cursor: every block of the torrent, in order.
    var next_piece: usize = 0;
    var next_begin: usize = 0;
    var blocks_sent: usize = 0;
    var blocks_received: usize = 0;

    var frame_arena = std.heap.ArenaAllocator.init(alloc);
    defer frame_arena.deinit();

    while (remaining > 0) {
        // Refill the window with block requests while budget remains
        // and unrequested blocks exist.
        if (blocks_sent - blocks_received < pack_piece_window and next_piece < n_pieces) {
            _ = frame_arena.reset(.retain_capacity);
            const ra = frame_arena.allocator();
            var batch: std.ArrayList(u8) = .empty;
            defer batch.deinit(ra);
            var budget = pack_piece_window - (blocks_sent - blocks_received);
            while (budget > 0 and next_piece < n_pieces) : (blocks_sent += 1) {
                const r0 = next_piece * piece_len;
                const r1 = @min(r0 + piece_len, total_len);
                const take = @min(pack_block_len, r1 - (r0 + next_begin));
                try appendPieceRequest(ra, &batch, .{
                    .index = next_piece,
                    .begin = next_begin,
                    .length = take,
                });
                budget -= 1;
                next_begin += take;
                if (r0 + next_begin >= r1) {
                    next_piece += 1;
                    next_begin = 0;
                }
            }
            try conn.writeAll(batch.items);
        }

        _ = frame_arena.reset(.retain_capacity);
        const ra = frame_arena.allocator();
        const frame = try conn.readFrame(ra, timeout_ms);
        const f = frame orelse continue;
        switch (f.msg_id) {
            1 => {}, // unchoke: informational
            7 => {
                if (f.payload.len < 8) return error.ProtocolMalformed;
                const p_idx: usize = std.mem.readInt(u32, f.payload[0..4], .big);
                const p_begin: usize = std.mem.readInt(u32, f.payload[4..8], .big);
                const chunk = f.payload[8..];
                // Every delivered piece reply counts against the window,
                // duplicates included (the counter exists to throttle
                // request emission, not to grade the peer).
                blocks_received += 1;
                if (p_idx >= n_pieces) continue;
                if (done[p_idx]) continue; // duplicate for a finished piece
                if (p_idx != expected_piece) {
                    if (p_idx < expected_piece) continue; // old duplicate
                    return error.ProtocolMalformed; // out-of-order piece
                }
                const r0 = p_idx * piece_len;
                const r1 = @min(r0 + piece_len, total_len);
                if (p_begin % pack_block_len != 0 or p_begin + chunk.len > r1 - r0) {
                    return error.ProtocolMalformed;
                }
                if (p_begin != piece_have) {
                    if (p_begin < piece_have) continue; // duplicate block
                    return error.ProtocolMalformed; // hole: in-order broken
                }
                @memcpy(piece_recv[p_begin..][0..chunk.len], chunk);
                piece_have += chunk.len;
                if (piece_have != r1 - r0) continue; // piece not complete yet
                var h: [20]u8 = undefined;
                std.crypto.hash.Sha1.hash(piece_recv[0..piece_have], &h, .{});
                const want = pieces_field.str[p_idx * 20 ..][0..20];
                if (!std.mem.eql(u8, &h, want)) {
                    return error.HashMismatch;
                }
                // Verified piece: hand it downstream at its pack offset.
                w.writeAt(w.ctx, r0, piece_recv[0..piece_have]) catch return error.SinkFailed;
                done[p_idx] = true;
                expected_piece += 1;
                piece_have = 0;
                remaining -= 1;
            },
            else => {},
        }
    }
}

/// RAM convenience wrapper: the whole pack in one owned allocation.
/// The streaming path (disk sink) is the honest fetch; this stays for
/// tests and tiny flows.
pub fn torrentDownload(
    alloc: std.mem.Allocator,
    io: Io,
    peer_addr: dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
) ConnError![]u8 {
    const Ctx = struct {
        alloc: std.mem.Allocator,
        list: std.ArrayList(u8) = .empty,

        fn writeAt(ctx: *anyopaque, offset: usize, bytes: []const u8) error{SinkFailed}!void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            // Streamed core hands pieces over in index order; the RAM
            // sink is therefore a pure append.
            if (offset != c.list.items.len) return error.SinkFailed;
            c.list.appendSlice(c.alloc, bytes) catch return error.SinkFailed;
        }
    };
    var c = Ctx{ .alloc = alloc };
    errdefer c.list.deinit(alloc);
    try torrentDownloadCore(alloc, io, peer_addr, pack_infohash, timeout_ms, .{ .ctx = &c, .writeAt = Ctx.writeAt });
    return c.list.toOwnedSlice(alloc);
}

/// Disk sink: verified pieces land in `file` at their pack offset.
pub fn torrentDownloadInto(
    alloc: std.mem.Allocator,
    io: Io,
    peer_addr: dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    file: Io.File,
) ConnError!void {
    const Ctx = struct {
        io: Io,
        file: Io.File,

        fn writeAt(ctx: *anyopaque, offset: usize, bytes: []const u8) error{SinkFailed}!void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            c.file.writePositionalAll(c.io, bytes, offset) catch return error.SinkFailed;
        }
    };
    var c = Ctx{ .io = io, .file = file };
    try torrentDownloadCore(alloc, io, peer_addr, pack_infohash, timeout_ms, .{ .ctx = &c, .writeAt = Ctx.writeAt });
}

/// Pure-stream sink: verified pieces append to a writer in pack order
/// (the single-peer in-order promise). This is what feeds
/// `git index-pack --stdin` while pieces verify, overlapping git's
/// work with the transfer.
pub fn torrentDownloadIntoStream(
    alloc: std.mem.Allocator,
    io: Io,
    peer_addr: dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    writer: *Io.Writer,
) ConnError!void {
    const Ctx = struct {
        w: *Io.Writer,
        appended: usize = 0,

        fn writeAt(ctx: *anyopaque, offset: usize, bytes: []const u8) error{SinkFailed}!void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            if (offset != c.appended) return error.SinkFailed;
            c.w.writeAll(bytes) catch return error.SinkFailed;
            c.appended += bytes.len;
        }
    };
    var c = Ctx{ .w = writer };
    try torrentDownloadCore(alloc, io, peer_addr, pack_infohash, timeout_ms, .{ .ctx = &c, .writeAt = Ctx.writeAt });
}

/// ---------------------------------------------------------------------------
/// Multi-peer retrieval with a persistent piece spool (the M9
/// acceptance: concurrent retrieval from more than one seeder, seeder
/// loss recovered, interrupted transfers resumed).
/// ---------------------------------------------------------------------------

/// Sends `interested` + `requestMeta`, consuming unchoke/bitfield/etc.,
/// and returns the first `torrentMeta` reply's metainfo bytes — dupe
/// owned by `conn.alloc`. `null` means the peer refuses or deviates.
fn torrentMetaExchange(conn: *Conn, timeout_ms: u64) ConnError!?[]u8 {
    var arena_state = std.heap.ArenaAllocator.init(conn.alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(arena);
        try appendInterested(arena, &out);
        const meta_req = try gittorrentEnvelope(arena, "requestMeta", .{ .int = 1 });
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(arena);
        try payload.append(arena, conn.their_gittorrent_id);
        const bytes = try bencode.encode(arena, meta_req, false);
        try payload.appendSlice(arena, bytes);
        try appendFrame(arena, &out, ext_msg_id, payload.items);
        try conn.writeAll(out.items);
    }

    while (true) {
        const frame = try conn.readFrame(arena, timeout_ms);
        const f = frame orelse continue; // keepalive
        if (f.msg_id != ext_msg_id) continue;
        if (f.payload.len == 0 or f.payload[0] != conn.their_gittorrent_id) continue;
        const d = arena_state.allocator();
        const dict = bencode.decode(d, f.payload[1..]) catch continue;
        const env = dictGet(dict, "gittorrent") orelse continue;
        if (dictGet(env, "torrentMeta")) |tm| {
            if (tm == .str) return try conn.alloc.dupe(u8, tm.str);
            // Deviant shape: the peer answered, wrongly.
            return null;
        }
    }
}

/// Parsed metainfo plus the pinned bytes. `hashes` is owned separately
/// from `bytes` (the decode arena dies on return); free via `free`.
/// `bytes` is exactly what the peer sent: the plaintext bencode for a
/// public swarm, the sealed frame for a private one (the byte-exact
/// cross-seeder comparison compares these).
pub const MetaPack = struct {
    bytes: []u8,
    total_len: usize,
    piece_len: usize,
    n_pieces: usize,
    hashes: []const u8,
    /// Private-swarm fetch plan (docs/PRIVATE-SWARMS.md R2). When set,
    /// `bytes` is the sealed frame, `total_len` is the PLAINTEXT
    /// length, the piece grid is the plaintext one, and every
    /// downloaded piece is decrypted before its SHA-1 verification.
    privacy: ?PrivatePlan = null,

    pub fn free(self: *MetaPack, alloc: std.mem.Allocator) void {
        alloc.free(self.bytes);
        alloc.free(@constCast(self.hashes));
    }
};

/// The private-swarm fetch parameters: everything the fetcher derives
/// from the capability URL (docs/PRIVATE-SWARMS.md). `rendezvous` is
/// the DHT announce + wire handshake key; pieces travel ciphertext
/// under the per-piece derived nonce.
pub const PrivatePlan = struct {
    content_key: [32]u8,
    generation: u32,
    wire_mac: [32]u8,
};

/// Parses one metainfo dict; `hashes` is a view into `bytes`.
pub fn parseMetaPack(alloc: std.mem.Allocator, bytes: []const u8) (ConnError || bencode.DecodeError)!MetaPack {
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const info = try bencode.decode(arena_state.allocator(), bytes);
    const length_field = dictGet(info, "length") orelse return error.ProtocolMalformed;
    const plen_field = dictGet(info, "piece length") orelse return error.ProtocolMalformed;
    const pieces_field = dictGet(info, "pieces") orelse return error.ProtocolMalformed;
    if (length_field != .int or plen_field != .int or pieces_field != .str) return error.ProtocolMalformed;
    if (length_field.int <= 0 or plen_field.int <= 0) return error.ProtocolMalformed;
    const total_len: usize = @intCast(length_field.int);
    const piece_len: usize = @intCast(plen_field.int);
    if (pieces_field.str.len % 20 != 0) return error.ProtocolMalformed;
    const n_pieces = pieces_field.str.len / 20;
    if (n_pieces != (total_len + piece_len - 1) / piece_len) return error.ProtocolMalformed;
    return .{
        .bytes = try alloc.dupe(u8, bytes),
        .total_len = total_len,
        .piece_len = piece_len,
        .n_pieces = n_pieces,
        // Own the hash blob: the decoded view dies with this function's
        // arena.
        .hashes = try alloc.dupe(u8, pieces_field.str),
    };
}

/// Dials the candidate seeders in order until one answers
/// `requestMeta`; returns the pinned metainfo. `null` when none of
/// them does — every dial is closed before the next. With a `plan`,
/// the dial carries the R4 `mp` proof and the reply must be the SEALED
/// metainfo frame (docs/PRIVATE-SWARMS.md): it is decrypted and parsed
/// as plaintext meta, failing closed on anything else.
pub fn torrentFetchMeta(
    alloc: std.mem.Allocator,
    io: Io,
    addrs: []const dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    plan: ?*const PrivatePlan,
) ?MetaPack {
    for (addrs) |addr| {
        var conn = if (plan) |p|
            Conn.dialPrivate(alloc, io, .{ .msg_timeout_ms = timeout_ms }, addr, pack_infohash.*, &p.wire_mac) catch continue
        else
            Conn.dial(alloc, io, .{ .msg_timeout_ms = timeout_ms }, addr, pack_infohash.*) catch continue;
        defer conn.close();
        const meta_keep = (torrentMetaExchange(&conn, timeout_ms) catch continue) orelse continue;
        if (plan) |p| {
            defer alloc.free(meta_keep);
            // Fail closed: a private swarm only accepts the sealed
            // frame (flag 0x01), decrypted with the derived content
            // key. The pinned meta bytes stay the SEALED frame exactly
            // as received, so cross-seeder comparison is on wire bytes.
            const plain = privacy.openMetaFrame(alloc, meta_keep, &p.content_key, false) catch continue;
            defer alloc.free(plain);
            var parsed = parseMetaPack(alloc, plain) catch continue;
            // The pinned meta bytes are the SEALED frame exactly as
            // received (the piece spool byte-compares what peer seeders
            // actually send; the parsed totals/hashes stay plaintext).
            alloc.free(parsed.bytes);
            parsed.bytes = alloc.dupe(u8, meta_keep) catch continue;
            parsed.privacy = p.*;
            return parsed;
        }
        const parsed = parseMetaPack(alloc, meta_keep) catch {
            alloc.free(meta_keep);
            continue;
        };
        alloc.free(meta_keep);
        return parsed;
    }
    return null;
}

/// Persistent piece spool: verified pieces live in a `.part` file at
/// their pack offsets, remembered by a bencode sidecar. An interrupted
/// fetch leaves both behind; the next fetch with the same infohash
/// adopts them and only fetches what is missing. Corruption of either
/// artifact degrades to a fresh start (the sidecar must match the
/// pinned metainfo and the part file's length), never to wrong data.
pub const PieceSpool = struct {
    pub const WriteStateError = error{ OutOfMemory, Io } || bencode.EncodeError || Io.Writer.Error || Io.File.OpenError || Io.File.SetLengthError;

    /// Guards `have`/`done_count` between concurrent sweep workers.
    mu: Io.Mutex = .init,

    alloc: std.mem.Allocator,
    io: Io,
    part_path: []u8,
    state_path: []u8,
    file: Io.File,
    infohash: [id_len]u8,
    /// Pinned metainfo; every seeder must answer byte-identical meta,
    /// so a hostile or divergent seeder is dropped, not trusted.
    meta_bytes: []u8,
    /// Piece sha1 blob (owned view, 20 bytes per piece).
    hashes: []const u8,
    total_len: usize,
    piece_len: usize,
    n_pieces: usize,
    have: []bool,
    done_count: usize = 0,
    /// Private-swarm plan carried from the pinned metainfo (null =
    /// public swarm). Pieces travel ciphertext (plain || tag) and are
    /// decrypted before verification and commit.
    plan: ?PrivatePlan = null,

    pub const OpenError = error{ OutOfMemory, Io } || Io.File.OpenError || Io.File.SetLengthError || Io.File.StatError || bencode.EncodeError || Io.Writer.Error;

    /// Opens (or resumes) the spool at `part_path` (sidecar:
    /// `part_path` + `state_suffix`). `meta` is consumed (freed) on
    /// success — the spool pins its bytes.
    pub fn open(
        alloc: std.mem.Allocator,
        io: Io,
        part_path: []const u8,
        state_suffix: []const u8,
        meta_in: MetaPack,
        infohash: *const [id_len]u8,
    ) OpenError!PieceSpool {
        const fs = Io.Dir.cwd();
        var meta = meta_in;
        errdefer meta.free(alloc);

        var self = PieceSpool{
            .alloc = alloc,
            .io = io,
            .part_path = try alloc.dupe(u8, part_path),
            .state_path = try std.fmt.allocPrint(alloc, "{s}{s}", .{ part_path, state_suffix }),
            .file = undefined,
            .infohash = infohash.*,
            .meta_bytes = meta.bytes,
            .hashes = meta.hashes,
            .total_len = meta.total_len,
            .piece_len = meta.piece_len,
            .n_pieces = meta.n_pieces,
            .have = try alloc.alloc(bool, meta.n_pieces),
            .plan = meta.privacy,
        };
        var adopted = false;

        // Resume: sidecar must describe exactly the pinned torrent.
        if (fs.openFile(io, self.state_path, .{ .mode = .read_only })) |state_file| {
            var rbuf: [1024]u8 = undefined;
            var r = state_file.reader(io, &rbuf);
            if (r.interface.allocRemaining(alloc, .limited(64 * 1024))) |state_bytes| {
                defer alloc.free(state_bytes);
                adopted = self.loadState(state_bytes);
                if (adopted) {
                    // The part file must still be the right size; a
                    // truncated or grown spool file is a fresh start.
                    if (fs.openFile(io, part_path, .{ .mode = .read_write })) |f| {
                        const len = blk: {
                            const st = f.stat(io) catch {
                                f.close(io);
                                break :blk 0;
                            };
                            break :blk st.size;
                        };
                        if (len == self.total_len) {
                            self.file = f;
                        } else {
                            f.close(io);
                            adopted = false;
                        }
                    } else |_| {
                        adopted = false;
                    }
                }
            } else |_| {}
        } else |_| {}

        if (!adopted) {
            // Fresh spool: empty, sized; nothing is verified yet.
            // Read+write: the completed spool gets streamed back out.
            self.file = fs.createFile(io, part_path, .{ .read = true, .truncate = true }) catch return error.Io;
            self.file.setLength(io, self.total_len) catch {
                self.file.close(io);
                return error.Io;
            };
            @memset(self.have, false);
            self.done_count = 0;
            try self.writeState();
        }
        return self;
    }

    /// Decodes the sidecar into `have`; false on any deviation (the
    /// caller then starts fresh).
    fn loadState(self: *PieceSpool, bytes: []const u8) bool {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const d = bencode.decode(arena_state.allocator(), bytes) catch return false;
        if (dictGet(d, "spool") == null) return false;
        const ih = dictStr(d, "infohash") orelse return false;
        if (ih.len != 40) return false;
        var want: [40]u8 = undefined;
        hex.encodeBytes20(&want, &self.infohash);
        if (!std.mem.eql(u8, ih, &want)) return false;
        const len_v = dictGet(d, "length") orelse return false;
        const plen_v = dictGet(d, "piece length") orelse return false;
        if (len_v != .int or plen_v != .int) return false;
        if (@as(usize, @intCast(len_v.int)) != self.total_len) return false;
        if (@as(usize, @intCast(plen_v.int)) != self.piece_len) return false;
        const meta_v = dictGet(d, "meta") orelse return false;
        if (meta_v != .str or !std.mem.eql(u8, meta_v.str, self.meta_bytes)) return false;
        const bits = dictGet(d, "bitfield") orelse return false;
        if (bits != .str) return false;
        const n_bytes = (self.n_pieces + 7) / 8;
        if (bits.str.len != n_bytes) return false;
        @memset(self.have, false);
        var count: usize = 0;
        for (0..self.n_pieces) |i| {
            const bit = bits.str[i / 8] & (@as(u8, 1) << @intCast(7 - i % 8)) != 0;
            self.have[i] = bit;
            if (bit) count += 1;
        }
        self.done_count = count;
        return true;
    }

    /// Encodes and persists the sidecar. Written non-atomically: a
    /// torn sidecar simply fails adoption (fresh start) — the piece
    /// data itself is never trusted without it.
    fn writeState(self: *PieceSpool) PieceSpool.WriteStateError!void {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const a = arena_state.allocator();

        var ih: [40]u8 = undefined;
        hex.encodeBytes20(&ih, &self.infohash);
        const n_bytes = (self.n_pieces + 7) / 8;
        var bits = try self.alloc.alloc(u8, n_bytes);
        defer self.alloc.free(bits);
        @memset(bits, 0);
        for (0..self.n_pieces) |i| {
            if (self.have[i]) bits[i / 8] |= (@as(u8, 1) << @intCast(7 - i % 8));
        }
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(a, .{ .key = @constCast("spool"), .val = .{ .int = 1 } });
        try kvs.append(a, .{ .key = @constCast("infohash"), .val = .{ .str = try a.dupe(u8, &ih) } });
        try kvs.append(a, .{ .key = @constCast("length"), .val = .{ .int = @intCast(self.total_len) } });
        try kvs.append(a, .{ .key = @constCast("piece length"), .val = .{ .int = @intCast(self.piece_len) } });
        try kvs.append(a, .{ .key = @constCast("meta"), .val = .{ .str = try a.dupe(u8, self.meta_bytes) } });
        try kvs.append(a, .{ .key = @constCast("bitfield"), .val = .{ .str = bits } });
        const bytes = try bencode.encode(a, .{ .dict = try kvs.toOwnedSlice(a) }, false);

        const fs = Io.Dir.cwd();
        const f = try fs.createFile(self.io, self.state_path, .{ .truncate = true });
        defer f.close(self.io);
        Io.File.writeStreamingAll(f, self.io, bytes) catch return error.Io;
    }

    /// Marks piece `index` verified: positional write into the part
    /// file, bit in the sidecar. Every verified byte is thus durable
    /// and resumable.
    pub const CommitError = error{ OutOfMemory, Io, SinkFailed, SpoolBroken };

    /// The spool write is the durability point; a positional-write
    /// failure means the verified bytes are NOT on disk and the fetch
    /// cannot proceed honestly.
    pub fn commitPiece(self: *PieceSpool, index: usize, data: []const u8) CommitError!void {
        const r0 = index * self.piece_len;
        self.file.writePositionalAll(self.io, data, r0) catch return error.SpoolBroken;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.have[index] = true;
        self.done_count += 1;
        self.writeState() catch {
            // Sidecar write failed: verification stands for this
            // session; the next resume redoes the piece (bit stays
            // unset only if the write failed BEFORE marking... the
            // bit is in memory regardless; persist best-effort).
        };
    }

    pub fn remaining(self: *PieceSpool) usize {
        return self.n_pieces - self.done_count;
    }

    /// Deletes the part + sidecar (caller's call: only after the pack
    /// has been committed to git and verified).
    pub fn discardFiles(self: *PieceSpool) void {
        const fs = Io.Dir.cwd();
        fs.deleteFile(self.io, self.part_path) catch {};
        fs.deleteFile(self.io, self.state_path) catch {};
    }

    pub fn deinit(self: *PieceSpool) void {
        self.file.close(self.io);
        self.alloc.free(self.part_path);
        self.alloc.free(self.state_path);
        self.alloc.free(self.meta_bytes);
        // hashes aliases nothing beyond its own allocation
        self.alloc.free(@constCast(self.hashes));
        self.alloc.free(self.have);
    }
};

/// One seeder's worker inside a concurrent sweep: claims missing
/// pieces, fetches them with the standard block window, verifies
/// against the pinned metainfo, and commits them into the spool. A
/// dropped, slow, or divergent seeder costs only its own claims.
const Sweep = struct {
    spool: *PieceSpool,
    io: Io,
    timeout_ms: u64,
    mu: Io.Mutex = .init,
    hint: usize = 0,
    claimed: []bool,
    /// Set when a peer deviates structurally (wrong meta shape or
    /// piece mismatch): the whole fetch fails — a piece that survives
    /// sha1 verification everywhere else but dies here means divergent
    /// content, and serving it would be a trust failure.
    corrupt: std.atomic.Value(bool) = .init(false),
    /// Set when the spool itself becomes unwritable: terminal, and
    /// reported as Io (this is not peer behavior).
    broken: std.atomic.Value(bool) = .init(false),

    fn claimNext(self: *Sweep) ?usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const n = self.spool.n_pieces;
        var seen: usize = 0;
        while (seen < n) : (seen += 1) {
            const idx = (self.hint + seen) % n;
            if (!self.spool.have[idx] and !self.claimed[idx]) {
                self.claimed[idx] = true;
                self.hint = (idx + 1) % n;
                return idx;
            }
        }
        return null;
    }

    fn release(self: *Sweep, idx: usize) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.claimed[idx] = false;
    }
};

/// One fetch round over up to `max_fetch_peers` concurrent seeder
/// connections; returns with the spool advanced. Progress is checked
/// by the caller (`torrentDownloadMulti`).
fn sweepOnce(
    alloc: std.mem.Allocator,
    addrs: []const dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    spool: *PieceSpool,
) ConnError!void {
    if (addrs.len == 0) return error.NoPeers;
    var sw = Sweep{
        .spool = spool,
        .io = spool.io,
        .timeout_ms = timeout_ms,
        .claimed = try alloc.alloc(bool, spool.n_pieces),
    };
    defer alloc.free(sw.claimed);
    @memset(sw.claimed, false);

    var threads: [max_fetch_peers]?std.Thread = .{null} ** max_fetch_peers;
    defer for (&threads) |*t| {
        if (t.*) |*th| {
            th.join();
            t.* = null;
        }
    };

    var used: usize = 0;
    for (addrs) |addr| {
        if (used == max_fetch_peers) break;
        var dup = false;
        for (0..used) |j| {
            dup = std.mem.eql(u8, &addrs[j].ip, &addr.ip) and addrs[j].port == addr.port;
            if (dup) break;
        }
        if (dup) continue;
        threads[used] = std.Thread.spawn(.{}, sweepWorker, .{ &sw, addr, pack_infohash }) catch continue;
        used += 1;
    }
    if (used == 0) return error.NoPeers;
    for (&threads) |*t| {
        if (t.*) |*th| {
            th.join();
            t.* = null;
        }
    }
    if (sw.broken.load(.acquire)) return error.Io;
    if (sw.corrupt.load(.acquire)) return error.HashMismatch;
}

/// Per-seeder worker: one connection, meta pinned-and-compared, then
/// claimed pieces fetched until the seeder or the fetch ends. Any
/// protocol deviation, piece mismatch, or spool write failure poisons
/// the sweep (`corrupt`) — content disagreements must never be served.
fn sweepWorker(sw: *Sweep, addr: dht_mod.Addr, pack_infohash: *const [id_len]u8) void {
    const alloc = sw.spool.alloc;
    const io = sw.io;
    var conn = if (sw.spool.plan) |*plan|
        Conn.dialPrivate(alloc, io, .{ .msg_timeout_ms = sw.timeout_ms }, addr, pack_infohash.*, &plan.wire_mac) catch return
    else
        Conn.dial(alloc, io, .{ .msg_timeout_ms = sw.timeout_ms }, addr, pack_infohash.*) catch return;
    defer conn.close();
    const meta_keep = (torrentMetaExchange(&conn, sw.timeout_ms) catch return) orelse {
        sw.corrupt.store(true, .release);
        return;
    };
    defer alloc.free(meta_keep);
    if (!std.mem.eql(u8, meta_keep, sw.spool.meta_bytes)) {
        sw.corrupt.store(true, .release);
        return;
    }

    // One piece-sized landing buffer, reused across claims; a private
    // wire piece carries the AEAD tag after the plaintext bytes.
    const buf_len = if (sw.spool.plan != null)
        sw.spool.piece_len + privacy.aead_tag_len
    else
        sw.spool.piece_len;
    const buf = alloc.alloc(u8, buf_len) catch return;
    defer alloc.free(buf);
    // Private swarms decrypt into a second heap buffer: the plaintext
    // piece lands here before verification and commit.
    const plain_out = if (sw.spool.plan != null)
        alloc.alloc(u8, sw.spool.piece_len) catch return
    else
        buf[0..0];
    defer if (sw.spool.plan != null) alloc.free(plain_out);

    while (true) {
        const idx = sw.claimNext() orelse return;
        if (!sweepWorkerPiece(sw, &conn, idx, buf, plain_out)) {
            sw.release(idx);
            return;
        }
    }
}

/// Fetches one claimed piece through the standard block window; true
/// on success (verified + committed to the spool), false ends the
/// worker (and releases the claim). For a private swarm the wire
/// piece is `plain || tag` (+16 bytes); the plaintext is recovered
/// under the derived nonce, AEAD-authenticated, THEN sha1-verified
/// against the metainfo before it lands in the spool.
fn sweepWorkerPiece(sw: *Sweep, conn: *Conn, idx: usize, buf: []u8, plain_out: []u8) bool {
    const spool = sw.spool;
    const r0 = idx * spool.piece_len;
    const r1 = @min(r0 + spool.piece_len, spool.total_len);
    const plain_len = r1 - r0;
    const wire_len = if (spool.plan != null)
        plain_len + privacy.aead_tag_len
    else
        plain_len;

    var received: usize = 0;
    var sent: usize = 0;
    var frame_arena = std.heap.ArenaAllocator.init(conn.alloc);
    defer frame_arena.deinit();

    // Blocks are requested in piece-local order; `sent`/`received`
    // count BLOCKS, and reply #r must be block #r. On the wire the
    // piece spans `wire_len` bytes; the plaintext piece spans
    // `plain_len`.
    const n_blocks = (wire_len + pack_block_len - 1) / pack_block_len;
    while (received < n_blocks) {
        if (sent - received < pack_piece_window and sent < n_blocks) {
            _ = frame_arena.reset(.retain_capacity);
            const ra = frame_arena.allocator();
            var batch: std.ArrayList(u8) = .empty;
            defer batch.deinit(ra);
            var budget = pack_piece_window - (sent - received);
            while (budget > 0 and sent < n_blocks) : (sent += 1) {
                const begin = sent * pack_block_len;
                const take = @min(pack_block_len, wire_len - begin);
                appendPieceRequest(ra, &batch, .{ .index = idx, .begin = begin, .length = take }) catch return false;
                budget -= 1;
            }
            conn.writeAll(batch.items) catch return false;
        }

        _ = frame_arena.reset(.retain_capacity);
        const ra = frame_arena.allocator();
        const frame = conn.readFrame(ra, sw.timeout_ms) catch return false;
        const f = frame orelse continue;
        if (f.msg_id != 7) continue;
        if (f.payload.len < 8) {
            sw.corrupt.store(true, .release);
            std.debug.print("DEBUG sweep corrupt A\n", .{});
            return false;
        }
        const p_idx: usize = std.mem.readInt(u32, f.payload[0..4], .big);
        const p_begin: usize = std.mem.readInt(u32, f.payload[4..8], .big);
        const chunk = f.payload[8..];
        // Replies arrive in request order (single connection); the
        // next expected reply is block `received` of this piece. Every
        // reply counts against the window.
        const expect_begin = received * pack_block_len;
        received += 1;
        if (p_idx != idx or expect_begin >= wire_len or p_begin != expect_begin) {
            sw.corrupt.store(true, .release);
            std.debug.print("DEBUG sweep corrupt A\n", .{});
            return false;
        }
        const take = @min(pack_block_len, wire_len - p_begin);
        if (chunk.len != take) {
            sw.corrupt.store(true, .release);
            std.debug.print("DEBUG sweep corrupt A\n", .{});
            return false;
        }
        @memcpy(buf[p_begin..][0..chunk.len], chunk);
        if (p_begin + chunk.len < wire_len) continue;

        if (spool.plan) |plan| {
            // Private swarm: the wire piece is `plain || tag`. Recover
            // the plaintext under the derived nonce (AEAD auth is the
            // transport integrity check), then verify the plaintext
            // SHA-1 against the metainfo, then commit the PLAINTEXT
            // bytes at their pack offset.
            var tag: [privacy.aead_tag_len]u8 = undefined;
            @memcpy(tag[0..], buf[plain_len..][0..privacy.aead_tag_len]);
            privacy.openPiece(plain_out[0..plain_len], buf[0..plain_len], tag, &plan.content_key, plan.generation, @intCast(idx)) catch {
                sw.corrupt.store(true, .release);
                return false;
            };
            var h: [20]u8 = undefined;
            std.crypto.hash.Sha1.hash(plain_out[0..plain_len], &h, .{});
            if (!std.mem.eql(u8, &h, spool.hashes[idx * 20 ..][0..20])) {
                sw.corrupt.store(true, .release);
                return false;
            }
            spool.commitPiece(idx, plain_out[0..plain_len]) catch {
                sw.broken.store(true, .release);
                return false;
            };
            return true;
        }
        var h: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(buf[0..plain_len], &h, .{});
        if (!std.mem.eql(u8, &h, spool.hashes[idx * 20 ..][0..20])) {
            sw.corrupt.store(true, .release);
            std.debug.print("DEBUG sweep corrupt A\n", .{});
            return false;
        }
        spool.commitPiece(idx, buf[0..plain_len]) catch {
            sw.broken.store(true, .release);
            return false;
        };
        return true;
    }
    return false;
}

/// Concurrent multi-seeder fetch into the spool. Round-robin sweeps:
/// each round connects up to `max_fetch_peers` distinct seeders, whose
/// workers claim and fetch missing pieces until the torrent is
/// complete; the round ends when every worker stops (peer exhausted or
/// nothing left to claim). Rounds repeat while they make progress, so
/// seeder loss mid-piece simply rotates to the next candidates.
pub const max_fetch_peers: usize = 4;

pub fn torrentDownloadMulti(
    alloc: std.mem.Allocator,
    addrs: []const dht_mod.Addr,
    pack_infohash: *const [id_len]u8,
    timeout_ms: u64,
    spool: *PieceSpool,
) ConnError!void {
    if (addrs.len == 0) return error.NoPeers;
    while (spool.remaining() > 0) {
        const before = spool.remaining();
        try sweepOnce(alloc, addrs, pack_infohash, timeout_ms, spool);
        if (spool.remaining() == before) return error.NoPeers;
    }
}

// The multi-peer path: a seeder that dies after one piece must not
// wedge the fetch, a partially-filled spool must resume (the sidecar
// round-trips), and a healthy second seeder completes the torrent.
// A: serves the metainfo and exactly one piece, then disconnects.
// B: serves everything.

/// Test server: answers `requestMeta`, serves at most `max_requests`
/// piece requests, then closes. Accepts up to `max_conns` connections
/// (fetching meta and the piece sweep each dial us once).
fn torrentLimitedServeFor(
    io: Io,
    alloc: std.mem.Allocator,
    server: *net.Server,
    infohash: [id_len]u8,
    src: *TorrentTestSrc,
    max_requests: usize,
    max_conns: usize,
    result: *?ConnError,
) void {
    var served_requests: usize = 0;
    var conns: usize = 0;
    while (conns < max_conns) : (conns += 1) {
        const stream = server.accept(io) catch return;
        var conn = Conn.acceptInto(alloc, io, .{ .msg_timeout_ms = 5_000 }, stream, infohash) catch |e| {
            result.* = e;
            stream.close(io);
            return;
        };
        var arena_state = std.heap.ArenaAllocator.init(alloc);
        defer arena_state.deinit();
        while (true) {
            const frame = conn.readFrame(arena_state.allocator(), 5_000) catch {
                conn.close();
                break;
            };
            const f = frame orelse continue;
            switch (f.msg_id) {
                1 => {}, // interested: informational
                ext_msg_id => {
                    if (f.payload.len == 0 or f.payload[0] != conn.our_gittorrent_id) continue;
                    const d = arena_state.allocator();
                    const dict = bencode.decode(d, f.payload[1..]) catch continue;
                    const env = dictGet(dict, "gittorrent") orelse continue;
                    if (dictGet(env, "requestMeta") != null) {
                        const meta_env = gittorrentEnvelope(d, "torrentMeta", .{ .str = d.dupe(u8, src.info_bencoded) catch return }) catch return;
                        var payload: std.ArrayList(u8) = .empty;
                        payload.append(d, conn.their_gittorrent_id) catch return;
                        const bytes = bencode.encode(d, meta_env, false) catch return;
                        payload.appendSlice(d, bytes) catch return;
                        conn.sendFrame(d, ext_msg_id, payload.items) catch return;
                        continue;
                    }
                },
                6 => {
                    // One real piece, then vanish mid-transfer.
                    if (served_requests == max_requests) {
                        result.* = error.Closed;
                        conn.close();
                        return;
                    }
                    served_requests += 1;
                    if (f.payload.len < 12) return;
                    const req = PieceRequest{
                        .index = std.mem.readInt(u32, f.payload[0..4], .big),
                        .begin = std.mem.readInt(u32, f.payload[4..8], .big),
                        .length = std.mem.readInt(u32, f.payload[8..12], .big),
                    };
                    const r0 = req.index * pack_piece_len;
                    const end = r0 + req.begin + req.length;
                    if (end > src.bytes.len or req.index > 0) return;
                    var a2 = std.heap.ArenaAllocator.init(alloc);
                    defer a2.deinit();
                    var out: std.ArrayList(u8) = .empty;
                    defer out.deinit(a2.allocator());
                    appendPieceBlock(a2.allocator(), &out, .{
                        .index = req.index,
                        .begin = req.begin,
                        .data = src.bytes[r0 + req.begin .. end],
                    }) catch return;
                    conn.writeAll(out.items) catch return;
                },
                else => {},
            }
            _ = arena_state.reset(.retain_capacity);
        }

    }
}

test "pack torrent: multi-peer fetch fails over and resumes from the spool" {
    const io = testing.io;
    const alloc = testing.allocator;

    // Six pieces, unique per byte per piece index, plus a ragged tail.
    const n_bytes = pack_piece_len * 5 + 7;
    const pack = try alloc.alloc(u8, n_bytes);
    defer alloc.free(pack);
    for (pack, 0..) |*b, off| {
        const piece = off / pack_piece_len;
        const pos = off % pack_piece_len;
        b.* = @intCast((piece * 211 + pos * 13 + 3) % 256);
    }
    var meta = try metainfo.build(alloc, "multi.pack", pack, pack_piece_len);
    defer meta.free(alloc);
    try testing.expectEqual(@as(usize, 6), meta.pieceCount());

    var src = TorrentTestSrc{ .bytes = pack, .info_bencoded = meta.info_bencoded };
    const pack_ih = meta.infohash;

    var addr_a = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server_a = try net.IpAddress.listen(&addr_a, io, .{ .reuse_address = true });
    defer server_a.deinit(io);
    var addr_b = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server_b = try net.IpAddress.listen(&addr_b, io, .{ .reuse_address = true });
    defer server_b.deinit(io);
    const port_a: u16 = switch (server_a.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };
    const port_b: u16 = switch (server_b.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };
    const peer_a = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = port_a };
    const peer_b = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = port_b };

    var result_a: ?ConnError = null;
    const thread_a = try std.Thread.spawn(.{}, torrentLimitedServeFor, .{ io, alloc, &server_a, pack_ih, &src, @as(usize, 1), @as(usize, 3), &result_a });

    // Fetch meta from the limited seeder.
    const meta_pack = torrentFetchMeta(alloc, io, &.{peer_a}, &pack_ih, 5_000, null) orelse {
        thread_a.join();
        return error.TestUnexpectedResult;
    };
    // Ownership of `meta_pack` moves into the spool on open; its
    // deinit frees everything.

    // Spool in a throwaway dir; the first sweep gets exactly one
    // piece (piece 0) and then the seeder dies.
    const fs = Io.Dir.cwd();
    try fs.createDirPath(io, "tmp-wire-multi");
    defer fs.deleteTree(io, "tmp-wire-multi") catch {};
    const part_path = "tmp-wire-multi/gt-pack.pack.part";
    var spool = try PieceSpool.open(alloc, io, part_path, fetch_default_state_suffix, meta_pack, &pack_ih);    var spool_open = true;
    defer if (spool_open) spool.deinit();

    const no_peers = torrentDownloadMulti(alloc, &.{peer_a}, &pack_ih, 5_000, &spool);
    try testing.expectError(error.NoPeers, no_peers);
    try testing.expectEqual(@as(usize, 1), spool.done_count);

    // The second sweep brings a healthy seeder: the spool's state is
    // adopted, only the five missing pieces are fetched.
    var result_b: ?ConnError = null;
    const thread_b = try std.Thread.spawn(.{}, acceptServeTorrent, .{ io, alloc, &server_b, pack_ih, &src, &result_b });
    try torrentDownloadMulti(alloc, &.{ peer_a, peer_b }, &pack_ih, 5_000, &spool);
    thread_b.join();
    try testing.expectEqual(@as(usize, 0), spool.remaining());

    // The spool file IS the pack.
    const rf = try fs.openFile(io, part_path, .{ .mode = .read_only });
    defer rf.close(io);
    var rr = rf.reader(io, &.{});
    const received = try rr.interface.allocRemaining(alloc, .limited(pack.len + 1));
    defer alloc.free(received);
    try testing.expectEqualSlices(u8, pack, received);

    thread_a.join();
    if (result_b) |e| {
        if (e != error.Closed) return e;
    }
    spool.deinit();
    spool_open = false;
}

const fetch_default_state_suffix = ".gtstate";

// ---------------------------------------------------------------------------
// Regression: the piece server must honor the requested index. Found when
// benchmarking against upstream (a multi-piece pack made the seeder serve
// piece 0 for every index; single-piece packs -- the only size the e2e
// suite used -- masked the bug).
// ---------------------------------------------------------------------------

/// Test sources for serveTorrentConn. The memory variant borrows a
/// fixture buffer; the file variant preads from a real temp file, the
/// exact path the daemon takes.

const TorrentTestSrc = struct {
    bytes: []const u8,
    info_bencoded: []const u8,

    fn readAt(src: *anyopaque, buf: []u8, offset: usize) ReadAtError!void {
        const self: *TorrentTestSrc = @ptrCast(@alignCast(src));
        if (offset + buf.len > self.bytes.len) return error.Io;
        @memcpy(buf, self.bytes[offset..][0..buf.len]);
    }
};

fn torrentTestPackFor(ctx: *anyopaque, infohash: *const [id_len]u8) ?TorrentPack {
    const self: *TorrentTestSrc = @ptrCast(@alignCast(ctx));
    var want: [id_len]u8 = undefined;
    std.crypto.hash.Sha1.hash(self.info_bencoded, &want, .{});
    if (!std.mem.eql(u8, infohash, &want)) return null;
    return .{
        .info_bencoded = self.info_bencoded,
        .total_len = self.bytes.len,
        .src = self,
        .readAt = TorrentTestSrc.readAt,
    };
}

/// File-backed source mirroring the daemon's PackFileSrc: positional
/// reads straight from the descriptor.
const TorrentFileSrc = struct {
    io: Io,
    file: Io.File,
    total_len: usize,
    info_bencoded: []const u8,

    fn readAt(src: *anyopaque, buf: []u8, offset: usize) ReadAtError!void {
        const self: *TorrentFileSrc = @ptrCast(@alignCast(src));
        const got = self.file.readPositionalAll(self.io, buf, offset) catch return error.Io;
        if (got != buf.len) return error.Io;
    }
};

fn torrentFilePackFor(ctx: *anyopaque, infohash: *const [id_len]u8) ?TorrentPack {
    const self: *TorrentFileSrc = @ptrCast(@alignCast(ctx));
    var want: [id_len]u8 = undefined;
    std.crypto.hash.Sha1.hash(self.info_bencoded, &want, .{});
    if (!std.mem.eql(u8, infohash, &want)) return null;
    return .{
        .info_bencoded = self.info_bencoded,
        .total_len = self.total_len,
        .src = self,
        .readAt = TorrentFileSrc.readAt,
    };
}

fn acceptServeTorrent(
    io: Io,
    alloc: std.mem.Allocator,
    server: *net.Server,
    infohash: [id_len]u8,
    src: *TorrentTestSrc,
    result: *?ConnError,
) void {
    const stream = server.accept(io) catch return;
    var conn = Conn.acceptInto(alloc, io, .{ .msg_timeout_ms = 5_000 }, stream, infohash) catch |e| {
        result.* = e;
        stream.close(io);
        return;
    };
    defer conn.close();
    serveTorrentConn(&conn, .{ .ctx = src, .packForInfohash = torrentTestPackFor }) catch |e| {
        result.* = e;
    };
}

/// Serves one connection from the file-backed test source.
fn acceptServeTorrentFile(
    io: Io,
    alloc: std.mem.Allocator,
    server: *net.Server,
    infohash: [id_len]u8,
    src: *TorrentFileSrc,
    result: *?ConnError,
) void {
    const stream = server.accept(io) catch return;
    var conn = Conn.acceptInto(alloc, io, .{ .msg_timeout_ms = 5_000 }, stream, infohash) catch |e| {
        result.* = e;
        stream.close(io);
        return;
    };
    defer conn.close();
    serveTorrentConn(&conn, .{ .ctx = src, .packForInfohash = torrentFilePackFor }) catch |e| {
        result.* = e;
    };
}

test "pack torrent: every requested piece is served from its own index" {
    const io = testing.io;
    const alloc = testing.allocator;

    // Four-piece pack (the last piece one byte) whose content makes every
    // piece unique, so a wrong slice cannot pass piece sha1 verification.
    const n_bytes = pack_piece_len * 3 + 1;
    const pack = try alloc.alloc(u8, n_bytes);
    defer alloc.free(pack);
    for (pack, 0..) |*b, off| {
        const piece = off / pack_piece_len;
        const pos = off % pack_piece_len;
        b.* = @intCast((piece * 131 + pos * 29 + 7) % 256);
    }

    var meta = try metainfo.build(alloc, "test.pack", pack, pack_piece_len);
    defer meta.free(alloc);
    try testing.expect(meta.pieceCount() >= 2);

    // The metainfo and the served envelope must both round-trip through
    // bencode on their own; a wire failure then points at the transport
    // rather than the payload.
    {
        var a = std.heap.ArenaAllocator.init(alloc);
        defer a.deinit();
        const back = try bencode.decode(a.allocator(), meta.info_bencoded);
        if (dictGet(back, "length") == null) return error.TestUnexpectedResult;
        if (dictGet(back, "piece length") == null) return error.TestUnexpectedResult;
        const pieces = dictGet(back, "pieces") orelse return error.TestUnexpectedResult;
        if (pieces != .str) return error.TestUnexpectedResult;

        const env = try gittorrentEnvelope(a.allocator(), "torrentMeta", .{ .str = try a.allocator().dupe(u8, meta.info_bencoded) });
        const bytes = try bencode.encode(a.allocator(), env, false);
        const back2 = try bencode.decode(a.allocator(), bytes);
        const env2 = dictGet(back2, "gittorrent") orelse return error.TestUnexpectedResult;
        const tm = dictGet(env2, "torrentMeta") orelse return error.TestUnexpectedResult;
        try testing.expect(tm == .str);
        try testing.expectEqualSlices(u8, meta.info_bencoded, tm.str);
    }

    var src = TorrentTestSrc{ .bytes = pack, .info_bencoded = meta.info_bencoded };
    const pack_ih = meta.infohash;

    var addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server = try net.IpAddress.listen(&addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port: u16 = switch (server.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };

    var serve_result: ?ConnError = null;
    const server_thread = try std.Thread.spawn(.{}, acceptServeTorrent, .{ io, alloc, &server, pack_ih, &src, &serve_result });

    const received = torrentDownload(alloc, io, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, &pack_ih, 5_000) catch |e| {
        server_thread.join();
        return e;
    };
    defer alloc.free(received);
    server_thread.join();
    if (serve_result) |e| {
        if (e != error.Closed) return e;
    }

    try testing.expectEqualSlices(u8, pack, received);
}

// The disk-backed serving path: a seeder whose pack lives in a real
// file must serve every piece correctly through positional reads —
// the exact read shape the daemon uses after the M9 storage change.
test "pack torrent: serving preads straight from the pack file" {
    const io = testing.io;
    const alloc = testing.allocator;

    // Same fixture discipline as the piece-index regression test above:
    // unique per-byte content so any wrong offset fails sha1 checks.
    const n_bytes = pack_piece_len * 3 + 1;
    const pack = try alloc.alloc(u8, n_bytes);
    defer alloc.free(pack);
    for (pack, 0..) |*b, off| {
        const piece = off / pack_piece_len;
        const pos = off % pack_piece_len;
        b.* = @intCast((piece * 131 + pos * 29 + 7) % 256);
    }

    var meta = try metainfo.build(alloc, "file-serve.pack", pack, pack_piece_len);
    defer meta.free(alloc);
    try testing.expect(meta.pieceCount() >= 2);

    const dir_name = "tmp-wire-filesrc";
    const fs = Io.Dir.cwd();
    try fs.createDirPath(io, dir_name);
    defer fs.deleteTree(io, dir_name) catch {};
    const path = try std.fmt.allocPrint(alloc, "{s}/gt-{s}.pack", .{ dir_name, "sha" });
    defer alloc.free(path);
    {
        const f = try fs.createFile(io, path, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, pack);
    }
    const pack_file = try fs.openFile(io, path, .{ .mode = .read_only });
    defer pack_file.close(io);

    var fsrc = TorrentFileSrc{ .io = io, .file = pack_file, .total_len = n_bytes, .info_bencoded = meta.info_bencoded };
    const pack_ih = meta.infohash;

    var addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server = try net.IpAddress.listen(&addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port: u16 = switch (server.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };

    var serve_result: ?ConnError = null;
    const server_thread = try std.Thread.spawn(.{}, acceptServeTorrentFile, .{ io, alloc, &server, pack_ih, &fsrc, &serve_result });

    // Download through the disk sink: verified pieces stream into a
    // real file, then the file must equal the pack byte for byte.
    const recv_path = try std.fmt.allocPrint(alloc, "{s}/gt-recv.pack", .{dir_name});
    defer alloc.free(recv_path);
    {
        const recv_file = try fs.createFile(io, recv_path, .{ .truncate = true });
        defer recv_file.close(io);
        torrentDownloadInto(alloc, io, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, &pack_ih, 5_000, recv_file) catch |e| {
            server_thread.join();
            return e;
        };
    }
    {
        const rf = try fs.openFile(io, recv_path, .{ .mode = .read_only });
        defer rf.close(io);
        var rr = rf.reader(io, &.{});
        const received = try rr.interface.allocRemaining(alloc, .limited(pack.len + 1));
        defer alloc.free(received);
        try testing.expectEqualSlices(u8, pack, received);
    }
    server_thread.join();
    if (serve_result) |e| {
        if (e != error.Closed) return e;
    }
}

test "ut_metadata: a magnet-only client fetches the metainfo (BEP 9)" {
    const io = testing.io;
    const alloc = testing.allocator;

    // Small pack; its metadata blob fits one 16 KiB piece.
    const pack = [_]u8{0x11} ** 128;
    var meta = try metainfo.build(alloc, "test.pack", &pack, pack_piece_len);
    defer meta.free(alloc);

    var src = TorrentTestSrc{ .bytes = &pack, .info_bencoded = meta.info_bencoded };
    const pack_ih = meta.infohash;

    var addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server = try net.IpAddress.listen(&addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port: u16 = switch (server.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };

    var serve_result: ?ConnError = null;
    const server_thread = try std.Thread.spawn(.{}, acceptServeTorrent, .{ io, alloc, &server, pack_ih, &src, &serve_result });

    var conn = Conn.dial(alloc, io, .{ .msg_timeout_ms = 5_000 }, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, pack_ih) catch |e| {
        server_thread.join();
        return e;
    };
    defer conn.close();

    // The server advertised ut_metadata under its local id (2 by
    // default); as a client we send requests under our own local id
    // and match replies against what the server advertised.
    var frame_arena = std.heap.ArenaAllocator.init(alloc);
    defer frame_arena.deinit();

    // BEP 9: the metadata payload is the INFO DICT itself -- its sha1
    // must equal the magnet's infohash, because magnet-only clients
    // verify exactly that before accepting metadata.
    const expected_blob = meta.info_bencoded;
    try testing.expectEqualSlices(u8, &pack_ih, &meta.infohash);

    // request piece 0 under our own advertised id
    var ra = frame_arena.allocator();
    const um: bencode.Value = .{ .dict = try ra.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = @constCast("msg_type"), .val = .{ .int = 0 } },
        .{ .key = @constCast("piece"), .val = .{ .int = 0 } },
    }) };
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(alloc);
    try payload.append(alloc, 2); // our local ut_metadata id (advertised)
    const um_bytes = try bencode.encode(alloc, um, false);
    defer alloc.free(um_bytes);
    try payload.appendSlice(alloc, um_bytes);
    try conn.sendFrame(alloc, ext_msg_id, payload.items);

    // Read frames until the ut_metadata data reply. Unchoke (1) and the
    // full bitfield (5) may arrive first; both are expected now.
    var saw_choke_side = false;
    var saw_bitfield = false;
    var verified = false;
    var guard: usize = 0;
    while (!verified) : (guard += 1) {
        if (guard > 16) return error.TestUnexpectedResult;
        var frame_arena2 = std.heap.ArenaAllocator.init(alloc);
        defer frame_arena2.deinit();
        const frame = try conn.readFrame(frame_arena2.allocator(), 5_000);
        const f = frame orelse continue;
        switch (f.msg_id) {
            1 => saw_choke_side = true, // unchoke
            5 => saw_bitfield = true,
            ext_msg_id => {
                if (f.payload.len == 0 or f.payload[0] != 2) continue;
                // data reply: [id][bencode dict][chunk appended]. The
                // chunk is the payload tail; the dict is the head.
                const dict_end = f.payload.len - @min(@as(usize, 16 * 1024), expected_blob.len);
                const dict = bencode.decode(frame_arena2.allocator(), f.payload[1..dict_end]) catch continue;
                const mt = dictGet(dict, "msg_type") orelse continue;
                try testing.expect(mt == .int and mt.int == 1);
                const ts = dictGet(dict, "total_size") orelse continue;
                try testing.expect(ts == .int and ts.int == @as(i64, @intCast(expected_blob.len)));
                const chunk = f.payload[dict_end..];
                const expect_chunk = expected_blob[0..chunk.len];
                try testing.expectEqualSlices(u8, expect_chunk, chunk);
                var blob_sha: [20]u8 = undefined;
                std.crypto.hash.Sha1.hash(expected_blob, &blob_sha, .{});
                try testing.expectEqualSlices(u8, blob_sha[0..], &pack_ih);
                verified = true;
            },
            else => {},
        }
    }
    try testing.expect(saw_choke_side);
    try testing.expect(saw_bitfield);
    try testing.expect(verified);

    // An out-of-range piece must draw BEP 9's reject (msg_type 2).
    var payload2: std.ArrayList(u8) = .empty;
    defer payload2.deinit(alloc);
    const um2: bencode.Value = .{ .dict = try frame_arena.allocator().dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = @constCast("msg_type"), .val = .{ .int = 0 } },
        .{ .key = @constCast("piece"), .val = .{ .int = 9999 } },
    }) };
    try payload2.append(alloc, 2);
    const um2_bytes = try bencode.encode(alloc, um2, false);
    defer alloc.free(um2_bytes);
    try payload2.appendSlice(alloc, um2_bytes);
    try conn.sendFrame(alloc, ext_msg_id, payload2.items);

    var got_reject = false;
    guard = 0;
    while (!got_reject) : (guard += 1) {
        if (guard > 16) break;
        var frame_arena2 = std.heap.ArenaAllocator.init(alloc);
        defer frame_arena2.deinit();
        const frame = try conn.readFrame(frame_arena2.allocator(), 5_000);
        const f = frame orelse continue;
        if (f.msg_id != ext_msg_id) continue;
        if (f.payload.len == 0 or f.payload[0] != 2) continue;
        const dict = bencode.decode(frame_arena2.allocator(), f.payload[1..]) catch continue;
        const mt = dictGet(dict, "msg_type") orelse continue;
        if (mt == .int and mt.int == 2) got_reject = true;
    }
    try testing.expect(got_reject);

    // End of service: the seeder must observe EOF, not its own frame
    // timeout -- close BEFORE joining, exactly like the M3 test.
    conn.close();
    server_thread.join();
    if (serve_result) |e| {
        if (e != error.Closed) return e;
    }
}

// ---------------------------------------------------------------------------
// Private swarms (docs/PRIVATE-SWARMS.md R2 + R4): the serve side is
// the wire's own; both roles derive everything from the capability.
// ---------------------------------------------------------------------------

const PrivTestSrc = struct {
    plain: []const u8,
    sealed: []const u8,
    content_key: [32]u8,
    generation: u32,
    rend: [id_len]u8,
    wire_total: usize,
    /// Connections that failed the R4 gate (negative tests count them).
    r4_refused: usize = 0,
    /// Connections whose extension handshake carried an `mp` proof.
    saw_mp: usize = 0,

    fn readAt(src: *anyopaque, buf: []u8, offset: usize) ReadAtError!void {
        const self: *PrivTestSrc = @ptrCast(@alignCast(src));
        if (offset + buf.len > self.plain.len) return error.Io;
        @memcpy(buf, self.plain[offset..][0..buf.len]);
    }
};

fn privTestPackFor(ctx: *anyopaque, infohash: *const [id_len]u8) ?TorrentPack {
    const self: *PrivTestSrc = @ptrCast(@alignCast(ctx));
    if (!std.mem.eql(u8, infohash, &self.rend)) return null;
    return .{
        .info_bencoded = self.sealed,
        .total_len = self.wire_total,
        .src = self,
        .readAt = PrivTestSrc.readAt,
        .privacy = .{ .content_key = self.content_key, .generation = self.generation },
    };
}

/// The private serve loop exactly as the daemon's serveOne runs it:
/// open handshake, extension exchange (the client's `mp` arrives
/// here), the R4 gate, then the torrent serve. On gate failure: the
/// drip-fed delay, then an unanswered drop.
fn acceptServePrivate(
    io: Io,
    alloc: std.mem.Allocator,
    server: *net.Server,
    src: *PrivTestSrc,
    wire_mac: *const [32]u8,
    drop_delay_ms: u64,
    max_conns: usize,
    stop: *std.atomic.Value(bool),
    result: *?ConnError,
) void {
    var served_n: usize = 0;
    while (served_n < max_conns and !stop.load(.acquire)) : (served_n += 1) {
        // The join waker's connection is never served: accept it,
        // then read the flag again before doing any wire work.
        const stream = server.accept(io) catch return;
        if (stop.load(.acquire)) {
            stream.close(io);
            return;
        }
        acceptServePrivateOnce(io, alloc, server, stream, src, wire_mac, drop_delay_ms, result);
        if (stop.load(.acquire)) return;
        // Only a non-Closed error stops the loop (a Closed is also what
        // the join-waker connection leaves behind).
        if (result.*) |e| {
            if (e != error.Closed) return;
            result.* = null;
        }
    }
}

fn acceptServePrivateOnce(
    io: Io,
    alloc: std.mem.Allocator,
    server_unused: *net.Server,
    stream: net.Stream,
    src: *PrivTestSrc,
    wire_mac: *const [32]u8,
    drop_delay_ms: u64,
    result: *?ConnError,
) void {
    _ = server_unused;
    var conn = Conn.acceptBeginInto(alloc, io, .{ .msg_timeout_ms = 5_000 }, stream) catch |e| {
        result.* = e;
        stream.close(io);
        return;
    };
    defer conn.close();
    conn.exchangeExtensions() catch |e| {
        result.* = e;
        return;
    };
    if (conn.their_mp != null) src.saw_mp += 1;
    if (!privacyProofOk(&conn, wire_mac)) {
        src.r4_refused += 1;
        io.sleep(.{ .nanoseconds = drop_delay_ms * std.time.ns_per_ms }, .awake) catch {};
        return; // nothing served, ever
    }
    serveTorrentConn(&conn, .{ .ctx = src, .packForInfohash = privTestPackFor }) catch |e| {
        result.* = e;
    };
}

test "private swarm: sealed meta and ciphertext pieces round trip to plaintext" {
    const io = testing.io;
    const alloc = testing.allocator;

    var srv = try net.IpAddress.listen(&net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, io, .{ .reuse_address = true });
    defer srv.deinit(io);

    // The capability and its derivations (fixed test secret).
    const S = [_]u8{0x51} ** 32;
    const rend = privacy.rendezvous(&S);
    const wire_mac = privacy.wireMac(&S);
    const content_key = try privacy.contentKey(&S, 1);

    const pack = "private pack bytes that must not cross the wire unencrypted" ** 40;
    var meta_plain = try metainfo.build(alloc, "history.pack", pack, 512);
    defer meta_plain.free(alloc);
    const sealed = try privacy.sealMeta(alloc, meta_plain.info_bencoded, &content_key);
    defer alloc.free(sealed);

    var src = PrivTestSrc{
        .plain = pack,
        .sealed = sealed,
        .content_key = content_key,
        .generation = 1,
        .rend = rend,
        .wire_total = pack.len + meta_plain.piece_hashes.len * privacy.aead_tag_len,
    };

    var result: ?ConnError = null;
    var stop_flag = std.atomic.Value(bool).init(false);
    const worker = try std.Thread.spawn(.{}, acceptServePrivate, .{ io, alloc, &srv, &src, &wire_mac, 10, 3, &stop_flag, &result });
    defer {
        stop_flag.store(true, .release);
        // Wake a parked accept with a throwaway connection (closed
        // immediately: the serve loop reads an immediate EOF on it).
        const wake_addr = net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = srv.socket.address.ip4.port } };
        if (net.IpAddress.connect(&wake_addr, io, .{ .mode = .stream })) |wstream| wstream.close(io) else |_| {}
        worker.join();
    }

    // The fetcher derives the whole plan from the capability URL and
    // downloads the private swarm exactly as the helper does.
    const addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = srv.socket.address.ip4.port };
    var plan = PrivatePlan{ .content_key = content_key, .generation = 1, .wire_mac = wire_mac };

    const fs = Io.Dir.cwd();
    fs.deleteTree(io, "tmp-wire-priv") catch {};
    defer fs.deleteTree(io, "tmp-wire-priv") catch {};
    try fs.createDirPath(io, "tmp-wire-priv");
    const dir_name = "tmp-wire-priv";
    const part_path = dir_name ++ "/gt-priv.pack.part";

    const meta = torrentFetchMeta(alloc, io, &.{addr}, &rend, 5_000, &plan) orelse return error.NoPeers;
    // The pinned meta bytes are the SEALED frame exactly as received.
    try testing.expectEqual(privacy.meta_sealed_flag, meta.bytes[0]);
    try testing.expect(meta.privacy != null);

    // open CONSUMES the metainfo (the spool pins its bytes); the spool
    // deinit is the only free from here on.
    var spool = try PieceSpool.open(alloc, io, part_path, fetch_default_state_suffix, meta, &rend);
    defer spool.deinit();
    try torrentDownloadMulti(alloc, &.{addr}, &rend, 5_000, &spool);
    try testing.expectEqual(@as(usize, 0), spool.remaining());

    // The spool holds the PLAINTEXT pack: integrity survived both the
    // AEAD and the plaintext SHA-1 checks.
    const rf = try fs.openFile(io, part_path, .{ .mode = .read_only });
    defer rf.close(io);
    var rr = rf.reader(io, &.{});
    const received = try rr.interface.allocRemaining(alloc, .limited(pack.len + 1));
    defer alloc.free(received);
    try testing.expectEqualSlices(u8, pack, received);
}

test "private swarm: no mp or wrong capability serves nothing" {
    const io = testing.io;
    const alloc = testing.allocator;

    const S = [_]u8{0x51} ** 32;
    const rend = privacy.rendezvous(&S);
    const wire_mac = privacy.wireMac(&S);
    const content_key = try privacy.contentKey(&S, 1);
    const pack = "sealed history bytes" ** 10;
    var meta_plain = try metainfo.build(alloc, "history.pack", pack, 64);
    defer meta_plain.free(alloc);
    const sealed = try privacy.sealMeta(alloc, meta_plain.info_bencoded, &content_key);
    defer alloc.free(sealed);
    const wire_total = pack.len + meta_plain.piece_hashes.len * privacy.aead_tag_len;

    var src_no_mp = PrivTestSrc{ .plain = pack, .sealed = sealed, .content_key = content_key, .generation = 1, .rend = rend, .wire_total = wire_total };
    var src_wrong = src_no_mp;

    // Different servers so each probe owns its drip clock.
    var srv_a = try net.IpAddress.listen(&net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, io, .{ .reuse_address = true });
    defer srv_a.deinit(io);
    var srv_b = try net.IpAddress.listen(&net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) }, io, .{ .reuse_address = true });
    defer srv_b.deinit(io);

    var result_a: ?ConnError = null;
    var result_b: ?ConnError = null;
    var stop_a = std.atomic.Value(bool).init(false);
    var stop_b = std.atomic.Value(bool).init(false);
    const worker_a = try std.Thread.spawn(.{}, acceptServePrivate, .{ io, alloc, &srv_a, &src_no_mp, &wire_mac, 1500, 1, &stop_a, &result_a });
    defer worker_a.join();
    const worker_b = try std.Thread.spawn(.{}, acceptServePrivate, .{ io, alloc, &srv_b, &src_wrong, &wire_mac, 1500, 1, &stop_b, &result_b });
    defer worker_b.join();

    // Probe 1: a plain (public-style) dial — no `mp` on the wire. The
    // seeder answers NOTHING (the requestMeta read times out and the
    // peer is indistinguishable from a slow one).
    const addr_a = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = srv_a.socket.address.ip4.port };
    {
        var conn = try Conn.dial(alloc, io, .{ .msg_timeout_ms = 400 }, addr_a, rend);
        defer conn.close();
        try testing.expectError(error.Timeout, torrentMetaExchange(&conn, 400));
    }
    // Probe 2: the right dial shape but a capability the seeder did
    // not mint — the proof covers different bytes and the gate drops.
    const wrong_S = [_]u8{0xEE} ** 32;
    const wrong_mac = privacy.wireMac(&wrong_S);
    const addr_b = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = srv_b.socket.address.ip4.port };
    {
        var conn = try Conn.dialPrivate(alloc, io, .{ .msg_timeout_ms = 400 }, addr_b, rend, &wrong_mac);
        defer conn.close();
        try testing.expectError(error.Timeout, torrentMetaExchange(&conn, 400));
    }
    // Both probes were drip-fed drops: served nothing, delayed, closed.
    try testing.expectEqual(@as(usize, 1), src_no_mp.r4_refused);
    try testing.expectEqual(@as(usize, 1), src_wrong.r4_refused);
    // R4 discipline: the public-style probe carried NO `mp` at all
    // (a public swarm must never send it), while the wrong-capability
    // probe DID carry one — refused for its bytes, not for its shape.
    try testing.expectEqual(@as(usize, 0), src_no_mp.saw_mp);
    try testing.expectEqual(@as(usize, 1), src_wrong.saw_mp);
}
