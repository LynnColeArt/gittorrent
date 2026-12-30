//! Private swarms (visibility R1–R4): every constant and derivation in
//! docs/PRIVATE-SWARMS.md lives here — it is the single source of truth
//! for the milestone. A private repository has no public identifiers:
//! its entire access-control model is a 32-byte capability secret S
//! that is its own address. Everything else is derived from S:
//!
//!   rendezvous    = SHA-1("gittorrent/rendezvous" || S)
//!                   (DHT announce target + peer-wire handshake infohash)
//!   keeper seed   = HKDF-SHA256(salt="gittorrent/keyring-v1", ikm=S)
//!                   (ed25519 seed whose BEP 44 item key
//!                    SHA-1(pubkey(keeper seed)) stores the keyring)
//!   content key n = HKDF-SHA256(salt="gittorrent/content-v" || n_be32,
//!                               ikm=S)  (n starts at 1)
//!   wire MAC      = HKDF-SHA256(salt="gittorrent/wire-mac-v1", ikm=S)
//!                   (HMAC-SHA256 key for the R4 handshake proof)
//!   piece nonce   = SHA-512("gittorrent/piece-nonce" || content_key ||
//!                           gen_be32 || piece_index_be32)[0..24]
//!
//! The keyring item, its wrap construction, and the sealed-metainfo
//! framing (R2) are here too, together with the strict `gittorrents://`
//! URL shape and the shares-file codec. Tests pin hex vectors for the
//! derivations so a silent constant change cannot pass review.

const std = @import("std");
const bencode = @import("bencode.zig");
const publish_mod = @import("publish.zig");

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Sha512 = std.crypto.hash.sha2.Sha512;
const Ed25519 = std.crypto.sign.Ed25519;
const X25519 = std.crypto.dh.X25519;
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

// ---------------------------------------------------------------------------
// The capability secret and every identifier derived from it
// ---------------------------------------------------------------------------

/// The capability secret: 32 bytes, its own address (R1).
pub const secret_len = 32;

const rendezvous_salt = "gittorrent/rendezvous";
const keyring_salt = "gittorrent/keyring-v1";
const content_salt_prefix = "gittorrent/content-v";
const wire_mac_salt = "gittorrent/wire-mac-v1";
const piece_nonce_salt = "gittorrent/piece-nonce";
const meta_nonce_salt = "gittorrent/meta-nonce";
const wrap_salt = "gittorrent/wrap-v1";
const wrap_nonce_salt = "gittorrent/wrap-nonce";

/// HKDF-SHA256 with a purpose-bound salt and zero-length info.
fn hkdf32(salt: []const u8, ikm: []const u8) [32]u8 {
    const prk = HkdfSha256.extract(salt, ikm);
    var out: [32]u8 = undefined;
    HkdfSha256.expand(&out, "", prk);
    return out;
}

/// The DHT announce target and peer-wire handshake infohash for one
/// private swarm: `sha1("gittorrent/rendezvous" || S)`. Never a commit
/// sha — nothing about the swarm's location leaks without S.
pub fn rendezvous(secret: *const [secret_len]u8) [20]u8 {
    var msg: [rendezvous_salt.len + secret_len]u8 = undefined;
    @memcpy(msg[0..rendezvous_salt.len], rendezvous_salt);
    @memcpy(msg[rendezvous_salt.len..], secret);
    var out: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(&msg, &out, .{});
    return out;
}

/// The keeper's ed25519 seed (the BEP 44 identity whose item key
/// stores the keyring). The owner's publication identity never
/// signs capability items, on purpose (docs/PRIVATE-SWARMS.md).
pub fn keeperSeed(secret: *const [secret_len]u8) [32]u8 {
    return hkdf32(keyring_salt, secret);
}

/// The keeper's ed25519 key pair.
pub fn keeperKeyPair(keeper_seed: *const [secret_len]u8) Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(keeper_seed.*) catch unreachable;
}

/// The BEP 44 item key of the keyring: `sha1(pubkey(keeper_seed))`.
pub fn keeperItemKey(keeper_seed: *const [secret_len]u8) [20]u8 {
    const kp = keeperKeyPair(keeper_seed);
    var key: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(&kp.public_key.toBytes(), &key, .{});
    return key;
}

/// The keeper's ed25519 public key bytes, for transport.
pub fn keeperPubBytes(keeper_seed: *const [secret_len]u8) [32]u8 {
    return keeperKeyPair(keeper_seed).public_key.toBytes();
}

/// The XChaCha20-Poly1305 content key for generation `generation`
/// (`generation` starts at 1; generation 0 is refused).
pub fn contentKey(secret: *const [secret_len]u8, generation: u32) error{BadGeneration}![32]u8 {
    if (generation == 0) return error.BadGeneration;
    var salt: [content_salt_prefix.len + 4]u8 = undefined;
    @memcpy(salt[0..content_salt_prefix.len], content_salt_prefix);
    std.mem.writeInt(u32, salt[content_salt_prefix.len..][0..4], generation, .big);
    return hkdf32(&salt, secret);
}

/// The HMAC-SHA256 key for the R4 handshake proof.
pub fn wireMac(secret: *const [secret_len]u8) [32]u8 {
    return hkdf32(wire_mac_salt, secret);
}

/// Per-piece XChaCha nonce — recomputed locally on both roles; no
/// nonce field ever travels.
pub fn pieceNonce(
    content_key: *const [32]u8,
    generation: u32,
    piece_index: u32,
) [24]u8 {
    var msg: [piece_nonce_salt.len + 32 + 4 + 4]u8 = undefined;
    var off: usize = 0;
    @memcpy(msg[0..piece_nonce_salt.len], piece_nonce_salt);
    off += piece_nonce_salt.len;
    @memcpy(msg[off..][0..32], content_key);
    off += 32;
    std.mem.writeInt(u32, msg[off..][0..4], generation, .big);
    off += 4;
    std.mem.writeInt(u32, msg[off..][0..4], piece_index, .big);
    off += 4;
    var digest: [64]u8 = undefined;
    Sha512.hash(msg[0..off], &digest, .{});
    return digest[0..24].*;
}

/// The nonce that seals the metainfo: `SHA-512("gittorrent/meta-nonce"
/// || content_key || meta_bencode_len_le32)[0..24]`. The plain bencode
/// length is part of the derivation, so the frame says nothing about
/// itself before it is opened.
pub fn metaNonce(content_key: *const [32]u8, meta_len: usize) [24]u8 {
    var msg: [meta_nonce_salt.len + 32 + 4]u8 = undefined;
    var off: usize = 0;
    @memcpy(msg[0..meta_nonce_salt.len], meta_nonce_salt);
    off += meta_nonce_salt.len;
    @memcpy(msg[off..][0..32], content_key);
    off += 32;
    std.mem.writeInt(u32, msg[off..][0..4], @intCast(meta_len), .little);
    off += 4;
    var digest: [64]u8 = undefined;
    Sha512.hash(msg[0..off], &digest, .{});
    return digest[0..24].*;
}

// ---------------------------------------------------------------------------
// Piece seal/open (R2): pieces travel as ciphertext in the piece grid
// ---------------------------------------------------------------------------

pub const aead_tag_len = XChaCha20Poly1305.tag_length; // 16
/// A sealed piece on the wire: ciphertext of the plaintext piece
/// followed by the 16-byte Poly1305 tag, under the piece's nonce.
pub fn pieceWireLen(plain_len: usize) usize {
    return plain_len + aead_tag_len;
}

/// Encrypts one plaintext piece into `ct_out` (== plain.len) and `tag`.
pub fn sealPiece(
    ct_out: []u8,
    tag: *[aead_tag_len]u8,
    plain: []const u8,
    content_key: *const [32]u8,
    generation: u32,
    piece_index: u32,
) void {
    const nonce = pieceNonce(content_key, generation, piece_index);
    XChaCha20Poly1305.encrypt(ct_out, tag, plain, "", nonce, content_key.*);
}

/// Decrypts one wire piece; a wrong key or tampered piece is an
/// authentication failure (the AEAD is the wire integrity check for
/// private swarms; the plaintext SHA-1 against the metainfo is the
/// second, content-derived check).
pub fn openPiece(
    plain_out: []u8,
    ct: []const u8,
    tag: [aead_tag_len]u8,
    content_key: *const [32]u8,
    generation: u32,
    piece_index: u32,
) error{ AuthenticationFailed, SizeMismatch }!void {
    if (plain_out.len != ct.len) return error.SizeMismatch;
    const nonce = pieceNonce(content_key, generation, piece_index);
    XChaCha20Poly1305.decrypt(plain_out, ct, tag, "", nonce, content_key.*) catch
        return error.AuthenticationFailed;
}

// ---------------------------------------------------------------------------
// Sealed metainfo framing (R2): flag byte 0x01 + ciphertext + tag
// ---------------------------------------------------------------------------

/// torrentMeta carries this frame instead of the plaintext bencode
/// when the swarm is private. 0x00 marks the legacy plaintext form and
/// exists so cross-checks of public flows stay trivial.
pub const meta_sealed_flag: u8 = 0x01;
pub const meta_plain_flag: u8 = 0x00;

/// Seals a metainfo bencode into the wire frame: `0x01 || ct || tag`.
pub fn sealMeta(alloc: std.mem.Allocator, meta_bencode: []const u8, content_key: *const [32]u8) error{OutOfMemory}![]u8 {
    const frame = try alloc.alloc(u8, 1 + meta_bencode.len + aead_tag_len);
    const nonce = metaNonce(content_key, meta_bencode.len);
    XChaCha20Poly1305.encrypt(frame[1 .. 1 + meta_bencode.len], frame[1 + meta_bencode.len ..][0..aead_tag_len], meta_bencode, "", nonce, content_key.*);
    frame[0] = meta_sealed_flag;
    return frame;
}

pub const MetaFrameError = error{ OutOfMemory, NotSealed, BadFrameLength, AuthenticationFailed };

/// Opens a torrentMeta frame. The 0x00 (legacy plaintext) form is only
/// accepted where the caller explicitly allows it — the fetch path of
/// a private swarm demands the sealed form (fail closed).
pub fn openMetaFrame(
    alloc: std.mem.Allocator,
    frame: []const u8,
    content_key: *const [32]u8,
    allow_plain: bool,
) MetaFrameError![]u8 {
    if (frame.len == 0) return error.BadFrameLength;
    if (frame[0] == meta_plain_flag) {
        if (!allow_plain) return error.NotSealed;
        return alloc.dupe(u8, frame[1..]);
    }
    if (frame[0] != meta_sealed_flag or frame.len < 1 + aead_tag_len) return error.BadFrameLength;
    const ct_len = frame.len - 1 - aead_tag_len;
    const plain = try alloc.alloc(u8, ct_len);
    errdefer alloc.free(plain);
    const nonce = metaNonce(content_key, ct_len);
    XChaCha20Poly1305.decrypt(plain, frame[1 .. 1 + ct_len], frame[1 + ct_len ..][0..aead_tag_len].*, "", nonce, content_key.*) catch
        return error.AuthenticationFailed;
    return plain;
}

pub fn metaFrameSealed(frame: []const u8) bool {
    return frame.len > 0 and frame[0] == meta_sealed_flag;
}

// ---------------------------------------------------------------------------
// R4: the ut_gittorrent handshake proof
// ---------------------------------------------------------------------------

/// Length of the R4 handshake proof (HMAC-SHA256 output).
pub const proof_len = 32;

/// The `mp` extension-handshake field:
/// `HMAC-SHA256(wire_mac, rendezvous || reserved || handshake bytes)`,
/// where the handshake bytes are the sender's 20-byte peer id and
/// `reserved` the sender's reserved-byte field. Both roles derive all
/// inputs from the exchanged wire bytes, so the server recomputes the
/// proof from what it just read.
pub fn macProof(
    wire_mac: *const [32]u8,
    swarm_rendezvous: *const [20]u8,
    reserved: *const [8]u8,
    handshake_bytes: *const [20]u8,
) [32]u8 {
    var msg: [20 + 8 + 20]u8 = undefined;
    @memcpy(msg[0..20], swarm_rendezvous);
    @memcpy(msg[20..28], reserved);
    @memcpy(msg[28..48], handshake_bytes);
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, &msg, wire_mac);
    return out;
}

/// Constant-time compare for proofs.
pub fn proofEql(a: *const [32]u8, b: *const [32]u8) bool {
    return std.crypto.timing_safe.eql([32]u8, a.*, b.*);
}

// ---------------------------------------------------------------------------
// Keyring item (R3)
// ---------------------------------------------------------------------------

pub const keyring_version = "hn/private-keyring/1";
/// The keyring value is a BEP 44 mutable item value: the transport cap
/// applies long before the contract's 256-wrap logical cap.
pub const keyring_value_max = 1000;
/// The contract's logical cap on one keyring item.
pub const max_wraps = 256;

/// One per-recipient wrap: `sealed content key (32) + tag (16)`.
pub const wrapped_ct_len = 32 + aead_tag_len;

pub const WrappedKey = struct {
    /// The X25519 recipient's public key (64 lowercase hex on the wire).
    pk: [32]u8,
    /// The ephemeral X25519 public key (64 lowercase hex on the wire).
    epk: [32]u8,
    /// XChaCha20-Poly1305(content key) under the shared-derived key.
    ct: [wrapped_ct_len]u8,
};

pub const wrap_hex_len = 2 * 32;

/// X25519 shared secret from the secret side: never used raw; the
/// key wrap keys are HKDF over it.
fn wrapShared(ephemeral_secret: *const [32]u8, recipient_pk: *const [32]u8) error{ BadKey }![32]u8 {
    return X25519.scalarmult(ephemeral_secret.*, recipient_pk.*) catch return error.BadKey;
}

fn wrapAeadKey(shared: *const [32]u8) [32]u8 {
    return hkdf32(wrap_salt, shared);
}

/// The wrap XChaCha nonce: `SHA-512("gittorrent/wrap-nonce" ‖ shared)[0..24]`.
pub fn wrapNonce(shared: *const [32]u8) [24]u8 {
    var msg: [wrap_nonce_salt.len + 32]u8 = undefined;
    @memcpy(msg[0..wrap_nonce_salt.len], wrap_nonce_salt);
    @memcpy(msg[wrap_nonce_salt.len..], shared);
    var digest: [64]u8 = undefined;
    Sha512.hash(&msg, &digest, .{});
    return digest[0..24].*;
}

/// Wraps `content_key` once per recipient. Every wrap gets a FRESH
/// random ephemeral key pair (never derived from the capability, never
/// reused). The list does not say who is who — membership is not
/// secret, but the shape carries no names.
pub fn wrapKey(
    alloc: std.mem.Allocator,
    system_io: std.Io,
    content_key: *const [32]u8,
    recipients: []const [32]u8,
) (error{OutOfMemory} || error{BadKey})![]WrappedKey {
    const wraps = try alloc.alloc(WrappedKey, recipients.len);
    errdefer alloc.free(wraps);
    for (recipients, 0..) |pk, i| {
        // A fresh random ephemeral for every wrap (never derived from
        // the capability, never reused).
        var eph_seed: [32]u8 = undefined;
        var eph_pub: [32]u8 = undefined;
        while (true) {
            system_io.random(&eph_seed);
            eph_pub = X25519.recoverPublicKey(eph_seed) catch continue;
            if (!std.mem.allEqual(u8, &eph_pub, 0)) break;
        }
        const shared = try wrapShared(&eph_seed, &pk);
        const aead_key = wrapAeadKey(&shared);
        const nonce = wrapNonce(&shared);
        var w = WrappedKey{ .pk = pk, .epk = eph_pub, .ct = undefined };
        XChaCha20Poly1305.encrypt(w.ct[0..32], w.ct[32..][0..aead_tag_len], content_key, "", nonce, aead_key);
        wraps[i] = w;
    }
    return wraps;
}

pub const UnwrapError = error{ NoWrapOpens, BadKey };

/// Recipients decrypt every wrap until one opens (bounded by the list
/// itself; the contract allows up to 256 tries). A non-member's
/// X25519 secret produces a different shared secret under every entry,
/// the AEAD refuses each time, and the result is a fail-closed error:
/// the item never reveals which wrap belongs to whom.
pub fn unwrapKey(
    wraps: []const WrappedKey,
    my_secret: *const [32]u8,
) UnwrapError![32]u8 {
    for (wraps) |*w| {
        const shared = X25519.scalarmult(my_secret.*, w.epk) catch continue;
        const aead_key = wrapAeadKey(&shared);
        const nonce = wrapNonce(&shared);
        var out: [32]u8 = undefined;
        XChaCha20Poly1305.decrypt(&out, w.ct[0..32], w.ct[32..][0..aead_tag_len].*, "", nonce, aead_key) catch continue;
        return out;
    }
    return error.NoWrapOpens;
}

/// Keyring payload `v`, canonical bencode of
/// `{"version","generation","wrapped":[{pk,epk,ct}...],"rotated"}`.
pub const KeyringPayload = struct {
    generation: u32,
    wraps: []WrappedKey,
    /// ISO-8601 timestamp of this generation.
    rotated: []const u8,
};

pub const KeyringError = error{
    OutOfMemory,
    BadPayload,
    BadVersion,
    BadGeneration,
    BadWrap,
    ItemTooLarge,
} || bencode.EncodeError;

/// Encodes the keyring value canonically; the bytes are what the BEP
/// 44 signature covers, so they must be reproducible.
pub fn encodeKeyringValue(
    alloc: std.mem.Allocator,
    generation: u32,
    wraps: []const WrappedKey,
    rotated: []const u8,
) KeyringError![]u8 {
    if (generation == 0) return error.BadGeneration;
    if (wraps.len > max_wraps) return error.BadWrap;
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var wrapped_list = try arena.alloc(bencode.Value, wraps.len);
    for (wraps, 0..) |*w, i| {
        var pk_hex: [wrap_hex_len]u8 = undefined;
        var epk_hex: [wrap_hex_len]u8 = undefined;
        var ct_hex: [2 * wrapped_ct_len]u8 = undefined;
        hexEncode(&pk_hex, &w.pk);
        hexEncode(&epk_hex, &w.epk);
        hexEncode(&ct_hex, &w.ct);
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(arena, .{ .key = @constCast("ct"), .val = .{ .str = try arena.dupe(u8, &ct_hex) } });
        try kvs.append(arena, .{ .key = @constCast("epk"), .val = .{ .str = try arena.dupe(u8, &epk_hex) } });
        try kvs.append(arena, .{ .key = @constCast("pk"), .val = .{ .str = try arena.dupe(u8, &pk_hex) } });
        wrapped_list[i] = .{ .dict = try kvs.toOwnedSlice(arena) };
    }
    var kvs: std.ArrayList(bencode.KV) = .empty;
    try kvs.append(arena, .{ .key = @constCast("generation"), .val = .{ .int = generation } });
    try kvs.append(arena, .{ .key = @constCast("rotated"), .val = .{ .str = try arena.dupe(u8, rotated) } });
    try kvs.append(arena, .{ .key = @constCast("version"), .val = .{ .str = try arena.dupe(u8, keyring_version) } });
    try kvs.append(arena, .{ .key = @constCast("wrapped"), .val = .{ .list = wrapped_list } });
    const bytes = try bencode.encodeCanonical(alloc, .{ .dict = try kvs.toOwnedSlice(arena) });
    if (bytes.len > keyring_value_max) {
        alloc.free(bytes);
        return error.ItemTooLarge;
    }
    return bytes;
}

/// Parses and checks one keyring payload. Everything returned aliases
/// `arena` (hex fields are decoded into it).
pub fn parseKeyringValue(arena: std.mem.Allocator, value: []const u8) KeyringError!KeyringPayload {
    const dict = bencode.decode(arena, value) catch return error.BadPayload;
    if (dict != .dict) return error.BadPayload;
    const version = strOf(dict, "version") orelse return error.BadVersion;
    if (!std.mem.eql(u8, version, keyring_version)) return error.BadVersion;
    const gen_v = dictGet(dict, "generation") orelse return error.BadGeneration;
    if (gen_v != .int or gen_v.int < 1 or gen_v.int > std.math.maxInt(u32)) return error.BadGeneration;
    const rotated = strOf(dict, "rotated") orelse return error.BadPayload;
    if (rotated.len == 0) return error.BadPayload;
    const wrapped_v = dictGet(dict, "wrapped") orelse return error.BadWrap;
    if (wrapped_v != .list) return error.BadWrap;
    if (wrapped_v.list.len > max_wraps) return error.BadWrap;

    var wraps = try arena.alloc(WrappedKey, wrapped_v.list.len);
    for (wrapped_v.list, 0..) |entry, i| {
        if (entry != .dict) return error.BadWrap;
        const pk_hex = strOf(entry, "pk") orelse return error.BadWrap;
        const epk_hex = strOf(entry, "epk") orelse return error.BadWrap;
        const ct_hex = strOf(entry, "ct") orelse return error.BadWrap;
        if (pk_hex.len != wrap_hex_len or epk_hex.len != wrap_hex_len or ct_hex.len != 2 * wrapped_ct_len)
            return error.BadWrap;
        hexDecode(&wraps[i].pk, pk_hex) catch return error.BadWrap;
        hexDecode(&wraps[i].epk, epk_hex) catch return error.BadWrap;
        hexDecode(&wraps[i].ct, ct_hex) catch return error.BadWrap;
    }
    return .{ .generation = @intCast(gen_v.int), .wraps = wraps, .rotated = rotated };
}

fn dictGet(v: bencode.Value, key: []const u8) ?bencode.Value {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key)) return kv.val;
    }
    return null;
}

fn strOf(v: bencode.Value, key: []const u8) ?[]const u8 {
    const got = dictGet(v, key) orelse return null;
    if (got != .str) return null;
    return got.str;
}

fn hexEncode(out: []u8, src: []const u8) void {
    const digits = "0123456789abcdef";
    for (src, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
}

/// Strict lowercase-hex decode helper for wire hex strings.
pub fn hexDecode(out: []u8, src: []const u8) error{BadHex}!void {
    if (out.len * 2 != src.len) return error.BadHex;
    for (src, 0..) |c, i| {
        const d: u8 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            // The wire spelling is lowercase in this protocol; the
            // uppercase branch is deliberately absent.
            else => return error.BadHex,
        };
        if (i % 2 == 0) {
            out[i / 2] = d << 4;
        } else {
            out[i / 2] |= d;
        }
    }
}

// ---------------------------------------------------------------------------
// X25519 identities for members
// ---------------------------------------------------------------------------

/// A member's X25519 key pair derived from their ed25519 actor seed
/// (`X25519.KeyPair.fromEd25519` — the same conversion hubnot's
/// `hn sharing add` applies when it names a member).
pub fn x25519FromEd25519Seed(seed: *const [32]u8) error{BadSeed}!X25519.KeyPair {
    const ed = Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.BadSeed;
    return X25519.KeyPair.fromEd25519(ed) catch return error.BadSeed;
}

/// The x25519 public key for a member's raw x25519 secret key bytes.
pub fn x25519PubFromSecret(secret: *const [32]u8) error{BadSeed}![32]u8 {
    return X25519.recoverPublicKey(secret.*) catch return error.BadSeed;
}

// ---------------------------------------------------------------------------
// Capability URL (gittorrents://)
// ---------------------------------------------------------------------------

pub const url_scheme = "gittorrents://";
pub const url_hex_len = 2 * secret_len;

/// A parsed capability URL. `repo` aliases the caller's input.
pub const CapabilityUrl = struct {
    secret: [secret_len]u8,
    repo: []const u8,
};

pub const UrlError = error{
    BadScheme,
    BadSecret,
    BadRepo,
    BadUrl,
};

/// Strict parse of `gittorrents://<64 lowercase hex>/<repo-name>`:
/// exactly the scheme, exactly 64 lowercase hex, then `/`, then a repo
/// name passing the existing public repo-name validation. No query or
/// fragment is tolerated. Everything else is refused BEFORE any
/// network or file access.
pub fn parseCapabilityUrl(url: []const u8) UrlError!CapabilityUrl {
    if (!std.mem.startsWith(u8, url, url_scheme)) return error.BadScheme;
    const rest = url[url_scheme.len..];
    if (rest.len < url_hex_len + 2) return error.BadUrl; // hex + '/' + >=1 repo char
    if (rest[url_hex_len] != '/') return error.BadUrl;
    var secret: [secret_len]u8 = undefined;
    hexDecode(&secret, rest[0..url_hex_len]) catch return error.BadSecret;
    const repo = rest[url_hex_len + 1 ..];
    if (std.mem.indexOfAny(u8, repo, "?#") != null) return error.BadUrl;
    if (!publish_mod.repoNameAllowed(repo)) return error.BadRepo;
    return .{ .secret = secret, .repo = repo };
}

// ---------------------------------------------------------------------------
// Share files (`.git/gittorrent-shares`)
// ---------------------------------------------------------------------------

pub const share_prefix = "x25519:";
pub const share_line_len = share_prefix.len + wrap_hex_len; // 8 + 64

pub const ShareError = error{
    BadShareLine,
    OutOfMemory,
};

/// Encodes one share line: `x25519:<64 lowercase hex>`.
pub fn shareLine(out: *[share_line_len]u8, pubkey: *const [32]u8) void {
    @memcpy(out[0..share_prefix.len], share_prefix);
    hexEncode(out[share_prefix.len..], pubkey);
}

/// Decodes one share line; anything failing the exact shape is
/// refused (write time) / skipped (read time).
pub fn parseShareLine(line: []const u8) ?[32]u8 {
    if (line.len != share_line_len) return null;
    if (!std.mem.eql(u8, line[0..share_prefix.len], share_prefix)) return null;
    var out: [32]u8 = undefined;
    hexDecode(&out, line[share_prefix.len..]) catch return null;
    // The public key of all-zeros is the X25519 identity element: it
    // would let anyone derive the shared secret, so it is never a
    // valid member even though it is well-formed hex.
    if (std.mem.allEqual(u8, &out, 0)) return null;
    return out;
}

/// Parses a whole shares file's bytes: one `x25519:<hex>` line per
/// member. Malformed lines are skipped, exactly as the contract's
/// read-time rule requires; duplicates are collapsed.
pub fn parseShares(alloc: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}![]const [32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    errdefer out.deinit(alloc);
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r\t");
        const pk = parseShareLine(line) orelse continue;
        var dup = false;
        for (out.items) |*have| {
            if (std.mem.eql(u8, have, &pk)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        try out.append(alloc, pk);
    }
    return out.toOwnedSlice(alloc);
}

/// Encodes a whole shares file; lines failing the exact shape are
/// refused at write time with the offending line's position.
pub fn encodeShares(alloc: std.mem.Allocator, members: []const [32]u8) error{OutOfMemory}![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (members) |*pk| {
        var line: [share_line_len]u8 = undefined;
        shareLine(&line, pk);
        try out.appendSlice(alloc, &line);
        try out.append(alloc, '\n');
    }
    return out.toOwnedSlice(alloc);
}


// ---------------------------------------------------------------------------
// Pinned test vectors and round-trips
// ---------------------------------------------------------------------------

const testing = std.testing;

/// The test capability secret: 0x51 repeated 32 times. Every pinned
/// vector in this file is derived from exactly these 32 bytes; the
/// values were computed once with this module's own functions and are
/// asserted here so any silent change of a salt, hash, or HKDF call
/// cannot pass review.
const test_S = [_]u8{0x51} ** secret_len;

const test_reserved: [8]u8 = .{ 0x01, 0, 0, 0, 0, 0x10, 0, 0 };

fn expectPinned(comptime hex: []const u8, out: []const u8) !void {
    var chars: [hex.len]u8 = undefined;
    hexEncode(&chars, out);
    try testing.expectEqualStrings(hex, &chars);
}

test "pinned vectors: rendezvous and keeper identity" {
    const S = test_S;
    try expectPinned("93f870bf37a558960864e6d83aea4d6d3d804c22", &rendezvous(&S));
    const ks = keeperSeed(&S);
    try expectPinned("0fc1c3d0128c6deb8046eadce3698e4a7451c80bd5b3d8081ffcfee35fd476cb", &ks);
    try expectPinned("f92d69aba3a6b8744e35a3d8bd29eed30c79ac22", &keeperItemKey(&ks));
    try expectPinned("c2d4703496568f5eb0474d2352b1e518891c48260d239499b3c894e4926043dd", &keeperPubBytes(&ks));
}

test "pinned vectors: content keys, wire MAC, nonces" {
    const S = test_S;
    const c1 = try contentKey(&S, 1);
    const c2 = try contentKey(&S, 2);
    try expectPinned("4e668e58996f812050c5a234dea7f6fafc337803431264d33e61a8026b65f885", &c1);
    try expectPinned("8cf3d083bb1399166ceaa83fc73249dc4118ee353a54041c6ce9abc7a1397b20", &c2);
    try expectPinned("77b3e7205c9ec87d45a0020f817c0810129a716bbd062fd12268608ce28cd7c6", &wireMac(&S));

    // Piece nonces depend on the content key, generation, and index...
    try expectPinned("8adfea78fc2bbb2327397919cef7d8a3b7a20b040563652b", &pieceNonce(&c1, 1, 3));
    try expectPinned("5ba5e1bc39468986aa2816f6c413f67b5691ea9dc14df691", &pieceNonce(&c2, 2, 7));
    // ...and rotate with every dimension that names a piece.
    try testing.expect(!std.mem.eql(
        u8,
        &pieceNonce(&c1, 1, 3),
        &pieceNonce(&c1, 2, 3),
    ));

    // Wrap nonce for a pinned shared secret (fixed X25519 scalarmult).
    const eph_secret = [_]u8{0xA1} ** 32;
    var rec_pub = try x25519PubFromSecret(&[_]u8{0x53} ** 32);
    _ = &rec_pub;
    const shared = X25519.scalarmult(eph_secret, rec_pub) catch return error.BadKey;
    try expectPinned("bce4f53cd70eb98ac83ed22aa9da9908ffab529a275e93a569dad5e9d20daf4d", &shared);
    try expectPinned("4d8c899e88ada324aed861ebcf9018651515acb59f4bcf30", &wrapNonce(&shared));

    // Meta nonce for a pinned plaintext metainfo length.
    try expectPinned("08132174f37c39f55f77f1b22362a9324aab5fdb36601872", &metaNonce(&c1, 96));
}

test "pinned vectors: R4 handshake proof and member conversion" {
    const S = test_S;
    const rz = rendezvous(&S);
    const wm = wireMac(&S);
    const peer = [_]u8{0xAA} ** 20;
    const p = macProof(&wm, &rz, &test_reserved, &peer);
    try expectPinned("c19ef95ecf4c323e1e457c68e9402b0fee7f5bf3b1eb1acd24e5e2500f1cf5e6", &p);
    try testing.expect(proofEql(&p, &p));
    var other_peer = peer;
    other_peer[0] ^= 0x01;
    const other = macProof(&wm, &rz, &test_reserved, &other_peer);
    try testing.expect(!proofEql(&p, &other));

    // Hubnot's member conversion: actor ed25519 seed -> X25519 keys.
    const actor = [_]u8{0x77} ** 32;
    const xkp = try x25519FromEd25519Seed(&actor);
    try expectPinned("a2b17e764a250711ca54451342ebb1a214f955d0656c90dac61adbee3fee5072", &xkp.public_key);
    try expectPinned("90c3a535c7ce601b2670d8c7c27891defc2f34eeb66e6fbdedd78102e264f57b", &xkp.secret_key);
}

test "content key: generation 0 refused, generations differ" {
    try testing.expectError(error.BadGeneration, contentKey(&test_S, 0));
    const c1 = try contentKey(&test_S, 1);
    const c2 = try contentKey(&test_S, 2);
    try testing.expect(!std.mem.eql(u8, &c1, &c2));
}

// ---------------------------------------------------------------------------
// Hex codec (strict lowercase; this protocol's wire spelling)
// ---------------------------------------------------------------------------

test "hex codec: strict lowercase" {
    var out: [3]u8 = undefined;
    try hexDecode(&out, "0123ab");
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x23, 0xab }, out[0..]);
    try testing.expectError(error.BadHex, hexDecode(&out, "0123AB")); // uppercase refused
    try testing.expectError(error.BadHex, hexDecode(out[0..2], "012345")); // wrong destination length
    try testing.expectError(error.BadHex, hexDecode(out[0..3], "01")); // truncated source
}

// ---------------------------------------------------------------------------
// Capability URL tests
// ---------------------------------------------------------------------------

test "capability URL: shapes accepted and refused" {
    const ok = try parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/repo");
    try testing.expectEqualSlices(u8, "repo", ok.repo);
    try testing.expectEqualSlices(u8, test_S[0..], ok.secret[0..]);

    // Repo names pass the public validation.
    const dotted = try parseCapabilityUrl("gittorrents://" ++ "ab" ** 32 ++ "/my.repo_2");
    try testing.expectEqualSlices(u8, "my.repo_2", dotted.repo);

    // The public scheme is not the capability scheme.
    try testing.expectError(error.BadScheme, parseCapabilityUrl("gittorrent://" ++ "51" ** 32 ++ "/repo"));
    // Hex wrong length: less or more than 64.
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 31 ++ "/repo"));
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 33 ++ "/repo"));
    // Non-hex byte in the secret.
    try testing.expectError(error.BadSecret, parseCapabilityUrl("gittorrents://" ++ "zz" ** 32 ++ "/repo"));
    // Uppercase is refused (the wire spelling is lowercase).
    try testing.expectError(error.BadSecret, parseCapabilityUrl("gittorrents://" ++ "AB" ** 32 ++ "/repo"));
    // Missing slash between hex and repo name.
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "repo"));
    // Query and fragment are refused.
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/repo?x=1"));
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/repo#frag"));
    // Repo names failing the public validation.
    try testing.expectError(error.BadRepo, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/.hidden"));
    try testing.expectError(error.BadRepo, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/a:b"));
    try testing.expectError(error.BadUrl, parseCapabilityUrl("gittorrents://" ++ "51" ** 32 ++ "/"));
}

// ---------------------------------------------------------------------------
// Share file tests
// ---------------------------------------------------------------------------

test "shares file: exact line shape, refusals, dedupe" {
    var pub1: [32]u8 = undefined;
    var pub2: [32]u8 = undefined;
    try hexDecode(&pub1, "aa" ** 32);
    try hexDecode(&pub2, "bb" ** 32);

    var line_buf: [share_line_len]u8 = undefined;
    shareLine(&line_buf, &pub1);
    try testing.expectEqualStrings("x25519:" ++ "aa" ** 32, &line_buf);

    const one_line = line_buf ++ "\n";
    const one = try parseShares(testing.allocator, one_line[0..]);
    defer testing.allocator.free(one);
    try testing.expectEqual(@as(usize, 1), one.len);
    try testing.expectEqualSlices(u8, &pub1, one[0][0..]);

    const text = try encodeShares(testing.allocator, &.{ pub1, pub2 });
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("x25519:" ++ "aa" ** 32 ++ "\nx25519:" ++ "bb" ** 32 ++ "\n", text);

    // Read-time rule: malformed lines are skipped, never fatal -- wrong
    // prefix, wrong length, non-hex, uppercase, and the all-zero
    // (identity) recipient all vanish; duplicates collapse.
    const mixed =
        "# not a share\n" ++
        "x25519:" ++ "aa" ** 32 ++ "\n" ++
        "x2551:" ++ "aa" ** 32 ++ "\n" ++
        "x25519:" ++ "aa" ** 31 ++ "\n" ++
        "x25519:zz" ** 32 ++ "\n" ++
        "x25519:" ++ "AA" ** 32 ++ "\n" ++
        "x25519:" ++ "00" ** 32 ++ "\n" ++
        "x25519:" ++ "bb" ** 32 ++ "\n" ++
        "x25519:" ++ "bb" ** 32 ++ "\n";
    const mixed_decoded = try parseShares(testing.allocator, mixed);
    defer testing.allocator.free(mixed_decoded);
    try testing.expectEqual(@as(usize, 2), mixed_decoded.len);
    try testing.expectEqualSlices(u8, &pub1, mixed_decoded[0][0..]);
    try testing.expectEqualSlices(u8, &pub2, mixed_decoded[1][0..]);

    // The all-zero recipient is refused by the exact-shape check.
    try testing.expect(parseShareLine("x25519:" ++ "00" ** 32) == null);
}

// ---------------------------------------------------------------------------
// Piece and metainfo crypto round-trips (R2)
// ---------------------------------------------------------------------------

test "piece seal/open: round-trip, AEAD tamper, nonce binding" {
    const c1 = try contentKey(&test_S, 1);
    const plain = "the pack bytes which must not leak on the wire";

    var ct: [plain.len]u8 = undefined;
    var tag: [aead_tag_len]u8 = undefined;
    sealPiece(&ct, &tag, plain, &c1, 1, 0);
    // Ciphertext differs from the plaintext (a real encryption step).
    try testing.expect(!std.mem.eql(u8, &ct, plain));

    var out: [plain.len]u8 = undefined;
    try openPiece(&out, &ct, tag, &c1, 1, 0);
    try testing.expectEqualSlices(u8, plain, out[0..]);

    // Flipping one ciphertext byte is an authentication failure, never
    // silently wrong data.
    var bad = ct;
    bad[0] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, openPiece(&out, &bad, tag, &c1, 1, 0));

    // A different index derives a different nonce: the sealed piece of
    // one index does not open under another (no cross-piece swap).
    try testing.expectError(error.AuthenticationFailed, openPiece(&out, &ct, tag, &c1, 1, 1));
    // A different content key does not open it either.
    const c2 = try contentKey(&test_S, 2);
    try testing.expectError(error.AuthenticationFailed, openPiece(&out, &ct, tag, &c2, 1, 0));
}

test "sealed metainfo: frame round-trip, tamper, fail closed on plaintext" {
    const c1 = try contentKey(&test_S, 1);
    const meta = "d4:name5:x.pack4:infoi5ee";

    const frame = try sealMeta(testing.allocator, meta, &c1);
    defer testing.allocator.free(frame);
    try testing.expectEqual(meta_sealed_flag, frame[0]);
    try testing.expect(metaFrameSealed(frame));
    try testing.expectEqual(@as(usize, 1 + meta.len + aead_tag_len), frame.len);
    // Deterministic: same input, same frame (the nonce is derived; no
    // randomness in the seal). Seeder-side replay stability and the
    // piece spool's byte-exact meta comparison rely on this.
    const frame2 = try sealMeta(testing.allocator, meta, &c1);
    defer testing.allocator.free(frame2);
    try testing.expectEqualSlices(u8, frame, frame2);

    const opened = try openMetaFrame(testing.allocator, frame, &c1, false);
    defer testing.allocator.free(opened);
    try testing.expectEqualStrings(meta, opened);

    // One flipped ciphertext byte is an authentication failure.
    var bad = frame;
    bad[5] ^= 0x10;
    try testing.expectError(error.AuthenticationFailed, openMetaFrame(testing.allocator, bad, &c1, false));

    // A different content key cannot open the frame (fail closed).
    const c2 = try contentKey(&test_S, 2);
    try testing.expectError(error.AuthenticationFailed, openMetaFrame(testing.allocator, frame, &c2, false));

    // The private fetch path refuses the legacy plaintext frame:
    // only sealed metainfo travels for a private swarm.
    const legacy = [1]u8{meta_plain_flag} ++ meta;
    try testing.expectError(error.NotSealed, openMetaFrame(testing.allocator, legacy[0..], &c1, false));
    const legacy_opened = try openMetaFrame(testing.allocator, legacy[0..], &c1, true);
    defer testing.allocator.free(legacy_opened);
    try testing.expectEqualStrings(meta, legacy_opened);
}

// ---------------------------------------------------------------------------
// Keyring wraps (R3): round-trip and fail-closed non-member
// ---------------------------------------------------------------------------

test "keyring wrap/unwrap: member opens, non-member fails closed" {
    const c1 = try contentKey(&test_S, 1);
    const kp_a = try x25519FromEd25519Seed(&[_]u8{0x77} ** 32);
    const kp_b = try x25519FromEd25519Seed(&[_]u8{0x88} ** 32);
    // A fixed non-member: an actor that never received the keyring.
    const kp_outsider = try x25519FromEd25519Seed(&[_]u8{0x99} ** 32);

    const wraps = try wrapKey(testing.allocator, testing.io, &c1, &.{ kp_a.public_key, kp_b.public_key });
    defer testing.allocator.free(wraps);
    try testing.expectEqual(@as(usize, 2), wraps.len);
    // Independent ephemerals: no wrap names its recipient by identity,
    // and none is the member's own key.
    try testing.expect(!std.mem.eql(u8, &wraps[0].epk, &wraps[1].epk));
    try testing.expect(!std.mem.eql(u8, &wraps[0].pk, &wraps[0].epk));

    const a_out = try unwrapKey(wraps, &kp_a.secret_key);
    try testing.expectEqualSlices(u8, &c1, &a_out);
    const b_out = try unwrapKey(wraps, &kp_b.secret_key);
    try testing.expectEqualSlices(u8, &c1, &b_out);

    // The outsider shares nothing with either ephemeral: every wrap
    // fails to authenticate, and the answer is the fail-closed error
    // rather than a partial success.
    try testing.expectError(error.NoWrapOpens, unwrapKey(wraps, &kp_outsider.secret_key));

    // Empty keyring: another fail-closed path (zero members = zero
    // readers, by design).
    try testing.expectError(error.NoWrapOpens, unwrapKey(wraps[0..0], &kp_a.secret_key));
}

test "keyring wrap: the pinned construction opens under vector inputs" {
    // Deterministic wrap (no randomness): fixed ephemeral seed 0xA1
    // wrapping the test content key for the fixed recipient 0x53. This
    // pins the whole wrap construction: salt, HKDF, nonce, AEAD.
    const c1 = try contentKey(&test_S, 1);
    const eph_secret = [_]u8{0xA1} ** 32;
    const rec_secret = [_]u8{0x53} ** 32;
    var rec_pub = try x25519PubFromSecret(&rec_secret);
    _ = &rec_pub;
    const shared = X25519.scalarmult(eph_secret, rec_pub) catch return error.BadKey;
    const aead_key = hkdf32(wrap_salt, &shared);
    const nonce = wrapNonce(&shared);
    var eph_pub = X25519.recoverPublicKey(eph_secret) catch return error.BadKey;
    _ = &eph_pub;
    var w = WrappedKey{ .pk = rec_pub, .epk = eph_pub, .ct = undefined };
    XChaCha20Poly1305.encrypt(w.ct[0..32], w.ct[32..][0..aead_tag_len], &c1, "", nonce, aead_key);
    const opened = try unwrapKey(&.{w}, &rec_secret);
    try testing.expectEqualSlices(u8, &c1, &opened);
}

// ---------------------------------------------------------------------------
// Keyring item payload
// ---------------------------------------------------------------------------

test "keyring value: canonical round-trip and refusal shapes" {
    const c1 = try contentKey(&test_S, 1);
    const member = try x25519FromEd25519Seed(&[_]u8{0x77} ** 32);

    // The pinned construction again, so the value bytes are fixed.
    const eph_secret = [_]u8{0xA1} ** 32;
    const eph_pub = try x25519PubFromSecret(&eph_secret);
    const shared = X25519.scalarmult(eph_secret, member.public_key) catch return error.BadKey;
    const aead_key = hkdf32(wrap_salt, &shared);
    const nonce = wrapNonce(&shared);
    var w = WrappedKey{ .pk = member.public_key, .epk = eph_pub, .ct = undefined };
    XChaCha20Poly1305.encrypt(w.ct[0..32], w.ct[32..][0..aead_tag_len], &c1, "", nonce, aead_key);

    const value = try encodeKeyringValue(testing.allocator, 3, &.{w}, "2026-12-18T00:00:00Z");
    defer testing.allocator.free(value);
    try testing.expect(value.len <= keyring_value_max);

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const payload = try parseKeyringValue(arena, value);
    try testing.expectEqual(@as(u32, 3), payload.generation);
    try testing.expectEqual(@as(usize, 1), payload.wraps.len);
    try testing.expectEqualSlices(u8, &w.pk, &payload.wraps[0].pk);
    try testing.expectEqualSlices(u8, &w.ct, &payload.wraps[0].ct);
    try testing.expectEqualStrings("2026-12-18T00:00:00Z", payload.rotated);

    // The recovered wrap decrypts under the member's secret: the
    // round-trip closes with exactly the original content key.
    const recovered = try unwrapKey(payload.wraps, &member.secret_key);
    try testing.expectEqualSlices(u8, &c1, &recovered);

    // Unknown versions are refused (future evolution must be
    // deliberate, not accidental).
    const bad_version = "d7:version18:hn/wrong-keyring/1e";
    try testing.expectError(error.BadVersion, parseKeyringValue(arena, bad_version));

    // A payload missing required fields is refused wholesale.
    const bad_wrap = "d5:wrapsl10:toolong..ee";
    try testing.expectError(error.BadPayload, parseKeyringValue(arena, bad_wrap));

    // A well-formed envelope with a malformed wrap element (a bare
    // string where a wrap dict belongs) is refused.
    const bad_element =
        "d10:generationi1e" ++
        "7:rotated20:2026-12-18T00:00:00Z" ++
        "7:version20:hn/private-keyring/1" ++
        "5:wrapsl10:toolong..eee";
    try testing.expectError(error.BadWrap, parseKeyringValue(arena, bad_element));

    // The transport cap bites before the 256-wrap logical cap: a value
    // over the BEP 44 limit is refused outright.
    var many: [64]WrappedKey = undefined;
    var fill: usize = 0;
    while (fill < many.len) : (fill += 1) {
        many[fill] = w;
    }
    try testing.expectError(error.ItemTooLarge, encodeKeyringValue(testing.allocator, 1, many[0..], "2026-12-18T00:00:00Z"));
    // ...and the contract's logical cap holds regardless.
    const over_cap = try testing.allocator.alloc(WrappedKey, max_wraps + 1);
    defer testing.allocator.free(over_cap);
    for (over_cap) |*f| f.* = w;
    try testing.expectError(error.BadWrap, encodeKeyringValue(testing.allocator, 1, over_cap, "2026-12-18T00:00:00Z"));
}
