//! BEP 44: mutable DHT items — the substrate for GitTorrent's signed
//! "user profile" (the mapping a fetcher resolves for
//! `gittorrent://<user-key>/<repo>` URLs).
//!
//! Rules implemented here, matching BEP 44:
//!   - The item's lookup key is sha1(ed25519 public key bytes).
//!   - A mutable value `v` is at most 1,000 bytes.
//!   - The 64-byte signature covers the bencoded `seq` and `v`
//!     concatenated exactly as `3:seqi<seq>e1:v<n>:<v>`.
//!   - Receivers MUST verify the signature and reject non-increasing
//!     sequence numbers.
//!
//! The 1,000-byte cap makes a whole profile (all repos + refs) a poor
//! fit for one item, which upstream simply fails to express. This port
//! shards profiles across derived child keys: one master ed25519 seed
//! derives per-shard keypairs via HKDF; each shard's value carries a
//! `next` continuation pointer to the following shard's item key.
//! Shard values are port-native bencoded dicts of the shape
//!   {shard: <int>, repositories: {...}, next: <40-char hex key, optional>}
//! Single-shard profiles are plain verifiable items; there is no
//! upstream sharding scheme to be compatible with.

const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;

/// Hard cap on a mutable item value, per BEP 44.
pub const value_max = 1000;

/// Headroom the profile layer uses for its envelope around repo data.
pub const shard_value_max: usize = 900;

pub const pubkey_len = 32;
pub const sig_len = 64;
pub const secret_seed_len = 32;

pub const AuthError = error{
    ValueTooLarge,
    BadSignature,
    BadPublicKey,
    BadHex,
    SequenceNotAdvancing,
    OutOfMemory,
};

/// The exact byte string BEP 44 signatures cover for a mutable item:
/// `3:seqi<seq>e1:v<n>:<v>`. Callers size `buf` to 32 + v.len bytes.
pub fn seqValueBytes(buf: []u8, seq: u64, v: []const u8) []const u8 {
    const head = std.fmt.bufPrint(buf, "3:seqi{d}e1:v{d}:", .{ seq, v.len }) catch unreachable;
    const tail_len = @min(v.len, buf.len - head.len);
    @memcpy(buf[head.len .. head.len + tail_len], v[0..tail_len]);
    return buf[0 .. head.len + tail_len];
}

/// The item key for any ed25519 public key: `sha1(pubkey)`.
pub fn itemKeyForBytes(key_out: *[20]u8, public_key_bytes: *const [pubkey_len]u8) void {
    std.crypto.hash.Sha1.hash(public_key_bytes, key_out, .{});
}

/// Signs a mutable value. Returns the 64-byte signature.
pub fn signSeqValue(
    kp: *const Ed25519.KeyPair,
    seq: u64,
    v: []const u8,
    scratch: []u8,
) AuthError![sig_len]u8 {
    if (v.len > value_max) return error.ValueTooLarge;
    if (scratch.len < v.len + 32) return error.OutOfMemory;
    const msg = seqValueBytes(scratch, seq, v);
    const sig = kp.sign(msg, null) catch return error.BadSignature;
    return sig.toBytes();
}

/// Verifies a mutable item: signature over `3:seqi<seq>e1:v<n>:<v>`.
pub fn verifySeqValue(
    public_key_bytes: *const [pubkey_len]u8,
    seq: u64,
    v: []const u8,
    sig_bytes: *const [sig_len]u8,
    scratch: []u8,
) AuthError!void {
    if (v.len > value_max) return error.ValueTooLarge;
    if (scratch.len < v.len + 32) return error.OutOfMemory;
    const msg = seqValueBytes(scratch, seq, v);
    const pk = Ed25519.PublicKey.fromBytes(public_key_bytes.*) catch return error.BadPublicKey;
    const sig = Ed25519.Signature.fromBytes(sig_bytes.*);
    Ed25519.Signature.verify(sig, msg, pk) catch return error.BadSignature;
}

/// A verified mutable item as returned to callers; `v` is owned by
/// the caller's allocator (see `freeItem`).
pub const VerifiedItem = struct {
    pubkey: [pubkey_len]u8,
    seq: u64,
    sig: [sig_len]u8,
    /// At most `value_max` bytes; heap-owned.
    v: []u8,
};

pub fn freeItem(item: VerifiedItem, alloc: std.mem.Allocator) void {
    alloc.free(item.v);
}

/// One master seed drives every shard keypair the profile layer needs.
pub const Identity = struct {
    master_seed: [secret_seed_len]u8,

    pub fn fromEntropy(io: std.Io) Identity {
        var seed: [secret_seed_len]u8 = undefined;
        io.random(&seed);
        return .{ .master_seed = seed };
    }

    /// HKDF(sha256) with a purpose-bound salt: shard keys are
    /// independent of one another and of the master seed.
    pub fn shardSeed(self: *const Identity, shard: u32) [secret_seed_len]u8 {
        const prk = Hkdf.extract("gittorrent-mutable-items-v1", &self.master_seed);
        var shard_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &shard_bytes, shard, .big);
        var out: [secret_seed_len]u8 = undefined;
        Hkdf.expand(&out, &shard_bytes, prk);
        return out;
    }

    pub fn shardKeyPair(self: *const Identity, shard: u32) Ed25519.KeyPair {
        return Ed25519.KeyPair.generateDeterministic(self.shardSeed(shard)) catch unreachable;
    }

    /// The BEP 44 lookup key for a shard: sha1(derived pubkey).
    pub fn shardItemKey(self: *const Identity, shard: u32) [20]u8 {
        const kp = self.shardKeyPair(shard);
        const pk_bytes = kp.public_key.toBytes();
        var key: [20]u8 = undefined;
        itemKeyForBytes(&key, &pk_bytes);
        return key;
    }

    /// The shard's 32-byte public key for transport (`k` field).
    pub fn shardPubBytes(self: *const Identity, shard: u32) [pubkey_len]u8 {
        const kp = self.shardKeyPair(shard);
        return kp.public_key.toBytes();
    }

    pub fn signShard(self: *const Identity, shard: u32, seq: u64, v: []const u8) AuthError![sig_len]u8 {
        const kp = self.shardKeyPair(shard);
        var scratch_buf: [value_max + 32]u8 = undefined;
        return signSeqValue(&kp, seq, v, &scratch_buf);
    }

    // Purpose-named mutable items: same construction family as shard
    // keys (HKDF over the master seed) but derived from a different
    // salt, so purpose namespaces cannot collide with profile shards.
    // Used for e.g. the Hubnot project descriptor.

    pub fn purposeKeyPair(self: *const Identity, purpose: []const u8) Ed25519.KeyPair {
        const prk = Hkdf.extract("hubnot-purpose-keys-v1", &self.master_seed);
        var out: [secret_seed_len]u8 = undefined;
        Hkdf.expand(&out, purpose, prk);
        return Ed25519.KeyPair.generateDeterministic(out) catch unreachable;
    }

    /// The BEP 44 lookup key for a purpose item: sha1(derived pubkey).
    pub fn purposeItemKey(self: *const Identity, purpose: []const u8) [20]u8 {
        const kp = self.purposeKeyPair(purpose);
        const pk_bytes = kp.public_key.toBytes();
        var key: [20]u8 = undefined;
        itemKeyForBytes(&key, &pk_bytes);
        return key;
    }

    /// The purpose item's 32-byte public key for transport (`k`).
    pub fn purposePubBytes(self: *const Identity, purpose: []const u8) [pubkey_len]u8 {
        const kp = self.purposeKeyPair(purpose);
        return kp.public_key.toBytes();
    }

    pub fn signPurpose(self: *const Identity, purpose: []const u8, seq: u64, v: []const u8) AuthError![sig_len]u8 {
        const kp = self.purposeKeyPair(purpose);
        var scratch_buf: [value_max + 32]u8 = undefined;
        return signSeqValue(&kp, seq, v, &scratch_buf);
    }
};

/// A Hubnot actor's raw ed25519 seed, used as a profile identity whose
/// root location is publicly derivable. Shard 0 is signed by the actor
/// key ITSELF (no HKDF), so the profile's root item key is
/// `sha1(actor public key)` — computed by `actorRootItemKey` below —
/// and any consumer holding only the actor's public key can resolve
/// everything the profile lists, with no out-of-band key material
/// ("discovery by actor, not by forge URL"). Shards >= 1 are HKDF
/// children of the actor seed under their own salt, so an actor's
/// gittorrent shard namespace cannot collide with any other use of the
/// same seed (different salt from `Identity`: the same 32 bytes must
/// be free to remain an artifact-scope identity elsewhere).
pub const ActorProfile = struct {
    actor_seed: [secret_seed_len]u8,

    fn shardSeed(self: *const ActorProfile, shard: u32) [secret_seed_len]u8 {
        if (shard == 0) return self.actor_seed;
        const prk = Hkdf.extract("gittorrent-actor-profile-shards-v1", &self.actor_seed);
        var shard_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &shard_bytes, shard, .big);
        var out: [secret_seed_len]u8 = undefined;
        Hkdf.expand(&out, &shard_bytes, prk);
        return out;
    }

    pub fn shardKeyPair(self: *const ActorProfile, shard: u32) Ed25519.KeyPair {
        return Ed25519.KeyPair.generateDeterministic(self.shardSeed(shard)) catch unreachable;
    }

    /// The BEP 44 lookup key for a shard: sha1(derived pubkey).
    /// Shard 0's is `sha1(actor pubkey)` by construction.
    pub fn shardItemKey(self: *const ActorProfile, shard: u32) [20]u8 {
        const kp = self.shardKeyPair(shard);
        const pk_bytes = kp.public_key.toBytes();
        var key: [20]u8 = undefined;
        itemKeyForBytes(&key, &pk_bytes);
        return key;
    }

    /// The shard's 32-byte public key for transport (`k` field).
    pub fn shardPubBytes(self: *const ActorProfile, shard: u32) [pubkey_len]u8 {
        const kp = self.shardKeyPair(shard);
        return kp.public_key.toBytes();
    }

    pub fn signShard(self: *const ActorProfile, shard: u32, seq: u64, v: []const u8) AuthError![sig_len]u8 {
        const kp = self.shardKeyPair(shard);
        var scratch_buf: [value_max + 32]u8 = undefined;
        return signSeqValue(&kp, seq, v, &scratch_buf);
    }
};

/// The consumer-side derivation: an actor's profile root item key from
/// the actor's public key alone. No secret material involved — this is
/// the property that makes actor-keyed discovery work at all.
pub fn actorRootItemKey(actor_pubkey: *const [pubkey_len]u8) [20]u8 {
    var key: [20]u8 = undefined;
    itemKeyForBytes(&key, actor_pubkey);
    return key;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "sign and verify a mutable value; tamper is rejected" {
    var kp = Ed25519.KeyPair.generateDeterministic([_]u8{7} ** 32) catch unreachable;
    const v = "d10:gittorrentd4:testi1eee";

    var scratch: [value_max + 32]u8 = undefined;
    const sig = try signSeqValue(&kp, 42, v, &scratch);
    try verifySeqValue(&kp.public_key.toBytes(), 42, v, &sig, &scratch);

    // Flip a byte in the value: signature must fail.
    var bad_v: [v.len]u8 = v.*;
    bad_v[v.len - 2] ^= 0x5a;
    try testing.expectError(error.BadSignature, verifySeqValue(
        &kp.public_key.toBytes(),
        42,
        &bad_v,
        &sig,
        &scratch,
    ));

    // Wrong sequence covered by the signature message: must fail.
    try testing.expectError(error.BadSignature, verifySeqValue(
        &kp.public_key.toBytes(),
        43,
        v,
        &sig,
        &scratch,
    ));

    // Wrong key: must fail.
    const other = Ed25519.KeyPair.generateDeterministic([_]u8{9} ** 32) catch unreachable;
    try testing.expectError(error.BadSignature, verifySeqValue(
        &other.public_key.toBytes(),
        42,
        v,
        &sig,
        &scratch,
    ));

    // Oversized value is refused outright.
    const big: [value_max + 1]u8 = undefined;
    try testing.expectError(error.ValueTooLarge, signSeqValue(&kp, 43, &big, &scratch));
}

test "sig covers exactly 3:seqi..e1:v..:" {
    var buf: [128]u8 = undefined;
    const v = "hi";
    const msg = seqValueBytes(&buf, 7, v);
    try testing.expectEqualStrings("3:seqi7e1:v2:hi", msg);
}

test "shard keys derive deterministically and independently" {
    const ident = Identity{ .master_seed = [_]u8{ 3, 1, 4 } ++ [_]u8{1} ** 29 };
    const key0 = ident.shardItemKey(0);
    const key0_again = ident.shardItemKey(0);
    const key1 = ident.shardItemKey(1);
    try testing.expectEqualSlices(u8, &key0, &key0_again);
    // Shard keys differ; all are sha1-of-pubkey so 20 bytes.
    try testing.expect(!std.mem.eql(u8, &key0, &key1));

    // Signatures work per shard and cross-verify against the derived key.
    const pk0 = ident.shardPubBytes(0);
    var key_check: [20]u8 = undefined;
    itemKeyForBytes(&key_check, &pk0);
    try testing.expectEqualSlices(u8, &key0, &key_check);

    const sig0 = try ident.signShard(0, 0, "v0");
    var scratch0: [value_max + 32]u8 = undefined;
    try verifySeqValue(&pk0, 0, "v0", &sig0, &scratch0);
}

test "actor profile: root is sha1(actor pubkey); domains don't mix" {
    const actor_seed = [_]u8{ 3, 1, 4 } ++ [_]u8{1} ** 29;
    const actor = ActorProfile{ .actor_seed = actor_seed };

    // Shard 0 IS signed by the actor key itself: its public key is the
    // root's transport key, so the consumer-side derivation — from the
    // actor's PUBLIC key alone — lands on the same root item key.
    const root_pub = actor.shardPubBytes(0);
    try testing.expectEqualSlices(
        u8,
        &actor.shardItemKey(0),
        &actorRootItemKey(&root_pub),
    );

    // Determinism, independence, and the public-derivation property
    // for later shards (which the consumer does NOT need to derive).
    try testing.expectEqualSlices(u8, &actor.shardItemKey(1), &actor.shardItemKey(1));
    try testing.expect(!std.mem.eql(u8, &actor.shardItemKey(0), &actor.shardItemKey(1)));

    // Signatures cross-verify against the actor key for shard 0.
    const sig0 = try actor.signShard(0, 1, "v0");
    var scratch0: [value_max + 32]u8 = undefined;
    try verifySeqValue(&root_pub, 1, "v0", &sig0, &scratch0);

    // Domain separation: the SAME 32 bytes treated as an artifact-scope
    // Identity derive completely different shard keys — one seed can
    // hold both roles without either namespace stepping on the other.
    const artifact = Identity{ .master_seed = actor_seed };
    const artifact_root = artifact.shardItemKey(0);
    try testing.expect(!std.mem.eql(u8, &actor.shardItemKey(0), &artifact_root));
    try testing.expect(!std.mem.eql(u8, &actor.shardItemKey(1), &artifact.shardItemKey(1)));
}
