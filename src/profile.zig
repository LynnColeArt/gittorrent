//! GitTorrent user profiles on BEP 44, sharded under the 1,000-byte
//! value cap (see src/bep44.zig for the scheme's rationale).
//!
//! Shard value shape (bencoded, port-native):
//!   {shard: <int>, repositories: {<repo>: {<ref>: <full Git object ID>}},
//!    next: <40-char hex of the next shard's item key, optional>}
//!
//! The chain starts at shard 0 (`sha1(HKDF-derived pubkey 0)`). Every
//! shard is independently signed with its derived key, so tampering a
//! shard breaks the chain at that point. Sequence numbers come from a
//! `SeqStore`, which persists them so a restart publishes with a
//! strictly greater `seq` (BEP 44 rejects otherwise).

const std = @import("std");
const Io = std.Io;
const bencode = @import("bencode.zig");
const dht_mod = @import("dht.zig");
const bep44 = @import("bep44.zig");
const hex = @import("hex.zig");

const hex_len = 40;

pub const RefEntry = struct {
    name: []const u8,
    /// Full Git object ID in hexadecimal.
    sha_hex: []const u8,
};

pub const RepoEntry = struct {
    name: []const u8,
    refs: []const RefEntry,
};

pub const PublishResult = struct {
    /// Item key of shard 0 (the "user key" in gittorrent:// URLs).
    root_key: [20]u8,
    /// Item keys of all shards, in order (owned by caller).
    shard_keys: [][20]u8,
    /// Sequence numbers used per shard (owned by caller).
    seqs: []u64,
};

pub const Error = bep44.AuthError || dht_mod.RpcError || error{
    EmptyProfile,
    ProfileTooLarge,
    CorruptPeerValue,
};

// ---------------------------------------------------------------------------
// Sequence numbers, persisted
// ---------------------------------------------------------------------------

/// Persisted sequence numbers per mutable-item key. File format: one
/// `<40-hex item key> <seq>` pair per line. The store only ever hands
/// out numbers strictly greater than what it has seen for a key.
pub const SeqStore = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    map: std.AutoHashMapUnmanaged([20]u8, u64) = .empty,
    /// Serializes claim/record between threads sharing one store.
    mu: Io.Mutex = .init,

    pub fn init(alloc: std.mem.Allocator, io: std.Io, path: []const u8) SeqStore {
        return .{ .alloc = alloc, .io = io, .path = path };
    }

    /// Loads `<hexkey> <seq>` lines; format errors skip lines.
    pub fn load(self: *SeqStore) !void {
        const fs = std.Io.Dir.cwd();
        const file = fs.openFile(self.io, self.path, .{ .mode = .read_only }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer file.close(self.io);
        var buf: [4096]u8 = undefined;
        var reader = file.reader(self.io, &buf);
        while (true) {
            const line = reader.interface.takeDelimiterInclusive('\n') catch |err| switch (err) {
                error.EndOfStream => return,
                error.StreamTooLong => continue,
                else => return err,
            };
            const trimmed = std.mem.trim(u8, line, " \r\t\n");
            if (trimmed.len < 42) continue;
            var key_buf: [20]u8 = undefined;
            const hex_chars = trimmed[0..40];
            // A line with a bad key is skipped whole (matches the old
            // per-digit skip semantics closely enough: any malformed
            // key never becomes a tracked sequence).
            hex.decodeCharsToBytes(key_buf[0..], hex_chars) catch continue;
            const seq = std.fmt.parseInt(u64, std.mem.trim(u8, trimmed[41..], " \r\t\n"), 10) catch continue;
            try self.map.put(self.alloc, key_buf, seq);
        }
    }

    /// Next sequence for `key`: strictly greater than any number seen
    /// for it (loaded from disk, recorded in this process, or observed
    /// on the DHT via `observe`). Callers that want an atomic
    /// claim-and-record pass should use `claim`.
    pub fn nextSeq(self: *SeqStore, key: *const [20]u8) u64 {
        return (self.map.get(key.*) orelse 0) + 1;
    }

    /// Raises the store's notion of a key's level to at least `seq`
    /// (e.g. a sequence observed on the network). Never lowers it.
    pub fn observe(self: *SeqStore, key: *const [20]u8, seq: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.map.get(key.*) orelse 0 < seq) {
            self.map.put(self.alloc, key.*, seq) catch {};
        }
    }

    /// Atomically claims the next usable sequence and records it --
    /// the unit of work for concurrent publishers. Never reuses a
    /// number the store has already given out or observed.
    pub fn claim(self: *SeqStore, key: *const [20]u8) u64 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const next = (self.map.get(key.*) orelse 0) + 1;
        self.map.put(self.alloc, key.*, next) catch {};
        return next;
    }

    /// Records that `seq` was used for `key` and persists the store.
    pub fn record(self: *SeqStore, key: *const [20]u8, seq: u64) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const prev = self.map.get(key.*) orelse 0;
        if (prev > seq) return; // claim() already advanced the in-memory value
        try self.map.put(self.alloc, key.*, seq);
        const fs = std.Io.Dir.cwd();
        var tmp = try fs.createFileAtomic(self.io, self.path, .{ .replace = true, .permissions = @enumFromInt(0o600) });
        defer tmp.deinit(self.io);
        const file = tmp.file;
        var out_buf: [4096]u8 = undefined;
        var writer = file.writer(self.io, &out_buf);
        var it = self.map.iterator();
        var line_buf: [80]u8 = undefined;
        while (it.next()) |e| {
            var hex_chars: [40]u8 = undefined;
            hex.encodeBytes20(&hex_chars, e.key_ptr);
            const line = std.fmt.bufPrint(&line_buf, "{s} {d}\n", .{ hex_chars[0..], e.value_ptr.* }) catch continue;
            try writer.interface.writeAll(line);
        }
        try writer.interface.flush();
        try file.sync(self.io);
        try tmp.replace(self.io);
    }
};

// ---------------------------------------------------------------------------
// Publishing and fetching sharded profiles
// ---------------------------------------------------------------------------

/// Encodes one repositories page as `{shard: i, repositories: {...},
/// next: <hex or omitted>}`.
fn encodeShardValue(
    arena: std.mem.Allocator,
    shard_index: u32,
    next_hex: ?*const [hex_len]u8,
    page: []const bencode.KV,
    listed: bool,
) bencode.EncodeError!bencode.Value {
    const shard_key = @constCast("shard");
    const repos_key = @constCast("repositories");
    var kvs: std.ArrayList(bencode.KV) = .empty;
    try kvs.append(arena, .{ .key = shard_key, .val = .{ .int = shard_index } });
    try kvs.append(arena, .{ .key = repos_key, .val = .{ .dict = try arena.dupe(bencode.KV, page) } });
    if (listed and shard_index == 0) try kvs.append(arena, .{ .key = "listed", .val = .{ .int = 1 } });
    if (next_hex) |n| {
        try kvs.append(arena, .{ .key = @constCast("next"), .val = .{ .str = try arena.dupe(u8, n) } });
    }
    return .{ .dict = try kvs.toOwnedSlice(arena) };
}

/// Bounded shard chain: a profile holds at most this many shards.
/// Shard items cap at ~1 KB each, so with short repo names (~90 bytes
/// per two-ref entry) this is tens of thousands of repositories — the
/// M9 "thousands of repos per profile" scale. Traversal cost is one
/// sequential getItem per shard; that latency is the documented
/// scaling behavior (see the 1000-repository scale test).
pub const max_shard_pages: usize = 1024;

/// Publishes `repos` as a sharded, signed profile chain.
/// `identity` is any type exposing the shard-signing surface —
/// `shardItemKey(u32)`, `signShard(u32, seq, v)`, `shardPubBytes(u32)`:
/// `bep44.Identity` (artifact/user scope, all shards HKDF-derived) or
/// `bep44.ActorProfile` (shard 0 signed by the actor key itself, root
/// publicly derivable). Sequence numbers come from `seqs`; `seqs[i]`
/// must be ≥ 1.
pub fn publishProfile(
    node: *dht_mod.Dht,
    identity: anytype,
    allocator: std.mem.Allocator,
    repos: []const RepoEntry,
    next_seq: *const fn (key: *const [20]u8, ctx: ?*anyopaque) u64,
    seq_ctx: ?*anyopaque,
    record_seq: *const fn (key: *const [20]u8, seq: u64, ctx: ?*anyopaque) void,
) Error!PublishResult {
    return publishProfileWithVisibility(node, identity, allocator, repos, next_seq, seq_ctx, record_seq, false);
}

pub fn publishProfileWithVisibility(
    node: *dht_mod.Dht,
    identity: anytype,
    allocator: std.mem.Allocator,
    repos: []const RepoEntry,
    next_seq: *const fn (key: *const [20]u8, ctx: ?*anyopaque) u64,
    seq_ctx: ?*anyopaque,
    record_seq: *const fn (key: *const [20]u8, seq: u64, ctx: ?*anyopaque) void,
    listed: bool,
) Error!PublishResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Build per-repo bencode entries, then pack pages under the cap.
    var entries: std.ArrayList(bencode.KV) = .empty;
    for (repos) |repo| {
        var refs: std.ArrayList(bencode.KV) = .empty;
        for (repo.refs) |ref| {
            _ = @import("git_oid.zig").format(ref.sha_hex) catch return error.CorruptPeerValue;
            try refs.append(arena, .{
                .key = try arena.dupe(u8, ref.name),
                .val = .{ .str = try arena.dupe(u8, ref.sha_hex) },
            });
        }
        try entries.append(arena, .{
            .key = try arena.dupe(u8, repo.name),
            .val = .{ .dict = try refs.toOwnedSlice(arena) },
        });
    }
    if (entries.items.len == 0) return error.EmptyProfile;

    var pages: std.ArrayList([]bencode.KV) = .empty;
    var start: usize = 0;
    while (start < entries.items.len) {
        var end = start;
        while (end < entries.items.len) {
            end += 1;
            const page_val = try encodeShardValue(arena, 0, null, entries.items[start..end], listed);
            const bytes = try bencode.encode(arena, page_val, false);
            if (bytes.len > bep44.shard_value_max) {
                end -= 1;
                // One entry alone must not exceed the cap.
                if (end == start) return error.ProfileTooLarge;
                break;
            }
        }
        try pages.append(arena, entries.items[start..end]);
        start = end;
    }
    if (pages.items.len >= max_shard_pages) return error.ProfileTooLarge;

    const shard_keys_out = try allocator.alloc([20]u8, pages.items.len);
    errdefer allocator.free(shard_keys_out);
    const seqs_out = try allocator.alloc(u64, pages.items.len);
    errdefer allocator.free(seqs_out);

    for (pages.items, 0..) |page, i| {
        if (@import("dht.zig").trace_on) std.debug.print("gt: publish page {d}\n", .{i});
        var next_hex: ?[hex_len]u8 = null;
        if (i + 1 < pages.items.len) {
            const next_k: [20]u8 = identity.shardItemKey(@intCast(i + 1));
            var next_chars: [hex_len]u8 = undefined;
            hex.encodeBytes20(&next_chars, &next_k);
            next_hex = next_chars;
        }
        const value = try encodeShardValue(arena, @intCast(i), if (next_hex) |n| &n else null, page, listed);

        const shard: u32 = @intCast(i);
        const bytes = try bencode.encode(arena, value, false);
        if (bytes.len > bep44.value_max) return error.ProfileTooLarge;

        const key: [20]u8 = identity.shardItemKey(shard);
        const seq = next_seq(&key, seq_ctx);
        if (seq == 0) return error.SequenceNotAdvancing;
        const sig = try identity.signShard(shard, seq, bytes);

        // putItem self-stores the shard, so local resolution always
        // works even with zero reachable peers; accepted counts remote
        // acceptances and is best-effort.
        _ = try node.putItem(&identity.shardPubBytes(shard), seq, bytes, &sig);

        record_seq(&key, seq, seq_ctx);
        shard_keys_out[i] = key;
        seqs_out[i] = seq;
    }

    return .{ .root_key = shard_keys_out[0], .shard_keys = shard_keys_out, .seqs = seqs_out };
}

/// Fetches a sharded profile starting at the shard-0 item key,
/// verifying every shard's signature, and concatenating the
/// `repositories` maps. `max_pages` bounds the chain walk.
/// Everything returned aliases the caller's arena allocator. Items come
/// from the node's own allocator and are released with it.
pub fn fetchProfile(
    node: *dht_mod.Dht,
    allocator: std.mem.Allocator,
    root_key: *const [20]u8,
    max_pages: usize,
) ![]bencode.KV {
    return fetchProfileWithVisibility(node, allocator, root_key, max_pages, false);
}

// An unanswered UDP lookup is not evidence that the publisher removed a
// repository. Retry just the missing page without replaying the whole walk.
fn readShard(node: anytype, key: *const [20]u8, responder: ?dht_mod.Addr) !?bep44.VerifiedItem {
    for (0..3) |attempt| {
        if (attempt != 0) try node.io.sleep(.fromMilliseconds(125), .awake);
        if (try node.getItemFrom(key, responder)) |item| return item;
    }
    return null;
}

test "missing profile page retries are bounded and preserve the requested key" {
    const Fake = struct {
        io: Io = std.testing.io,
        attempts: usize = 0,
        available: bool = true,
        fn getItemFrom(self: *@This(), key: *const [20]u8, responder: ?dht_mod.Addr) !?bep44.VerifiedItem {
            try std.testing.expectEqualSlices(u8, &([_]u8{7} ** 20), key);
            try std.testing.expectEqual(@as(u16, 9999), responder.?.port);
            self.attempts += 1;
            if (!self.available or self.attempts < 3) return null;
            return .{ .pubkey = @splat(0), .sig = @splat(0), .seq = 42, .v = &.{} };
        }
    };
    var peer: Fake = .{};
    const key = [_]u8{7} ** 20;
    try std.testing.expectEqual(42, (try readShard(&peer, &key, .{ .ip = .{ 127, 0, 0, 1 }, .port = 9999 })).?.seq);
    peer = .{ .available = false };
    try std.testing.expect(try readShard(&peer, &key, .{ .ip = .{ 127, 0, 0, 1 }, .port = 9999 }) == null);
    try std.testing.expectEqual(3, peer.attempts);
}

pub fn fetchProfileWithVisibility(
    node: *dht_mod.Dht,
    allocator: std.mem.Allocator,
    root_key: *const [20]u8,
    max_pages: usize,
    require_listing: bool,
) ![]bencode.KV {
    return fetchProfileFrom(node, allocator, root_key, max_pages, require_listing, null);
}

pub fn fetchProfileFrom(
    node: *dht_mod.Dht,
    allocator: std.mem.Allocator,
    root_key: *const [20]u8,
    max_pages: usize,
    require_listing: bool,
    responder: ?dht_mod.Addr,
) ![]bencode.KV {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var merged: std.ArrayList(bencode.KV) = .empty;
    var key: [20]u8 = root_key.*;
    var page: usize = 0;
    while (page < max_pages) : (page += 1) {
        const item = (try readShard(node, &key, responder)) orelse break;
        defer bep44.freeItem(item, node.alloc);
        const parsed = bencode.decode(arena, item.v) catch break;
        const shard_val = dictGet(parsed, "shard") orelse break;
        if (shard_val != .int or shard_val.int != page) break;
        if (require_listing and page == 0) {
            const listed = dictGet(parsed, "listed") orelse return error.Unlisted;
            if (listed != .int or listed.int != 1) return error.Unlisted;
        }
        const repos = dictGet(parsed, "repositories") orelse break;
        if (repos != .dict) break;
        // Merge: earlier pages win on duplicate repo names. The decode
        // aliases item.v, which the item's free may recycle — copy at
        // merge time, never keep pointers into the borrowed buffer.
        for (repos.dict) |kv| {
            var known = false;
            for (merged.items) |have| {
                if (std.mem.eql(u8, have.key, kv.key)) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                // repository entries are two levels: name -> refs dict.
                const key_copy = try arena.dupe(u8, kv.key);
                var refs_copy: std.ArrayList(bencode.KV) = .empty;
                if (kv.val == .dict) {
                    for (kv.val.dict) |ref_kv| {
                        if (ref_kv.val != .str) return error.CorruptPeerValue;
                        try refs_copy.append(arena, .{
                            .key = try arena.dupe(u8, ref_kv.key),
                            .val = .{ .str = try arena.dupe(u8, ref_kv.val.str) },
                        });
                    }
                }
                try merged.append(arena, .{
                    .key = key_copy,
                    .val = .{ .dict = try refs_copy.toOwnedSlice(arena) },
                });
            }
        }
        const next_field = dictGet(parsed, "next") orelse break;
        if (next_field != .str or next_field.str.len != hex_len) break;
        hex.decodeCharsToBytes(key[0..20], next_field.str) catch return error.CorruptPeerValue;
    }
    return try copyMergedDeep(allocator, merged.items);
}

/// Deep-copies merged profile entries into `alloc` (values are the
/// repo-name -> {ref -> sha} dicts; two levels deep, by construction).
/// Paired with `freeMerged`.
pub fn copyMergedDeep(alloc: std.mem.Allocator, merged: []const bencode.KV) ![]bencode.KV {
    const out = try alloc.dupe(bencode.KV, merged);
    errdefer alloc.free(out);
    for (out) |*kv| {
        kv.key = try alloc.dupe(u8, kv.key);
        if (kv.val == .dict) {
            const inner = try alloc.dupe(bencode.KV, kv.val.dict);
            for (inner) |*ikv| {
                ikv.key = try alloc.dupe(u8, ikv.key);
                ikv.val = .{ .str = try alloc.dupe(u8, ikv.val.str) };
            }
            kv.val = .{ .dict = inner };
        }
    }
    return out;
}

pub fn freeMerged(alloc: std.mem.Allocator, merged: []bencode.KV) void {
    for (merged) |kv| {
        alloc.free(kv.key);
        if (kv.val == .dict) {
            for (kv.val.dict) |ikv| {
                alloc.free(ikv.key);
                alloc.free(ikv.val.str);
            }
            alloc.free(kv.val.dict);
        }
    }
    alloc.free(merged);
}

fn dictGet(v: bencode.Value, key: []const u8) ?bencode.Value {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key)) return kv.val;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

const Helper = struct {
    store: *SeqStore,

    fn nextSeq(key: *const [20]u8, ctx: ?*anyopaque) u64 {
        const self: *SeqStore = @ptrCast(@alignCast(ctx.?));
        return self.nextSeq(key);
    }

    fn record(key: *const [20]u8, seq: u64, ctx: ?*anyopaque) void {
        const self: *SeqStore = @ptrCast(@alignCast(ctx.?));
        self.record(key, seq) catch {};
    }
};

fn cleanup(path: [*:0]const u8) void {
    std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
}

test "two nodes: sharded profile publish, fetch, and seq persistence" {
    const io = testing.io;
    const alloc = testing.allocator;
    const net = std.Io.net;

    var node_a = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_a.deinit();
    var node_b = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    const b_addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    try testing.expectEqual(@as(usize, 1), try node_a.bootstrap(&[_]dht_mod.Addr{b_addr}));

    // A profile that cannot fit in one 1000-byte item: 60 repos.
    var repos: [60]RepoEntry = undefined;
    var name_bufs: [60][12]u8 = undefined;
    var refs_bufs: [60][2]RefEntry = undefined;
    var sha_bufs: [60][2][40]u8 = undefined;
    for (0..60) |i| {
        name_bufs[i] = undefined;
        const name = try std.fmt.bufPrint(&name_bufs[i], "repo-{d:0>3}", .{i});
        sha_bufs[i][0] = [_]u8{'0'} ** 40;
        sha_bufs[i][1] = [_]u8{'1'} ** 40;
        refs_bufs[i] = [_]RefEntry{
            .{ .name = "heads/master", .sha_hex = &sha_bufs[i][0] },
            .{ .name = "refs/tags/v1", .sha_hex = &sha_bufs[i][1] },
        };
        repos[i] = .{ .name = name, .refs = &refs_bufs[i] };
    }

    const identity = bep44.Identity{ .master_seed = [_]u8{42} ** 32 };
    var store = SeqStore.init(alloc, io, "tmp-m4-seqs.txt");
    defer store.map.deinit(alloc);

    const result = try publishProfile(
        &node_a,
        &identity,
        alloc,
        &repos,
        &Helper.nextSeq,
        @ptrCast(&store),
        &Helper.record,
    );
    defer {
        alloc.free(result.shard_keys);
        alloc.free(result.seqs);
    }
    try testing.expect(result.seqs.len > 1); // genuinely sharded

    // Reproduce the state after a lost reply removed the publisher from
    // the reader's routing table. The walk's responder can still serve it.
    var cold = try dht_mod.Dht.init(alloc, io, .{ .ip4 = net.Ip4Address.loopback(0) }, .{ .read_only = true });
    defer cold.deinit();
    try cold.start();
    try testing.expectEqual(@as(usize, 0), cold.tableSize());
    const recovered = try fetchProfileFrom(&cold, alloc, &result.root_key, max_shard_pages, false, node_a.self_addr);
    defer freeMerged(alloc, recovered);
    try testing.expectEqual(repos.len, recovered.len);

    // A hint alone cannot turn a link-only publisher into a listing.
    try testing.expectError(error.Unlisted, fetchProfileWithVisibility(&node_b, alloc, &result.root_key, 1, true));

    // The fetcher resolves the chain and sees all repos in order.
    const merged = try fetchProfile(&node_b, alloc, &result.root_key, max_shard_pages);
    defer freeMerged(alloc, merged);
    try testing.expectEqual(@as(usize, 60), merged.len);

    // Sequence persistence: a fresh store reading the same file must
    // hand out strictly greater sequences (BEP 44 monotonicity across
    // restarts).
    var store2 = SeqStore.init(alloc, io, "tmp-m4-seqs.txt");
    defer store2.map.deinit(alloc);
    try store2.load();
    try testing.expect(store2.nextSeq(&result.root_key) >= result.seqs[0] + 1);

    const fs = std.Io.Dir.cwd();
    fs.deleteTree(io, "tmp-m4-seqs.txt") catch {};
}

// The M9 profile-scaling acceptance: a thousand-repository profile
// publishes, fetches shard-complete, and resolves every entry through
// the two-node loopback swarm. This is the shard-traversal shape real
// operators grow into: one sequential get per shard, bounded by
// max_shard_pages.
test "two nodes: 1000-repository profile publishes and fetches completely" {
    const io = testing.io;
    const alloc = testing.allocator;
    const net = std.Io.net;

    var node_a = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_a.deinit();
    var node_b = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    const b_addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    try testing.expectEqual(@as(usize, 1), try node_a.bootstrap(&[_]dht_mod.Addr{b_addr}));

    const n_repos = 1000;
    var repos = try alloc.alloc(RepoEntry, n_repos);
    defer alloc.free(repos);
    var names = try alloc.alloc([32]u8, n_repos);
    defer alloc.free(names);
    var refs = try alloc.alloc([1]RefEntry, n_repos);
    defer alloc.free(refs);
    var shas = try alloc.alloc([1][40]u8, n_repos);
    defer alloc.free(shas);
    for (0..n_repos) |i| {
        names[i] = undefined;
        const name = try std.fmt.bufPrint(&names[i], "repo-{d:0>4}", .{i});
        shas[i][0] = [_]u8{'0'} ** 40;
        refs[i] = [_]RefEntry{.{ .name = "heads/master", .sha_hex = &shas[i][0] }};
        repos[i] = .{ .name = name, .refs = &refs[i] };
    }

    const identity = bep44.Identity{ .master_seed = [_]u8{7} ** 32 };
    var store = SeqStore.init(alloc, io, "tmp-scale-seqs.txt");
    defer store.map.deinit(alloc);

    const result = try publishProfile(
        &node_a,
        &identity,
        alloc,
        repos,
        &Helper.nextSeq,
        @ptrCast(&store),
        &Helper.record,
    );
    defer {
        alloc.free(result.shard_keys);
        alloc.free(result.seqs);
    }
    // Genuinely sharded: a thousand short-named repos cannot fit one
    // 1 KB item, and the chain stays far under max_shard_pages.
    try testing.expect(result.seqs.len > 10);
    try testing.expect(result.seqs.len * 20 <= max_shard_pages * 40);

    // The fetcher walks the whole chain and sees every repository.
    const merged = try fetchProfile(&node_b, alloc, &result.root_key, max_shard_pages);
    defer freeMerged(alloc, merged);
    try testing.expectEqual(@as(usize, n_repos), merged.len);
    // Spot-check the ends and one from the middle: names + sha intact.
    try testing.expectEqualStrings("repo-0000", merged[0].key);
    try testing.expectEqualStrings("repo-0500", merged[500].key);
    try testing.expectEqualStrings("repo-0999", merged[999].key);
    for (merged) |kv| {
        try testing.expect(kv.val == .dict);
        try testing.expectEqual(@as(usize, 1), kv.val.dict.len);
        try testing.expect(kv.val.dict[0].val == .str);
        try testing.expectEqual(@as(usize, 40), kv.val.dict[0].val.str.len);
    }

    const fs = std.Io.Dir.cwd();
    fs.deleteTree(io, "tmp-scale-seqs.txt") catch {};
}

// T1 actor-keyed discovery acceptance: an actor's device publishes the
// same repos under the actor identity too; a consumer holding only the
// actor's PUBLIC key computes the root on their own (sha1 of pubkey)
// and resolves the whole chain cross-node — with an independently
// resolvable user-key profile as well, and no namespace mixing between
// the two identities even under one seed.
test "two nodes: actor-keyed profile resolves from the public key alone" {
    const io = testing.io;
    const alloc = testing.allocator;
    const net = std.Io.net;

    var node_a = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_a.deinit();
    var node_b = try dht_mod.Dht.init(
        alloc,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .rpc_timeout_ms = 500, .recv_drain_ms = 100, .rpc_poll_ms = 4 },
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    const b_addr = dht_mod.Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    try testing.expectEqual(@as(usize, 1), try node_a.bootstrap(&[_]dht_mod.Addr{b_addr}));

    // Enough repos to force shard >= 1 into the actor chain.
    var repos: [60]RepoEntry = undefined;
    var name_bufs: [60][12]u8 = undefined;
    var refs_bufs: [60][2]RefEntry = undefined;
    var sha_bufs: [60][2][64]u8 = undefined;
    for (0..60) |i| {
        name_bufs[i] = undefined;
        const name = try std.fmt.bufPrint(&name_bufs[i], "repo-{d:0>3}", .{i});
        sha_bufs[i][0] = [_]u8{'2'} ** 64;
        sha_bufs[i][1] = [_]u8{'3'} ** 64;
        refs_bufs[i] = [_]RefEntry{
            .{ .name = "refs/heads/main", .sha_hex = &sha_bufs[i][0] },
            .{ .name = "refs/hn/actors/x", .sha_hex = &sha_bufs[i][1] },
        };
        repos[i] = .{ .name = name, .refs = &refs_bufs[i] };
    }

    const actor_seed = [_]u8{9} ** 32;
    const actor = bep44.ActorProfile{ .actor_seed = actor_seed };
    const artifacts = bep44.Identity{ .master_seed = actor_seed };
    var store = SeqStore.init(alloc, io, "tmp-t1-seqs.txt");
    defer store.map.deinit(alloc);

    const actor_res = try publishProfile(
        &node_a,
        &actor,
        alloc,
        &repos,
        &Helper.nextSeq,
        @ptrCast(&store),
        &Helper.record,
    );
    defer {
        alloc.free(actor_res.shard_keys);
        alloc.free(actor_res.seqs);
    }
    const user_res = try publishProfile(
        &node_a,
        &artifacts,
        alloc,
        &repos,
        &Helper.nextSeq,
        @ptrCast(&store),
        &Helper.record,
    );
    defer {
        alloc.free(user_res.shard_keys);
        alloc.free(user_res.seqs);
    }

    // Genuinely sharded actor chain, rooted at sha1(actor pubkey) —
    // the root a consumer derives WITHOUT any secret material.
    try testing.expect(actor_res.seqs.len > 1);
    const derived_root = bep44.actorRootItemKey(&actor.shardPubBytes(0));
    try testing.expectEqualSlices(u8, &actor_res.root_key, &derived_root);

    // Cross-node: the whole actor chain walks and completes from the
    // publicly derived root.
    const merged_actor = try fetchProfile(&node_b, alloc, &derived_root, max_shard_pages);
    defer freeMerged(alloc, merged_actor);
    try testing.expectEqual(@as(usize, 60), merged_actor.len);

    // The user-key profile mirrors the same content under its own root;
    // the two identities share no shard items even under one seed.
    const merged_user = try fetchProfile(&node_b, alloc, &user_res.root_key, max_shard_pages);
    defer freeMerged(alloc, merged_user);
    try testing.expectEqual(@as(usize, 60), merged_user.len);
    try testing.expect(!std.mem.eql(u8, &user_res.root_key, &actor_res.root_key));

    const fs = std.Io.Dir.cwd();
    fs.deleteTree(io, "tmp-t1-seqs.txt") catch {};
}
