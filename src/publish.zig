//! Publications — the write path (T2), per docs/PUSH-PATH.md. A
//! publication is a signed descriptor ("apply these ref updates to
//! <repo>") plus a packfile. A seeder adopts one only under its local
//! policy: allowlisted ed25519 pusher keys, an export-marker gate, and
//! full git-level gates (objects resolve, updates are fast-forward,
//! refs land in one atomic compare-and-swap transaction). The default
//! shipped posture is refusal — with no allowlist, nothing adopts.
//!
//! Wire contract (wire.zig): `{push: {v, seq, key, sig}}` — signature
//! over `3:seqi<seq>e1:v<n>:<v>` of the canonical value bytes, the
//! same envelope contract every ed25519 item in this codebase uses,
//! but carried inline: a publication is a peer message, not a DHT
//! item, so the 1,000-byte BEP 44 value cap does not bind it and the
//! descriptor budget here is its own limit. The pack then travels
//! chunked with a sha1/size terminator, reversing the v0.x direct
//! stream. One push per connection.

const std = @import("std");
const Io = std.Io;
const oid = @import("git_oid.zig");
const wire = @import("wire.zig");
const bencode = @import("bencode.zig");
const hex = @import("hex.zig");
const bep44 = @import("bep44.zig");
const packdriver = @import("packdriver.zig");

const Ed25519 = std.crypto.sign.Ed25519;

pub const proto_name = "hubnot-publication";
pub const version = 1;
/// Update entries per publication; descriptor and envelope share one
/// budget; the value inside the envelope is the signed part.
pub const max_updates: usize = 64;
pub const descriptor_max: usize = 4 * 1024;

pub const sig_scratch_len = descriptor_max + 64;

pub const Error = error{ OutOfMemory, BadDescriptor, BadSignature } || wire.ConnError;

pub const Update = struct {
    /// Arena-owned refname (must satisfy `refnameAllowed`).
    refname: []const u8,
    /// Full Git object ID pointing at a commit.
    sha_hex: []const u8,
};

pub const Descriptor = struct {
    pusher_key: [32]u8,
    seq: u64,
    /// Arena-owned.
    repo: []const u8,
    updates: []Update,
};

/// Seeder policy. An empty key list refuses everything; the byte
/// budget defaults to the peer wire's transfer cap.
pub const Policy = struct {
    keys: []const [32]u8 = &.{},
    max_pack_bytes: usize = (wire.Config{}).max_pack_bytes,
};

/// Gate-1 refusal reasons. Static literals: the transport resets its
/// per-connection arena between frames, so dynamic reasons are built
/// by the session into buffers it owns.
pub const reasons = struct {
    pub const disabled = "push disabled";
    pub const not_allowed = "pusher not allowed";
    pub const unknown_repo = "unknown repo";
    pub const bad_descriptor = "bad descriptor";
    pub const bad_signature = "bad signature";
    pub const bad_pack = "bad pack stream";
    pub const index_pack_failed = "index-pack failed";
    pub const missing_object = "missing object";
    pub const non_fast_forward = "non-fast-forward";
    pub const ref_update_failed = "ref update failed";
};

// ---------------------------------------------------------------------------
// Descriptor codec
// ---------------------------------------------------------------------------

/// Canonical value bytes — everything the signature covers.
pub fn encodeValue(
    arena: std.mem.Allocator,
    repo: []const u8,
    seq: u64,
    updates: []const Update,
) bencode.EncodeError![]const u8 {
    var kvs: std.ArrayList(bencode.KV) = .empty;
    try kvs.append(arena, .{ .key = "proto", .val = .{ .str = proto_name } });
    try kvs.append(arena, .{ .key = "ver", .val = .{ .int = version } });
    try kvs.append(arena, .{ .key = "repo", .val = .{ .str = try arena.dupe(u8, repo) } });
    try kvs.append(arena, .{ .key = "seq", .val = .{ .int = @intCast(seq) } });
    var update_kvs: std.ArrayList(bencode.KV) = .empty;
    for (updates) |*u| {
        try update_kvs.append(arena, .{
            .key = try arena.dupe(u8, u.refname),
            .val = .{ .str = try arena.dupe(u8, u.sha_hex) },
        });
    }
    try kvs.append(arena, .{ .key = "updates", .val = .{ .dict = try update_kvs.toOwnedSlice(arena) } });
    return bencode.encode(arena, .{ .dict = try kvs.toOwnedSlice(arena) }, false);
}

pub const Signed = struct {
    pusher_key: [32]u8,
    seq: u64,
    /// Arena-owned wire item: the `{v, seq, key, sig}` dict.
    item: []const u8,
};

/// Signs the descriptor with an ed25519 keypair generated
/// deterministically from a raw 32-byte seed — the Hubnot actor
/// shape. The sequence is the sender's monotonic counter; receivers
/// use it only as policy input, because anti-rollback on a seeder is
/// delivered by the compare-and-swap ref gate, not by a DHT slot.
pub fn signDescriptor(
    arena: std.mem.Allocator,
    pusher_seed: *const [32]u8,
    seq: u64,
    value: []const u8,
    scratch: []u8,
) Error!Signed {
    if (value.len > descriptor_max) return error.BadDescriptor;
    if (scratch.len < value.len + 64) return error.BadDescriptor;
    const kp = Ed25519.KeyPair.generateDeterministic(pusher_seed.*) catch return error.BadDescriptor;
    const msg = bep44.seqValueBytes(scratch, seq, value);
    const sig = kp.sign(msg, null) catch return error.BadSignature;
    const sig_bytes = sig.toBytes();
    const item: bencode.Value = .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "v", .val = .{ .str = try arena.dupe(u8, value) } },
        .{ .key = "seq", .val = .{ .int = @intCast(seq) } },
        .{ .key = "key", .val = .{ .str = try arena.dupe(u8, &kp.public_key.toBytes()) } },
        .{ .key = "sig", .val = .{ .str = try arena.dupe(u8, &sig_bytes) } },
    }) };
    return .{
        .pusher_key = kp.public_key.toBytes(),
        .seq = seq,
        .item = try bencode.encode(arena, item, false),
    };
}

fn strOf(v: bencode.Value, key: []const u8) ?[]const u8 {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key) and kv.val == .str) return kv.val.str;
    }
    return null;
}

fn intOf(v: bencode.Value, key: []const u8) ?i64 {
    if (v != .dict) return null;
    for (v.dict) |kv| {
        if (std.mem.eql(u8, kv.key, key) and kv.val == .int) return kv.val.int;
    }
    return null;
}

/// Refname sanity: the same shape rules Hubnot's own push validator
/// applies to native facts, plus the namespace allowlist. The
/// publication-snapshot namespace is scaffolding, never a target.
fn refnameAllowed(name: []const u8) bool {
    if (name.len == 0 or name.len > 256) return false;
    const allowed = [_][]const u8{ "refs/heads/", "refs/tags/", "refs/hn/" };
    var fits = false;
    for (allowed) |p| {
        if (std.mem.startsWith(u8, name, p)) fits = true;
    }
    if (!fits) return false;
    if (std.mem.startsWith(u8, name, "refs/hn/publication-snapshots/")) return false;
    var it = std.mem.splitScalar(u8, name["refs/".len..], '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        if (std.mem.startsWith(u8, seg, ".")) return false;
        if (std.mem.endsWith(u8, seg, ".lock")) return false;
    }
    if (std.mem.endsWith(u8, name, "/") or std.mem.endsWith(u8, name, ".")) return false;
    for (name) |c| {
        if (c <= 0x20 or c >= 0x7f) return false; // no controls, spaces, DEL
        switch (c) {
            ':', '?', '*', '[', '\\', '~', '^' => return false,
            else => {},
        }
    }
    if (std.mem.indexOf(u8, name, "..") != null) return false;
    if (std.mem.indexOf(u8, name, "//") != null) return false;
    if (std.mem.indexOf(u8, name, "{") != null) return false;
    return true;
}

/// The public repo-name validation: one shared shape for every place
/// a repository is named (push descriptors, capability URLs). A name
/// must be 1..128 characters of `[A-Za-z0-9._-]`, not starting with a
/// dot.
pub fn repoNameAllowed(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (name[0] == '.') return false;
    for (name) |c| {
        switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '.', '_', '-' => {},
            else => return false,
        }
    }
    return true;
}

const testing = std.testing;

/// Parses and authenticates a push item: signature first, then shape.
/// Everything returned aliases `arena`, which must outlive the
/// consumer's use of the descriptor. This is the pure protocol half
/// of gate 1 — policy (key allowlist, repo existence) layers on top
/// of the `Descriptor` this returns.
pub fn verifyItem(arena: std.mem.Allocator, item_bytes: []const u8) Error!Descriptor {
    if (item_bytes.len == 0 or item_bytes.len > descriptor_max) return error.BadDescriptor;
    const item = bencode.decode(arena, item_bytes) catch return error.BadDescriptor;

    const v_bytes = strOf(item, "v") orelse return error.BadDescriptor;
    const seq = intOf(item, "seq") orelse return error.BadDescriptor;
    if (seq < 1) return error.BadDescriptor;
    const key_bytes = strOf(item, "key") orelse return error.BadDescriptor;
    if (key_bytes.len != 32) return error.BadDescriptor;
    const sig_bytes = strOf(item, "sig") orelse return error.BadDescriptor;
    if (sig_bytes.len != 64) return error.BadDescriptor;

    var scratch: [sig_scratch_len]u8 = undefined;
    const pk = Ed25519.PublicKey.fromBytes(key_bytes[0..32].*) catch return error.BadSignature;
    const sig = Ed25519.Signature.fromBytes(sig_bytes[0..64].*);
    const msg = bep44.seqValueBytes(&scratch, @intCast(seq), v_bytes);
    Ed25519.Signature.verify(sig, msg, pk) catch return error.BadSignature;

    const value = bencode.decode(arena, v_bytes) catch return error.BadDescriptor;
    const proto = strOf(value, "proto") orelse return error.BadDescriptor;
    if (!std.mem.eql(u8, proto, proto_name)) return error.BadDescriptor;
    const ver = intOf(value, "ver") orelse return error.BadDescriptor;
    if (ver != version) return error.BadDescriptor;
    const repo = strOf(value, "repo") orelse return error.BadDescriptor;
    if (!repoNameAllowed(repo)) return error.BadDescriptor;
    var updates_dict: ?bencode.Value = null;
    if (value == .dict) {
        for (value.dict) |kv| {
            if (std.mem.eql(u8, kv.key, "updates")) updates_dict = kv.val;
        }
    }
    const ud = updates_dict orelse return error.BadDescriptor;
    if (ud != .dict or ud.dict.len == 0 or ud.dict.len > max_updates) return error.BadDescriptor;

    const updates = try arena.alloc(Update, ud.dict.len);
    for (ud.dict, 0..) |kv, i| {
        if (kv.val != .str) return error.BadDescriptor;
        _ = oid.format(kv.val.str) catch return error.BadDescriptor;
        for (kv.val.str) |byte| if (std.ascii.isUpper(byte)) return error.BadDescriptor;
        const sha = try arena.dupe(u8, kv.val.str);
        const refname = try arena.dupe(u8, kv.key);
        if (!refnameAllowed(refname)) return error.BadDescriptor;
        updates[i] = .{ .refname = refname, .sha_hex = sha };
    }
    return .{
        .pusher_key = key_bytes[0..32].*,
        .seq = @intCast(seq),
        .repo = try arena.dupe(u8, repo),
        .updates = updates,
    };
}

// ---------------------------------------------------------------------------
// Seeder: gate 1 + the adopted-session state machine
// ---------------------------------------------------------------------------

/// Resolves a repo name to a local, export-marked directory.
pub const RepoResolver = struct {
    ctx: *anyopaque,
    /// Writes the directory into `buf`; returns the used slice or null.
    dirFor: *const fn (ctx: *anyopaque, repo: []const u8, buf: []u8) ?[]const u8,
};

pub const Seeder = struct {
    alloc: std.mem.Allocator,
    io: Io,
    policy: Policy,
    resolver: RepoResolver,
    /// Post-adopt hook (announcements, profile republish). Called on
    /// the serve thread that finished the push.
    on_adopted: ?*const fn (seeder: *Seeder, updates: []const Update) void = null,

    /// `wire.PackSource.onPush` adapter.
    pub fn onPushHook(
        ctx: *anyopaque,
        descriptor: []const u8,
        session: *wire.PushSession,
    ) wire.PushDecision {
        const self: *Seeder = @ptrCast(@alignCast(ctx));
        return self.gate1(descriptor, session);
    }

    /// Gate 1 (docs/PUSH-PATH.md): descriptor + policy + repo. On
    /// proceed, `session` carries the reverse-pack sink; its `finish`
    /// runs the object/ref gates and adopts. Every refusal path
    /// leaves nothing allocated.
    pub fn gate1(
        self: *Seeder,
        descriptor: []const u8,
        session: *wire.PushSession,
    ) wire.PushDecision {
        if (self.policy.keys.len == 0) {
            session.reason = reasons.disabled;
            return .refuse;
        }
        const arena_box = self.alloc.create(std.heap.ArenaAllocator) catch {
            session.reason = reasons.bad_descriptor;
            return .refuse;
        };
        arena_box.* = std.heap.ArenaAllocator.init(self.alloc);
        const arena = arena_box.allocator();
        const desc = verifyItem(arena, descriptor) catch |e| {
            arena_box.deinit();
            self.alloc.destroy(arena_box);
            session.reason = switch (e) {
                error.BadSignature => reasons.bad_signature,
                else => reasons.bad_descriptor,
            };
            return .refuse;
        };

        var allowed = false;
        for (self.policy.keys) |*k| {
            if (std.mem.eql(u8, k, &desc.pusher_key)) allowed = true;
        }
        if (!allowed) {
            arena_box.deinit();
            self.alloc.destroy(arena_box);
            session.reason = reasons.not_allowed;
            return .refuse;
        }

        var dir_buf: [512]u8 = undefined;
        const dir = self.resolver.dirFor(self.resolver.ctx, desc.repo, &dir_buf) orelse {
            arena_box.deinit();
            self.alloc.destroy(arena_box);
            session.reason = reasons.unknown_repo;
            return .refuse;
        };

        const algorithm = packdriver.objectFormat(self.alloc, self.io, dir) catch {
            arena_box.deinit();
            self.alloc.destroy(arena_box);
            session.reason = reasons.unknown_repo;
            return .refuse;
        };
        for (desc.updates) |update| {
            if (update.sha_hex.len != algorithm.width()) {
                arena_box.deinit();
                self.alloc.destroy(arena_box);
                session.reason = "repository object format mismatch";
                return .refuse;
            }
        }

        const state = self.alloc.create(State) catch {
            arena_box.deinit();
            self.alloc.destroy(arena_box);
            session.reason = reasons.bad_descriptor;
            return .refuse;
        };
        state.* = .{
            .seeder = self,
            .arena_box = arena_box,
            .updates = desc.updates,
        };
        state.dir = arena.dupe(u8, dir) catch {
            self.destroyState(state);
            session.reason = reasons.bad_descriptor;
            return .refuse;
        };

        // git index-pack --stdin: objects land only on a clean end of
        // stream; a refused push never writes a byte into the repo.
        state.spawnIndexer(self.io) catch {
            self.destroyState(state);
            session.reason = reasons.index_pack_failed;
            return .refuse;
        };

        session.* = .{
            .ctx = state,
            .max_bytes = self.policy.max_pack_bytes,
            .reason = "",
            .sink = .{ .ctx = state, .bytes = State.sinkBytes },
            .finish = State.finishFn,
            .deinit = State.deinitFn,
        };
        return .proceed;
    }

    /// The catch side of the dir dupe never allocates; it frees and
    /// folds into a refusal. Returns the empty dir sentinel.
    fn return_gate1_oom(self: *Seeder, state: *State) ?[]u8 {
        state.arena_box.deinit();
        self.alloc.destroy(state.arena_box);
        self.alloc.destroy(state);
        return null;
    }

    fn destroyState(self: *Seeder, state: *State) void {
        state.arena_box.deinit();
        self.alloc.destroy(state.arena_box);
        self.alloc.destroy(state);
    }
};

/// The per-publication seeder state. Heap-owned so every pointer stays
/// valid for the whole dialogue; freed by `deinitFn` after the
/// transport has copied the final reason into its envelope.
const State = struct {
    seeder: *Seeder,
    arena_box: *std.heap.ArenaAllocator,
    /// Arena-owned directory for the target repo.
    dir: []const u8 = "",
    /// Arena-owned descriptor updates.
    updates: []Update = &.{},
    /// Arena-owned argv; must outlive the child process (git's own
    /// spawning convention in this codebase).
    argv: []const []const u8 = &.{},
    child: packdriver.IndexPackStdin = undefined,
    /// The buffered writer over the indexer's stdin. Lives by pointer
    /// (the vtable resolves through `@fieldParentPtr`), never copied.
    file_writer: Io.File.Writer = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    /// Bytes forwarded to the indexer.
    fed: usize = 0,
    /// Set once finish() has flushed and reaped the indexer.
    child_done: bool = false,
    /// Verdict reasons live here so they outlive `finish`'s return
    /// until the transport copies them into its envelope.
    reason_buf: [96]u8 = undefined,
    reason_len: usize = 0,
    indexer_started: bool = false,

    fn spawnIndexer(s: *State, io: Io) !void {
        const arena = s.arena_box.allocator();
        var argv: [][]const u8 = try arena.alloc([]const u8, 5);
        argv[0] = "git";
        argv[1] = "-C";
        argv[2] = try arena.dupe(u8, s.dir);
        argv[3] = "index-pack";
        argv[4] = "--stdin";
        s.child = try packdriver.indexPackStdinStart(io, argv);
        s.argv = argv;
        s.indexer_started = true;
        const stdin = s.child.child.stdin orelse {
            s.child.abandon(io); // reap despite the missing pipe
            s.indexer_started = false;
            return error.Io;
        };
        s.file_writer = stdin.writer(io, &s.wbuf);
    }

    fn sinkBytes(ctx: *anyopaque, data: []const u8) error{SinkFailed}!void {
        const s: *State = @ptrCast(@alignCast(ctx));
        s.file_writer.interface.writeAll(data) catch return error.SinkFailed;
        s.fed += data.len;
    }

    fn finishFn(ctx: *anyopaque, terminator_ok: bool, size: usize) []const u8 {
        const s: *State = @ptrCast(@alignCast(ctx));
        const self = s.seeder;
        // The transport corroborates `size` against the terminator;
        // disagreement is a failed stream either way.
        if (!terminator_ok or s.fed != size) {
            s.abandonIndexer();
            s.setReason(reasons.bad_pack);
            return s.reason();
        }
        // Close the stream: git indexes the pack only on clean end.
        s.file_writer.interface.flush() catch {
            s.abandonIndexer();
            s.setReason(reasons.index_pack_failed);
            return s.reason();
        };
        s.child.finish(self.io, &s.file_writer.interface) catch {
            s.abandonIndexer();
            s.setReason(reasons.index_pack_failed);
            return s.reason();
        };
        s.child_done = true;

        // Gate 3: every updated sha must resolve as a commit.
        for (s.updates) |*u| {
            var rev_buf: [80]u8 = undefined;
            const rev = std.fmt.bufPrint(&rev_buf, "{s}^{{commit}}", .{u.sha_hex}) catch {
                s.setReason(reasons.missing_object);
                return s.reason();
            };
            if (!gitOk(self.io, self.alloc, &.{ "git", "-C", s.dir, "rev-parse", "--verify", rev })) {
                s.setReason(reasons.missing_object);
                return s.reason();
            }
        }

        // Gate 4: exact compare-and-swap on every ref, in ONE
        // update-ref transaction. Old values are read here — after the
        // pack landed — so a racing writer between the read and the
        // transaction fails its CAS instead of clobbering.
        const arena = s.arena_box.allocator();
        var script = std.ArrayList(u8).empty;
        for (s.updates) |*u| {
            const old = revParseRef(self.alloc, self.io, s.dir, u.refname);
            if (old) |o| {
                // Fast-forward only, by design: a divergent history is
                // a refusal, never an override.
                if (!gitOk(self.io, self.alloc, &.{ "git", "-C", s.dir, "merge-base", "--is-ancestor", o.text(), u.sha_hex })) {
                    const line = std.fmt.bufPrint(&s.reason_buf, "non-fast-forward: {s}", .{u.refname}) catch reasons.non_fast_forward;
                    s.reason_len = @min(line.len, s.reason_buf.len);
                    return s.reason();
                }
                const line = std.fmt.allocPrint(arena, "update {s} {s} {s}\n", .{ u.refname, u.sha_hex, o.text() }) catch {
                    s.setReason(reasons.ref_update_failed);
                    return s.reason();
                };
                script.appendSlice(arena, line) catch {
                    s.setReason(reasons.ref_update_failed);
                    return s.reason();
                };
            } else {
                const line = std.fmt.allocPrint(arena, "create {s} {s}\n", .{ u.refname, u.sha_hex }) catch {
                    s.setReason(reasons.ref_update_failed);
                    return s.reason();
                };
                script.appendSlice(arena, line) catch {
                    s.setReason(reasons.ref_update_failed);
                    return s.reason();
                };
            }
        }
        script.appendSlice(arena, "prepare\ncommit\n") catch {
            s.setReason(reasons.ref_update_failed);
            return s.reason();
        };
        if (!runUpdateRefScript(self.io, self.alloc, s.dir, script.items)) {
            s.setReason(reasons.ref_update_failed);
            return s.reason();
        }

        if (self.on_adopted) |hook| hook(self, s.updates);
        return "";
    }

    fn abandonIndexer(s: *State) void {
        if (s.child_done) return;
        if (s.indexer_started) s.child.abandon(s.seeder.io);
    }

    fn deinitFn(ctx: *anyopaque) void {
        const s: *State = @ptrCast(@alignCast(ctx));
        s.abandonIndexer();
        s.seeder.destroyState(s);
    }

    fn setReason(s: *State, static_reason: []const u8) void {
        const n = @min(static_reason.len, s.reason_buf.len);
        @memcpy(s.reason_buf[0..n], static_reason[0..n]);
        s.reason_len = n;
    }

    fn reason(s: *State) []const u8 {
        return s.reason_buf[0..s.reason_len];
    }
};

/// Runs a git command; true when it exits 0. stdout/stderr drained.
fn gitOk(io: Io, alloc: std.mem.Allocator, argv: []const []const u8) bool {
    const res = std.process.run(alloc, io, .{ .argv = argv }) catch return false;
    alloc.free(res.stdout);
    alloc.free(res.stderr);
    return res.term == .exited and res.term.exited == 0;
}

/// `git rev-parse --verify <ref>`; null when the ref is absent.
fn revParseRef(alloc: std.mem.Allocator, io: Io, dir: []const u8, refname: []const u8) ?oid.Id {
    const res = std.process.run(alloc, io, .{
        .argv = &.{ "git", "-C", dir, "rev-parse", "--verify", "--quiet", refname },
    }) catch return null;
    defer alloc.free(res.stdout);
    defer alloc.free(res.stderr);
    if (res.term != .exited or res.term.exited != 0) return null;
    return oid.Id.parse(std.mem.trimEnd(u8, res.stdout, "\r\n")) catch null;
}

/// Feeds `script` into `git -C <dir> update-ref --stdin`; true on
/// exit 0. The git-side transaction (prepare/commit) carries the
/// atomicity; the child never outlives this call.
fn runUpdateRefScript(io: Io, alloc: std.mem.Allocator, dir: []const u8, script: []const u8) bool {
    const argv = alloc.alloc([]const u8, 5) catch return false;
    defer alloc.free(argv);
    const dir_copy = alloc.dupe(u8, dir) catch return false;
    defer alloc.free(dir_copy);
    argv[0] = "git";
    argv[1] = "-C";
    argv[2] = dir_copy;
    argv[3] = "update-ref";
    argv[4] = "--stdin";
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return false;
    var wrote = false;
    {
        var wbuf: [256]u8 = undefined;
        var w = child.stdin.?.writer(io, &wbuf);
        w.interface.writeAll(script) catch {
            child.stdin.?.close(io);
            child.stdin = null;
            _ = child.wait(io) catch {};
            return false;
        };
        w.interface.flush() catch {
            child.stdin.?.close(io);
            child.stdin = null;
            _ = child.wait(io) catch {};
            return false;
        };
        child.stdin.?.close(io);
        child.stdin = null;
        wrote = true;
    }
    const term = child.wait(io) catch return false;
    return wrote and term == .exited and term.exited == 0;
}

// ---------------------------------------------------------------------------
// Pusher (client role)
// ---------------------------------------------------------------------------

pub const PushOutcome = union(enum) {
    /// Gate-1 refusal (policy); arena-owned reason.
    refused: []const u8,
    /// The pack streamed but the seeder's gates declined; arena-owned.
    rejected: []const u8,
    adopted: void,
};

/// The pusher role: send the signed item, wait for the ack, stream the
/// pack with its verifying terminator, and report the verdict. The
/// arena is bumped wholesale at chunk boundaries (it is the caller's
/// arena: chunks are dead once handed to the wire, and nothing inside
/// it is referenced across a reset).
pub fn requestPush(
    conn: *wire.Conn,
    arena: *std.heap.ArenaAllocator,
    item: []const u8,
    pack: []const u8,
) Error!PushOutcome {
    const cfg = conn.cfg;
    const ar = arena.allocator();

    try conn.sendGittorrent(ar, try wire.pushEnvelope(ar, item));

    // Ack: gate-1 verdict, fast by design (no pack build involved).
    while (true) {
        const frame = try conn.readFrame(ar, cfg.msg_timeout_ms);
        const f = frame orelse continue;
        if (f.msg_id != wire.ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != conn.our_gittorrent_id) continue;
        const dict = bencode.decode(ar, f.payload[1..]) catch return error.Io;
        const env = dictGet(dict, "gittorrent") orelse return error.Io;
        const ack = dictGet(env, "pushAck") orelse continue;
        if (ack != .dict) return error.Io;
        const ok_val = intOf(ack, "ok") orelse return error.Io;
        if (ok_val == 0) {
            const refused_why = strOf(ack, "why") orelse "refused";
            return .{ .refused = try ar.dupe(u8, refused_why) };
        }
        break;
    }

    // Stream the pack (chunks of the configured size), then terminate.
    var digest: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(pack, &digest, .{});
    var sha_hex: [wire.hex_len]u8 = undefined;
    wire.hexEncode(&sha_hex, &digest);
    var off: usize = 0;
    while (off < pack.len) {
        const chunk_len = @min(cfg.pack_chunk_len, pack.len - off);
        try conn.sendGittorrent(ar, try wire.packChunkPayload(ar, pack[off .. off + chunk_len]));
        off += chunk_len;
        _ = arena.reset(.retain_capacity);
    }
    try conn.sendGittorrent(ar, try wire.packEndPayload(ar, .{
        .sha1_hex = sha_hex,
        .size = pack.len,
    }));
    _ = arena.reset(.retain_capacity);

    // Verdict: the seeder runs its gates after the terminator; for
    // large packs with real git work this legitimately takes a while.
    while (true) {
        const frame = try conn.readFrame(ar, cfg.first_reply_timeout_ms);
        const f = frame orelse continue;
        if (f.msg_id != wire.ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != conn.our_gittorrent_id) continue;
        const dict = bencode.decode(ar, f.payload[1..]) catch return error.Io;
        const env = dictGet(dict, "gittorrent") orelse return error.Io;
        const verdict = dictGet(env, "pushed") orelse continue;
        if (verdict != .dict) return error.Io;
        const ok_val = intOf(verdict, "ok") orelse return error.Io;
        if (ok_val == 1) return .adopted;
        const rejected_why = strOf(verdict, "why") orelse "rejected";
        return .{ .rejected = try ar.dupe(u8, rejected_why) };
    }
}

/// The pusher role over a packfile on disk — the shape `git push`
/// needs: identical dialogue to `requestPush`, with the pack streamed
/// from `pack_file` by positional reads (bounded chunks, incremental
/// sha1 feeding the terminator; the whole pack never enters memory).
pub fn requestPushFromFile(
    io: Io,
    conn: *wire.Conn,
    arena: *std.heap.ArenaAllocator,
    item: []const u8,
    pack_file: Io.File,
    pack_len: usize,
) Error!PushOutcome {
    const cfg = conn.cfg;
    const ar = arena.allocator();

    try conn.sendGittorrent(ar, try wire.pushEnvelope(ar, item));

    // Ack: gate-1 verdict, fast by design (no pack build involved).
    while (true) {
        const frame = try conn.readFrame(ar, cfg.msg_timeout_ms);
        const f = frame orelse continue;
        if (f.msg_id != wire.ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != conn.our_gittorrent_id) continue;
        const dict = bencode.decode(ar, f.payload[1..]) catch return error.Io;
        const env = dictGet(dict, "gittorrent") orelse return error.Io;
        const ack = dictGet(env, "pushAck") orelse continue;
        if (ack != .dict) return error.Io;
        const ok_val = intOf(ack, "ok") orelse return error.Io;
        if (ok_val == 0) {
            const refused_why = strOf(ack, "why") orelse "refused";
            return .{ .refused = try ar.dupe(u8, refused_why) };
        }
        break;
    }

    // Stream the pack chunk-by-chunk from disk, hashing as we go.
    var hasher = std.crypto.hash.Sha1.init(.{});
    var rbuf: [16 * 1024]u8 = undefined;
    var off: usize = 0;
    while (off < pack_len) {
        const want = @min(rbuf.len, pack_len - off);
        const got = pack_file.readPositionalAll(io, rbuf[0..want], off) catch return error.Io;
        if (got == 0) return error.Io;
        try conn.sendGittorrent(ar, try wire.packChunkPayload(ar, rbuf[0..got]));
        hasher.update(rbuf[0..got]);
        off += got;
        _ = arena.reset(.retain_capacity);
    }
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    var sha_hex: [wire.hex_len]u8 = undefined;
    wire.hexEncode(&sha_hex, &digest);
    try conn.sendGittorrent(ar, try wire.packEndPayload(ar, .{
        .sha1_hex = sha_hex,
        .size = pack_len,
    }));
    _ = arena.reset(.retain_capacity);

    // Verdict: the seeder runs its gates after the terminator; for
    // large packs with real git work this legitimately takes a while.
    while (true) {
        const frame = try conn.readFrame(ar, cfg.first_reply_timeout_ms);
        const f = frame orelse continue;
        if (f.msg_id != wire.ext_msg_id) continue;
        if (f.payload.len == 0) continue;
        if (f.payload[0] != conn.our_gittorrent_id) continue;
        const dict = bencode.decode(ar, f.payload[1..]) catch return error.Io;
        const env = dictGet(dict, "gittorrent") orelse return error.Io;
        const verdict = dictGet(env, "pushed") orelse continue;
        if (verdict != .dict) return error.Io;
        const ok_val = intOf(verdict, "ok") orelse return error.Io;
        if (ok_val == 1) return .adopted;
        const rejected_why = strOf(verdict, "why") orelse "rejected";
        return .{ .rejected = try ar.dupe(u8, rejected_why) };
    }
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

test "publication descriptor: verify, tamper rejection, refname rules" {
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var updates = [_]Update{.{ .refname = "refs/heads/main", .sha_hex = &([_]u8{'a'} ** 40) }};
    const value = try encodeValue(arena, "srv", 3, &updates);
    var scratch: [sig_scratch_len]u8 = undefined;
    var pusher_seed: [32]u8 = [_]u8{7} ++ [_]u8{0} ** 31;
    io.random(&pusher_seed);
    const signed = try signDescriptor(arena, &pusher_seed, 3, value, &scratch);

    const desc = try verifyItem(arena, signed.item);
    try testing.expectEqual(@as(u64, 3), desc.seq);
    try testing.expectEqualStrings("srv", desc.repo);
    try testing.expectEqual(@as(usize, 1), desc.updates.len);
    try testing.expectEqualSlices(u8, &desc.pusher_key, &signed.pusher_key);

    // Any byte flip in the value breaks the signature.
    const item_copy = try arena.alloc(u8, signed.item.len);
    @memcpy(item_copy, signed.item);
    var flipped = false;
    for (item_copy) |*c| {
        if (c.* == 'a') {
            c.* = 'b';
            flipped = true;
            break;
        }
    }
    try testing.expect(flipped);
    try testing.expectError(error.BadSignature, verifyItem(arena, item_copy));

    // Refnames outside the allowed namespaces are refused, as are
    // snapshot-namespace writes, traversal, and control characters.
    try testing.expect(refnameAllowed("refs/heads/main"));
    try testing.expect(refnameAllowed("refs/hn/actors/abc"));
    try testing.expect(refnameAllowed("refs/tags/v0.1"));
    try testing.expect(!refnameAllowed("branches/main")); // not under refs/
    try testing.expect(!refnameAllowed("refs/notes/x")); // namespace not allowed
    try testing.expect(!refnameAllowed("refs/hn/publication-snapshots/n/actors/x"));
    try testing.expect(!refnameAllowed("refs/heads/../etc/passwd"));
    try testing.expect(!refnameAllowed("refs/heads/with space"));
    try testing.expect(!refnameAllowed("refs/heads/trailing.lock"));
    try testing.expect(!refnameAllowed(""));
}

// A repo resolver backed by one directory: the tests resolve by name
// without the daemon in the loop.
const TestResolver = struct {
    dir: []const u8,

    fn dirForHook(ctx: *anyopaque, repo: []const u8, buf: []u8) ?[]const u8 {
        const self: *TestResolver = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, repo, "srv")) return null;
        if (buf.len < self.dir.len) return null;
        @memcpy(buf[0..self.dir.len], self.dir);
        return buf[0..self.dir.len];
    }
};

var adopted_events: usize = 0;
var adopted_refs: usize = 0;

fn onAdoptedCapture(seeder: *Seeder, updates: []const Update) void {
    _ = seeder;
    adopted_events += 1;
    adopted_refs += updates.len;
}

/// One git command, exit-0 or gone. Builds a temp dir per run.
const Fix = struct {
    alloc: std.mem.Allocator,
    io: Io,

    fn git(self: *const Fix, argv: []const []const u8) !void {
        const res = try std.process.run(self.alloc, self.io, .{ .argv = argv });
        defer self.alloc.free(res.stdout);
        defer self.alloc.free(res.stderr);
        if (res.term != .exited or res.term.exited != 0) {
            std.debug.print("git fixture failed:", .{});
            for (argv) |a| std.debug.print(" {s}", .{a});
            std.debug.print("\n", .{});
            std.debug.print("{s}", .{res.stderr});
            std.debug.print("\n", .{});
            return error.GitFailed;
        }
    }

    /// HEAD of the REPO DIR passed in (never the scratch top dir —
    /// that is not a repository and rev-parse would climb out of it).
    fn headSha(self: *const Fix, repo_dir: []const u8) ![40]u8 {
        const res = try std.process.run(self.alloc, self.io, .{
            .argv = &.{ "git", "-C", repo_dir, "rev-parse", "HEAD" },
        });
        defer self.alloc.free(res.stdout);
        defer self.alloc.free(res.stderr);
        if (res.term != .exited or res.term.exited != 0) return error.GitFailed;
        var out: [40]u8 = undefined;
        @memcpy(&out, res.stdout[0..40]);
        return out;
    }
};

const ServeCtx = struct {
    seeder: *Seeder,
    served: bool = false,
};

fn serveAccept(
    io: Io,
    alloc: std.mem.Allocator,
    server: *Io.net.Server,
    rendezvous: [dht_id_len]u8,
    quit: *std.atomic.Value(bool),
    serve_ctx: *ServeCtx,
) void {
    // Serves every connection the phases dial, until quit is set. A
    // wake-up dial closes harmlessly: the thread checks quit before
    // exchanging extensions with it.
    while (!quit.load(.acquire)) {
        const stream = server.accept(io) catch return;
        if (quit.load(.acquire)) {
            stream.close(io);
            return;
        }
        var conn = wire.Conn.acceptBeginInto(alloc, io, .{
            .first_reply_timeout_ms = 10_000,
            .msg_timeout_ms = 10_000,
        }, stream) catch {
            stream.close(io);
            continue;
        };
        conn.exchangeExtensions() catch {
            conn.close();
            continue;
        };
        // Gate on the rendezvous the test dials with (fetch parity).
        if (!std.mem.eql(u8, &conn.rendezvous_infohash, &rendezvous)) {
            conn.close();
            continue;
        }
        wire.serveConn(&conn, .{
            .ctx = serve_ctx.seeder,
            .onPush = Seeder.onPushHook,
        }) catch {};
        conn.close();
        serve_ctx.served = true;
    }
}

const dht_id_len = 20;

test "publication: adoption over the real wire; refusals change nothing" {
    const io = testing.io;
    const alloc = testing.allocator;
    const fs = Io.Dir.cwd();
    const net = Io.net;

    // Fixture: a pristine seeder repo, a client copy with one new
    // commit, and the pack carrying it.
    var rnd: [8]u8 = undefined;
    io.random(&rnd);
    var name_buf: [64]u8 = undefined;
    var hex_chars: [16]u8 = undefined;
    _ = &hex_chars;
    const digits = "0123456789abcdef";
    for (rnd, 0..) |b, i| hex_chars[i * 2] = digits[b >> 4];
    const dir_name = try std.fmt.bufPrint(&name_buf, "tmp-t2-{s}", .{hex_chars[0..12]});

    var fix = Fix{ .alloc = alloc, .io = io };
    var cleaned = false;
    defer if (!cleaned) {
        fs.deleteTree(io, dir_name) catch {};
    };

    try fs.createDirPath(io, dir_name);

    var dirs: struct {
        srv_buf: [128]u8 = undefined,
        client_buf: [128]u8 = undefined,
        srv: []const u8 = "",
        client: []const u8 = "",
    } = .{};
    dirs.srv = try std.fmt.bufPrint(&dirs.srv_buf, "{s}/srv", .{dir_name});
    dirs.client = try std.fmt.bufPrint(&dirs.client_buf, "{s}/client", .{dir_name});

    // Seeder repo: commit A.
    try fix.git(&.{ "git", "init", "-q", "-b", "main", dirs.srv });
    try fix.git(&.{ "git", "-C", dirs.srv, "config", "user.email", "t@example.com" });
    try fix.git(&.{ "git", "-C", dirs.srv, "config", "user.name", "t" });
    {
        const path = try std.fmt.allocPrint(alloc, "{s}/f.txt", .{dirs.srv});
        defer alloc.free(path);
        const f = try fs.createFile(io, path, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, "seeded\n");
    }
    try fix.git(&.{ "git", "-C", dirs.srv, "add", "f.txt" });
    try fix.git(&.{ "git", "-C", dirs.srv, "commit", "-qm", "seed commit A" });
    const sha_a = try fix.headSha(dirs.srv);

    // Client repo: same history plus commit B (the push payload).
    try fix.git(&.{ "git", "clone", "-q", dirs.srv, dirs.client });
    try fix.git(&.{ "git", "-C", dirs.client, "config", "user.email", "t@example.com" });
    try fix.git(&.{ "git", "-C", dirs.client, "config", "user.name", "t" });
    {
        const path = try std.fmt.allocPrint(alloc, "{s}/f.txt", .{dirs.client});
        defer alloc.free(path);
        const f = try fs.createFile(io, path, .{ .truncate = true });
        defer f.close(io);
        try Io.File.writeStreamingAll(f, io, "pushed over the peer wire\n");
    }
    try fix.git(&.{ "git", "-C", dirs.client, "add", "f.txt" });
    try fix.git(&.{ "git", "-C", dirs.client, "commit", "-qm", "push commit B" });
    const sha_b = try fix.headSha(dirs.client);

    var pack_file_buf: [128]u8 = undefined;
    const pack_path = try std.fmt.bufPrint(&pack_file_buf, "{s}/gt-push.pack", .{dir_name});
    var wants = [_][]const u8{undefined};
    wants[0] = &sha_b;
    {
        // Multi-want pack (one want here; slice 2 generalizes fully).
        const f = fs.createFile(io, pack_path, .{ .truncate = true }) catch |e| {
            std.debug.print("t2-debug: createFile failed: {any}\n", .{e});
            return e;
        };
        defer f.close(io);
        packdriver.packToFileMulti(io, dirs.client, wants[0..1], f) catch |e| {
            std.debug.print("t2-debug: packToFileMulti failed: {any}\n", .{e});
            return e;
        };
    }

    // Policy: one allowlisted pusher; resolver resolves only "srv".
    var pusher_seed: [32]u8 = [_]u8{0xc2} ++ [_]u8{0} ** 31;
    io.random(&pusher_seed);
    const pusher_kp = Ed25519.KeyPair.generateDeterministic(pusher_seed) catch unreachable;
    const pusher_key: [32]u8 = pusher_kp.public_key.toBytes();

    var resolver = TestResolver{ .dir = dirs.srv };
    adopted_events = 0;
    adopted_refs = 0;
    var seeder = Seeder{
        .alloc = alloc,
        .io = io,
        .policy = .{ .keys = &[_][32]u8{pusher_key} },
        .resolver = .{ .ctx = &resolver, .dirFor = TestResolver.dirForHook },
        .on_adopted = onAdoptedCapture,
    };

    // Listener: one serve thread, fetch-style rendezvous handshake.
    var listen_addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var server = try net.IpAddress.listen(&listen_addr, io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port: u16 = switch (server.socket.address) {
        .ip4 => |ip4| ip4.port,
        .ip6 => return error.AddressFamilyUnsupported,
    };
    var sha20: [dht_id_len]u8 = undefined;
    hex.decodeBytes20(&sha20, &sha_a) catch unreachable;

    var serve_ctx = ServeCtx{ .seeder = &seeder };
    var quit = std.atomic.Value(bool).init(false);
    const server_thread = try std.Thread.spawn(.{}, serveAccept, .{ io, alloc, &server, sha20, &quit, &serve_ctx });
    // Guarantee the serve thread stops on every exit path: it must be
    // joined BEFORE the listening socket dies, or the accept loop hits
    // a closed descriptor. (LIFO: the stop runs first, then the join.)
    errdefer server_thread.join();
    errdefer stopServe(&quit, port, io);

    var rendez = sha20;
    var conn = wire.Conn.dial(alloc, io, .{
        .first_reply_timeout_ms = 10_000,
        .msg_timeout_ms = 10_000,
    }, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, rendez) catch |e| {
        _ = &rendez;
        server_thread.join();
        return e;
    };

    // Sign, push, and verify adoption.
    // TWO arenas: the descriptor arena never resets (signatures and
    // reasons must outlive the phases), while requestPush bumps its
    // own between chunks.
    var desc_arena_state = std.heap.ArenaAllocator.init(alloc);
    defer desc_arena_state.deinit();
    const arena = desc_arena_state.allocator();
    var req_arena_state = std.heap.ArenaAllocator.init(alloc);
    defer req_arena_state.deinit();

    var updates = [_]Update{.{ .refname = "refs/heads/main", .sha_hex = &sha_b }};
    const value = try encodeValue(arena, "srv", 11, &updates);
    var scratch: [sig_scratch_len]u8 = undefined;
    const signed = try signDescriptor(arena, &pusher_seed, 11, value, &scratch);

    const reader = try fs.openFile(io, pack_path, .{ .mode = .read_only });
    defer reader.close(io);
    var pack_reader = reader.reader(io, &.{});
    const pack = try pack_reader.interface.allocRemaining(alloc, .limited(8 * 1024 * 1024));
    defer alloc.free(pack);

    const outcome = try requestPush(&conn, &req_arena_state, signed.item, pack);
    switch (outcome) {
        .adopted => {},
        else => return error.PushShouldHaveAdopted,
    }
    conn.close();
    // serve_ctx.served is written by the serve thread as it winds down;
    // give it a moment rather than racing it.
    var waited: u32 = 0;
    while (waited < 250 and !serve_ctx.served) {
        io.sleep(.{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
        waited += 1;
    }
    try testing.expect(serve_ctx.served);

    // The seeder's repo now carries B: head moved, and the committed
    // blob is the pushed bytes (update-ref doesn't touch a worktree —
    // refs are the contract).
    try testing.expectEqualSlices(u8, &sha_b, &(try fix.headSha(dirs.srv)));
    {
        const res = try std.process.run(alloc, io, .{
            .argv = &.{ "git", "-C", dirs.srv, "cat-file", "blob", "HEAD:f.txt" },
        });
        defer alloc.free(res.stdout);
        defer alloc.free(res.stderr);
        try testing.expectEqualStrings("pushed over the peer wire\n", res.stdout);
    }
    // The adopt hook ran (announce + rescan ride on it upstream).
    try testing.expectEqual(@as(usize, 1), adopted_events);
    try testing.expectEqual(@as(usize, 1), adopted_refs);

    // ---- Refusals: the seeder is now at B; each denial leaves it there.

    // Non-fast-forward: pushing A (the old history) must be refused.
    {
        var old_updates = [_]Update{.{ .refname = "refs/heads/main", .sha_hex = &sha_a }};
        const old_value = try encodeValue(arena, "srv", 12, &old_updates);
        const old_signed = try signDescriptor(arena, &pusher_seed, 12, old_value, &scratch);
        var pack_a_buf: [128]u8 = undefined;
        const pack_a_path = try std.fmt.bufPrint(&pack_a_buf, "{s}/gt-push-a.pack", .{dir_name});
        {
            const f = try fs.createFile(io, pack_a_path, .{ .truncate = true });
            defer f.close(io);
            var wants_a = [_][]const u8{&sha_a};
            try packdriver.packToFileMulti(io, dirs.client, &wants_a, f);
        }
        const reader2 = try fs.openFile(io, pack_a_path, .{ .mode = .read_only });
        defer reader2.close(io);
        var pr2 = reader2.reader(io, &.{});
        const pack_a = try pr2.interface.allocRemaining(alloc, .limited(8 * 1024 * 1024));
        defer alloc.free(pack_a);

        var conn2 = try wire.Conn.dial(alloc, io, .{
            .first_reply_timeout_ms = 10_000,
            .msg_timeout_ms = 10_000,
        }, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, sha20);
        defer conn2.close();
        const outcome2 = try requestPush(&conn2, &req_arena_state, old_signed.item, pack_a);
        switch (outcome2) {
            .rejected => |why| try testing.expect(std.mem.startsWith(u8, why, "non-fast-forward")),
            else => return error.RefusalExpected,
        }
        // The head is untouched by the refusal.
        try testing.expectEqualSlices(u8, &sha_b, &(try fix.headSha(dirs.srv)));
    }

    // Not-allowlisted pusher: a different key signs, gate 1 refuses.
    {
        var other_seed: [32]u8 = [_]u8{0x77} ++ [_]u8{0} ** 31;
        io.random(&other_seed);
        other_seed[0] ^= 0xff;
        const other_value = try encodeValue(arena, "srv", 13, &updates);
        const other_signed = try signDescriptor(arena, &other_seed, 13, other_value, &scratch);
        var conn3 = try wire.Conn.dial(alloc, io, .{
            .first_reply_timeout_ms = 10_000,
            .msg_timeout_ms = 10_000,
        }, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, sha20);
        defer conn3.close();
        const outcome3 = try requestPush(&conn3, &req_arena_state, other_signed.item, pack);
        switch (outcome3) {
            .refused => |why| try testing.expectEqualStrings("pusher not allowed", why),
            else => return error.RefusalExpected,
        }
        try testing.expectEqualSlices(u8, &sha_b, &(try fix.headSha(dirs.srv)));
    }

    // Tampered stream: correct item, wrong terminator — the seeder
    // refuses with "bad pack stream" and the repo stays at B.
    {
        var conn4 = try wire.Conn.dial(alloc, io, .{
            .first_reply_timeout_ms = 10_000,
            .msg_timeout_ms = 10_000,
        }, .{ .ip = .{ 127, 0, 0, 1 }, .port = port }, sha20);
        defer conn4.close();

        // The item is genuine; the tampering is in the TERMINATOR.
        const tampered_signed = try signDescriptor(arena, &pusher_seed, 14, value, &scratch);
        try conn4.sendGittorrent(arena, try wire.pushEnvelope(arena, tampered_signed.item));
        var acked = false;
        while (!acked) {
            const frame = try conn4.readFrame(arena, 10_000);
            const f = frame orelse continue;
            if (f.msg_id != wire.ext_msg_id or f.payload.len == 0) continue;
            if (f.payload[0] != conn4.our_gittorrent_id) continue;
            const dict = bencode.decode(arena, f.payload[1..]) catch return error.Io;
            const env = dictGet(dict, "gittorrent") orelse return error.Io;
            if (dictGet(env, "pushAck") == null) continue;
            acked = true;
        }
        // One real chunk (so the stream starts), then a lying terminator.
        try conn4.sendGittorrent(arena, try wire.packChunkPayload(arena, pack[0..128]));
        const false_end = try wire.packEndPayload(arena, .{ .sha1_hex = [_]u8{'e'} ** 40, .size = 128 });
        try conn4.sendGittorrent(arena, false_end);
        var verdict_ok: i64 = -1;
        while (true) {
            const frame = try conn4.readFrame(arena, 10_000);
            const f = frame orelse continue;
            if (f.msg_id != wire.ext_msg_id or f.payload.len == 0) continue;
            if (f.payload[0] != conn4.our_gittorrent_id) continue;
            const dict = bencode.decode(arena, f.payload[1..]) catch return error.Io;
            const env = dictGet(dict, "gittorrent") orelse return error.Io;
            const verdict = dictGet(env, "pushed") orelse continue;
            verdict_ok = intOf(verdict, "ok") orelse return error.Io;
            break;
        }
        try testing.expectEqual(@as(i64, 0), verdict_ok);
        try testing.expectEqualSlices(u8, &sha_b, &(try fix.headSha(dirs.srv)));
    }

    // No push policy at all: gate 1 refuses without opening a pack
    // channel.
    {
        var policyless = Seeder{
            .alloc = alloc,
            .io = io,
            .policy = .{},
            .resolver = .{ .ctx = &resolver, .dirFor = TestResolver.dirForHook },
        };
        var session: wire.PushSession = undefined;
        const decision = policyless.gate1(signed.item, &session);
        try testing.expectEqual(wire.PushDecision.refuse, decision);
        try testing.expectEqualStrings("push disabled", session.reason);
    }

    // Unknown repo: resolver returns nothing for it.
    {
        const unknown_value = try encodeValue(arena, "nosuch", 15, &updates);
        const unknown_signed = try signDescriptor(arena, &pusher_seed, 15, unknown_value, &scratch);
        var session: wire.PushSession = undefined;
        const decision = seeder.gate1(unknown_signed.item, &session);
        try testing.expectEqual(wire.PushDecision.refuse, decision);
        try testing.expectEqualStrings("unknown repo", session.reason);
    }

    // Park the serve thread: the quit flag takes effect after one
    // harmless wake-up dial (accept is blocked until then).
    stopServe(&quit, port, io);
    server_thread.join();

    cleaned = true;
    fs.deleteTree(io, dir_name) catch {};
}

/// Sets the stop flag and wakes a blocked accept with a harmless dial.
fn stopServe(quit: *std.atomic.Value(bool), port: u16, io: Io) void {
    quit.store(true, .release);
    const dest = Io.net.IpAddress{ .ip4 = Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    if (Io.net.IpAddress.connect(&dest, io, .{ .mode = .stream })) |stream| {
        stream.close(io);
    } else |_| {}
}
