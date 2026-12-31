//! BitTorrent mainline DHT node (BEP 5) — the rendezvous layer of the
//! GitTorrent protocol. Zig counterpart of upstream's `bittorrent-dht`
//! (cjb's `dht-store` fork) and the DHT halves of `gittorrentd` and
//! `git-remote-gittorrent` (docs/STUDY.md section 3).
//!
//! GitTorrent advertises git commit SHA-1s as BitTorrent infohashes:
//! seeders `announce_peer` under the 20-byte commit hash with their
//! peer-wire port, fetchers `get_peers` for it, and packfiles travel
//! over the negotiated address/port.
//!
//! Implemented here per BEP 5:
//!   - KRPC over UDP: `ping`, `find_node`, `get_peers` (token issued),
//!     `announce_peer` (token validated), canonical error codes
//!   - per-request transaction ids with timeouts; one socket, one
//!     receive thread per node
//!   - a bounded routing table with xor-distance nearest queries
//!   - an iterative lookup for `get_peers` / `announce_peer`
//!   - rotating response tokens (sha1 over secret + epoch + address)
//!
//! Scope notes (deliberate, tracked in docs/PLAN.md):
//!   - IPv4 or IPv6 per socket, including compact nodes6 and peer addresses.
//!   - BEP 44 (mutable items for the signed user profile) is M4 and
//!     extends, not replaces, this message layer.
//!   - The routing table is a bounded list, not a bucket tree;
//!     GitTorrent working sets are small and this stays readable.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const bencode = @import("bencode.zig");
const bep44 = @import("bep44.zig");

pub const node_id_len = 20;
pub const token_len = 8;
pub const compact_node_len = node_id_len + 4 + 2;
pub const compact_peer_len = 4 + 2;

/// A 20-byte identifier: a DHT node id, or — in GitTorrent's usage —
/// a git commit SHA-1 acting as an infohash.
pub const NodeId = [node_id_len]u8;

/// A response token (BEP 5): an opaque stamp handed out with
/// `get_peers` and required back with `announce_peer`.
pub const Token = [token_len]u8;

pub const Addr = struct {
    ip: [4]u8 = @splat(0),
    ip6: ?[16]u8 = null,
    port: u16,

    pub fn eql(a: Addr, b: Addr) bool {
        return std.meta.eql(a, b);
    }

    pub fn socket(a: Addr) net.IpAddress {
        if (a.ip6) |v6| return .{ .ip6 = .{ .bytes = v6, .port = a.port } };
        return .{ .ip4 = .{ .bytes = a.ip, .port = a.port } };
    }

    fn bytes(a: *const Addr) []const u8 {
        if (a.ip6) |*v6| return v6;
        return &a.ip;
    }

    fn nodesField(a: Addr) []const u8 {
        return if (a.ip6 != null) "nodes6" else "nodes";
    }

    fn withPort(a: Addr, port: u16) Addr {
        return .{ .ip = a.ip, .ip6 = a.ip6, .port = port };
    }

    pub fn parse(part: []const u8) !Addr {
        const colon = std.mem.lastIndexOfScalar(u8, part, ':') orelse return error.BadBootstrap;
        const port = std.fmt.parseInt(u16, part[colon + 1 ..], 10) catch return error.BadBootstrap;
        if (port == 0) return error.BadBootstrap;
        if (colon > 2 and part[0] == '[' and part[colon - 1] == ']') {
            const v6 = net.Ip6Address.parse(part[1 .. colon - 1], port) catch return error.BadBootstrap;
            return .{ .ip6 = v6.bytes, .port = port };
        }
        const v4 = net.Ip4Address.parse(part[0..colon], port) catch return error.BadBootstrap;
        return addrFromIp4(v4);
    }
};

/// One family per DHT instance. IPv6 endpoints use [address]:port.
pub fn parseAddrList(alloc: std.mem.Allocator, raw: []const u8) ![]Addr {
    var addrs: std.ArrayList(Addr) = .empty;
    errdefer addrs.deinit(alloc);
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) continue;
        const addr = try Addr.parse(part);
        if (addrs.items.len != 0 and (addr.ip6 != null) != (addrs.items[0].ip6 != null)) return error.BadBootstrap;
        try addrs.append(alloc, addr);
    }
    if (addrs.items.len == 0) return error.BadBootstrap;
    return addrs.toOwnedSlice(alloc);
}

pub fn addrFromIp4(ip4: net.Ip4Address) Addr {
    return .{ .ip = ip4.bytes, .port = ip4.port };
}

pub const Config = struct {
    /// Short-lived clients cannot serve routing traffic after they exit.
    read_only: bool = false,
    /// How long the receive loop parks between polling exits.
    recv_drain_ms: u64 = 250,
    /// Client-side deadline for one KRPC request.
    rpc_timeout_ms: u64 = 800,
    /// Interval between polls of a pending RPC. The receive thread owns
    /// the socket receive path, so responses arrive under a lock.
    rpc_poll_ms: u64 = 8,
    /// Concurrent outbound queries per iterative lookup round.
    lookup_alpha: usize = 3,
    /// Maintenance sweep interval: nodes silent for this long get
    /// probed (non-blocking, from the receive loop), and nodes that do
    /// not answer their probe are evicted. Keeps an answering node's
    /// table from advertising dead peers forever — the answering side
    /// runs no lookups, so eviction-by-query can never fire there.
    maintenance_interval_ms: u64 = 15_000,
    /// How long a liveness probe may remain unanswered before the node
    /// is evicted.
    maintenance_probe_timeout_ms: u64 = 5_000,
    /// Probe cap per sweep cycle.
    maintenance_max_probes: usize = 8,
    /// Hard cap on iterative lookup rounds.
    lookup_max_rounds: usize = 8,
    /// Routing table capacity; eviction replaces the stalest entry.
    max_table: usize = 128,
    /// `nodes` payload cap for responses (BEP 5 convention: 8).
    response_k: usize = 8,
    /// Bounded storage: peers tracked per infohash.
    max_peers_per_infohash: usize = 16,
    /// Bounded storage: number of infohashes tracked at all.
    max_tracked_infohashes: usize = 64,
    /// Max peers returned per `getPeers` call.
    max_lookup_peers: usize = 32,
    /// Token rotation interval (current and previous epoch accepted).
    token_epoch_ms: u64 = 5 * 60 * 1000,
    /// Bounded storage: mutable (BEP 44) items kept node-side.
    max_mutable_items: usize = 128,
};

pub const RpcError = net.Socket.SendError || bencode.EncodeError || Io.UnexpectedError || error{
    Timeout,
    InvalidResponse,
    OutOfMemory,
};

const RemoteNode = struct {
    id: NodeId,
    addr: Addr,
    last_seen_ms: i64,
};

const PeerEntry = struct {
    addr: Addr,
    added_ms: i64,
};

/// A verified mutable item as stored on our node (BEP 44).
pub const StoredMutable = struct {
    /// The 32-byte public key (`k` field); item key = sha1(k).
    pubkey: [bep44.pubkey_len]u8,
    seq: u64,
    /// Owned by the node; at most `bep44.value_max` bytes.
    v: []u8,
    sig: [bep44.sig_len]u8,
};

// A bounded get_peers walk collects opt-in profile hints. Names and
// search terms stay off the wire. Only signed profiles supply results.
pub const catalog_target: NodeId = "gittorrent:public:v1".*;

/// A node that answered `get_peers` and left a reusable announce token.
pub const Responder = struct {
    profile: ?NodeId = null,
    addr: Addr,
    id: NodeId,
    token: Token,
};

pub const GetPeersResult = struct {
    /// Known peers for the infohash; caller frees via `Dht.freeResult`.
    peers: []PeerEntry,
    /// Token-bearing responders; caller frees via `Dht.freeResult`.
    responders: []Responder,
};

/// Candidate for the iterative lookup.
pub const Candidate = struct {
    retries: u8 = 0,
    profile: ?NodeId = null,
    addr: Addr,
    id: NodeId,
    token: Token = undefined,
    has_token: bool = false,
    queried: bool = false,
    /// Queried ahead of distance order in the fetch fast path: the
    /// node we bootstrapped from is the one whose liveness we know.
    priority: bool = false,
};

const ParsedNode = struct {
    id: NodeId,
    addr: Addr,
};

/// Per-request transaction state. Heap-allocated so the receive thread
/// can find and complete it by transaction id.
const Pending = struct {
    done: std.atomic.Value(bool) = .init(false),
    /// Full response datagram, copied in by the receive thread.
    raw: [max_packet]u8 = undefined,
    raw_len: usize = 0,

    /// KRPC datagrams are MTU-capped in practice; anything larger is
    /// truncated by the receive buffer and rejected by the decoder.
    const max_packet = 1500;
};

const MsgError = error{
    Malformed,
    MissingToken,
    BadPort,
};

const QueryError = MsgError || bencode.EncodeError || bep44.AuthError;

pub var trace_on: bool = false;

pub const Dht = struct {
    listed_profile: ?NodeId = null,

    alloc: std.mem.Allocator,
    io: Io,
    cfg: Config,

    socket: net.Socket,
    /// Our bound address (ip is 0.0.0.0 when bound unspecified).
    self_addr: Addr,

    id: NodeId,
    secret: [12]u8,

    running: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    started: bool = false,

    mu: Io.Mutex = .init,
    table: std.ArrayList(RemoteNode) = .empty,
    /// The addresses this node bootstrapped from. In the fetch fast
    /// path they are queried first: known-reachable moments ago.
    bootstrap_addrs: std.ArrayList(Addr) = .empty,
    /// Outstanding liveness probes from the maintenance sweep.
    probes: std.ArrayList(Probe) = .empty,
    last_maintenance_ms: i64 = 0,
    peers: std.AutoHashMapUnmanaged(NodeId, std.ArrayList(PeerEntry)) = .empty,
    pending: std.AutoHashMapUnmanaged(u16, *Pending) = .empty,
    mutable: std.AutoHashMapUnmanaged(NodeId, StoredMutable) = .empty,
    tid: u16 = 0,

    pub fn listProfile(self: *Dht, root: ?NodeId) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.listed_profile = root;
    }

    pub fn init(alloc: std.mem.Allocator, io: Io, bind: net.IpAddress, cfg: Config) !Dht {
        const socket = try net.IpAddress.bind(&bind, io, .{ .mode = .dgram });
        const local: Addr = switch (socket.address) {
            .ip4 => |a| addrFromIp4(a),
            .ip6 => |a| .{ .ip6 = a.bytes, .port = a.port },
        };
        var id: NodeId = undefined;
        io.random(&id);
        var secret: [12]u8 = undefined;
        io.random(&secret);

        return .{
            .alloc = alloc,
            .io = io,
            .cfg = cfg,
            .socket = socket,
            .self_addr = local,
            .id = id,
            .secret = secret,
        };
    }

    /// Frees a result previously returned by `getPeers`.
    pub fn freeResult(self: *Dht, res: GetPeersResult) void {
        self.alloc.free(res.peers);
        self.alloc.free(res.responders);
    }

    pub fn deinit(self: *Dht) void {
        self.stop();
        self.socket.close(self.io);
        self.mu.lockUncancelable(self.io);
        self.table.deinit(self.alloc);
        self.bootstrap_addrs.deinit(self.alloc);
        for (self.probes.items) |*pr| self.rpcDrop(pr.ticket);
        self.probes.deinit(self.alloc);
        var it = self.peers.iterator();
        while (it.next()) |e| e.value_ptr.deinit(self.alloc);
        self.peers.deinit(self.alloc);
        var pit = self.pending.iterator();
        while (pit.next()) |e| self.alloc.destroy(e.value_ptr.*);
        self.pending.deinit(self.alloc);
        var mit = self.mutable.iterator();
        while (mit.next()) |e| {
            if (e.value_ptr.v.len > 0) self.alloc.free(e.value_ptr.v);
        }
        self.mutable.deinit(self.alloc);
        self.mu.unlock(self.io);
    }

    /// Spawns the receive loop. Call once.
    pub fn start(self: *Dht) !void {
        if (self.started) return;
        self.running.store(true, .release);
        self.thread = try std.Thread.spawn(.{}, recvLoop, .{self});
        self.started = true;
    }

    /// Signals shutdown and joins the receive loop; bounded by
    /// `recv_drain_ms` beyond the last received packet.
    pub fn stop(self: *Dht) void {
        if (!self.started) return;
        self.running.store(false, .release);
        self.thread.join();
        self.started = false;
    }

    // ------------------------------------------------------------------
    // Receive loop / server side
    // ------------------------------------------------------------------

    /// Number of routing-table entries (tests and diagnostics).
    pub fn tableSize(self: *Dht) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.table.items.len;
    }

    /// Non-blocking maintenance, called from the receive loop. Reaps
    /// finished probes, evicts nodes whose probe timed out, and sends
    /// new probes for nodes that have been silent for a full interval.
    /// Never awaits: the receive thread must keep draining the socket.
    fn maybeMaintenance(self: *Dht) void {
        const now = nowMs(self.io);
        var i: usize = 0;
        while (i < self.probes.items.len) {
            const pr = self.probes.items[i];
            self.mu.lockUncancelable(self.io);
            const done = pr.ticket.entry.done.load(.acquire);
            const raw_len = pr.ticket.entry.raw_len;
            self.mu.unlock(self.io);
            if (done) {
                // Alive: refresh the table entry's id/last_seen. A
                // malformed reply still counts as contact.
                self.mu.lockUncancelable(self.io);
                const raw_copy = self.alloc.dupe(u8, pr.ticket.entry.raw[0..raw_len]) catch {
                    self.mu.unlock(self.io);
                    self.rpcDrop(pr.ticket);
                    _ = self.probes.swapRemove(i);
                    continue;
                };
                self.mu.unlock(self.io);
                if (bencode.decode(self.alloc, raw_copy)) |v| {
                    self.alloc.free(raw_copy);
                    const r = dictGet(v, "r");
                    if (r) |rv| {
                        if (nodeIdOf(rv)) |their_id| {
                            self.insertNode(.{ .id = their_id, .addr = pr.addr, .last_seen_ms = now });
                        } else |_| {}
                    }
                } else |_| {
                    self.alloc.free(raw_copy);
                }
                self.rpcDrop(pr.ticket);
                _ = self.probes.swapRemove(i);
                continue;
            }
            if (now - pr.sent_ms >= @as(i64, @intCast(self.cfg.maintenance_probe_timeout_ms))) {
                self.evictNode(pr.addr);
                self.rpcDrop(pr.ticket);
                _ = self.probes.swapRemove(i);
                continue;
            }
            i += 1;
        }

        if (now - self.last_maintenance_ms < @as(i64, @intCast(self.cfg.maintenance_interval_ms))) return;
        self.last_maintenance_ms = now;
        const cutoff = now - @as(i64, @intCast(self.cfg.maintenance_interval_ms));
        self.mu.lockUncancelable(self.io);
        var stale: std.ArrayList(RemoteNode) = .empty;
        defer stale.deinit(self.alloc);
        for (self.table.items) |n| {
            if (self.probes.items.len >= self.cfg.maintenance_max_probes) break;
            if (n.last_seen_ms >= cutoff) continue;
            var already = false;
            for (self.probes.items) |pr| {
                if (pr.addr.eql(n.addr)) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            stale.append(self.alloc, n) catch break;
        }
        self.mu.unlock(self.io);
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        for (stale.items) |n| {
            if (self.probes.items.len >= self.cfg.maintenance_max_probes) break;
            const args = pingArgs(arena, self.id) catch break;
            const ticket = self.rpcSend(arena, n.addr, "ping", args) catch continue;
            // arena-backed args are fine: rpcSend copies into its send
            // buffer before returning.
            self.probes.append(self.alloc, .{ .addr = n.addr, .ticket = ticket, .sent_ms = now }) catch {
                self.rpcDrop(ticket);
                break;
            };
        }
    }

    fn recvLoop(self: *Dht) void {
        var buf: [Pending.max_packet]u8 = undefined;
        const drain: Io.Timeout = .{ .duration = .{
            .raw = .{ .nanoseconds = @as(i96, @intCast(self.cfg.recv_drain_ms)) * std.time.ns_per_ms },
            .clock = .awake,
        } };
        while (self.running.load(.acquire)) {
            self.maybeMaintenance();
            const msg = self.socket.receiveTimeout(self.io, &buf, drain) catch |err| switch (err) {
                error.Timeout => continue,
                else => {
                    if (!self.running.load(.acquire)) return;
                    continue;
                },
            };
            self.handleDatagram(msg.from, msg.data) catch |err| {
                // A malformed or failing datagram must never kill the node.
                std.log.debug("dht: datagram dropped: {t}", .{err});
            };
        }
    }

    fn handleDatagram(self: *Dht, from: net.IpAddress, data: []u8) QueryError!void {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const from_addr: Addr = switch (from) {
            .ip4 => |ip4| addrFromIp4(ip4),
            .ip6 => |a| .{ .ip6 = a.bytes, .port = a.port },
        };

        const v = bencode.decode(arena, data) catch return;
        const tid = dictStr(v, "t") orelse return;
        const y = dictStr(v, "y") orelse return;

        if (std.mem.eql(u8, y, "q")) {
            const response = try self.handleQuery(arena, from_addr, v, tid, false);
            self.sendTo(from_addr, response) catch {};
        } else if (std.mem.eql(u8, y, "r") or std.mem.eql(u8, y, "e")) {
            self.deliverResponse(data, tid);
        }
        // Unknown KRPC message types are ignored.
    }

    pub fn relayReply(self: *Dht, arena: std.mem.Allocator, data: []u8) ![]const u8 {
        const msg = try bencode.decode(arena, data);
        const tid = dictStr(msg, "t") orelse return error.Malformed;
        if (!std.mem.eql(u8, dictStr(msg, "y") orelse return error.Malformed, "q")) return error.Malformed;
        return self.handleQuery(arena, .{ .port = 0 }, msg, tid, true);
    }

    fn handleQuery(self: *Dht, arena: std.mem.Allocator, from: Addr, msg: bencode.Value, tid: []const u8, relayed: bool) QueryError![]const u8 {
        const method = dictStr(msg, "q") orelse return error.Malformed;
        const args = dictGet(msg, "a") orelse return error.Malformed;
        const their_id = try nodeIdOf(args);

        // BEP 43: avoid routing future lookups to departed CLI clients.
        const ro = dictGet(msg, "ro");
        if (!relayed and (ro == null or ro.? != .int or ro.?.int != 1))
            self.insertNode(.{ .id = their_id, .addr = from, .last_seen_ms = nowMs(self.io) });

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(arena);

        if (std.mem.eql(u8, method, "ping")) {
            const r = try pingReply(arena, self.id);
            try appendResponse(arena, &out, tid, r);
        } else if (std.mem.eql(u8, method, "find_node")) {
            const target = try targetOf(args);
            const near = try arena.alloc(RemoteNode, self.cfg.response_k + 1);
            const n = self.closestInto(near, target);
            const nodes = try compactNodes(arena, withoutSelf(near[0..n], from));
            const r = try findNodeReply(arena, self.id, nodes, from.nodesField());
            try appendResponse(arena, &out, tid, r);
        } else if (std.mem.eql(u8, method, "get_peers")) {
            const infohash = try infoHashOf(args);
            const token = self.makeToken(from, 0);
            var vals: []bencode.Value = &.{};
            var nodes: []u8 = &.{};
            {
                const local = try localPeers(self, arena, infohash);
                if (local.len > 0) {
                    vals = try compactPeerValues(arena, local, relayed);
                } else {
                    // Never hand a node its own address back.
                    const near = try arena.alloc(RemoteNode, self.cfg.response_k + 1);
                    const n = self.closestInto(near, infohash);
                    nodes = try compactNodes(arena, withoutSelf(near[0..n], from));
                }
            }
            self.mu.lockUncancelable(self.io);
            const hint = if (std.mem.eql(u8, &infohash, &catalog_target)) self.listed_profile else null;
            self.mu.unlock(self.io);
            const r = try getPeersReply(arena, self.id, token, vals, nodes, hint, from.nodesField());
            try appendResponse(arena, &out, tid, r);
        } else if (std.mem.eql(u8, method, "announce_peer")) {
            if (relayed) return error.Malformed;
            try self.handleAnnounce(arena, from, args, tid, &out);
        } else if (std.mem.eql(u8, method, "get")) {
            try self.handleMutableGet(arena, from, args, tid, &out);
        } else if (std.mem.eql(u8, method, "put")) {
            if (relayed) return error.Malformed;
            try self.handleMutablePut(arena, from, args, tid, &out);
        } else {
            try appendError(arena, &out, tid, 204, "method unknown");
        }

        return out.toOwnedSlice(arena);
    }

    fn handleAnnounce(
        self: *Dht,
        arena: std.mem.Allocator,
        from: Addr,
        args: bencode.Value,
        tid: []const u8,
        out: *std.ArrayList(u8),
    ) QueryError!void {
        const infohash = try infoHashOf(args);
        const token = dictStr(args, "token") orelse return error.MissingToken;
        if (!self.verifyToken(from, token)) {
            try appendError(arena, out, tid, 203, "bad token");
            return;
        }
        const explicit_port: u16 = blk: {
            const p = dictGet(args, "port") orelse break :blk 0;
            if (p != .int) return error.BadPort;
            break :blk std.math.cast(u16, @max(p.int, 0)) orelse return error.BadPort;
        };
        const implied = dictGet(args, "implied_port");
        const port: u16 = if (implied != null and implied.? == .int and implied.?.int == 1)
            from.port
        else
            explicit_port;
        if (port == 0) {
            try appendError(arena, out, tid, 203, "no port");
            return;
        }
        self.storePeer(infohash, .{ .addr = from.withPort(port), .added_ms = nowMs(self.io) });
        const r = try pingReply(arena, self.id);
        try appendResponse(arena, out, tid, r);
    }

    fn deliverResponse(self: *Dht, data: []const u8, tid: []const u8) void {
        if (tid.len != 2 or data.len == 0 or data.len > Pending.max_packet) return;
        const key = std.mem.readInt(u16, tid[0..2], .big);
        self.mu.lockUncancelable(self.io);
        const entry_ptr = self.pending.getPtr(key) orelse {
            self.mu.unlock(self.io);
            return; // stale, duplicate, or unsolicited: ignored
        };
        const entry = entry_ptr.*;
        if (entry.done.load(.acquire)) {
            self.mu.unlock(self.io);
            return;
        }
        @memcpy(entry.raw[0..data.len], data);
        entry.raw_len = data.len;
        entry.done.store(true, .release);
        self.mu.unlock(self.io);
    }

    // ------------------------------------------------------------------
    // Client side
    // ------------------------------------------------------------------

    fn sendTo(self: *Dht, to: Addr, bytes: []const u8) net.Socket.SendError!void {
        const dest = to.socket();
        try self.socket.send(self.io, &dest, bytes);
    }

    fn nextTidLocked(self: *Dht) u16 {
        while (true) {
            self.tid +%= 1;
            if (!self.pending.contains(self.tid)) return self.tid;
        }
    }

    /// One outstanding query. Created by `rpcSend`, consumed by
    /// `rpcAwait`, always released with `rpcDrop`.
    const RpcTicket = struct {
        key: u16,
        entry: *Pending,
    };

    /// Registers a transaction and sends the query without waiting.
    fn rpcSend(
        self: *Dht,
        arena: std.mem.Allocator,
        to: Addr,
        method: []const u8,
        args: bencode.Value,
    ) RpcError!RpcTicket {
        // Register a transaction: create first, then take the lock once.
        const entry = try self.alloc.create(Pending);
        entry.* = .{};
        self.mu.lockUncancelable(self.io);
        const key = self.nextTidLocked();
        self.pending.put(self.alloc, key, entry) catch |e| {
            self.mu.unlock(self.io);
            self.alloc.destroy(entry);
            return switch (e) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        self.mu.unlock(self.io);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(arena);
        const tid = std.mem.toBytes(std.mem.nativeToBig(u16, key));
        appendQuery(arena, &out, &tid, method, args, self.cfg.read_only) catch |e| {
            self.mu.lockUncancelable(self.io);
            _ = self.pending.remove(key);
            self.mu.unlock(self.io);
            self.alloc.destroy(entry);
            return e;
        };
        self.sendTo(to, out.items) catch |e| {
            self.mu.lockUncancelable(self.io);
            _ = self.pending.remove(key);
            self.mu.unlock(self.io);
            self.alloc.destroy(entry);
            return e;
        };
        return .{ .key = key, .entry = entry };
    }

    /// One outstanding liveness probe from the maintenance sweep. Fire-
    /// and-forget from the receive thread: replies flip the pending
    /// entry's done flag (as any reply does); a later sweep reaps it.
    const Probe = struct {
        addr: Addr,
        ticket: RpcTicket,
        sent_ms: i64,
    };

    /// Releases a ticket without consuming a reply (abandoned batch
    /// members, send/await failures).
    fn rpcDrop(self: *Dht, ticket: RpcTicket) void {
        self.mu.lockUncancelable(self.io);
        _ = self.pending.remove(ticket.key);
        self.mu.unlock(self.io);
        self.alloc.destroy(ticket.entry);
    }

    /// Waits for a sent query, bounded by an absolute deadline (shared
    /// by all tickets of one batch). Returns the `r` dict, which
    /// aliases `arena`.
    fn rpcAwait(
        self: *Dht,
        arena: std.mem.Allocator,
        ticket: RpcTicket,
        deadline_ms: i64,
    ) RpcError!bencode.Value {
        var resp_bytes: []const u8 = &.{};
        while (true) {
            self.mu.lockUncancelable(self.io);
            const done = ticket.entry.done.load(.acquire);
            const len = ticket.entry.raw_len;
            self.mu.unlock(self.io);
            if (done) {
                // The receive thread writes nothing after setting `done`.
                resp_bytes = try arena.dupe(u8, ticket.entry.raw[0..len]);
                break;
            }
            if (nowMs(self.io) >= deadline_ms) return error.Timeout;
            self.io.sleep(
                .{ .nanoseconds = @as(i96, @intCast(self.cfg.rpc_poll_ms)) * std.time.ns_per_ms },
                .awake,
            ) catch {};
        }

        const v = bencode.decode(arena, resp_bytes) catch return error.InvalidResponse;
        const y = dictStr(v, "y") orelse return error.InvalidResponse;
        if (std.mem.eql(u8, y, "e")) return error.InvalidResponse;
        if (!std.mem.eql(u8, y, "r")) return error.InvalidResponse;
        return dictGet(v, "r") orelse error.InvalidResponse;
    }

    /// Waits for the FIRST completion among `tickets` (bounded by an
    /// absolute deadline shared by the batch). Returns that ticket's
    /// index in `tickets`. The reply bytes are not consumed here; the
    /// caller dupes them from the entry and drops the ticket when
    /// finished with it. A slow or dead candidate therefore never
    /// stalls a faster answer.
    fn rpcAwaitAny(
        self: *Dht,
        tickets: []const RpcTicket,
        deadline_ms: i64,
    ) RpcError!usize {
        while (true) {
            for (tickets, 0..) |t, i| {
                self.mu.lockUncancelable(self.io);
                const done = t.entry.done.load(.acquire);
                self.mu.unlock(self.io);
                if (done) return i;
            }
            if (nowMs(self.io) >= deadline_ms) return error.Timeout;
            self.io.sleep(
                .{ .nanoseconds = @as(i96, @intCast(self.cfg.rpc_poll_ms)) * std.time.ns_per_ms },
                .awake,
            ) catch {};
        }
    }

    /// One KRPC exchange, bounded by `timeout_ms`. On success returns
    /// the `r` dict, which aliases `arena`.
    fn rpcCall(
        self: *Dht,
        arena: std.mem.Allocator,
        to: Addr,
        method: []const u8,
        args: bencode.Value,
        timeout_ms: u64,
    ) RpcError!bencode.Value {
        // Retry idempotent reads with fresh transaction IDs. Keep writes
        // single-shot so a lost acknowledgement cannot replay an update.
        if (std.mem.eql(u8, method, "get") or std.mem.eql(u8, method, "find_node") or std.mem.eql(u8, method, "ping")) {
            for ([_]u64{ 300, 600 }) |wait| {
                return self.exchange(arena, to, method, args, @min(timeout_ms, wait)) catch |err| switch (err) {
                    error.Timeout => continue,
                    else => return err,
                };
            }
        }
        return self.exchange(arena, to, method, args, timeout_ms);
    }

    fn exchange(
        self: *Dht,
        arena: std.mem.Allocator,
        to: Addr,
        method: []const u8,
        args: bencode.Value,
        timeout_ms: u64,
    ) RpcError!bencode.Value {
        if (trace_on and std.mem.eql(u8, method, "put")) {
            var tb: [80]u8 = undefined;
            const l = std.fmt.bufPrint(&tb, "gt: rpcCall put to port {d}\n", .{to.port}) catch "gt: rpcCall put\n";
            Io.File.writeStreamingAll(Io.File.stderr(), self.io, l) catch {};
        }
        const ticket = try self.rpcSend(arena, to, method, args);
        defer self.rpcDrop(ticket);
        const deadline_ms = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        const result = self.rpcAwait(arena, ticket, deadline_ms);
        if (trace_on and std.mem.eql(u8, method, "put")) {
            if (result) |_| {
                var tb: [80]u8 = undefined;
                const l = std.fmt.bufPrint(&tb, "gt: rpcCall put done\n", .{}) catch "gt: put done\n";
                Io.File.writeStreamingAll(Io.File.stderr(), self.io, l) catch {};
            } else |e| {
                var tb: [80]u8 = undefined;
                const l = std.fmt.bufPrint(&tb, "gt: rpcCall put err {any}\n", .{e}) catch "gt: put err\n";
                Io.File.writeStreamingAll(Io.File.stderr(), self.io, l) catch {};
            }
        }
        return result;
    }

    /// Drops a routing-table entry. Queries evict nodes that fail to
    /// answer: a table full of unreachable nodes poisons every fresh
    /// lookup seeded from it (each dead candidate costs a timeout), so
    /// an unanswered node is out until it talks to us again.
    fn evictNode(self: *Dht, addr: Addr) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.table.items, 0..) |n, i| {
            if (n.addr.eql(addr)) {
                _ = self.table.swapRemove(i);
                return;
            }
        }
    }

    pub fn ping(self: *Dht, to: Addr) RpcError!void {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const args = try pingArgs(arena, self.id);
        const resp = try self.rpcCall(arena, to, "ping", args, self.cfg.rpc_timeout_ms);
        const their_id = nodeIdOf(resp) catch return error.InvalidResponse;
        self.insertNode(.{ .id = their_id, .addr = to, .last_seen_ms = nowMs(self.io) });
    }

    pub fn bootstrap(self: *Dht, addrs: []const Addr) RpcError!usize {
        self.mu.lockUncancelable(self.io);
        for (addrs) |addr| {
            self.bootstrap_addrs.append(self.alloc, addr) catch {};
        }
        self.mu.unlock(self.io);
        var ok: usize = 0;
        for (addrs) |addr| {
            self.ping(addr) catch continue;
            ok += 1;
        }
        return ok;
    }

    /// Iterative `get_peers`. Returns locally stored peers plus every
    /// peer discovered in the swarm, and the token-bearing responders.
    /// Each round queries up to `lookup_alpha` candidates concurrently
    /// (one shared deadline for the batch): a dead candidate costs its
    /// timeout once per batch, not a stack of sequential round trips.
    /// With `stop_on_values`, the walk ends as soon as any peer is
    /// discovered — the fetch path only needs a peer, not full
    /// convergence.
    pub fn getPeers(self: *Dht, infohash: NodeId, stop_on_values: bool) RpcError!GetPeersResult {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var peers: std.ArrayList(PeerEntry) = .empty;
        var seen: std.AutoHashMapUnmanaged(Addr, void) = .empty;
        defer seen.deinit(arena);

        var cands: std.ArrayList(Candidate) = .empty;
        var cand_idx: std.AutoHashMapUnmanaged(Addr, usize) = .empty;
        defer cand_idx.deinit(arena);

        // Local knowledge first: peers already stored for this hash.
        {
            const local = try localPeers(self, arena, infohash);
            for (local) |p| {
                try seen.put(arena, p.addr, {});
                try peers.append(arena, p);
            }
        }
        // Seed candidates from the routing table.
        {
            const seed = try arena.alloc(RemoteNode, self.cfg.lookup_alpha * 4);
            const n = self.closestInto(seed, infohash);
            for (seed[0..n]) |node| {
                try addCandidate(arena, &cands, &cand_idx, node.addr, node.id, self.self_addr);
            }
        }
        // In the fetch fast path the bootstrap node(s) go first: they
        // are the one node whose liveness this fetcher directly knows
        // (it just talked to them), and in the common clone the seeder
        // *is* the bootstrap. The priority flag outranks the distance
        // sort only for stop_on_values lookups.
        if (stop_on_values) {
            self.mu.lockUncancelable(self.io);
            const addrs = try arena.dupe(Addr, self.bootstrap_addrs.items);
            self.mu.unlock(self.io);
            for (addrs) |addr| {
                const before = cands.items.len;
                try addCandidate(arena, &cands, &cand_idx, addr, self.id, self.self_addr);
                if (cands.items.len > before) {
                    cands.items[cands.items.len - 1].priority = true;
                } else {
                    for (cands.items) |*c| {
                        if (c.addr.eql(addr)) {
                            c.priority = true;
                            break;
                        }
                    }
                }
            }
        }

        var round: usize = 0;
        while (round < self.cfg.lookup_max_rounds) : (round += 1) {
            // Nearest-first indices of unqueried candidates.
            var ids: std.ArrayList(usize) = .empty;
            for (cands.items, 0..) |c, i| {
                if (!c.queried) try ids.append(arena, i);
            }
            if (ids.items.len == 0) break;
            var sort_ctx: CandCtx = .{ .target = infohash, .cands = cands.items };
            std.mem.sort(usize, ids.items, &sort_ctx, candLess);
            const batch = @min(self.cfg.lookup_alpha, ids.items.len);

            // Send the whole batch, then wait on all of it together.
            // `open` (candidate index) and `tickets` stay index-aligned.
            const OpenQuery = struct { cand: usize, ticket: RpcTicket };
            var open: std.ArrayList(OpenQuery) = .empty;
            defer open.deinit(arena);
            var tickets: std.ArrayList(RpcTicket) = .empty;
            defer tickets.deinit(arena);
            for (ids.items[0..batch]) |i| {
                cands.items[i].queried = true;
                const args = try getPeersArgs(arena, self.id, infohash);
                const ticket = self.rpcSend(arena, cands.items[i].addr, "get_peers", args) catch |e| {
                    // A send failure means the node is unreachable now;
                    // treat it like a timeout for table hygiene.
                    if (e == error.OutOfMemory) return error.OutOfMemory;
                    self.evictNode(cands.items[i].addr);
                    continue;
                };
                try open.append(arena, .{ .cand = i, .ticket = ticket });
                try tickets.append(arena, ticket);
            }
            const batch_deadline = nowMs(self.io) + @as(i64, @intCast(self.cfg.rpc_timeout_ms));
            // Distinguish "we stopped early because we got what we
            // came for" (leftovers are healthy, merely slow) from "the
            // batch deadline expired" (leftovers proved unreachable
            // right now and may be evicted).
            var batch_timed_out = false;

            // Drain the batch by completion order, not send order: the
            // first node to answer stops the walk (or feeds it), while
            // unanswered candidates are dropped without waiting out
            // their timeouts. Every code path below must drop its
            // ticket before `continue`; replies are consumed as a copy
            // because decode aliases the copy, never the entry.
            while (open.items.len > 0) {
                if (stop_on_values and peers.items.len > 0) break;
                const done_i = self.rpcAwaitAny(tickets.items, batch_deadline) catch {
                    // Shared batch deadline expired with candidates
                    // still unanswered: they proved unreachable right
                    // now. Evict so the next fresh lookup does not
                    // inherit this table's poison.
                    batch_timed_out = true;
                    break;
                };
                const o = open.items[done_i];
                _ = open.swapRemove(done_i);
                _ = tickets.swapRemove(done_i);

                self.mu.lockUncancelable(self.io);
                const raw_len = o.ticket.entry.raw_len;
                self.mu.unlock(self.io);
                const raw_copy = arena.dupe(u8, o.ticket.entry.raw[0..raw_len]) catch {
                    self.rpcDrop(o.ticket);
                    continue;
                };
                self.rpcDrop(o.ticket);

                const r: ?bencode.Value = blk: {
                    const v = bencode.decode(arena, raw_copy) catch break :blk null;
                    const y = dictStr(v, "y") orelse break :blk null;
                    if (!std.mem.eql(u8, y, "r")) break :blk null;
                    break :blk dictGet(v, "r");
                };
                const resp = r orelse continue; // malformed reply: skip the reply, keep the node

                const their_id = nodeIdOf(resp) catch continue;

                if (dictStr(resp, "gt_profile")) |hint| {
                    if (hint.len == 20) cands.items[o.cand].profile = hint[0..20].*;
                }
                cands.items[o.cand].id = their_id;
                self.insertNode(.{ .id = their_id, .addr = cands.items[o.cand].addr, .last_seen_ms = nowMs(self.io) });

                if (dictGet(resp, "token")) |tok| {
                    if (tok == .str and tok.str.len == token_len) {
                        cands.items[o.cand].token = tok.str[0..token_len].*;
                        cands.items[o.cand].has_token = true;
                    }
                }

                if (dictGet(resp, "values")) |values| {
                    if (values == .list) {
                        for (values.list) |item| {
                            if (item != .str or item.str.len != self.self_addr.bytes().len + 2) continue;
                            var peer_addr = parseCompactPeer(item.str) orelse continue;
                            if (std.mem.allEqual(u8, peer_addr.bytes(), 0))
                                peer_addr = cands.items[o.cand].addr.withPort(peer_addr.port);
                            const key = peer_addr;
                            if (seen.contains(key)) continue;
                            try seen.put(arena, key, {});
                            if (peers.items.len < self.cfg.max_lookup_peers) {
                                try peers.append(arena, .{ .addr = peer_addr, .added_ms = nowMs(self.io) });
                            }
                        }
                    }
                }

                if (dictGet(resp, self.self_addr.nodesField())) |nodes_field| {
                    if (nodes_field == .str) {
                        const parsed = try parseCompactNodes(arena, nodes_field.str, self.self_addr.ip6 != null);
                        for (parsed) |n| {
                            try addCandidate(arena, &cands, &cand_idx, n.addr, n.id, self.self_addr);
                        }
                    }
                }
            }
            for (open.items) |o| {
                if (batch_timed_out) {
                    const candidate = &cands.items[o.cand];
                    if (candidate.retries < 2) {
                        candidate.retries += 1;
                        candidate.queried = false;
                    } else self.evictNode(candidate.addr);
                }
                self.rpcDrop(o.ticket);
            }
            if (stop_on_values and peers.items.len > 0) break;
        }

        // Hand out owned results.
        var responders: std.ArrayList(Responder) = .empty;
        errdefer responders.deinit(self.alloc);
        for (cands.items) |c| {
            if (c.has_token) {
                try responders.append(self.alloc, .{ .addr = c.addr, .id = c.id, .token = c.token, .profile = c.profile });
            }
        }
        const peers_out = try self.alloc.dupe(PeerEntry, peers.items);
        errdefer self.alloc.free(peers_out);
        const responders_out = try responders.toOwnedSlice(self.alloc);
        return .{ .peers = peers_out, .responders = responders_out };
    }

    /// Iterative announce: `getPeers` for tokens, then `announce_peer`
    /// to every token holder; returns how many were accepted. Our own
    /// presence is stored locally as well, so this node can serve the
    /// hash immediately.
    pub fn announcePeer(self: *Dht, infohash: NodeId, port: u16) RpcError!usize {
        const res = try self.getPeers(infohash, false);
        defer self.freeResult(res);

        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var ok: usize = 0;
        for (res.responders) |r| {
            const args = try announceArgs(arena, self.id, infohash, port, r.token);
            // This peer just answered the lookup. A missing write ACK is
            // ambiguous. Leave eviction to read retries and maintenance.
            const resp = self.rpcCall(arena, r.addr, "announce_peer", args, self.cfg.rpc_timeout_ms) catch continue;
            const their_id = nodeIdOf(resp) catch continue;
            self.insertNode(.{ .id = their_id, .addr = r.addr, .last_seen_ms = nowMs(self.io) });
            ok += 1;
        }
        // A wildcard self-announcement means the responding node's
        // observed address. Never send a remote reader to its own localhost.
        self.storePeer(infohash, .{
            .addr = self.self_addr.withPort(port),
            .added_ms = nowMs(self.io),
        });
        return ok;
    }

    // ------------------------------------------------------------------
    // Shared state (all callers may rely on these taking `mu` once)
    // ------------------------------------------------------------------

    fn insertNode(self: *Dht, node: RemoteNode) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.table.items) |*n| {
            if (n.addr.eql(node.addr)) {
                n.id = node.id;
                n.last_seen_ms = node.last_seen_ms;
                return;
            }
        }
        if (self.table.items.len < self.cfg.max_table) {
            // A full table is survivable; skip the insert on OOM.
            self.table.append(self.alloc, node) catch {};
            return;
        }
        // Bounded table: replace the stalest entry.
        var oldest: usize = 0;
        for (self.table.items, 0..) |n, i| {
            if (n.last_seen_ms < self.table.items[oldest].last_seen_ms) oldest = i;
        }
        self.table.items[oldest] = node;
    }

    fn storePeer(self: *Dht, infohash: NodeId, entry: PeerEntry) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const gop = self.peers.getOrPut(self.alloc, infohash) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        // Coarse bound on tracked infohashes: when over budget, drop an
        // arbitrary hash (DHT state is self-refreshing).
        if (!gop.found_existing and self.peers.count() > self.cfg.max_tracked_infohashes) {
            var it = self.peers.iterator();
            if (it.next()) |victim| _ = self.peers.remove(victim.key_ptr.*);
        }
        const list = gop.value_ptr;
        for (list.items) |*p| {
            if (p.addr.eql(entry.addr)) {
                p.added_ms = entry.added_ms;
                return;
            }
        }
        if (list.items.len < self.cfg.max_peers_per_infohash) {
            list.append(self.alloc, entry) catch {};
            return;
        }
        var oldest: usize = 0;
        for (list.items, 0..) |p, i| {
            if (p.added_ms < list.items[oldest].added_ms) oldest = i;
        }
        list.items[oldest] = entry;
    }

    /// Copies up to `out.len` table nodes, nearest to `target` first.
    fn closestInto(self: *Dht, out: []RemoteNode, target: NodeId) usize {
        if (out.len == 0) return 0;
        self.mu.lockUncancelable(self.io);
        const n = @min(self.table.items.len, out.len);
        if (n == 0) {
            self.mu.unlock(self.io);
            return 0;
        }
        @memcpy(out[0..n], self.table.items[0..n]);
        self.mu.unlock(self.io);
        // `mu` is released above; the sort below takes no locks.
        var ctx: NodeCtx = .{ .target = target };
        std.mem.sort(RemoteNode, out[0..n], &ctx, nodeLess);
        return n;
    }

    fn localPeers(self: *Dht, arena: std.mem.Allocator, infohash: NodeId) error{OutOfMemory}![]PeerEntry {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const list = self.peers.getPtr(infohash) orelse return &.{};
        return arena.dupe(PeerEntry, list.items);
    }

    // ------------------------------------------------------------------
    // Tokens
    // ------------------------------------------------------------------

    fn tokenEpochOf(self: *Dht) i64 {
        return @divTrunc(nowMs(self.io), @as(i64, @intCast(self.cfg.token_epoch_ms)));
    }

    fn tokenForEpoch(self: *Dht, from: Addr, epoch: i64) Token {
        var content: [12 + 8 + 16 + 2]u8 = undefined;
        @memcpy(content[0..12], &self.secret);
        std.mem.writeInt(i64, content[12..20], epoch, .big);
        const len = from.bytes().len + 2;
        encodePeer(content[20..][0..len], from);
        var digest: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(content[0 .. 20 + len], &digest, .{});
        return digest[0..token_len].*;
    }

    /// `steps_back` epoch offsets; 0 is current, 1 the previous.
    fn makeToken(self: *Dht, from: Addr, steps_back: u8) Token {
        return self.tokenForEpoch(from, self.tokenEpochOf() - steps_back);
    }

    // ------------------------------------------------------------------
    // Mutable items (BEP 44)
    // ------------------------------------------------------------------

    /// Server side of `get`: token + nodes as usual, plus the stored
    /// (and separately re-verifiable) item when we have one for the
    /// target and it is newer than the requester's known `seq`.
    fn handleMutableGet(
        self: *Dht,
        arena: std.mem.Allocator,
        from: Addr,
        args: bencode.Value,
        tid: []const u8,
        out: *std.ArrayList(u8),
    ) QueryError!void {
        const target = try targetOf(args);
        const token = self.makeToken(from, 0);
        const near = try arena.alloc(RemoteNode, self.cfg.response_k);
        const n = self.closestInto(near, target);

        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(arena, .{ .key = @constCast("id"), .val = .{ .str = try arena.dupe(u8, &self.id) } });
        try kvs.append(arena, .{ .key = @constCast("token"), .val = .{ .str = try arena.dupe(u8, &token) } });
        try kvs.append(arena, .{ .key = @constCast(self.self_addr.nodesField()), .val = .{ .str = try arena.dupe(u8, try compactNodes(arena, near[0..n])) } });

        const known_seq: ?u64 = blk: {
            const q = dictGet(args, "seq");
            if (q != null and q.? == .int and q.?.int >= 0) {
                break :blk @as(u64, @intCast(q.?.int));
            }
            break :blk null;
        };
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.mutable.get(target)) |item| {
                if (known_seq == null or item.seq > known_seq.?) {
                    try kvs.append(arena, .{ .key = @constCast("k"), .val = .{ .str = try arena.dupe(u8, &item.pubkey) } });
                    try kvs.append(arena, .{ .key = @constCast("seq"), .val = .{ .int = @intCast(item.seq) } });
                    try kvs.append(arena, .{ .key = @constCast("sig"), .val = .{ .str = try arena.dupe(u8, &item.sig) } });
                    try kvs.append(arena, .{ .key = @constCast("v"), .val = .{ .str = try arena.dupe(u8, item.v) } });
                }
            }
        }
        const r: bencode.Value = .{ .dict = try kvs.toOwnedSlice(arena) };
        try appendResponse(arena, out, tid, r);
    }

    /// Server side of `put`: authenticate (sha1(k), signature over
    /// seq+v) and enforce sequence monotonicity, then store bounded.
    fn handleMutablePut(
        self: *Dht,
        arena: std.mem.Allocator,
        from: Addr,
        args: bencode.Value,
        tid: []const u8,
        out: *std.ArrayList(u8),
    ) QueryError!void {
        _ = from;
        const k_str = dictStr(args, "k") orelse return error.Malformed;
        if (k_str.len != bep44.pubkey_len) return error.BadPublicKey;
        var pubkey: [bep44.pubkey_len]u8 = undefined;
        @memcpy(&pubkey, k_str);

        const v = dictStr(args, "v") orelse return error.Malformed;
        if (v.len > bep44.value_max) {
            try appendError(arena, out, tid, 203, "value too large");
            return;
        }
        const seq_arg = dictGet(args, "seq") orelse return error.Malformed;
        if (seq_arg != .int or seq_arg.int < 0) return error.Malformed;
        const seq: u64 = @intCast(seq_arg.int);
        const sig_str = dictStr(args, "sig") orelse return error.Malformed;
        if (sig_str.len != bep44.sig_len) return error.BadSignature;

        var scratch: [bep44.value_max + 32]u8 = undefined;
        bep44.verifySeqValue(&pubkey, seq, v, sig_str[0..bep44.sig_len], &scratch) catch {
            try appendError(arena, out, tid, 203, "bad signature");
            return;
        };

        var key: [20]u8 = undefined;
        bep44.itemKeyForBytes(&key, &pubkey);
        const accepted = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.mutable.get(key)) |stored| {
                if (seq <= stored.seq) break :blk false;
            }
            const gop = self.mutable.getOrPut(self.alloc, key) catch break :blk false;
            if (!gop.found_existing) gop.value_ptr.* = .{ .pubkey = pubkey, .seq = seq, .v = &.{}, .sig = undefined };
            const stored = gop.value_ptr;
            if (stored.v.len > 0) self.alloc.free(stored.v);
            stored.v = self.alloc.dupe(u8, v) catch break :blk false;
            stored.seq = seq;
            stored.sig = sig_str[0..bep44.sig_len].*;
            // Bounded storage: when over budget, drop an arbitrary item;
            // publishers re-announce.
            if (self.mutable.count() > self.cfg.max_mutable_items) {
                var it = self.mutable.iterator();
                if (it.next()) |victim| {
                    if (!std.mem.eql(u8, &victim.key_ptr.*, &key)) {
                        if (victim.value_ptr.v.len > 0) self.alloc.free(victim.value_ptr.v);
                        _ = self.mutable.remove(victim.key_ptr.*);
                    }
                }
            }
            break :blk true;
        };
        if (!accepted) {
            try appendError(arena, out, tid, 203, "stale sequence");
            return;
        }
        const r = try pingReply(arena, self.id);
        try appendResponse(arena, out, tid, r);
    }

    /// Iterative closest-node walk for arbitrary 20-byte keys, driving
    /// `find_node` (used for BEP 44 put/get targeting).
    pub fn lookupClosestNodes(self: *Dht, target: NodeId) RpcError![]Addr {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const Cand = struct {
            addr: Addr,
            id: NodeId = [_]u8{0} ** node_id_len,
            queried: bool = false,
        };
        var cands: std.ArrayList(Cand) = .empty;
        var seen: std.AutoHashMapUnmanaged(Addr, void) = .empty;
        defer seen.deinit(arena);

        {
            const seed = try arena.alloc(RemoteNode, self.cfg.lookup_alpha * 4);
            const n = self.closestInto(seed, target);
            for (seed[0..n]) |node| {
                if (seen.contains(node.addr)) continue;
                try seen.put(arena, node.addr, {});
                try cands.append(arena, .{ .addr = node.addr });
            }
        }

        var round: usize = 0;
        while (round < self.cfg.lookup_max_rounds) : (round += 1) {
            if (trace_on) {
                var tb2: [64]u8 = undefined;
                const l2 = std.fmt.bufPrint(&tb2, "gt: lookup round {d} cands {d}\n", .{ round, cands.items.len }) catch "gt: lookup round\n";
                Io.File.writeStreamingAll(Io.File.stderr(), self.io, l2) catch {};
            }
            var ids: std.ArrayList(usize) = .empty;
            for (cands.items, 0..) |c, i| {
                if (!c.queried) try ids.append(arena, i);
            }
            if (ids.items.len == 0) break;
            const SortUQ = struct {
                items: []const Cand,
                target_key: NodeId,
                fn lessThan(sc: *const @This(), x: usize, y: usize) bool {
                    const cx = sc.items[x];
                    const cy = sc.items[y];
                    const zero: NodeId = [_]u8{0} ** node_id_len;
                    const kx = !std.mem.eql(u8, &cx.id, &zero);
                    const ky = !std.mem.eql(u8, &cy.id, &zero);
                    if (kx != ky) return kx;
                    return distCmp(sc.target_key, cx.id, cy.id) == .lt;
                }
            };
            const sort_ctx = SortUQ{ .items = cands.items, .target_key = target };
            std.mem.sort(usize, ids.items, &sort_ctx, SortUQ.lessThan);
            const batch = @min(self.cfg.lookup_alpha, ids.items.len);

            for (ids.items[0..batch]) |i| {
                cands.items[i].queried = true;
                var tgt_kv: [1]bencode.KV = undefined;
                tgt_kv[0] = .{ .key = @constCast("target"), .val = .{ .str = try arena.dupe(u8, &target) } };
                const args = try nodeIdArgs(arena, self.id, &tgt_kv);
                const resp = self.rpcCall(arena, cands.items[i].addr, "find_node", args, self.cfg.rpc_timeout_ms) catch |e| {
                    if (e == error.Timeout) self.evictNode(cands.items[i].addr);
                    continue;
                };
                const their_id = nodeIdOf(resp) catch continue;
                self.insertNode(.{ .id = their_id, .addr = cands.items[i].addr, .last_seen_ms = nowMs(self.io) });
                cands.items[i].id = their_id;
                if (dictGet(resp, self.self_addr.nodesField())) |nodes_field| {
                    if (nodes_field == .str) {
                        const parsed = try parseCompactNodes(arena, nodes_field.str, self.self_addr.ip6 != null);
                        for (parsed) |p| {
                            if (seen.contains(p.addr)) continue;
                            try seen.put(arena, p.addr, {});
                            try cands.append(arena, .{ .addr = p.addr });
                        }
                    }
                }
            }
        }

        // Responsive nodes first (ids are known), distance-ordered,
        // then unconfirmed candidates as fallbacks.
        const SortCtx = struct {
            target_key: NodeId,
            items: []const Cand,
            fn lessThan(sc: *const @This(), x: usize, y: usize) bool {
                return distCmp(sc.target_key, sc.items[x].id, sc.items[y].id) == .lt;
            }
        };
        var known_ids: std.ArrayList(usize) = .empty;
        var unconfirmed: std.ArrayList(usize) = .empty;
        for (cands.items, 0..) |c, i| {
            if (c.queried) {
                try known_ids.append(arena, i);
            } else {
                try unconfirmed.append(arena, i);
            }
        }
        const sctx = SortCtx{ .target_key = target, .items = cands.items };
        std.mem.sort(usize, known_ids.items, &sctx, SortCtx.lessThan);

        var result: std.ArrayList(Addr) = .empty;
        const zero_id: NodeId = [_]u8{0} ** node_id_len;
        for (known_ids.items) |i| {
            if (result.items.len >= self.cfg.response_k) break;
            if (cands.items[i].addr.eql(self.self_addr)) continue;
            if (std.mem.eql(u8, &cands.items[i].id, &zero_id)) continue;
            try result.append(arena, cands.items[i].addr);
        }
        for (unconfirmed.items) |i| {
            if (result.items.len >= self.cfg.response_k) break;
            if (cands.items[i].addr.eql(self.self_addr)) continue;
            try result.append(arena, cands.items[i].addr);
        }
        return try self.alloc.dupe(Addr, result.items);
    }

    /// Builds `{id: <node id>, ...extra}` argument dicts for queries
    /// that carry extra fields (find_node target, get/put payloads).
    fn nodeIdArgs(
        arena: std.mem.Allocator,
        self_id: NodeId,
        extra: []const bencode.KV,
    ) error{OutOfMemory}!bencode.Value {
        const id_slice = try arena.dupe(u8, &self_id);
        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(arena, .{ .key = @constCast("id"), .val = .{ .str = id_slice } });
        try kvs.appendSlice(arena, extra);
        return .{ .dict = try kvs.toOwnedSlice(arena) };
    }

    fn dictStrGet(v: bencode.Value, key: []const u8) ?[]const u8 {
        return dictStr(v, key);
    }
    fn putArgs(arena: std.mem.Allocator, kvs: *std.ArrayList(bencode.KV)) error{OutOfMemory}!bencode.Value {
        return .{ .dict = try kvs.toOwnedSlice(arena) };
    }

    /// Client side of BEP 44 `put`: stores a signed (k, seq, v, sig)
    /// item on the closest nodes for sha1(k). Returns how many nodes
    /// accepted the item.
    pub fn putItem(
        self: *Dht,
        pubkey_bytes: *const [bep44.pubkey_len]u8,
        seq: u64,
        v: []const u8,
        sig: *const [bep44.sig_len]u8,
    ) RpcError!usize {
        std.debug.assert(v.len <= bep44.value_max);
        var target: [20]u8 = undefined;
        bep44.itemKeyForBytes(&target, pubkey_bytes);

        if (trace_on) Io.File.writeStreamingAll(Io.File.stderr(), self.io, "gt: putItem looking up\n") catch {};
        const addresses = try self.lookupClosestNodes(target);
        if (trace_on) {
            var tb: [64]u8 = undefined;
            const line = std.fmt.bufPrint(&tb, "gt: putItem addrs {d}\n", .{addresses.len}) catch "gt: putItem addrs\n";
            Io.File.writeStreamingAll(Io.File.stderr(), self.io, line) catch {};
        }
        defer self.alloc.free(addresses);

        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var kvs: std.ArrayList(bencode.KV) = .empty;
        try kvs.append(arena, .{ .key = @constCast("id"), .val = .{ .str = try arena.dupe(u8, &self.id) } });
        try kvs.append(arena, .{ .key = @constCast("v"), .val = .{ .str = try arena.dupe(u8, v) } });
        try kvs.append(arena, .{ .key = @constCast("k"), .val = .{ .str = try arena.dupe(u8, pubkey_bytes) } });
        try kvs.append(arena, .{ .key = @constCast("seq"), .val = .{ .int = @intCast(seq) } });
        try kvs.append(arena, .{ .key = @constCast("sig"), .val = .{ .str = try arena.dupe(u8, sig) } });
        const args = try putArgs(arena, &kvs);

        // Publishers are authoritative for their items: keep a local
        // copy so `get` can serve it without a round trip even when
        // no DHT peer is reachable.
        self.storeMutableLocally(pubkey_bytes, seq, v, sig) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidResponse,
        };

        var ok: usize = 0;
        for (addresses) |addr| {
            // This peer just answered the lookup. A missing write ACK is
            // ambiguous. Leave eviction to read retries and maintenance.
            const resp = self.rpcCall(arena, addr, "put", args, self.cfg.rpc_timeout_ms) catch continue;
            const their_id = nodeIdOf(resp) catch continue;
            self.insertNode(.{ .id = their_id, .addr = addr, .last_seen_ms = nowMs(self.io) });
            ok += 1;
        }
        return ok;
    }

    /// Client side of BEP 44 `get`: iteratively query nodes for
    /// `target`, verify every response independently (sha1(k) ==
    /// target, signature over seq+v), and return the newest verified
    /// item, or null when none verifies. Caller frees via `bep44.freeItem`.
    pub fn getItem(self: *Dht, target: *const [20]u8) RpcError!?bep44.VerifiedItem {
        return self.getItemFrom(target, null);
    }

    /// Prefer a responder from this walk even if a previous UDP timeout
    /// evicted its route. All replies still require normal item verification.
    pub fn getItemFrom(self: *Dht, target: *const [20]u8, responder: ?Addr) RpcError!?bep44.VerifiedItem {
        var arena_state = std.heap.ArenaAllocator.init(self.alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var best: ?bep44.VerifiedItem = null;
        // `known` dedups candidates, `queried` remembers actual RPCs.
        var known: std.AutoHashMapUnmanaged(Addr, void) = .empty;
        var queried: std.AutoHashMapUnmanaged(Addr, void) = .empty;
        defer known.deinit(arena);
        defer queried.deinit(arena);

        // Our own store satisfies the query without a round trip: items
        // were authenticated on `put`.
        {
            self.mu.lockUncancelable(self.io);
            const local = self.mutable.get(target.*);
            if (local) |stored| {
                if (stored.v.len > 0) {
                    const owned = try self.alloc.dupe(u8, stored.v);
                    self.mu.unlock(self.io);
                    return .{ .pubkey = stored.pubkey, .seq = stored.seq, .sig = stored.sig, .v = owned };
                }
            }
            self.mu.unlock(self.io);
        }

        var candidates: std.ArrayList(Addr) = .empty;
        if (responder) |addr| {
            if (!addr.eql(self.self_addr)) {
                try known.put(arena, addr, {});
                try candidates.append(arena, addr);
            }
        }
        {
            const seed = try arena.alloc(RemoteNode, self.cfg.lookup_alpha * 4);
            const n0 = self.closestInto(seed, target.*);
            for (seed[0..n0]) |node| {
                if (node.addr.eql(self.self_addr) or known.contains(node.addr)) continue;
                try known.put(arena, node.addr, {});
                try candidates.append(arena, node.addr);
            }
        }

        // Stop the walk as soon as a verified value is in hand: the
        // fetcher wants an item, not full convergence. Continuing only
        // buys rounds against whatever nodes the responses advertise —
        // on a long-lived daemon that table contains dead helper
        // sockets, and this walk paid their serial 2 s timeouts with
        // zero benefit. Matches upstream's client, which stops at the
        // first verified match.
        var round: usize = 0;
        while (round < self.cfg.lookup_max_rounds and best == null) : (round += 1) {
            if (candidates.items.len == 0) break;
            const batch = @min(self.cfg.lookup_alpha, candidates.items.len);
            const batch_addrs = try arena.dupe(Addr, candidates.items[0..batch]);
            candidates.clearRetainingCapacity();
            for (batch_addrs) |addr| {
                if (queried.contains(addr)) continue;
                try queried.put(arena, addr, {});
                var tgt_kv: [2]bencode.KV = undefined;
                tgt_kv[0] = .{ .key = @constCast("target"), .val = .{ .str = try arena.dupe(u8, &target.*) } };
                tgt_kv[1] = .{ .key = @constCast("seq"), .val = .{ .int = 0 } };
                const args = try nodeIdArgs(arena, self.id, &tgt_kv);
                const resp = self.rpcCall(arena, addr, "get", args, self.cfg.rpc_timeout_ms) catch |e| {
                    if (e == error.Timeout) self.evictNode(addr);
                    continue;
                };
                const their_id = nodeIdOf(resp) catch continue;
                self.insertNode(.{ .id = their_id, .addr = addr, .last_seen_ms = nowMs(self.io) });
                if (dictGet(resp, self.self_addr.nodesField())) |nodes_field| {
                    if (nodes_field == .str) {
                        const parsed = try parseCompactNodes(arena, nodes_field.str, self.self_addr.ip6 != null);
                        for (parsed) |p| {
                            if (p.addr.eql(self.self_addr) or known.contains(p.addr)) continue;
                            try known.put(arena, p.addr, {});
                            try candidates.append(arena, p.addr);
                        }
                    }
                }
                // Verify independently: k hashes to target, signature
                // covers seq + v under k.
                const k_field = dictStrGet(resp, "k") orelse continue;
                if (k_field.len != bep44.pubkey_len) continue;
                const v_field = dictStrGet(resp, "v") orelse continue;
                const seq_field = dictGet(resp, "seq") orelse continue;
                const sig_field = dictStrGet(resp, "sig") orelse continue;
                if (seq_field != .int or seq_field.int < 0) continue;
                if (v_field.len > bep44.value_max or sig_field.len != bep44.sig_len) continue;
                var key_check: [20]u8 = undefined;
                bep44.itemKeyForBytes(&key_check, k_field[0..bep44.pubkey_len]);
                if (!std.mem.eql(u8, &key_check, &target.*)) continue;
                var scratch: [bep44.value_max + 32]u8 = undefined;
                bep44.verifySeqValue(
                    k_field[0..bep44.pubkey_len],
                    @intCast(seq_field.int),
                    v_field,
                    sig_field[0..bep44.sig_len],
                    &scratch,
                ) catch continue;
                const seq_num: u64 = @intCast(seq_field.int);
                if (best != null and seq_num <= best.?.seq) continue;
                if (best != null) bep44.freeItem(best.?, self.alloc);
                best = .{
                    .pubkey = k_field[0..bep44.pubkey_len].*,
                    .seq = seq_num,
                    .sig = sig_field[0..bep44.sig_len].*,
                    .v = try self.alloc.dupe(u8, v_field),
                };
            }
        }
        return best;
    }

    /// Stores a mutable item node-side only. Callers must have
    /// authenticated the tuple (this checks the signature too, so
    /// it is safe to call with untrusted data).
    pub fn storeMutableLocally(
        self: *Dht,
        pubkey_bytes: *const [bep44.pubkey_len]u8,
        seq: u64,
        v: []const u8,
        sig: *const [bep44.sig_len]u8,
    ) bep44.AuthError!void {
        var scratch: [bep44.value_max + 32]u8 = undefined;
        try bep44.verifySeqValue(pubkey_bytes, seq, v, sig, &scratch);
        var key: [20]u8 = undefined;
        bep44.itemKeyForBytes(&key, pubkey_bytes);
        const value = try self.alloc.dupe(u8, v);
        errdefer self.alloc.free(value);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const gop = try self.mutable.getOrPut(self.alloc, key);
        if (gop.found_existing) {
            if (seq <= gop.value_ptr.seq) return error.SequenceNotAdvancing;
            self.alloc.free(gop.value_ptr.v);
        }
        gop.value_ptr.* = .{ .pubkey = pubkey_bytes.*, .seq = seq, .v = value, .sig = sig.* };
    }

    pub fn verifyToken(self: *Dht, from: Addr, provided: []const u8) bool {
        if (provided.len != token_len) return false;
        const epoch = self.tokenEpochOf();
        const cur = self.tokenForEpoch(from, epoch);
        const prev = self.tokenForEpoch(from, epoch - 1);
        return std.mem.eql(u8, provided, &cur) or std.mem.eql(u8, provided, &prev);
    }
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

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

fn nodeIdOf(v: bencode.Value) MsgError!NodeId {
    const id = dictStr(v, "id") orelse return error.Malformed;
    if (id.len != node_id_len) return error.Malformed;
    return id[0..node_id_len].*;
}

fn targetOf(v: bencode.Value) MsgError!NodeId {
    const t = dictStr(v, "target") orelse return error.Malformed;
    if (t.len != node_id_len) return error.Malformed;
    return t[0..node_id_len].*;
}

fn infoHashOf(v: bencode.Value) MsgError!NodeId {
    const id = dictStr(v, "info_hash") orelse return error.Malformed;
    if (id.len != node_id_len) return error.Malformed;
    return id[0..node_id_len].*;
}

const NodeCtx = struct {
    target: NodeId,
};

fn nodeLess(ctx: *const NodeCtx, a: RemoteNode, b: RemoteNode) bool {
    return distCmp(ctx.target, a.id, b.id) == .lt;
}

const CandCtx = struct {
    target: NodeId,
    cands: []const Candidate,
};

fn candLess(ctx: *const CandCtx, x: usize, y: usize) bool {
    const px = ctx.cands[x].priority;
    const py = ctx.cands[y].priority;
    if (px != py) return px;
    return distCmp(ctx.target, ctx.cands[x].id, ctx.cands[y].id) == .lt;
}

/// xor distance ordering: smaller is closer.
fn distCmp(target: NodeId, x: NodeId, y: NodeId) std.math.Order {
    for (0..node_id_len) |i| {
        const dx = x[i] ^ target[i];
        const dy = y[i] ^ target[i];
        if (dx != dy) return if (dx < dy) .lt else .gt;
    }
    return .eq;
}

/// Drops `self_addr` from a candidate list in-place; used so responses
/// never hand a node its own address back.
fn withoutSelf(nodes: []RemoteNode, exclude: Addr) []RemoteNode {
    var m: usize = 0;
    for (nodes) |n| {
        if (n.addr.eql(exclude)) continue;
        nodes[m] = n;
        m += 1;
    }
    return nodes[0..m];
}

fn addCandidate(
    arena: std.mem.Allocator,
    cands: *std.ArrayList(Candidate),
    cand_idx: *std.AutoHashMapUnmanaged(Addr, usize),
    addr: Addr,
    id: NodeId,
    skip: ?Addr,
) error{OutOfMemory}!void {
    if (cand_idx.contains(addr)) return;
    if (skip) |s| {
        if (s.eql(addr)) return;
    }
    const i = cands.items.len;
    try cands.append(arena, .{ .addr = addr, .id = id });
    try cand_idx.put(arena, addr, i);
}

// ---------------------------------------------------------------------------
// KRPC encoding
// ---------------------------------------------------------------------------

fn appendQuery(
    arena: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tid: []const u8,
    method: []const u8,
    args: bencode.Value,
    read_only: bool,
) bencode.EncodeError!void {
    const t = try arena.dupe(u8, tid);
    const q = try arena.dupe(u8, method);
    const fields = [_]bencode.KV{
        .{ .key = "t", .val = .{ .str = t } },
        .{ .key = "y", .val = .{ .str = "q" } },
        .{ .key = "q", .val = .{ .str = q } },
        .{ .key = "a", .val = args },
        .{ .key = "ro", .val = .{ .int = 1 } },
    };
    const v: bencode.Value = .{ .dict = fields[0..if (read_only) fields.len else fields.len - 1] };
    const bytes = try bencode.encode(arena, v, false);
    try out.appendSlice(arena, bytes);
}

fn appendResponse(
    arena: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tid: []const u8,
    r_value: bencode.Value,
) bencode.EncodeError!void {
    const t = try arena.dupe(u8, tid);
    const v: bencode.Value = .{ .dict = &[_]bencode.KV{
        .{ .key = "t", .val = .{ .str = t } },
        .{ .key = "y", .val = .{ .str = "r" } },
        .{ .key = "r", .val = r_value },
    } };
    const bytes = try bencode.encode(arena, v, false);
    try out.appendSlice(arena, bytes);
}

fn appendError(
    arena: std.mem.Allocator,
    out: *std.ArrayList(u8),
    tid: []const u8,
    code: i64,
    text: []const u8,
) bencode.EncodeError!void {
    const t = try arena.dupe(u8, tid);
    const text_slice = try arena.dupe(u8, text);
    const v: bencode.Value = .{ .dict = &[_]bencode.KV{
        .{ .key = "t", .val = .{ .str = t } },
        .{ .key = "y", .val = .{ .str = "e" } },
        .{ .key = "e", .val = .{ .list = &[_]bencode.Value{
            .{ .int = code },
            .{ .str = text_slice },
        } } },
    } };
    const bytes = try bencode.encode(arena, v, false);
    try out.appendSlice(arena, bytes);
}

fn pingReply(arena: std.mem.Allocator, id: NodeId) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "id", .val = .{ .str = id_slice } },
    }) };
}

fn findNodeReply(arena: std.mem.Allocator, id: NodeId, nodes: []const u8, field: []const u8) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    const nodes_slice = try arena.dupe(u8, nodes);
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "id", .val = .{ .str = id_slice } },
        .{ .key = field, .val = .{ .str = nodes_slice } },
    }) };
}

fn getPeersReply(
    arena: std.mem.Allocator,
    id: NodeId,
    token: Token,
    values: []const bencode.Value,
    nodes: []const u8,
    hint: ?NodeId,
    field: []const u8,
) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    const token_slice = try arena.dupe(u8, &token);
    var kvs: std.ArrayList(bencode.KV) = .empty;
    try kvs.append(arena, .{ .key = "id", .val = .{ .str = id_slice } });
    try kvs.append(arena, .{ .key = "token", .val = .{ .str = token_slice } });
    if (hint) |root| try kvs.append(arena, .{ .key = "gt_profile", .val = .{ .str = try arena.dupe(u8, &root) } });
    if (values.len > 0) {
        try kvs.append(arena, .{ .key = "values", .val = .{ .list = values } });
    } else {
        const nodes_slice = try arena.dupe(u8, nodes);
        try kvs.append(arena, .{ .key = field, .val = .{ .str = nodes_slice } });
    }
    return .{ .dict = try kvs.toOwnedSlice(arena) };
}

fn pingArgs(arena: std.mem.Allocator, id: NodeId) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    // The KV array itself must live in the arena too: a stack literal
    // would die with this frame while the Value escapes it.
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "id", .val = .{ .str = id_slice } },
    }) };
}

fn getPeersArgs(arena: std.mem.Allocator, id: NodeId, infohash: NodeId) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    const info_slice = try arena.dupe(u8, &infohash);
    // See pingArgs: the KV array must outlive this frame.
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "id", .val = .{ .str = id_slice } },
        .{ .key = "info_hash", .val = .{ .str = info_slice } },
    }) };
}

fn announceArgs(
    arena: std.mem.Allocator,
    id: NodeId,
    infohash: NodeId,
    port: u16,
    token: Token,
) bencode.EncodeError!bencode.Value {
    const id_slice = try arena.dupe(u8, &id);
    const info_slice = try arena.dupe(u8, &infohash);
    const token_slice = try arena.dupe(u8, &token);
    // See pingArgs: the KV array must outlive this frame.
    return .{ .dict = try arena.dupe(bencode.KV, &[_]bencode.KV{
        .{ .key = "id", .val = .{ .str = id_slice } },
        .{ .key = "info_hash", .val = .{ .str = info_slice } },
        .{ .key = "port", .val = .{ .int = port } },
        .{ .key = "token", .val = .{ .str = token_slice } },
    }) };
}

fn compactNodes(arena: std.mem.Allocator, nodes: []const RemoteNode) error{OutOfMemory}![]u8 {
    if (nodes.len == 0) return &.{};
    const stride = node_id_len + nodes[0].addr.bytes().len + 2;
    const out = try arena.alloc(u8, nodes.len * stride);
    for (nodes, 0..) |n, i| {
        const record = out[i * stride ..][0..stride];
        @memcpy(record[0..node_id_len], &n.id);
        encodePeer(record[node_id_len..], n.addr);
    }
    return out;
}

fn encodePeer(out: []u8, addr: Addr) void {
    const ip = addr.bytes();
    @memcpy(out[0..ip.len], ip);
    std.mem.writeInt(u16, out[ip.len..][0..2], addr.port, .big);
}

fn compactPeerValues(arena: std.mem.Allocator, entries: []const PeerEntry, relayed: bool) error{OutOfMemory}![]bencode.Value {
    const out = try arena.alloc(bencode.Value, entries.len);
    for (entries, 0..) |e, i| {
        const bytes = try arena.alloc(u8, e.addr.bytes().len + 2);
        encodePeer(bytes, if (relayed) .{ .port = e.addr.port } else e.addr);
        out[i] = .{ .str = bytes };
    }
    return out;
}

fn parseCompactNodes(arena: std.mem.Allocator, bytes: []const u8, v6: bool) error{OutOfMemory}![]ParsedNode {
    const stride: usize = if (v6) 38 else compact_node_len;
    const out = try arena.alloc(ParsedNode, bytes.len / stride);
    for (out, 0..) |*n, i| {
        const chunk = bytes[i * stride ..][0..stride];
        n.* = .{ .id = chunk[0..node_id_len].*, .addr = parseCompactPeer(chunk[node_id_len..]) orelse unreachable };
    }
    return out;
}

fn parseCompactPeer(bytes: []const u8) ?Addr {
    return switch (bytes.len) {
        6 => .{ .ip = bytes[0..4].*, .port = std.mem.readInt(u16, bytes[4..6], .big) },
        18 => .{ .ip6 = bytes[0..16].*, .port = std.mem.readInt(u16, bytes[16..18], .big) },
        else => null,
    };
}

// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "krpc query and response roundtrip" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const test_id: NodeId = [_]u8{1} ++ [_]u8{0} ** 19;
    var out: std.ArrayList(u8) = .empty;
    try appendQuery(arena, &out, "t1", "ping", try pingArgs(arena, test_id), false);

    const v = try bencode.decode(arena, out.items);
    try testing.expectEqualStrings("q", dictStr(v, "y").?);
    try testing.expectEqualStrings("ping", dictStr(v, "q").?);
    try testing.expectEqualStrings("t1", dictStr(v, "t").?);
    const their_id = try nodeIdOf(dictGet(v, "a").?);
    try testing.expectEqual(test_id[0], their_id[0]);

    var r_out: std.ArrayList(u8) = .empty;
    try appendResponse(arena, &r_out, "t1", try pingReply(arena, their_id));
    const rv = try bencode.decode(arena, r_out.items);
    try testing.expectEqualStrings("r", dictStr(rv, "y").?);
    const rid = try nodeIdOf(dictGet(rv, "r").?);
    try testing.expectEqual(test_id[0], rid[0]);

    var e_out: std.ArrayList(u8) = .empty;
    try appendError(arena, &e_out, "t1", 203, "bad token");
    const ev = try bencode.decode(arena, e_out.items);
    try testing.expectEqualStrings("e", dictStr(ev, "y").?);
    const e_list = dictGet(ev, "e").?;
    try testing.expectEqual(@as(i64, 203), e_list.list[0].int);
    try testing.expectEqualStrings("bad token", e_list.list[1].str);
}

test "compact nodes and peers roundtrip" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const nodes = [_]RemoteNode{
        .{ .id = [_]u8{1} ++ [_]u8{2} ** 19, .addr = .{ .ip = .{ 127, 0, 0, 1 }, .port = 6881 }, .last_seen_ms = 0 },
        .{ .id = [_]u8{2} ++ [_]u8{3} ** 19, .addr = .{ .ip = .{ 192, 168, 0, 2 }, .port = 30000 }, .last_seen_ms = 0 },
    };
    const bytes = try compactNodes(arena, &nodes);
    try testing.expectEqual(nodes.len * compact_node_len, bytes.len);
    const parsed = try parseCompactNodes(arena, bytes, false);
    try testing.expectEqual(@as(usize, 2), parsed.len);
    try testing.expectEqual(@as(u16, 6881), parsed[0].addr.port);
    try testing.expectEqual(nodes[1].id[0], parsed[1].id[0]);
    try testing.expectEqual(@as(u8, 192), parsed[1].addr.ip[0]);

    // Trailing partial node is dropped, not fatal.
    const padded = try arena.dupe(u8, bytes[0 .. bytes.len - 5]);
    const parsed2 = try parseCompactNodes(arena, padded, false);
    try testing.expectEqual(@as(usize, 1), parsed2.len);

    const entries = [_]PeerEntry{
        .{ .addr = .{ .ip = .{ 10, 0, 0, 1 }, .port = 4444 }, .added_ms = 0 },
        .{ .addr = .{ .ip = .{ 10, 0, 0, 2 }, .port = 5555 }, .added_ms = 0 },
    };
    const vals = try compactPeerValues(arena, &entries, false);
    const back = parseCompactPeer(vals[0].str).?;
    try testing.expectEqual(@as(u16, 4444), back.port);
    const junk = parseCompactPeer("abc");
    try testing.expect(junk == null);
}

test "token rotation and expiry" {
    const io = testing.io;
    var dht = try Dht.init(
        testing.allocator,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .token_epoch_ms = 1 }, // tiny epochs exercise the rotation window
    );
    defer dht.deinit();

    const from = Addr{ .ip = .{ 127, 0, 0, 1 }, .port = 6881 };
    const tok = dht.makeToken(from, 0);
    try testing.expect(dht.verifyToken(from, &tok));
    const prev = dht.makeToken(from, 1);
    try testing.expect(dht.verifyToken(from, &prev));
    const stale = dht.makeToken(from, 2);
    try testing.expect(!dht.verifyToken(from, &stale));
    const other = Addr{ .ip = .{ 127, 0, 0, 1 }, .port = 6882 };
    try testing.expect(!dht.verifyToken(other, &tok));
    try testing.expect(!dht.verifyToken(from, "bad-tok"));
}

test "maintenance sweep evicts a node that stops answering" {
    const io = testing.io;
    const cfg: Config = .{
        .rpc_timeout_ms = 300,
        .recv_drain_ms = 40,
        .rpc_poll_ms = 4,
        .maintenance_interval_ms = 200,
        .maintenance_probe_timeout_ms = 300,
    };
    var node_a = try Dht.init(
        testing.allocator,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        cfg,
    );
    defer node_a.deinit();
    var node_b = try Dht.init(
        testing.allocator,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        cfg,
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    // B's table learns A through the bootstrap ping.
    const a_addr = Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_a.self_addr.port };
    const boot = try node_b.bootstrap(&[_]Addr{a_addr});
    try testing.expectEqual(@as(usize, 1), boot);
    try testing.expectEqual(@as(usize, 1), node_b.tableSize());

    // A goes silent; B's sweep probes it, gets nothing, and evicts it.
    node_a.stop();
    var waited: usize = 0;
    while (node_b.tableSize() != 0 and waited < 80) : (waited += 1) {
        io.sleep(.{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake) catch {};
    }
    try testing.expectEqual(@as(usize, 0), node_b.tableSize());
}

test "bootstrap retries a lost first ping and learns the only catalog peer" {
    const DropFirst = struct {
        fn serve(peer: *Dht) void {
            var buffer: [2048]u8 = undefined;
            const wait: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };
            _ = peer.socket.receiveTimeout(peer.io, &buffer, wait) catch return;
            const second = peer.socket.receiveTimeout(peer.io, &buffer, wait) catch return;
            peer.handleDatagram(second.from, second.data) catch return;
        }
    };
    const addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var peer = try Dht.init(testing.allocator, testing.io, addr, .{});
    defer peer.deinit();
    var publisher = try Dht.init(testing.allocator, testing.io, addr, .{ .rpc_timeout_ms = 200 });
    defer publisher.deinit();
    try publisher.start();
    const thread = try std.Thread.spawn(.{}, DropFirst.serve, .{&peer});
    defer thread.join();
    try testing.expectEqual(@as(usize, 1), try publisher.bootstrap(&.{peer.self_addr}));
    try testing.expectEqual(@as(usize, 1), publisher.tableSize());
    try testing.expectEqual(@as(usize, 1), peer.tableSize());
}

test "two nodes: bootstrap, announce, getPeers" {
    const io = testing.io;
    const cfg: Config = .{
        .rpc_timeout_ms = 400,
        .recv_drain_ms = 100,
        .rpc_poll_ms = 4,
    };
    var node_a = try Dht.init(
        testing.allocator,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        cfg,
    );
    defer node_a.deinit();
    var node_b = try Dht.init(
        testing.allocator,
        io,
        net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) },
        cfg,
    );
    defer node_b.deinit();
    try node_a.start();
    try node_b.start();

    // A learns of B only through its address; after the bootstrap ping
    // both tables know each other.
    const b_addr = Addr{ .ip = .{ 127, 0, 0, 1 }, .port = node_b.self_addr.port };
    const boot = try node_a.bootstrap(&[_]Addr{b_addr});
    try testing.expectEqual(@as(usize, 1), boot);

    // A announces a commit-shaped infohash with its peer-wire port.
    const infohash: NodeId = [_]u8{0x2a} ++ [_]u8{0} ** 19;
    const announced = try node_a.announcePeer(infohash, 30000);
    try testing.expect(announced >= 1);

    // B must now serve A's presence for that hash. The announce path
    // uses full iterative lookups (token collection), not the fetch
    // fast path.
    const res = try node_b.getPeers(infohash, false);
    defer node_b.freeResult(res);
    try testing.expect(res.peers.len >= 1);
    var found = false;
    for (res.peers) |p| {
        if (p.addr.port == 30000) found = true;
    }
    try testing.expect(found);
}

test "read-only helpers learn the publisher without entering its routing table" {
    const io = testing.io;
    const addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    var publisher = try Dht.init(testing.allocator, io, addr, .{});
    defer publisher.deinit();
    var reader = try Dht.init(testing.allocator, io, addr, .{ .read_only = true });
    defer reader.deinit();
    try publisher.start();
    try reader.start();
    try testing.expectEqual(@as(usize, 1), try reader.bootstrap(&.{publisher.self_addr}));
    try testing.expectEqual(@as(usize, 1), reader.tableSize());
    try testing.expectEqual(@as(usize, 0), publisher.tableSize());
}

test "IPv6 compact peers, nodes and bracketed bootstrap endpoints" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const endpoint = try Addr.parse("[2001:db8::1234]:4567");
    try testing.expectError(error.BadBootstrap, Addr.parse("2001:db8::1234:4567"));
    try testing.expectError(error.BadBootstrap, parseAddrList(arena, "[::1]:80,127.0.0.1:81"));
    const bytes = try compactNodes(arena, &.{.{ .id = @splat(1), .addr = endpoint, .last_seen_ms = 0 }});
    try testing.expectEqual(@as(usize, 38), bytes.len);
    const nodes = try parseCompactNodes(arena, bytes, true);
    try testing.expect(nodes[0].addr.eql(endpoint));
    try testing.expect(parseCompactPeer(bytes[20..]).?.eql(endpoint));
}

test "relay handles reads without learning routes and refuses mutations" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var node = try Dht.init(testing.allocator, testing.io, .{ .ip4 = net.Ip4Address.loopback(0) }, .{});
    defer node.deinit();
    var out: std.ArrayList(u8) = .empty;
    const args = try pingArgs(arena, @splat(3));
    try appendQuery(arena, &out, "ab", "ping", args, false);
    const reply = try node.relayReply(arena, out.items);
    try testing.expect(reply.len > 0);
    try testing.expectEqual(@as(usize, 0), node.tableSize());
    for ([_][]const u8{ "announce_peer", "put" }) |method| {
        out.clearRetainingCapacity();
        try appendQuery(arena, &out, "ab", method, args, false);
        try testing.expectError(error.Malformed, node.relayReply(arena, out.items));
    }
}
