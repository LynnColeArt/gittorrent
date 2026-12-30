//! gt — GitTorrent, ported to Zig.
//!
//! A native reimplementation of cjb/GitTorrent v0.1.9: peer-to-peer
//! sharing of git repositories announced on the BitTorrent mainline
//! DHT. See docs/STUDY.md for the protocol analysis and docs/PLAN.md
//! for the milestone plan.

const std = @import("std");
const Io = std.Io;
const bencode = @import("bencode.zig");
const magnet = @import("magnet.zig");
const project_mod = @import("project.zig");
const profile_mod = @import("profile.zig");
const helper = @import("helper.zig");
const bep44 = @import("bep44.zig");
const dht_mod = @import("dht.zig");
const privacy = @import("privacy.zig");

pub const version = "0.1.0";

const usage_text =
    \\gt — GitTorrent, ported to Zig (upstream: cjb/GitTorrent, MIT)
    \\
    \\subcommands:
    \\  help            show this text
    \\  version         print the version
    \\  daemon          serve local git repos over GitTorrent (planned: M5)
    \\  fetch           fetch a repo over GitTorrent (planned: M5)
    \\  magnet latest   print the current magnet for a served repo
    \\                  gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]
    \\  magnet release  print a release magnet for a tag
    \\                  gt magnet release <user-key> <repo> <tag> [--via host:port]
    \\  magnet-clone    clone a pack torrent by magnet
    \\                  gt magnet-clone <magnet> <target-dir>
    \\  discover        list public projects or filter by name [QUERY] [--via IP:PORT] [--json]
    \\  project         signed project descriptors (self-identifying
    \\                  projects; ordinary trackers stay ignorant)
    \\                  gt project publish <name> <head-sha> [--pack ref=xt]... [--vis v]
    \\                  gt project show <project-key> [--via host:port]
    \\  actor           actor-keyed profile discovery (T1): an actor's
    \\                  hubnot profile root is derivable from the actor's
    \\                  public key alone
    \\                  gt actor root <actor-public-key 64 hex>
    \\  pusher-key      print the ed25519 public key of a pusher seed:
    \\                  the helper signs publications with the same
    \\                  seed file (GT_PUSHER_KEY_FILE)
    \\                  gt pusher-key <seed-file 32 raw bytes>
    \\  x25519-key      print the X25519 public key of a member's
    \\                  ed25519 actor seed: the value a private swarm's
    \\                  gittorrent-shares file lists (helpers open the
    \\                  keyring with the same seed via GT_X25519_KEY_FILE)
    \\                  gt x25519-key <seed-file 32 raw bytes>
    \\
    \\Magnet clones bootstrap via GT_BOOTSTRAP (or --via). A magnet with
    \\x.gt.u=<publisher key> is cross-verified against that publisher's
    \\signed profile before anything transfers.
    \\
;

fn emit(io: std.Io, file: std.Io.File, data: []const u8) void {
    std.Io.File.writeStreamingAll(file, io, data) catch {};
}

/// `gt magnet latest|release ...` and `gt magnet-clone <magnet> <dir>`.
/// Publish forms print exactly one magnet line on stdout; diagnostics
/// go to stderr so pipelines stay clean.
fn magnetMain(init: std.process.Init, cmd: []const u8, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();
    const alloc = init.gpa;
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var positionals: std.ArrayList([]const u8) = .empty;
    var via: ?[]const u8 = null;
    var refname: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--via")) {
            via = args.next() orelse return failUsage(io, "--via needs a host:port");
            continue;
        }
        if (std.mem.eql(u8, arg, "--ref")) {
            refname = args.next() orelse return failUsage(io, "--ref needs a refname");
            continue;
        }
        positionals.append(arena, arg) catch return error.OutOfMemory;
    }
    const bootstrap_raw: []const u8 = via orelse (if (init.environ_map.get("GT_BOOTSTRAP")) |v| v else "");

    if (std.mem.eql(u8, cmd, "magnet-clone")) {
        if (positionals.items.len != 2) {
            return failUsage(io, "usage: gt magnet-clone <magnet-uri> <target-dir>");
        }
        const outcome = magnet.cloneFromMagnet(alloc, io, arena, positionals.items[0], positionals.items[1], bootstrap_raw) catch |e| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "gt: magnet-clone failed: {any}\n", .{e}) catch "gt: magnet-clone failed\n";
            emit(io, stderr, msg);
            std.process.exit(1);
        };
        if (outcome.publisher_verified) {
            emit(io, stderr, "gt: magnet-clone ok (publisher verified against signed profile)\n");
        } else {
            emit(io, stderr, "gt: magnet-clone ok (publisher unverified; bytes git-checked, origin anonymous)\n");
        }
        if (outcome.head_hex) |h| {
            var buf: [8192]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "gt: head {s} at {s}\n", .{
                outcome.refname orelse "?", h[0..],
            }) catch "";
            emit(io, stderr, msg);
        }
        return;
    }

    // The form word is the first positional after the `magnet` command.
    if (positionals.items.len < 1) {
        return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]\n       gt magnet release <user-key> <repo> <tag> [--via host:port]");
    }
    const form = positionals.items[0];
    if (std.mem.eql(u8, form, "magnet-clone")) {
        return failUsage(io, "usage: gt magnet-clone <magnet-uri> <target-dir>");
    }
    if (positionals.items.len < 3) {
        return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]\n       gt magnet release <user-key> <repo> <tag> [--via host:port]");
    }
    const key_arg = positionals.items[1];
    if (key_arg.len != 40) {
        return failUsage(io, "user key must be 40 hex characters");
    }
    for (key_arg) |c| {
        if (!std.ascii.isHex(c)) return failUsage(io, "user key must be 40 hex characters");
    }
    // The profile layer wants the 40 hex characters themselves.
    var key_hex: [40]u8 = key_arg[0..40].*;
    const repo = positionals.items[2];

    var chosen_ref: ?[]const u8 = null;
    if (std.mem.eql(u8, form, "release")) {
        if (positionals.items.len != 4) {
            return failUsage(io, "usage: gt magnet release <user-key> <repo> <tag>");
        }
        chosen_ref = std.fmt.allocPrint(arena, "refs/tags/{s}", .{positionals.items[3]}) catch return error.OutOfMemory;
    } else if (std.mem.eql(u8, form, "latest")) {
        if (positionals.items.len != 3) {
            return failUsage(io, "usage: gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]");
        }
        chosen_ref = refname; // may be null: HEAD, then branches, then tags
    } else {
        return failUsage(io, "gt magnet form must be 'latest' or 'release'");
    }
    if (bootstrap_raw.len == 0) {
        return failUsage(io, "no bootstrap: pass --via host:port or set GT_BOOTSTRAP");
    }

    const res = magnet.publish(alloc, io, arena, &key_hex, repo, chosen_ref, bootstrap_raw) catch |e| {
        var buf: [96]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "gt: magnet publish failed: {any}\n", .{e}) catch "gt: magnet publish failed\n";
        emit(io, stderr, msg);
        std.process.exit(1);
    };
    // stdout: exactly one line.
    emit(io, stdout, res.magnet);
    emit(io, stdout, "\n");
    var buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "gt: magnet ready head={s} ref={s} xt={s}\n", .{
        res.head_hex[0..], res.refname, res.infohash_hex[0..],
    }) catch "";
    emit(io, stderr, msg);
}


/// `gt project publish|show` -- signed project descriptors under a
/// purpose-derived BEP 44 item (see src/project.zig). Publishing uses
/// the same identity/seq files as gittorrentd so sequences stay
/// monotonic across processes; ordinary trackers never see any of it,
/// while anyone with the DHT can verify.
fn projectMain(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();
    const alloc = init.gpa;
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var positionals: std.ArrayList([]const u8) = .empty;
    var via: ?[]const u8 = null;
    var vis_arg: []const u8 = "public";
    var handle_arg: ?[]const u8 = null;
    var packs: std.ArrayList(project_mod.PackRef) = .empty;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--via")) {
            via = args.next() orelse return failUsage(io, "--via needs a host:port");
            continue;
        }
        if (std.mem.eql(u8, arg, "--handle")) {
            handle_arg = args.next() orelse return failUsage(io, "--handle needs a stable project handle");
            continue;
        }
        if (std.mem.eql(u8, arg, "--vis")) {
            vis_arg = args.next() orelse return failUsage(io, "--vis needs public|unlisted|private");
            continue;
        }
        if (std.mem.eql(u8, arg, "--pack")) {
            const spec = args.next() orelse return failUsage(io, "--pack needs <ref>=<40-hex-infohash>");
            const eq = std.mem.indexOfScalar(u8, spec, '=') orelse return failUsage(io, "--pack needs <ref>=<40-hex-infohash>");
            if (spec.len - eq - 1 != 40) return failUsage(io, "--pack infohash must be 40 hex characters");
            const refname = try arena.dupe(u8, spec[0..eq]);
            var ih: [40]u8 = undefined;
            @memcpy(&ih, spec[eq + 1 ..][0..40]);
            try packs.append(arena, .{ .refname = refname, .infohash_hex = ih });
            continue;
        }
        positionals.append(arena, arg) catch return error.OutOfMemory;
    }
    const bootstrap_raw: []const u8 = via orelse (if (init.environ_map.get("GT_BOOTSTRAP")) |v| v else "");
    if (bootstrap_raw.len == 0) {
        return failUsage(io, "no bootstrap: pass --via host:port or set GT_BOOTSTRAP");
    }

    const map = init.environ_map;
    const identity_path: []const u8 = map.get("GT_IDENTITY_FILE") orelse ".gt-identity";
    const state_path: []const u8 = map.get("GT_STATE_FILE") orelse ".gt-seqs.txt";

    if (std.mem.eql(u8, positionals.items[0], "publish")) {
        if (positionals.items.len != 3) {
            return failUsage(io, "usage: gt project publish <name> <head-sha>");
        }
        const name = positionals.items[1];
        const head_arg = positionals.items[2];
        if (head_arg.len != 40) return failUsage(io, "head-sha must be 40 hex characters");
        for (head_arg) |c| {
            if (!std.ascii.isHex(c)) return failUsage(io, "head-sha must be 40 hex characters");
        }
        var head: [40]u8 = head_arg[0..40].*;

        // The identity seed must exist: a silent fresh seed would fork
        // the project identity. gittorrentd creates it on first run.
        const fs = Io.Dir.cwd();
        const seed_file = fs.openFile(io, identity_path, .{ .mode = .read_only }) catch {
            return failUsage(io, "no identity: run gittorrentd first (GT_IDENTITY_FILE missing)");
        };
        var seed: [32]u8 = undefined;
        {
            var rbuf: [64]u8 = undefined;
            var reader = seed_file.reader(io, &rbuf);
            // readSliceAll errors (EndOfStream) on a truncated seed
            // file, which covers the length check.
            reader.interface.readSliceAll(&seed) catch {
                return failUsage(io, "identity file unreadable or truncated");
            };
            seed_file.close(io);
        }
        const identity = bep44.Identity{ .master_seed = seed };

        // The handle is the per-project derivation context: stable for
        // the project's lifetime, unique per project under one seed.
        const handle = handle_arg orelse blk: {
            var slug: []const u8 = name;
            var cleaned: [64]u8 = undefined;
            var n: usize = 0;
            for (name) |c| {
                if (n >= cleaned.len) break;
                cleaned[n] = if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_')
                    std.ascii.toLower(c)
                else
                    '-';
                n += 1;
            }
            slug = cleaned[0..n];
            break :blk slug;
        };

        var store = profile_mod.SeqStore.init(alloc, io, state_path);
        store.load() catch {};
        defer store.map.deinit(alloc);

        var slot: ?*dht_mod.Dht = null;
        defer if (slot) |n| {
            n.stop();
            n.deinit();
            alloc.destroy(n);
        };
        helper.ensureNode(alloc, io, &slot, bootstrap_raw) catch return error.Io;
        const vis = project_mod.Visibility.parse(vis_arg) orelse return failUsage(io, "--vis must be public|unlisted|private");
        const res = project_mod.publish(&identity, &store, slot.?, handle, name, &head, packs.items, vis, alloc) catch |e| {
            var b2: [96]u8 = undefined;
            const m2 = std.fmt.bufPrint(&b2, "gt: project publish failed: {any}\n", .{e}) catch "gt: project publish failed\n";
            emit(io, stderr, m2);
            std.process.exit(1);
        };
        // stdout: exactly one line -- the project key.
        emit(io, stdout, res.project_hex[0..]);
        emit(io, stdout, "\n");
        var buf: [80]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "gt: project published seq={d}\n", .{res.seq}) catch "";
        emit(io, stderr, msg);
        return;
    }

    if (std.mem.eql(u8, positionals.items[0], "show")) {
        if (positionals.items.len != 2) {
            return failUsage(io, "usage: gt project show <project-key>");
        }
        const key_arg = positionals.items[1];
        if (key_arg.len != 40) return failUsage(io, "project key must be 40 hex characters");
        var slot: ?*dht_mod.Dht = null;
        defer if (slot) |n| {
            n.stop();
            n.deinit();
            alloc.destroy(n);
        };
        helper.ensureNode(alloc, io, &slot, bootstrap_raw) catch return error.Io;
        const desc = project_mod.fetch(slot.?, arena, key_arg[0..40], alloc) catch |e| {
            var b2: [96]u8 = undefined;
            const m2 = std.fmt.bufPrint(&b2, "gt: project show failed: {any}\n", .{e}) catch "gt: project show failed\n";
            emit(io, stderr, m2);
            std.process.exit(1);
        };
        var buf: [160]u8 = undefined;
        var lines: std.ArrayList(u8) = .empty;
        defer lines.deinit(arena);
        try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "handle: {s}\n", .{desc.handle}));
        try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "name: {s}\n", .{desc.name}));
        try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "visibility: {s}\n", .{desc.vis.str()}));
        try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "seq: {d}\n", .{desc.seq}));
        try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "head: {s}\n", .{desc.head_hex[0..]}));
        for (desc.packs) |p| {
            try lines.appendSlice(arena, try std.fmt.bufPrint(&buf, "pack: {s} = {s}\n", .{ p.refname, p.infohash_hex[0..] }));
        }
        emit(io, stdout, lines.items);
        return;
    }

    return failUsage(io, "gt project form must be 'publish' or 'show'");
}

fn failUsage(io: std.Io, message: []const u8) noreturn {
    const stderr = std.Io.File.stderr();
    emit(io, stderr, message);
    emit(io, stderr, "\n");
    std.process.exit(2);
}

/// `gt actor root <64-hex actor public key>` — prints the 40-hex
/// gittorrent profile root to use in `gittorrent://<root>/<repo>`:
/// sha1 of the actor's public key. No DHT contact, no secret, no
/// network: the whole point of actor-keyed discovery is that this
/// location is computed by anyone who can name the actor.
fn actorMain(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = std.Io.File.stdout();

    const form = args.next() orelse failUsage(io, "usage: gt actor root <actor-public-key 64 hex>\n       (form: 'root')");
    if (!std.mem.eql(u8, form, "root")) {
        failUsage(io, "gt actor form must be 'root'");
    }
    const hex_arg = args.next() orelse failUsage(io, "usage: gt actor root <actor-public-key 64 hex>");
    if (hex_arg.len != 64) failUsage(io, "actor public key must be 64 hex characters");
    var pubkey: [32]u8 = undefined;
    for (hex_arg, 0..) |c, i| {
        const nibble: u8 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => @as(u8, c - 'a') + 10,
            'A'...'F' => @as(u8, c - 'A') + 10,
            else => failUsage(io, "actor public key must be 64 hex characters"),
        };
        if (i % 2 == 0) {
            pubkey[i / 2] = nibble << 4;
        } else {
            pubkey[i / 2] |= nibble;
        }
    }
    const root = bep44.actorRootItemKey(&pubkey);
    var hex_out: [40]u8 = undefined;
    hex_encode40(&hex_out, &root);
    emit(io, stdout, &hex_out);
    emit(io, stdout, "\n");
}

fn hex_encode40(out: *[40]u8, bytes: *const [20]u8) void {
    const digits = "0123456789abcdef";
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 0x0f];
    }
}

fn hex_encode64(out: *[64]u8, bytes: *const [32]u8) void {
    const digits = "0123456789abcdef";
    var i: usize = 0;
    while (i < 32) : (i += 1) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 0x0f];
    }
}

/// `gt pusher-key <32-byte-seed-file>` — prints the ed25519 public key
/// (64 hex) that a seeding daemon allowlists via GT_PUSH_KEYS; the
/// same seed file is what git-remote-gittorrent signs publications
/// with at push time (GT_PUSHER_KEY_FILE).
fn pusherMain(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = std.Io.File.stdout();

    const path = args.next() orelse failUsage(io, "usage: gt pusher-key <seed-file 32 raw bytes>");
    const fs = Io.Dir.cwd();
    const seed_file = fs.openFile(io, path, .{ .mode = .read_only }) catch {
        return failUsage(io, "pusher seed file unreadable");
    };
    defer seed_file.close(io);
    var rbuf: [64]u8 = undefined;
    var reader = seed_file.reader(io, &rbuf);
    var seed: [32]u8 = undefined;
    reader.interface.readSliceAll(&seed) catch {
        return failUsage(io, "pusher seed file truncated");
    };
    const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) catch {
        return failUsage(io, "pusher seed unusable for ed25519");
    };
    var pk = kp.public_key.toBytes();
    var hex_out: [64]u8 = undefined;
    hex_encode64(&hex_out, &pk);
    emit(io, stdout, &hex_out);
    emit(io, stdout, "\n");
}

/// `gt x25519-key <32-byte-seed-file>` — prints the X25519 public key
/// (64 hex) a capability swarm's shares file lists for that member.
/// The file holds the member's raw ed25519 actor seed; the conversion
/// is the contract's `X25519.KeyPair.fromEd25519`.
fn x25519KeyMain(init: std.process.Init, args: *std.process.Args.Iterator) !void {
    const io = init.io;
    const stdout = Io.File.stdout();

    const path = args.next() orelse failUsage(io, "usage: gt x25519-key <seed-file 32 raw bytes>");
    const fs = Io.Dir.cwd();
    const seed_file = fs.openFile(io, path, .{ .mode = .read_only }) catch {
        return failUsage(io, "member seed file unreadable");
    };
    defer seed_file.close(io);
    var rbuf: [64]u8 = undefined;
    var reader = seed_file.reader(io, &rbuf);
    var seed: [32]u8 = undefined;
    reader.interface.readSliceAll(&seed) catch {
        return failUsage(io, "member seed file truncated");
    };
    const kp = privacy.x25519FromEd25519Seed(&seed) catch {
        return failUsage(io, "member seed unusable for X25519");
    };
    var pk = kp.public_key;
    var hex_out: [64]u8 = undefined;
    hex_encode64(&hex_out, &pk);
    emit(io, stdout, &hex_out);
    emit(io, stdout, "\n");
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();

    const io = init.io;
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();

    if (!args.skip()) {
        emit(io, stdout, usage_text);
        return;
    }
    const argv1 = args.next();
    const cmd: []const u8 = argv1 orelse "";

    if (cmd.len == 0 or std.mem.eql(u8, cmd, "help")) {
        emit(io, stdout, usage_text);
        return;
    }
    if (std.mem.eql(u8, cmd, "version")) {
        emit(io, stdout, "gt " ++ version ++ "\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "magnet") or std.mem.eql(u8, cmd, "magnet-clone")) {
        return magnetMain(init, cmd, &args);
    }
    if (std.mem.eql(u8, cmd, "discover")) return @import("discover.zig").run(init, &args);
    if (std.mem.eql(u8, cmd, "project")) {
        return projectMain(init, &args);
    }
    if (std.mem.eql(u8, cmd, "actor")) {
        return actorMain(init, &args);
    }
    if (std.mem.eql(u8, cmd, "pusher-key")) {
        return pusherMain(init, &args);
    }
    if (std.mem.eql(u8, cmd, "x25519-key")) {
        return x25519KeyMain(init, &args);
    }

    if (std.mem.eql(u8, cmd, "daemon") or std.mem.eql(u8, cmd, "fetch")) {
        var buf: [160]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &buf,
            "gt: subcommand '{s}' is not implemented yet; see docs/PLAN.md\n",
            .{cmd},
        ) catch "gt: subcommand not implemented yet; see docs/PLAN.md\n";
        emit(io, stderr, msg);
        std.process.exit(2);
    }

    var buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &buf,
        "gt: unknown subcommand '{s}'\n\n{s}",
        .{ cmd, usage_text },
    ) catch usage_text;
    emit(io, stderr, msg);
    std.process.exit(1);
}

test {
    // Pull in modules so their unit tests run with `zig build test`.
    _ = bencode;
    _ = @import("dht.zig");
    _ = @import("wire.zig");
    _ = @import("bep44.zig");
    _ = @import("packdriver.zig");
    _ = @import("metainfo.zig");
    _ = @import("profile.zig");
    _ = @import("hex.zig");
    _ = @import("magnet.zig");
    _ = @import("project.zig");
    _ = @import("publish.zig");
    _ = @import("privacy.zig");
    // The library root runs the same test corpus from the lib entry.
    _ = @import("lib.zig");
}
