//! gittorrent core library — the reusable networking/protocol core.
//!
//! Consumers (including the gt binaries in this repo, and any other
//! project that wants a BEP-5 DHT or bencode codec without inheriting
//! 2015 protocol decisions) depend on this layer; the GitTorrent
//! compatibility surface (`ut_gittorrent` wire extension, remote
//! helper, daemon) is deliberately built *on top of* it, not inside it.

pub const bencode = @import("bencode.zig");
pub const relay = @import("relay.zig");
pub const nat_pmp = @import("nat_pmp.zig");
pub const dht = @import("dht.zig");
pub const bep44 = @import("bep44.zig");
pub const profile = @import("profile.zig");
pub const packdriver = @import("packdriver.zig");
pub const metainfo = @import("metainfo.zig");
pub const daemon = @import("daemon.zig");
pub const helper = @import("helper.zig");
pub const hex = @import("hex.zig");
pub const magnet = @import("magnet.zig");
pub const project = @import("project.zig");
pub const publish = @import("publish.zig");
pub const privacy = @import("privacy.zig");
pub const fetch = @import("fetch.zig");
pub const wire = @import("wire.zig");

test {
    _ = bencode;
    _ = dht;
    _ = nat_pmp;
    _ = bep44;
    _ = profile;
    _ = packdriver;
    _ = daemon;
    _ = metainfo;
    _ = helper;
    _ = hex;
    _ = magnet;
    _ = project;
    _ = publish;
    _ = privacy;
    _ = fetch;
    _ = wire;
}
