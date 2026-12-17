//! gittorrent core library — the reusable networking/protocol core.
//!
//! Consumers (including the gt binaries in this repo, and any other
//! project that wants a BEP-5 DHT or bencode codec without inheriting
//! 2015 protocol decisions) depend on this layer; the GitTorrent
//! compatibility surface (`ut_gittorrent` wire extension, remote
//! helper, daemon) is deliberately built *on top of* it, not inside it.

pub const bencode = @import("bencode.zig");
pub const dht = @import("dht.zig");
pub const bep44 = @import("bep44.zig");
pub const profile = @import("profile.zig");

test {
    _ = bencode;
    _ = dht;
    _ = bep44;
    _ = profile;
}
