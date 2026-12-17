# gittorrent-zig — port plan

Each milestone ends in a commit; tests ride along with the code.
The study reference is `docs/STUDY.md`.

- **M0 — scaffold** (done): git repo, docs, CLI dispatch, `.gitignore`.
- **M1 — bencode** (done): `src/bencode.zig` with strict-ish decoder
  (depth-limited, error-typed), canonical encoder, full unit tests.
- **M2 — DHT core**: BEP 5 KRPC over UDP (bencoded messages,
  compact node/peer encodings, transaction ids), a simple routing
  table, bootstrap + `find_node` walk, `get_peers`/`announce_peer`
  gated by tokens.
  *Accept:* two localhost node instances bootstrap off each other; an
  `announce_peer` for hash H is visible in the other node's
  `get_peers(H)`; unit tests for message codec.
- **M3 — peer wire**: BEP 3 handshake over TCP, BEP 10 extension
  handshake, the `ut_gittorrent` messages (`ask`, `sendTorrent`)
  with upstream's bencode shapes, plus the v0.x `sendPack` direct
  stream.
  *Accept:* two-node exchange: helper asks for a SHA, daemon answers,
  a real packfile crosses the wire, `git index-pack --verify` accepts
  it.
- **M4 — BEP 44**: mutable put/get with `std.crypto.sign.Ed25519`,
  monotonic `seq`, `sha1(pubkey)` key derivation, signature
  verification on get.
  *Accept:* signed profile published on one node, retrieved and
  verified on another; tampered value rejected.
- **M5 — daemon & git remote helper**: repo scan + export-ok marker,
  `git ls-remote`, `git-upload-pack` driver (port of `git.js`),
  announce loop, profile publish, `generatePack` service; helper
  implements `capabilities`/`list`/`fetch` including both upstream URL
  forms; upstream-named binaries (`gittorrentd`,
  `git-remote-gittorrent`) for drop-in compat.
  *Accept:* `git clone gittorrent://<key>/<repo>` works against a
  local daemon (and across two machines), producing a working
  checkout.
- **M6 — full BitTorrent semantics**: metainfo generation for the
  pack file, piece engine (requests, bitfield/have, hash-verified
  writes), metadata carried over the negotiated extension. Replaces
  the v0.x direct stream.
  *Accept:* a seeded pack torrent downloads piece-by-piece to a
  byte-identical file with verified infohash on both nodes.
- **M7 — hardening & polish**: config file (`rc`-equivalent), sane
  logging (structured, opt-in), timeouts/limits on all sockets,
  fsync-on-write for received packs, man pages, `zig build` release
  pipeline, tag `v0.1.0`; then delete the study work tree at
  `~/work-trees/gittorrent-study`.

Explicit non-goals (see STUDY.md §5): Bitcoin username registry,
WebRTC transports, native packfile reading (nice-to-have later),
interoperating with the long-dead 2015 bootstrap servers.
