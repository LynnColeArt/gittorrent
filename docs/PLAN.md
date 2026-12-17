# gittorrent-zig — port plan

Each milestone ends in a commit; tests ride along with the code.
The study reference is `docs/STUDY.md`.

## Adjustments adopted from external review (2026-12-17)

A second-pass architectural review raised concerns below; each is now
mapped to a disposition. Items land in the milestone that fits them.

| Concern                          | Disposition                                                                                                     | Lands in |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------- | -------- |
| BEP-44 1,000-byte value cap      | Sharded profile scheme: HKDF-derive child ed25519 keys from one master seed, one mutable item per shard with a  | M4       |
|                                  | continuation pointer; profile stays well under the cap.                                                         |          |
| Mutable `seq` across restarts    | Small state file storing `seq` + monotonic time per derived key; startup takes max(persisted, wall-clock rule).  | M4       |
| Private repos / announce privacy | Announcing stays **opt-in only** via `git-daemon-export-ok`, enforced by a test. No private-repo mode in the     | M4/M5    |
|                                  | compat layer; the review is right that possession is disclosed by announcing. Encryption/auth/presence belongs   |          |
|                                  | to the upper (native) protocol layer, not the 2015 wire format.                                                  |          |
| Git SHA-256                      | Object ids stay dynamic-length at the git plumbing boundary (git subprocesses handle either hash). The DHT layer | ongoing  |
|                                  | is 20-byte by *protocol* (BEP-5 keys are sha1); sha256 repos need their own rendezvous design — open question,   |          |
|                                  | upstream has nothing here either. No 20-byte assumption baked into non-DHT internals.                            |          |
| Bootstrap configurability        | Already so: address list is fully config-driven; dead 2015 hosts are not defaults; localhost self-interop is the | done/M2  |
|                                  | test path.                                                                                                       |          |
| Resource consumption             | DHT already bounds table/peers/packets/lookups (M2). Add: peer-connection caps, recv caps, packfile size caps,   | M3/M5    |
|                                  | and total-bytes-in-flight budget on the wire module.                                                             |          |
| Content verification             | Piece-hash verification (M6) **plus** git-level checks: after every received pack, the demanded commit must      | M5       |
|                                  | resolve via `git rev-parse <sha>^{commit}` before the fetch reports success.                                     |          |
| Interop earlier than M5          | Golden-vector + fuzz coverage for bencode **now**; BEP-5 wire vectors now (see "Testing doctrine"). A fixture     | now/M8   |
|                                  | against the *original JS* is timeboxed behind M8: reviving the 2015 npm tree is its own archaeology project.     |          |
| Benchmarks from day one          | New milestone MB ahead of polish.                                                                                | MB       |
| Library-core separation          | Core modules ship as a static library `gittorrent` (`src/lib.zig`) with thin binaries on top; the compat layer    | now      |
|                                  | (`ut_gittorrent`-shaped wire, remote helper) is kept isolated from the generic DHT/transfer core.                |          |

## Milestones

- **M0 — scaffold** (done): git repo, docs, CLI dispatch, `.gitignore`.
- **M1 — bencode** (done): strict-ish decoder (depth-limited, typed
  errors), canonical encoder, unit tests.
- **M2 — DHT core** (done): BEP 5 KRPC over UDP, bounded routing table,
  iterative lookups, rotating tokens; two-node localhost integration
  test (bootstrap → announce → getPeers).
- **M3 — peer wire**: BEP 3 handshake over TCP, BEP 10 extension
  negotiation, `ut_gittorrent` messages (`ask`, `sendTorrent`) plus the
  v0.x `sendPack` direct stream. Connection/recv caps and per-message
  size caps from the start.
  *Accept:* two-node exchange completes over localhost; a real packfile
  crosses the wire; `git index-pack --verify` accepts it.
- **M4 — BEP 44**: mutable put/get with `std.crypto.sign.Ed25519`,
  **sharded profiles** under the 1,000-byte per-item cap, **persisted
  sequence numbers**, `sha1(pubkey)` key derivation, signature
  verification on get.
  *Accept:* signed profile published, retrieved and verified on another
  node; tampered value rejected; sharded profile survives the value-cap
  boundary; restart re-publishes with a strictly greater `seq`.
- **M5 — daemon & git remote helper**: repo scan, `git ls-remote`,
  `git-upload-pack` driver, announce loop, profile publish,
  `generatePack` service; remote-helper `capabilities`/`list`/`fetch`;
  upstream-named binaries for drop-in compat.
  *Accept:* `git clone gittorrent://<key>/<repo>` works against a local
  daemon on localhost and across two machines; post-fetch
  `git rev-parse <sha>^{commit}` verified; a repo **without**
  `git-daemon-export-ok` is never announced (enforced by test).
- **M6 — full BitTorrent semantics**: metainfo generation for the pack
  file, piece engine (requests, bitfield/have, hash-verified writes),
  metadata over the negotiated extension, compact IPv6.
  *Accept:* seeded pack torrent downloads piece-by-piece to a
  byte-identical file with verified infohash.
- **MB — benchmarks**: binary size, idle RSS, startup latency
  (`time -v` harness), concurrent connection scaling, RSS growth over a
  long idle DHT session. Baselines recorded in `docs/BENCHMARKS.md`
  from the first numbers onward.
- **M7 — hardening & polish**: config file (`rc`-equivalent), opt-in
  logging, timeouts/limits audit, fsync-on-write for received packs,
  man pages, release pipeline, `v0.1.0` tag; then delete the study work
  tree at `~/work-trees/gittorrent-study`.
- **M8 — interop experiment (timeboxed)**: run the original JS
  implementation against this port on localhost. Expected blockers are
  the 2015 npm dependency tree (`webtorrent@0.48`, node-version gates);
  the experiment is abandoned at its timebox with findings recorded —
  BEP-5 wire conformance is covered by spec vectors regardless.

## Testing doctrine

1. **Bencode** is directly exposed to arbitrary network traffic, so it
   gets disproportionate coverage:
   - unit tests for wire rules (already in M1),
   - **differential golden vectors** generated by an independent
     Python reference implementation (`tools/gen_bencode_vectors.py`),
     regenerated and diffed when the module changes,
   - **fuzzing**: structure-aware random input; the decoder must either
     error or succeed — never panic, never hang, always bounded by
     `max_depth` and its input length.
2. **Wire formats** (KRPC in M2, peer wire in M3) get golden fixtures
   derived from the BEP text, not from this port's own encoder.
3. **Integration tests run real transports** (two nodes, real UDP/TCP
   on localhost); no mocked loops.
4. Every milestone ends with `zig build test` green and a clean tree.

## Explicit non-goals

Upstream's Bitcoin username registry, WebRTC transports, native
packfile reading (nice-to-have later), interoperating with the
long-dead 2015 bootstrap servers, and *any* private-repo behavior in
the compat layer (that is native-protocol territory; this port's rule
is: nothing is announced that was not explicitly export-ok'd).
