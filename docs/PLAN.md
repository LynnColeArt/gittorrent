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
- **MB — benchmarks** (done, `zig build bench`): binary size, startup
  latency, idle RSS recorded in `docs/BENCHMARKS.md`; the RSS-delta
  under serving load part keeps the "later pass" note.
- **M7 — hardening & polish**: config file (`rc`-equivalent), opt-in
  logging, timeouts/limits audit, fsync-on-write for received packs,
  man pages, release pipeline, `v0.1.0` tag; then delete the study work
  tree at `~/work-trees/gittorrent-study`.
- **M8 — interop experiment** (done, absorbed into the benchmark):
  the original JS was revived on Node 20 and driven against this port
  by `tools/bench-vs-upstream.sh` (see `docs/BENCHMARKS-UPSTREAM.md`),
  instead of being abandoned at a timebox. Findings: the studied
  upstream revision cannot complete a clone over its own protocol
  without a disclosed bench patch; the original required a swarm anchor
  from its own dependencies; the port required four bug fixes the
  comparison exposed (piece index, frame arena, metainfo lifetime,
  TCP_NODELAY). Cross-stack profile parsing fails by design in both
  directions (sharded bencode vs upstream's 950-byte JSON).
- **M9 — beyond the bench: scale, robustness, network reality**
  (proposed 2026-12-18 in the post-benchmark review of
  `docs/BENCHMARKS-UPSTREAM.md`; the bench suite had only ever exercised
  single-piece packs, so coverage was shallower than the green count
  suggested). Acceptance criteria, each measurable:
  - *Pipelining* — **partially landed same-day** (pieces fetch through
    a 16-deep request window, loopback-neutral by measurement, WAN
    relevant; DHT lookups run parallel batches drained by completion
    order, evict timeout losers, stop-on-values/stop-on-first-value
    for fetch walks, and answering nodes sweep their tables). Still
    open: WAN-shaping benchmark showing the fat-clone wall dominated
    by bandwidth, not RTT count.
  - *Large transfers* — storage path stages 1+2 **landed 2026-12-18**:
    the seeder builds packs straight into a regenerable disk cache
    (`GT_PACK_CACHE`, default `.gt-packs`) and serves pieces from it by
    positional read; the fetcher downloads with standard <= 16 KiB
    block requests and streams every verified piece to disk via a
    sink (requestPackInto / torrentDownloadInto), so no pack byte
    occupies either side's memory. Piece length follows
    `metainfo.pieceLenFor` (16 KiB base, doubling per 4x of pack size,
    capped at 16 MiB — ceil-exact, <= ~4096 pieces at any size), and
    the first `ask` carries a long deadline (`first_reply_timeout_ms`)
    because a cold seeder builds the pack before answering. Measured
    (`tools/rss-probe.sh`, 256 MiB blob, sha256-verified): daemon peak
    RSS ~2.3 MB holding a 257 MiB pack; streaming helper peak ~4.3 MB
    fetching it; cold clone 11-13 s (build included), warm 6.2-6.7 s.
    The port also fixed two latent bugs on the way: serves used to
    alias cache-owned state that re-announce-thread eviction could
    free mid-serve (serves now own fd + metainfo copy), and whole-piece
    fetch requests exceeded the 64 KiB frame cap once pieces grew.
    **Serving landed the same day:** `git index-pack --stdin` now
    consumes the pack *while* pieces verify (fetch overlapped with
    git's indexing, one full pass saved), and each connection is served
    on its own thread with pack builds off the cache mutex — a cold
    multi-GB build no longer wedges the seeder (a 156 ms tiny clone is
    served while a 256 MiB build runs, sha256-verified).
    *Still open:* git's own memory during the integrity gate —
    `index-pack` peaked ~0.8 GB (and a plain `git clone` of the same
    repo ~0.5 GB on the receiving side), which bounds multi-GB repos
    by git, not by us; the asking client still waits for a cold build
    (`first_reply_timeout_ms`, 120 s); 1 GB / multi-GB measured
    acceptance sizes.
  - *Real network conditions* — **environment-blocked**: shaping tools
    (`tc netem`) need CAP_NET_ADMIN, denied in this environment
    (RTNETLINK EPERM), and the cross-machine cases need a second
    machine. The acceptance (latency/loss/caps; graceful degradation)
    stays open pending a privileged or remote bench host — not
    reproducible here, and not simulated dishonestly by loopback
    delays. What this environment CAN prove — in-order streaming under
    concurrent load, fail-over between seeders, clean git-side failure
    on a broken stream — is covered above and in the profile/e2e
    suites.
  - *Multi-peer downloads* — **landed 2026-12-18** (commit `1351dc2`,
    the M9 acceptance built for real): fetches spool to a persistent
    `.part` file with a bencode sidecar (infohash + sizes + pinned
    metainfo + verified bitmap), and the piece loop is a scheduler
    instead of a stream — concurrent worker connections (up to
    `max_fetch_peers = 4` distinct seeders per round) claim missing
    pieces round-robin through the standard 16-deep block window and
    commit sha1-verified pieces positionally into the spool. A dead,
    stalled, or divergent seeder forfeits only its own claims; rounds
    repeat while they make progress, so seeder loss mid-transfer
    rotates to the next candidates. Interrupted fetches resume by
    adopting the sidecar (matching infohash, sizes, metainfo, and
    part-file length — any deviation degrades to a fresh start, never
    to wrong data), and seeders must answer byte-identical metainfo or
    are dropped as divergence. Both fetch paths (remote-helper `ask`
    flow and magnet clones) share the orchestration. Test: a seeder
    that dies after serving exactly one piece aborts the first sweep;
    the second sweep adopts the spool and completes against a healthy
    seeder; the spool then equals the pack byte for byte.
  - *Profile scaling* — landed: the shard chain raised to
    `max_shard_pages = 1024` (~1 KB items; tens of thousands of
    short-named repositories), and the
    1000-repository publish-fetch-scale test passes through the
    two-node loopback swarm — one sequential signed put per shard on
    publish, one get per shard on fetch; the fetch cap propagated to
    the helper. Concurrent republishes still serialize through the
    persisted-seq path (unchanged); a stale or broken shard chain is
    rejected without regressing state (pre-existing suite).
  - *Visibility & security* — open; per the feasibility research in
    `docs/TRACKERS-AND-VISIBILITY.md` — authenticated discovery,
    encrypted transport, revocation, key rotation. Stays at the
    native-protocol layer; the compat layer keeps announce strict
    opt-in.

- **M10 — magnet distribution** (v1 + compatibility landed
  2026-12-18, docs/MAGNETS.md):
  release + latest magnets over pack torrents; daemon announces tags
  and pins tag packs; pack torrents announced by infohash;
  `gt magnet latest|release` / `gt magnet-clone` with signed-publisher
  cross-check and git integrity gates; e2e covers latest + release.
  **Third-party client compatibility verified with webtorrent** (BEP 10
  id conventions fixed, tolerant extended handshake, `metadata_size`
  advertised, BEP 9 ut_metadata server with bare-info payloads, full
  bitfield). Periodic rescan + re-announce thread keeps swarms alive
  and announces post-startup tags. *Open:* multi-file metainfo for
  large payloads such as AI weights (the single-file storage path is
  measured and streaming on both sides; multi-file metainfo is the
  remaining shape, shared with M9's weights design); worktree-side
  publish UX; tracker-side announce interop.

- **M11 — project identity** (v1 landed 2026-12-18, docs/PROJECT-IDENTITY.md,
  from Mini's design): signed project descriptors as purpose-keyed
  BEP 44 mutable items — two-identity model preserved (artifact vs
  project), ordinary trackers stay fully ignorant, `gt project
  publish|show`, cross-node verification tests, e2e binding checks.
  *Open (proposed, not built): project-index services (independently
  operable DHT clients with search), Workbox name/trust policy,
  encrypted descriptors for private projects (per
  TRACKERS-AND-VISIBILITY.md).*

- **M12 — distributed searchable directories (proposal)**: Mini's
  recursive self-hosting design -- directories are ordinary Hubnot
  projects carrying standardized, signed project lists, so projects
  and directories both distribute over the same primitives and
  Workbox can discover both without a central authority. The
  descriptor verification primitive (M11) is the building block.
  *Not started; recorded as the next milestone on the discovery track.*

- **Hubnot T0 — collaboration facts over the fetch seam (landed
  2026-12-18)**: the M5 daemon scan already publishes every
  `ls-remote` ref, so `refs/hn/*` namespaces ride profile-mode lists
  unchanged (the earlier "advertise-only-heads" caveat in
  `docs/HUBNOT-INTEGRATION.md` was unnecessary — see the T0 tier
  note). The real defect was the remote helper answering one ack per
  `fetch` line instead of once per fetch batch: git's post-batch
  connectivity check then ran mid-`--atomic` batch and failed a
  multi-chain Hubnot fetch although every object had arrived. e2e
  section 9 now covers Hubnot-shaped actor/proposal chains end to end
  (profile advertise, `git fetch --atomic +refs/hn/*:refs/hn/*`, chain
  parentage, refuted push with an explanation). Push stays
  fetch-only; T1 (actor-keyed discovery), T2 (write side) open.

- **Hubnot T1 — actor-keyed discovery (landed 2026-12-18)**:
  `bep44.ActorProfile` signs shard 0 with the actor key itself, so the
  profile root sits at `sha1(actor pubkey)` and every consumer holding
  the actor's public key derives the `gittorrent://` URL key offline
  (`gt actor root <64-hex-pubkey>`); shards >= 1 remain HKDF children
  under a salt of their own (`gittorrent-actor-profile-shards-v1`), so
  one 32-byte seed can hold both the artifact and actor roles with no
  shard shared (cross-node test: both chains resolve completely from
  one seed's two identities). `gittorrentd` mirrors the same profile
  under the actor identity when `GT_ACTOR_KEY_FILE` names the actor's
  raw 32-byte seed — read, never minted; announces already carry every
  `refs/hn/*` head (T0), the export-ok privacy gate carries over, and
  e2e section 10 clones through the actor root with both negatives
  (private repo uncloneable, random root resolves nothing).
  `docs/HUBNOT-INTEGRATION.md` records the design; T2 (write side)
  stays deferred.

- **Hubnot T2 — publications, the write path (design + seeder side
  landed 2026-12-18; docs/PUSH-PATH.md)**: a publication is a signed
  `{v, seq, key, sig}` descriptor ("apply these ref updates to
  <repo>") plus a pack streaming chunked with a sha1/size terminator
  in the reverse direction. The seeder adopts only under its local
  policy — `GT_PUSH_KEYS` allowlist (default: refuse everything,
  fetch-only stays the shipped posture), export-ok gate, object
  gate (`rev-parse <sha>^{commit}`), fast-forward-only CAS via one
  `git update-ref --stdin` transaction, then announce + profile
  republish. Refusals (bad signature, non-allowlisted key, unknown
  repo, malformed refname, non-fast-forward, bad stream) leave the
  repo untouched; the index-pack clean-stream guarantee carries over.
  Landed: descriptor codec, wire messages (`push`/`pushAck`/`pushed`,
  chunked `pack` reversal), `publish.Seeder` + daemon attachment,
  45-test suite including the adoption dialogue over a real wire with
  real git repos.
- **Hubnot T2 slice 2 — the pusher side (landed 2026-12-18)**:
  `git push gittorrent://<key>/<repo>` works end to end — v1 helper
  push dialog with helper-side stdio on raw fds, one batch = one
  publication, multi-want pack streamed from disk, seeder discovery
  by get_peers with per-candidate fall-through, pusher sequence in
  `<seed>.seqs` claimed per batch and recorded only on adoption, and
  per-ref status back to git. e2e section 11: the served repo's ref
  moves to the pushed commit, the non-fast-forward push is refused
  with the reason in git's own output, the unexported repo accepts no
  push, an unconfigured pusher refuses with
  "no pusher key configured (GT_PUSHER_KEY_FILE)". Status-report
  framing learned the hard way: each status line carries no newline;
  the report ends with TWO (line end + empty terminator line).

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

Username registries of any kind (Bitcoin or otherwise), WebRTC transports, native
packfile reading (nice-to-have later), interoperating with the
long-dead 2015 bootstrap servers, and *any* private-repo behavior in
the compat layer (that is native-protocol territory; this port's rule
is: nothing is announced that was not explicitly export-ok'd).
