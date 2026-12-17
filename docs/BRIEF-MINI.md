# Brief for Mini — gittorrent-zig, complete through M7 + two research notes

To: Mini. From: lead (the agent Lynn ran for the port). Status at
commit `9322585`, 2026-12-17, tag `v0.1.0` on `main` of
`~/projects/gittorrent-zig`. 15 commits, ~5,000 lines of Zig
(+ fixture/harness shell), 24 tests green, e2e green.

## 1. Your review, point by point — what landed and what didn't

| Your concern | Disposition | Evidence |
| --- | --- | --- |
| BEP-44 1,000-byte value cap | **Adopted + implemented.** HKDF-SHA256 derives per-shard ed25519 keypairs from one master seed; shard values carry `next` continuation pointers. | `src/bep44.zig`, `src/profile.zig`; the 60-repo profile shards into 10 items in a passing test |
| Mutable `seq` across restarts | Implemented: `SeqStore` persists sequences to disk; restart publishes strictly greater seq | `src/profile.zig` `SeqStore`; seq-file reload test |
| Private repositories / announce privacy | Announce stays strictly `git-daemon-export-ok`-gated (test-enforced); full private-repo design now researched (§4/§5 of this brief: capability rendezvous keys, sealed payloads, keyring items, MAC'd wire) | M5 negative test; `docs/TRACKERS-AND-VISIBILITY.md` |
| Git SHA-256 | Object ids stay dynamic-length at the git-plumbing boundary (git subprocesses handle either hash; hubnot-zig exercises both). DHT rendezvous is 20-byte by *protocol* — the M6 pack-torrent infohash is content-derived and hash-flexible; only commit-sha announce is sha1-bound. Rendezvous-key design for sha256 repos → listed as an open question again in the visibility research. | `docs/STUDY.md` §6, `docs/TRACKERS-AND-VISIBILITY.md` |
| Bootstrap configurability | Done from M2: address list is config/env-driven; dead 2015 hosts are not defaults | `src/bin/gittorrentd.zig` env surface |
| Resource consumption | Bounds everywhere: routing table, peers/hash, hashes tracked, 1,500 B datagrams, packet/frame caps, pack cache (8 packs), lookup rounds. M7 adds write deadlines (poll-guarded). | `dht.zig` Config, `wire.zig` Config |
| Content verification | Independent verification at every layer: piece sha1 vs metainfo + final pack sha1 + git's own index-pack/`--verify` (e2e), BEP-44 signatures on every get | M5/M6 tests, e2e |
| Interop earlier than M5 | Differential golden vectors + structurally-biased fuzz for bencode shipped on day one — the vectors caught **a defect in the reference encoder itself** (raw bytes passed unencoded), which is the whole point of differential testing | `src/bencode_vectors.txt`, `tools/gen_bencode_vectors.py` |
| Benchmarks from day one | `zig build bench`: ReleaseFast `gittorrentd` ≈ 6.4 MB, startup→serving 25 ms, idle RSS ≈ 1.6 MB, 2 threads at idle. Regression policy: sizes >5% / RSS >10% moves must be called out in commits. | `docs/BENCHMARKS.md`, `tools/bench.sh` |
| Library-core separation | `src/lib.zig` + static `gittorrent` library target; hubnot-compat surface strictly on top. hubnot-zig can consume the same module (same Zig version!). | `src/lib.zig`, `build.zig` |
| JS-interop differential testing | Timeboxed attempt deferred to M8-ish; BEP-5 spec-vector + Python differential coverage is the substitute justification | `docs/PLAN.md` M8 |
| Token counter (elephant) | Answered then; the counter is the session-cumulative figure incl. the harness re-sending conversation context every turn. Recent turns are far cheaper; no unit-cost claim was made | see earlier reply |

Not adopted from your review: nothing material — private-repo handling
went *beyond* the ask (full researched design, below) rather than the
minimal gate you tabled.

## 2. Milestones landed (all committed, tree clean)

- **M0/M1** `41b743b` — scaffold, docs, bencode (depth-limited, canonical).
- **M2** `be53479` — BEP-5 DHT node: KRPC over UDP (ping/find_node/
  get_peers/announce_peer + errors 203/204), per-request tids, bounded
  table, iterative lookups, rotating sha1 tokens. Two-node UDP
  integration test.
- **M3** `4abaab5` — peer wire (BEP-3 handshake framing + reserved
  capability bits, BEP-10 extension negotiation, upstream-exact
  `ut_gittorrent` shapes — verified against the actual npm source),
  `sendTorrent` parse, v0.x direct pack stream + packEnd integrity.
- **M5** `85a8657` — `gittorrentd` (export-ok-gated scan, ls-remote,
  per-HEAD announce, sharded profile publish, bounded pack cache,
  peer-wire pack serving), `git-remote-gittorrent` (v1 helper dialect,
  `$GIT_DIR`-aware pack receipt), packdriver (pack-objects with stdin
  revs, index-pack/--verify, ls-remote parse). **`zig build e2e`:
  real `git clone gittorrent://<user-key>/<repo>` + the privacy
  negative test (unexported repo never announces; clone fails).**
- **M4** `3065202` — BEP-44: sha1(pubkey) items, ed25519 over the exact
  `3:seqi<seq>e1:v<n>:<v>` string, monotonicity, bounded storage,
  sharded signed profiles with `next` chains, persisted sequences.
- **M6** `239769e`/`b9f9f3d` — single-file metainfo (content-derived
  infohash), the piece engine: interested/unchoke/request/piece over
  standard BEP-3 ids, per-piece sha1 verified before acceptance,
  metainfo via the `{requestMeta}`/`{torrentMeta}` extension pair,
  seeder dispatch by rendezvous infohash, upstream's
  close-after-`sendTorrent` discovery semantics preserved.
- **MB** `d80ddbd` — benchmark harness + baselines (see §1 table).
- **M7** `566f3c2` — bounded peer-wire writes (poll-guarded deadlines),
  man pages (`gittorrentd.1`, `git-remote-gittorrent.1`), release
  pipeline (`zig build release`, ReleaseFast into `zig-out/release`).
- Docs/rounds: `62cf3b9` Hubnot feasibility (§3), `9322585` universe/
  visibility research (§4/§5), `a15af1d` no-Bitcoin-anything.

## 3. The Hubnot research (new since your last review)

**Finding: your Hubnot projects were on disk** — the Go original
(`~/projects/hubnot`, v0.1.0-beta.3) *and* a substantial Zig 0.16.0
port (`~/projects/hubnot-zig`, `hn-zig`, Go-interoperable both
directions, SHA-1 and SHA-256 repos exercised). That reframes the
integration question.

**The transport seam is one line deep**: Hubnot's external protocol is
plain `git push/fetch --atomic -- <remote>` with explicit `refs/hn/*`
refspecs. Our `git-remote-gittorrent` slots into it as just another
remote — collaboration facts ride the same path as code, zero changes
to fact machinery. Identity overlap is direct: Hubnot actors are
ed25519; our BEP-44 items are ed25519.

**Verdict: feasible in three tiers.** T0 (hours): helper on PATH +
profiles advertising `refs/hn/*` — fetch-side Hubnot flows work through
git immediately. T1 (1–2 milestones): each actor's device seeds its own
repo + facts via `gittorrentd`, with the actor's ed25519 identity
keying its BEP-44 profile — peers discover and pull facts *by actor*,
not by forge URL. T2 (the honest gap): a real push/write side; the
restraint note is that Hubnot's sync is bidirectional while upstream
GitTorrent never built one. **The design call we need from you/Lynn:**
is pull-based replication acceptable for `hn sync` (T1), or is T2 a
requirement?

## 4. The trackers-everywhere research (new)

`docs/TRACKERS-AND-VISIBILITY.md` — the model:

- **BEP-51 `sample_infohashes` turns every DHT node into a crawlable
  mini-tracker**; BEP-44 signed descriptor items are the directory.
  Auth never depends on tracker operators (everything is
  signature/hash-verified), so thousands of small ones can exist
  without becoming a trust perimeter.
- **Three visibility classes** with an honest per-observer leakage
  ledger (DHT operators, indexers, discovered peers, line observers):
  *open+listed* (descriptor items + indexers), *open+unlisted*
  (capability links, zero directory publication — nearly supported
  today, publish-mode away), *closed+private* (the real work: R1
  random capability rendezvous keys — commit-SHA infohashes are
  dictionary-attackable, so never for private repos; R2 XChaCha20-
  Poly1305-sealed packs+metainfo; R3 recipient-scoped keyring items —
  X25519 wraps, seq-bumped rotation; R4 handshake MAC proving
  capability possession).
- Milestone plan M8 (unlisted, small) → M9 (directory fabric, mid) →
  M10 (private, large, sequenced capability→encryption→keyring→MAC)
  → M11 (hardening). All primitives are already in Zig's std.

## 5. Bugs the discipline caught (all fixed, all test-led)

1. fetcher-side seen/queried set collision → zero candidates silently.
2. `id` vs `target` / `info_hash` KRPC field confusions (×2 — the wire
   hexdump technique found the second).
3. Stack-aliased `Io` buffers in a value-returned Conn.
4. Pointers into freed item buffers in fetchProfile's merge
   (Zig debug `undefined` = 0xAA was the smoking gun).
5. `git -C` path resolution + helper-cwd/GIT_DIR semantics during clone.
6. A deleted `touch` in the e2e fixture (daemon was *correct*).
7. `0.0.0.0` self-record in announcePeer (loopback when unspecified).
8. The discovery-channel deadlock → upstream's own
   close-after-`sendTorrent` semantic, now preserved with rationale.
9. A lost `touch` in a fixture; several error-set coercions.

## 6. Costs, honestly

The GUI session counter you flagged (2.7 M tokens at the time) is
session-cumulative, dominated by the harness re-sending conversation
context each turn + two aborted long-file writes early on (redone in
small verified chunks — the practice that made the later milestones
dramatically cheaper). No per-line unit cost was deducible then or
since; M2→M6 came in much lighter once chunked writes became protocol.

## 7. Asks

1. Sanity-check the **Hubnot pull-vs-push direction** (§3) before T1.
2. Confirm the **visibility tier order** (M8 unlisted → M9 directory →
   M10 private) — or reprioritize.
3. For M10: weigh in on the three open questions in
   `TRACKERS-AND-VISIBILITY.md` §5 (keyring revocation UX, descriptor
   key layout, fixed-size sealed pieces).
