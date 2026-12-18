# Benchmarks vs upstream (head-to-head, 2026-12-18)

gittorrent-zig vs [cjb/GitTorrent](https://github.com/cjb/GitTorrent)
v0.1.9, commit `7b25402` (the port's study baseline), on the same
machine. Harness: `tools/bench-vs-upstream.sh` (N runs per scenario,
medians reported); upstream helpers: `tools/patch-upstream-bench.sh`
and `tools/bench-upstream-anchor.js`.

Environment: Linux x86_64, Zig 0.16.0 (ReleaseFast), Node v20.19.5,
git 2.43.0; zig tree at the fixes recorded below (`ec78cdd`),
upstream at `7b25402` plus the bench patch. All transfers loopback,
one seeder + one fetcher per run, fresh identities/ports/repos per
run, fresh commit per run (no cached packs for either side). Both
stacks do the same work shape: daemon scans + announces + publishes
profile, then stock `git clone gittorrent://<key>/<repo>` through the
stock remote-helper interface.

## What happened first: a benchmark that couldn't run

**In the studied revision and dependency configuration, upstream cannot
complete a single clone.** Its bittorrent-dht fork (`#dht-store`)
serves BEP 44 mutable items with the signature fields stripped:
`_onGet` reads mutability from the *get request* (which never carries
`k`/`sig`) and would assign the fields to `msg` instead of `msg.r`
anyway. Every cross-node profile fetch arrives unsigned, fails
verification, and the helper dies with "hash not found". The daemon
never notices because its own put self-stores.

Scope of that claim, deliberately kept precise: this is a structural
defect in the studied revision (`7b25402`, v0.1.9) with its declared
dependency graph as installable today — **not** an audited statement
about every historical version. What the defect does establish is a
wire contract where any cross-node consumer of a mutable item fails,
which is consistent with the 2015 original being an
announcement-phase proof of concept rather than a working transport;
no historical revision was rebuilt here to check otherwise.

To measure upstream's *intended* behavior, the bench applies a
disclosed three-line patch to its checkout
(`tools/patch-upstream-bench.sh`); nothing inside this port depends on
it. Also disclosed: upstream has no bootstrap-only mode, so its
scenario uses an anchor built from its own bittorrent-dht dependency.

The benchmark paid for itself immediately: the same multi-piece pack
that upstream served fine exposed **four real bugs in the port**
(fixed in `a331072` and `ec78cdd`): the piece server ignored the
requested `index`, a mid-frame arena reset could clobber `requestMeta`
payloads, the downloaded metainfo both leaked and (in an intermediate
fix attempt) got used after free, and Nagle + delayed ACK stalled every
sequential piece round trip by ~40 ms. Numbers below include all four
fixes. That is exactly what this comparison was for.

## Results

### Startup and idle footprint (3 reps each; startup = spawn to each side's own "serving" artifact)

| Metric                        | gittorrent-zig      | upstream (Node 20, patched) |
| ----------------------------- | ------------------- | --------------------------- |
| startup to serving (median)   | ~19 ms              | ~418 ms                     |
| daemon RSS at idle (all reps) | ~1.63 MB            | ~70.5-73.2 MB               |
| threads at idle               | 2                   | 11                          |
| daemon CPU used at startup    | 0.00 s              | ~0.35-0.37 s                |

"Startup" is each side's own latest startup artifact (zig `gt: serving`
line; upstream the post-publish `hash=` line). Both sides' startup
includes the repo scan, announce pass, and profile publish.

### E2E `git clone` (`gittorrent://…`), 5 runs each, attempt 1 of 1 in every run

| Scenario                                  | gittorrent-zig | upstream          | plain `git daemon` (context) |
| ----------------------------------------- | -------------- | ----------------- | ---------------------------- |
| tiny repo, 1 file, ~0.2 KB pack (median)  | ~116 ms        | ~556 ms           | ~95 ms                       |
| fat repo, ~5.3 MB pack (median wall)      | ~966 ms        | ~2,023 ms         | ~807 ms                      |
| fat transfer rate                         | ~5.5 MB/s      | ~2.6 MB/s         | ~6.6 MB/s                    |

Per-run walls (ms): tiny zig 115-120, tiny upstream 540-654, tiny gitd
95-101; fat zig 962-1074, fat upstream 1877-2291, fat gitd 789-893.
The fat repo was byte-identical for both stacks (200 deterministic
files); both stacks clone the same HEAD and verified content every run.

### Peak memory during the clone (fetcher side = max RSS of the `git clone` process tree; seeder = daemon RSS sampled at kill)

| Scenario       | gittorrent-zig fetcher | upstream fetcher | gittorrent-zig seeder | upstream seeder |
| -------------- | ---------------------- | ---------------- | --------------------- | --------------- |
| tiny (median)  | ~5.1 MB                | ~69.9 MB         | ~1.68 MB              | ~72.5 MB        |
| fat (median)   | ~11.5 MB               | ~96.4 MB         | ~6.98 MB              | ~112.8 MB       |

Fetch-side tree max RSS is a max over waited processes, not a sum; git
plumbing subprocesses are common to both stacks. Thread counts during
service: 2 for the zig daemon, 11 for upstream's node process. Seeder
CPU during a fat serve: ~0.04 s (zig) vs ~1.0 s (upstream).

### CPU during the clone (tree-cumulative rusage, median)

| Scenario | gittorrent-zig    | upstream       |
| -------- | ----------------- | -------------- |
| tiny     | ~0.11 s (+0.01 s) | ~0.5 s         |
| fat      | ~0.19 s           | ~1.2 s (to 3.3)|

### Shipped footprint (what a peer deploys)

| Artifact                                   | Size      |
| ------------------------------------------ | --------- |
| zig release binaries (`gt`+daemon+helper)  | ~15.6 MB  |
| zig runtime beyond the binaries            | none      |
| upstream checkout (no node_modules)        | ~0.5 MB   |
| upstream node_modules (525 packages)       | ~127 MB   |
| node runtime (nvm v20 install dir)         | ~95 MB    |

The zig side is three self-contained binaries; the upstream side is a
source checkout, a dependency tree, and a JS runtime. The runtime
process footprints above dwarf the disk numbers.

## Cross-compatibility findings (announced, not swept under the rug)

- **DHT/announce layer interops.** The upstream client discovers peers
  and announces through the zig DHT node and vice versa (BEP 5 KRPC +
  announce_peer behave on both sides; exercised during setup and in the
  port's differential tests).
- **Profile layer does not, in either direction, by design.** Upstream
  stores its profile as a JSON string ≤ 950 bytes (hard failure above
  that) with `seq: 0` forever (study doc §4); the port ships a
  bencoded, signed, sharded chain (`{shard, repositories, next}`). A
  zig helper cannot parse upstream's JSON profile; upstream's helper
  cannot parse the port's shard chain. Documented divergence, not an
  accident: profiles of any size and monotonic sequences were the
  port's reason for changing the format. Standing disposition from the
  same review: wire-level interoperability where practical is
  sufficient; the sharded profile architecture is not on the table as
  a trade for compatibility with a historical proof of concept.
- **Upstream cannot serve what it announces without a bench patch**
  (above). The port can, and serves it to upstream's own clients at the
  pack layer (the piece engine speaks the shapes upstream's webtorrent
  expects).

## Follow-up: repeat-serve behavior (M9 items that landed same-day)

The first benchmark round measured only fresh daemons, which hid a
real defect class: a long-lived daemon serving repeatedly degraded
~+2 s per served clone (verified four-clone sweep on the pre-fix code:
1065 -> 2285 -> 4287 -> 6285 ms) because dead helper sockets
accumulated in the answering side's routing table and every fresh
fetcher paid its rpc timeout against them — in the commit-SHA path's
await order, and serially in the BEP 44 item walk.

Landed the same day (`25230b2`, `f950bbe`, `85454fe`): parallel query
batches processed by completion order, timeout eviction in every
lookup walk, `stop_on_values` + bootstrap-first for the fetch path,
stop-on-first-verified-value for the item walk (matching upstream's
own client), pipelined piece windows, non-blocking liveness sweeps for
answering nodes, and two fetch-path leak fixes.

Measured behavior after (same machine, ReleaseFast, SHA- and
content-verified per clone):

| Serve pattern                                     | Wall (median) |
| ------------------------------------------------- | ------------- |
| cold daemon, fresh commit (benchmark shape)       | ~963-974 ms   |
| same daemon, same commit (warm pack cache)        | ~268-273 ms   |

The warm path skips `git pack-objects` (~670 ms of the cold wall)
entirely, making a warm gittorrent clone ~3x faster than a plain
loopback `git daemon` clone. The cold wall remains generation-bound;
pipelining is loopback-neutral by measurement and pays off where round
trips have latency. Remaining: larger-pack ceilings (daemon memory is
still pack-sized), real-network shaping, multi-peer, profile scaling,
and the visibility layer (PLAN.md M9).

## Notes and limits

- Loopback only; single-seeder swarms; no NAT/WAN/multi-peer scenarios.
  On the fat clone the whole decentralized layer costs ~159 ms over
  plain `git daemon` (966 vs 807 ms) — decentralized discovery and
  transport for ~1.2x the native cost at this size. That balance is a
  sequential-transport artifact: the piece engine walks
  one-request-at-a-time, and TCP_NODELAY only removes the ~40 ms
  loopback stall, not round-trip count. Pipelining is the flagged next
  performance item (PLAN.md M9).
- The port's piece engine fetches pieces sequentially from one peer
  (no pipelining). After the NODELAY fix it still lands between plain
  git and upstream on loopback; pipelining is the obvious next step and
  is now measurable with this harness.
- Upstream runs 11-year-old JavaScript on a supported Node with best
  effort; some of its fat-transfer runs produced larger on-disk object
  stores (5.2-10.4 MB) - its webtorrent delivery plus `index-pack
  --fix-thin` unpacking, not content differences.
- The regression policy from docs/BENCHMARKS.md still applies; this
  file records the cross-implementation comparison that motivated it.

Reproduce: `sh tools/bench-vs-upstream.sh [runs-per-scenario]`. Raw TSV
from the run of record lives under
`~/projects/third-party-tools/bench-scratch/` (not committed; the
tables above are the record).

## Follow-up: disk-backed transfer path (M9 storage path, stages 1+2)

The same week, both sides of the storage path moved to disk (PLAN.md
M9): the seeder streams `git pack-objects` into the `GT_PACK_CACHE`
file and serves pieces from it by positional read, and the fetcher
downloads standard <= 16 KiB blocks, streaming every verified piece
into the target pack file before `index-pack` closes over it. The
seeder-side RSS claim in the tables above ("seeder rss grows by the
served pack") no longer holds: a 256 MiB payload peaks the daemon at
~2.3 MB and the streaming helper at ~4.3 MB (`tools/rss-probe.sh`;
cold clone 11-13 s including the pack build, warm 6.2-6.7 s,
sha256-verified). Bench-sized packs (<= 64 MiB) are unaffected in wall
terms (fat clone 1.15 s build-inclusive, single run). The remaining
memory ceiling is git's own: `index-pack` peaked ~0.8 GB at that
payload, and a plain `git clone` of the same repo held ~0.5 GB on the
receiving side — present in every git-based transport, ours and
upstream's alike.
