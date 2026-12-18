# Benchmarks (baseline, 2026-12-17)

Environment: Linux x86_64, zig 0.16.0, default debug build unless noted.
Measured with `zig build bench` (tools/bench.sh). The harness is
deterministic; numbers move with the machine — treat these as
comparative baselines for the "Region 127"/"Stickman"-style resource
regressions the project tracks, not absolute truth.

| Metric                              | Value        |
| ----------------------------------- | ------------ |
| `gt` binary (Debug)                 | ~10.3 MB     |
| `gittorrentd` binary (Debug)        | ~20.2 MB     |
| `git-remote-gittorrent` (Debug)     | ~19.3 MB     |
| `gittorrentd` (ReleaseFast)         | ~6.2 MB      |
| `git-remote-gittorrent` (ReleaseFast) | ~5.5 MB    |
| `gt` (ReleaseFast)                  | ~3.9 MB      |
| daemon startup → `gt: serving`      | 23 ms        |
| daemon idle RSS (ReleaseFast)       | ~1.6 MB      |
| threads at idle                     | 2 (DHT + main accept) |

Notes:

- Debug builds are the default for development; production packaging
  should use ReleaseFast (the numbers are all in the same ballpark as
  the git binary chain that runs underneath, which dwarfs the
  networking core's footprint).
- Startup is dominated by process spawn, not protocol work: the DHT
  socket opens, one scan-and-announce pass (a single `git ls-remote`
  subprocess), and the profile self-store all happen before the
  `serving` banner.
- Idle RSS includes the in-process pack cache (empty when idle) — the
  cache is bounded (8 packs), so steady-state memory growth from
  serving is capped; the benchmark should be extended with a
  serve-N-packs RSS delta in a later pass.
- Thread count at idle is 2 by design (one DHT receive loop, one TCP
  accept loop, the main thread sleeps at exit in the daemon); scaling
  to N daemons is linear by construction.

Regression policy: any change that moves ReleaseFast binary size by
more than ~5% or idle RSS by more than ~10% should be called out in
the commit message.

Repeat-serve wall (same daemon, same commit, ReleaseFast, verified
clones): ~974 ms cold, then ~270 ms per clone — the bounded pack cache
skips `git pack-objects` (~670 ms of a cold serve) once a pack is
known. Recorded in the cross-implementation notes (see below), which
also document the repeat-serve degradation this path had and lost.

See also [BENCHMARKS-UPSTREAM.md](BENCHMARKS-UPSTREAM.md): the same
machine against the upstream Node implementation, including the
bench-only upstream patch and the port bugs the comparison caught
(multi-piece pack fixes, TCP_NODELAY, repeat-serve DHT hygiene).
