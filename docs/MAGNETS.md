# Magnet distribution

Repos can be handed out as magnet URIs, on top of the machinery that
already exists: every pack served by `gittorrentd` is a real
content-addressed torrent (metainfo from the pack bytes, BEP 3 piece
transfer over the shared DHT), and every publisher already owns a
signed, mutable identity on that DHT (the BEP 44 sharded profile).
Magnets are the third leg: a link format things other than our helper
can carry.

## The two shapes

```
gt magnet latest <user-key> <repo> [--ref <refname>] [--via host:port]
gt magnet release <user-key> <repo> <tag> [--via host:port]
gt magnet-clone <magnet-uri> <target-dir>
```

Both print one magnet line:

```
magnet:?xt=urn:btih:<pack-infohash>&dn=<repo>@<shorthash>
      &x.gt.u=<user-key>&x.gt.r=<repo>&x.gt.h=<commit>&x.gt.b=<refname>
```

- `xt` is the pack torrent's real infohash — the seeder announces it
  to the DHT at cache insert, so the `xt` has an actual swarm behind
  it (`x.pe=<host:port>` hints are honored as fallback peers).
- `x.gt.u` is the publisher. `gt magnet-clone` fetches that
  publisher's signed profile over the DHT and cross-checks repo +
  commit **before any transfer**; mismatch refuses. This is what makes
  a magnet provably "Lynn's repo at commit X" instead of "bytes that
  hash together somehow".
- `x.gt.h`/`x.gt.b` carry the commit and the ref the magnet was cut
  from, so a clone can place refs and materialize a work tree, and
  gate on `git rev-parse <head>^{commit}`.

### Latest vs release — the honest asymmetry

**Release magnets are immutable by construction.** A tag points at a
frozen commit; its pack is content-addressed; the magnet never changes.
Release packs are also pinned past the daemon's FIFO pack cache, so a
published release keeps seeding even as later packs churn through the
cache.

**Latest magnets are pointers you re-print.** This is stated rather
than hidden: a torrent's infohash is content-derived, so any new HEAD
changes the pack torrent and its `xt`. The *stable* resolver for
"latest" already exists — the publisher's signed profile
(`gittorrent://<user-key>/<repo>` resolves refs through BEP 44). A
latest magnet is the convenient, carryable snapshot of what that
profile pointed at when it was printed. There is no honest way to have
a mutable-URL magnet without a resolver layer, and ours is the profile.
(If a future design wants in-band mutable resolvers, BEP 44 is where
that conversation starts — not by grinding infohashes.)

### Git object formats

Release and latest magnets support both SHA-1 and SHA-256 Git repositories.
`x.gt.h` carries the complete Git object ID, so `gt magnet-clone` can initialize
the corresponding repository format. `xt=urn:btih`, publisher keys, and
BitTorrent piece hashes keep their existing formats.

Live profile refs carry full object IDs too. The remote helper reports the
repository's Git object format through Git's `object-format` helper option.
SHA-1 repositories retain their existing peer-discovery keys. SHA-256
repositories derive a 20-byte rendezvous key for the BitTorrent handshake;
that key selects peers, while the subsequent request names the full Git
object ID. Use updated seeders and helpers for SHA-256 repositories.

### Before any transfer

`magnet-clone`'s integrity chain, in order:

1. provenance — `x.gt.u` present: profile fetched and cross-checked,
   else the clone is an *unverified mirror* and says so on stderr
   (anonymous mirrors are a feature; they just cannot claim provenance);
2. piece sha1s verified against the metainfo during download;
3. pack accepted by `git index-pack`;
4. the announced commit resolves (`git rev-parse <head>^{commit}`).

## What upstream never had

Upstream announced only branch heads, refused to ship a write/publish
story, and stopped at the announcement channel. This feature is the
first distribution shape that works *without* our remote helper at all:
the link is a standard magnet, discovery is standard DHT, transfer is
standard BEP 3 — only the "what do I do with the bytes" step is ours.

## Third-party client compatibility: verified, not aspirational

webtorrent (the client upstream was built on; installed with the
upstream dependency tree) completes our magnets today — DHT discovery
from our announced pack torrents, metadata via our BEP 9 ut_metadata
server, pieces over BEP 3, and the downloaded pack git-verifies
(`index-pack` + commit resolution). Re-run any time with
`sh tools/magnet-interop.sh`.

Getting there required three wire facts that a two-self test suite can
never reveal — each one is invisible whenever both peers pick the same
constants:

1. The dominant BEP 10 convention (bittorrent-protocol, qBittorrent)
   treats the `m` dict as instructions to the PEER: incoming frames
   carry OUR advertised id, outgoing frames must carry the peer's. We
   had it backwards; masked until a third party's ids differed.
2. The BEP 10 extended handshake must exclude nothing (plain clients
   advertise neither extension — ours used to reject them at the
   handshake) and must include `metadata_size`: webtorrent starts its
   ut_metadata fetch only after seeing it.
3. BEP 9's metadata payload is the INFO DICT, verbatim — its sha1 must
   equal the magnet's `xt`, and clients verify exactly that. Wrapping
   it (as `{"info": ...}`) made the client's strip-and-re-encode hash
   mismatch and loop on re-requests forever.

## How a tracker/scanner tells gittorrent torrents from legacy ones

Four independent surfaces, none requiring out-of-band knowledge:

1. The magnet link itself: the `x.gt.u/r/h/b` params — anything that
   parses the magnet sees publisher, repo, commit, and ref.
2. The BEP 10 extended handshake now carries
   `x_gittorrent: <40-hex publisher key>` (alongside our
   `v: gittorrent-zig ...` string); every peer that connects observes
   it. Note the shaping constraint: the ut_metadata payload cannot
   carry identity (it must hash to the infohash), so the handshake is
   the right wire surface.
3. The info dict's `name` field follows the `gt-<sha12>.pack`
   convention — a weak but scannerable signal.
4. Strongest: the signed profile. Anyone can DHT-get `sha1(x.gt.u)`
   and confirm that a profile signed by that publisher lists
   `<repo> -> <ref> -> <commit>` matching this torrent. Provenance
   without a central registry.

## Large payloads: AI weights and friends

The same magnets extend to huge blobs — but not through git packs.
Weights are content, not commits: `git pack-objects` over multi-GB
binaries, one infohash per 50 GB file, and today's piece engine
holding whole packs in RAM are all non-starters. The design that fits
the architecture:

- The repo carries a signed MANIFEST: content-addressed artifact refs
  under a `weights/` namespace — the sharded profile already makes
  such refs publishable at any size.
- Each artifact (or shard bucket) is its own torrent, seeded by the
  same peer-wire machinery, distributed by the same release/latest
  magnets: release magnets immutable per artifact version, latest
  resolving through the publisher profile exactly as repos do.
- The honest engineering bill, before any of that is real:
  - disk-backed piece serving (`pread` from the seeded file; a
    seeder's RSS must not equal the artifact size) — **landed**
    (PLAN.md M9 stage 1): packs build straight into the `GT_PACK_CACHE`
    disk cache and pieces serve from it by positional read; seeder RSS
    stays ~2 MB at a 256 MiB payload (`tools/rss-probe.sh`),
  - disk-backed download with streaming writes — **landed** (M9
    stage 2): the helper/magnet fetchers stream every verified piece
    straight into `git index-pack --stdin` while it runs (helper peak
    ~4.3 MB at a 268 MiB payload; git indexes as bytes arrive);
    git's own memory during that integrity gate (~0.8 GB observed at
    268 MiB) remains the multi-GB bound, not ours,
  - multi-file / opaque-blob metainfo (single-file today, and
    `magnet-clone` assumes git pack semantics on arrival).

That is the same storage-path project M9 lists for large repos; AI
weights raise its stakes from "nice to have" to "mandatory". The
protocol layer needs nothing new: announce, discovery, metadata, and
transfer already speak about arbitrary content.

## Roadmap (tracked in PLAN.md M10)

- **Landed**: ut_metadata server + BEP 10/9 conformance (verified with
  webtorrent), full bitfield, periodic rescan + re-announce thread
  (`GT_REANNOUNCE_MS`, default 15 min) so tags made after startup are
  announced and swarms survive DHT decay, peer-port banner.
- **Open**: multi-file metainfo, coordinated multi-peer retrieval
  (fail-over between seeders landed; per-piece scheduling still to
  come), magnet announce-side tracker interop if we ever run one,
  worktree-side publish UX (resolving the local daemon directly).
