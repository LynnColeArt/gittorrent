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

## Roadmap (tracked in PLAN.md M10)

- **Plain third-party BitTorrent clients**: fetchable today by our
  stack; for qBittorrent/webtorrent to complete a magnet, our seeder
  needs a `ut_metadata` server (BEP 9) and standard bitfield
  handshake conformance. The torrent payload (a git packfile) is
  opaque to such clients until a companion step runs `git index-pack`.
- **Periodic re-announce**: commit SHAs and pack torrents currently
  announce once; real swarms need the standard announce refresh loop.
- **Publish-side UX**: `gt magnet` printing from a worktree (resolving
  the local daemon), and a `refs/tags/*` re-scan so newly created tags
  are announced without a daemon restart.
