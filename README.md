# gittorrent-zig

A native Zig port of [GitTorrent](http://gittorrent.org) — "the
decentralization of GitHub" — originally implemented by Chris Ball in
JavaScript ([cjb/GitTorrent](https://github.com/cjb/GitTorrent), MIT).

GitTorrent is a peer-to-peer network of git repositories: commits are
announced on the BitTorrent mainline DHT under their git SHA-1, peers
discover each other through that DHT, and packfiles travel the
BitTorrent peer wire. A plain `git clone` of a `gittorrent://…` URL
works through git's remote-helper mechanism.

## Status

| Component                  | Upstream (JS)                              | Zig port                                   |
| -------------------------- | ------------------------------------------ | ------------------------------------------ |
| bencode                    | transitive npm deps                        | done, fuzz + differential vectors (M1)     |
| CLI                        | two node scripts                           | done (`src/main.zig`)                      |
| DHT core (BEP-5 KRPC)      | `bittorrent-dht` (cjb `dht-store` fork)    | done, two-node integration (M2)            |
| mutable profile store      | `dht-store` + `elliptic` (ed25519)         | done, sharded + persisted seq (M4)         |
| peer wire + `ut_gittorrent`| `bittorrent-protocol`, `bittorrent-swarm`  | done (`src/wire.zig`, M3)                  |
| packfile transfer          | `webtorrent` piece engine                  | done — sha1-verified piece engine + metainfo (M6); direct stream kept as fallback |
| daemon                     | `gittorrentd`                              | done (`src/daemon.zig`, M5)                |
| git remote helper          | `git-remote-gittorrent`                    | done (`src/helper.zig`, M5)                |
| git plumbing glue          | subprocess `git ls-remote`/`index-pack`    | done (`src/packdriver.zig`, M5)            |
| username registry          | Bitcoin OP_RETURN (described, unimplemented upstream) | out of scope                     |

## Build

Requires Zig 0.16.0.

```
zig build          # builds gt + gittorrentd + git-remote-gittorrent
zig build test     # runs unit tests (24, incl. two-node DHT/wire integrations)
zig build e2e      # real daemon + real `git clone gittorrent://...`
zig build bench    # baseline benchmarks (docs/BENCHMARKS.md)
```

## Docs

- `docs/STUDY.md` — analysis of the original cjb/GitTorrent @
  `7b25402100059692b7161f05a8a23e872bf1f3dc` (2015-09-25): protocol
  walkthrough, dependency mapping, observed bugs, and the Zig design.
- `docs/PLAN.md` — milestone plan with acceptance criteria.

## Known divergences from upstream

- Transports are native TCP (peer wire) and UDP (DHT); upstream also
  had Node's uTP and WebRTC paths. Wire protocols (BEP 3/5/10/44) are
  kept faithful.
- Early milestones stream a packfile over the negotiated peer
  connection; the full BitTorrent piece engine lands in M6. The
  `ask`/`sendTorrent` exchange shape matches upstream either way.
- The Bitcoin username registry was never actually implemented
  upstream and is deliberately out of scope here.

## License

MIT — see `LICENSE`. This is a port of MIT-licensed upstream work;
Chris Ball's upstream copyright is retained alongside this port's.
