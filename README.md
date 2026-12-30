<div align="center">

# GitTorrent

**Peer-to-peer Git. Commit SHAs ride the BitTorrent DHT; packfiles travel as real torrents; `git clone` just works.**

A native Zig implementation of [cjb/GitTorrent](https://github.com/cjb/GitTorrent) — "the decentralization of GitHub."

`zig build test` · 41 tests · `zig build e2e` · real `git clone gittorrent://…` · tagged [`v0.1.0`](../../releases/tag/v0.1.0)

</div>

---

## Why this exists

In 2015, [Chris Ball](https://printf.net) described [GitTorrent](http://gittorrent.org):
a Git repository whose commits are announced on the BitTorrent mainline DHT,
where peers discover each other by commit SHA and trade packfiles over the
peer wire — no server, no database anywhere in the loop. His proof of concept
shipped as ~520 lines of JavaScript and stopped at a protocol sketch.

This project is the native re-implementation: a small Zig networking core
(mainline DHT, BEP 44 signed items, peer wire, sha1-verified piece engine)
plus the two upstream-compatible binaries so an ordinary `git clone` works —
with nothing central anywhere in the loop.

```text
git clone gittorrent://<40-char-user-key>/<repo>
```

GitTorrent fetch, release magnets, and authorized pushes support SHA-1 and
SHA-256 repositories. The publisher key and BitTorrent infohash stay 40 hex
characters. Use matching Git object formats on both ends.

## Also: magnets

A served repo can be handed out as a plain magnet URI — a frozen one
per release tag, and a re-printable one for HEAD, both backed by the
pack torrent the daemon already serves, cross-verifiable against the
publisher's signed profile:

```sh
GT_BOOTSTRAP="127.0.0.1:<dht-port>" gt magnet release <user-key> <repo> v1.0
gt magnet-clone "magnet:?xt=urn:btih:...&x.gt.u=..." my-clone
```

See [docs/MAGNETS.md](docs/MAGNETS.md).

## How a clone works

```mermaid
sequenceDiagram
    autonumber
    participant Git as git
    participant H as git-remote-gittorrent
    participant D as gittorrentd (seeder)
    participant DHT as BitTorrent DHT

    Git->>H: gittorrent://user-key/repo
    H->>DHT: bootstrap + BEP 44 get (profile)
    DHT-->>H: signed profile: refs for repo
    H-->>Git: list (sha, refs/...)
    Git->>H: fetch sha
    H->>DHT: get_peers(commit-sha)
    DHT-->>H: seeder address
    H->>D: BitTorrent handshake (infohash = commit sha)
    H->>D: ut_gittorrent ask(sha)
    D-->>H: sendTorrent(pack-infohash)
    note over H,D: discovery channel closes (upstream semantics)
    H->>D: new conn: handshake(pack-infohash) + requestMeta
    D-->>H: torrentMeta (metainfo)
    loop per piece (16 KiB)
        H->>D: request(index, begin, len)
        D-->>H: piece(data)
        H->>H: sha1 verify vs metainfo
    end
    H->>H: git index-pack (in GIT_DIR)
    H-->>Git: refs updated; checkout proceeds
```

## What's in the box

```mermaid
flowchart LR
    subgraph binaries ["shipped binaries"]
        D2["gittorrentd"]
        R2["git-remote-gittorrent"]
    end
    subgraph core ["gittorrent library core"]
        BC[bencode] --> DHT[dht: BEP-5 KRPC + BEP-44 items]
        DHT --> W[wire: BEP-3/10 + ut_gittorrent]
        ME[metainfo] --> W
        PD[packdriver: git plumbing] --> D2
        W --> D2
        W --> R2
        PR[profile: sharded signed items] --> DHT
        PR --> R2
        HLP[helper: git v1 dialect] --> R2
    end
    subgraph git ["git itself"]
        IPOBJ["objects + refs"]
    end
    PD <--> IPOBJ
```

- **DHT core** — BEP 5 KRPC over UDP (ping/find_node/get_peers/announce_peer),
  rotating response tokens, bounded routing table, iterative lookups.
- **BEP 44** — ed25519-signed mutable items over the exact `3:seqi…e1:v…`
  string, sequence monotonicity, persisted across restarts.
- **Profiles** — HKDF-sharded keypairs with `next` continuation chains, so a
  profile of any size fits the 1,000-byte mutable-item cap that upstream
  simply refused to handle. An actor-rooted variant (`bep44.ActorProfile`)
  signs shard 0 with the actor's own ed25519 key, putting the profile root
  at `sha1(actor pubkey)` — a hubnot actor is discoverable from the actor's
  public key alone, no forge URL anywhere.
- **Peer wire** — BEP 3/10 handshake/framing plus upstream's actual
  `ut_gittorrent` extension shapes (we read the npm source, not just the README).
- **Piece engine** — single-file metainfo with a content-derived infohash,
  per-piece sha1 verified *before* acceptance, final pack verified by
  `git index-pack --verify`.
- **Git bridge** — `git ls-remote`, `git pack-objects --stdout --revs`,
  `git index-pack`: git stays the authority on object identity and validity.

## The thought process

We (Lynn + a coding agent) chose an unusual discipline for a port: study first,
then climb the stack a milestone at a time, with a failing-fast harness at
every step. The milestones, and what each unlocked:

| # | What | The unlock |
| --- | --- | --- |
| M1 | bencode, with differential golden vectors + fuzzing | the wire grammar, provably right (the vectors caught a bug in our own *reference* encoder) |
| M2 | DHT node (BEP 5) | two in-process nodes bootstrapping over real UDP |
| M3 | peer wire + `ut_gittorrent` | the rendezvous swarm speaks upstream's dialect |
| M5 | daemon + git remote helper | **`git clone` works end to end** — including the export-ok privacy guarantee (unlisted repos never announce; the clone of one fails) |
| M4 | BEP 44 + sharded profiles | profiles of any size, signed, restart-safe sequences |
| M6 | metainfo + piece engine | packs travel as *real* content-addressed torrents |
| M7 | hardening | write deadlines, man pages, release pipeline |

The integration tests run real transports (two nodes, real UDP/TCP on
localhost) — no mocked loops. That discipline caught every bug that mattered,
including three field-name confusions in KRPC, a stack-aliased I/O buffer in
a value-returned connection, pointers into freed item buffers, and a deadlock
that turned out to reveal *upstream's own* semantic: the discovery channel
closes after `sendTorrent`, or the seeder's accept loop and the fetcher's
torrent connection deadlock.

Deliberate divergences (documented in
[docs/STUDY.md](docs/STUDY.md)): TCP/UDP transports instead of WebRTC; and
**no Bitcoin anything** — upstream's username registry was README prose
only, and this project will not build any replacement. Supported URL forms
are `gittorrent://<user-key>/<repo>` and plain `git://` passthrough.

## Hubnot integration (the destination)

[Hubnot](https://github.com/LynnColeArt/hubnot) distributes collaboration —
signed issues, proposals, reviews, governance, CI runs — as append-only
ed25519-signed git histories under `refs/hn/*`. Its *entire* external
transport protocol is `git push/fetch --atomic` against an ordinary remote.

The gittorrent core slots into that seam directly: a `gittorrent://` remote
carries both code and collaboration facts, and the DHT replaces the forge as
the discovery layer.

```mermaid
flowchart TD
    A["Hubnot: signed facts under refs/hn/*"] -->|"git push/fetch (the whole protocol)"| B["remote"]
    B -->|"today: github/gitlab/gitea/…"| G["forge"]
    B -->|"integration: gittorrent://"| GT["gittorrentd peers"]
    GT -->|"DHT discovery + piece-engine transfer"| P2["peers"]
```

Roadmap (feasibility researched in [docs/HUBNOT-INTEGRATION.md](docs/HUBNOT-INTEGRATION.md)):

1. **T0 — landed 2026-12-18.** The profile advertises every `refs/hn/*`
   namespace next to the code refs, and a plain
   `git fetch --atomic +refs/hn/*:refs/hn/*` — Hubnot's entire external
   transport seam — lands the collaboration chains through the DHT
   (e2e section 9; research in [docs/HUBNOT-INTEGRATION.md](docs/HUBNOT-INTEGRATION.md)).
2. **T1 — landed 2026-12-18.** The actor's ed25519 identity keys a second
   publication of the profile: shard 0 is signed by the actor key
   itself, so the profile root is `sha1(actor pubkey)` — computable by
   any consumer from the actor's public key alone (`gt actor root`),
   with no forge URL and no out-of-band key (e2e section 10).
3. **T2 — the honest gap.** A write/publish side (Hubnot's `sync` is
   bidirectional; upstream GitTorrent never built one). Publication
   snapshots, a Hubnot concept, are the natural unit.

## Build, test, verify

Requires Zig 0.16.0 and Git 2.x.

```sh
zig build                # gt, gittorrentd, git-remote-gittorrent
zig build test          # 41 unit + integration tests
zig build e2e           # real daemon, real git clone, privacy check
zig build bench         # binary sizes, startup, idle RSS
zig build release       # ReleaseFast binaries -> zig-out/release
```

Baseline numbers (`docs/BENCHMARKS.md`): ReleaseFast `gittorrentd` ≈ 6.4 MB,
startup-to-serving ≈ 25 ms, idle RSS ≈ 1.6 MB, 2 threads at idle.
Head-to-head against the 2015 Node original: `docs/BENCHMARKS-UPSTREAM.md`.

## Serving a repository

```sh
cd my-repo && touch .git/git-daemon-export-ok   # explicit opt-in: nothing announces without it
GT_ROOT="$HOME/repos" gittorrentd              # prints: dht-port, user-key, peer-port, serving
# discovery by actor (T1): GT_ACTOR_KEY_FILE holds a Hubnot actor's raw
# 32-byte ed25519 seed — never minted here — and consumers derive the
# gittorrent:// URL key from the actor's public key alone:
GT_ACTOR_KEY_FILE="$HOME/repos/actor.seed" GT_ROOT="$HOME/repos" gittorrentd
GT_ACTOR_ROOT=$(gt actor root "$ACTOR_PUBKEY")  # offline; 40-hex
GT_BOOTSTRAP="127.0.0.1:<dht-port>" git clone "gittorrent://$GT_ACTOR_ROOT" <repo>
# cloners via the ordinary user key:
GT_ROOT="$HOME/repos" gittorrentd
GT_BOOTSTRAP="127.0.0.1:<dht-port>" git clone gittorrent://<user-key> <repo>
# publications (T2, the write path): allowlisted actors may push
# ref updates to exported repos; the daemon verifies, fast-forwards,
# and adopts atomically (docs/PUSH-PATH.md)
GT_PUSH_KEYS="<actor-pubkey-64hex>" GT_ROOT="$HOME/repos" gittorrentd
# the pusher signs publications with its own seed file and pushes
# through plain git:
GT_PUSHER_KEY_FILE="$HOME/repos/pusher.seed" \
  git -C my-repo push "gittorrent://$GT_ACTOR_ROOT" main:refs/heads/main
```

Privacy is opt-in by construction: a repository without the export marker is
never announced, and a clone of it fails — enforced by the e2e suite.

## Status & limits

Experimental protocol, not a stable or hardened multi-tenant system.
Fetch is complete and the write path works end to end: peer
publications a seeder adopts under a key allowlist, pushed through
plain `git push gittorrent://…` (docs/PUSH-PATH.md).

## Reach a seeder across networks

Use a reachable IPv4 address and the UDP port in the seeder's
`gt: dht-port` banner as the bootstrap endpoint. Peers also need TCP
access to `gt: peer-port`. For direct exposure or same-port forwarding,
set `GT_DHT_PORT` and `GT_PEER_PORT` to fixed local ports.

To request [NAT-PMP](https://www.rfc-editor.org/rfc/rfc6886.html) mappings,
set `GT_NAT_PMP_GATEWAY` to the trusted gateway's IPv4 address before
launching the daemon. Leave it unset to avoid opening ports. The daemon
requests 120-second UDP and TCP leases and reports the assigned external
ports. It renews halfway through the shorter lease. A failed request
prevents startup. A lost or reassigned lease stops the seeder. Restart
and redistribute the bootstrap endpoint if it changes. Mappings expire
at the gateway after shutdown. This requires support at the gateway and
does not bypass an upstream NAT or a firewall.

DHT readers retry timed-out item and peer queries up to twice with
fresh transaction IDs. Mutable writes remain single-shot. The Hav
integration suite checks routed discovery and sync, NAT-PMP with port
translation and packet loss, and direct connectivity between two
public hosts.

### IPv6

Run the daemon with `GT_IPV6=1` to seed over IPv6, or give it an IPv6
bootstrap address. Readers can use `GT_BOOTSTRAP=[2001:db8::2]:46881`.
Each instance uses one address family. IPv6 routing uses 38-byte
`nodes6` entries and 18-byte compact peer endpoints. Mixed bootstrap
lists are rejected. Use a separate IPv4 instance for NAT-PMP or SSH relay.

### Outbound SSH relay

Set `GT_RELAY_SSH=user@relay.example` on a publisher behind inbound
filtering. Leave `GT_BOOTSTRAP` empty. Without a gateway setting the
seeder binds to IPv4 loopback and opens an outbound SSH connection.
With `GT_NAT_PMP_GATEWAY` also set it first tries mapping and uses SSH
on a startup mapping error. The relay uses `GT_DHT_PORT` and
`GT_PEER_PORT` on the remote host, or requests ephemeral ports.
Readers bootstrap against the relay address and reported UDP port.

Use a trusted SSH account with a verified host key, noninteractive
authentication, Unix socket forwarding and Python 3.11 or newer. The
remote Python bridge is embedded in the daemon. It forwards DHT reads
and TCP peer traffic to the publisher. It receives no repository files
or member keys. The relay can observe endpoints, public data and traffic
patterns. Sealed payloads stay encrypted. The relay is a single publisher
endpoint, with no DHT writes or routing through other publishers. Keep
the seeder running. Losing the session stops publication and requires a
restart.

## Discover public projects

Run `gt discover --via 127.0.0.1:6881 --json` with a reachable bootstrap
peer. Supply a name fragment after `discover` to filter locally. The DHT
walk collects profile hints and checks the signed listing flag before
returning project names, object formats, publisher roots and live Magnets.
Results depend on the peers reached. The walk examines at most 32 roots
and 16 shards per root.

Set `GT_LISTED=1` to list an open daemon profile. Listing defaults to off.
Sealed repositories stay outside the profile. Upgrade readers and seeders
together for [key rotation and sharded keyrings for up to 256 recipients](docs/PRIVATE-SWARMS.md).

## Docs

[STUDY.md](docs/STUDY.md) — the upstream protocol autopsy and port design ·
[PLAN.md](docs/PLAN.md) — milestones with acceptance criteria ·
[HUBNOT-INTEGRATION.md](docs/HUBNOT-INTEGRATION.md) — feasibility research ·
[TRACKERS-AND-VISIBILITY.md](docs/TRACKERS-AND-VISIBILITY.md) — the universe of projects ·
[MAGNETS.md](docs/MAGNETS.md) — magnet distribution (latest + release) ·
[PROJECT-IDENTITY.md](docs/PROJECT-IDENTITY.md) — signed project descriptors ·
[PUSH-PATH.md](docs/PUSH-PATH.md) — publications, the write path ·
[BENCHMARKS.md](docs/BENCHMARKS.md) — baselines · [BENCHMARKS-UPSTREAM.md](docs/BENCHMARKS-UPSTREAM.md) — vs the original · [e2e.sh](e2e.sh) — the acceptance harness.

## License

MIT. © 2015 Chris Ball (original GitTorrent); © 2026 the gittorrent-zig
authors. See [LICENSE](LICENSE).
