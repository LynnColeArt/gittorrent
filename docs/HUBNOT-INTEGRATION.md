# Research: Hubnot as an integration target for the gittorrent-zig core

Status: research note, 2026-12-17. Inputs: the original Go
implementation (`~/projects/hubnot`, v0.1.0-beta.3), the independent
Zig port (`~/projects/hubnot-zig`, wire-compatible with Go @
`51872db`), and this repo's library surface (`src/lib.zig`).

## What Hubnot is

Hubnot ("the decentralization of *collaboration*") is a Git-based
collaboration protocol: signed issues, proposals, review threads,
governance decisions, CI runs, signed memory, artifacts — all stored as
**append-only, Ed25519-signed Git histories per actor** under
`refs/hn/actors/<fingerprint>` plus family namespaces
(`refs/hn/memory/*`, `refs/hn/proposals/*`, …). Key property: **there is
no Hubnot service, database or forge dependency** — an ordinary Git
remote transports both code and collaboration facts. Private keys live
under `.git/hn/` and are never pushed.

Transport seam (both implementations): plain `git push --atomic` /
`git fetch --atomic -- <remote>` invocations with explicit
`refs/hn/...` refspecs (Zig: `src/sync.zig:478,624`; Go:
`internal/gitpublish/push.go:76`). That is the entire external
transport protocol.

## Why the gittorrent core fits this seam unusually well

1. **Identity overlap.** Hubnot actors are Ed25519; our BEP 44 items
   are Ed25519 (`std.crypto.sign.Ed25519` on both sides, Zig 0.16.0 in
   both projects). A Hubnot actor → BEP 44 mutable-item mapping
   (item key = sha1(actor-published key)) is the natural discovery
   layer: "which swarm serves this actor's facts".
2. **The remote-helper is already Hubnot-compatible.** git's v1 helper
   dialect treats `gittorrent://…` as just another remote. Our helper
   already lists and fetches *arbitrary ref names* (`refs/hn/*`),
   delivering objects via `git index-pack` — the collaboration facts
   ride the same path as code, exactly like any git remote. No Hubnot
   fact machinery changes.
3. **Both projects already support SHA-1 and SHA-256 repositories**
   (hubnot-zig exercises both). GitTorrent's *announce rendezvous*
   (commit-sha-as-infohash) is the only 20-byte-bound piece; the M6
   pack-torrent infohash is content-derived and hash-flexible. SHA-256
   repos use the rendezvous-key design noted as an open question in
   STUDY.md §6 — the piece layer needs nothing.
4. **Philosophical match.** Hubnot explicitly rejects provider
   dependencies; a peer-to-peer remote (each collaborator runs a small
   `gittorrentd` seeding their repository: code + `refs/hn/*`) removes
   the last central component instead of adding a forge API. The
   BitTorrent DHT *is* the missing "no service" discovery+transfer
   layer.

## Feasibility verdict: YES — in three tiers

**T0 — drop-in fetch (LANDED 2026-12-18, e2e section 9).** Put
`git-remote-gittorrent` on PATH; add a `gittorrent://` remote to a
Hubnot clone. `hn <anything>` that fetches/filters refs already works
through git. The caveat below — profile-mode URLs advertising only
heads — turned out unnecessary: the M5 daemon scan (`85a8657`)
publishes every `ls-remote` ref (HEAD, heads, tags, and any
`refs/hn/*` namespace), the profile map is refname-keyed, and the
helper's profile-mode `list` returns the entry unfiltered. What T0
actually needed was proof plus one real bug: the helper acked each
`fetch` line instead of answering once per batch, so git ran its
post-batch connectivity check mid-batch and a two-chain
`git fetch --atomic gittorrent://… +refs/hn/*:refs/hn/*` failed
("bad object … did not send all necessary objects") though every
object had arrived. e2e now covers Hubnot-shaped chains end to end:
an orphan actor chain head, a proposal head parented on it (ref
shapes from hubnot's documented fixtures), profile-mode `ls-remote`
listing both next to the code refs, the `--atomic` fetch landing both
heads with parentage intact, and a refused, explained push. Not yet
exercised against a repository produced by real Hubnot tooling (none
exists on this machine); the transport is refname-agnostic, so the
ride is identical, but the real-repo run stays open as an honest
checkmark.

**T1 — peer-seeded collaboration facts (LANDED 2026-12-18).** Each
Hubnot actor's device runs `gittorrentd` rooted at the repo, announces
`refs/hn/*` commit SHAs (T0 semantics: every ref announces), and
self-publishes the profile a SECOND time under the actor identity:
`GT_ACTOR_KEY_FILE` names the actor's raw 32-byte ed25519 seed — the
actor's own key, never minted here (a missing file refuses to start
rather than inventing an actor).

The decision that makes "by actor, not by forge URL" real is WHERE
THE ROOT SITS. Shard 0 of the actor profile is signed by the actor
key ITSELF (no HKDF indirection), so its BEP 44 item key is
`sha1(actor public key)` — computed by any consumer from the actor's
public key alone (`gt actor root <64-hex-pubkey>`: offline, no
secret). Had the root been an HKDF child of the seed, only the
key-holder could have derived its location, and discovery-by-actor
would have quietly meant discovery-by-holder. Shards >= 1 are HKDF
children under their own salt (`gittorrent-actor-profile-shards-v1`),
so one and the same 32-byte seed can stay an artifact-scope identity
elsewhere without either namespace stepping on the other —
cross-node-tested: 60 repositories published under both identities
from one seed, each chain resolving completely from its own root with
no shard shared (`src/profile.zig`, `src/bep44.zig` tests). The
daemon banner prints `actor-key <hex>` when the actor identity is
configured, and e2e section 10 clones through the actor root — the
user key absent from that flow — plus the honest negatives: the
private repo stays uncloneable by actor key, and a random root
resolves nothing.

Open for this tier: consuming an actual Hubnot `.git/hn/` key store
(the file formats live in hubnot/hubnot-zig; gittorrent reads a plain
32-byte seed) and running the flow against repositories produced by
real Hubnot tooling. No changes to fact formats — facts remain
exact-byte git histories.

**T2 — push path (the honest gap).** Upstream GitTorrent never
implemented a write side; Hubnot's `sync` is bidirectional. Options:
(a) pull-based replication (each node seeds its own facts; peers pull;
   fits "no service" and Hubnot's selection-based sync), which works
   *today* with T0/T1 for the fetch direction;
(b) a real push wire extension (signed publication snapshots already
   exist as a Hubnot concept — `internal/gitpublish` creates
   `refs/hn/publication-snapshots/*` before pushing; a gittorrent
   "publish" would exchange snapshot packs peer-to-peer and let the
   receiving side verify + adopt). Option (b) is the large one and
   should be its own design document after T1 evidence exists.
   *Status: option (b) designed and its seeder side landed 2026-12-18
   (docs/PUSH-PATH.md) — publications, exactly the snapshot exchange
   the design sketches, adoptable by peers under a seeder-local
   allowlist. The remote-helper `git push` integration remains open.*

## Risks and caveats

- hubnot-zig is *not* the original (Go is); "original" integration
  assessment above maps cleanly because both use the same git CLI
  transport seam. hubnot-zig is actually the easier consumer: same
  Zig version, and the core could be linked as a module (or run as
  the daemon binary next to `hn-zig`).
- The helper is fetch-only: `git clone` and `fetch` work, and push
  fails explicitly — git itself refuses when the helper advertises no
  push capability, and the helper prints an explanation for any push
  line that still reaches it (e2e asserts the failure is explained).
- The e2e privacy property (export-ok gating) must carry over: a
  Hubnot device seeding collaboration facts opts in explicitly.
- Scale: Hubnot's acceptance suites run at production-repo scale; our
  pack cache is bounded (8 packs) — fine, but profile shard churn
  under many-actor repos should be measured (bench harness exists).

## Recommendation

T0 landed (2026-12-18; e2e section 9 and the tier note above), and T1
landed the same day (e2e section 10; the actor-keyed tier above) —
discovery by actor key works today at the same surface `gt project
show` proved for project keys. The runs against real Hubnot tooling
output remain open whenever a facts-bearing repository is available
on this machine. Defer T2 until the pull-based model shows its limits
in practice.
