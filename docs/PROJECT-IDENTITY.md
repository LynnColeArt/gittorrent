# Project identity (signed project descriptors)

Mini's proposal, adopted and implemented at the layer that already
exists. The distinction it preserves is hers, stated plainly:

**A torrent infohash identifies a distribution artifact. A project
identity is a persistent, evolving key.** Ordinary BitTorrent
infrastructure — trackers, DHT nodes, swarm statistics — must remain
completely ignorant of any project semantics. All of the following is
invisible to them.

## The two identities

| Identity | Layer | Lifetime | Carried by |
| --- | --- | --- | --- |
| Artifact | torrent infohash (`xt=urn:btih:…`) | frozen per pack | release/latest magnets |
| Project | ed25519 key, purpose-derived from the publisher's master seed | persistent, evolving | signed BEP 44 descriptor |

## The descriptor (implemented)

`gt project publish <name> <head-sha> [--pack <ref>=<infohash>]…
[--vis public|unlisted|private]` publishes the descriptor as a
purpose-keyed BEP 44 mutable item (HKDF derivation
`hubnot-purpose-keys-v1` — its namespace cannot collide with the
profile shards, and the item key is the project's public identifier,
40 hex, same URL convention as user keys):

    {proto: "hubnot-project", ver: 1, name: <display name>,
     head: <40-hex commit>, packs: {<refname>: <infohash>...},
     vis: public|unlisted|private}

Mapping to the proposed JSON schema:

- `project_id` — the item key (sha1 of the derived public key).
- `signature` — NOT a field: the item's BEP 44 signature covers
  `bencode(seq) ++ value`, which is stronger (binds the sequence).
- `sequence` — the item's `seq`, monotonic and enforced (stale
  sequences are rejected by the DHT layer), persisted in the same
  seq store gittorrentd uses so co-located processes stay consistent.
- `head`, `infohash`, `name`, `visibility` — the descriptor fields
  above (`packs` maps refnames to pack infohashes, so a descriptor
  binds every distribution artifact a revision has).

`gt project show <project-key>` resolves, authenticates (the item's
signature is verified before the payload is trusted), decodes, and
prints. e2e covers publish → show → binding checks. Any DHT
participant can verify the same tuple from the same data.

## The two services

| Service | Responsibility | Status |
| --- | --- | --- |
| BitTorrent tracker (ordinary) | peers + swarm stats for infohashes | ours announces packs DHT-first; tracker announce-side interop remains open work — and ordinary trackers need **zero** Hubnot understanding |
| Hubnot project index | resolve project keys, verify descriptors, expose searchable metadata | proposed, trivially implementable: it is a DHT client plus signature verification — exactly what `gt project show` does today. Anyone can run one; communities, game-dev groups, universities each their own; Workbox can aggregate across indexes |

Indexes need no authority: verification is cryptographic, not
administrative. What an index claims beyond that (searchability,
freshness of its cache, name reputation) is that operator's problem.

## Trust, names, private projects

- **A valid signature proves the descriptor was authorized by its
  signing key. It does not prove the project is trustworthy or that
  its claimed name is legitimate.** Name/reputation handling belongs
  to the consumer (Workbox) — treat-on-first-use, pinning, or social
  signals are consumer policy; this layer deliberately ships none.
- `vis: public|unlisted|private` is carried in-band, but the strong
  privacy rule is consumer-side and simpler: **private projects do
  not publish descriptors to public indexes at all** — discovery runs
  through authenticated invitations, with encrypted content and
  descriptors where appropriate. The visibility research in
  docs/TRACKERS-AND-VISIBILITY.md (sealed payloads, recipient
  keyrings) is the follow-on for encrypted descriptors.
- Note the shape of "latest": a project descriptor's seq makes staleness
  detectable (magnet consumers can cross-check `head` against the
  descriptor), while the profile continues to resolve refs under the
  same signed identity.

## Implementation map

- `src/bep44.zig` — purpose-derived keys (separate HKDF salt).
- `src/project.zig` — descriptor encode/decode/publish/fetch, seq store
  integration, tests (cross-node publish/fetch, monotonicity, unknown
  project).
- `src/main.zig` — `gt project publish|show`.
- `e2e.sh` — publish with the daemon's own identity files, show
  verification incl. pack binding.
