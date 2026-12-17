# Research: a universe of projects — trackers, visibility, private keys

Status: design research, 2026-12-17. Question: what does gittorrent-zig
need so that a world of ubiquitous trackers can index *every* project —
and so that the three visibility classes (open+listed, open+unlisted,
closed+private) are each actually supported rather than assumed?

## 0. The reframing that makes "trackers everywhere" tractable

In classic BitTorrent, "trackers everywhere" means federated HTTP index
services. This port is DHT-first, which inverts the model in a way that
fits GitTorrent's no-service philosophy:

- **Every DHT node is a partial tracker.** A DHT node already holds
  peer records for the infohashes it has seen. Two protocol pieces turn
  that from "passive memory" into a directory fabric:
  **BEP 51 `sample_infohashes`** (nodes serve rotating random samples
  of the infohashes they track — an unsearchable but crawlable universe)
  and **BEP 44 storage** (already implemented here: signed items, and
  the natural substrate for signed project descriptors).
- **The index is content-addressed, not operator-addressed.** Trust in
  a "tracker" is never required for *authenticity* — everything fetched
  is signature- or hash-verified. Trackers/indexers compete on
  *availability and search quality* only, which is why many small ones
  can exist everywhere without becoming a trust perimeter.

So the target fabric is: the DHT as discovery substrate (already done:
M2), BEP 44 as the signed directory (done as a mechanism: M4), BEP 51
sampling as the universal crawler feed (to build), plus a thin,
optional indexer/role for search (to design).

## 1. The three visibility classes — what each needs

### 1.1 Open + listed ("the universe of open projects")

Needs: signed discovery descriptors + swarm health.

- **Descriptor items.** Publish per-repo descriptors as BEP 44 *immutable*
  items: `{name, user-key, refs, description, announce port, updated}`.
  The mutable profile chain (M4) already carries repos+refs; add the
  immutable descriptor as the *crawl target* and keep the mutable chain
  as the *current pointer*. Mutations cost nothing (seq is per key).
- **Crawlable universe.** Node-side BEP 51 samples over *mutable keys +
  immutable descriptor infohashes it has seen*, rate-limited. A beacon
  on every `gittorrentd` makes the whole universe indexable by anyone
  running a DHT node; no single directory exists.
- **Optional indexers.** A search index over crawled descriptors is a
  *viewer*, not an authority: it can spam-filter, rank, and be wrong;
  it cannot lie about content. Running one is a separate deployment,
  not a protocol change.

What's missing in the codebase: descriptor item schema + publication
(derives from M4 publish), BEP 51 sample/handler (new, small), a crawler
tool (thin, can be a `gt index` subcommand later).

### 1.2 Open but unlisted ("know the name, find the swarm")

This class is *mostly already how the system works* — publishing is
export-ok-gated and profile shards are opt-in. What must be made
explicit:

- **The unlisted contract.** Unlisted = the repo's rendezvous key pair
  exists and is announced on the DHT, *but* no profile shard, no
  descriptor, no indexer entry — and optionally, no announce at all
  (direct peer address sharing only). Document the metadata leakage of
  each level honestly (see §2): announces disclose interest and
  possession of whatever the rendezvous key is.
- **Capability links.** The shareable form of an unlisted repo is its
  user-key/hex key — already the URL form. Add a `gt publish unlisted`
  (or `--unlisted`) mode that announces + seeds and prints the
  capability, with zero directory publication: a five-line daemon
  option (`publish: listed|unlisted|seed-only`).
- **Ephemeral swarms** are a natural subset (announces decay; DHT
  records expire) — nothing to build, but worth a doc line: unlisted
  repos that stop being seeded vanish without tombstones. That is the
  intended behavior for this class.

What's missing: the publish-mode option, capability-link printing,
docs. No wire changes.

### 1.3 Closed + private ("some repos must stay closed")

This is the class with real protocol work. Three properties are needed:
**unenumeratable rendezvous**, **unreadable payloads**, and
**recipient-scoped access**. A threat model first, because private repos
change every trust assumption:

- *Who do we not trust?* DHT node operators (they see lookups and
  announces), tracker/indexer operators, casual peers who discover the
  swarm, line observers.
- *Who is trusted?* Recipients named by the repo owner; the owner's own
  devices.
- *Disclosures we accept in the private class:* the DHT learns that
  "some resource with rendezvous H exists" and who is looking for H.
  IP addresses of participants leak (inherent in any P2P transport;
  Tor-style transport is future work, not a gittorrent property).

**R1 — Unenumeratable rendezvous.** Never announce a commit-SHA-derived
infohash for a private repo: a hostile DHT operator who knows the repo
exists can dictionary-attack commit hashes (git object enumeration is
cheap for known public content). Private repos get a **random 20-byte
rendezvous key** (capability), generated once and stored in the private
capability file with the repo. Everything else (the pack torrent's
*real* infohash, BEP 44 pointers, metainfo) hangs off capability-derived
keys: `rendezvous = H("gittorrent/rendezvous" || secret)`; profile
pointers for private repos live under a *separate* private item key, or
under no profile at all (capability links only).

**R2 — Encrypted payloads.** Packs and metainfo travel sealed:
XChaCha20-Poly1305 (std.crypto.aead.chacha.XChaCha20Poly1305, per-torrent
content key), pieces ciphertext on the wire, verified after decryption
(the metainfo's plaintext piece hashes remain the integrity authority).
Key exchange to recipients: wrap the content key per recipient
(X25519 to their public keys — std.crypto.dh.X25519).

**R3 — Recipient-scoped access.** A per-repo **keyring item** (BEP 44
mutable, private item key, signed by the owner's identity): the current
content key, wrapped for each authorized recipient's X25519 key, with a
seq-bumped rotation history. Recipients resolve their wrap by their own
pubkey. Revoking = publish a new keyring seq without the revoked
recipient *and* rotate the content key (old packs remain readable to
whoever held the old key — document that as the revocation boundary:
future secrecy, not retroactive erasure; re-encrypting old packs is an
owner-initiated migration, not a protocol guarantee).

**R4 — Authenticated wire.** Possession of the capability secret proves
membership: derive a per-torrent handshake MAC key
(`HKDF(secret, "wire")`) and require the extension handshake to carry
its proof before serving anything. A peer who stumbled onto the swarm
via DHT gets nothing: the handshake without proof is dropped after a
drip-fed delay (don't advertise "closed" — reply-then-drop looks like
any slow peer).

What's missing: capability file + `gt daemon --capability`,
encrypt-at-seed/decrypt-after-fetch in packdriver, the keyring item
schema + wrap/unwrap, MAC'd extension handshake, and visibility-tier
config in daemon + helper. All use primitives already in std.

### 1.4 The classes interact in one direction only

A repo is exactly one class. Open-listed repos may reference
unlisted/closed ones only as opaque URLs; closed repos never disclose
their open-world identity in the clear (their descriptors, when
encrypted, ride the sealed path too). This keeps the private threat
model composable instead of leaky.

## 2. Honest leakage ledger (per class)

| Observer | sees, listed | unlisted | closed |
| --- | --- | --- | --- |
| DHT operator | lookups, announces, descriptor content, peer IPs | lookups/announces for capability keys (opaque), peer IPs | lookups for random keys (opaque), peer IPs |
| Tracker/indexer | full descriptor (signed) | nothing (none published) | nothing |
| Discovered peer | everything (open) | everything (it's open) | MAC-gated: nothing without the key; sealed payloads after |
| Line observer | plaintext framing today; plaintext metadata | plaintext capability URL if shared in the clear | encrypted payload frames (framing sizes leak piece sizes; padding is future) |

## 3. Work breakdown (proposed milestones)

- **M8 — visibility tiers + unlisted class (small).**
  `publish: listed|unlisted|seed-only` daemon mode; capability-link
  output; helper/daemon docs; descriptors NOT published for unlisted.
  Ships the second visibility class with zero wire changes.
- **M9 — directory fabric (mid).** BEP 51 sample_infohashes +
  sample handling (crawler feed), descriptor items + `gt publish/list`
  tooling, optional indexer deployment note. Makes "trackers
  everywhere" literal: every node crawls, anybody can index.
- **M10 — private repos (large).** R1–R4 above: capability keys,
  sealed packs + metainfo, keyring items, MAC'd wire. Sequenced as:
  capability keys first (kills enumeration), encryption second, keyring
  third, wire MAC last — each step independently testable.
- **M11 — hardening pass.** Padding policy (framing-size leakage),
  rate limits on announce/put, and the push-path decision (if Hubnot
  T2 lands, private *push* inherits the same crypto envelope).

## 4. What the current codebase already gives us

- BEP 5 DHT with announce/get (M2) — the substrate.
- BEP 44 mutable/immutable items with ed25519 signatures and seq rules
  (M4) — the directory and keyring substrate.
- Sharded signed profiles with `next` pointers (M4) — the listed-class
  directory; the unlisted class simply doesn't publish them.
- Content-derived pack torrents with piece verification (M6) — the
  transport; private repos swap the metainfo channel for a sealed one.
- Export-ok gating (M5) — the existing opt-in behavior that becomes the
  `publish` modes.
- Bench + e2e harnesses — every new tier needs its negative test
  (unlisted: no descriptor retrievable; closed: a keyless peer gets
  nothing).

## 5. Open questions (to resolve before/during M10)

1. Keyring revocation UX: rotate-in-place vs new capability per
   generation (old capability keeps working until re-seed).
2. Do descriptor items live under the publisher's identity key
   (one item per repo) or a per-repo derived key (one per repo, rotate
   independently)? — trade: revocation granularity vs lookup count.
3. Whether "closed" repos also mask piece sizes (fixed-size sealed
   pieces) — cheap to do from M10-1 onward if decided early.
4. Indexer abuse containment (descriptor spam) — signature requirements
   plus rate-limited crawl makes it an availability problem only; accept.
