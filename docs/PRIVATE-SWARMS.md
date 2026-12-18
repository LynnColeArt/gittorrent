# Private swarms (visibility R1–R4): protocol contract

Status: protocol specification, 2026-12-18. This is the M10-private milestone
from `docs/TRACKERS-AND-VISIBILITY.md` §1.3/§3, sequenced exactly as the
doc proposes (capability → encryption → keyring → MAC), each slice
independently testable. Implementers: `src/privacy.zig` is the single source
of truth for every constant in this document.

## Capability model

A private repository is announced and served **only** through a
capability: a random 32-byte secret that is its own address. No commit
SHA ever leaks to the DHT for a private repository, and no profile,
descriptor or magnet is published. Possession of the secret is the entire
access-control model (R1), proven on the wire per R4.

Out of band the capability is shared as:

```
gittorrents://<128 lowercase hex of the 32-byte secret>/<repo-name>
```

The `s` marks a sealed/capability swarm. From the secret every other
identifier derives (see constants below); nothing else is ever trusted
from the URL except the 32 bytes. A URL with fewer/more than 64 hex,
with non-hex bytes, with a `repo-name` that fails the existing public
repo-name validation, or with any query/fragment, is refused before any
network or file access.

## Derived identifiers (from the 32-byte secret S)

Every derivation is HKDF-SHA256 with purpose-bound salts, or plain
SHA-256/SHA-1 like BEP 44 requires. All salts are ASCII strings, exactly
as written:

| identifier | derivation | length | used for |
| --- | --- | --- | --- |
| rendezvous | `SHA-1("gittorrent/rendezvous" ‖ S)` | 20 B | DHT announce target `announce_peer(rendezvous, port)` and the peer-wire handshake infohash for the swarm |
| keeper seed | `HKDF-SHA256(salt="gittorrent/keyring-v1", ikm=S)` | 32 B | ed25519 seed whose BEP 44 item key `SHA-1(pubkey(keeper_seed))` stores the keyring item |
| content key n | `HKDF-SHA256(salt="gittorrent/content-v" ‖ n_be32, ikm=S)` | 32 B | XChaCha20-Poly1305 content key for generation n (n starts at 1) |
| wire MAC | `HKDF-SHA256(salt="gittorrent/wire-mac-v1", ikm=S)` | 32 B | HMAC-SHA256 key for R4 handshake proofs |
| piece nonce | `SHA-512("gittorrent/piece-nonce" ‖ content_key ‖ gen_be32 ‖ piece_index_be32)[0..24]` | 24 B | per-piece XChaCha nonce (the fetcher recomputes it locally; no nonce field travels) |

Piece storage and transfer privacy (R2): every piece of a private
repository's pack torrent is stored and served **ciphertext** under
`XChaCha20-Poly1305(content_key_n, piece_nonce, piece)`. The metainfo
carries the *plaintext* piece hashes, so integrity survives decryption:
the fetcher decrypts each piece with its locally derived nonce and key,
then verifies against the metainfo's SHA-1 before handing bytes to
`git index-pack`. The metainfo itself travels sealed:
`XChaCha20-Poly1305(content_key_n, nonce_from_SHA512[0..24] over
"gittorrent/meta-nonce" ‖ content_key ‖ meta_bencode_len_le32,
meta_bencode)`; the sealed frame replaces the plaintext bencode in the
`torrentMeta` response, prefixed by one flag byte `0x01` (0x00 = legacy
plaintext, for cross-checking that public flows are unchanged).

## Keyring item (R3)

The keyring item is a BEP 44 **mutable** item published by the keeper
identity at `SHA-1(pubkey(keeper_seed))`, sequence numbers from the
daemon's existing per-namespace `SeqStore` (namespace `"keyring"`).

Payload `v` is the canonical bencode of:

```
{"version": "hn/private-keyring/1",
 "generation": <n, u64>,
 "wrapped": [ {"pk": <64 hex x25519 recipient>,
               "epk": <64 hex ephemeral x25519 public>,
               "ct":  <hex sealed content key + 16 B tag>},
             ... up to 256 ...],
 "rotated": <ISO-8601 timestamp of this generation>}
```

Wrap construction per recipient: ephemeral X25519 keypair from a fresh
random 32-byte seed (never reused, never derived from the capability),
shared = X25519(ephemeral_secret, recipient_pk), key = HKDF-SHA256(
salt="gittorrent/wrap-v1", ikm=shared), sealed = XChaCha20-Poly1305(
key, nonce=SHA512("gittorrent/wrap-nonce" ‖ shared)[0..24], content
key bytes). Recipients decrypt every wrap until one opens (bounded at
256 tries), or fail closed when none does — the item itself never says
which wrap is whose, and membership of the list is not secret.

Revocation contract (documented, deliberate): publishing generation n+1
without a revoked recipient AND rotating the content key to
`content key n+1` revokes future access; previously downloaded pieces
remain readable to whoever held the old key. Re-encrypting history is an
owner-initiated migration, never a protocol guarantee.

The keeper signs the keyring item with the keeper seed — the owner's
publication identity never signs capability items, so a capability leak
cannot be confused with (or used to impersonate) the owner's public
profile. Daemon publishes the keyring item whenever the shares file
mtime or generation changes, and at every announce gate. With zero
shares the keyring item is still published (so a future first member
can start immediately); the wraps list is empty and the metainfo stays
sealable to nobody — by design, an unshared private swarm has exactly
zero readers.

## Share files

Per private repository, hubnot (or the operator) maintains:

* `<repo>/.git/gittorrent-capability` (0600): the raw 32-byte secret.
  Written by the explicit act that creates the capability. Present =
  the repository is a private swarm. Absent = public/export-ok
  semantics, unchanged.
* `<repo>/.git/gittorrent-shares` (0600): one line per authorized
  member, `x25519:<64 lowercase hex>` (the members' X25519 public keys,
  converted from their hubnot actor identities). Lines that fail this
  exact shape are refused at write time and skipped at read time.

Daemon environment for a private repository:

* `GT_CAPABILITY_FILE` (replaces the export-ok marker for this repo)
* `GT_SHARE_FILE` (the shares list)

A repository with a capability file is never included in the public
profile scan; announcing it means `announce_peer(rendezvous, port)`
per rescan. Both the scan and the rescan/announce gate (T2) honor this.
A repository with BOTH capability and export-ok marker is refused at
scan time with an explicit operator message (conflicting visibility).

## Wire authentication (R4)

The `ut_gittorrent` extension handshake carries an additional
bencode string field `mp`: `HMAC-SHA256(wire_mac,
rendezvous ‖ reserved ‖ local handshake bytes)`. The server verifies
before serving anything on the connection. Failure handling: the
connection is kept open and answered with nothing for 1–2 s (a
drip-fed delay, so a failed probe is indistinguishable from a slow
peer), then dropped. The fetcher sends `mp` whenever the URL scheme is
`gittorrents://`; it MUST NOT send `mp` for public swarms (a public
swarm's rendezvous is the commit sha, and possession is public).

## Hubnot side

* `hn publish --share team` on a repository **without** the capability
  file: unchanged (today's gittorrent profile swarms; open payload).
* `hn sharing init` creates the capability file + empty shares list and
  switches the repository's publication class to `capability` (a new
  visibility value above `private`/`team`); `hn publish --share team`
  on a capability repository seeds it as a private swarm, printing
  `gittorrents://<hex>/…` instead of the user-key URL.
* `hn sharing add <ACTOR>` appends the actor's X25519 pubkey
  (converted from the actor identity via `X25519.KeyPair.fromEd25519`)
  and republishes the keyring at generation n+1 (same content key);
  `hn sharing remove <ACTOR>` rotates (new content key, list without
  the member). `hn sharing list` prints active members.
* `hn sync` accepts `gittorrents://` remotes in the fetch-only seam
  (protocol allowlist gains `gittorrents`; the helper and quarantine
  env see the exact scheme). Raw `gittorrents://` arguments are refused
  with named-remote guidance like `gittorrent://`.

## Test doctrine

Every slice ships bencode-independent unit vectors for the
derivations (fixed S → fixed rendezvous/keeper key/item key/wire MAC
printed in hex, pinned in privacy.zig tests), round-trip wrap tests
(each member unwraps, non-members fail), sealed-metainfo
round-trips, and the e2e negative: a daemon with a capability file
resolves nothing by commit sha, serves nothing without the wire MAC,
and the keyring gate admits exactly the listed members. The e2e
positive exercises the full loop: hubnot `hn sharing add` → daemon
seed window → helper fetch → `git index-pack` lands the private
repository's history in a fresh clone.
