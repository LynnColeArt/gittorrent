# Private swarms (visibility R1–R4): protocol contract

The daemon publishes compact v2 keyrings or sharded v3 keyrings. Updated helpers also read v1.

## Capability model

A private repository is announced and served **only** through a
capability: a random 32-byte secret that is its own address. No commit
SHA ever leaks to the DHT for a private repository, and no profile,
descriptor or magnet is published. The secret admits a peer to the swarm. Reading a v2 or v3 snapshot also requires
a recipient private key that opens a wrap for that generation.

Out of band the capability is shared as:

```
gittorrents://<64 lowercase hex of the 32-byte secret>/<repo-name>
```

The `s` marks a sealed/capability swarm. The secret determines the swarm
identifiers (see constants below); nothing else is ever trusted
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

For zero through three recipients the v2 payload uses canonical bencode.

```
{"version": "hn/private-keyring/2",
 "generation": <n, u32>,
 "wrapped": [ {"pk": <64 hex x25519 recipient>,
               "epk": <64 hex ephemeral x25519 public>,
               "ct":  <hex sealed content key + 16 B tag>},
             ... within the 1000-byte item limit ...],
 "rotated": <ISO-8601 timestamp of this generation>}
```

Wrap construction per recipient: ephemeral X25519 keypair from a fresh
random 32-byte seed (never reused, never derived from the capability),
shared = X25519(ephemeral_secret, recipient_pk), key = HKDF-SHA256(
salt="gittorrent/wrap-v1", ikm=shared), sealed = XChaCha20-Poly1305(
key, nonce=SHA512("gittorrent/wrap-nonce" ‖ shared)[0..24], content
key bytes). The recipient public keys are visible to holders of the keyring.

### Sharded keyrings

For 4–256 recipients the keeper signs a v3 index at the same root.
Each item carries its generation as the signed BEP 44 sequence. The
daemon sorts wraps by recipient public key in unsigned byte order.

* Index bytes are `hn/private-keyring/3`, one NUL, the recipient count
  as a big-endian u16, then the first 24 bytes of each page's last
  recipient key, in order. The index has at most 32 entries.
* Page bytes are `hn/private-wraps/3`, one NUL, then up to eight consecutive
  records. Each record concatenates the raw public key (32 bytes),
  ephemeral public key (32 bytes) and sealed key with tag (48 bytes).
  All pages except the last contain eight records.
* The page signing identity uses the keeper seed as the master seed of
  `bep44.Identity`. Page i uses zero-based shard number
  `32 * (generation % 2) + i`. The publisher writes pages before the
  root. Alternating banks bound storage while the next index is built.
* Readers select the first upper bound at least as large as their own
  prefix. On an equal prefix they can continue across a page boundary.
  The reader checks the signed page sequence, exact page length and
  full recipient key before unwrapping. A missing or stale page fails
  the read. Retry after publication has propagated.

The publisher generates an independent random 32-byte content key on
startup and whenever the advertised refs or member list change. It
reserves the generation on disk before signing and serving the snapshot.
The daemon discards the cached bundle and builds the next pack from the
advertised object IDs. An unchanged snapshot can reuse its sealed bundle.
The capability stays stable. It cannot derive the content key.

Removing a member excludes their key from the next generation. Old
snapshots and previously downloaded data remain readable. An empty list
produces no wraps. Upgrade readers before admitting a fourth member.
The keeper signing seed still derives from the shared capability. Treat
the link as sensitive and verify the author's signed events separately.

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

## Hav integration

Use `hav sharing key` on a reader and `hav sharing add --key <hex>` on
the publisher. Publish with `hav publish --share capability`. Use
`hav sharing remove <hex>` to revoke future access on the next scan.
The daemon also checks the current snapshot before constructing a pack.
Team publication is open by link. Only public publication opts into
discovery.

Hav's headless tests exercise removal, continued access by a remaining
reader and restart in both object formats. GitTorrent tests check that
the previous key fails to authenticate new metadata and pieces.
