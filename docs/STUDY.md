# GitTorrent study notes (source for the Zig port)

Upstream studied: <https://github.com/cjb/GitTorrent>
Commit: `7b25402100059692b7161f05a8a23e872bf1f3dc` (2015-09-25, v0.1.9)
Author: Chris Ball — license: MIT.
Primary literature: the announcement post,
<http://blog.printf.net/articles/2015/05/29/announcing-gittorrent-a-decentralized-github/>.

## 1. What GitTorrent is

A peer-to-peer network of git repositories built out of existing
BitTorrent parts:

1. The **BitTorrent mainline DHT** (BEP 5) is the rendezvous point.
   Every publishable git commit SHA-1 is treated as a 20-byte
   infohash; seeders `announce_peer` under that hash with their
   peer-wire port. Nothing about the swarm needs a real `.torrent`
   file — the hash is used purely as a lookup key.
2. The **BitTorrent peer wire protocol** (BEP 3 handshake + BEP 10
   extension negotiation) carries a custom extension,
   `ut_gittorrent`, through which a fetcher asks for a packfile and
   the seeder points it at the actual torrent that contains it.
3. **BEP 44** (mutable/immutable DHT items) stores signed "user
   profiles" — a user's repos and their latest SHAs — under the
   SHA-1 of an ed25519 public key.
4. Git's **remote-helper interface** lets stock `git clone
   gittorrent://…` work with no git patches: the helper implements
   `capabilities` / `list` / `fetch` over stdin/stdout.
5. A **username registry** was described in the upstream README
   (`@username!key` via Bitcoin OP_RETURN) but no code for it ships in
   the repo, and the port excludes it entirely — no Bitcoin anything.
   The supported URL forms are user-key and `git://` passthrough.

## 2. Repository anatomy (the entire upstream code base is 520 lines of JS)

| Path                   | Role                                                              |
| ---------------------- | ----------------------------------------------------------------- |
| `git-remote-gittorrent` (189 ln) | git remote helper; the fetch side of the protocol       |
| `gittorrentd` (191 ln)           | the daemon; the announce/seed side                      |
| `git.js` (129 ln)                | packfile-protocol v1 client driving `git-upload-pack`   |
| `config.js` (11 ln)              | defaults via `rc`: bootstraps, UDP port 6881, peer port 30000, key file |
| `package.json`                   | two `bin` entries; dependency manifest                  |

The real machinery lives in npm dependencies, not in this repo:

| Dependency                        | Provides                                   | Zig counterpart         |
| --------------------------------- | ------------------------------------------ | ----------------------- |
| `bittorrent-dht` (cjb fork `#dht-store`) | BEP 5 DHT + BEP 44 put/get           | `src/dht.zig` (M2, M4)  |
| `bittorrent-protocol` / `bittorrent-swarm` | BEP 3 handshake, BEP 10 extensions, swarm mgmt | `src/wire.zig` (M3, M6) |
| `ut_gittorrent` (cjb, separate npm pkg)    | the `{gittorrent: …}` extension messages      | `src/wire.zig` (M3)     |
| `webtorrent`                      | metainfo, piece engine, `seed()`/`download()` | M6                      |
| `elliptic`                        | ed25519 keys/signing for BEP 44             | `std.crypto.sign.Ed25519` |
| `magnet-uri`                      | only used to hex-decode `xt=urn:btih:<sha>`  | trivial parser          |
| `rc`                              | config file + env override                  | small config module     |

## 3. End-to-end protocol walkthrough (as the code actually does it)

### Publish side — `gittorrentd`

1. After DHT bootstraps, glob `*/{,.git/}git-daemon-export-ok`
   (gittorrentd:79) — same export marker as `git-daemon`.
2. For each repo, spawn `git ls-remote <dir>` (git.js:7-25) and keep
   `HEAD` plus `refs/heads/*` (gittorrentd:90-97).
3. For each distinct SHA: `dht.announce(sha, 30000)` — the commit
   hash is announced verbatim as the DHT infohash
   (gittorrentd:98-106). 30000 is also the TCP port the daemon later
   listens on (`config.dht.announce`).
4. Publish the user profile with a BEP 44 **mutable put**
   (gittorrentd:121-143): `k` = 32-byte ed25519 public key (padded),
   `v` = JSON profile ≤ 950 bytes, `seq` = 0, `sig` = `r||s` each
   padded to 32 bytes (64 total). Per BEP 44 the item's lookup key is
   `sha1(public key)` — that 20-byte value is the "user ID" seen in
   `gittorrent://<hex40>/…` URLs.
   Profile shape in code (gittorrentd:40-41, 87-97):
   `{ repositories: { <reponame>: { <refname>: <sha> } } }`.
   Note: the README describes `repositories` as an *array* of
   `{name, refs}`; the code (both sides share it) uses an object map.
   The port follows the code.
5. Listen on TCP :30000. For each incoming BitTorrent handshake the
   daemon answers with its own handshake (peer id prefix `-WW<ver>-`)
   and services `ut_gittorrent.generatePack` (gittorrentd:145-190):
   spawn `git-upload-pack --strict <dir>`, negotiate the pack
   protocol (see §4), stream stdout to a temp file `<sha>.pack`,
   then `webtorrent.seed(<file>)` with `tracker:false` (DHT only).
   WebTorrent computes the metainfo (and its infohash) from the
   file; the daemon replies `sendTorrent:<that infohash>`.

### Fetch side — `git-remote-gittorrent`

1. Git invokes `git-remote-gittorrent <remote> <url>` and speaks the
   remote-helper protocol (v1 subset) on stdin/stdout:
   `capabilities`, `list`, `fetch <sha> <ref>`
   (git-remote-gittorrent:39-76).
2. URL forms (git-remote-gittorrent:80-114):
   - `gittorrent://<hex40>/<repo>` where hex40 is the BEP 44 user key:
     `dht.get(key)` → verify-free consumption of the signed profile
     JSON → the ref list of that repo (`talk_to_git`).
   - `gittorrent://<host>/<repo>`: rewritten to `git://` and resolved
     with a real `git ls-remote` — a "CDN mode" where only object
     transport is decentralized.
   - `gittorrent://<username>`: not supported — upstream's
     blockchain-based registry was never built and this port will not
     build a replacement.
3. For each requested SHA the helper:
   - pretends the SHA is an infohash
     (`magnet:?xt=urn:btih:<sha>` is parsed just to hex-decode it;
     git-remote-gittorrent:145-150),
   - `dht.lookup()` that hash and joins every reported peer into a
     BitTorrent swarm for that infohash,
   - on each wire: performs the BT handshake with
     `infohash = <commit sha>`, registers `ut_gittorrent`, and on the
     extension's handshake sends `ask(sha)`
     (git-remote-gittorrent:151-157), which on the daemon triggers
     step 5 above,
   - on `receivedTorrent(infoHash)`: downloads the actual packfile
     torrent via WebTorrent (DHT-only, metadata exchanged with
     `ut_metadata` on that second swarm), streams the assembled file
     into `git index-pack --stdin -v --fix-thin`
     (git-remote-gittorrent:172-184), exits when all wanted SHAs are
     done.

In other words: **the commit-SHA swarm is an advertisement channel**;
the packfile itself is delivered as an ordinary (single-file)
BitTorrent torrent whose infohash was negotiated over the extension.

### Packfile protocol client — `git.js`

Hand-rolled pktline conversation with `git-upload-pack --strict
<dir>` (git.js:37-127), following the upstream reference
(`Documentation/technical/pack-protocol.txt`): send `want`, flush,
optional `have`, flush, `done`; read ref list, wait for `NAK` (or
final `ACK…continue`), then pipe raw stdout as the pack stream.

## 4. Observed upstream quirks (worth not porting)

1. `gittorrentd:101-105`: the announce callback logs "Announced" only
   when `err !== null` — inverted error check.
2. `gittorrentd` always publishes with `seq: 0` (gittorrentd:132);
   BEP 44 consumers ignore items whose sequence number does not
   advance, so repeated publishes during one process would not
   propagate. The port must use a monotonically increasing `seq`.
3. `bpad` (gittorrentd:65-73) returns `undefined` when the buffer is
   longer than the target (dead path today, landmine tomorrow).
4. Packfiles are written to the daemon's CWD as `<sha>.pack`
   (gittorrentd:169) — no temp dir, no cleanup, racy across repos
   serving the same SHA.
5. The fetcher asks with `parsed.infoHash` (git-remote-gittorrent:156):
   correct today *only because* the commit SHA is used as the
   handshake infohash — the same 20 bytes are doing double duty as
   "git SHA-1" (ask) and "BT infohash" (swarm). The port documents
   this invariant in one place instead of sprinkling it.
6. `fetch` prints `"\n\n"` on stdout after the last `index-pack`
   (git-remote-gittorrent:179-182) — a load-bearing quirk for the
   remote-helper protocol; keep it commented.

## 5. Zig port design

### Module map

| Zig module      | Contents                                                       | Notes                          |
| --------------- | -------------------------------------------------------------- | ------------------------------ |
| `src/bencode.zig` | bencode encode/decode + canonical encode                     | M1; foundation for everything  |
| `src/dht.zig`     | BEP 5 KRPC over UDP: `ping`/`find_node`/`get_peers`/`announce_peer`, routing table, bootstrap; BEP 44 put/get in M4 | M2/M4 |
| `src/wire.zig`    | BEP 3 handshake + message loop over TCP, BEP 10 extension handshake, `ut_gittorrent` messages, (M6) piece engine & metainfo | M3/M6 |
| `src/packdriver.zig` | run `git-upload-pack` / `git index-pack --stdin` child processes with pktline plumbing | faithful to upstream's subprocess approach |
| `src/daemon.zig`  | repo scan, announce, profile publish, `generatePack` service  | M5                             |
| `src/helper.zig`  | remote-helper stdin/stdout loop (`capabilities`/`list`/`fetch`) | M5                             |
| `src/config.zig`  | rc-style config: bootstraps, UDP listen port, peer TCP port, keyfile path | M5               |
| `src/main.zig`    | CLI dispatch; later produces the two upstream-named binaries  | M0                             |

### Faithfulness vs. pragmatism (explicit divergences)

1. **Transports are TCP (peer wire) and UDP (DHT).** Upstream's
   WebRTC/uTP paths are browser/Node conveniences; the wire protocols
   are unchanged.
2. **v0.x uses a direct pack stream.** For early milestones the
   negotiated peer connection carries the packfile itself (extension
   message documented in `wire.zig`), so a fetch completes without
   the piece engine. M6 replaces this with real torrent semantics:
   metainfo generation, piece requests, hash verification. The
   `ask`/`sendTorrent` shape is identical to upstream.
3. **Metainfo is generated in-process** for the single `<sha>.pack`
   file instead of trusting a JS library to derive it.
4. **Git plumbing stays subprocess-driven** (`git-upload-pack`,
   `git index-pack --stdin --fix-thin`) exactly as upstream; native
   packfile I/O is a later, optional optimization.
5. **Thin packs avoided in v0.x**: the seeder will send
   want-only (non-thin) packs; upstream sent `have` for non-head SHAs
   and relied on `--fix-thin` on the other side. Revisit in M6.
6. **BEP 44 `seq` is monotonic** (fixes upstream quirk #2), signature
   covers `bencode(seq) ++ bencode(v)` per BEP 44, and verification
   happens on `get`.
7. **No Bitcoin anything.** The registry was upstream design prose
   only; this port implements and will implement none of it.

### Bootstrap reality check

The 2015 defaults (`dht.gittorrent.org:6881`,
`core.gittorrent.org:6881`) are long dead and there is no live
GitTorrent swarm to interoperate with today. Bootstraps are
configurable; the port's default will include configurable BitTorrent
public bootstraps for reachability, and self-interop (two gt nodes,
two machines) is the primary test path.

## 6. Risks and open questions

- **SHA-1 everywhere** (git object ids, BEP 44 key ids, swarm
  infohashes): inherited from git and BitTorrent; nothing in this
  port weakens either, but we do not pretend it is post-quantum.
- **DHT abuse surface**: announcing arbitrary infohashes and storing
  mutable items makes both sides responsible for validating KRPC
  (token checks on announce, signature checks on BEP 44 gets).
- **NAT traversal**: UDP DHT works through NAT with the usual
  caveats; TCP peer wire needs the announcing port reachable. uTP is
  a possible later addition, not a v0.x goal.
- **Remote-helper protocol sharp edges**: the v1 helper dialect
  (`capabilities`/`list`/`fetch`) is mostly undocumented folklore;
  upstream's working quirks (the trailing `"\n\n"`, per-ref fetch
  lines) are load-bearing. Port them with comments, not creativity.

## 7. References

- Upstream repo: <https://github.com/cjb/GitTorrent> (MIT)
- `ut_gittorrent` extension package: <https://github.com/cjb/ut_gittorrent>
- BEP 3 (bencode/spec), BEP 5 (DHT), BEP 10 (extension handshake),
  BEP 44 (mutable store): <https://www.bittorrent.org/beps/bep_0000.html>
- Git pack protocol:
  <https://git-scm.com/docs/pack-protocol>,
  <https://git-scm.com/docs/http-protocol> (remote-helper context)
- Zig std crypto (ed25519): `std.crypto.sign.Ed25519`

---
Note (post-port): the upstream study work tree that produced these
notes lived at ~/work-trees/gittorrent-study (commit 7b25402) and has
been removed per the project's workspace hygiene rules; the analysis
above and the upstream URLs remain the durable record.
