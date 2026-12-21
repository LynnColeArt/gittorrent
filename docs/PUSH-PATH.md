# The write path: publications (T2)

Status: design 2026-12-18; **both slices landed the same day** — the
signed descriptor, the four-message protocol, gate 1-5 adoption
(slice 1), and the remote-helper `git push` client with e2e section
11 (slice 2) are implemented and test-enforced (`src/publish.zig`,
`src/helper.zig` push dialog, wire transport, `GT_PUSH_KEYS` /
`GT_PUSHER_KEY_FILE`, `gt pusher-key`). T2(b) of
docs/HUBNOT-INTEGRATION.md — the "own design document" that proposal
asked for, the T1 evidence now existing.

## The problem

The port is fetch-only. A peer can clone `gittorrent://…` and magnets
by the swarm, but nothing in this codebase carries a change from one
peer to another with adoption semantics at the receiving end. Hubnot's
`sync` is bidirectional over `git push --atomic` against an ordinary
remote; upstream GitTorrent never built any write side, which is why
the README keeps calling push "the first real roadmap item".

Option (a) of the research note — pull-based replication — is what
T0/T1 already deliver: each peer seeds its own facts; the DHT carries
discovery. What is still missing is the *directed* case: "I have
commits; peer X serves the same repo; X should adopt my refs." That is
option (b): a real wire-level publication exchange between a pusher
and a seeder, with the receiving side verifying and adopting. This
document designs exactly that unit.

## The unit: a publication

A **publication** is:

1. A signed descriptor — bencode `{proto: "hubnot-publication",
   ver: 1, repo: <name>, seq: <int>, updates: {<refname>: <full Git
   object ID>...}}`, signed like every other ed25519 item in this codebase:
   the signature covers `3:seqi<seq>e1:v<n>:<v>` over the canonical
   value bytes (bep44.seqValueBytes), and the wire item carries
   `{v, seq, key, sig}` explicitly so the receiver verifies exactly
   the bytes it got — no re-encoding, no canonicalization debates.
2. A packfile containing every object the `updates` shas need
   (`git pack-objects --stdin --revs`, one want line per sha; the
   pack streams chunked, 16 KiB frames, sha1+size terminator — the
   v0.x direct stream, in reverse).

The descriptor says *what*; the pack says *with what bytes*. The
terminator (sha1, size) is verified incrementally by the receiver
before anything commits, exactly as the fetch path verifies pieces.

Hubnot's *publication snapshots* (`refs/hn/publication-snapshots/
<nonce>/*`) are ephemeral, locally non-authoritative scaffolding that
lets one `git push --atomic` with three wildcard refspecs move many
refs across the git protocol despite platform argv limits
(`internal/gitpublish/push.go`). This design needs none of that: the
seeder writes real refs in one CAS transaction, and the snapshot
namespace is explicitly **not a valid push target** (it is scaffolding
by definition, not a fact).

## Trust model

- **Default is refusal.** A daemon without an explicit allowlist
  accepts zero publications; the shipped behavior stays fetch-only.
  Policy is `GT_PUSH_KEYS` — comma-separated 64-hex ed25519 public
  keys that may push to repos this daemon exports.
- The pusher keys an ed25519 keypair from a raw 32-byte seed (the
  Hubnot actor shape; the same keys T1 already makes meaningful). The
  descriptor's `key` field carries the 32-byte public key; the seeder
  matches it against its allowlist and verifies the signature before
  any other check.
- **No force, no history rewrite** in this design: a failed
  fast-forward check is a refusal, not an override. Force pushing to
  a swarm you do not own is a later, separately-decided policy —
  deliberately absent from v1.
- Possession still discloses nothing new: a repo only accepts pushes
  at all if it carries `git-daemon-export-ok` (the same opt-in gate
  T0/T1 announcements honor). Every gate is enforced by the suite.

## The protocol

All messages are BEP 10 extended frames in the `ut_gittorrent`
envelope, on the ordinary rendezvous connection (handshake infohash =
any advertised sha of the target repo — precisely how fetch
connections are already routed and how seeders are found). One push
per connection; the connection closes after the verdict, matching
upstream's discovery-channel semantics.

```text
pusher                                      seeder
  | {push: {v, seq, key, sig}}                 |
  |------------------------------------------->|  gate 1 (below)
  | {pushAck: {ok: 1, max: <bytes>}}           |   or {ok: 0, why}
  |<-------------------------------------------|
  | {pack: <chunk>}*  {packEnd: {sha1, size}}  |  streams into
  |------------------------------------------->|  git index-pack --stdin
  | {pushed: {ok: 1}} or {ok: 0, why}          |  gates 2-4 (below)
  |<-------------------------------------------|
```

- `max` echoes the seeder's byte budget; chunks beyond it lose the
  transaction.
- The final verdict arrives only after the pack terminator verified;
  a broken stream is a refusal, never a partial adopt.
- Unknown/unsupported: a seeder without push policy simply never acks
  (the push hook is null) and the connection ends like any other ask.

## Gates at the seeder (in order, all-or-nothing per attempt)

1. **Descriptor gate** (before `pushAck`): envelope verify
   (`verifySeqValue` with the item's `key`), `proto`/`ver` check,
   repo exists locally *and* carries the export marker, `updates`
   non-empty and ≤ 64, every refname under an allowed namespace
   (`refs/heads/*`, `refs/tags/*`, `refs/hn/*` minus the
   publication-snapshot namespace) and shaped like git demands — no
   whitespace/control/`\x00`, no `..`, git check-ref-format subset,
   matching Hubnot's own validator. The pusher key must be allowlisted
   and every object ID must match the target repository's Git object format.
2. **Pack gate** (streaming): budget respected, 16 KiB chunks, sha1 +
   size terminator verified against the streamed bytes; `git
   index-pack --stdin` consumes chunks as they arrive (the M9
   overlap), so a clean stream end is the only path that ever leaves
   objects — git's own all-or-nothing.
3. **Object gate** (after the pack): every updated sha must resolve
   as `rev-parse <sha>^{commit}`; a sha the pack did not actually
   deliver is a refusal.
4. **Ref gate**: per ref, a compare-and-swap `update <ref> <new>
   <old>` against the observed current sha in one
   `git update-ref --stdin` `prepare`/`commit` transaction —
   non-fast-forward (current ref not an ancestor of the new sha)
   refuses with reason; every update lands or none does.
5. **Announce gate** (post-adopt): each adopted sha is announced on
   the DHT and the daemon rescans and republishes both profiles
   (artifact and actor identities), so fetchers resolve the accepted
   state immediately. Pack-cache entries are keyed by content sha —
   nothing to invalidate; new packs build on demand.

Any failed gate leaves the objects (if any) unreachable and the refs,
profiles, and magnets exactly as they were.

## Budgets and failure limits

Frame cap 64 KiB; chunk 16 KiB; pack budget defaults to the wire's
`max_pack_bytes` (256 MiB, configurable per seeder); updates ≤ 64 per
publication; descriptor ≤ 4 KiB; one transaction per connection; every
read and write keeps its existing deadline. A hostile push costs one
serve thread for one bounded dialogue — the same bound a hostile ask
already pays.

## What this design deliberately does not do

No anonymous adoption; no force pushes; no merge of divergent
histories (refusals, always); no cross-repo transactions; no trust
graph beyond the seeder's own key allowlist; no snapshot-namespace
writes; no private-repo behavior at all (export-ok remains the entire
privacy story). Multi-seeder adoption gossip — "a publication
propagates across seeders" — is explicitly future work; v1 is
pusher → one seeder, verified and adopted, with the swarm spreading
the result by fetching.

## Acceptance criteria

Slice 1 (seeder side, this design's first commit) — each test-enforced:

- A correctly signed publication from an allowlisted key lands: refs
  update atomically, the pushed bytes are byte-identical under the
  verified sha1, the adopted shas reach the announce hook, and the
  files in the seeder's repo reflect the push.
- Refusals, each leaving the repository byte-for-byte untouched:
  bad signature / non-allowlisted key; unknown `repo`; refname outside
  allowed namespaces or malformed; non-fast-forward update; pack
  budget exceeded; terminator sha1/size mismatch mid-stream.
- A refused-for-policy seeder (empty allowlist) naks at gate 1 and
  never opens a pack channel.
- The index-pack clean-failure property carries over: a broken stream
  never leaves a partial object store behind git's back.

Slice 2 (client side) — landed, in the same commit as this note:

- `git push gittorrent://<key>/<repo>` runs through
  git-remote-gittorrent: the v1 push dialog (`list for-push`, one
  batch per publication, per-ref ok/error report), a multi-want pack
  via `pack-objects --revs` streamed from disk, seeder discovery by
  get_peers under the current advertised shas with per-candidate
  fall-through — and e2e section 11 exercises it end to end against
  a real daemon: the push lands (the served repo's ref moves to the
  pushed commit), the non-fast-forward push is refused with
  "non-fast-forward" in git's own output, the unexported repo
  accepts no push, and an unconfigured pusher reports
  "no pusher key configured (GT_PUSHER_KEY_FILE)".
- Protocol notes carried with scars: helper stdio is raw fd IO (the
  threaded dispatcher parked a protocol write under real git), and
  the status report ends with TWO newlines — the second is the empty
  line that terminates the report; without it git's reader hits EOF
  and fails the whole push ("failed to push some refs") even when
  every ref reported ok.
- Magnet flows unchanged (verified again by the existing suite).
