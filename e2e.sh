#!/bin/sh
# End-to-end: real `git clone gittorrent://<key>/<repo>` against the
# real gittorrentd with the real git-remote-gittorrent in PATH.
# Run via `zig build e2e` (the script depends on the install step).
set -e
[ -f /tmp/KEEP_E2E_ROOT ] && E2E_FAIL_DEBUG=1 && export E2E_FAIL_DEBUG
cd "$(dirname "$0")"
BIN="$PWD/zig-out/bin"
ROOT="$(mktemp -d /tmp/gt-e2e-XXXXXX)"
cleanup() {
    kill "$DAEMON_PID" 2>/dev/null 2>&1 || true
    [ -f "$ROOT/stderr.log" ] && tail -3 "$ROOT/stderr.log" || true
    [ -f "$ROOT/daemon.log" ] && tail -5 "$ROOT/daemon.log" || true
    echo "--- export markers:"; find "$ROOT" -name "git-daemon-export-ok" 2>/dev/null
echo "--- daemon.log"; cat "$ROOT/daemon.log" 2>/dev/null || true
echo "--- stderr.log"; cat "$ROOT/stderr.log" 2>/dev/null || true
echo "--- clone.log"; cat "$ROOT/clone.log" 2>/dev/null || true
echo "--- tree:"; find "$ROOT" -maxdepth 2 | head -20
rm -rf "$ROOT"
}
trap cleanup EXIT
# stderr goes to $ROOT/stderr.log once ROOT exists (redirection set right after ROOT)

exec 2> "$ROOT/stderr.log"

# 1. the served repository (with the export marker)
git init -q "$ROOT/src-repo"
git -C "$ROOT/src-repo" config user.email t@example.com
git -C "$ROOT/src-repo" config user.name "gt-e2e"
echo "peer-to-peer git works" > "$ROOT/src-repo/hello.txt"
git -C "$ROOT/src-repo" add hello.txt
git -C "$ROOT/src-repo" commit -qm "e2e seed commit"
# a release tag: release magnets resolve against it
git -C "$ROOT/src-repo" tag v0.1
# the export marker is what makes it announced at all
touch "$ROOT/src-repo/.git/git-daemon-export-ok"
# AND an unexported repo: cloning it must fail.
git init -q "$ROOT/private"
git -C "$ROOT/private" config user.email t@example.com
git -C "$ROOT/private" config user.name "gt-e2e"
echo secret > "$ROOT/private/secret.txt"
git -C "$ROOT/private" add secret.txt
git -C "$ROOT/private" commit -qm "should never be announced"

# Hubnot collaboration facts live under refs/hn/* as append-only signed
# histories pointed at chain heads (actor/proposal refs are named by
# sha256 event digests; these are the documented fixture shapes). Build
# the real shapes with plumbing only: an actor chain head (orphan
# commit with its own tree) and a proposal chain head whose parent is
# the actor head — fetching the proposal must deliver the whole edge.
# BEFORE the daemon starts: the profile is built from the initial scan.
HN_BLOB=$(printf 'signed fact: actor head\n' | git -C "$ROOT/src-repo" hash-object -w --stdin)
HN_TREE=$(printf '100644 blob %s\tfact.json\n' "$HN_BLOB" | git -C "$ROOT/src-repo" mktree)
HN_ACTOR_REF=refs/hn/actors/74e6e6ccc0e40cdf23f63832da8b665e47a4f9241c79025303dac69e795cee33
HN_ACTOR_SHA=$(git -C "$ROOT/src-repo" commit-tree "$HN_TREE" -m "hn: actor chain head")
git -C "$ROOT/src-repo" update-ref "$HN_ACTOR_REF" "$HN_ACTOR_SHA"
HN_BLOB2=$(printf 'signed fact: proposal head\n' | git -C "$ROOT/src-repo" hash-object -w --stdin)
HN_TREE2=$(printf '100644 blob %s\tfact.json\n' "$HN_BLOB2" | git -C "$ROOT/src-repo" mktree)
HN_PROPOSAL_REF=refs/hn/proposals/c42b4993ba49901d7e44d32b3c073d613e458601254d7642745a10ae8ec0b4bd
HN_PROPOSAL_SHA=$(git -C "$ROOT/src-repo" commit-tree "$HN_TREE2" -p "$HN_ACTOR_SHA" -m "hn: proposal chain head")
git -C "$ROOT/src-repo" update-ref "$HN_PROPOSAL_REF" "$HN_PROPOSAL_SHA"
# The actor key is externally owned (a Hubnot actor's raw 32-byte
# ed25519 seed; the daemon refuses to mint one) — the e2e plays actor.
head -c 32 /dev/urandom > "$ROOT/actor.seed"
# The pusher key is likewise externally owned; the daemon's publication
# allowlist (GT_PUSH_KEYS) names its public key.
head -c 32 /dev/urandom > "$ROOT/pusher.seed"
PUSHER_KEY=$("$BIN/gt" pusher-key "$ROOT/pusher.seed")
case "$PUSHER_KEY" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
    *) echo "E2E FAIL: no pusher key derived"; exit 1 ;;
esac

# 2. the daemon
GT_ROOT="$ROOT" \
GT_STATE_FILE="$ROOT/seqs.txt" \
GT_IDENTITY_FILE="$ROOT/identity.seed" \
GT_ACTOR_KEY_FILE="$ROOT/actor.seed" \
GT_PUSH_KEYS="$PUSHER_KEY" \
GT_PACK_CACHE="$ROOT/packs" \
"$BIN/gittorrentd" > "$ROOT/daemon.log" 2>&1 &
DAEMON_PID=$!

# 3. wait for the discovery lines
i=0
while :; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
        echo "E2E FAIL: daemon did not start"
        cat "$ROOT/daemon.log"
        exit 1
    fi
    DHT_PORT=$(sed -n 's/^gt: dht-port //p' "$ROOT/daemon.log" | tail -1)
    USER_KEY=$(sed -n 's/^gt: user-key //p' "$ROOT/daemon.log" | tail -1)
    ACTOR_KEY=$(sed -n 's/^gt: actor-key //p' "$ROOT/daemon.log" | tail -1)
    [ -n "$DHT_PORT" ] && [ -n "$USER_KEY" ] && [ -n "$ACTOR_KEY" ] && break
    sleep 0.2
done

# 4. the clone through git's remote-helper machinery (retried: the
# swarm is two nodes on a loopback; transient lookup timing is expected)
attempt=0
while :; do
    attempt=$((attempt + 1))
    if [ "$attempt" -gt 3 ]; then
        echo "E2E FAIL: clone did not succeed"
        cat "$ROOT"/clone-attempt-*.log 2>/dev/null; echo "--- helper stderr:"; cat "$ROOT/stderr.log" 2>/dev/null | tail -6
        exit 1
    fi
    GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" \
    PATH="$BIN:$PATH" \
    git clone "gittorrent://$USER_KEY/src-repo" "$ROOT/dst" > "$ROOT/clone-attempt-$attempt.log" 2>&1 && break
    rm -rf "$ROOT/dst"
    sleep 0.5
done

# 5. verify: same commit, same file content
SRC_SHA=$(git -C "$ROOT/src-repo" rev-parse HEAD)
DST_SHA=$(git -C "$ROOT/dst" rev-parse HEAD)
[ "$SRC_SHA" = "$DST_SHA" ] || { echo "E2E FAIL: head mismatch $SRC_SHA != $DST_SHA"; exit 1; }
grep -q "peer-to-peer git works" "$ROOT/dst/hello.txt" || { echo "E2E FAIL: content mismatch"; exit 1; }

# 6. the unexported repo must not be cloneable
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" \
PATH="$BIN:$PATH" \
git clone "gittorrent://$USER_KEY/private" "$ROOT/dst-private" > "$ROOT/clone-private.log" 2>&1 \
    && { echo "E2E FAIL: unexported repo was cloneable"; exit 1; }

# 7. magnet flow: latest magnet prints, clones, and verifies; the
# release magnet resolves the tag announced into the profile.
MAGNET=$(GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" magnet latest "$USER_KEY" src-repo 2>/dev/null | head -1)
case "$MAGNET" in
    magnet:?xt=urn:btih:*) ;;
    *) echo "E2E FAIL: no magnet printed (got: $MAGNET)"; exit 1 ;;
esac
rm -rf "$ROOT/mg-latest"
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" magnet-clone "$MAGNET" "$ROOT/mg-latest" > "$ROOT/mag-latest.log" 2>&1 \
    || { echo "E2E FAIL: magnet-clone failed"; tail -4 "$ROOT/mag-latest.log"; exit 1; }
MAG_SHA=$(git -C "$ROOT/mg-latest" rev-parse HEAD)
[ "$MAG_SHA" = "$DST_SHA" ] || { echo "E2E FAIL: magnet clone head mismatch"; exit 1; }
grep -q "peer-to-peer git works" "$ROOT/mg-latest/hello.txt" || { echo "E2E FAIL: magnet clone content mismatch"; exit 1; }

RELEASE_MAGNET=$(GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" magnet release "$USER_KEY" src-repo v0.1 2>/dev/null | head -1)
case "$RELEASE_MAGNET" in
    magnet:?xt=urn:btih:*) ;;
    *) echo "E2E FAIL: no release magnet printed"; exit 1 ;;
esac
rm -rf "$ROOT/mg-release"
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" magnet-clone "$RELEASE_MAGNET" "$ROOT/mg-release" > "$ROOT/mag-release.log" 2>&1 \
    || { echo "E2E FAIL: release magnet-clone failed"; tail -4 "$ROOT/mag-release.log"; exit 1; }
REL_SHA=$(git -C "$ROOT/src-repo" rev-parse refs/tags/v0.1)
MG_SHA=$(git -C "$ROOT/mg-release" rev-parse refs/tags/v0.1)
[ "$REL_SHA" = "$MG_SHA" ] || { echo "E2E FAIL: release magnet tag mismatch"; exit 1; }
grep -q "peer-to-peer git works" "$ROOT/mg-release/hello.txt" || { echo "E2E FAIL: release magnet content mismatch"; exit 1; }

# 8. project identity: a signed descriptor bound to the daemon's own
# identity files (shared seq store) resolves cross-process, and show
# verifies what the magnet implied.
PACK_IH=$(printf '%s' "$MAGNET" | sed -n 's/.*urn:btih:\([0-9a-f]*\).*/\1/p')
PROJECT_KEY=$(GT_IDENTITY_FILE="$ROOT/identity.seed" GT_STATE_FILE="$ROOT/seqs.txt" \
    GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" project publish stickman "$DST_SHA" \
    --pack "refs/heads/main=$PACK_IH" 2> "$ROOT/project-pub.err" | head -1)
case "$PROJECT_KEY" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
    *) echo "E2E FAIL: project publish produced no key (got: $PROJECT_KEY)"; exit 1 ;;
esac
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" "$BIN/gt" project show "$PROJECT_KEY" > "$ROOT/project.show" 2>&1 \
    || { echo "E2E FAIL: project show failed"; exit 1; }
grep -q "handle: stickman" "$ROOT/project.show" || { echo "E2E FAIL: project handle"; exit 1; }
grep -q "name: stickman" "$ROOT/project.show" || { echo "E2E FAIL: project name"; exit 1; }
grep -q "head: $DST_SHA" "$ROOT/project.show" || { echo "E2E FAIL: project head"; exit 1; }
grep -q "pack: refs/heads/main = $PACK_IH" "$ROOT/project.show" || { echo "E2E FAIL: project pack binding"; exit 1; }

# 9. Hubnot T0: collaboration facts ride the same path as code. The
# profile-mode list must advertise refs/hn/* next to the code refs, and
# a plain `git fetch --atomic` of +refs/hn/* — Hubnot's entire external
# transport seam — must land the chain heads through the DHT.
HN_LS=$(GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git ls-remote "gittorrent://$USER_KEY/src-repo" | tr '\t' ' ')
echo "$HN_LS" | grep -q "^$HN_ACTOR_SHA $HN_ACTOR_REF\$" \
    || { echo "E2E FAIL: profile did not advertise the actor chain"; exit 1; }
echo "$HN_LS" | grep -q "^$HN_PROPOSAL_SHA $HN_PROPOSAL_REF\$" \
    || { echo "E2E FAIL: profile did not advertise the proposal chain"; exit 1; }
echo "$HN_LS" | grep -q "refs/heads/" \
    || { echo "E2E FAIL: code refs missing next to hn refs"; exit 1; }
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git -C "$ROOT/dst" fetch --atomic "gittorrent://$USER_KEY/src-repo" \
    "+refs/hn/*:refs/hn/*" > "$ROOT/hn-fetch.log" 2>&1 \
    || { echo "E2E FAIL: atomic refs/hn/* fetch failed"; cat "$ROOT/hn-fetch.log"; exit 1; }
[ "$(git -C "$ROOT/dst" rev-parse "$HN_ACTOR_REF")" = "$HN_ACTOR_SHA" ] \
    || { echo "E2E FAIL: actor chain sha mismatch after transfer"; exit 1; }
[ "$(git -C "$ROOT/dst" rev-parse "$HN_PROPOSAL_REF")" = "$HN_PROPOSAL_SHA" ] \
    || { echo "E2E FAIL: proposal chain sha mismatch after transfer"; exit 1; }
[ "$(git -C "$ROOT/dst" rev-parse "$HN_PROPOSAL_REF^")" = "$HN_ACTOR_SHA" ] \
    || { echo "E2E FAIL: hn chain parentage did not survive transfer"; exit 1; }
# Pushing to a gittorrent remote must fail with an explanation: the
# helper is fetch-only (upstream never built a write side; see PLAN T2).
if GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git -C "$ROOT/dst" push "gittorrent://$USER_KEY/src-repo" \
        "HEAD:refs/hn/actors/keep-out" > "$ROOT/hn-push.log" 2>&1; then
    echo "E2E FAIL: push to a gittorrent remote succeeded"
    exit 1
fi
grep -qi "push" "$ROOT/hn-push.log" \
    || { echo "E2E FAIL: push failed without explanation"; cat "$ROOT/hn-push.log"; exit 1; }

# 10. T1: discovery by actor. The same profile is also published under
# the actor key itself (root = sha1(actor pubkey), printed by the
# daemon banner), so a consumer holding only the actor key clones
# every listed repo — the user-key is absent from this flow entirely.
rm -rf "$ROOT/dst-actor"
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git clone "gittorrent://$ACTOR_KEY/src-repo" "$ROOT/dst-actor" > "$ROOT/clone-actor.log" 2>&1 \
    || { echo "E2E FAIL: actor-keyed clone failed"; tail -4 "$ROOT/clone-actor.log"; exit 1; }
ACTOR_CLONE_SHA=$(git -C "$ROOT/dst-actor" rev-parse HEAD)
[ "$ACTOR_CLONE_SHA" = "$DST_SHA" ] || { echo "E2E FAIL: actor clone head mismatch"; exit 1; }
grep -q "peer-to-peer git works" "$ROOT/dst-actor/hello.txt" || { echo "E2E FAIL: actor clone content mismatch"; exit 1; }
# Privacy carries over: the unexported repo is in neither profile.
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git clone "gittorrent://$ACTOR_KEY/private" "$ROOT/dst-actor-private" > "$ROOT/clone-actor-private.log" 2>&1 \
    && { echo "E2E FAIL: unexported repo was cloneable via actor key"; exit 1; }
# And a root nobody published resolves nothing.
FAKE_ROOT=$(head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n')
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" PATH="$BIN:$PATH" \
    git clone "gittorrent://$FAKE_ROOT/src-repo" "$ROOT/dst-fake" > "$ROOT/clone-fake.log" 2>&1 \
    && { echo "E2E FAIL: a random root resolved the repo"; exit 1; }

# 11. T2 slice 2: git push through the helper. The clone gains a new
# commit and pushes it back through the DHT; the seeder adopts
# atomically and the served repo's ref moves.
(
    git -C "$ROOT/dst" config user.email t@example.com
    git -C "$ROOT/dst" config user.name "gt-e2e"
    echo "pushed through the swarm" > "$ROOT/dst/pushed.txt"
    git -C "$ROOT/dst" add pushed.txt
    git -C "$ROOT/dst" commit -qm "pushed over gittorrent"
) > /dev/null 2>&1
PUSH_SHA=$(git -C "$ROOT/dst" rev-parse HEAD)
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" GT_PUSHER_KEY_FILE="$ROOT/pusher.seed" PATH="$BIN:$PATH" \
    git -C "$ROOT/dst" push "gittorrent://$USER_KEY/src-repo" \
    "main:refs/heads/main" > "$ROOT/push.log" 2>&1 \
    || { echo "E2E FAIL: push failed"; cat "$ROOT/push.log"; exit 1; }
SRC_PUSHED=$(git -C "$ROOT/src-repo" rev-parse refs/heads/main)
[ "$SRC_PUSHED" = "$PUSH_SHA" ] || { echo "E2E FAIL: served head did not move to the push"; exit 1; }
# git consumes the helper's per-ref status itself; its own summary is
# the visible record ("To <url>" + "<old>..<new> main -> main").
grep -q "main -> main" "$ROOT/push.log" \
    || { echo "E2E FAIL: no accepted-ref line in push output"; cat "$ROOT/push.log"; exit 1; }
# Non-fast-forward: the pre-push head pushed back over it is refused,
# and the served repo stays where the accepted push left it.
git -C "$ROOT/dst" branch pushme "$DST_SHA"
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" GT_PUSHER_KEY_FILE="$ROOT/pusher.seed" PATH="$BIN:$PATH" \
    git -C "$ROOT/dst" push "gittorrent://$USER_KEY/src-repo" \
    "pushme:refs/heads/main" > "$ROOT/push-ff.log" 2>&1 \
    && { echo "E2E FAIL: a non-fast-forward push succeeded"; cat "$ROOT/push-ff.log"; exit 1; }
grep -qi "fast-forward" "$ROOT/push-ff.log" \
    || { echo "E2E FAIL: non-FF refusal unexplained"; cat "$ROOT/push-ff.log"; exit 1; }
[ "$(git -C "$ROOT/src-repo" rev-parse refs/heads/main)" = "$PUSH_SHA" ] \
    || { echo "E2E FAIL: refused push moved the served repo"; exit 1; }
# The unexported repo accepts no push at all (the export gate).
GT_BOOTSTRAP="127.0.0.1:$DHT_PORT" GT_PUSHER_KEY_FILE="$ROOT/pusher.seed" PATH="$BIN:$PATH" \
    git -C "$ROOT/dst" push "gittorrent://$USER_KEY/private" \
    "main:refs/heads/main" > "$ROOT/push-priv.log" 2>&1 \
    && { echo "E2E FAIL: the unexported repo accepted a push"; exit 1; }
echo "E2E OK"
