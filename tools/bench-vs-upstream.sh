#!/bin/sh
# gittorrent-zig vs upstream (cjb/GitTorrent) same-machine benchmark.
#
# Run:  sh tools/bench-vs-upstream.sh [runs-per-scenario]     (default 5)
# Env overrides:
#   GTZ_ROOT      gittorrent-zig checkout (default: ../.. from this file)
#   GTU_ROOT      upstream checkout       (default: ../../third-party-tools/gittorrent)
#   GTU_NODE_DIR  node>=18 bin dir        (default: nvm v20.19.5, else PATH)
#
# What it measures:
#   1. startup & idle footprint per stack (3 reps): daemon start to its
#      own "serving" state, idle RSS / peak RSS / threads, tree CPU.
#   2. E2E `git clone gittorrent://<key>/<repo>` wall time on a tiny
#      repo and a ~7 MB repo, N runs per stack, plus a plain
#      `git daemon` loopback clone as a context baseline.
#   3. shipped footprint: release binaries vs checkout + node_modules
#      + node runtime.
#
# Fairness contract (read before quoting numbers):
#   - Both stacks do the same work shape: seeder daemon (fresh
#     identity), one bootstrap node anchoring the swarm, fetcher driven
#     by stock `git clone` through the stock remote-helper interface.
#     The Zig daemon anchors its own swarm; upstream gets an anchor
#     from its own bittorrent-dht dependency (bench-upstream-anchor.js)
#     because upstream ships no bootstrap-only mode.
#   - Upstream runs Node v20 with the bench-only _onGet patch from
#     patch-upstream-bench.sh: upstream AS SHIPPED fails every profile
#     fetch (see that file's header) and can never complete a clone.
#     Disclosed here so nobody mistakes patched upstream for pristine.
#   - Repos are byte-identical per (size, run) across stacks and get a
#     fresh commit per run (new SHAs), so neither side reuses packs.
#   - RSS: seeder peak sampled from /proc at kill; fetcher side is the
#     max RSS GNU time reports for the `git clone` tree (max over
#     waited processes, not a sum). CPU is tree-cumulative rusage.
#   - "Startup to serving" is each side's own latest startup artifact:
#     zig = the `gt: serving` line; upstream = the post-publish
#     `hash=` line. Both include scanning + announcing + profile.
#   - Results go to TSV on stdout; medians land in docs/
#     BENCHMARKS-UPSTREAM.md by hand after the run (same convention as
#     tools/bench.sh -> docs/BENCHMARKS.md).

set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GTZ_ROOT="${GTZ_ROOT:-$(CDPATH= cd -- "$HERE/.." && pwd)}"
GTU_ROOT="${GTU_ROOT:-$(dirname "$GTZ_ROOT")/third-party-tools/gittorrent}"
SCRATCH="${GTU_ROOT%/gittorrent}/bench-scratch"
RUNS="${1:-5}"

GTU_NODE_DIR="${GTU_NODE_DIR:-}"
if [ -z "$GTU_NODE_DIR" ]; then
    if [ -d "$HOME/.nvm/versions/node/v20.19.5/bin" ]; then
        GTU_NODE_DIR="$HOME/.nvm/versions/node/v20.19.5/bin"
    else
        GTU_NODE_DIR="$(dirname "$(command -v node)")"
    fi
fi

ZIGBIN="$GTZ_ROOT/zig-out/bin"
UPD="$GTU_ROOT/gittorrentd"
NODE_EXE="$GTU_NODE_DIR/node"
export NODE_PATH="$GTU_ROOT/node_modules"
# keep the zig global cache project-local: fine everywhere, and required
# where the user-level cache is read-only
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$GTZ_ROOT/.zig-global-cache}"

PIDS=""
die() { printf 'BENCH FAIL: %s\n' "$*" >&2; exit 1; }
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# spawn LOGFILE CMD... -- run in background, remember pid for cleanup
spawn() {
    logf="$1"; shift
    "$@" > "$logf" 2>&1 &
    PIDS="$PIDS $!"
}
# drop the most recently spawned pid from the kill list
unspawn() { PIDS="${PIDS% *}"; }
last_pid() { printf '%s' "${PIDS##* }"; }

# distinct bind ports: a parent-process counter (NOT a $(...) subshell --
# counter changes would not propagate back), with a per-invocation
# offset so two harness runs do not collide. A listener's TIME_WAIT is
# irrelevant for UDP, and node/git listeners set SO_REUSEADDR.
PORTI=0
next_port() { # sets $PORTVAL
    PORTI=$(( PORTI + 1 ))
    PORTVAL=$(( 25001 + ( $$ % 500 ) * 7 + PORTI * 3 ))
}

printf '%s\n' "== preflight =="
command -v git >/dev/null || die "git not found"
[ -x "$NODE_EXE" ] || die "node not found in $GTU_NODE_DIR"
[ -d "$GTU_ROOT/node_modules" ] || die "upstream node_modules missing (npm install in $GTU_ROOT)"
[ -f "$UPD" ] || die "upstream checkout incomplete: $GTU_ROOT"
[ -x /usr/bin/time ] || die "/usr/bin/time missing"
[ -f "$GTZ_ROOT/tools/bench-upstream-anchor.js" ] || die "bench-upstream-anchor.js missing"
( cd "$GTZ_ROOT" && zig build -Doptimize=ReleaseFast >/dev/null 2>&1 ) || die "zig release build failed"
[ -x "$ZIGBIN/gittorrentd" ] && [ -x "$ZIGBIN/git-remote-gittorrent" ] || die "zig release binaries missing"
sh "$GTZ_ROOT/tools/patch-upstream-bench.sh" "$GTU_ROOT"

rm -rf "$SCRATCH"; mkdir -p "$SCRATCH"
TSV="$SCRATCH/results.tsv"
TSD="$SCRATCH/daemons.tsv"
: > "$TSV"; : > "$TSD"

printf 'node %s | git %s | zig-tree %s | upstream %s | runs %s\n' \
    "$("$NODE_EXE" --version)" "$(git --version | awk '{print $3}')" \
    "$(git -C "$GTZ_ROOT" rev-parse --short HEAD)" \
    "$(git -C "$GTU_ROOT" rev-parse --short HEAD)" "$RUNS"

# ----------------------------------------------------------- repo builder

# Content is deterministic arithmetic (an LCG, exact in awk doubles):
# identical bytes for every (size, run) across stacks. The run tag alone
# mutates HEAD, so no run can reuse a cached pack.
make_repo() { # $1=dir $2=size:(tiny|fat) $3=tag
    dir="$1" size="$2" tag="$3"
    mkdir -p "$dir"
    git init -q -b main "$dir"
    git -C "$dir" config user.email b@bench.local
    git -C "$dir" config user.name bench
    printf 'bench-tag %s\n' "$tag" > "$dir/tag.txt"

    if [ "$size" = fat ]; then
        files=200 lines=2500
    else
        files=0 lines=0
    fi
    i=0
    while [ "$i" -lt "$files" ]; do
        sub="$dir/data/$(printf %02d $(( i / 10 )))"
        mkdir -p "$sub"
        awk -v file="$i" -v nlines="$lines" 'BEGIN {
            v = 42 + file
            for (l = 0; l < nlines; l++) {
                v = (v * 1103515245 + 12345) % 2147483648
                printf "line %06d %08x %08x\n", l, v, (v + 7919) % 4294967296
            }
        }' > "$sub/file-$(printf %04d "$i").txt"
        i=$(( i + 1 ))
    done
    git -C "$dir" add -A
    git -C "$dir" commit -qm "bench seed $tag"
    # both upstream glob shapes (work tree and .git) carry the marker
    touch "$dir/.git/git-daemon-export-ok" "$dir/git-daemon-export-ok"
}

# ------------------------------------------------------------ wait helper

wait_for() { # FILE ERE TIMEOUT-SECONDS [POLL-MS] (prints matched line)
    # poll granularity matters: the startup section times daemon readiness,
    # so it polls every 10 ms; other callers poll 100 ms
    f="$1" re="$2" t="$3" poll="${4:-100}"
    max=$(( t * 1000 / poll ))
    sleep_s=$(awk -v ms="$poll" 'BEGIN { printf "%.3f", ms / 1000 }')
    i=0
    while :; do
        [ "$i" -lt "$max" ] || return 1
        line=$(grep -m1 -E "$re" "$f" 2>/dev/null || true)
        [ -n "$line" ] && { printf '%s' "$line"; return 0; }
        i=$(( i + 1 )); sleep "$sleep_s"
    done
}

rss_of() { # PID -> "rss hwm threads" (KB / KB / count)
    awk '/^VmRSS/ {r=$2} /^VmHWM/ {h=$2} /^Threads/ {t=$2} END {print r, h, t}' \
        "/proc/$1/status" 2>/dev/null || echo "- - -"
}
cpu_of() { # PID -> utime+stime seconds
    awk '{printf "%.2f", ($14 + $15) / 100}' "/proc/$1/stat" 2>/dev/null || echo 0
}

# ----------------------------------------- seeder constructors (echo pids)

start_zig_daemon() { # $1=run-dir -> "<dht-port> <key> <daemonpid>"
    rd="$1"
    spawn "$rd/d.log" env \
        GT_ROOT="$rd/repos" GT_STATE_FILE="$rd/s" GT_IDENTITY_FILE="$rd/i" \
        "$ZIGBIN/gittorrentd"
    wait_for "$rd/d.log" '^gt: user-key' 30 10 >/dev/null || die "zig daemon start"
    dport=$(sed -n 's/^gt: dht-port //p' "$rd/d.log" | tail -1)
    dkey=$(sed -n 's/^gt: user-key //p' "$rd/d.log" | tail -1)
    printf '%s %s %s\n' "$dport" "$dkey" "$(last_pid)"
}

start_up_daemon() { # $1=run-dir -> "<key> <daemonpid> <anchorpid>"
    rd="$1"
    next_port; aport=$PORTVAL
    spawn "$rd/anchor.log" "$NODE_EXE" "$GTZ_ROOT/tools/bench-upstream-anchor.js" "$aport"
    wait_for "$rd/anchor.log" '^anchor: listening' 30 >/dev/null || die "anchor start"
    anchorpid=$(last_pid)
    next_port; up_dht=$PORTVAL
    next_port; up_ann=$PORTVAL
    mkdir -p "$rd/home"
    printf '{ "dht": { "bootstrap": ["127.0.0.1:%s"], "listen": %s, "announce": %s }, "key": "%s/k.json" }\n' \
        "$aport" "$up_dht" "$up_ann" "$rd" > "$rd/home/.gittorrentrc"
    # exec so the recorded pid is node itself, not a lingering shell
    ( cd "$rd/repos" && HOME="$rd/home" exec "$NODE_EXE" "$UPD" ) \
        >> "$rd/d.log" 2>> "$rd/d.err" &
    PIDS="$PIDS $!"
    wait_for "$rd/d.log" '^hash= ' 60 >/dev/null || die "upstream daemon start (see $rd/d.err)"
    dkey=$(sed -n 's/^hash= //p' "$rd/d.log" | tail -1 | tr -d ' ')
    printf '%s %s %s\n' "$dkey" "$(last_pid)" "$anchorpid"
}

kill_daemon_pids() { # pids already killed: drop entries from the list
    unspawn
}

# ------------------------------------------ scenario 1: startup footprint

printf '%s\n' "== section 1: startup & idle footprint (3 reps each) =="
rep=0
while [ "$rep" -lt 3 ]; do
    # zig
    rd="$SCRATCH/zs-$rep"; mkdir -p "$rd/repos"
    make_repo "$rd/repos/repo" tiny "zs$rep"
    T0=$(date +%s%N)
    out=$(start_zig_daemon "$rd")
    T1=$(date +%s%N)
    sleep 0.5
    dp=$(printf '%s\n' "$out" | awk '{print $3}')
    printf 'startup\tzig\t%d\t%d\t%s\t%s\n' \
        "$rep" "$(( (T1 - T0) / 1000000 ))" "$(rss_of "$dp")" "$(cpu_of "$dp")" >> "$TSV"
    :

    kill "$dp" 2>/dev/null || true
    kill_daemon_pids

    # upstream
    rd="$SCRATCH/us-$rep"; mkdir -p "$rd/repos"
    make_repo "$rd/repos/repo" tiny "us$rep"
    T0=$(date +%s%N)
    out=$(start_up_daemon "$rd")
    T1=$(date +%s%N)
    sleep 0.5
    up=$(printf '%s\n' "$out" | awk '{print $2}')
    printf 'startup\tupstream\t%d\t%d\t%s\t%s\n' \
        "$rep" "$(( (T1 - T0) / 1000000 ))" "$(rss_of "$up")" "$(cpu_of "$up")" >> "$TSV"
    kill "$up" $(printf '%s\n' "$out" | awk '{print $3}') 2>/dev/null || true
    kill_daemon_pids
    kill_daemon_pids
    rep=$(( rep + 1 ))
done

# ------------------------------------------------ scenario 2+3: e2e clones

# One clone attempt: seeder fresh per attempt, clone, verify. Globals
# set on success: WALL_MS TRV OBJKB FETCHRSS (POSIX sh has no locals;
# clone_once consumes and clears them).
attempt_clone() { # SIZE STACK RUN ATTEMPT
    size="$1" stack="$2" run="$3"
    tag="$size-$stack-$run"
    rd="$SCRATCH/e-$tag"
    dst="$rd/dst"
    rm -rf "$dst"
    WALL_MS=""; TRV=""; OBJKB=""; FETCHRSS=""

    case "$stack" in
    gitd)
        gport=$(( 9417 + run ))
        git daemon --listen=127.0.0.1 --port="$gport" --base-path="$rd/repos" \
            --export-all --reuseaddr > "$rd/gd.log" 2>&1 &
        PIDS="$PIDS $!"
        sleep 0.4
        T0=$(date +%s%N)
        /usr/bin/time -f '%e %M %U %S' -o "$rd/t" \
            git clone "git://127.0.0.1:$gport/repo" "$dst" > "$rd/clone.log" 2>&1 || {
            printf 'clone FAILED (%s)\n' "$tag" >&2; tail -3 "$rd/clone.log" >&2; return 1; }
        T1=$(date +%s%N)
        printf 'daemon\t%s\t%s\t%s\n' "$tag" "$(rss_of "$(last_pid)")" "$(cpu_of "$(last_pid)")" >> "$TSD"
        kill "$(last_pid)" 2>/dev/null || true
        kill_daemon_pids
        TRV=$(tail -1 "$rd/t")
        FETCHRSS=$(printf '%s\n' "$TRV" | awk '{print $2}')
        ;;
    zig)
        out=$(start_zig_daemon "$rd")
        dport=$(printf '%s\n' "$out" | awk '{print $1}')
        dkey=$(printf '%s\n' "$out" | awk '{print $2}')
        dp=$(printf '%s\n' "$out" | awk '{print $3}')
        sleep 0.5   # announce pass settles before the fetcher arrives
        T0=$(date +%s%N)
        /usr/bin/time -f '%e %M %U %S' -o "$rd/t" \
            env GT_BOOTSTRAP="127.0.0.1:$dport" PATH="$ZIGBIN:$PATH" \
            git clone "gittorrent://$dkey/repo" "$dst" > "$rd/clone.log" 2>&1 || {
            printf 'clone attempt %s failed (%s)\n' "$4" "$tag" >&2; tail -6 "$rd/clone.log" >&2; return 1; }
        T1=$(date +%s%N)
        printf 'daemon\t%s\t%s\t%s\n' "$tag" "$(rss_of "$dp")" "$(cpu_of "$dp")" >> "$TSD"
        kill "$dp" 2>/dev/null || true
        kill_daemon_pids
        TRV=$(tail -1 "$rd/t")
        FETCHRSS=$(printf '%s\n' "$TRV" | awk '{print $2}')
        ;;
    upstream)
        out=$(start_up_daemon "$rd")
        dkey=$(printf '%s\n' "$out" | awk '{print $1}')
        up=$(printf '%s\n' "$out" | awk '{print $2}')
        anch=$(printf '%s\n' "$out" | awk '{print $3}')
        sleep 0.3
        # helper HOME: same rc shape, own key path; the helper must resolve
        # UPSTREAM's git-remote-gittorrent, so its PATH leads with $GTU_ROOT
        sed "s|$rd/k.json|$rd/helper.key|" "$rd/home/.gittorrentrc" > "$rd/home2/.gittorrentrc"
        T0=$(date +%s%N)
        /usr/bin/time -f '%e %M %U %S' -o "$rd/t" \
            env HOME="$rd/home2" PATH="$GTU_ROOT:$GTU_NODE_DIR:$PATH" \
            git clone "gittorrent://$dkey/repo" "$dst" > "$rd/clone.log" 2>&1 || {
            printf 'clone attempt %s failed (%s)\n' "$4" "$tag" >&2; tail -12 "$rd/clone.log" >&2; return 1; }
        T1=$(date +%s%N)
        printf 'daemon\t%s\t%s\t%s\n' "$tag" "$(rss_of "$up")" "$(cpu_of "$up")" >> "$TSD"
        kill "$up" "$anch" 2>/dev/null || true
        kill_daemon_pids
        kill_daemon_pids
        TRV=$(tail -1 "$rd/t")
        FETCHRSS=$(printf '%s\n' "$TRV" | awk '{print $2}')
        ;;
    *) die "unknown stack $stack" ;;
    esac

    # verify: HEAD parity and tag content; no silently "successful" clone
    src_sha=$(git -C "$rd/repos/repo" rev-parse HEAD)
    dst_sha=$(git -C "$dst" rev-parse HEAD 2>/dev/null || echo bad)
    if [ "$src_sha" != "$dst_sha" ]; then
        printf 'SHA MISMATCH (%s attempt %s)\n' "$tag" "$4" >&2
        return 1
    fi
    if ! grep -q "bench-tag $tag" "$dst/tag.txt"; then
        printf 'CONTENT MISMATCH (%s attempt %s)\n' "$tag" "$4" >&2
        return 1
    fi
    WALL_MS=$(( (T1 - T0) / 1000000 ))
    OBJKB=$(du -sk "$dst/.git/objects" 2>/dev/null | cut -f1)
}

clone_once() { # SIZE STACK RUN
    size="$1" stack="$2" run="$3"
    tag="$size-$stack-$run"
    rd="$SCRATCH/e-$tag"
    mkdir -p "$rd/repos" "$rd/home2"
    make_repo "$rd/repos/repo" "$size" "$tag"

    # Up to 3 attempts, same as e2e.sh: on a cold two-node loopback swarm
    # the fetcher's first DHT lookup can race the announce (the upstream
    # helper races its own DHT the same way). Wall time is that of the
    # attempt that actually completed; the attempt number goes in the
    # last TSV column so retried runs are visible, never hidden.
    att=1
    while [ "$att" -le 3 ]; do
        attempt_clone "$size" "$stack" "$run" "$att" && break
        sleep 0.5
        att=$(( att + 1 ))
        if [ "$att" -gt 3 ]; then
            printf 'clone GAVE UP (%s)\n' "$tag" >&2
            return 1
        fi
    done
    printf 'clone\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%d\n' \
        "$size" "$stack" "$run" "$WALL_MS" "$TRV" "$OBJKB" "$FETCHRSS" "$att" >> "$TSV"
    printf '  %-18s wall=%sms attempt=%s tree[maxrss=%sKB] objects=%sKB seeder[rss/hwm/thr]=%s\n' \
        "$tag" "$WALL_MS" "$att" "$FETCHRSS" "$OBJKB" \
        "$(grep "	$tag" "$TSD" | tail -1 | cut -f3)"
    WALL_MS="" TRV="" OBJKB="" FETCHRSS=""
}

printf '%s\n' "== sections 2+3: e2e clones ($RUNS runs each) =="
n=0
while [ "$n" -lt "$RUNS" ]; do
    clone_once tiny zig "$n" || true
    clone_once tiny upstream "$n" || true
    clone_once tiny gitd "$n" || true
    clone_once fat zig "$n" || true
    clone_once fat upstream "$n" || true
    clone_once fat gitd "$n" || true
    n=$(( n + 1 ))
done

# --------------------------------------------------- scenario 4: shipped size

printf '%s\n' "== section 4: shipped footprint =="
rm -rf "$SCRATCH/rel-bin" && cp -r "$ZIGBIN" "$SCRATCH/rel-bin"
zig_ship=$(du -sk "$SCRATCH/rel-bin" | cut -f1)
mods=$(du -sk "$GTU_ROOT/node_modules" | cut -f1)
up_checkout=$(du -sk --exclude=node_modules "$GTU_ROOT" | cut -f1)
node_ship=$(du -sk "$GTU_NODE_DIR" | cut -f1)
printf 'ship\tzig-release-binaries\t%s\n' "$zig_ship" >> "$TSV"
printf 'ship\tupstream-checkout-no-modules\t%s\n' "$up_checkout" >> "$TSV"
printf 'ship\tupstream-node_modules\t%s\n' "$mods" >> "$TSV"
printf 'ship\tnode-runtime-dir\t%s\n' "$node_ship" >> "$TSV"

printf '\n========= RESULTS (raw TSV) =========\n'
cat "$TSV"
printf '\n-- daemon peak states (rss hwm threads cpu) --\n'
cat "$TSD"
printf '\nBENCH DONE (scratch: %s)\n' "$SCRATCH"
