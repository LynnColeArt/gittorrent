#!/bin/sh
# Benchmark baselines for gittorrent-zig (docs/BENCHMARKS.md).
# Run via `zig build bench`. Numbers are recorded in the doc by hand
# after a run; this script prints them deterministically.
set -e
cd "$(dirname "$0")/.."

echo "== binary sizes (bytes) =="
for f in zig-out/bin/gt zig-out/bin/gittorrentd zig-out/bin/git-remote-gittorrent; do
    if [ -f "$f" ]; then
        wc -c < "$f" | tr -d '  ' | xargs printf "%s %s\n" "$f"
    fi
done

echo "== release build (ReleaseFast) =="
zig build -Doptimize=ReleaseFast >/dev/null 2>&1
for f in zig-out/bin/gt zig-out/bin/gittorrentd zig-out/bin/git-remote-gittorrent; do
    if [ -f "$f" ]; then
        wc -c < "$f" | tr -d '  ' | xargs printf "%s (release) %s\n" "$f"
    fi
done

echo "== startup latency + idle RSS (ReleaseFast gittorrentd) =="
ROOT="$(mktemp -d /tmp/gt-bench-XXXXXX)"
git init -q "$ROOT/r"
git -C "$ROOT/r" config user.email b@e.com
git -C "$ROOT/r" config user.name b
echo x > "$ROOT/r/f"
git -C "$ROOT/r" add f
git -C "$ROOT/r" commit -qm b
touch "$ROOT/r/.git/git-daemon-export-ok"

# time to the 'serving' line, measured with date +%s%N on the log
T0=$(date +%s%N)
GT_ROOT="$ROOT" GT_STATE_FILE="$ROOT/s.txt" GT_IDENTITY_FILE="$ROOT/i.seed" \
    ./zig-out/bin/gittorrentd > "$ROOT/daemon.log" 2>&1 &
PID=$!
while ! grep -q "^gt: serving" "$ROOT/daemon.log" 2>/dev/null; do sleep 0.02; done
T1=$(date +%s%N)
START_MS=$(( (T1 - T0) / 1000000 ))
RSS_KB=$(awk '/^VmRSS/ {print $2}' "/proc/$PID/status")
THREADS=$(awk '/^Threads/ {print $2}' "/proc/$PID/status")

echo "startup_to_serving_ms=$START_MS"
echo "idle_rss_kb=$RSS_KB"
echo "threads_at_idle=$THREADS"

kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true

echo "== dht+scan overhead: announce of 1 repo, ephemeral ports =="
grep -c '^gt:' "$ROOT/daemon.log" | xargs printf "banner_lines=%s (1 dht-port, 1 user-key, 1 serving)\n"

rm -rf "$ROOT"
echo "BENCH DONE"
