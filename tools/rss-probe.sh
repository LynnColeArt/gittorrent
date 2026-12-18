#!/bin/sh
# Large-pack seeder RSS probe (M9 large-transfer acceptance evidence).
#
# Builds a scratch repo holding one large incompressible blob, clones it
# twice through the daemon (cold = build + serve, warm = pack cached), and
# prints the daemon's RSS/high-water after each phase plus the downloaded
# content hash for byte-exact verification.
#
# Expected (disk-backed serving): daemon RSS stays around 2 MB whatever
# the payload; before the storage change it grew by the pack size.
#
# Run:  sh tools/rss-probe.sh [size_mb]     (default 256)
# Needs: released zig binaries (zig build -Doptimize=ReleaseFast).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GTZ_ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$GTZ_ROOT/.zig-global-cache}"
R="$(dirname "$GTZ_ROOT")/third-party-tools/rss-probe-run"
rm -rf "$R"; mkdir -p "$R/repos"

SIZE_MB=${1:-256}
SIZE=$((SIZE_MB * 1024 * 1024))

# large incompressible blob -> a pack of the same order
git init -q -b main "$R/repos/big"
head -c "$SIZE" /dev/urandom > "$R/repos/big/data.bin"
git -C "$R/repos/big" add data.bin
git -C "$R/repos/big" -c user.email=p@probe -c user.name=p commit -qm "big blob"
touch "$R/repos/big/.git/git-daemon-export-ok"
echo "blob sha256: $(sha256sum "$R/repos/big/data.bin" | cut -d' ' -f1)"

DPID=""
trap '[ -n "$DPID" ] && kill "$DPID" 2>/dev/null || true' EXIT

GT_ROOT="$R/repos" GT_STATE_FILE="$R/seq" GT_IDENTITY_FILE="$R/seed" \
    GT_PACK_CACHE="$R/packs" \
    "$GTZ_ROOT/zig-out/bin/gittorrentd" > "$R/d.log" 2>&1 &
DPID=$!
i=0
while :; do
    i=$((i + 1)); [ "$i" -gt 200 ] && { echo "FAIL: daemon start"; exit 1; }
    DPORT=$(sed -n 's/^gt: dht-port //p' "$R/d.log" | tail -1)
    KEY=$(sed -n 's/^gt: user-key //p' "$R/d.log" | tail -1)
    [ -n "$DPORT" ] && [ -n "$KEY" ] && break
    sleep 0.1
done
rss() { awk '/^VmRSS/{print $2}' "/proc/$DPID/status"; }
hwm() { awk '/^VmHWM/{print $2}' "/proc/$DPID/status"; }
sleep 1
echo "daemon rss-after-start: $(rss) kB   hwm: $(hwm) kB"

# clones retry: join a one-node loopback swarm races its own announce
T0=$(date +%s%N)
ok=""
for a in 1 2 3 4 5; do
    rm -rf "$R/dst"
    if GT_BOOTSTRAP="127.0.0.1:$DPORT" PATH="$GTZ_ROOT/zig-out/bin:$PATH" \
        git clone "gittorrent://$KEY/big" "$R/dst" > "$R/clone1.log" 2>&1; then ok=yes; break; fi
    sleep 1
done
[ -n "$ok" ] || { echo "FAIL clone1"; tail -5 "$R/clone1.log"; exit 1; }
T1=$(date +%s%N)
echo "clone1 (cold: build+serve): $(( (T1 - T0) / 1000000 )) ms   daemon rss: $(rss) kB   hwm: $(hwm) kB"

T0=$(date +%s%N)
rm -rf "$R/dst2"
GT_BOOTSTRAP="127.0.0.1:$DPORT" PATH="$GTZ_ROOT/zig-out/bin:$PATH" \
    git clone "gittorrent://$KEY/big" "$R/dst2" > "$R/clone2.log" 2>&1 \
    || { echo "FAIL clone2"; tail -5 "$R/clone2.log"; exit 1; }
T1=$(date +%s%N)
echo "clone2 (warm, pack cached): $(( (T1 - T0) / 1000000 )) ms   daemon rss: $(rss) kB   hwm: $(hwm) kB"

echo "downloaded sha256: $(sha256sum "$R/dst/data.bin" | cut -d' ' -f1)"
echo "pack cache: $(du -h "$R/packs" | tail -1)"
