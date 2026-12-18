#!/bin/sh
# Magnet interop verification: a real third-party BitTorrent client
# (webtorrent, from the upstream dependency tree used by
# third-party-tools/gittorrent) resolves a gittorrent magnet via the
# DHT, fetches metadata through our BEP 9 ut_metadata server,
# downloads the pieces over BEP 3, and the result is verified by git
# itself (index-pack + commit resolution).
#
# Run:  sh tools/magnet-interop.sh
# Needs: released zig binaries (zig build -Doptimize=ReleaseFast) and
# NODE_PATH pointing at the upstream node_modules (see docs/BENCHMARKS
# -UPSTREAM.md for the setup); the script skips with a message when
# webtorrent is unavailable -- it is bench-scoped third-party tooling,
# not a port dependency.

set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GTZ_ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
UPB=$(dirname "$GTZ_ROOT")/third-party-tools
GTU="$UPB/gittorrent"
SCRATCH="$UPB/magnet-interop-run"
NODE_BIN="${GTU_NODE_DIR:-$HOME/.nvm/versions/node/v20.19.5/bin}"

export PATH="$GTZ_ROOT/zig-out/bin:$NODE_BIN:$PATH"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$GTZ_ROOT/.zig-global-cache}"

if ! $NODE_BIN/npm ls --prefix "$GTU" webtorrent >/dev/null 2>&1 \
   && [ ! -d "$GTU/node_modules/webtorrent" ]; then
    echo "SKIP: webtorrent unavailable (npm install upstream checkout first)"
    exit 0
fi

R="$SCRATCH"; rm -rf "$R"; mkdir -p "$R/repos"
trap 'for p in $PIDS; do kill $p 2>/dev/null || true; done; wait 2>/dev/null || true' EXIT INT TERM
PIDS=""

# seeded repo with a tag
git init -q -b main "$R/repos/interop-repo"
git -C "$R/repos/interop-repo" config user.email i@interop.local
git -C "$R/repos/interop-repo" config user.name interop
echo "one magnet for everyone" > "$R/repos/interop-repo/data.txt"
git -C "$R/repos/interop-repo" add data.txt
git -C "$R/repos/interop-repo" commit -qm "interop seed"
git -C "$R/repos/interop-repo" tag v1.0
touch "$R/repos/interop-repo/.git/git-daemon-export-ok" "$R/repos/interop-repo/git-daemon-export-ok"

# daemon with short re-announce (harmless) and printed ports
GT_ROOT="$R/repos" GT_STATE_FILE="$R/seq" GT_IDENTITY_FILE="$R/seed" \
    GT_PACK_CACHE="$R/packs" \
    "$GTZ_ROOT/zig-out/bin/gittorrentd" > "$R/d.log" 2>&1 &
PIDS="$PIDS $!"
i=0
while :; do
    i=$(( i + 1 )); [ $i -gt 100 ] && { echo "FAIL: daemon did not start"; exit 1; }
    DPORT=$(sed -n 's/^gt: dht-port //p' "$R/d.log" | tail -1)
    KEY=$(sed -n 's/^gt: user-key //p' "$R/d.log" | tail -1)
    [ -n "$DPORT" ] && [ -n "$KEY" ] && break
    sleep 0.1
done

# release magnet for the tagged commit
MAGNET=$(GT_BOOTSTRAP="127.0.0.1:$DPORT" "$GTZ_ROOT/zig-out/bin/gt" \
    magnet release "$KEY" interop-repo v1.0 --via "127.0.0.1:$DPORT" 2>/dev/null | head -1)
case "$MAGNET" in magnet:?xt=urn:btih:*) ;; *) echo "FAIL: no magnet"; exit 1 ;; esac

# third-party client downloads the pack
export NODE_PATH="$GTU/node_modules"
rm -f "$R/artifact.bin"
node "$HERE/magnet-interop.js" "$MAGNET" "127.0.0.1:$DPORT" "$R/artifact.bin" 2>&1 | \
    grep -viE "deprecat" | sed 's/^/  webtorrent: /'
[ -s "$R/artifact.bin" ] || { echo "FAIL: no artifact downloaded"; exit 1; }

# git-level verification of the third-party download
git init -q "$R/verify"
V="$R/verify"
mkdir -p "$V/.git/objects/pack"
cp "$R/artifact.bin" "$V/.git/objects/pack/gt-magnet.pack"
git -C "$V" index-pack ".git/objects/pack/gt-magnet.pack" >/dev/null 2>&1 \
    || { echo "FAIL: index-pack rejected the downloaded pack"; exit 1; }
SRC_SHA=$(git -C "$R/repos/interop-repo" rev-parse refs/tags/v1.0)
git -C "$V" rev-parse -q --verify "$SRC_SHA^{commit}" >/dev/null 2>&1 \
    || { echo "FAIL: announced commit not in the downloaded pack"; exit 1; }
echo "MAGNET INTEROP OK: webtorrent fetched the pack; git verified commit $SRC_SHA"
