#!/bin/sh
# Bench-only patches for the upstream cjb/GitTorrent checkout.
#
# NOT part of the port. The Zig port contains none of this. These exist
# so tools/bench-vs-upstream.sh can measure upstream's *intended*
# behavior on a modern Node.
#
# Finding (2026-12-18), scoped to the studied state: the cjb/GitTorrent
# revision under study (7b25402, v0.1.9) with its declared dependencies
# as installed today cannot complete a `git clone` over its own
# protocol. node_modules/bittorrent-dht (cjb fork of v3.1.0, #dht-store
# branch) serves BEP 44 mutable items with the signature fields
# stripped on the wire:
#
#   client.js DHT.prototype._onGet:
#     var isMutable = message.a.k || message.a.sig     <- reads the GET
#   *request's* arguments (a `get` carries only id/target), so it is
#   always false; and even then the fields are assigned on `msg` instead
#   of `msg.r`, so they would never be encoded. Every cross-node profile
#   fetch therefore arrives unsigned, fails verify() on the fetcher
#   ("invalid immutable hash"), and get() ends with "hash not found".
#   The daemon's own put self-stores, so the publisher never notices.
#
# The patch below sets mutability from the stored record and emits the
# fields inside `r`. Three lines of intent, zero protocol change.
# Applied to the bench checkout only; idempotent; fails loudly if the
# upstream code changes under us.
#
# Also repairs package.json for a fresh clone: npm no longer accepts the
# dead git:// transport for the bittorrent-dht dependency.

set -eu

GTU="${1:-$(dirname "$0")/../../third-party-tools/gittorrent}"
CLIENT="$GTU/node_modules/bittorrent-dht/client.js"
PKG="$GTU/package.json"

[ -f "$PKG" ] || { echo "patch-upstream: missing $PKG" >&2; exit 1; }
if grep -q '"bittorrent-dht": "git://' "$PKG"; then
    sed -i 's|"bittorrent-dht": "git://github.com/cjb/bittorrent-dht#dht-store"|"bittorrent-dht": "github:cjb/bittorrent-dht#dht-store"|' "$PKG"
    echo "patch-upstream: package.json git:// dependency rewired to github shorthand"
fi

if [ ! -f "$CLIENT" ]; then
    echo "patch-upstream: missing $CLIENT (run npm install first)" >&2
    exit 1
fi

if grep -q "var isMutable = rec.data.k || rec.data.sig" "$CLIENT"; then
    echo "patch-upstream: already patched"
    exit 0
fi

# The exact upstream shape we are replacing. If this does not match,
# the checkout is not the studied state (cjb/GitTorrent 7b25402 +
# bittorrent-dht fork dht-store) -- bail out rather than patch blind.
OLD='    var isMutable = message.a.k || message.a.sig
    if (isMutable) {
      msg.k = rec.data.k
      msg.seq = rec.data.seq
      msg.sig = rec.data.sig
      msg.token = rec.data.token
      if (rec.data.salt) {
        msg.salt = rec.data.salt
      }
      if (rec.data.cas) {
        msg.cas = rec.data.cas
      }
    }'
NEW='    var isMutable = rec.data.k || rec.data.sig
    if (isMutable) {
      msg.r.k = rec.data.k
      msg.r.seq = rec.data.seq
      msg.r.sig = rec.data.sig
      msg.r.token = rec.data.token
      if (rec.data.salt) {
        msg.r.salt = rec.data.salt
      }
      if (rec.data.cas) {
        msg.r.cas = rec.data.cas
      }
    }'

if ! grep -qF "$(printf '%s' "$OLD" | head -1)" "$CLIENT"; then
    echo "patch-upstream: upstream _onGet shape not found -- refusing to patch" >&2
    exit 1
fi

# Replace via an in-place awk edit keyed on the unique first line,
# skipping the following 15 lines (the rest of the upstream block).
awk -v newblock="$NEW" '
  $0 == "    var isMutable = message.a.k || message.a.sig" && !done {
      printf "%s\n", newblock
      skip = 13
      done = 1
      next
  }
  skip > 0 { skip--; next }
  { print }
' "$CLIENT" > "$CLIENT.tmp" && mv "$CLIENT.tmp" "$CLIENT"

if ! grep -q "var isMutable = rec.data.k || rec.data.sig" "$CLIENT"; then
    echo "patch-upstream: patch application failed" >&2
    exit 1
fi
echo "patch-upstream: applied to $CLIENT"
