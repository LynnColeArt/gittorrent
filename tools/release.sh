#!/bin/sh
# Release pipeline: optimized binaries into zig-out/release/.
set -e
cd "$(dirname "$0")/.."
zig build -Doptimize=ReleaseFast --prefix zig-out/release
echo "release artifacts:"
ls -la zig-out/release/bin
