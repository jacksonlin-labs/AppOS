#!/usr/bin/env bash
# Materialize the pinned gfxstream under gfx/.deps/ and apply gfx/patches/. Re-runnable.
# The upstream tree never enters the repository (.gitignore); the pin and the patches do.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
URL=https://android.googlesource.com/platform/hardware/google/gfxstream
# emu-main-dev, the commit G1 judged (dev/handoff/G1.md). Patches touch CMake only.
PIN=$(cat "$ROOT/PIN")
SRC="$ROOT/.deps/gfxstream"
if [[ ! -d "$SRC/.git" ]]; then
    mkdir -p "$ROOT/.deps"
    git -c core.autocrlf=false clone --depth 1 -b emu-main-dev "$URL" "$SRC"
fi
if [[ "$(git -C "$SRC" rev-parse HEAD)" != "$PIN" ]]; then
    git -C "$SRC" fetch --depth 1 origin "$PIN"
    git -C "$SRC" checkout -q "$PIN"
fi
git -C "$SRC" config core.autocrlf false
# Rebuild the tree from pin + patches, so a stale local edit can never reach a build.
want=$(cat "$ROOT"/patches/*.patch | git hash-object --stdin)
stamp="$ROOT/.deps/applied.stamp"
if [[ "$(cat "$stamp" 2>/dev/null || true)" != "$want" ]]; then
    git -C "$SRC" checkout -q -- .
    for patch in "$ROOT"/patches/*.patch; do git -C "$SRC" apply --whitespace=nowarn "$patch"; done
    printf '%s\n' "$want" > "$stamp"
fi
printf 'gfxstream @ %s, patches %s\n' "$PIN" "$want"
