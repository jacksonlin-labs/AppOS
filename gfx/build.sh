#!/usr/bin/env bash
# The host graphics backend for the shell App: pinned gfxstream libgfxstream_backend.so
# built with the NDK (no Gradle), AppOS's C entry (entry/appos_gfx.cpp) compiled in.
# Output: gfx/out/arm64-v8a/libgfxstream_backend.so. Checks before it exits 0:
#   - BOM: every file the compiler read, by license; any GPL-family or unclassified file
#     fails the build (tools/bom.py --check writes gfx/bom.tsv);
#   - artifact: arm64, NEEDED only NDK libraries, the C entry exported (tools/check_artifact.py).
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd -- "$ROOT/.." && pwd)
source "$REPO/tools/android-env.sh"
PY="$REPO/tools/py.sh"
bash "$ROOT/fetch.sh"

SDK=$(cd -- "$APPOS_LLVM/../../../../../.." && pwd)
NDK=$(cd -- "$APPOS_LLVM/../../../.." && pwd)
CMAKE_BIN=$(appos_latest "$SDK/cmake")/bin
CMAKE=$(appos_tool "$CMAKE_BIN/cmake")
NINJA=$(appos_tool "$CMAKE_BIN/ninja")
BUILD="$ROOT/.build/backend"
OUT="$ROOT/out/arm64-v8a"
mkdir -p "$OUT"

# Configure once; ninja re-runs CMake itself when a CMakeLists changes.
if [[ ! -f "$BUILD/build.ninja" ]]; then
    "$CMAKE" -G Ninja -S "$ROOT/.deps/gfxstream" -B "$BUILD" \
        -DCMAKE_MAKE_PROGRAM="$(appos_native_path "$NINJA")" \
        -DCMAKE_TOOLCHAIN_FILE="$(appos_native_path "$NDK")/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-34 -DCMAKE_BUILD_TYPE=Release \
        -DAPPOS_GFX_ENTRY_SOURCE="$(appos_native_path "$ROOT/entry/appos_gfx.cpp")"
fi
"$NINJA" -C "$BUILD" gfxstream_backend

STRIP=$(appos_tool "$APPOS_LLVM/bin/llvm-strip")
"$STRIP" --strip-unneeded -o "$OUT/libgfxstream_backend.so.tmp" "$BUILD/libgfxstream_backend.so"
mv -f "$OUT/libgfxstream_backend.so.tmp" "$OUT/libgfxstream_backend.so"
NINJA="$NINJA" bash "$PY" "$(appos_native_path "$ROOT/tools/bom.py")" --check
bash "$PY" "$(appos_native_path "$ROOT/tools/check_artifact.py")"
printf 'Built %s\n' "$OUT/libgfxstream_backend.so"
