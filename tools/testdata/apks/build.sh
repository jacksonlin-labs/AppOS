#!/usr/bin/env bash
# M6-10 (docs/12 §6.4, §6.5): the test APKs of the install check, Gradle-less like p0/build.sh.
# Output, under loader/out/testapks/ (gitignored), signed with the debug key:
#   p0-hello.apk                      p0/hello, a single APK (no native code)
#   split/base.apk, split/split_config.arm64_v8a.apk, split/split_config.zh.apk
#                                     dev.appos.testsplit: three parts; the library is only in
#                                     the ABI split, the zh strings only in the language split
#   noarm64.apk                       dev.appos.testnoarm64: native code for armeabi-v7a only
#   minsdk35.apk                      dev.appos.testminsdk: minSdkVersion 35
# Usage: bash tools/testdata/apks/build.sh
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
cd -- "$ROOT"
source tools/android-env.sh
fail() { printf 'testapks: %s\n' "$*" >&2; exit 1; }
AAPT2=$(appos_tool "$APPOS_BUILD_TOOLS/aapt2")
D8=$(appos_tool "$APPOS_BUILD_TOOLS/d8")
ZIPALIGN=$(appos_tool "$APPOS_BUILD_TOOLS/zipalign")
APKSIGNER=$(appos_tool "$APPOS_BUILD_TOOLS/apksigner")
JAR=$(appos_native_path "$APPOS_JAR")
KEYSTORE="$HOME/.android/debug.keystore"
[[ -f "$KEYSTORE" ]] || fail "missing debug keystore: $KEYSTORE"
KEYSTORE=$(appos_native_path "$KEYSTORE")
SRC=tools/testdata/apks
OUT=loader/out/testapks
WORK=$OUT/work
rm -rf -- "$OUT"
mkdir -p "$WORK" "$OUT/split"

# zip entries appended at the given names (python's zipfile: no zip tool needed on the host)
add() {
    bash tools/py.sh - "$@" <<'PY'
import sys
import zipfile
apk, pairs = sys.argv[1], sys.argv[2:]
with zipfile.ZipFile(apk, "a", compression=zipfile.ZIP_DEFLATED) as out:
    for at in range(0, len(pairs), 2):
        out.write(pairs[at], pairs[at + 1])
PY
}
sign() {
    "$ZIPALIGN" -f -p 4 "$1" "$1.aligned"
    "$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
        --ks-key-alias androiddebugkey --out "$2" "$1.aligned"
    "$APKSIGNER" verify "$2"
    rm -f -- "$2.idsig"
}
dex() {  # <sources dir> <work dir>
    mkdir -p "$2/classes" "$2/dex"
    local sources=() classes=()
    while IFS= read -r -d '' file; do sources+=("$file"); done < <(find "$1" -name '*.java' -print0)
    "$APPOS_JAVAC" -source 8 -target 8 -Xlint:-options -bootclasspath "$JAR" -d "$2/classes" "${sources[@]}"
    while IFS= read -r -d '' file; do classes+=("$file"); done < <(find "$2/classes" -name '*.class' -print0)
    [[ ${#classes[@]} -gt 0 ]] || fail "javac produced no classes for $1"
    "$D8" --min-api 24 --lib "$JAR" --output "$2/dex" "${classes[@]}"
}
clang_so() {  # <target> <source> <output>
    MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target="$1" -O2 -Wall -Wextra -fPIC -shared \
        -Wl,-z,max-page-size=16384 "$2" -o "$3"
}

# p0/hello: the single-APK case (its own sources; the same commands as p0/build.sh).
dex p0/hello/src "$WORK/hello"
"$AAPT2" link -o "$WORK/hello.apk" -I "$JAR" --manifest p0/hello/AndroidManifest.xml \
    --min-sdk-version 24 --target-sdk-version 34
add "$WORK/hello.apk" "$WORK/hello/dex/classes.dex" classes.dex
sign "$WORK/hello.apk" "$OUT/p0-hello.apk"

# split: base (code + default strings), config.zh (aapt2 --split), config.arm64_v8a (the lib).
dex "$SRC/split/src" "$WORK/split"
"$AAPT2" compile --dir "$SRC/split/res" -o "$WORK/split-res.zip"
"$AAPT2" link -o "$WORK/split-base.apk" -I "$JAR" --manifest "$SRC/split/AndroidManifest.xml" \
    --min-sdk-version 24 --target-sdk-version 34 \
    --split "$WORK/split-zh.apk:zh" "$WORK/split-res.zip"
add "$WORK/split-base.apk" "$WORK/split/dex/classes.dex" classes.dex
"$AAPT2" link -o "$WORK/split-abi.apk" -I "$JAR" --manifest "$SRC/split/abi-manifest.xml" \
    --min-sdk-version 24 --target-sdk-version 34
clang_so aarch64-linux-android24 "$SRC/split/jni/split.c" "$WORK/libappossplit.so"
add "$WORK/split-abi.apk" "$WORK/libappossplit.so" lib/arm64-v8a/libappossplit.so
sign "$WORK/split-base.apk" "$OUT/split/base.apk"
sign "$WORK/split-zh.apk" "$OUT/split/split_config.zh.apk"
sign "$WORK/split-abi.apk" "$OUT/split/split_config.arm64_v8a.apk"

# noarm64: lib/armeabi-v7a only.
dex "$SRC/noarm64/src" "$WORK/noarm64"
"$AAPT2" link -o "$WORK/noarm64.apk" -I "$JAR" --manifest "$SRC/noarm64/AndroidManifest.xml" \
    --min-sdk-version 24 --target-sdk-version 34
clang_so armv7a-linux-androideabi24 "$SRC/noarm64/jni/noarm.c" "$WORK/libapposnoarm.so"
add "$WORK/noarm64.apk" "$WORK/noarm64/dex/classes.dex" classes.dex \
    "$WORK/libapposnoarm.so" lib/armeabi-v7a/libapposnoarm.so
sign "$WORK/noarm64.apk" "$OUT/noarm64.apk"

# minsdk35: no code, minSdkVersion 35.
"$AAPT2" link -o "$WORK/minsdk.apk" -I "$JAR" --manifest "$SRC/minsdk/AndroidManifest.xml" \
    --min-sdk-version 35 --target-sdk-version 35
sign "$WORK/minsdk.apk" "$OUT/minsdk35.apk"

# What each one is, as aapt2 reads it.
for apk in "$OUT/p0-hello.apk" "$OUT"/split/*.apk "$OUT/noarm64.apk" "$OUT/minsdk35.apk"; do
    "$AAPT2" dump badging "$apk" 2>/dev/null | grep -E "^(package|minSdkVersion|sdkVersion|native-code|split)" |
        sed "s|^|${apk#"$OUT"/}: |" >>"$OUT/badging.txt" || :
done
grep -q "split/split_config.arm64_v8a.apk: package: name='dev.appos.testsplit'.*split='config.arm64_v8a'" "$OUT/badging.txt" ||
    fail 'the ABI split is not config.arm64_v8a'
grep -q "split/split_config.zh.apk: package: name='dev.appos.testsplit'.*split='config.zh'" "$OUT/badging.txt" ||
    fail 'the language split is not config.zh'
grep -q "noarm64.apk: native-code: 'armeabi-v7a'" "$OUT/badging.txt" || fail 'noarm64 is not armeabi-v7a only'
grep -q -E "minsdk35.apk: (min)?[sS]dkVersion:'35'" "$OUT/badging.txt" || fail 'minsdk35 is not minSdkVersion 35'
rm -rf -- "$WORK"
cat "$OUT/badging.txt"
printf 'Built %s\n' "$OUT"
