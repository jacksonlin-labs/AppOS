#!/usr/bin/env bash
# Gradle-less arm64 APK: Main + exec wrapper + both loader flavors.
# Output stays under loader/out/ (gitignored): loader/out/app/appos-m1.apk.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$ROOT"
RELEASE=0
FLAGS=()
SUFFIX=
[[ $# == 0 || ( $# == 1 && ( $1 == --release || $1 == --release-debuggable || $1 == --outbound-open ) ) ]] || {
    printf 'usage: bash loader/app/build.sh [--release | --release-debuggable | --outbound-open] (no option: debug)\n' >&2
    exit 2
}
if [[ $# == 1 ]]; then RELEASE=1; FLAGS=(--release); SUFFIX=-release; fi
BUILD_SUFFIX=$SUFFIX
if [[ ${1:-} == --release-debuggable ]]; then BUILD_SUFFIX=-release-debuggable; fi
# M6-04 (docs/12 §4.0, §15.4): the release-shaped acceptance variant with the guest's
# outbound gate open, for the security and throughput cases. A test build: never
# published, and tools/release-check.sh refuses it.
if [[ ${1:-} == --outbound-open ]]; then BUILD_SUFFIX=-outbound-open; fi
source "$ROOT/tools/android-env.sh"
# M5-10: the pure-Java parts (Fetch, LicenseCheck, Exclusive, ZipCheck) on the host JVM first.
bash loader/app/jvmtest.sh
fail() { printf 'm1 app build: %s\n' "$*" >&2; exit 1; }
# M5-11 (docs/12 §7.5): versionCode/versionName from loader/app/VERSION; a release build
# also checks that the code went up since the last release tag.
if [[ $RELEASE == 1 ]]; then VERSION=$(bash loader/app/version.sh --check); else VERSION=$(bash loader/app/version.sh); fi
VERSION_CODE=${VERSION%% *}
VERSION_NAME=${VERSION#* }
AAPT2=$(appos_tool "$APPOS_BUILD_TOOLS/aapt2")
D8=$(appos_tool "$APPOS_BUILD_TOOLS/d8")
ZIPALIGN=$(appos_tool "$APPOS_BUILD_TOOLS/zipalign")
JAR=$(appos_native_path "$APPOS_JAR")
if [[ ${APPOS_UNSIGNED:-0} != 1 ]]; then
    APKSIGNER=$(appos_tool "$APPOS_BUILD_TOOLS/apksigner")
    # Release signing: APPOS_SIGNING_PROPERTIES names a properties file outside the repository
    # (storeFile, storePassword, keyAlias, keyPassword); the passwords reach apksigner through the
    # environment, never the command line. Without it the build signs with the debug keystore.
    if [[ -n ${APPOS_SIGNING_PROPERTIES:-} ]]; then
        [[ -f $APPOS_SIGNING_PROPERTIES ]] || fail "missing signing properties: $APPOS_SIGNING_PROPERTIES"
        signing_prop() { sed -n "s/^$1=//p" "$APPOS_SIGNING_PROPERTIES" | tr -d '\r' | head -n 1; }
        KEYSTORE=$(signing_prop storeFile)
        KEY_ALIAS=$(signing_prop keyAlias)
        APPOS_KS_PASS=$(signing_prop storePassword)
        APPOS_KEY_PASS=$(signing_prop keyPassword)
        [[ -n $KEYSTORE && -n $KEY_ALIAS && -n $APPOS_KS_PASS && -n $APPOS_KEY_PASS ]] ||
            fail "signing properties need storeFile, storePassword, keyAlias, keyPassword"
    else
        KEYSTORE=${APPOS_KEYSTORE:-"$HOME/.android/debug.keystore"}
        KEY_ALIAS=androiddebugkey
        APPOS_KS_PASS=android
        APPOS_KEY_PASS=android
    fi
    export APPOS_KS_PASS APPOS_KEY_PASS
    [[ -f "$KEYSTORE" ]] || fail "missing keystore: $KEYSTORE"
    KEYSTORE=$(appos_native_path "$KEYSTORE")
fi

# M7-04 (docs/12 §5.2): the guest agent, signed with AOSP's public platform test key; the App
# installs it into the guest from assets/appos-agent.apk. Same versionCode as the App.
bash agent/build.sh || fail "the guest agent did not build (see the agent build line above; without the platform key run 'bash agent/fetch-key.sh' with network access)"
AGENT_APK=loader/out/agent/appos-agent.apk
[[ -f $AGENT_APK ]] || fail "no $AGENT_APK"
bash loader/build.sh aarch64 "${FLAGS[@]}"
bash ukernel/build.sh aarch64 "${FLAGS[@]}"
# M3-06: the graphics backend (pinned gfxstream, BOM-checked) and its JNI glue.
GFX=gfx/out/arm64-v8a/libgfxstream_backend.so
# APPOS_GFX_PREBUILT reuses an already built backend (delegate worktrees have no
# gfxstream checkout); it is only read, never rebuilt.
if [[ -n "${APPOS_GFX_PREBUILT:-}" ]]; then
    GFX=$APPOS_GFX_PREBUILT
    printf 'm1 app build: using prebuilt %s\n' "$GFX" >&2
else
    bash gfx/build.sh
fi
[[ -f "$GFX" ]] || fail "no $GFX"
BUILD=loader/out/app$BUILD_SUFFIX
LIBS=loader/out/aarch64$SUFFIX
SERVICE=ukernel/out/aarch64$SUFFIX
mkdir -p "$BUILD"
# Keep both release artifacts when rebuilding the default test APK.
if [[ $RELEASE == 1 ]]; then
    rm -rf -- "$BUILD"
else
    find "$BUILD" -mindepth 1 -maxdepth 1 ! -name appos-release.apk ! -name appos-release-debuggable.apk \
        ! -name appos-outbound-open.apk -exec rm -rf -- {} +
fi
mkdir -p "$BUILD/classes" "$BUILD/dex"
SOURCE=loader/app/src
MANIFEST=loader/app/AndroidManifest.xml
if [[ $RELEASE == 1 ]]; then
    cp -R loader/app/src "$BUILD/src"
    SOURCE="$BUILD/src"
    OUTBOUND=false
    [[ $BUILD_SUFFIX != -outbound-open ]] || OUTBOUND=true
    sed -e 's/RELEASE = false/RELEASE = true/' -e "s/OUTBOUND_OPEN = false/OUTBOUND_OPEN = $OUTBOUND/" \
        loader/app/src/com/jacksonlin/labs/appos/Flavor.java > "$SOURCE/com/jacksonlin/labs/appos/Flavor.java"
    grep -q "OUTBOUND_OPEN = $OUTBOUND;" "$SOURCE/com/jacksonlin/labs/appos/Flavor.java" || fail 'Flavor.OUTBOUND_OPEN not set'
    MANIFEST="$BUILD/AndroidManifest.xml"
    if [[ $BUILD_SUFFIX == -release-debuggable || $BUILD_SUFFIX == -outbound-open ]]; then
        cp loader/app/AndroidManifest.xml "$MANIFEST"
    else
        sed 's/android:debuggable="true"/android:debuggable="false"/' loader/app/AndroidManifest.xml > "$MANIFEST"
    fi
    # M10-01: the debug component preview (DesignPreviewActivity) is not in any release Manifest.
    sed -i.bak '/<activity android:name="\.DesignPreviewActivity"/,/\/>/d' "$MANIFEST"
    rm -f -- "$MANIFEST.bak"
    ! grep -q '\.DesignPreviewActivity"' "$MANIFEST" || fail 'DesignPreviewActivity left in the release Manifest'
fi

if [[ $RELEASE == 0 ]]; then
# Staged by device-run, not packaged: guests live in the App's data directory.
mkdir -p "$BUILD/guest"
# MSYS would rewrite the device path below into a Windows one.
MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -fPIE -pie -pthread     -Wl,--dynamic-linker=/system/bin/bootstrap/linker64     loader/app/guest/m1_06_pie.c -o "$BUILD/guest/m1_06_pie"
MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -fPIE -pie -Wl,--dynamic-linker=/system/bin/bootstrap/linker64 \
    loader/app/guest/m2_13_probe.c -o "$BUILD/guest/m2_13_probe"
MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -fPIE -pie -Wl,--dynamic-linker=/system/bin/bootstrap/linker64     loader/app/guest/m2_09_probe.c -o "$BUILD/guest/m2_09_probe"
# m2_12 reads its own shim's counters: the loader is a fixed image, so shim_stats has
# the same address in every guest process.
STATS=$("$APPOS_LLVM/bin/llvm-nm" "$LIBS/libapposloader.so" | sed -n 's/^\([0-9a-f]*\) [bBdD] shim_stats$/0x\1/p')
[[ -n "$STATS" ]] || fail 'no shim_stats in libapposloader.so'
MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -Wall -fPIE -pie -Wl,--dynamic-linker=/system/bin/bootstrap/linker64 \
    -DAPPOS_SHIM_STATS="$STATS" loader/app/guest/m2_12_probe.c -ldl -o "$BUILD/guest/m2_12_probe"

fi

MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -Wall -Wextra -fPIC -shared \
    -Wl,-z,max-page-size=16384 loader/app/jni/gfx_jni.c -o "$BUILD/libapposgfx.so" -ldl -llog -landroid
if [[ $RELEASE == 0 ]]; then
# M3-06's guest probe: the image's own EGL/GLES, so only bionic and libdl here.
MSYS_NO_PATHCONV=1 "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -Wall -fPIE -pie -Wl,--dynamic-linker=/system/bin/bootstrap/linker64 \
    loader/app/guest/m3_06_probe.c -ldl -o "$BUILD/guest/m3_06_probe"

fi

# M5-08 (docs/12 §13.4, §14.1): resources first, so R.java exists before javac.
# res/values is English (the fallback), res/values-zh Chinese; the system language picks.
"$AAPT2" compile --dir loader/app/res -o "$BUILD/res.zip"
mkdir -p "$BUILD/gen"
"$AAPT2" link -o "$BUILD/base.apk" -I "$JAR" --manifest "$MANIFEST" \
    --min-sdk-version 34 --target-sdk-version 36 --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    --java "$BUILD/gen" "$BUILD/res.zip"
# Every source, not only what Main reaches: Activities named only in the Manifest too.
JAVA=()
while IFS= read -r -d '' file; do JAVA+=("$file"); done < <(find "$SOURCE" "$BUILD/gen" -name '*.java' -print0 | sort -z)
[[ ${#JAVA[@]} -gt 0 ]] || fail 'no Java sources'
"$APPOS_JAVAC" -source 8 -target 8 -Xlint:-options -encoding UTF-8 -bootclasspath "$JAR" \
    -d "$BUILD/classes" "${JAVA[@]}"
CLASSES=()
while IFS= read -r -d '' file; do CLASSES+=("$file"); done < <(find "$BUILD/classes" -name '*.class' -print0)
[[ ${#CLASSES[@]} -gt 0 ]] || fail 'javac produced no classes'
"$D8" --min-api 34 --lib "$JAR" --output "$BUILD/dex" "${CLASSES[@]}"
bash tools/py.sh - "$BUILD/base.apk" "$BUILD/dex/classes.dex" "$LIBS" "$SERVICE" "$GFX" "$BUILD/libapposgfx.so" "$RELEASE" "$AGENT_APK" <<'PY'
import pathlib, sys, zipfile
apk, dex, libs, service, gfx, jni = map(pathlib.Path, sys.argv[1:7])
release = sys.argv[7] == "1"
agent = pathlib.Path(sys.argv[8])
with zipfile.ZipFile(apk, 'a', compression=zipfile.ZIP_DEFLATED) as z:
    # M5-15 (docs/12 §14.6): the About page reads every license text from assets/.
    for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES.txt'):
        z.write(name, 'assets/' + name)
    # M7-04: stored, so the App can stream it to the guest without inflating.
    z.write(agent, 'assets/appos-agent.apk', compress_type=zipfile.ZIP_STORED)
    z.write(dex, 'classes.dex')
    names = ['libapposexec.so', 'libapposloader.so']
    if not release: names += ['libapposloader-test.so', 'libbinderscen.so']
    for name in names:
        z.write(libs/name, 'lib/arm64-v8a/'+name)
    z.write(service/'libapposkernel.so', 'lib/arm64-v8a/libapposkernel.so')
    # M5-09 (docs/12 §7.4): the unpacker, exec'd from nativeLibraryDir like the loader.
    z.write(service/'libapposunpack.so', 'lib/arm64-v8a/libapposunpack.so')
    z.write(gfx, 'lib/arm64-v8a/libgfxstream_backend.so')
    z.write(jni, 'lib/arm64-v8a/libapposgfx.so')
PY
"$ZIPALIGN" -f -p 4 "$BUILD/base.apk" "$BUILD/aligned.apk"
APK="$BUILD/appos-m1.apk"
if [[ $RELEASE == 1 ]]; then mkdir -p loader/out/app; APK=loader/out/app/appos$BUILD_SUFFIX.apk; fi
# M7-04: tools/release-smoke.sh agent builds an upgrade (versionCode + 1, APPOS_VERSION_FILE)
# beside the APK it tests, not over it.
if [[ -n ${APPOS_APK_OUT:-} ]]; then mkdir -p "$(dirname -- "$APPOS_APK_OUT")"; APK=$APPOS_APK_OUT; fi
if [[ ${APPOS_UNSIGNED:-0} == 1 ]]; then
    cp "$BUILD/aligned.apk" "$APK"
    printf 'Built %s (unsigned)\n' "$APK"
else
    "$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass env:APPOS_KS_PASS --key-pass env:APPOS_KEY_PASS \
        --ks-key-alias "$KEY_ALIAS" --out "$APK" "$BUILD/aligned.apk"
    "$APKSIGNER" verify "$APK"
    printf 'Built %s\n' "$APK"
fi
printf 'm1 app build: versionCode %s, versionName %s\n' "$VERSION_CODE" "$VERSION_NAME"
