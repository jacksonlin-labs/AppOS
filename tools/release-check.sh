#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
UNSIGNED=0
ALLOW_DEBUGGABLE=0
SELFTEST=0
CHECK_FLAGS=()
usage() {
    printf 'usage: bash tools/release-check.sh [--unsigned] [--allow-debuggable] [--selftest] <apk>\n' >&2
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --unsigned)
            [[ $UNSIGNED == 0 ]] || usage
            UNSIGNED=1; CHECK_FLAGS+=("$1") ;;
        --allow-debuggable)
            [[ $ALLOW_DEBUGGABLE == 0 ]] || usage
            ALLOW_DEBUGGABLE=1; CHECK_FLAGS+=("$1") ;;
        --selftest)
            [[ $SELFTEST == 0 ]] || usage
            SELFTEST=1 ;;
        --*) usage ;;
        *) break ;;
    esac
    shift
done
[[ $# == 1 && $1 != --* ]] || usage
source "$ROOT/tools/android-env.sh"
APK=$1
fail() { printf 'release-check: %s\n' "$*" >&2; }
[[ -f "$APK" ]] || { fail "missing APK: $APK"; exit 1; }
# Keep even temporary artifacts inside this checkout.
mkdir -p "$ROOT/loader/out"
TMP=$(mktemp -d "$ROOT/loader/out/release-check.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
unzip -q "$APK" -d "$TMP" || { fail "cannot unzip: $APK"; exit 1; }
FAILED=0
for name in libapposloader-test.so libbinderscen.so; do
    if [[ -e "$TMP/lib/arm64-v8a/$name" ]]; then
        fail "test library present: $name"; FAILED=1
    fi
done
# Inspect every packaged .so, including future libraries and other ABIs. Short
# literals may become immediate compares, so also look for test-only device names
# and panic source paths (testops.rs currently has no dedicated log message).
while IFS= read -r -d '' lib; do
    for marker in --test-ops APPOS_TEST_ testops.rs testdev.rs \
                  'appos-kernel: testops' 'appos-kernel: test-ops' \
                  /dev/appos_stream /dev/appos_event /dev/appos_mem /sys/appos/value appos-test-mem; do
        if LC_ALL=C grep -a -F -q -- "$marker" "$lib"; then
            fail "${lib#"$TMP/"} contains $marker"; FAILED=1
        fi
    done
done < <(find "$TMP" -type f -name '*.so' -print0)

# M6-04 (docs/12 §4.0): the guest's outbound gate is never forced open in a release. Main.java
# names the loader's forcing switch only on the --outbound-open build's path and the debug
# test path, both compiled out of a release, so the name in any dex means one of those builds.
# M7-06 (docs/12 §5.6): a release's gate is the user's setting 客户机联网 (on by default, read
# at each boot, NetConsent.ENV = APPOS_GUEST_NET); that is not a violation, and it must be
# there: a release without it would have no way to put the guest on the network.
GUEST_NET_SEEN=0
while IFS= read -r -d '' dex; do
    for marker in APPOS_OUTBOUND_OPEN outbound_open; do
        if LC_ALL=C grep -a -F -q -- "$marker" "$dex"; then
            fail "${dex#"$TMP/"} contains $marker (outbound gate switch)"; FAILED=1
        fi
    done
    LC_ALL=C grep -a -F -q -- APPOS_GUEST_NET "$dex" && GUEST_NET_SEEN=1
done < <(find "$TMP" -type f -name '*.dex' -print0)
(( GUEST_NET_SEEN )) || { fail 'no dex names APPOS_GUEST_NET (the 客户机联网 setting)'; FAILED=1; }

# The two fixed-image libraries retain 4 KB LOAD alignment. All others, including
# newly added libraries, need at least 16 KB (docs/12 section 14.2). M5-09: the
# unpacker (libapposunpack.so) is one of those, and must be there to be checked.
[[ -f "$TMP/lib/arm64-v8a/libapposunpack.so" ]] || { fail 'missing library: libapposunpack.so'; FAILED=1; }
shopt -s nullglob
for lib in "$TMP"/lib/arm64-v8a/*.so; do
    name=${lib##*/}
    if ! "$APPOS_READELF" -lW "$lib" > "$TMP/segments"; then
        fail "cannot inspect LOAD segments: $name"; FAILED=1; continue
    fi
    awk '$1 == "LOAD" { print $NF }' "$TMP/segments" > "$TMP/alignments"
    if [[ ! -s "$TMP/alignments" ]]; then
        fail "no LOAD segments: $name"; FAILED=1
    fi
    while IFS= read -r align; do
        if [[ ! $align =~ ^0x[0-9a-fA-F]+$ ]]; then
            fail "$name invalid LOAD Align: $align"; FAILED=1; continue
        fi
        case "$name" in
            libapposloader.so|libapposexec.so)
                if (( align != 0x1000 )); then
                    fail "$name LOAD Align $align, expected 0x1000"; FAILED=1
                fi ;;
            *)
                if (( align < 0x4000 || (align & (align - 1)) != 0 )); then
                    fail "$name LOAD Align $align, expected a power of two >= 0x4000"; FAILED=1
                fi ;;
        esac
    done < "$TMP/alignments"
done
for name in libapposloader.so libapposexec.so libapposkernel.so; do
    lib="$TMP/lib/arm64-v8a/$name"
    if [[ ! -f "$lib" ]]; then fail "missing library: $name"; FAILED=1; continue; fi
    # Short literals can be compiled into immediate compares (rustc does it for the
    # service's "--host-root"), so the service is also checked for what the switches
    # leave behind as real strings: their log lines and the root context they grant.
    for switch in APPOS_HOST_ROOT APPOS_TRACE --host-root --trace \
                  'appos-kernel: host-root' 'appos-kernel: trace' 'u:r:su:s0'; do
        if LC_ALL=C grep -a -F -q -- "$switch" "$lib"; then
            fail "$name contains $switch"; FAILED=1
        fi
    done
done
if ! "$APPOS_LLVM/bin/llvm-nm" "$TMP/lib/arm64-v8a/libapposloader.so" > "$TMP/symbols"; then
    fail 'cannot inspect loader symbols'; FAILED=1
elif grep -E -q '(^|[[:space:]])shim_stats_attach$' "$TMP/symbols"; then
    fail 'loader contains shim_stats_attach'; FAILED=1
fi
AAPT2=$(appos_tool "$APPOS_BUILD_TOOLS/aapt2")
if ! "$AAPT2" dump xmltree --file AndroidManifest.xml "$APK" > "$TMP/manifest"; then
    fail 'cannot inspect manifest'; FAILED=1
elif [[ $ALLOW_DEBUGGABLE == 1 ]]; then
    printf 'release-check: debuggable allowed (--allow-debuggable)\n'
elif grep -E 'android:debuggable' "$TMP/manifest" | grep -E -i -q '=[[:space:]]*(\(type[^)]*\))?[[:space:]]*(true|0xffffffff)([[:space:]]|$)'; then
    fail 'manifest is debuggable'; FAILED=1
fi
PERMISSIONS=${APPOS_RELEASE_PERMISSIONS:-"$ROOT/tools/release-permissions.txt"}
if [[ ! -f "$PERMISSIONS" ]]; then
    fail "missing permissions list: $PERMISSIONS"; FAILED=1
elif ! "$AAPT2" dump permissions "$APK" > "$TMP/permissions-dump"; then
    fail 'cannot inspect permissions'; FAILED=1
else
    sed -n "s/^uses-permission[^:]*: name='\([^']*\)'.*/\1/p" "$TMP/permissions-dump" |
        LC_ALL=C sort -u > "$TMP/permissions-actual"
    sed -e 's/\r$//' -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$PERMISSIONS" |
        LC_ALL=C sort -u > "$TMP/permissions-expected"
    if LC_ALL=C grep -q -v -E '^[[:alnum:]_]+(\.[[:alnum:]_]+)+$' "$TMP/permissions-expected"; then
        fail "invalid permission name in $PERMISSIONS"; FAILED=1
    fi
    LC_ALL=C comm -13 "$TMP/permissions-expected" "$TMP/permissions-actual" > "$TMP/permissions-extra"
    LC_ALL=C comm -23 "$TMP/permissions-expected" "$TMP/permissions-actual" > "$TMP/permissions-missing"
    if [[ -s "$TMP/permissions-extra" || -s "$TMP/permissions-missing" ]]; then
        fail 'permission set mismatch'; FAILED=1
        sed 's/^/release-check: extra permission: /' "$TMP/permissions-extra" >&2
        sed 's/^/release-check: missing permission: /' "$TMP/permissions-missing" >&2
    fi
fi
if [[ $UNSIGNED == 0 ]]; then
    CERT=${APPOS_RELEASE_CERT:-"$ROOT/tools/release-cert.sha256"}
    APKSIGNER=$(appos_tool "$APPOS_BUILD_TOOLS/apksigner")
    if [[ ! -f "$CERT" ]]; then
        fail "missing certificate digest: $CERT"; FAILED=1
    elif ! "$APKSIGNER" verify --print-certs "$APK" > "$TMP/certs"; then
        fail 'cannot verify APK signature'; FAILED=1
    else
        sed -e 's/\r$//' -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$CERT" > "$TMP/cert-expected"
        EXPECTED_CERT=$(cat "$TMP/cert-expected")
        # Build-tools versions label this either Signer #1 or V3.0 Signer.
        ACTUAL_CERT=$(sed -n 's/^.*certificate SHA-256 digest: //p' "$TMP/certs" | tr 'A-F' 'a-f' | LC_ALL=C sort -u)
        if [[ ! $EXPECTED_CERT =~ ^[0-9a-f]{64}$ || $ACTUAL_CERT != "$EXPECTED_CERT" ]]; then
            fail "certificate SHA-256 mismatch: expected $EXPECTED_CERT, got $ACTUAL_CERT"; FAILED=1
        fi
    fi
fi
# M5 handoff: say which build this was.
if "$AAPT2" dump badging "$APK" > "$TMP/badging" 2>/dev/null; then
    sed -n "s/^package: .*versionCode='\([^']*\)'.*versionName='\([^']*\)'.*/release-check: versionCode \1, versionName \2/p" \
        "$TMP/badging" | head -n 1
else
    fail 'cannot read versionCode'; FAILED=1
fi
[[ $FAILED == 0 ]] || exit 1
printf 'release-check: OK %s\n' "$APK"
if [[ $SELFTEST == 1 ]]; then
    # Baseline above must pass before any negative control is meaningful.
    extra=dev.appos.releasecheck.MISSING
    while grep -F -x -q "$extra" "$TMP/permissions-actual"; do extra="${extra}_X"; done
    cat "$TMP/permissions-expected" > "$TMP/permissions-more"
    printf '%s\n' "$extra" >> "$TMP/permissions-more"
    if [[ -s "$TMP/permissions-expected" ]]; then
        sed '1d' "$TMP/permissions-expected" > "$TMP/permissions-less"
    else
        # An empty set has no member to remove: use two absent permissions for
        # the second distinct inequality, as well as the single absent one.
        cp "$TMP/permissions-more" "$TMP/permissions-less"
        extra="${extra}_SECOND"
        while grep -F -x -q "$extra" "$TMP/permissions-actual"; do extra="${extra}_X"; done
        printf '%s\n' "$extra" >> "$TMP/permissions-less"
    fi
    for variant in more less; do
        if APPOS_RELEASE_PERMISSIONS="$TMP/permissions-$variant" bash "$ROOT/tools/release-check.sh" ${CHECK_FLAGS[@]+"${CHECK_FLAGS[@]}"} "$APK"; then
            fail "selftest unexpectedly accepted permissions-$variant"; exit 1
        fi
    done
    if [[ $UNSIGNED == 0 ]]; then
        first=0
        [[ ${EXPECTED_CERT:0:1} != 0 ]] || first=1
        printf '%s%s\n' "$first" "${EXPECTED_CERT:1}" > "$TMP/cert-bad"
        if APPOS_RELEASE_CERT="$TMP/cert-bad" bash "$ROOT/tools/release-check.sh" ${CHECK_FLAGS[@]+"${CHECK_FLAGS[@]}"} "$APK"; then
            fail 'selftest unexpectedly accepted certificate mismatch'; exit 1
        fi
        printf 'release-check: selftest OK (three mismatches rejected)\n'
    else
        printf 'release-check: selftest OK (two permission mismatches rejected; certificate check unsigned)\n'
    fi
fi
