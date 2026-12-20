#!/usr/bin/env bash
# Install the APK, start the Activity, collect results into research/m1/, or
# research/m2/ .. research/m5/ for an m2, m3, m4 or m5 prefix.
# Only installs, starts and reads: no root, no settings writes. Exit 0 means every
# selected case passed; a mechanism failure is a non-zero exit plus the evidence.
#
# Completion comes from polling files/results.jsonl, never from logcat: wireless
# logcat lost markers in M0 (research/m0/SUMMARY.md, tool deviations).
set -euo pipefail
PACKAGE=com.jacksonlin.labs.appos
[[ $# == 2 || $# == 3 ]] || { printf 'usage: bash tools/device-run.sh <serial> <label> [case-prefix|all]\n' >&2; exit 2; }
SERIAL=$1
LABEL=$2
FILTER=${3:-all}
IMAGE_ID=${APPOS_IMAGE_ID:-aosp34-arm64-r04}
[[ "$LABEL" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || { printf 'label must use letters, digits, _ or -\n' >&2; exit 2; }
[[ "$FILTER" =~ ^[a-z0-9_]+$ ]] || { printf 'case prefix must use a-z, 0-9 or _\n' >&2; exit 2; }
[[ "$IMAGE_ID" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ && "$IMAGE_ID" != *..* ]] || { printf 'invalid APPOS_IMAGE_ID: %s\n' "$IMAGE_ID" >&2; exit 2; }
GUEST_ROOT="systems/$IMAGE_ID"
# M6-15: loop<N>_<prefix> repeats <prefix> N times in one runner; staging and the
# summary go by <prefix>.
STAGE_FILTER=$(sed -E 's/^loop[0-9]+_(.)/\1/' <<<"$FILTER")
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
bash tools/py.sh -c 'import json,sys; ids={e["id"] for e in json.load(open(sys.argv[1],encoding="utf-8"))}; sys.exit(0 if sys.argv[2] in ids else f"device-run: unknown APPOS_IMAGE_ID in images.json: {sys.argv[2]}")' \
    loader/app/res/raw/images.json "$IMAGE_ID" || exit 2
if [[ "$IMAGE_ID" != aosp34-arm64-r04 ]]; then
    bash tools/py.sh - "$STAGE_FILTER" "$IMAGE_ID" <<'PY' || exit 2
import pathlib, re, sys
prefix, image_id = sys.argv[1], sys.argv[2]
pinned = []
if prefix == 'all' or prefix.startswith('m5_09') or 'm5_09'.startswith(prefix):
    pinned.append('m5_09(UnpackCheck)')
if prefix == 'all' or prefix.startswith('m4_02') or 'm4_02'.startswith(prefix):
    pinned.append('m4_02(device-reap-check)')
for src in sorted(pathlib.Path('loader/tests/cases').glob('*.c')):
    text = src.read_text(encoding='utf-8', errors='replace')
    is_pinned = ('systems/aosp34-arm64-r04' in text) and (src.name != 'm9_06_layout.c')
    for m in re.finditer(r'\bCASE(?:_TIMEOUT)?\(\s*([A-Za-z0-9_]+)', text):
        name = m.group(1)
        if name.startswith('stage_'):
            continue
        if prefix == 'all' and name.startswith('soak_'):
            continue
        if prefix == 'all' or name.startswith(prefix):
            if is_pinned:
                pinned.append(name)
if pinned:
    sample = ', '.join(pinned[:5]) + (' ...' if len(pinned) > 5 else '')
    sys.exit(f'device-run: APPOS_IMAGE_ID={image_id} rejected for Android 14-pinned case(s): {sample} (use aosp34-arm64-r04)')
PY
fi
APK=loader/out/app/appos-m1.apk
[[ -f "$APK" ]] || { printf 'Build first: bash loader/app/build.sh\n' >&2; exit 1; }
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi
DEVICE=("$ADB" -s "$SERIAL")
# Device paths and component names must reach adb unconverted on Git Bash.
export MSYS_NO_PATHCONV=1

"${DEVICE[@]}" get-state >/dev/null
# Preflight: a locked or foreign-foreground device gives results that mean nothing.
WINDOW=$("${DEVICE[@]}" shell dumpsys window | tr -d '\r')
POWER=$("${DEVICE[@]}" shell dumpsys power | tr -d '\r')
grep -q 'mWakefulness=Awake' <<<"$POWER" || { printf 'preflight: screen is off\n' >&2; exit 3; }
if grep -q 'isKeyguardShowing=true' <<<"$WINDOW"; then printf 'preflight: device is locked\n' >&2; exit 3; fi
# mFocusedApp names the foreground App; a system dialog can hold mCurrentFocus.
FOCUS=$(sed -n 's/.*mFocusedApp=ActivityRecord{[^ ]* [^ ]* \([^ /}]*\).*/\1/p' <<<"$WINDOW" | head -n 1)
case "$FOCUS" in
    ''|dev.appos.*|com.jacksonlin.labs.appos*|*launcher*|*Launcher*) ;;
    *) [[ -n "${APPOS_ALLOW_FOREGROUND:-}" ]] ||
        { printf 'preflight: %s is in the foreground; set APPOS_ALLOW_FOREGROUND=1 to run anyway\n' "$FOCUS" >&2; exit 3; } ;;
esac

case "$FILTER" in
    m2*) EVIDENCE=research/m2 ;;
    m3*) EVIDENCE=research/m3 ;;
    m4*) EVIDENCE=research/m4 ;;
    m5*) EVIDENCE=research/m5 ;;
    *) EVIDENCE=research/m1 ;;
esac
# A regression of older prefixes for a newer card keeps its evidence with that card.
EVIDENCE=${APPOS_EVIDENCE_DIR:-$EVIDENCE}
BASE="$EVIDENCE/$LABEL-$(date +%Y%m%d)"
mkdir -p "$BASE"
N=1
# mkdir arbitrates concurrent collectors; never overwrite a previous run.
until mkdir "$BASE/run$N" 2>/dev/null; do
    [[ -d "$BASE/run$N" ]] || { printf 'Cannot create run directory\n' >&2; exit 1; }
    N=$((N+1))
done
OUT="$BASE/run$N"
TOKEN="m1-$(bash tools/py.sh -c 'import secrets; print(secrets.token_hex(16))')"
{
    printf 'serial=%s\nlabel=%s\nrun_id=%s\ncase=%s\nimage_id=%s\n' "$SERIAL" "$LABEL" "$TOKEN" "$FILTER" "$IMAGE_ID"
    printf 'getenforce=%s\n' "$("${DEVICE[@]}" shell getenforce | tr -d '\r')"
    printf 'uname=%s\n' "$("${DEVICE[@]}" shell uname -a | tr -d '\r')"
    printf 'fingerprint=%s\n' "$("${DEVICE[@]}" shell getprop ro.build.fingerprint | tr -d '\r')"
    printf 'foreground_before=%s\n' "$FOCUS"
} >"$OUT/env.txt"
"${DEVICE[@]}" install -r "$APK" >"$OUT/install.txt" 2>&1
"${DEVICE[@]}" shell am force-stop "$PACKAGE"
# M9-06: refuse to stage into files/systems/<id>/ if migration is incomplete or legacy
# files/guest/ data has not been migrated yet (prevents M9-05 Migrate conflict).
if "${DEVICE[@]}" shell run-as "$PACKAGE" test -e files/systems/.migrating -o -L files/systems/.migrating 2>/dev/null; then
    printf 'device-run: migration in progress (files/systems/.migrating exists); open the App to finish or resolve it first\n' >&2
    exit 1
fi
if [[ "$IMAGE_ID" == aosp34-arm64-r04 ]]; then
    LEGACY_ENTRIES=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" ls -A files/guest 2>/dev/null | tr -d '\r' | grep -x -E 'store|store\.current|store\.current\.tmp|store-[0-9]+|rw' || true)
    if [[ -n "$LEGACY_ENTRIES" ]]; then
        printf 'device-run: unmigrated legacy files/guest/ exists (%s); launch the App once to migrate before running device-run.sh\n' "$(tr '\n' ' ' <<<"$LEGACY_ENTRIES")" >&2
        exit 1
    fi
fi
# Guest files live under files/systems/<id>/ (M9-06), where M0-09 proved it may map
# PROT_EXEC. They never enter the APK or the repository; install -r keeps them.
stage_guest() {
    local stage=/data/local/tmp/appos-guest-file target="files/$GUEST_ROOT/$2" have
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" mkdir -p "$(dirname -- "$target")"
    "${DEVICE[@]}" push "$1" "$stage" >/dev/null
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cp "$stage" "$target"
    "${DEVICE[@]}" shell rm -f "$stage"
    have=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" sha256sum "$target" | cut -d' ' -f1)
    [[ "$have" == "$3" ]] || { printf 'Guest file did not arrive intact: %s
' "$2" >&2; exit 1; }
}
# M6-15: the soak_m1_06 repro loops run the same PIE.
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m1_06* || m1_06 == "$STAGE_FILTER"* || "$STAGE_FILTER" == m2_13* || m2_13 == "$STAGE_FILTER"* || "$STAGE_FILTER" == soak_m1_06* ]]; then
    GUEST=research/image/guest/system
    [[ -f "$GUEST/SHA256SUMS" ]] || { printf 'No guest files: bash tools/extract-guest.sh
' >&2; exit 1; }
    while read -r SUM NAME _; do
        HAVE=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" sha256sum "files/$GUEST_ROOT/system/$NAME" 2>/dev/null | cut -d' ' -f1) || :
        [[ "$HAVE" == "$SUM" ]] || stage_guest "$GUEST/$NAME" "system/$NAME" "$SUM"
    done <"$GUEST/SHA256SUMS"
    for NAME in m1_06_pie m2_13_probe; do
        PIE=loader/out/app/guest/$NAME
        stage_guest "$PIE" "$NAME" "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PIE")"
    done
    # Exec checks the mode bits the way the kernel would. A push does not keep them.
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod -R 755 "files/$GUEST_ROOT/system"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 755 "files/$GUEST_ROOT/m1_06_pie" "files/$GUEST_ROOT/m2_13_probe"
fi
# m2_09 boots the image with @boot. The tree a guest can run from before mount_all is
# /metadata, files/systems/<id>/rw/metadata on the host (M3-12: /data is mount_all's).
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m2_09* || m2_09 == "$STAGE_FILTER"* ]]; then
    PROBE=loader/out/app/guest/m2_09_probe
    stage_guest "$PROBE" rw/metadata/appos/m2_09_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 755 "files/$GUEST_ROOT/rw/metadata/appos/m2_09_probe"
fi
# m2_12 boots the same way and runs its probe as three processes; m3_16 times its calls.
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m2_12* || m2_12 == "$STAGE_FILTER"* || "$STAGE_FILTER" == m3_16* || m3_16 == "$STAGE_FILTER"* ]]; then
    PROBE=loader/out/app/guest/m2_12_probe
    stage_guest "$PROBE" rw/metadata/appos/m2_12_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 755 "files/$GUEST_ROOT/rw/metadata/appos/m2_12_probe"
    # The boot cases' fresh_data clears rw/metadata; m3_16 restores the probe from here.
    stage_guest "$PROBE" probes/m2_12_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
fi
# m4_03 builds the same source as both a loader case and a dynamically linked guest probe.
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m4_03* || m4_03 == "$STAGE_FILTER"* ]]; then
    if [[ -z "${APPOS_CLANG:-}" ]]; then source tools/android-env.sh; fi
    STATS=$("$APPOS_LLVM/bin/llvm-nm" loader/out/aarch64/libapposloader.so | sed -n 's/^\([0-9a-f]*\) [bBdD] shim_stats$/0x\1/p')
    [[ -n "$STATS" ]] || { printf 'no shim_stats in libapposloader.so\n' >&2; exit 1; }
    PROBE=loader/out/app/guest/m4_03_probe
    "$APPOS_CLANG" --target=aarch64-linux-android34 -O2 -Wall -fPIE -pie -Wl,--dynamic-linker=/system/bin/bootstrap/linker64 \
        -DAPPOS_M4_03_PROBE -DAPPOS_SHIM_STATS="$STATS" loader/tests/cases/m4_03_bench.c -ldl -o "$PROBE"
    stage_guest "$PROBE" rw/metadata/appos/m4_03_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
    stage_guest "$PROBE" probes/m4_03_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 755 "files/$GUEST_ROOT/rw/metadata/appos/m4_03_probe" "files/$GUEST_ROOT/probes/m4_03_probe"
fi
# m3_06 boots its probe the same way; it copies it from probes/ into rw/metadata itself.
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m3_06* || m3_06 == "$STAGE_FILTER"* ]]; then
    PROBE=loader/out/app/guest/m3_06_probe
    stage_guest "$PROBE" probes/m3_06_probe "$(bash tools/py.sh -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PROBE")"
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" chmod 755 "files/$GUEST_ROOT/probes/m3_06_probe"
fi
# M5-09 / M9-06: the store is the one files/systems/<id>/store.current names (tools/device-guest.sh
# writes it). The App's own unpack check (UnpackCheck) needs the official zip: it is staged at
# files/m5_09/ (never files/image/, the App's), checked against the descriptor's sha256, and never
# leaves the device's App directory.
STORE_CURRENT=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" cat "files/$GUEST_ROOT/store.current" 2>/dev/null | tr -d '\r') || STORE_CURRENT=
printf 'store_current=%s\n' "${STORE_CURRENT:-none}" >>"$OUT/env.txt"
[[ -n "$STORE_CURRENT" ]] || printf 'note: no files/%s/store.current on the device; cases that need the store: bash tools/device-guest.sh %s %s\n' "$GUEST_ROOT" "$SERIAL" "$IMAGE_ID" >&2
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m5_09* || m5_09 == "$STAGE_FILTER"* ]]; then
    ZIP_MAIN=$(dirname -- "$(git rev-parse --path-format=absolute --git-common-dir)")
    ZIP="$ZIP_MAIN/research/image/arm64-v8a-34_r04.zip"
    [[ -f "$ZIP" ]] || { printf 'No official zip at %s\n' "$ZIP" >&2; exit 1; }
    ZIP_SUM=$(bash tools/py.sh -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["sha256"])' loader/app/res/raw/images.json)
    HAVE=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" sha256sum files/m5_09/arm64-v8a-34_r04.zip 2>/dev/null | cut -d' ' -f1) || :
    if [[ "$HAVE" != "$ZIP_SUM" ]]; then
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" mkdir -p files/m5_09
        "${DEVICE[@]}" push "$ZIP" /data/local/tmp/appos-m5_09.zip >/dev/null
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" cp /data/local/tmp/appos-m5_09.zip files/m5_09/arm64-v8a-34_r04.zip
        "${DEVICE[@]}" shell rm -f /data/local/tmp/appos-m5_09.zip
        HAVE=$("${DEVICE[@]}" exec-out run-as "$PACKAGE" sha256sum files/m5_09/arm64-v8a-34_r04.zip | cut -d' ' -f1)
        [[ "$HAVE" == "$ZIP_SUM" ]] || { printf 'The official zip did not arrive intact\n' >&2; exit 1; }
    fi
fi
# m3_07 saves the App's PixelCopy of the guests' display as files/gfx-frame.png.
WANTS_FRAME=0
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m3_07* || m3_07 == "$STAGE_FILTER"* ]]; then
    WANTS_FRAME=1
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/gfx-frame.png || :
fi
# M4-03: APPOS_M4_03_BASE=1 makes m4_03_bootstat measure with nothing rewritten (the "before").
if [[ -n "${APPOS_M4_03_BASE:-}" ]]; then
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" touch files/m4_03_base
else
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/m4_03_base || :
fi
# M4-04: APPOS_M4_04_DIAG=1 makes m4_04's boots stream the guest's logd (debugging switches).
if [[ -n "${APPOS_M4_04_DIAG:-}" ]]; then
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" touch files/m4_04_diag
else
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/m4_04_diag || :
fi
# M6-04 (docs/12 §4.0): APPOS_OUTBOUND_OPEN=1 opens the guest's outbound gate for this run
# (the debug App's test extra; a release build has none). The m6_04 cases reach the peer
# in files/m6_04_peer: APPOS_M6_04_PEER, else the LAN Docker engine's (loader/tests/x86/peer).
START_EXTRA=()
if [[ ${APPOS_OUTBOUND_OPEN:-} == 1 ]]; then
    START_EXTRA=(--ez outbound_open true)
    printf 'device-run: outbound gate OPEN for this run (test build only)\n' >&2
fi
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m6_04* || m6_04 == "$STAGE_FILTER"* || "$STAGE_FILTER" == m8_14* || m8_14 == "$STAGE_FILTER"* ]]; then
    PEER=${APPOS_M6_04_PEER:-192.168.31.145}
    [[ $PEER =~ ^[0-9a-fA-F.:]+$ ]] || { printf 'APPOS_M6_04_PEER: not an address: %s\n' "$PEER" >&2; exit 2; }
    "${DEVICE[@]}" shell "run-as $PACKAGE sh -c 'echo $PEER > files/m6_04_peer'"
fi
# M8-04: m8_04_memory waits at each sample point for the host's tools/mem-probe.sh (the App's
# processes' PSS and its own meminfo, which only the host can read); files/m8_04_sampler tells it
# this run has the sampler, files/m8_04_ack.<tag> that the sample is taken.
M8_04=0
"${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c 'rm -f files/m8_04_sampler files/m8_04_ack.*' 2>/dev/null || :
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m8_04* || m8_04 == "$STAGE_FILTER"* ]]; then
    M8_04=1
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" touch files/m8_04_sampler
fi
M8_04_DONE=" "
m8_04_samples() {
    local tag
    for tag in $(grep -o '"check":"m8_04_sample","case":"observed","result":"info","detail":{"what":"[a-z0-9_]*"' "$RESULTS.part" |
                 sed 's/.*"what":"//; s/"$//'); do
        [[ "$M8_04_DONE" == *" $tag "* ]] && continue
        M8_04_DONE="$M8_04_DONE$tag "
        bash tools/mem-probe.sh "$SERIAL" --tag "$tag" --out "$OUT/mem-$tag.json" --raw "$OUT" >>"$OUT/mem-probe.txt" 2>&1 ||
            printf 'mem-probe %s: exit %s\n' "$tag" "$?" >>"$OUT/mem-probe.txt"
        "${DEVICE[@]}" exec-out run-as "$PACKAGE" touch "files/m8_04_ack.$tag" || :
    done
}
# M9-06: high-entropy run-as token authorizes this debug harness run and binds both
# target image_id and case filter so unprivileged host apps cannot trigger test resets.
"${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c "printf '%s %s %s\n' $TOKEN $IMAGE_ID $FILTER > files/device_run_token && chmod 600 files/device_run_token"
trap '"${DEVICE[@]}" exec-out run-as "$PACKAGE" rm -f files/device_run_token 2>/dev/null || :' EXIT
# M10-08: force-stop any warm resident process before launching the test harness so static
# geometry (GEOMETRY / gfxW / gfxH) initializes at TEST_W x TEST_H instead of stale AVD size.
"${DEVICE[@]}" shell am force-stop "$PACKAGE"
sleep 1
LOG_SINCE=$("${DEVICE[@]}" shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
# M9-06: FLAG_ACTIVITY_NEW_TASK|FLAG_ACTIVITY_CLEAR_TASK (0x10008000) clears any stale
# resident-mode Recents task whose baseIntent would otherwise boot resident mode in onCreate.
"${DEVICE[@]}" shell am start -W -f 0x10008000 -n "$PACKAGE/.Main" --es run_id "$TOKEN" --es case "$FILTER" ${START_EXTRA[@]+"${START_EXTRA[@]}"} >"$OUT/start.txt" 2>&1

RESULTS="$OUT/results.jsonl"
DEADLINE=$((SECONDS+${APPOS_DEVICE_TIMEOUT:-300}))
DONE=0
NEXT_START=$((SECONDS+5))
while (( SECONDS < DEADLINE )); do
    # A missing file is normal until the App opens it. The run_id guards against
    # reading a stale file; the last line guards against a partial one.
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat files/results.jsonl >"$RESULTS.part" 2>/dev/null || :
    if head -n 1 "$RESULTS.part" | grep -q "$TOKEN"; then
        if [[ "$(tail -n 1 "$RESULTS.part")" == '{"check":"done"}' ]]; then DONE=1; break; fi
        [[ $M8_04 == 1 ]] && m8_04_samples
        # M4-04: a run still writing results is not hung. Each case ends within its
        # CASE_TIMEOUT (300 s at most), so a run gets that much past its last line.
        LINES=$(wc -l <"$RESULTS.part")
        if (( LINES > ${SEEN_LINES:-0} )); then
            SEEN_LINES=$LINES
            (( DEADLINE < SECONDS+330 )) && DEADLINE=$((SECONDS+330))
        fi
    elif (( SECONDS >= NEXT_START )); then
        # Android 17 kills and rebuilds the package after install -r, which can
        # swallow the intent. The App ignores a resend once this run has started.
        # A USB re-enumeration can drop the device for a moment (M4-01, Pixel 7): retry.
        "${DEVICE[@]}" shell am start -f 0x10008000 -n "$PACKAGE/.Main" --es run_id "$TOKEN" --es case "$FILTER" ${START_EXTRA[@]+"${START_EXTRA[@]}"} >>"$OUT/start.txt" 2>&1 || :
        NEXT_START=$((SECONDS+5))
    fi
    sleep 1
done
mv -f "$RESULTS.part" "$RESULTS" 2>/dev/null || : >"$RESULTS"
# Our own lines plus denials are the diagnostic; a full logcat is noise here.
"${DEVICE[@]}" logcat -d -b all -v threadtime -T "$LOG_SINCE" 2>/dev/null | tr -d '\r' |
    grep -E ' M1(-ERR)? *:| AppOSGfx *:| gfxstream *:|avc: +denied|com\.jacksonlin\.labs\.appos' >"$OUT/logcat.txt" || true
# M6-14: the kept logcat is the App's and its guest's only (tools/evidence-filter.sh); nothing
# below reads it.
APP_UID=$("${DEVICE[@]}" shell pm list packages -U "$PACKAGE" 2>/dev/null | tr -d '\r' |
    sed -n "s/^package:$PACKAGE uid:\([0-9][0-9]*\).*/\1/p" | head -n 1) || APP_UID=
printf 'app_uid=%s\n' "${APP_UID:-unknown}" >>"$OUT/env.txt"
source tools/evidence-filter.sh
evidence_filter "${APP_UID:-}" "$OUT" || { printf 'evidence filter failed: the logcat is not kept\n' >&2; rm -f -- "$OUT/logcat.txt"; }
if [[ $WANTS_FRAME == 1 ]]; then
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" cat files/gfx-frame.png >"$OUT/gfx-frame.png" 2>/dev/null || :
    [[ -s "$OUT/gfx-frame.png" ]] || rm -f "$OUT/gfx-frame.png"
    "${DEVICE[@]}" exec-out screencap -p >"$OUT/screen.png" 2>/dev/null || :
    [[ -s "$OUT/screen.png" ]] || rm -f "$OUT/screen.png"
fi
printf 'Collected %s\n' "$OUT"
[[ $DONE == 1 ]] || { printf 'Timed out before done; see %s\n' "$OUT" >&2; exit 1; }

# M4-02 path 3 (the App killed with its resident instance up) is the host's to check.
# Its rows join the run's before the final done, so a failure fails the run.
if [[ "$STAGE_FILTER" == all || "$STAGE_FILTER" == m4_02* || m4_02 == "$STAGE_FILTER"* ]]; then
    REAP="$OUT/reap-host.jsonl"
    if ! bash tools/device-reap-check.sh "$SERIAL" "$REAP" >"$OUT/reap-host.txt" 2>&1 || [[ ! -s "$REAP" ]]; then
        printf '{"check":"m4_02_reap_host","case":"result","result":"fail","detail":{"reason":"device-reap-check did not finish; see reap-host.txt"}}\n' >>"$REAP"
    fi
    { sed '$d' "$RESULTS"; cat "$REAP"; tail -n 1 "$RESULTS"; } >"$RESULTS.new" && mv -f "$RESULTS.new" "$RESULTS"
fi

# M8-04: one row per host sample: the probe ran and saw the App with its guest up (the guest's
# processes are the App uid's: more than a handful of them means it is running).
if [[ $M8_04 == 1 ]]; then
    "${DEVICE[@]}" exec-out run-as "$PACKAGE" sh -c 'rm -f files/m8_04_sampler files/m8_04_ack.*' 2>/dev/null || :
    MEMROWS="$OUT/mem-host.jsonl"
    : >"$MEMROWS"
    for TAG in $M8_04_DONE; do
        bash tools/py.sh -c '
import json, sys
tag, path = sys.argv[1:]
try:
    d = json.load(open(path, encoding="utf-8"))
    a = d["app"]
    ok = a["main_pid"] is not None and a["process_count"] > 20 and a["pss_total_kb"] > 0
    det = {"tag": tag, "process_count": a["process_count"], "pss_total_kb": a["pss_total_kb"],
           "main_pss_kb": a["main_pss_kb"], "main_dumpsys_total_pss_kb": a["main"]["dumpsys_summary"].get("TOTAL PSS"),
           "main_graphics_kb": a["main"]["dumpsys_summary"].get("Graphics")}
except Exception as e:
    ok, det = False, {"tag": tag, "reason": repr(e)}
print(json.dumps({"check": "m8_04_host_" + tag, "case": "result", "result": "pass" if ok else "fail", "detail": det}, separators=(",", ":")))
' "$TAG" "$OUT/mem-$TAG.json" >>"$MEMROWS"
    done
    [[ -s "$MEMROWS" ]] || printf '{"check":"m8_04_host","case":"result","result":"fail","detail":{"reason":"no sample row reached the host"}}\n' >>"$MEMROWS"
    { sed '$d' "$RESULTS"; cat "$MEMROWS"; tail -n 1 "$RESULTS"; } >"$RESULTS.new" && mv -f "$RESULTS.new" "$RESULTS"
fi

NATIVE_RESULTS=$RESULTS
if command -v cygpath >/dev/null 2>&1; then NATIVE_RESULTS=$(cygpath -m "$RESULTS"); fi
bash tools/py.sh - "$NATIVE_RESULTS" "$STAGE_FILTER" <<'PY'
import json, pathlib, sys
path, prefix = sys.argv[1:]
rows = [json.loads(line) for line in pathlib.Path(path).read_text(encoding='utf-8').splitlines()]
assert rows[-1] == {'check': 'done'}, 'missing final done'
for row in rows[:-1]:
    assert isinstance(row.get('check'), str) and isinstance(row.get('case'), str), row
    assert row.get('result') in ('pass', 'fail', 'info') and isinstance(row.get('detail'), dict), row
cases = [r for r in rows[:-1] if r['case'] == 'result' and (prefix == 'all' or r['check'].startswith(prefix))]
failed = [r['check'] + ':' + r['case'] for r in rows[:-1] if r['result'] == 'fail']
print(f"{len(cases)} cases matched {prefix!r}; failures: {failed or 'none'}")
sys.exit(1 if failed or not cases else 0)
PY
