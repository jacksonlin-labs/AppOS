#!/usr/bin/env bash
# Stage the content-addressed unpacked store through the App's run-as account.
# M9-06 (01-方案 D4, §3.2): the store is files/systems/<id>/store-<n>/, the one that
# files/systems/<id>/store.current names (default id: aosp34-arm64-r04; override via
# 2nd arg or APPOS_IMAGE_ID). An existing current store is topped up in place (never
# run while an instance is up); otherwise a new store-<n>. The pointer is written last,
# by rename, once every file has arrived and been checked. No files/guest/ is staged.
set -euo pipefail
[[ $# == 1 || $# == 2 ]] || { printf 'usage: bash tools/device-guest.sh <serial> [image-id]\n' >&2; exit 2; }
SERIAL=$1
IMAGE_ID=${2:-${APPOS_IMAGE_ID:-aosp34-arm64-r04}}
[[ "$SERIAL" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:-]*$ ]] || { printf 'device-guest: invalid serial\n' >&2; exit 2; }
[[ "$IMAGE_ID" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ && "$IMAGE_ID" != *..* ]] || { printf 'device-guest: invalid image-id: %s\n' "$IMAGE_ID" >&2; exit 2; }
ROOT_DIR="files/systems/$IMAGE_ID"
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
COMMON=$(git rev-parse --path-format=absolute --git-common-dir)
MAIN=$(dirname -- "$COMMON")
OUT=${APPOS_GUEST_STORE:-"$MAIN/research/image/unpacked-check"}
PACKAGE=com.jacksonlin.labs.appos
fail() { printf 'device-guest: %s\n' "$*" >&2; exit 1; }
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}/platform-tools/adb"
fi
adb_device() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
push_file() {
    local source=$1
    # MSYS conversion is disabled for device paths; convert the host source
    # explicitly so Windows adb can open /d/... and /tmp/... files.
    if command -v cygpath >/dev/null 2>&1; then source=$(cygpath -m "$source"); fi
    adb_device push "$source" "$STAGE" >/dev/null
}
adb_device get-state >/dev/null
# Android df -k reports available space in KiB. Reject unparseable output too.
AVAILABLE=$(adb_device shell df -k /data | tr -d '\r' | awk 'NR > 1 {n=$4} END {print n}')
[[ "$AVAILABLE" =~ ^[0-9]+$ ]] || fail 'cannot read /data available space'
(( AVAILABLE >= 3 * 1024 * 1024 )) || fail '/data needs at least 3 GiB available'
# M6-01 (store format 2): kernel.jsonl too; M9-03 (store format 3): layout.json too.
for name in index.jsonl ramdisk.jsonl apex.jsonl kernel.jsonl layout.json; do
    [[ -f "$OUT/$name" ]] || fail "missing $OUT/$name"
done
[[ -d "$OUT/blobs" ]] || fail "missing $OUT/blobs"
# M5-07 / M9-06: verify headers and layout.json match the selected entry in images.json.
bash tools/py.sh - "$ROOT/loader/app/res/raw/images.json" "$OUT" "$IMAGE_ID" <<'PY' || fail 'store headers or layout.json do not match loader/app/res/raw/images.json; re-run bash tools/unpack-check.sh'
import json, pathlib, sys
entries = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
out = pathlib.Path(sys.argv[2])
image_id = sys.argv[3]
image = next((e for e in entries if e['id'] == image_id), None)
if image is None:
    sys.exit(f'device-guest: unknown image id in images.json: {image_id}')
layout = json.loads((out / 'layout.json').read_text(encoding='utf-8'))
if layout.get('format') != 1 or layout.get('api') != image['api']:
    sys.exit('device-guest: layout.json format/api mismatch')
build_id = layout.get('buildId')
if not isinstance(build_id, str) or not build_id:
    sys.exit('device-guest: layout.json missing buildId')
if image.get('buildId') and build_id != image['buildId']:
    sys.exit(f"device-guest: layout.json buildId {build_id!r}, expected {image['buildId']!r}")
head = json.dumps({'format': image['storeFormat'], 'build': build_id}, separators=(',', ':'))
for name in ('index.jsonl', 'apex.jsonl', 'ramdisk.jsonl', 'kernel.jsonl'):
    with (out / name).open('rb') as f:
        got = f.readline(257).rstrip(b'\n').decode('utf-8', 'replace')
    if got != head:
        sys.exit(f'device-guest: {name} header {got!r}, expected {head}')
print('DEVICE-GUEST HEADERS + LAYOUT OK', image_id, head)
PY
# M9-06: refuse to stage into files/systems/<id>/ if a migration is in progress or unmigrated
# legacy files/guest/ data still exists for Android 14 (would cause M9-05 Migrate conflict).
if adb_device shell run-as "$PACKAGE" test -e files/systems/.migrating -o -L files/systems/.migrating 2>/dev/null; then
    fail 'migration in progress (files/systems/.migrating exists); open the App to finish or resolve it first'
fi
if [[ "$IMAGE_ID" == aosp34-arm64-r04 ]]; then
    LEGACY_ENTRIES=$(adb_device exec-out run-as "$PACKAGE" ls -A files/guest 2>/dev/null | tr -d '\r' | grep -x -E 'store|store\.current|store\.current\.tmp|store-[0-9]+|rw' || true)
    if [[ -n "$LEGACY_ENTRIES" ]]; then
        fail "unmigrated legacy files/guest/ exists ($(tr '\n' ' ' <<<"$LEGACY_ENTRIES")); launch the App once to migrate before running device-guest.sh"
    fi
fi
# Which store to fill under files/systems/<id>/: the current one or a new store-<n>.
CURRENT=$(adb_device exec-out run-as "$PACKAGE" cat "$ROOT_DIR/store.current" 2>/dev/null | tr -d '\r') || CURRENT=
if [[ "$CURRENT" =~ ^store-[1-9][0-9]{0,8}$ ]]; then
    NAME=$CURRENT
else
    N=$(adb_device exec-out run-as "$PACKAGE" ls "$ROOT_DIR" 2>/dev/null | tr -d '\r' | sed -n 's/^store-\([1-9][0-9]\{0,8\}\)$/\1/p' | sort -n | tail -n 1)
    NAME=store-$(( ${N:-0} + 1 ))
fi
TARGET="$ROOT_DIR/$NAME"
printf 'device-guest: staging %s\n' "$TARGET"
TEMP=$(mktemp -d)
STAGE="/data/local/tmp/appos-device-guest-$(date +%s)-$$"
cleanup() {
    adb_device shell rm -f "$STAGE" >/dev/null 2>&1 || :
    rm -f -- "$TEMP"/*
    rmdir -- "$TEMP"
}
trap cleanup EXIT
adb_device exec-out run-as "$PACKAGE" mkdir -p "$TARGET/blobs"
adb_device exec-out run-as "$PACKAGE" find "$TARGET/blobs" -type f | tr -d '\r' >"$TEMP/existing"
bash tools/py.sh - "$OUT" "$TEMP" "$TARGET" <<'PY'
import hashlib, pathlib, random, re, sys
out, temp = map(pathlib.Path, sys.argv[1:3])
target = sys.argv[3]
blobs = []
for prefix in sorted((out / 'blobs').iterdir()):
    if prefix.is_symlink() or not prefix.is_dir() or not re.fullmatch('[0-9a-f]{2}', prefix.name):
        raise ValueError('invalid blob prefix: ' + str(prefix))
    for p in sorted(prefix.iterdir()):
        if p.is_symlink() or not p.is_file() or not re.fullmatch('[0-9a-f]{64}', p.name) or not p.name.startswith(prefix.name):
            raise ValueError('invalid blob path: ' + str(p))
        blobs.append(p.relative_to(out).as_posix())
existing = set()
for line in (temp / 'existing').read_text().splitlines():
    match = re.fullmatch(re.escape(target) + r'/blobs/([0-9a-f]{2})/([0-9a-f]{64})', line)
    if not match or not match[2].startswith(match[1]):
        raise ValueError('invalid device blob path: ' + line)
    existing.add(line[len(target)+1:])
if not existing <= set(blobs):
    raise ValueError('device store contains blobs absent from the source store')
if len(blobs) < 20:
    raise ValueError('need at least 20 blobs for verification')
batch, size, number = [], 0, 0
def flush():
    global batch, size, number
    if batch:
        (temp / f'batch-{number:05}.list').write_bytes(('\n'.join(batch)+'\n').encode('ascii'))
        number += 1
        batch, size = [], 0
for name in blobs:
    if name in existing:
        continue
    n = (out / name).stat().st_size
    if batch and (size + n > 128 * 1024 * 1024 or len(batch) >= 128):
        flush()
    batch.append(name)
    size += n
flush()
sample = random.Random(0).sample(blobs, 20)
for name in sample:
    with (out / name).open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != pathlib.PurePosixPath(name).name:
            raise ValueError('local blob digest mismatch: ' + name)
(temp / 'sample').write_bytes(('\n'.join(sample)+'\n').encode('ascii'))
(temp / 'count').write_bytes((str(len(blobs))+'\n').encode('ascii'))
print(f'DEVICE-GUEST PLAN {len(blobs)} blobs, {len(blobs)-len(existing)} missing, {number} batches')
PY
for list in "$TEMP"/batch-*.list; do
    [[ -f "$list" ]] || continue
    # macOS bsdtar would add an AppleDouble ._<blob> for any blob carrying an xattr
    # (M6-01: the config blob did), one file more than the store has.
    COPYFILE_DISABLE=1 tar -C "$OUT" -cf "$TEMP/batch.tar" -T "$list"
    push_file "$TEMP/batch.tar"
    adb_device exec-out run-as "$PACKAGE" tar -xf "$STAGE" -C "$TARGET"
    adb_device shell rm -f "$STAGE"
    rm -f -- "$TEMP/batch.tar"
done
# Publish the metadata files (four indexes + layout.json) after all missing blobs have arrived.
for name in index.jsonl ramdisk.jsonl apex.jsonl kernel.jsonl layout.json; do
    push_file "$OUT/$name"
    adb_device exec-out run-as "$PACKAGE" cp "$STAGE" "$TARGET/$name"
    adb_device shell rm -f "$STAGE"
    EXPECT=$(sha256sum "$OUT/$name" | cut -d' ' -f1)
    HAVE=$(adb_device exec-out run-as "$PACKAGE" sha256sum "$TARGET/$name" | tr -d '\r' | cut -d' ' -f1)
    [[ "$HAVE" == "$EXPECT" ]] || fail "metadata digest mismatch: $name"
done
while IFS= read -r name; do
    HAVE=$(adb_device exec-out run-as "$PACKAGE" sha256sum "$TARGET/$name" | tr -d '\r' | cut -d' ' -f1)
    [[ "$HAVE" == "${name##*/}" ]] || fail "blob digest mismatch: $name"
done <"$TEMP/sample"
COUNT=$(cat "$TEMP/count")
HAVE=$(adb_device exec-out run-as "$PACKAGE" find "$TARGET/blobs" -type f | tr -d '\r' | wc -l | tr -d '[:space:]')
[[ "$HAVE" == "$COUNT" ]] || fail "blob count mismatch: expected $COUNT, got $HAVE"
# The switch: the pointer by rename (ukernel/unpack/src/layout.rs).
adb_device exec-out run-as "$PACKAGE" sh -c "printf '%s\n' $NAME > $ROOT_DIR/store.current.tmp && chmod 600 $ROOT_DIR/store.current.tmp && mv -f $ROOT_DIR/store.current.tmp $ROOT_DIR/store.current"
POINTED=$(adb_device exec-out run-as "$PACKAGE" cat "$ROOT_DIR/store.current" | tr -d '\r')
[[ "$POINTED" == "$NAME" ]] || fail "store.current reads '$POINTED', expected $NAME"
adb_device shell run-as "$PACKAGE" test -f "$ROOT_DIR/$POINTED/index.jsonl" -a -f "$ROOT_DIR/$POINTED/layout.json" || fail "store.current does not reach a complete format 3 store"
printf 'DEVICE-GUEST POINTER %s (%s)\n' "$NAME" "$ROOT_DIR"
printf 'DEVICE-GUEST OK %s\n' "$COUNT"
