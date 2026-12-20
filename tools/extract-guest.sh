#!/usr/bin/env bash
# Unpack the guest files M1 needs from the emulator image: GPT -> super (LP) ->
# system ext4. Bytes come out unchanged. Output stays under research/image/
# (gitignored): guest files never enter the repository.
#
#   bash tools/extract-guest.sh [image-dir] [out-dir]
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
IMAGE=${1:-research/image/sdk/arm64-v8a}
OUT=${2:-research/image/guest}
fail() { printf 'extract-guest: %s\n' "$*" >&2; exit 1; }
BUILD_ID=$(bash tools/py.sh - "$ROOT/loader/app/res/raw/images.json" <<'PY'
import json, re, sys
try:
    with open(sys.argv[1], encoding='utf-8') as source:
        build_id = json.load(source)[0]['buildId']
except (OSError, ValueError, IndexError, KeyError, TypeError) as error:
    sys.exit(f'extract-guest: cannot read descriptor buildId: {error}')
if not isinstance(build_id, str) or not re.fullmatch(r'[A-Za-z0-9._-]+', build_id):
    sys.exit('extract-guest: descriptor buildId is empty or invalid')
print(build_id)
PY
)

SEVENZIP=
for candidate in 7zz 7z "/c/Program Files/7-Zip/7z.exe"; do
    if command -v "$candidate" >/dev/null 2>&1; then SEVENZIP=$candidate; break; fi
done
[[ -n "$SEVENZIP" ]] || fail 'needs 7-Zip with the GPT, LP and Ext handlers (7zz or 7z)'
[[ -f "$IMAGE/system.img" ]] || fail "missing $IMAGE/system.img"
# source.properties cannot tell r02 from r04; only the build id can.
# The expected id comes from the image descriptor shipped with the App.
tr -d '\r' < "$IMAGE/build.prop" | grep -qxF "ro.build.id=$BUILD_ID" || fail "$IMAGE is not build $BUILD_ID"

WORK="$OUT.tmp"
rm -rf -- "$WORK"
mkdir -p "$WORK"
trap 'rm -rf -- "$WORK"' EXIT
"$SEVENZIP" e -y -bd "-o$WORK" "$IMAGE/system.img" '1.super.img' >/dev/null
"$SEVENZIP" e -y -bd "-o$WORK" "$WORK/1.super.img" 'system.img' >/dev/null
rm -f -- "$WORK/1.super.img"
[[ -f "$WORK/system.img" ]] || fail 'super.img has no system partition'
# Only real files: the rest of /system is symlinks 7-Zip cannot make on Windows.
"$SEVENZIP" x -y -bd "-o$WORK/rootfs" "$WORK/system.img" \
    'system/bin/bootstrap/linker64' \
    'system/lib64/bootstrap/libc.so' 'system/lib64/bootstrap/libdl.so' \
    'system/lib64/bootstrap/libdl_android.so' 'system/lib64/bootstrap/libm.so' >/dev/null
rm -f -- "$WORK/system.img"

# Sizes and linker64 layout: research/notes/image-static.md 2.2 and 2.3.
bash tools/py.sh - "$WORK/rootfs/system" <<'PY'
import hashlib, pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
want = {'bin/bootstrap/linker64': 2053288, 'lib64/bootstrap/libc.so': 1168752,
        'lib64/bootstrap/libdl.so': 136608, 'lib64/bootstrap/libdl_android.so': 132800,
        'lib64/bootstrap/libm.so': 331656}
lines = []
for name, size in want.items():
    data = (root/name).read_bytes()
    assert len(data) == size, f'{name}: {len(data)} B, expected {size}'
    assert data[:6] == b'\x7fELF\x02\x01', f'{name}: not ELF64 LE'
    lines.append(f'{hashlib.sha256(data).hexdigest()}  {name}  {size}\n')
linker = (root/'bin/bootstrap/linker64').read_bytes()
e_type, e_machine = struct.unpack_from('<HH', linker, 16)
e_entry, e_phoff = struct.unpack_from('<QQ', linker, 24)
e_phentsize, e_phnum = struct.unpack_from('<HH', linker, 54)
assert (e_type, e_machine, e_entry) == (3, 183, 0x6e120), 'linker64 is not the surveyed ET_DYN'
kinds = [struct.unpack_from('<I', linker, e_phoff + i*e_phentsize)[0] for i in range(e_phnum)]
assert 3 not in kinds, 'linker64 must have no PT_INTERP'
(root/'SHA256SUMS').write_text(''.join(lines))
print(''.join(lines), end='')
PY
rm -rf -- "$OUT"
mkdir -p "$(dirname -- "$OUT")"
mv -- "$WORK/rootfs" "$OUT"
printf 'extract-guest: %s/system ready (build %s)\n' "$OUT" "$BUILD_ID"
