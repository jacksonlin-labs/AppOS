#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ $# == 1 ]] || { printf 'usage: bash tools/x86-test.sh <case-prefix|all>\n' >&2; exit 2; }
cd -- "$ROOT"
IMAGE_ID=${APPOS_IMAGE_ID:-aosp34-arm64-r04}
[[ "$IMAGE_ID" =~ ^[a-z0-9][a-z0-9.-]{0,63}$ && "$IMAGE_ID" != *..* ]] || {
    printf 'x86-test: invalid APPOS_IMAGE_ID: %s\n' "$IMAGE_ID" >&2; exit 2;
}
bash tools/py.sh -c 'import json,sys; ids={e["id"] for e in json.load(open(sys.argv[1],encoding="utf-8"))}; sys.exit(0 if sys.argv[2] in ids else f"x86-test: unknown APPOS_IMAGE_ID in images.json: {sys.argv[2]}")' \
    loader/app/res/raw/images.json "$IMAGE_ID" || exit 2
if [[ "$IMAGE_ID" != aosp34-arm64-r04 ]]; then
    STAGE_FILTER=$(sed -E 's/^loop[0-9]+_(.)/\1/' <<<"$1")
    bash tools/py.sh - "$STAGE_FILTER" "$IMAGE_ID" <<'PY' || exit 2
import pathlib, re, sys
prefix, image_id = sys.argv[1], sys.argv[2]
pinned = []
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
    sys.exit(f'x86-test: APPOS_IMAGE_ID={image_id} rejected for Android 14-pinned case(s): {sample} (use aosp34-arm64-r04)')
PY
fi
bash loader/build.sh x86_64
bash ukernel/build.sh x86_64
# The loader finds the service beside itself, as in nativeLibraryDir.
cp -f ukernel/out/x86_64/libapposkernel.so loader/out/x86_64/libapposkernel.so
# M5-09: the unpacker too, as in nativeLibraryDir (m5_09_store runs it from there).
cp -f ukernel/out/x86_64/libapposunpack.so loader/out/x86_64/libapposunpack.so
bash loader/build.sh x86_64 --release
bash ukernel/build.sh x86_64 --release
mkdir -p loader/out/x86_64/release
cp -f loader/out/x86_64-release/libapposloader.so loader/out/x86_64-release/libapposexec.so \
    ukernel/out/x86_64-release/libapposkernel.so loader/out/x86_64/release/
# The service reads the store under systems/<id>/store.current via APPOS_GUEST_DIR
# (cwd is / in the container; M9-06): systems/<id>/store-1. No /guest is created.
rm -rf loader/out/x86_64/guest loader/out/x86_64/systems
mkdir -p "loader/out/x86_64/systems/$IMAGE_ID"
bash tools/py.sh loader/tests/x86/fixture.py "loader/out/x86_64/systems/$IMAGE_ID/store-1" "$IMAGE_ID"
printf 'store-1\n' > "loader/out/x86_64/systems/$IMAGE_ID/store.current"
exec env MSYS_NO_PATHCONV=1 APPOS_IMAGE_ID="$IMAGE_ID" docker compose -f loader/tests/x86/compose.yaml \
    run --build --rm -T -e "APPOS_GUEST_DIR=systems/$IMAGE_ID" suite \
    /appos/libapposexec.so /appos/libapposloader-test.so "$1"
