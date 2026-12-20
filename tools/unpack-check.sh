#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
case ${1:-all} in
    all|ramdisk|apex) ;;
    *) printf 'unpack-check: unknown section: %s\n' "$1" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { printf 'unpack-check: too many arguments\n' >&2; exit 2; }
COMMON=$(git rev-parse --path-format=absolute --git-common-dir)
MAIN=$(dirname -- "$COMMON")
IMAGE="$MAIN/research/image/sdk/arm64-v8a"
OUT="$MAIN/research/image/unpacked-check"
WORK="$MAIN/research/image/oracle"
PARTS="$WORK/partitions"
SEVEN="$WORK/sevenzip"
# M5-07: the build id, store format and index digests come from the descriptor the App ships.
DESCRIPTOR="$ROOT/loader/app/res/raw/images.json"
SECTION=${1:-all}
TAG=appos-unpack-oracle-m2-03
ORACLE_BUILT=
CONTAINER=
docker_remote() { MSYS_NO_PATHCONV=1 docker --context ubuntu-docker-tls "$@"; }
cleanup() { if [[ -n "$CONTAINER" ]]; then docker_remote rm -f "$CONTAINER" >/dev/null; fi; }
trap cleanup EXIT
fail() { printf 'unpack-check: %s\n' "$*" >&2; exit 1; }

extract_twice() {
    mkdir -p "$WORK" "$PARTS" "$SEVEN"
    cargo build --offline --release --manifest-path ukernel/Cargo.toml -p appos-unpack
    local binary="$ROOT/ukernel/target/release/appos-unpack"
    [[ -f "$binary.exe" ]] && binary="$binary.exe"
    "$binary" extract --descriptor "$DESCRIPTOR" --image "$IMAGE" --out "$OUT" --dump-partitions "$PARTS"
    cp -- "$OUT/index.jsonl" "$WORK/index.first.jsonl"
    cp -- "$OUT/ramdisk.jsonl" "$WORK/ramdisk.first.jsonl"
    cp -- "$OUT/apex.jsonl" "$WORK/apex.first.jsonl"
    cp -- "$OUT/kernel.jsonl" "$WORK/kernel.first.jsonl"
    cp -- "$OUT/layout.json" "$WORK/layout.first.json"
    "$binary" extract --descriptor "$DESCRIPTOR" --image "$IMAGE" --out "$OUT"
    cmp -- "$WORK/index.first.jsonl" "$OUT/index.jsonl"
    cmp -- "$WORK/ramdisk.first.jsonl" "$OUT/ramdisk.jsonl"
    cmp -- "$WORK/apex.first.jsonl" "$OUT/apex.jsonl"
    cmp -- "$WORK/kernel.first.jsonl" "$OUT/kernel.jsonl"
    cmp -- "$WORK/layout.first.json" "$OUT/layout.json"
    cmp -- "$ROOT/ukernel/unpack/golden/aosp34-layout.json" "$OUT/layout.json"
    printf 'INDEX + RAMDISK + APEX + KERNEL + LAYOUT IDEMPOTENT & GOLDEN OK\n'
    # extract already checked the four digests; say what they were checked against.
    bash tools/py.sh - "$DESCRIPTOR" "$OUT" <<'PY'
import hashlib, json, pathlib, sys
image = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))[0]
out = pathlib.Path(sys.argv[2])
head = json.dumps({'format': image['storeFormat'], 'build': image['buildId']}, separators=(',', ':'))
for name, want in image['indexes'].items():
    path = out / name
    assert path.read_text(encoding='utf-8').split('\n', 1)[0] == head, name
    with path.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == want, name
    print('DESCRIPTOR INDEX OK', name, want)
PY
}

# M5-09 (docs/12 §7.4): the App's path, from the official zip: install into a files/ of
# its own, the same four indexes as extract's, nothing left in image/tmp/, then a second
# install switches to store-2 and removes store-1.
check_install() {
    local zip="$MAIN/research/image/arm64-v8a-34_r04.zip" files="$WORK/install-files"
    local binary="$ROOT/ukernel/target/release/appos-unpack"
    [[ -f "$binary.exe" ]] && binary="$binary.exe"
    [[ -f "$zip" ]] || fail "missing official zip: $zip"
    rm -rf -- "$files"
    "$binary" install --descriptor "$DESCRIPTOR" --files "$files" --zip "$zip" >"$WORK/install.log"
    grep -qx 'done store-1' "$WORK/install.log" || fail 'install did not end with done store-1'
    [[ "$(cat "$files/guest/store.current")" == store-1 ]] || fail 'store.current is not store-1'
    for name in index ramdisk apex kernel; do
        cmp -- "$OUT/$name.jsonl" "$files/guest/store-1/$name.jsonl"
    done
    cmp -- "$OUT/layout.json" "$files/guest/store-1/layout.json"
    [[ ! -e "$files/image/tmp" ]] || fail 'image/tmp left after install'
    "$binary" install --descriptor "$DESCRIPTOR" --files "$files" --zip "$zip" >"$WORK/install2.log"
    grep -qx 'done store-2' "$WORK/install2.log" || fail 'second install did not end with done store-2'
    [[ ! -e "$files/guest/store-1" && -d "$files/guest/store-2" ]] || fail 'second install did not replace store-1'
    "$binary" clean --files "$files" | grep -qx 'current store-2' || fail 'clean does not report store-2'
    rm -rf -- "$files"
    printf 'INSTALL FROM ZIP OK (store-1 then store-2)\n'
}

check_blobs() {
    bash tools/py.sh tools/unpack-oracle/compare.py --self-test
    bash tools/py.sh tools/unpack-oracle/compare.py --check-store "$OUT"
}

# M6-01: kernel.jsonl and its blob against Python's own gzip of the image's kernel-ranchu.
check_kernel() {
    bash tools/py.sh tools/unpack-oracle/compare.py --check-kernel "$OUT" --kernel "$IMAGE/kernel-ranchu"
}

check_partitions() {
    local sevenzip= candidate
    for candidate in 7zz 7z "/c/Program Files/7-Zip/7z.exe"; do
        if command -v "$candidate" >/dev/null 2>&1; then sevenzip=$candidate; break; fi
    done
    [[ -n "$sevenzip" ]] || fail '7-Zip with GPT/LP handlers is required'
    "$sevenzip" e -y -bd "-o$SEVEN" "$IMAGE/system.img" 1.super.img >"$WORK/7zip-gpt.log"
    "$sevenzip" e -y -bd "-o$SEVEN" "$SEVEN/1.super.img" system.img system_ext.img product.img vendor.img system_dlkm.img >"$WORK/7zip-lp.log"
    bash tools/py.sh - "$PARTS" "$SEVEN" <<'PY'
import hashlib, pathlib, struct, sys
a, b = map(pathlib.Path, sys.argv[1:])
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()
for name in ('system', 'system_ext', 'product', 'vendor', 'system_dlkm'):
    x, y = a/(name+'.img'), b/(name+'.img')
    assert x.stat().st_size == y.stat().st_size and digest(x) == digest(y), name
    with x.open('rb') as f:
        f.seek(1024); header = f.read(58)
    assert (struct.unpack_from('<I', header)[0] == 0xe0f5e1e2 if name == 'system_dlkm' else struct.unpack_from('<H', header, 56)[0] == 0xef53), name
    print('PARTITION SHA256 OK', name, digest(x))
PY
}

build_oracle() {
    if [[ -z "$ORACLE_BUILT" ]]; then
        docker_remote build -t "$TAG" tools/unpack-oracle
        ORACLE_BUILT=1
    fi
}

corrupt_hash() {
    bash tools/py.sh - "$1" "$2" <<'PY'
import json, pathlib, sys
rows = pathlib.Path(sys.argv[1]).read_text(encoding='utf-8').splitlines()
for i, line in enumerate(rows[1:], 1):
    row = json.loads(line)
    if row['t'] == 'f':
        row['h'] = ('0' if row['h'][0] != '0' else '1') + row['h'][1:]
        rows[i] = json.dumps(row, separators=(',', ':'))
        break
else: raise AssertionError('no regular file to corrupt')
pathlib.Path(sys.argv[2]).write_text('\n'.join(rows)+'\n', encoding='utf-8')
PY
}

check_oracle() {
    build_oracle
    CONTAINER=$(docker_remote create "$TAG")
    docker_remote cp "$PARTS" "$CONTAINER:/input/partitions"
    docker_remote cp "$OUT/index.jsonl" "$CONTAINER:/input/index.jsonl"
    docker_remote cp "$OUT/apex.jsonl" "$CONTAINER:/input/apex.jsonl"
    docker_remote start -a "$CONTAINER" | tee "$WORK/compare.log"
    [[ $(docker_remote inspect -f '{{.State.ExitCode}}' "$CONTAINER") == 0 ]] || fail 'oracle failed'
    corrupt_hash "$OUT/index.jsonl" "$WORK/index.bad.jsonl"
    docker_remote cp "$WORK/index.bad.jsonl" "$CONTAINER:/input/index.jsonl"
    if docker_remote start -a "$CONTAINER" >"$WORK/compare-negative.log" 2>&1; then
        fail 'oracle accepted a deliberately corrupted file hash'
    fi
    [[ $(docker_remote inspect -f '{{.State.ExitCode}}' "$CONTAINER") != 0 ]] || fail 'negative oracle exit code was zero'
    bash tools/py.sh - "$WORK/compare-negative.log" <<'PY'
import pathlib, sys
assert ': h: index=' in pathlib.Path(sys.argv[1]).read_text(), 'negative run did not fail on the corrupted hash'
PY
    printf 'ORACLE NEGATIVE HASH OK\n'
    docker_remote rm "$CONTAINER" >/dev/null
    CONTAINER=
}

check_ramdisk() {
    bash tools/py.sh tools/unpack-oracle/compare.py --check-ramdisk "$OUT"
    build_oracle
    CONTAINER=$(docker_remote create "$TAG" --ramdisk /input/ramdisk.img --index /input/ramdisk.jsonl)
    docker_remote cp "$IMAGE/ramdisk.img" "$CONTAINER:/input/ramdisk.img"
    docker_remote cp "$OUT/ramdisk.jsonl" "$CONTAINER:/input/ramdisk.jsonl"
    docker_remote start -a "$CONTAINER" | tee "$WORK/ramdisk-compare.log"
    [[ $(docker_remote inspect -f '{{.State.ExitCode}}' "$CONTAINER") == 0 ]] || fail 'ramdisk oracle failed'
    corrupt_hash "$OUT/ramdisk.jsonl" "$WORK/ramdisk.bad.jsonl"
    docker_remote cp "$WORK/ramdisk.bad.jsonl" "$CONTAINER:/input/ramdisk.jsonl"
    if docker_remote start -a "$CONTAINER" >"$WORK/ramdisk-negative.log" 2>&1; then
        fail 'ramdisk oracle accepted a deliberately corrupted file hash'
    fi
    [[ $(docker_remote inspect -f '{{.State.ExitCode}}' "$CONTAINER") != 0 ]] || fail 'ramdisk negative oracle exit code was zero'
    bash tools/py.sh - "$WORK/ramdisk-negative.log" <<'PY'
import pathlib, sys
assert ': h: index=' in pathlib.Path(sys.argv[1]).read_text(), 'ramdisk negative did not fail on the corrupted hash'
PY
    printf 'RAMDISK ORACLE NEGATIVE HASH OK\n'
    docker_remote rm "$CONTAINER" >/dev/null
    CONTAINER=
}

check_apex() {
    bash tools/py.sh tools/unpack-oracle/compare.py --self-test
    bash tools/py.sh tools/unpack-oracle/compare.py --check-apex "$OUT"
    local field
    for field in activation payload_h; do
        bash tools/py.sh - "$OUT/apex.jsonl" "$WORK/apex.bad.jsonl" "$field" <<'PY'
import json, pathlib, sys
source, dest, field = sys.argv[1:]
rows = [json.loads(line) for line in pathlib.Path(source).read_text(encoding='utf-8').splitlines()]
row = rows[1]
row[field] = ('dm' if row[field] == 'loop' else 'loop') if field == 'activation' else ('0' if row[field][0] != '0' else '1') + row[field][1:]
pathlib.Path(dest).write_text(''.join(json.dumps(r, separators=(',', ':'))+'\n' for r in rows), encoding='utf-8')
PY
        if bash tools/py.sh tools/unpack-oracle/compare.py --check-apex "$OUT" --apex "$WORK/apex.bad.jsonl" >"$WORK/apex-negative-$field.log" 2>&1; then
            fail "APEX oracle accepted a deliberately corrupted $field"
        fi
        bash tools/py.sh - "$WORK/apex-negative-$field.log" "$field" <<'PY'
import pathlib, sys
assert ': '+sys.argv[2]+': index=' in pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'), 'APEX negative failed for the wrong reason'
PY
        printf 'APEX ORACLE NEGATIVE %s OK\n' "$field"
    done
}

START=$SECONDS
extract_twice
if [[ "$SECTION" == all || "$SECTION" == apex ]]; then
    check_apex
fi
if [[ "$SECTION" == all ]]; then
    check_kernel
    check_install
    check_blobs
    check_partitions
    check_oracle
fi
if [[ "$SECTION" == all || "$SECTION" == ramdisk ]]; then
    check_ramdisk
fi
printf 'UNPACK-CHECK OK (%s seconds)\n' "$((SECONDS-START))"
