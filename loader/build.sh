#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/tools/android-env.sh"
cd -- "$ROOT"
RELEASE=0
if [[ "${1:-}" == --release ]]; then RELEASE=1; shift; fi
case "${1:-all}" in
    aarch64|x86_64) ARCHES=("$1") ;;
    all) ARCHES=(aarch64 x86_64) ;;
    *) printf 'usage: bash loader/build.sh [aarch64|x86_64|all] [--release]\n' >&2; exit 2 ;;
esac
if [[ $# -gt 0 ]]; then shift; fi
if [[ "${1:-}" == --release && $RELEASE == 0 ]]; then RELEASE=1; shift; fi
[[ $# == 0 ]] || { printf 'loader build: unexpected arguments\n' >&2; exit 2; }
FLAVOR=(-DAPPOS_DEBUG)
SUFFIX=
if [[ $RELEASE == 1 ]]; then FLAVOR=(-DAPPOS_SYSCALL_STATS=0); SUFFIX=-release; fi
shopt -s nullglob
SOURCES=(loader/main.c loader/shim/*.c loader/elfload/*.c)
CASES=(loader/tests/cases/*.c)
COMMON=(--sysroot="$(appos_native_path "$APPOS_LLVM/sysroot")"
    -O2 -std=c11 -Wall -Wextra -Wno-unused-function -Wno-unused-command-line-argument
    -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables
    -fno-asynchronous-unwind-tables -fvisibility=hidden -nostdlib -nostartfiles
    -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Iloader)
for arch in "${ARCHES[@]}"; do
    out="loader/out/$arch$SUFFIX"
    mkdir -p "$out"
    arch_flags=(--target="$arch-linux-android34")
    if [[ "$arch" == aarch64 ]]; then
        arch_flags+=(-mno-outline-atomics)
        fixed_flags=(-static -fno-pie -no-pie)
    else
        # NDK lld can relax GOTPCRELX comparisons to truncated imm32 values
        # at this high VMA. Keep the full-width, statically resolved GOT slots.
        fixed_flags=(-fPIE -static -no-pie -Wl,--no-relax)
    fi
    "$APPOS_CLANG" "${COMMON[@]}" "${FLAVOR[@]}" "${arch_flags[@]}" "${fixed_flags[@]}" \
        -Wl,-T,loader/loader.ld "${SOURCES[@]}" -o "$out/libapposloader.so"
    if [[ $RELEASE == 0 ]]; then
    "$APPOS_CLANG" "${COMMON[@]}" "${FLAVOR[@]}" "${arch_flags[@]}" "${fixed_flags[@]}" -DAPPOS_TEST \
        -Wl,-T,loader/loader.ld "${SOURCES[@]}" loader/tests/runner.c "${CASES[@]}" \
        -o "$out/libapposloader-test.so"
    # The Binder scenarios run as a real guest; m2_10 and m2_11 find them beside the
    # loader. An APK extracts nothing but lib*.so, which is all the name is for.
    if [[ "$arch" == x86_64 ]]; then scen=binder-scen; else scen=libbinderscen.so; fi
    bash ukernel/binder/scen/build.sh "$arch" "$out/$scen"
    fi
    "$APPOS_CLANG" "${COMMON[@]}" "${FLAVOR[@]}" "${arch_flags[@]}" -fPIE -static-pie \
        -Wl,--no-dynamic-linker,-e,_start loader/execwrap.c -o "$out/libapposexec.so"

    bash tools/py.sh - "$(appos_native_path "$APPOS_READELF")" "$out" "$arch" "$RELEASE" <<'PY'
import pathlib, re, struct, subprocess, sys
readelf, directory, arch, release = sys.argv[1:]
names = ['libapposloader.so', 'libapposexec.so']
if release == '0': names.append('libapposloader-test.so')
for name in names:
    path = pathlib.Path(directory) / name
    header = subprocess.check_output([readelf, '-h', '-l', str(path)], text=True)
    wrapper = name == 'libapposexec.so'
    kind = 'DYN' if wrapper else 'EXEC'
    assert re.search(r'Type:\s+' + kind + r'\b', header), f'not {kind}: {path}'
    assert not re.search(r'^\s*INTERP\b', header, re.M), f'PT_INTERP: {path}'
    loads = [int(v, 16) for v in re.findall(r'^\s*LOAD\s+\S+\s+(0x[0-9a-fA-F]+)', header, re.M)]
    assert loads, f'no PT_LOAD: {path}'
    if not wrapper:
        assert min(loads) == 0x5a00000000, f'wrong base: {path}'
    b = path.read_bytes()
    assert b[:6] == b'\x7fELF\x02\x01', f'not ELF64 LE: {path}'
    assert struct.unpack_from('<H', b, 18)[0] == {'aarch64': 183, 'x86_64': 62}[arch], f'wrong machine: {path}'
    shoff = struct.unpack_from('<Q', b, 40)[0]
    shsize, shnum = struct.unpack_from('<HH', b, 58)
    for i in range(shnum):
        off = shoff + i * shsize
        section_type = struct.unpack_from('<I', b, off + 4)[0]
        size = struct.unpack_from('<Q', b, off + 32)[0]
        assert section_type not in (4, 9, 19) or size == 0, f'needs runtime relocation: {path}'
    print(f'ELF checked: {path} {kind}, lowest LOAD={min(loads):#x}, no INTERP/relocations')
PY
done
