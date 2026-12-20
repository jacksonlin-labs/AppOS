#!/usr/bin/env bash
set -o igncr 2>/dev/null || true # Git Bash: tolerate CRLF here and in sourced scripts.
set -euo pipefail

APPOS_UKERNEL_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

appos_ukernel_env() {
    source "$APPOS_UKERNEL_ROOT/tools/android-env.sh"
    # py.sh is also checked out as CRLF on Windows. Pass igncr to its Bash.
    APPOS_UKERNEL_BASH_FLAGS=()
    if (set -o igncr) 2>/dev/null; then APPOS_UKERNEL_BASH_FLAGS=(-o igncr); fi
    export CARGO_TARGET_DIR
    CARGO_TARGET_DIR=$(appos_native_path "$APPOS_UKERNEL_ROOT/ukernel/target")
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$(appos_native_path "$APPOS_CLANG")
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=--target=aarch64-linux-android34'
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static'
    if ! command -v rust-lld >/dev/null 2>&1; then
        local sysroot candidate
        sysroot=$(appos_shell_path "$(rustc --print sysroot)")
        for candidate in "$sysroot"/lib/rustlib/*/bin; do
            if [[ -x "$candidate/rust-lld" || -x "$candidate/rust-lld.exe" ]]; then
                export PATH="$candidate:$PATH"
                break
            fi
        done
        command -v rust-lld >/dev/null 2>&1 || {
            printf 'ukernel build: rust-lld not found in Rust sysroot\n' >&2
            return 1
        }
    fi
}

appos_ukernel_python() {
    bash "${APPOS_UKERNEL_BASH_FLAGS[@]}" "$APPOS_UKERNEL_ROOT/tools/py.sh" "$@"
}

appos_ukernel_build() {
    local release=0 suffix=
    local -a features=()
    if [[ "${1:-}" == --release ]]; then release=1; shift; fi
    [[ $# -le 2 ]] || { printf 'usage: bash ukernel/build.sh <aarch64|x86_64|all> [--release]\n' >&2; return 2; }
    local arch target out
    local -a arches
    case "${1:-all}" in
        aarch64|x86_64) arches=("$1") ;;
        all) arches=(aarch64 x86_64) ;;
        *) printf 'usage: bash ukernel/build.sh [aarch64|x86_64|all]\n' >&2; return 2 ;;
    esac
    if [[ $# -gt 0 ]]; then shift; fi
    if [[ "${1:-}" == --release && $release == 0 ]]; then release=1; shift; fi
    [[ $# == 0 ]] || { printf 'ukernel build: unexpected arguments\n' >&2; return 2; }
    if [[ $release == 1 ]]; then features=(--no-default-features); suffix=-release; fi
    appos_ukernel_env
    cd -- "$APPOS_UKERNEL_ROOT"
    for arch in "${arches[@]}"; do
        case "$arch" in
            aarch64) target=aarch64-linux-android ;;
            x86_64) target=x86_64-unknown-linux-musl ;;
        esac
        cargo build --manifest-path ukernel/Cargo.toml --release -p appos-kernel --target "$target" "${features[@]}"
        cargo build --manifest-path ukernel/Cargo.toml --release -p appos-unpack --target "$target" "${features[@]}"
        out="ukernel/out/$arch$suffix/libapposkernel.so"
        mkdir -p "${out%/*}"
        cp "ukernel/target/$target/release/appos-kernel" "$out"
        cp "ukernel/target/$target/release/appos-unpack" "ukernel/out/$arch$suffix/libapposunpack.so"
        for out in "$out" "ukernel/out/$arch$suffix/libapposunpack.so"; do
            appos_ukernel_python - "$(appos_native_path "$APPOS_READELF")" "$out" "$arch" <<'PY'
import re
import subprocess
import sys

readelf, path, arch = sys.argv[1:]
header = subprocess.check_output([readelf, '-h', '-l', path], text=True)
machine = 'AArch64' if arch == 'aarch64' else 'Advanced Micro Devices X86-64'
assert re.search(r'Machine:\s+' + re.escape(machine) + r'\s*$', header, re.M), f'wrong machine: {path}'
if arch == 'aarch64':
    assert re.search(r'Type:\s+DYN\b', header), f'not DYN: {path}'
    assert re.search(r'^\s*INTERP\b', header, re.M), f'missing INTERP: {path}'
    assert re.search(r'\[Requesting program interpreter: /system/bin/linker64\]', header), f'wrong INTERP: {path}'
else:
    assert not re.search(r'^\s*INTERP\b', header, re.M), f'unexpected INTERP: {path}'
print(f'ELF checked: {path} {machine}, ' + ('DYN, /system/bin/linker64' if arch == 'aarch64' else 'no INTERP'))
PY
        done
    done
}

# Reuse exactly the same linker setup for test binaries, without building service.
if [[ "${APPOS_UKERNEL_ENV_ONLY:-0}" == 1 ]]; then
    appos_ukernel_env
else
    appos_ukernel_build "$@"
fi
