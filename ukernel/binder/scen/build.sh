#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
cd -- "$ROOT"
[[ $# == 2 && ( $1 == x86_64 || $1 == aarch64 ) ]] || { echo 'usage: build.sh <x86_64|aarch64> <out-path>' >&2; exit 2; }
source tools/android-env.sh
mkdir -p -- "$(dirname -- "$2")"
flags=()
[[ $1 != aarch64 ]] || flags+=(-mno-outline-atomics)
"$(appos_native_path "$APPOS_CLANG")" --target="$1-linux-android34" \
    --sysroot="$(appos_native_path "$APPOS_LLVM/sysroot")" \
    -O2 -static -no-pie -fno-pie -nostdlib -ffreestanding -fno-builtin -fno-stack-protector \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -Wl,--build-id=none \
    -Wall -Wextra -Wno-unused-command-line-argument "${flags[@]}" \
    ukernel/binder/scen/{sc,bd,scen}.c -o "$(appos_native_path "$2")"
