#!/usr/bin/env bash
set -euo pipefail
if [[ $# == 0 ]]; then
    printf 'usage: bash loader/app/test.sh <group>\n' >&2
    exit 2
fi
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$ROOT"
bash loader/app/jvmtest.sh "$1"
