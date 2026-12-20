#!/usr/bin/env bash
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
cd -- "$ROOT" || exit 1
output=$(MSYS_NO_PATHCONV=1 docker compose -f loader/tests/x86/compose.yaml run --build --rm -T suite \
    /appos/libapposexec.so /appos/libapposloader-test.so no_such_case_prefix 2>&1)
status=$?
printf '%s\n' "$output"
if [[ $status == 0 ]]; then
    printf 'negative: expected a nonzero exit for an unknown case prefix\n' >&2
    exit 1
fi
if [[ "$output" != *'"result":"fail"'* ]]; then
    printf 'negative: missing fail result; Docker failure alone does not prove loader exit propagation\n' >&2
    exit 1
fi
printf 'negative: unknown case prefix produced a fail result and exit %s; failure propagation passed\n' "$status"
exit 0
