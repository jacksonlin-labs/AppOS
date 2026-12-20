#!/usr/bin/env bash
set -euo pipefail
PY=
if command -v python3 >/dev/null 2>&1 && python3 -c pass >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1 && python -c pass >/dev/null 2>&1; then
    PY=python
elif command -v py >/dev/null 2>&1 && py -3 -c pass >/dev/null 2>&1; then
    PY=py
else
    printf 'appos: no working Python (tried python3, python, py -3)\n' >&2
    exit 1
fi
if [[ "$PY" == py ]]; then exec "$PY" -3 -I "$@"; fi
exec "$PY" -I "$@"
