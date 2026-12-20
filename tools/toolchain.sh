#!/usr/bin/env bash
set -o igncr 2>/dev/null || true # Git Bash: tolerate a CRLF checkout.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ $# == 1 && ( $1 == --check || $1 == --summary ) ]] || {
    printf 'usage: bash tools/toolchain.sh <--check|--summary>\n' >&2
    exit 2
}
# android-env invokes this script in turn; discovery here must not recurse.
APPOS_TOOLCHAIN_CHECKING=1 source "$ROOT/tools/android-env.sh"

KEYS=(rust ndk build-tools gfxstream)
ACTUAL=()
ACTUAL[0]=$(rustc -V | awk '{print $2}') || ACTUAL[0]='<unavailable>'
ACTUAL[1]=$(awk -F= '
    /^[[:space:]]*Pkg\.Revision[[:space:]]*=/ {
        value=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", value); print value; found=1; exit
    }
    END { if (!found) exit 1 }
' "${APPOS_LLVM%/toolchains/*}/source.properties") || ACTUAL[1]='<unavailable>'
ACTUAL[2]=${APPOS_BUILD_TOOLS##*/}
if [[ -e "$ROOT/gfx/.deps/gfxstream/.git" ]]; then
    ACTUAL[3]=$(git -C "$ROOT/gfx/.deps/gfxstream" rev-parse HEAD) || ACTUAL[3]='<unavailable>'
else
    ACTUAL[3]=$(tr -d '\r\n' < "$ROOT/gfx/PIN") || ACTUAL[3]='<unavailable>'
fi

if [[ $1 == --summary ]]; then
    status=0
    for i in 0 1 2 3; do
        printf '%s=%s\n' "${KEYS[$i]}" "${ACTUAL[$i]}"
        [[ -n "${ACTUAL[$i]}" && ${ACTUAL[$i]} != '<unavailable>' ]] || status=1
    done
    exit "$status"
fi

LOCK=${APPOS_TOOLCHAIN_LOCK:-"$ROOT/tools/toolchain.lock"}
[[ -r "$LOCK" ]] || { printf 'toolchain: cannot read %s\n' "$LOCK" >&2; exit 1; }
# Treat the lock as data, never as shell code. Reject missing or duplicate keys.
EXPECTED=('' '' '' '')
SEEN=' '
while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%%#*}
    line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$line" ]] || continue
    key=${line%%=*}
    value=${line#*=}
    if [[ "$line" != *=* || -z "$value" || "$SEEN" == *" $key "* ]]; then
        printf 'toolchain: invalid or duplicate entry in %s: %s\n' "$LOCK" "$line" >&2
        exit 1
    fi
    case "$key" in
        rust) i=0 ;;
        ndk) i=1 ;;
        build-tools) i=2 ;;
        gfxstream) i=3 ;;
        *) printf 'toolchain: unknown key in %s: %s\n' "$LOCK" "$key" >&2; exit 1 ;;
    esac
    EXPECTED[$i]=$value
    SEEN="$SEEN$key "
done < "$LOCK"

status=0
for i in 0 1 2 3; do
    if [[ -z "${EXPECTED[$i]}" ]]; then
        printf 'toolchain: missing key in %s: %s\n' "$LOCK" "${KEYS[$i]}" >&2
        status=1
    elif [[ "${EXPECTED[$i]}" != "${ACTUAL[$i]}" || ${ACTUAL[$i]} == '<unavailable>' ]]; then
        printf 'toolchain: %s mismatch: expected=%s actual=%s\n' \
            "${KEYS[$i]}" "${EXPECTED[$i]}" "${ACTUAL[$i]}" >&2
        status=1
    fi
done
exit "$status"
