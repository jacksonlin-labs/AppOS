#!/usr/bin/env bash
# M8-07: enforce AppOS's final name and package names across the worktree.
# Historical docs/, research/ and dev/ are excluded; this script's search patterns
# are also excluded from the content check.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"

EXCLUDES=(':(top,exclude)docs/**' ':(top,exclude)research/**' ':(top,exclude)dev/**')
# M8-11 (6d8139b7): evidence-audit.sh / evidence-filter.sh intentionally recognize
# pre-M8-07 dev.appos.m1 when inspecting historical evidence under research/.
LEGACY_PARSERS=(
    ':(top,exclude)tools/name-check.sh'
    ':(top,exclude)tools/evidence-audit.sh'
    ':(top,exclude)tools/evidence-filter.sh'
)
failed=0
if git grep -n -I --untracked -E 'dev[._/]appos[._/](m1|agent)|暂名|\(working name\)' \
    -- . "${EXCLUDES[@]}" "${LEGACY_PARSERS[@]}"; then
    printf 'name-check: obsolete names found above\n' >&2
    failed=1
else
    status=$?
    if [[ $status != 1 ]]; then
        printf 'name-check: git grep failed (exit %s)\n' "$status" >&2
        failed=1
    fi
fi

while IFS= read -r -d '' path; do
    # Plain mv leaves deleted paths in the index until the rename is staged.
    # Check files present in this worktree, including untracked replacements.
    [[ -e $path || -L $path ]] || continue
    case "$path" in
        *dev/appos/m1*|*dev/appos/agent*)
            printf 'name-check: obsolete source path: %s\n' "$path" >&2
            failed=1
            ;;
    esac
done < <(git ls-files -z --cached --others --exclude-standard -- . "${EXCLUDES[@]}")

if ! grep -qF 'package="com.jacksonlin.labs.appos"' loader/app/AndroidManifest.xml; then
    printf 'name-check: loader/app/AndroidManifest.xml: missing shell package\n' >&2
    failed=1
fi
if ! grep -qF 'package="com.jacksonlin.labs.appos.agent"' agent/AndroidManifest.xml; then
    printf 'name-check: agent/AndroidManifest.xml: missing agent package\n' >&2
    failed=1
fi
if [[ ! -f loader/app/src/com/jacksonlin/labs/appos/Main.java ]]; then
    printf 'name-check: loader/app/src/com/jacksonlin/labs/appos/Main.java: missing\n' >&2
    failed=1
fi

[[ $failed == 0 ]] || exit 1
printf 'name-check: OK\n'
exit 0
