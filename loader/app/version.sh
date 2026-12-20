#!/usr/bin/env bash
# M5-11 (docs/12 §7.5): the shell App's versionCode only goes up.
#   bash loader/app/version.sh            print "versionCode versionName" from loader/app/VERSION
#   bash loader/app/version.sh --check    also: greater than every release tag (x.y.z) HEAD
#                                         descends from, equal on that tag's own commit
# A tag's code is read from its loader/app/VERSION, or from its AndroidManifest.xml before
# this file existed. APPOS_VERSION_FILE replaces loader/app/VERSION (its selftest).
# Without tags (a shallow CI checkout) --check says so and passes: the tag is made by
# the user on a full clone, where it runs.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$ROOT"
FILE=${APPOS_VERSION_FILE:-loader/app/VERSION}
fail() { printf 'version: %s\n' "$*" >&2; exit 1; }
field() { sed -n "s/^$1=//p" "$2" | tr -d '\r'; }
[[ -f $FILE ]] || fail "no $FILE"
CODE=$(field versionCode "$FILE")
NAME=$(field versionName "$FILE")
[[ $CODE =~ ^[1-9][0-9]{0,8}$ ]] || fail "versionCode must be 1..999999999: '$CODE'"
[[ $NAME =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || fail "versionName is not x.y.z[-suffix]: '$NAME'"
if [[ ${1:-} != --check ]]; then
    [[ $# == 0 ]] || fail "usage: bash loader/app/version.sh [--check]"
    printf '%s %s\n' "$CODE" "$NAME"
    exit 0
fi
HEAD=$(git rev-parse HEAD)
seen=0
while IFS= read -r tag; do
    [[ -n $tag ]] || continue
    commit=$(git rev-parse "$tag^{commit}")
    git merge-base --is-ancestor "$commit" "$HEAD" || continue
    seen=$((seen + 1))
    old=$(git show "$commit:loader/app/VERSION" 2>/dev/null | sed -n 's/^versionCode=//p' | tr -d '\r' || true)
    if [[ -z $old ]]; then
        old=$(git show "$commit:loader/app/AndroidManifest.xml" 2>/dev/null \
            | sed -n 's/.*android:versionCode="\([0-9]*\)".*/\1/p' | head -n 1 || true)
    fi
    [[ $old =~ ^[0-9]+$ ]] || fail "release tag $tag has no versionCode"
    if [[ $commit == "$HEAD" ]]; then
        [[ $CODE == "$old" ]] || fail "HEAD is release $tag (versionCode $old) but $FILE says $CODE"
    elif (( CODE <= old )); then
        fail "versionCode $CODE is not greater than release $tag's $old: raise it in $FILE"
    fi
    printf 'version: release %s has versionCode %s\n' "$tag" "$old" >&2
done < <(git tag -l '[0-9]*.[0-9]*.[0-9]*')
(( seen > 0 )) || printf 'version: no release tag visible from HEAD (shallow clone?); nothing to compare\n' >&2
printf '%s %s\n' "$CODE" "$NAME"
