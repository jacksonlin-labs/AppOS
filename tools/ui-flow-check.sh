#!/usr/bin/env bash
# M10-02: the real App's page flow on a device (DESIGN.md's native 定样 item 3). The page
# tests use no Activity and the design shots start each page directly, so neither crosses
# from one page to another; this walks the installed App the way a user does:
#   launch from the icon → home screen (one in the task) → its settings button → settings →
#   back → the same home screen → scroll to the older versions → open them → close them →
#   a system card's ⋮ (if there is one: a note, no page) → back out of the App → the icon again.
# It installs nothing and keeps the App's data; the setup wizard, if it shows, is walked.
# Usage: tools/ui-flow-check.sh <serial> [evidence dir]   (default research/m10/m10-02/flow)
# Exit: 0 passed, 1 a step failed (the reason and ui dumps in the evidence dir), 2 usage,
#       3 no device.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $# == 1 || $# == 2 ]] || { sed -n '2,12p' "$0" >&2; exit 2; }
SERIAL=$1
OUT=${2:-research/m10/m10-02/flow}
PACKAGE=com.jacksonlin.labs.appos
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi
DEVICE=("$ADB" -s "$SERIAL")
export MSYS_NO_PATHCONV=1
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
"${DEVICE[@]}" get-state >/dev/null 2>&1 || { printf 'ui-flow-check: device %s unavailable\n' "$SERIAL" >&2; exit 3; }
"${DEVICE[@]}" shell pm path "$PACKAGE" >/dev/null 2>&1 ||
    { printf 'ui-flow-check: %s is not installed (bash loader/app/build.sh, then adb install)\n' "$PACKAGE" >&2; exit 3; }
mkdir -p "$OUT"
rm -f -- "$OUT"/*.xml "$OUT"/steps.txt "$OUT"/result.txt
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT

# ui.py <dump> <query> [arg]: what the dump holds.
#   find <id>     the first enabled node with that resource-id, as "x y" (its centre)
#   count <id>    how many nodes have that resource-id
#   match <re>    whether some node's text matches the regular expression (exit 0 / 1)
cat >"$TMP/ui.py" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except Exception:
    sys.exit(1)
query, arg = sys.argv[2], sys.argv[3]
nodes = list(root.iter("node"))
if query == "find":
    for node in nodes:
        if node.get("resource-id") == arg and node.get("enabled") == "true":
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                print((x1 + x2) // 2, (y1 + y2) // 2)
                sys.exit(0)
    sys.exit(1)
if query == "count":
    print(sum(1 for node in nodes if node.get("resource-id") == arg))
    sys.exit(0)
if query == "match":
    sys.exit(0 if any(re.search(arg, node.get("text") or "") for node in nodes) else 1)
sys.exit(2)
PY
ui() { bash tools/py.sh "$(native_path "$TMP/ui.py")" "$(native_path "$TMP/ui.xml")" "$@" 2>/dev/null; }
step() { printf '%s %s\n' "$(date +%T)" "$*" >>"$OUT/steps.txt"; }
fail() {
    step "FAIL: $*"
    [[ -f "$TMP/ui.xml" ]] && cp "$TMP/ui.xml" "$OUT/fail.xml"
    printf 'FAIL %s\n' "$*" | tee "$OUT/result.txt" >&2
    exit 1
}
dump() {
    rm -f -- "$TMP/ui.xml"
    "${DEVICE[@]}" shell rm -f /data/local/tmp/appos-ui-flow.xml
    "${DEVICE[@]}" shell uiautomator dump /data/local/tmp/appos-ui-flow.xml >/dev/null 2>&1 || return 1
    "${DEVICE[@]}" exec-out cat /data/local/tmp/appos-ui-flow.xml >"$TMP/ui.xml" 2>/dev/null || return 1
    [[ -s "$TMP/ui.xml" ]]
}
top() {
    "${DEVICE[@]}" shell dumpsys activity activities | tr -d '\r' |
        sed -n 's/.*topResumedActivity=ActivityRecord{[^ ]* [^ ]* \([^ ]*\) .*/\1/p' | head -n 1
}
tap_id() {
    local at
    at=$(ui find "$PACKAGE:id/$1") || return 1
    read -r X Y <<<"$at"
    "${DEVICE[@]}" shell input tap "$X" "$Y"
    step "tap $1 at $X $Y"
}
back() { "${DEVICE[@]}" shell input keyevent KEYCODE_BACK; step back; }
# wait_for <id> <secs>: until the dump holds that id.
wait_for() {
    local until=$((SECONDS + $2))
    while (( SECONDS < until )); do
        if dump && ui find "$PACKAGE:id/$1" >/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}
# wait_top <component suffix> <secs>: until that Activity is the top resumed one.
wait_top() {
    local until=$((SECONDS + $2)) now
    while (( SECONDS < until )); do
        now=$(top)
        [[ $now == "$PACKAGE/$1" ]] && return 0
        sleep 1
    done
    step "top is ${now:-nothing}, not $1"
    return 1
}
# How many home screens the App's task holds (a route that opened a second one stacks them).
homes() {
    "${DEVICE[@]}" shell dumpsys activity activities | tr -d '\r' |
        grep -E 'Hist +#[0-9]+:' | grep -c "$PACKAGE/.HomeActivity" || :
}
# launch [fresh]: the icon's intent; fresh: in a new task, as after the App was swiped out of
# the recents (a task left over, e.g. a debug design page, would otherwise come back first).
launch() {
    local flags=()
    [[ ${1:-} == fresh ]] && flags=(-f 0x10008000)
    "${DEVICE[@]}" shell am start -W "${flags[@]}" -a android.intent.action.MAIN \
        -c android.intent.category.LAUNCHER -n "$PACKAGE/.Main" >/dev/null
    step "launch from the icon${1:+ ($1)}"
}
# The home screen, walking the setup wizard if it shows (welcome, then the check's 继续).
reach_home() {
    local until=$((SECONDS + 180))
    while (( SECONDS < until )); do
        if dump; then
            ui find "$PACKAGE:id/home_topbar" >/dev/null && return 0
            tap_id wizard_welcome_start || tap_id wizard_continue || :
        fi
        sleep 2
    done
    return 1
}
scroll_down() {
    local size W H
    size=$("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    read -r W H <<<"$size"
    "${DEVICE[@]}" shell input swipe "$((W / 2))" "$((H / 3))" "$((W / 2))" "$((H * 2 / 3))" 300
    step 'swipe down'
    sleep 1
}
scroll_up() {
    local size W H
    size=$("${DEVICE[@]}" shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    read -r W H <<<"$size"
    "${DEVICE[@]}" shell input swipe "$((W / 2))" "$((H * 3 / 4))" "$((W / 2))" "$((H / 3))" 300
    step 'swipe up'
    sleep 1
}

"${DEVICE[@]}" shell am force-stop "$PACKAGE"
"${DEVICE[@]}" shell input keyevent KEYCODE_WAKEUP
"${DEVICE[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || :

# 1. The icon opens the home screen, one in the task.
launch fresh
reach_home || fail 'the icon did not reach the home screen'
wait_top .HomeActivity 10 || fail 'the home screen is not the top Activity'
for id in image_list image_import home_settings; do
    ui find "$PACKAGE:id/$id" >/dev/null || fail "the home screen has no $id"
done
cp "$TMP/ui.xml" "$OUT/home.xml"
sleep 2
[[ $(homes) == 1 ]] || fail "the launch left $(homes) home screens in the task (expected one)"
step 'home reached, one home screen'

# 2. A second-level page and back: the same home screen, nothing rebuilt into a new task.
tap_id home_settings || fail 'no settings button'
wait_top .SettingsActivity 10 || fail 'settings did not open'
wait_for settings_topbar 10 || fail 'the settings page has no settings_topbar'
cp "$TMP/ui.xml" "$OUT/settings.xml"
back
wait_top .HomeActivity 10 || fail 'back from settings did not return to the home screen'
wait_for home_topbar 10 || fail 'the home screen did not come back'
step 'settings and back'

# 3. The older versions: open, then close.
found=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    dump || continue
    if ui find "$PACKAGE:id/image_older" >/dev/null; then found=1; break; fi
    scroll_up
done
[[ $found == 1 ]] || fail 'no 更早的版本 row after scrolling the library'
cp "$TMP/ui.xml" "$OUT/older-closed.xml"
tap_id image_older || fail 'cannot tap the older versions'
sleep 1
# A row's own line (API 2x · size); the fold's label says "API 21–29", without the dot.
seen=0
for _ in 1 2 3 4 5; do
    dump || continue
    if ui match '^API 2[0-9] · '; then seen=1; break; fi
    scroll_up
done
[[ $seen == 1 ]] || fail 'opening the older versions showed no API 2x row'
cp "$TMP/ui.xml" "$OUT/older-open.xml"
# Back up to the fold's row (it stays above the rows it opened).
found=0
for _ in 1 2 3 4 5 6; do
    dump || continue
    if ui find "$PACKAGE:id/image_older" >/dev/null; then found=1; break; fi
    scroll_down
done
[[ $found == 1 ]] || fail 'the older versions row went away once opened'
tap_id image_older || fail 'cannot tap the older versions again'
sleep 1
dump || fail 'no ui dump after closing the older versions'
ui match '^API 2[0-9] · ' && fail 'closing the older versions left an API 2x row'
cp "$TMP/ui.xml" "$OUT/older-closed-again.xml"
step 'older versions opened and closed'

# 4. A system card's ⋮ (only with a system installed): opens SystemDetailActivity (M10-04),
#    shows its sections, and back returns to the home screen.
for _ in 1 2 3 4 5 6; do
    "${DEVICE[@]}" shell input swipe 500 600 500 1800 200
done
step 'scrolled to the top'
if dump && ui find "$PACKAGE:id/system_card_more" >/dev/null; then
    tap_id system_card_more
    wait_top .SystemDetailActivity 10 || fail "the system card ⋮ did not open SystemDetailActivity (top: $(top))"
    wait_for detail_facts 10 || fail 'SystemDetailActivity has no detail_facts'
    cp "$TMP/ui.xml" "$OUT/detail.xml"
    back
    wait_top .HomeActivity 10 || fail 'back from SystemDetailActivity did not return to the home screen'
    wait_for home_topbar 10 || fail 'the home screen did not come back after detail'
    step 'system card ⋮: opened SystemDetailActivity and returned'
else
    step 'no system card: ⋮ skipped'
fi

# 5. Back leaves the App; the icon brings the home screen again.
dump || :
back
sleep 2
now=$(top)
[[ $now != "$PACKAGE/"* ]] || fail "back on the home screen left $now on top"
step "back left the App (top: ${now:-none})"
launch
reach_home || fail 'the icon did not reach the home screen the second time'
wait_top .HomeActivity 10 || fail 'the second launch did not show the home screen'
sleep 2
[[ $(homes) == 1 ]] || fail "the second launch left $(homes) home screens in the task (expected one)"
step 'second launch: one home screen'
printf 'PASS ui-flow-check %s\n' "$SERIAL" | tee "$OUT/result.txt"
