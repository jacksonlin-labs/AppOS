#!/usr/bin/env bash
# M4-02 path 3, from the host: the shell App is killed while its resident instance is
# up, and afterwards no process of the App's uid is left (01 §9.5). Two kills:
#   force_stop  `am force-stop`, what Settings' Force stop does.
#   kill_app    SIGKILL to the App's main process only, after Home has put it in the
#               background, as lmkd or the Phantom Process Killer do; nothing kills the
#               rest but the instance's own service watching the App (--app-pid).
# The user's swipe from Recents is a manual check (dev/verify/M4.md).
# Writes JSONL rows (an "observed" info row and a "result" row per kill) to <out>.
# Starts and kills only this package; no settings writes.
set -euo pipefail
[[ $# == 2 ]] || { printf 'usage: bash tools/device-reap-check.sh <serial> <out.jsonl>\n' >&2; exit 2; }
SERIAL=$1
OUT=$2
PACKAGE=com.jacksonlin.labs.appos
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi
DEVICE=("$ADB" -s "$SERIAL")
export MSYS_NO_PATHCONV=1
# The resident boot: enough guest processes to be a running Android (init, ueventd,
# logd, servicemanager, ...), held for a while so its daemons have forked.
GUEST_MIN=${APPOS_REAP_GUEST_MIN:-25}
BOOT_WAIT=${APPOS_REAP_BOOT_WAIT:-180}
SETTLE=10
REAP_WAIT=20

UID_APP=$("${DEVICE[@]}" shell pm list packages -U "$PACKAGE" | tr -d '\r' | sed -n "s/^package:$PACKAGE uid:\([0-9]*\).*/\1/p" | head -n 1)
[[ -n "$UID_APP" ]] || { printf 'device-reap-check: %s is not installed\n' "$PACKAGE" >&2; exit 1; }
count() {
    "${DEVICE[@]}" shell ps -A -o UID,PID,NAME 2>/dev/null | tr -d '\r' | awk -v u="$UID_APP" '$1==u' | wc -l | tr -d ' '
}
names() {
    "${DEVICE[@]}" shell ps -A -o UID,PID,NAME 2>/dev/null | tr -d '\r' | awk -v u="$UID_APP" '$1==u {printf "%s:%s ", $2, $3}'
}
now_ms() { bash tools/py.sh -c 'import time;print(int(time.time()*1000))'; }

: >"$OUT"
for KILL in force_stop kill_app; do
    "${DEVICE[@]}" shell am force-stop "$PACKAGE"
    sleep 2
    STRAY=$(count)
    # M10-02 (01-方案 D7): pass EXTRA_IMAGE so .Main boots the resident guest directly
    # instead of routing to HomeActivity.
    "${DEVICE[@]}" shell am start -W -f 0x10008000 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER \
        -n "$PACKAGE/.Main" --es image aosp34-arm64-r04 >/dev/null 2>&1 || :
    PEAK=0
    END=$((SECONDS+BOOT_WAIT))
    while (( SECONDS < END )); do
        N=$(count)
        (( N > PEAK )) && PEAK=$N
        (( N >= GUEST_MIN )) && break
        sleep 2
    done
    sleep "$SETTLE"
    BEFORE=$(count)
    (( BEFORE > PEAK )) && PEAK=$BEFORE
    APP_PID=$("${DEVICE[@]}" shell pidof "$PACKAGE" | tr -d '\r' | awk '{print $1}')
    T0=$(now_ms)
    if [[ $KILL == force_stop ]]; then
        "${DEVICE[@]}" shell am force-stop "$PACKAGE"
    else
        "${DEVICE[@]}" shell input keyevent KEYCODE_HOME
        sleep 2
        "${DEVICE[@]}" shell run-as "$PACKAGE" kill -9 "$APP_PID" || :
    fi
    AFTER=-1
    END=$((SECONDS+REAP_WAIT))
    while (( SECONDS < END )); do
        AFTER=$(count)
        (( AFTER == 0 )) && break
        sleep 0.5
    done
    MS=$(( $(now_ms) - T0 ))
    LEFT=$(names)
    "${DEVICE[@]}" shell am force-stop "$PACKAGE"
    RESULT=fail
    (( BEFORE >= GUEST_MIN && AFTER == 0 )) && RESULT=pass
    bash tools/py.sh - "$OUT" "$KILL" "$RESULT" "$UID_APP" "$STRAY" "$PEAK" "$BEFORE" "$APP_PID" "$AFTER" "$MS" "$LEFT" "$GUEST_MIN" <<'PY'
import json, sys
out, kill, result, uid, stray, peak, before, app, after, ms, left, need = sys.argv[1:]
detail = {'uid': int(uid), 'stray_before_start': int(stray), 'peak': int(peak), 'before_kill': int(before),
          'guest_min': int(need), 'app_pid': int(app or -1), 'after': int(after), 'ms': int(ms), 'left': left.strip()}
with open(out, 'a', encoding='utf-8') as f:
    f.write(json.dumps({'check': 'm4_02_reap_host', 'case': 'observed', 'result': 'info',
                        'detail': dict(detail, kill=kill)}) + '\n')
    f.write(json.dumps({'check': 'm4_02_reap_host_' + kill, 'case': 'result', 'result': result,
                        'detail': {'before_kill': int(before), 'after': int(after), 'ms': int(ms)}}) + '\n')
PY
done
cat "$OUT"
