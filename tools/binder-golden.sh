#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"
SERIAL= RUNS=5 ONLY=
usage() { echo 'usage: binder-golden.sh --serial emulator-5610 [--runs N] [--only scenario]' >&2; exit 2; }
while (( $# )); do
    [[ $# -ge 2 ]] || usage
    case $1 in
        --serial) SERIAL=$2 ;;
        --runs) RUNS=$2 ;;
        --only) ONLY=$2 ;;
        *) usage ;;
    esac
    shift 2
done
# This recorder is deliberately restricted to the authorized AVD.
case $SERIAL in
    emulator-5610) ;;
    *) echo 'an explicit --serial emulator-5610 is required' >&2; exit 2 ;;
esac
[[ $RUNS =~ ^[1-9][0-9]*$ ]] || usage
[[ -z $ONLY || $ONLY =~ ^[a-z][a-z0-9]*$ ]] || usage
source tools/android-env.sh
ADB=$(command -v adb || true)
if [[ -z $ADB ]]; then
    ADB=$(appos_shell_path "${LOCALAPPDATA:?}/Android/Sdk/platform-tools/adb.exe")
fi
OUT=ukernel/binder/scen/out/x86_64/binder-scen
bash ukernel/binder/scen/build.sh x86_64 "$OUT"
# Scope path conversion to each adb process, including those launched by Python.
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" root
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" wait-for-device
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" push "$OUT" /data/local/tmp/appos-binder-scen
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" exec-out chmod 755 /data/local/tmp/appos-binder-scen
bash tools/py.sh - "$(appos_native_path "$ADB")" "$SERIAL" "$RUNS" "$ONLY" <<'PY'
import difflib, os, pathlib, subprocess, sys
adb, serial, runs, only = sys.argv[1:]
runs = int(runs)
env = dict(os.environ, MSYS_NO_PATHCONV='1')
base = [adb, '-s', serial]
record = pathlib.Path('ukernel/binder/scen/out/record')
record.mkdir(parents=True, exist_ok=True)
golden = pathlib.Path('ukernel/binder/golden')
golden.mkdir(parents=True, exist_ok=True)

def device(*args):
    p = subprocess.run(base + list(args), env=env, capture_output=True, timeout=45)
    if p.returncode:
        raise SystemExit(f'adb failed ({p.returncode}): {args}\n{p.stderr.decode(errors="replace")}')
    return p.stdout.replace(b'\r\n', b'\n')

def shell(command):
    # One quoted remote command preserves the target program's exit status.
    data = device('exec-out', command + "; r=$?; printf '\\n__APPOS_EXIT=%s\\n' \"$r\"")
    body, sep, status = data.rpartition(b'\n__APPOS_EXIT=')
    if not sep or status.strip() != b'0':
        raise SystemExit(f'remote failure: {command}\n{data.decode(errors="replace")}')
    return body

names = shell('/data/local/tmp/appos-binder-scen list').decode().splitlines()
if only and only not in names:
    raise SystemExit(f'unknown scenario: {only}')
selected = [only] if only else names
pending = {}
for name in selected:
    reference = None
    for i in range(1, runs + 1):
        if device('exec-out', 'getprop', 'sys.boot_completed').strip() != b'1':
            raise SystemExit('AVD has not completed boot')
        data = shell('/data/local/tmp/appos-binder-scen ' + name)
        (record / f'{name}.{i}.txt').write_bytes(data)
        if b'SYNC-TIMEOUT' in data or b'WATCHDOG' in data or b'FRAMEWORK-ERROR' in data:
            raise SystemExit(f'{name}: incomplete run {i}')
        if not data.startswith(f'# scenario {name}\n'.encode()) or not data.endswith(b'# end\n'):
            raise SystemExit(f'{name}: malformed transcript')
        if reference is None:
            reference = data
        elif data != reference:
            a, b = reference.decode().splitlines(), data.decode().splitlines()
            line = next((j for j in range(min(len(a), len(b))) if a[j] != b[j]), min(len(a),len(b)))
            print(f'{name}: first difference run={i} line={line+1}', file=sys.stderr)
            print('\n'.join(difflib.unified_diff(a,b,fromfile='run 1',tofile=f'run {i}',n=2)),file=sys.stderr)
            raise SystemExit(1)
        print(f'{name}: {i}/{runs} identical', flush=True)
    pending[name] = reference

meta = ['serial=' + serial,
        'uname -r=' + device('exec-out','uname','-r').decode().strip(),
        'ro.build.fingerprint=' + device('exec-out','getprop','ro.build.fingerprint').decode().strip(),
        'getenforce=' + device('exec-out','getenforce').decode().strip(),
        'SELinux change=none by recorder',
        'binder-control major=' + str(int(device('exec-out','stat -c %t /dev/binderfs/binder-control').strip(),16)),
        'features:']
meta.append(shell('for f in /dev/binderfs/features/*; do [ -f "$f" ] || continue; printf "%s=" "${f##*/}"; cat "$f"; done').decode().rstrip())
meta.append('command=bash tools/binder-golden.sh --serial ' + serial + ' --runs ' + str(runs) + (' --only ' + only if only else ''))
for name, data in pending.items():
    (golden / f'{name}.txt').write_bytes(data)
(golden / 'META.txt').write_bytes(('\n'.join(meta)+'\n').encode())
PY
