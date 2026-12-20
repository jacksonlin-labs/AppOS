#!/usr/bin/env bash
# M8-04 (docs/12 §9.4, research/p0/SUMMARY.md P0-07): one memory sample of the App and its
# guest, from the host, as JSON.
#
#   bash tools/mem-probe.sh <serial> [--tag T] [--guest <adb-serial>] [--out FILE] [--raw DIR]
#
# What it reads (adb shell and run-as only: no root, no settings writes):
#   host      /proc/meminfo; the totals of `dumpsys meminfo` (Total / Free / Used / Lost RAM;
#             the per-process list is read and dropped: it names the host's other apps);
#             sys.lmk.minfree_levels; how many system_server_lowmem entries the host's dropbox
#             holds (their times only, never their text: it lists the host's processes)
#   app       every process of the App's uid (the App and its guest's processes: they run as
#             the App) through run-as: /proc/<pid>/smaps_rollup Rss / Pss / Swap Pss; their sum
#   main      the App's own process: `dumpsys meminfo <pid>` (the table and App Summary), and
#             /proc/<pid>/smaps summed by mapping name (the Mali / KGSL device mappings, dmabuf,
#             the anon heaps), the largest groups kept; `dumpsys gpu --gpumem` (GPU memory the
#             driver reports per process) for the global total and the App's own line
#   guest     with --guest (an adb connection to the guest's adbd, developer mode): its
#             sys.lmk.minfree_levels and ro.lmk.* (what lmkd kills by), the guest's
#             /proc/meminfo (passed through from the host: MemTotal is the phone's), the
#             guest's dropbox system_server_lowmem times, the guest AMS's own meminfo totals
# The output holds the App's and its guest's data and the phone's totals, nothing that names
# another app on the host (M6-14; --raw keeps only the App's own dumps, through
# tools/evidence-filter.sh). Exit 0 with the JSON written; 1 when the App's process is absent.
set -euo pipefail
PACKAGE=com.jacksonlin.labs.appos
usage() { printf 'usage: bash tools/mem-probe.sh <serial> [--tag T] [--guest <adb-serial>] [--out FILE] [--raw DIR]\n' >&2; exit 2; }
[[ $# -ge 1 ]] || usage
SERIAL=$1; shift
TAG=sample GUEST= OUTFILE= RAW=
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag) TAG=${2:?}; shift 2 ;;
        --guest) GUEST=${2:?}; shift 2 ;;
        --out) OUTFILE=${2:?}; shift 2 ;;
        --raw) RAW=${2:?}; shift 2 ;;
        *) usage ;;
    esac
done
[[ "$TAG" =~ ^[a-zA-Z0-9_.-]+$ ]] || { printf 'tag must use letters, digits, _ . -\n' >&2; exit 2; }
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if ! ADB=$(command -v adb); then
    ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi
H=("$ADB" -s "$SERIAL")
export MSYS_NO_PATHCONV=1
TMP=$(mktemp -d "${TMPDIR:-/tmp}/mem-probe.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT

T0=$(date +%s)
"${H[@]}" shell getprop ro.product.model | tr -d '\r' >"$TMP/model"
"${H[@]}" shell date +%Y-%m-%dT%H:%M:%S%z | tr -d '\r' >"$TMP/date"
"${H[@]}" shell cat /proc/meminfo | tr -d '\r' >"$TMP/host-meminfo"
"${H[@]}" shell getprop sys.lmk.minfree_levels | tr -d '\r' >"$TMP/host-minfree"
# Header lines only (date tag (type, size)); the entries' text never leaves this pipe.
"${H[@]}" shell dumpsys dropbox system_server_lowmem 2>/dev/null | tr -d '\r' |
    grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} system_server_lowmem' >"$TMP/host-lowmem" || :
# The totals only; the process list above them names the host's other apps.
"${H[@]}" shell dumpsys meminfo 2>/dev/null | tr -d '\r' |
    grep -E '^ *(Total RAM|Free RAM|Used RAM|Lost RAM|ZRAM):' >"$TMP/host-totals" || :
APP_UID=$("${H[@]}" shell pm list packages -U "$PACKAGE" | tr -d '\r' |
    sed -n "s/^package:$PACKAGE uid:\([0-9][0-9]*\).*/\1/p" | head -n 1)
MAIN=$("${H[@]}" shell pidof "$PACKAGE" | tr -d '\r' | awk '{print $1}') || MAIN=
# smaps_rollup opens for the same uid only (run-as is the App's), so one grep over every
# process's file is the App uid's processes; then their argv[0] (a guest process names itself),
# NUL-separated, in one more grep. Two processes on the phone instead of a few per process.
PROCS_SH='
cd /proc || exit 1
echo "##self $$"
grep -H -E "^(Rss|Pss|SwapPss):" [0-9]*/smaps_rollup 2>/dev/null
echo "##names"
ps=$(grep -l -E "^Pss:" [0-9]*/smaps_rollup 2>/dev/null | sed "s|/smaps_rollup|/cmdline|")
[ -n "$ps" ] && grep -a -H "" $ps 2>/dev/null
exit 0'
printf '%s\n' "$PROCS_SH" | "${H[@]}" shell run-as "$PACKAGE" sh 2>/dev/null | tr -d '\r' >"$TMP/procs" || :
if [[ -n "$MAIN" ]]; then
    "${H[@]}" shell dumpsys meminfo "$MAIN" | tr -d '\r' >"$TMP/main-meminfo" 2>/dev/null || :
    "${H[@]}" exec-out run-as "$PACKAGE" cat "/proc/$MAIN/smaps" >"$TMP/main-smaps" 2>/dev/null || :
    # GpuService's per-process GPU memory (the gpu_mem_total tracepoint): the global total and
    # the App's own line only.
    "${H[@]}" shell dumpsys gpu --gpumem 2>/dev/null | tr -d '\r' |
        grep -E "^ *(Global total|Proc $MAIN total):" | head -n 2 >"$TMP/gpumem" || :
fi
if [[ -n "$GUEST" ]]; then
    G=("$ADB" -s "$GUEST")
    {
        printf '## minfree\n'; "${G[@]}" shell getprop sys.lmk.minfree_levels
        printf '## lmkprops\n'; "${G[@]}" shell 'getprop | grep -E "lmk|low_ram|ro.config.per_app_memcg|zram"'
        printf '## meminfo\n'; "${G[@]}" shell 'head -n 5 /proc/meminfo'
        printf '## lowmem\n'; "${G[@]}" shell 'dumpsys dropbox system_server_lowmem' |
            grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} system_server_lowmem' || :
        printf '## totals\n'; "${G[@]}" shell 'dumpsys meminfo' | grep -E '^ *(Total RAM|Free RAM|Used RAM|Lost RAM|ZRAM):' || :
        printf '## procs\n'; "${G[@]}" shell 'ps -A | wc -l'
        printf '## uptime\n'; "${G[@]}" shell 'cat /proc/uptime; getprop sys.boot_completed'
    } 2>&1 | tr -d '\r' >"$TMP/guest" || :
fi
printf '%s\n' "$(( $(date +%s) - T0 ))" >"$TMP/seconds"

NATIVE_TMP=$TMP
if command -v cygpath >/dev/null 2>&1; then NATIVE_TMP=$(cygpath -m "$TMP"); fi
JSON=$(bash "$ROOT/tools/py.sh" -c '
import json, os, re, sys
d, tag, serial, uid, main, guest = sys.argv[1:7]
def rd(n):
    p = os.path.join(d, n)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""
def kv(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"^(\w[\w()]*):\s+(\d+)", line)
        if m: out[m.group(1)] = int(m.group(2))
    return out
def totals(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(Total RAM|Free RAM|Used RAM|Lost RAM|ZRAM):\s+([\d,]+)K", line)
        if m: out[m.group(1).lower().replace(" ", "_") + "_kb"] = int(m.group(2).replace(",", ""))
    return out
def minfree(text):
    t = text.strip()
    if not t: return None
    rows = []
    for part in t.split(","):
        if ":" in part:
            pages, adj = part.split(":", 1)
            if pages.isdigit(): rows.append({"adj": int(adj), "pages": int(pages), "mb": round(int(pages) * 4 / 1024, 1)})
    return {"raw": t, "levels": rows}
def lowmem(text):
    times = [l[:19] for l in text.splitlines() if " system_server_lowmem" in l]
    return {"count": len(times), "times": times}

procs = []
vals, names, inames, self_pid = {}, {}, False, None
for line in rd("procs").splitlines():
    if line.startswith("##self "): self_pid = int(line[7:]) if line[7:].isdigit() else None; continue
    if line == "##names": inames = True; continue
    pid, _, rest = line.partition("/")
    if not pid.isdigit(): continue
    if inames:
        _, _, text = rest.partition(":")
        names.setdefault(int(pid), text.replace("\0", " ").strip()[:120])
        continue
    m = re.match(r"^smaps_rollup:(Rss|Pss|SwapPss):\s+(\d+)", rest)
    if m: vals.setdefault(int(pid), {})[m.group(1)] = int(m.group(2))
for pid, v in vals.items():
    if "Pss" not in v or pid == self_pid: continue
    if (names.get(pid) or "").startswith(("grep -H -E ^(Rss", "grep -l -E ^Pss", "grep -a -H")): continue   # the probe itself
    procs.append({"pid": pid, "rss_kb": v.get("Rss", 0), "pss_kb": v["Pss"], "swap_pss_kb": v.get("SwapPss", 0), "name": names.get(pid) or "?"})
procs.sort(key=lambda p: -p["pss_kb"])
out = {"schema": "appos-mem-probe/1", "tag": tag, "serial": serial, "model": rd("model").strip(),
       "time": rd("date").strip(), "seconds": int(rd("seconds").strip() or 0)}
hm = kv(rd("host-meminfo"))
out["host"] = {"meminfo_kb": {k: hm[k] for k in ("MemTotal", "MemFree", "MemAvailable", "Cached", "SwapTotal", "SwapFree") if k in hm},
               "dumpsys_totals": totals(rd("host-totals")), "minfree": minfree(rd("host-minfree")),
               "dropbox_system_server_lowmem": lowmem(rd("host-lowmem"))}
app = {"uid": int(uid) if uid.isdigit() else None, "main_pid": int(main) if main.isdigit() else None,
       "process_count": len(procs), "pss_total_kb": sum(p["pss_kb"] for p in procs),
       "rss_total_kb": sum(p["rss_kb"] for p in procs), "swap_pss_total_kb": sum(p["swap_pss_kb"] for p in procs)}
mainp = next((p for p in procs if p["pid"] == app["main_pid"]), None)
app["main_pss_kb"] = mainp["pss_kb"] if mainp else None
app["guest_pss_kb"] = app["pss_total_kb"] - (app["main_pss_kb"] or 0)
app["processes"] = procs
mi = rd("main-meminfo")
table, summary = {}, {}
for line in mi.splitlines():
    m = re.match(r"^\s*([A-Za-z.][A-Za-z .]*?)\s{2,}(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", line)
    if m and m.group(1) not in ("Pss", "Total"):
        table[m.group(1)] = {"pss": int(m.group(2)), "private_dirty": int(m.group(3)), "private_clean": int(m.group(4)),
                             "swap_pss_dirty": int(m.group(5)), "rss": int(m.group(6))}
    m = re.match(r"^\s*(Java Heap|Native Heap|Code|Stack|Graphics|Private Other|System|Unknown):\s+(\d+)?", line)
    if m and m.group(2): summary[m.group(1)] = int(m.group(2))
    m = re.search(r"TOTAL PSS:\s+(\d+)\s+TOTAL RSS:\s+(\d+)", line)
    if m: summary["TOTAL PSS"], summary["TOTAL RSS"] = int(m.group(1)), int(m.group(2))
groups = {}
name = None
for line in rd("main-smaps").splitlines():
    m = re.match(r"^[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \d+\s*(.*)$", line)
    if m:
        name = m.group(1).strip() or "[anon]"
        name = re.sub(r"^\[anon:(.*?)\]$", r"[anon:\1]", name)
        name = re.sub(r"(/data/app/)[^/]+/[^/]+/", r"\1<apk>/", name)
        name = re.sub(r"^/dmabuf.*", "/dmabuf", name)
        g = groups.setdefault(name, {"mappings": 0, "pss_kb": 0, "rss_kb": 0, "private_dirty_kb": 0})
        g["mappings"] += 1
        continue
    m = re.match(r"^(Pss|Rss|Private_Dirty):\s+(\d+) kB", line)
    if m and name is not None:
        groups[name][{"Pss": "pss_kb", "Rss": "rss_kb", "Private_Dirty": "private_dirty_kb"}[m.group(1)]] += int(m.group(2))
top = sorted(({"name": k, **v} for k, v in groups.items()), key=lambda g: -g["pss_kb"])
app["main"] = {"dumpsys_table": table, "dumpsys_summary": summary,
               "smaps_pss_total_kb": sum(g["pss_kb"] for g in groups.values()),
               "smaps_groups_top": top[:25], "smaps_group_count": len(groups)}
gpu = {}
for line in rd("gpumem").splitlines():
    m = re.match(r"^\s*Global total:\s*(\d+)", line)
    if m: gpu["global_total_kb"] = int(m.group(1)) // 1024
    m = re.match(r"^\s*Proc (\d+) total:\s*(\d+)", line)
    if m: gpu["main_total_kb"] = int(m.group(2)) // 1024
app["main"]["gpumem"] = gpu or None
out["app"] = app
gt = rd("guest")
if guest:
    sec = {}
    cur = None
    for line in gt.splitlines():
        if line.startswith("## "): cur = line[3:]; sec[cur] = []; continue
        if cur: sec[cur].append(line)
    g = lambda k: "\n".join(sec.get(k, []))
    gm = kv(g("meminfo"))
    up = g("uptime").split()
    try: upt = float(up[0])
    except (IndexError, ValueError): upt = None
    out["guest"] = {"adb": guest, "minfree": minfree(g("minfree")), "lmk_props": [l for l in sec.get("lmkprops", []) if l.strip()],
                    "meminfo_kb": gm, "dropbox_system_server_lowmem": lowmem(g("lowmem")),
                    "ams_totals": totals(g("totals")), "process_count": int(g("procs").strip() or 0) - 1 if g("procs").strip().isdigit() else None,
                    "uptime_s": upt, "boot_completed": up[-1] if up else None}
else:
    out["guest"] = None
print(json.dumps(out, ensure_ascii=False, indent=1))
' "$NATIVE_TMP" "$TAG" "$SERIAL" "${APP_UID:-}" "${MAIN:-}" "$GUEST")
if [[ -n "$RAW" ]]; then
    mkdir -p -- "$RAW"
    [[ -s "$TMP/main-meminfo" ]] && cp -- "$TMP/main-meminfo" "$RAW/main-meminfo-$TAG.txt"
    [[ -s "$TMP/guest" ]] && cp -- "$TMP/guest" "$RAW/guest-$TAG.txt"
    source "$ROOT/tools/evidence-filter.sh"
    evidence_filter "${APP_UID:-}" "$RAW" >/dev/null || :
fi
if [[ -n "$OUTFILE" ]]; then printf '%s\n' "$JSON" >"$OUTFILE"; else printf '%s\n' "$JSON"; fi
[[ -n "$MAIN" ]] || { printf 'mem-probe: %s is not running\n' "$PACKAGE" >&2; exit 1; }
