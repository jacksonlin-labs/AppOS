#!/usr/bin/env bash
# M8-05 (docs/12 §15.5): bounded, user-attended long-run Gate capture and offline analysis.
#   bash tools/longrun.sh run SERIAL LABEL [--fg-secs N] [--bg-secs N] [--off-secs N]
#       [--sample-secs N] [--mem-every N] [--no-doze-force] [--phases fg,bg,off-nowl,off-wl]
#   bash tools/longrun.sh both SERIAL5 SERIAL7 [same options]
#   bash tools/longrun.sh summarize DIR | --verify pixel5|pixel7 | --self-test
# Captures only this App/uid's observations. Never unlocks, changes PPK, stops the App at
# cleanup, or shuts down the guest. Screen-off phases require the user to unlock afterwards.
# Memory MB = KiB / 1024; PSS = guest + main dumpsys TOTAL PSS (fallback: app.pss_total_kb).
# GPU memory is reported separately on BOTH phones, including Pixel 5's unaccounted GPU RAM.
set -uo pipefail
PIXEL5_BOOT_S=80 PIXEL5_PSS_MB=1890
PIXEL7_BOOT_S=60 PIXEL7_PSS_MB=2780
HEARTBEAT_MAX_GAP=3 THERMAL_LIMIT=3
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT" || exit 2
SELF=$ROOT/tools/longrun.sh
PACKAGE=com.jacksonlin.labs.appos
# Bash 5.3 otherwise hangs on small heredoc pipelines through py.sh on this workstation.
export BASH_COMPAT=50
export MSYS_NO_PATHCONV=1

usage() {
    cat >&2 <<'HELP'
usage: bash tools/longrun.sh run SERIAL LABEL [options]
       bash tools/longrun.sh both SERIAL5 SERIAL7 [options]
       bash tools/longrun.sh summarize DIR
       bash tools/longrun.sh --verify pixel5|pixel7
       bash tools/longrun.sh --self-test
options: --fg-secs N (7200) --bg-secs N (7200) --off-secs N (1800)
         --sample-secs N (60) --mem-every N (900) --no-doze-force
         --phases fg,bg,off-nowl,off-wl (all, in this order)
LONGRUN_DIR defaults to research/m8/longrun. LONGRUN_MIN_SECS defaults to 7200 (test override).
HELP
    return 2
}

# One Python implementation for capture parsing, summarize, verify and synthetic fixtures.
# All Python invocations go through the repository's interpreter selector.
engine() {
    bash tools/py.sh - "$PIXEL5_BOOT_S" "$PIXEL5_PSS_MB" "$PIXEL7_BOOT_S" "$PIXEL7_PSS_MB" \
        "$HEARTBEAT_MAX_GAP" "$THERMAL_LIMIT" "$@" <<'PY'
import collections
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

b5, p5, b7, p7, gap_limit, thermal_limit = map(float, sys.argv[1:7])
mode, *args = sys.argv[7:]
PKG = "com.jacksonlin.labs.appos"
def load(path, default=None):
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else default
def save(path, obj):
    p = Path(path)
    tmp = p.with_name(p.name + ".part")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(p)
def number(v):
    return type(v) in (int, float) and math.isfinite(v)
def peak(values):
    return max((v for v in values if number(v)), default=None)
def memory(m):
    a = (m or {}).get("app") or {}
    main = a.get("main") or {}
    total = (main.get("dumpsys_summary") or {}).get("TOTAL PSS")
    guest = a.get("guest_pss_kb")
    kb = total + guest if number(total) and number(guest) else a.get("pss_total_kb")
    gpu = (main.get("gpumem") or {}).get("main_total_kb")
    return (kb / 1024 if number(kb) else None, gpu / 1024 if number(gpu) else None)
def rows(path):
    if not Path(path).exists():
        return []
    return [json.loads(s) for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]
def uniq(values):
    return sorted({v for v in values if v is not None}, key=str)

def summarize(out):
    out = Path(out)
    data = load(out / "phases.json", {})
    meta = data.get("_meta", {})
    samples = rows(out / "samples.jsonl")
    ticks = [int(s.strip()) for s in (out / "heartbeat.txt").read_text().splitlines()
             if s.strip().isdigit()] if (out / "heartbeat.txt").exists() else []
    mems = []
    for path in sorted(out.glob("mem-*.json")):
        m = load(path)
        # Tags emitted by run are <phase>-<integer>; do not split off-nowl at its first '-'.
        tag = m.get("tag", path.stem[4:])
        phase = re.sub(r"-\d+$", "", tag)
        mems.append((phase, *memory(m)))
    phases = {}
    for name in ("fg", "bg", "off-nowl", "off-wl"):
        if name not in data:
            continue
        phase = dict(data[name])
        start, end = phase.get("start"), phase.get("end")
        valid = number(start) and number(end) and end >= start
        ts = sorted(t for t in ticks if start <= t <= end) if valid else []
        points = [start] + ts + [end] if valid else []
        gaps = [b - a for a, b in zip(points, points[1:])]
        ss = sorted((s for s in samples if s.get("phase") == name), key=lambda s: s["t"])
        bat = [s.get("battery", {}).get("level") for s in ss]
        holders = [s.get("power", {}).get("partial_wake_lock_count") for s in ss]
        holders = [v for v in holders if number(v)]
        phase.update(ticks=len(ts), window_s=end-start if valid else None,
                     max_gap=max(gaps, default=None), gaps_over_3=sum(g > 3 for g in gaps),
                     sample_count=len(ss),
                     pss_peak_mb=peak([p for n, p, g in mems if n == name] +
                                      [s.get("pss_total_mb") for s in ss]),
                     main_gpumem_peak_mb=peak([g for n, p, g in mems if n == name] +
                                              [s.get("main_gpumem_mb") for s in ss]),
                     thermal_peak=peak(s.get("thermal_status") for s in ss),
                     battery_start=bat[0] if bat else None, battery_end=bat[-1] if bat else None,
                     battery_drop_pct=bat[0]-bat[-1] if bat and number(bat[0]) and number(bat[-1]) else None,
                     curProcState=uniq(v for s in ss for v in s.get("curProcState", [])),
                     isFrozen=uniq(v for s in ss for v in s.get("isFrozen", [])),
                     deviceidle=uniq(s.get("deviceidle", {}).get("mState") for s in ss),
                     deviceidle_light=uniq(s.get("deviceidle", {}).get("mLightState") for s in ss),
                     wakelock_held_ratio=sum(v > 0 for v in holders)/len(holders) if holders else None)
        phases[name] = phase
    summary = dict(schema="appos-longrun/1", label=meta.get("label"), model=meta.get("model"),
                   serial=meta.get("serial"), secs=meta.get("secs", {}),
                   run_exit=meta.get("run_exit"), boot_completed_s=data.get("boot", {}).get("boot_completed_s"),
                   phases=phases, sample_count=len(samples),
                   thermal_peak=peak(s.get("thermal_status") for s in samples),
                   thermal_missing=sum(not number(s.get("thermal_status")) for s in samples),
                   pss_peak_mb=peak([p for n, p, g in mems] + [s.get("pss_total_mb") for s in samples]),
                   main_gpumem_peak_mb=peak([g for n, p, g in mems] + [s.get("main_gpumem_mb") for s in samples]),
                   battery_start=meta.get("battery_start"), battery_end=meta.get("battery_end"),
                   tombstones=meta.get("tombstones"))
    save(out / "summary.json", summary)
    lines = [f"# 长稳采样：{summary['label']}", "",
             f"机型：{summary['model']}；序列号：{summary['serial']}；退出码：{summary['run_exit']}", "",
             f"冷启 boot_completed：{summary['boot_completed_s']} s；设定秒数：{summary['secs']}",
             f"全程 PSS 峰值：{summary['pss_peak_mb']} MB；主进程显存峰值：{summary['main_gpumem_peak_mb']} MB",
             f"Thermal 峰值：{summary['thermal_peak']}；缺失样本：{summary['thermal_missing']}；"
             f"电量起止：{summary['battery_start']} → {summary['battery_end']}；tombstone 数：{summary['tombstones']}", "",
             "| 阶段 | 设定/窗口(s) | ticks | 最大间隔(s) | 间隔>3s | PSS峰值(MB) | 显存峰值(MB) | Thermal | 电量起/止/掉电(%) | curProcState/isFrozen | Doze/Light | 持锁样本占比 |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for n in ("fg", "bg", "off-nowl", "off-wl"):
        p = phases.get(n)
        if p is None:
            lines.append(f"| {n} | 缺失 | | | | | | | | | | |")
            continue
        vals = [n, f"{p.get('secs_planned')}/{p['window_s']}", p["ticks"], p["max_gap"], p["gaps_over_3"],
                p["pss_peak_mb"], p["main_gpumem_peak_mb"], p["thermal_peak"],
                f"{p['battery_start']}/{p['battery_end']}/{p['battery_drop_pct']}",
                f"{p['curProcState']}/{p['isFrozen']}", f"{p['deviceidle']}/{p['deviceidle_light']}", p["wakelock_held_ratio"]]
        lines.append("| " + " | ".join(map(str, vals)) + " |")
    if "bg" in phases:
        lines += ["", f"后台返回后首个新心跳：{phases['bg'].get('return_heartbeat_s')} s（仅观察）"]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary

def verify(base, label):
    found = []
    for p in Path(base).glob(f"{label}-*-run*/summary.json"):
        m = re.fullmatch(re.escape(label) + r"-(\d{8})-run(\d+)", p.parent.name)
        if m:
            found.append((int(m[1]), int(m[2]), p))
    if not found:
        print("FAIL evidence none")
        return 1
    path = max(found)[2]
    print(f"INFO evidence {path} latest")
    try:
        s = load(path)
    except (ValueError, OSError) as e:
        print(f"FAIL evidence unreadable {type(e).__name__}")
        return 1
    failures = []
    def check(name, value, limit, ok):
        print(f"{'PASS' if ok else 'FAIL'} {name} {value} {limit}")
        if not ok:
            failures.append(name)
    def le(name, value, limit):
        check(name, value, f"<={limit:g}", number(value) and 0 <= value <= limit)
    boot, pss = (b5, p5) if label == "pixel5" else (b7, p7)
    le("boot_completed_s", s.get("boot_completed_s"), boot)
    le("pss_peak_mb", s.get("pss_peak_mb"), pss)
    t = s.get("thermal_peak")
    check("thermal_peak", t, f"<{thermal_limit:g}", number(t) and 0 <= t < thermal_limit)
    check("thermal_evidence", f"{s.get('sample_count')}/{s.get('thermal_missing')}", "samples>0/missing=0",
          number(s.get("sample_count")) and s["sample_count"] > 0 and s.get("thermal_missing") == 0)
    if s.get("run_exit") is not None:
        check("run_exit", s["run_exit"], "=0", s["run_exit"] == 0)
    minimum = int(os.environ.get("LONGRUN_MIN_SECS", "7200"))
    if minimum < 1:
        raise ValueError("LONGRUN_MIN_SECS must be positive")
    for n in ("fg", "bg"):
        p = s.get("phases", {}).get(n, {})
        planned = s.get("secs", {}).get(n)
        check(n + ".secs_planned", planned, f">={minimum}",
              number(planned) and planned >= minimum and p.get("secs_planned") == planned)
        window = p.get("window_s")
        check(n + ".window_s", window, f">={planned}",
              number(window) and number(planned) and window >= planned)
        le(n + ".max_gap", p.get("max_gap"), gap_limit)
        check(n + ".ticks", p.get("ticks"), ">0", number(p.get("ticks")) and p["ticks"] > 0)
    for n in ("off-nowl", "off-wl"):
        p = s.get("phases", {}).get(n)
        if p is None:
            print(f"INFO {n} missing optional")
        else:
            for k in ("max_gap", "gaps_over_3", "ticks", "deviceidle", "deviceidle_light", "wakelock_held_ratio"):
                print(f"INFO {n}.{k} {p.get(k)} observation")
    for n, p in s.get("phases", {}).items():
        print(f"INFO {n}.battery {p.get('battery_start')}/{p.get('battery_end')}/{p.get('battery_drop_pct')} start/end/drop_pct")
        print(f"INFO {n}.main_gpumem_peak_mb {p.get('main_gpumem_peak_mb')} separate_from_PSS")
    for k in ("battery_start", "battery_end", "main_gpumem_peak_mb"):
        print(f"INFO {k} {s.get(k)} observation")
    return int(bool(failures))

def selftest(base, script):
    base = Path(base)
    errors = []
    env = dict(os.environ, LONGRUN_DIR=str(base), LONGRUN_MIN_SECS="10")
    def call(*argv):
        return subprocess.run(["bash", script, *map(str, argv)], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    def expect(name, ok, detail=""):
        print(f"SELFTEST {'PASS' if ok else 'FAIL'} {name}")
        if not ok:
            errors.append(name)
            print(detail)
    def fixture(label="pixel5", date="20261119", run=1):
        out = base / f"{label}-{date}-run{run}"
        out.mkdir()
        d = {"_meta": {"label": label, "model": label, "serial": "synthetic", "run_exit": 0,
                       "secs": {"fg": 10, "bg": 10, "off": 10}}, "boot": {"boot_completed_s": 20}}
        ss, hb = [], []
        for i, name in enumerate(("fg", "bg", "off-nowl", "off-wl")):
            start = 100 + i * 20
            d[name] = dict(start=start, end=start+10, secs_planned=10)
            hb += list(range(start, start+11))
            for t, level in ((start, 90), (start+10, 89)):
                ss.append(dict(t=t, phase=name, tag="synthetic", thermal_status=1,
                               battery={"level": level}, curProcState=[2], isFrozen=[False],
                               power={"partial_wake_lock_count": int(name == "off-wl")},
                               deviceidle={"mState": "IDLE", "mLightState": "IDLE"}))
            # The fallback would be over threshold: also tests the prescribed main+guest formula.
            save(out / f"mem-{name}-1.json", {"tag": f"{name}-1", "app": {
                "pss_total_kb": 9999999, "guest_pss_kb": 512000,
                "main": {"dumpsys_summary": {"TOTAL PSS": 512000}, "gpumem": {"main_total_kb": 102400}}}})
        save(out / "phases.json", d)
        (out / "samples.jsonl").write_text("".join(json.dumps(s)+"\n" for s in ss))
        (out / "heartbeat.txt").write_text("".join(f"{t}\n" for t in hb))
        return out
    def check_run(name, out, code, failure=None):
        r = call("summarize", out)
        expect(name+" summarize", r.returncode == 0, r.stdout)
        r = call("--verify", out.name.split("-")[0])
        expect(name, (r.returncode == 0) == (code == 0), r.stdout)
        if failure:
            expect(name+" specific failure", f"FAIL {failure} " in r.stdout, r.stdout)
    for label in ("pixel5", "pixel7"):
        check_run(label+" all pass", fixture(label), 0)
    changes = ("boot", "pss", "bg gap", "thermal", "missing bg", "short bg", "short config", "fg gap")
    for i, change in enumerate(changes, 2):
        out = fixture(run=i)
        d = load(out / "phases.json")
        if change == "boot":
            d["boot"]["boot_completed_s"] = b5 + 1
        elif change == "pss":
            save(out / "mem-bg-1.json", {"tag": "bg-1", "app": {"pss_total_kb": (p5+1)*1024}})
        elif change in ("bg gap", "fg gap"):
            hb = (out / "heartbeat.txt").read_text().splitlines()
            missing = (121, 122, 123) if change == "bg gap" else (101, 102, 103)
            (out / "heartbeat.txt").write_text("\n".join(t for t in hb if int(t) not in missing)+"\n")
        elif change == "thermal":
            ss = rows(out / "samples.jsonl")
            ss[0]["thermal_status"] = 3
            (out / "samples.jsonl").write_text("".join(json.dumps(s)+"\n" for s in ss))
        elif change == "missing bg":
            del d["bg"]
        elif change == "short bg":
            # A 7199 s observation cannot satisfy a configured 7200 s window.
            d["_meta"]["secs"]["bg"] = d["bg"]["secs_planned"] = 7200
            d["bg"]["end"] = d["bg"]["start"] + 7199
        elif change == "short config":
            d["_meta"]["secs"]["bg"] = d["bg"]["secs_planned"] = 9
        save(out / "phases.json", d)
        failure = {"boot": "boot_completed_s", "pss": "pss_peak_mb", "bg gap": "bg.max_gap",
                   "fg gap": "fg.max_gap", "thermal": "thermal_peak", "missing bg": "bg.window_s",
                   "short bg": "bg.window_s", "short config": "bg.secs_planned"}[change]
        check_run(change, out, 1, failure)
    empty = base / "empty"
    empty.mkdir()
    old_base = env["LONGRUN_DIR"]
    env["LONGRUN_DIR"] = str(empty)
    r = call("--verify", "pixel5")
    expect("no evidence", r.returncode == 1 and "FAIL evidence none" in r.stdout, r.stdout)
    env["LONGRUN_DIR"] = old_base
    # Date first, numeric run second; a later directory without summary is ignored.
    old = fixture(date="20261120", run=9)
    d = load(old / "phases.json"); d["boot"]["boot_completed_s"] = 999
    save(old / "phases.json", d)
    call("summarize", old)
    new = fixture(date="20261120", run=10)
    fixture(date="20261121", run=1)  # no summary
    check_run("latest passing run10 over failing run9", new, 0)
    newer = fixture(date="20261120", run=11)
    d = load(newer / "phases.json"); d["boot"]["boot_completed_s"] = 999
    save(newer / "phases.json", d)
    check_run("latest failing over passing", newer, 1)
    date_new = fixture(date="20261122", run=1)
    check_run("date before run number", date_new, 0)
    # Hand-written, unsorted ticks include out-of-window noise and malformed lines.
    hand = base / "hand"
    hand.mkdir()
    save(hand / "phases.json", {"fg": {"start": 100, "end": 112, "secs_planned": 12}})
    (hand / "heartbeat.txt").write_text("99\n106\n100\n101\n112\n111\n113\ninvalid\n")
    r = call("summarize", hand)
    p = load(hand / "summary.json", {}).get("phases", {}).get("fg", {})
    expect("hand heartbeat max_gap/gaps_over_3/ticks", r.returncode == 0 and
           (p.get("max_gap"), p.get("gaps_over_3"), p.get("ticks")) == (5, 2, 5), r.stdout+str(p))
    expect("PSS fallback", memory({"app": {"pss_total_kb": 2048}}) == (2, None))
    s = load(date_new / "summary.json")
    expect("summarize memory/thermal/battery/wakelock", s["pss_peak_mb"] == 1000 and
           s["main_gpumem_peak_mb"] == 100 and s["thermal_peak"] == 1 and
           s["phases"]["fg"]["battery_drop_pct"] == 1 and
           s["phases"]["off-wl"]["wakelock_held_ratio"] == 1)
    d = load(date_new / "phases.json")
    del d["off-nowl"], d["off-wl"]
    save(date_new / "phases.json", d)
    check_run("off phases optional", date_new, 0)
    env.pop("LONGRUN_MIN_SECS")
    r = call("--verify", "pixel5")
    expect("default minimum 7200", r.returncode == 1 and "FAIL fg.secs_planned 10 >=7200" in r.stdout, r.stdout)
    if errors:
        print("SELFTEST FAIL " + ", ".join(errors))
        return 1
    print("SELFTEST PASS")
    return 0

if mode == "summarize":
    summarize(args[0])
elif mode == "verify":
    sys.exit(verify(*args))
elif mode == "selftest":
    sys.exit(selftest(*args))
elif mode == "init":
    out, serial, label, fg, bg, off = args
    save(Path(out)/"phases.json", {"_meta": {"serial": serial, "label": label,
         "secs": dict(fg=int(fg), bg=int(bg), off=int(off))}})
elif mode == "update":
    out, section, *kv = args
    p = Path(out)/"phases.json"
    d = load(p, {})
    for k, v in zip(kv[::2], kv[1::2]):
        try:
            v = json.loads(v)
        except ValueError:
            pass
        d.setdefault(section, {})[k] = v
    save(p, d)
elif mode == "boot":
    start, text = args
    times = [float(m[1]) for l in text.splitlines()
             if "resident instance: sys.boot_completed" in l
             for m in [re.match(r"^\s*(\d+\.\d+)", l)] if m and 0 <= float(m[1])-float(start) <= 300]
    if not times:
        sys.exit(1)
    print(round(min(times)-float(start), 3))
elif mode == "ui":
    path, action, target = args
    root = ET.parse(path).getroot()
    if action == "sanitize":
        for parent in root.iter():
            for child in list(parent):
                if child.get("package") not in (None, "", PKG, "android"):
                    parent.remove(child)
        ET.ElementTree(root).write(path, encoding="utf-8")
    else:
        for n in root.iter("node"):
            if action == "notice":
                texts = " ".join(x.get("text", "") for x in root.iter("node") if x.get("package") == "android")
                match = ("Compatibility" in texts or "兼容" in texts) and n.get("package") == "android" and n.get("text") in ("OK", "确定")
            elif action == "dialog":
                text = n.get("text", "")
                match = n.get("resource-id") == "android:id/message" and (
                    "任何有网络权限的 App 都能连这个端口并拿到客户机的 root shell" in text or
                    "any app on this phone with network access can connect to this port and get a root shell" in text)
            else:
                match = n.get("resource-id") == target
            if not match:
                continue
            if action == "dialog":
                print("risk confirmed"); sys.exit(0)
            if action == "node":
                print(n.get("checked"), n.get("enabled"), n.get("class", "")+"\t"+n.get("text", "")); sys.exit(0)
            m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
            if n.get("enabled") == "true" and m:
                x1,y1,x2,y2 = map(int,m.groups())
                if x2 > x1 and y2 > y1:
                    print((x1+x2)//2, (y1+y2)//2); sys.exit(0)
        sys.exit(1)
elif mode == "sample":
    path, t, phase, tag, uid, memfile = args
    text = Path(path).read_text(errors="replace")
    Path(path).unlink()
    sections = {}; current = None
    for line in text.splitlines():
        if line.startswith("## "):
            current = line[3:]; sections[current] = []
        elif current:
            sections[current].append(line)
    def sec(n): return "\n".join(sections.get(n, []))
    def one(pattern, source, conv=str):
        m = re.search(pattern, source, re.M)
        return conv(m[1]) if m else None
    battery = {}
    for k in ("level", "temperature", "status"):
        battery[k] = one(r"^\s*"+k+r":\s*(\d+)", sec("battery"), int)
    for k in ("AC", "USB"):
        battery[k] = one(r"^\s*"+k+r" powered:\s*(true|false)", sec("battery"), lambda s:s=="true")
    states = collections.Counter()
    for l in sections.get("ps", []):
        f = l.split()
        if len(f) >= 2 and f[0] == uid:
            states[f[1][0]] += 1
    wake = sec("power")
    locks = wake.partition("Wake Locks:")[2].split("Suspend Blockers:")[0]
    own = re.compile(re.escape(PKG) + r"|(?<!\d)"+re.escape(uid)+r"(?!\d)") if uid else re.compile(re.escape(PKG))
    lock_count = sum("PARTIAL_WAKE_LOCK" in l and bool(own.search(l)) for l in locks.splitlines()) if locks else None
    # A present Wake Locks section with zero entries is positive evidence of no lock.
    if "Wake Locks:" in wake and lock_count is None: lock_count = 0
    window = sec("window")
    sample = dict(t=int(t), phase=phase, tag=tag,
        heartbeat_last=peak(int(l) for l in sections.get("heartbeat", []) if l.strip().isdigit()),
        host_process_count=sum(states.values()), host_ps_states=dict(states),
        curProcState=uniq(int(v) for v in re.findall(r"\bcurProcState=(\d+)", sec("activity"))),
        isFrozen=uniq(v=="true" for v in re.findall(r"\bisFrozen=(true|false)", sec("activity"))),
        battery=battery, thermal_status=one(r"Thermal Status:\s*(\d+)", sec("thermal"), int),
        power=dict(mWakefulness=one(r"mWakefulness=(\w+)", wake), partial_wake_lock_count=lock_count),
        deviceidle=dict(mState=one(r"\bmState=(\w+)", sec("idle")), mLightState=one(r"\bmLightState=(\w+)", sec("idle"))),
        keyguard_showing=one(r"isKeyguardShowing=(true|false)", window, lambda s:s=="true"),
        main_focused=bool(re.search(r"mFocusedApp=.*?com\.jacksonlin\.labs\.appos/\.Main(?:\s|})", window)))
    if memfile:
        sample["pss_total_mb"], sample["main_gpumem_mb"] = memory(load(memfile))
        sample["mem_file"] = Path(memfile).name
    print(json.dumps(sample, ensure_ascii=False))
elif mode == "events":
    path, out, uid = args
    user, appid = divmod(int(uid), 100000) if uid.isdigit() else (-1, -1)
    identities = [re.escape(PKG)]
    if uid.isdigit():
        identities += [r"\buid[= :]+"+uid+r"(?!\d)", r":"+uid+r":", rf"\bu{user}a{appid-10000}\b"]
    own = re.compile("|".join(identities))
    event = re.compile(r"freeze|frozen|unfroze|kill|phantom|lmkd|am_kill", re.I)
    package = re.compile(r"(?<![\w.])[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_$]+)+")
    kept = []
    for line in Path(path).read_text(errors="replace").splitlines():
        if own.search(line) and event.search(line):
            kept.append(package.sub(lambda m: m[0] if m[0] == PKG or m[0].startswith(PKG+".") else "(pkg)", line))
    Path(out).write_text("".join(l+"\n" for l in kept))
    Path(path).unlink()
else:
    raise ValueError("unknown engine mode: " + mode)
PY
}

with_timeout() { local secs=$1; shift; perl -e 'alarm shift; exec @ARGV or exit 127' "$secs" "$@"; }
h() {
    local budget=30
    # A wait's dynamically scoped deadline also caps each individual adb command.
    if [[ -n ${ADB_DEADLINE:-} ]]; then
        budget=$((ADB_DEADLINE-SECONDS))
        ((budget>0)) || return 124
        ((budget>30)) && budget=30
    fi
    with_timeout "$budget" "$ADB" -s "$SERIAL" "$@"
}
g() { with_timeout 30 "$ADB" -s "$GUEST" "$@"; }
log() { printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" | tee -a "$OUT/longrun.txt"; }
now() { h shell date +%s 2>/dev/null | tr -d '\r'; }
record() { engine update "$OUT" "$@"; }
launch() { h shell am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n "$PACKAGE/.Main" > /dev/null 2>&1; }
heartbeat() { h exec-out run-as "$PACKAGE" cat files/guest/rw/metadata/appos-longrun-hb 2>/dev/null | tr -d '\r'; }
hb_count() { heartbeat | awk '/^[0-9]+$/ {n++} END {print n+0}'; }
count() { h shell ps -A -o UID 2>/dev/null | tr -d '\r' | awk -v u="$APP_UID" '$1==u {n++} END {print n+0}'; }
poll_pause() {
    local left=$(($1-SECONDS)) step=${2:-3}
    ((left>0)) || return 0
    ((left<step)) && step=$left
    sleep "$step"
}

wait_online() {
    local deadline=$((SECONDS+600)) state announced=0
    local ADB_DEADLINE=$deadline
    while ((SECONDS < deadline)); do
        state=$(h get-state 2>/dev/null | tr -d '\r') || state=
        [[ $state == device ]] && return 0
        if (( ! announced )); then log "WAIT reconnect $SERIAL"; announced=1; fi
        poll_pause "$deadline"
    done
    log "TIMEOUT reconnect $SERIAL (600 s)"; return 1
}
wait_unlock() {
    local deadline=$((SECONDS+1800)) window power announced=0
    local ADB_DEADLINE=$deadline
    while ((SECONDS < deadline)); do
        window=$(h shell dumpsys window 2>/dev/null) || window=
        power=$(h shell dumpsys power 2>/dev/null) || power=
        if [[ $window == *isKeyguardShowing=false* && $window != *isKeyguardShowing=true* && $power == *mWakefulness=Awake* ]]; then return 0; fi
        if (( ! announced )); then log "WAIT_USER unlock $SERIAL"; announced=1; fi
        poll_pause "$deadline"
    done
    UNLOCK_TIMED_OUT=1
    log "TIMEOUT unlock $SERIAL (1800 s)"; return 1
}
wait_heartbeat() {
    local deadline=$((SECONDS+5)) n
    local ADB_DEADLINE=$deadline
    while ((SECONDS < deadline)); do
        n=$(hb_count) || n=0
        ((n>=3)) && return 0
        poll_pause "$deadline" 1
    done
    log 'FAIL heartbeat (5 s)'; return 1
}
cold_boot() {
    local start t boot='' deadline
    log 'cold launch force-stop; wait 3 s'
    h shell am force-stop "$PACKAGE" >/dev/null 2>&1 || return 1
    sleep 3
    start=$(h shell date +%s.%N | tr -d '\r')
    [[ $start =~ ^[0-9]+\.[0-9]+$ ]] || { log 'FAIL device nanosecond clock'; return 1; }
    record boot start "$start" || return 1
    deadline=$((SECONDS+300))
    local ADB_DEADLINE=$deadline
    # The guest's console (files/instance.log, rewritten at each instance start) carries init's
    # "processing action (sys.boot_completed=1)" (Smoke.COMPLETED). The old boot's log is removed
    # first; boot_completed_s is the device clock when the line is first seen, polled every 1 s.
    h shell run-as "$PACKAGE" rm -f files/instance.log >/dev/null 2>&1 || :
    launch || { log 'FAIL LAUNCHER start'; return 1; }
    while ((SECONDS < deadline)); do
        if h shell run-as "$PACKAGE" grep -q -F "'init: processing action (sys.boot_completed=1)'" files/instance.log 2>/dev/null; then
            t=$(h shell date +%s.%N | tr -d '\r')
            [[ $t =~ ^[0-9]+\.[0-9]+$ ]] && boot=$(awk -v a="$start" -v b="$t" 'BEGIN{printf "%.3f", b-a}')
            break
        fi
        poll_pause "$deadline" 1
    done
    [[ -n $boot ]] || { log 'TIMEOUT boot_completed (300 s)'; return 1; }
    t=$(now)
    [[ $t =~ ^[0-9]+$ ]] || return 1
    record boot end "$t" boot_completed_s "$boot" || return 1
    log "boot_completed_s=$boot"
}
wait_guest_processes() {
    local deadline=$((SECONDS+300)) n
    local ADB_DEADLINE=$deadline
    while ((SECONDS < deadline)); do
        n=$(count) || n=0
        if ((n>=60)); then log "guest processes=$n"; return 0; fi
        poll_pause "$deadline"
    done
    log 'TIMEOUT guest processes >=60 (300 s)'; return 1
}
return_from_bg() {
    local n0 ret deadline answer=null t n
    n0=$(hb_count); ret=$(now)
    [[ $ret =~ ^[0-9]+$ ]] || return 1
    log 'bg returning through LAUNCHER'
    deadline=$((SECONDS+30))
    local ADB_DEADLINE=$deadline
    launch || return 1
    while ((SECONDS < deadline)); do
        n=$(hb_count) || n=0
        if ((n>n0)); then
            t=$(now)
            [[ $t =~ ^[0-9]+$ ]] && answer=$((t-ret))
            break
        fi
        poll_pause "$deadline" 1
    done
    [[ $answer == null ]] && log 'TIMEOUT bg return heartbeat (30 s)'
    record bg return_heartbeat_s "$answer" || return 1
    log "bg return_heartbeat_s=$answer"
}

# Self-contained release-smoke UI helpers: no source of release-smoke and no credentials.
ui_dump() {
    h shell rm -f /data/local/tmp/appos-longrun-ui.xml >/dev/null 2>&1 || :
    h shell uiautomator dump /data/local/tmp/appos-longrun-ui.xml >/dev/null 2>&1 || return 1
    h exec-out cat /data/local/tmp/appos-longrun-ui.xml >"$OUT/.scratch/ui.xml" 2>/dev/null || return 1
    engine ui "$OUT/.scratch/ui.xml" sanitize ''
}
ui_find() { engine ui "$OUT/.scratch/ui.xml" find "$1" 2>/dev/null; }
ui_node() { engine ui "$OUT/.scratch/ui.xml" node "$1" 2>/dev/null; }
ui_tap() {
    local at x y
    at=$(ui_find "$1") || return 1
    read -r x y <<<"$at"
    log "UI tap $1"
    h shell input tap "$x" "$y" >/dev/null 2>&1
}
dev_dialog() { engine ui "$OUT/.scratch/ui.xml" dialog '' 2>/dev/null; }
dev_dump() {
    local at x y
    ui_dump || return 1
    if at=$(engine ui "$OUT/.scratch/ui.xml" notice '' 2>/dev/null); then
        read -r x y <<<"$at"
        h shell input tap "$x" "$y" >/dev/null 2>&1 || :
        log 'UI closed compatibility notice'; sleep 1; return 1
    fi
}
clip_scroll() {
    local w hgt rot tmp
    read -r w hgt < <(h shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    [[ -n $w && -n $hgt ]] || return 1
    rot=$(h shell dumpsys window displays 2>/dev/null | sed -n 's/.*mCurrentRotation=\(ROTATION_[0-9]*\).*/\1/p' | head -n 1)
    if [[ $rot == ROTATION_90 || $rot == ROTATION_270 ]]; then tmp=$w; w=$hgt; hgt=$tmp; fi
    if [[ $1 == down ]]; then h shell input swipe "$((w/2))" "$((hgt*3/4))" "$((w/2))" "$((hgt/4))" 400 >/dev/null
    else h shell input swipe "$((w/2))" "$((hgt/4))" "$((w/2))" "$((hgt*3/4))" 400 >/dev/null; fi
    sleep 1
}
clip_find() {
    local i
    for ((i=0; i<10; i++)); do
        dev_dump || { sleep 1; continue; }
        # node includes disabled controls, needed to distinguish missing from unavailable.
        ui_node "$PACKAGE:id/$1" >/dev/null && return 0
        if ((i<4)); then clip_scroll down; else clip_scroll up; fi
    done
    return 1
}
clip_switch() { local n; n=$(ui_node "$PACKAGE:id/$1") || return 1; printf '%s\n' "${n%% *}"; }
clip_set_switch() {
    local i current
    for ((i=0; i<5; i++)); do
        clip_find "$1" || continue
        current=$(clip_switch "$1") || continue
        [[ $current == "$2" ]] && return 0
        ui_tap "$PACKAGE:id/$1" || return 1
        sleep 1
    done
    return 1
}
data_toggle_at() {
    local w hgt d
    read -r w hgt < <(h shell wm size | tr -d '\r' | sed -n 's/.*: \([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -n 1)
    d=$(h shell wm density | tr -d '\r' | sed -n 's/.*: \([0-9]*\)$/\1/p' | tail -n 1)
    [[ -n $w && -n $d ]] || return 1
    h shell input tap "$((w-32*d/160))" "$((32*d/160))" >/dev/null
}
clip_to_settings() {
    local i fails=0
    log 'UI to settings'
    for ((i=0; i<15; i++)); do
        if ! dev_dump; then
            fails=$((fails+1)); ((fails%3 == 0)) && data_toggle_at
            sleep 2; continue
        fi
        if ui_find "$PACKAGE:id/settings_topbar" >/dev/null ||
                ui_find "$PACKAGE:id/data_reset" >/dev/null || ui_find "$PACKAGE:id/devmode_switch" >/dev/null ||
            ui_find "$PACKAGE:id/clipboard_to_guest" >/dev/null || ui_find "$PACKAGE:id/settings_about" >/dev/null; then return 0; fi
        ui_tap "$PACKAGE:id/panel_settings" || ui_tap "$PACKAGE:id/panel_toggle" || :
        sleep 2
    done
    return 1
}
clip_to_display() {
    local i focus
    log 'UI to display'
    h shell input keyevent KEYCODE_BACK >/dev/null 2>&1 || return 1
    for ((i=0; i<10; i++)); do
        sleep 1
        focus=$(h shell dumpsys window 2>/dev/null | tr -d '\r' | sed -n 's/.*mFocusedApp=ActivityRecord{[^ ]* [^ ]* \([^ }]*\).*/\1/p' | head -n 1)
        [[ $focus == "$PACKAGE/.Main" ]] && { sleep 2; return 0; }
    done
    return 1
}
dev_guest_id() {
    local i out
    for ((i=0; i<$1; i++)); do
        # Poke the developer command text, as release-smoke does, to keep Settings awake.
        ui_tap "$PACKAGE:id/devmode_command" >/dev/null 2>&1 || :
        with_timeout 15 "$ADB" connect "$GUEST" >>"$OUT/guest-adb.txt" 2>&1 || :
        if out=$(g shell id 2>>"$OUT/guest-adb.txt" | tr -d '\r') && [[ $out == uid=* ]]; then printf '%s\n' "$out"; return 0; fi
        with_timeout 10 "$ADB" disconnect "$GUEST" >>"$OUT/guest-adb.txt" 2>&1 || :
        sleep 2
    done
    return 1
}
set_keep_awake() {
    local wanted=$1
    clip_to_settings || return 1
    if ! clip_find keep_awake; then log 'keep_awake switch missing'; clip_to_display; return $?; fi
    if clip_find run_in_background && [[ $(clip_switch run_in_background) == false ]]; then
        log 'run_in_background is off (unchanged)'
        if [[ $wanted == true ]]; then log 'keep_awake unavailable while run_in_background is off'; clip_to_display; return $?; fi
    fi
    clip_set_switch keep_awake "$wanted" || return 1
    KEEP_CHANGED=$wanted
    log "keep_awake=$wanted"
    clip_to_display
}
prepare() {
    local node text port out i
    log 'prepare developer mode'
    clip_to_settings || { log 'FAIL settings page'; return 1; }
    clip_find devmode_switch || { log 'FAIL devmode_switch'; return 1; }
    if ! ui_node "$PACKAGE:id/devmode_command" >/dev/null; then
        ui_tap "$PACKAGE:id/devmode_switch" || return 1
        for ((i=0; i<10; i++)); do
            sleep 1
            dev_dump || continue
            dev_dialog >/dev/null && break
        done
        if ! dev_dialog >/dev/null || ! ui_tap android:id/button1; then
            log 'FAIL developer confirmation dialog'; return 1
        fi
    fi
    clip_find devmode_command || { log 'FAIL developer command'; return 1; }
    node=$(ui_node "$PACKAGE:id/devmode_command") || return 1
    text=${node#*$'\t'}
    [[ $text =~ ^adb\ connect\ 127\.0\.0\.1:([0-9]+)$ ]] || { log 'FAIL developer port'; return 1; }
    port=${BASH_REMATCH[1]}
    LOCAL_PORT=$(h forward tcp:0 "tcp:$port" | tr -d '\r') || return 1
    [[ $LOCAL_PORT =~ ^[0-9]+$ ]] || return 1
    GUEST=127.0.0.1:$LOCAL_PORT
    dev_guest_id 10 >/dev/null || { log 'FAIL guest adb connect'; return 1; }
    log 'guest adb root'
    g root >>"$OUT/guest-adb.txt" 2>&1 || :
    sleep 3
    out=
    for ((i=0; i<12; i++)); do
        with_timeout 10 "$ADB" disconnect "$GUEST" >>"$OUT/guest-adb.txt" 2>&1 || :
        out=$(dev_guest_id 1) || out=
        [[ $out == uid=0\(* ]] && break
        out=; sleep 3
    done
    [[ -n $out ]] || { log 'FAIL guest root'; return 1; }
    HB_STARTED=1
    HB_PID=$(g shell "rm -f /metadata/appos-longrun-hb; setsid sh -c 'while :; do date +%s; sleep 1; done >>/metadata/appos-longrun-hb' </dev/null >/dev/null 2>&1 & echo \$!" 2>>"$OUT/guest-adb.txt" | tr -d '\r') || return 1
    [[ $HB_PID =~ ^[0-9]+$ ]] || { log 'FAIL heartbeat pid'; return 1; }
    wait_heartbeat || return 1
    log 'heartbeat started; opening guest WebView about:blank'
    g shell am start -W -a android.intent.action.VIEW -d about:blank -n org.chromium.webview_shell/.WebViewBrowserActivity > /dev/null 2>&1 || return 1
    # Already on Settings after connecting: set_keep_awake also tolerates this page.
    set_keep_awake false
}

sample() {
    local phase=$1 tag=$2 force_mem=${3:-0} t memfile='' n
    wait_online || return 1
    t=$(now); [[ $t =~ ^[0-9]+$ ]] || { log 'FAIL device clock'; return 1; }
    if ((force_mem || t-LAST_MEM >= MEM_EVERY)); then
        MEM_N=$((MEM_N+1)); n=$MEM_N
        memfile=$OUT/mem-$phase-$n.json
        log "mem-probe $phase-$n"
        # Keep mem-probe's own scratch files within this run too; no external temp writes.
        if ! TMPDIR="$OUT/.scratch" with_timeout 150 bash tools/mem-probe.sh "$SERIAL" --tag "$phase-$n" \
            --out "$memfile" --guest "$GUEST" --raw "$OUT/raw" >>"$OUT/mem-probe.txt" 2>&1; then
            # Not fatal: a guest in Doze or a slow probe must not end hours of sampling.
            log "FAIL mem-probe $phase-$n (continuing)"; memfile=''
        fi
        LAST_MEM=$t
    fi
    t=$(now); [[ $t =~ ^[0-9]+$ ]] || return 1
    # These dumps are transient: only parsed values persist. No foreign package names are
    # copied into samples.jsonl, and .scratch is removed on every exit path.
    {
        printf '## heartbeat\n'; heartbeat | tail -n 1
        printf '## ps\n'; h shell ps -A -o UID,STAT 2>/dev/null | awk -v u="$APP_UID" '$1==u'
        printf '## activity\n'; h shell dumpsys activity processes "$PACKAGE" 2>/dev/null
        printf '## battery\n'; h shell dumpsys battery 2>/dev/null
        printf '## thermal\n'; h shell dumpsys thermalservice 2>/dev/null
        printf '## power\n'; h shell dumpsys power 2>/dev/null
        printf '## idle\n'; h shell dumpsys deviceidle 2>/dev/null
        printf '## window\n'; h shell dumpsys window 2>/dev/null
    } >"$OUT/.scratch/sample"
    engine sample "$OUT/.scratch/sample" "$t" "$phase" "$tag" "$APP_UID" "$memfile" >>"$OUT/samples.jsonl" || return 1
    log "sample $phase $tag t=$t"
}
phase_loop() {
    local phase=$1 duration=$2 start t next end watchdog
    start=$(now); [[ $start =~ ^[0-9]+$ ]] || return 1
    record "$phase" start "$start" secs_planned "$duration" || return 1
    log "phase $phase start=$start planned=$duration"
    sample "$phase" before 1 || return 1
    next=$((start+SAMPLE_SECS))
    # Device time defines the window; the wall-clock guard bounds a stopped/reset clock.
    watchdog=$((SECONDS+duration+900))
    while :; do
        ((SECONDS < watchdog)) || { log "TIMEOUT phase $phase device clock"; return 1; }
        wait_online || return 1
        t=$(now); [[ $t =~ ^[0-9]+$ ]] || return 1
        ((t >= start+duration)) && break
        if ((t >= next)); then
            sample "$phase" "t+$((t-start))" || return 1
            next=$((start+((t-start)/SAMPLE_SECS+1)*SAMPLE_SECS))
        else
            end=$((next-t)); ((end>5)) && end=5
            ((end>start+duration-t)) && end=$((start+duration-t))
            ((end>0)) && sleep "$end"
        fi
    done
    sample "$phase" end 1 || return 1
    end=$(now); [[ $end =~ ^[0-9]+$ ]] || return 1
    record "$phase" end "$end" || return 1
    log "phase $phase end=$end window=$((end-start))"
}
restore_doze() {
    if ((IDLE_CHANGED)); then
        h shell dumpsys deviceidle unforce >/dev/null 2>&1 || { log 'FAIL deviceidle unforce'; return 1; }
        IDLE_CHANGED=0
    fi
    if ((BATTERY_CHANGED)); then
        h shell dumpsys battery reset >/dev/null 2>&1 || { log 'FAIL battery reset'; return 1; }
        BATTERY_CHANGED=0
    fi
}
off_phase() {
    local phase=$1 wanted=$2
    set_keep_awake "$wanted" || return 1
    if ((FORCE_DOZE)); then
        BATTERY_CHANGED=1
        h shell dumpsys battery unplug >/dev/null 2>&1 || return 1
    fi
    log "$phase KEYCODE_SLEEP"
    h shell input keyevent KEYCODE_SLEEP >/dev/null 2>&1 || return 1
    if ((FORCE_DOZE)); then
        IDLE_CHANGED=1
        sleep 3
        if h shell dumpsys deviceidle force-idle deep >"$OUT/.scratch/idle" 2>&1; then log "$phase forced deep idle: $(tr -d '\r' <"$OUT/.scratch/idle" | head -n 1)"
        else log "$phase force-idle failed: $(tr -d '\r' <"$OUT/.scratch/idle" | head -n 1)"; fi
    fi
    # The host's own adb traffic wakes the phone: sample the screen-off phases sparsely
    # (every 300 s, memory only at the start and end) so the samples do not keep it awake.
    local keep_sample=$SAMPLE_SECS keep_mem=$MEM_EVERY
    SAMPLE_SECS=$OFF_SAMPLE_SECS MEM_EVERY=999999
    phase_loop "$phase" "$OFF_SECS"; local rc=$?
    SAMPLE_SECS=$keep_sample MEM_EVERY=$keep_mem
    ((rc==0)) || return 1
    h shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || return 1
    restore_doze || return 1
    wait_unlock || return 3
    launch || return 1
    [[ $wanted == true ]] && { set_keep_awake false || return 1; }
    return 0
}

cleanup() {
    local code=$? battery tomb
    trap - EXIT INT TERM HUP
    log "cleanup exit=$code"
    restore_doze || { ((code==0)) && code=5; }
    if [[ $KEEP_CHANGED == true ]]; then
        # Never tap through a lock screen; leave a clear note if restoring UI is impossible.
        if (( ! UNLOCK_TIMED_OUT )) && wait_unlock && launch && set_keep_awake false; then :
        else log 'FAIL cleanup keep_awake reset'; ((code==0)) && code=5; fi
    fi
    if ((HB_STARTED)); then
        with_timeout 10 "$ADB" connect "$GUEST" >/dev/null 2>&1 || :
        if [[ $HB_PID =~ ^[0-9]+$ ]]; then
            g shell kill "$HB_PID" >/dev/null 2>&1 || { log 'FAIL heartbeat stop'; ((code==0)) && code=5; }
        else
            g shell 'pkill -f appos-longrun-hb' >/dev/null 2>&1 || { log 'FAIL heartbeat stop'; ((code==0)) && code=5; }
        fi
        # run-as reads the whole file even if guest adb stopped answering in Doze.
        heartbeat >"$OUT/heartbeat.txt" || { log 'FAIL heartbeat copy'; ((code==0)) && code=5; }
    fi
    if [[ -n $GUEST ]]; then
        tomb=$(g shell 'test -d /data/tombstones && ls /data/tombstones | wc -l' 2>/dev/null | tr -d '\r ')
        [[ $tomb =~ ^[0-9]+$ ]] && record _meta tombstones "$tomb"
        with_timeout 10 "$ADB" disconnect "$GUEST" >/dev/null 2>&1 || :
    fi
    [[ -n $LOCAL_PORT ]] && h forward --remove "tcp:$LOCAL_PORT" >/dev/null 2>&1 || :
    if [[ -n $LOG_SINCE ]]; then
        h logcat -d -b all -v threadtime -T "$LOG_SINCE" >"$OUT/.scratch/logcat" 2>/dev/null || :
        engine events "$OUT/.scratch/logcat" "$OUT/host-events.txt" "$APP_UID" || { ((code==0)) && code=5; }
    fi
    battery=$(h shell dumpsys battery 2>/dev/null | sed -n 's/^ *level: *\([0-9]*\).*/\1/p' | head -n 1)
    [[ $battery =~ ^[0-9]+$ ]] && record _meta battery_end "$battery"
    source tools/evidence-filter.sh
    evidence_filter "$APP_UID" "$OUT/raw" >/dev/null || { log 'FAIL evidence_filter'; code=5; }
    record _meta run_exit "$code" || code=5
    # Any mem-probe killed by timeout may have left its private temporary tree behind.
    rm -rf -- "$OUT/.scratch"
    engine summarize "$OUT" || { log 'FAIL summarize'; code=5; }
    log "finished $OUT"
    printf 'exit=%s\n' "$code"
    exit "$code"
}

parse_options() {
    FG_SECS=7200 BG_SECS=7200 OFF_SECS=1800 SAMPLE_SECS=60 MEM_EVERY=900 FORCE_DOZE=1 OFF_SAMPLE_SECS=${LONGRUN_OFF_SAMPLE_SECS:-300}
    PHASES=fg,bg,off-nowl,off-wl
    while (($#)); do
        case $1 in
            --fg-secs|--bg-secs|--off-secs|--sample-secs|--mem-every)
                [[ $# -ge 2 && $2 =~ ^[0-9]+$ && ${#2} -le 7 ]] || return 2
                local value=$((10#$2)); ((value>0)) || return 2
                case $1 in
                    --fg-secs) FG_SECS=$value;; --bg-secs) BG_SECS=$value;; --off-secs) OFF_SECS=$value;;
                    --sample-secs) SAMPLE_SECS=$value;; --mem-every) MEM_EVERY=$value;;
                esac
                shift 2;;
            --no-doze-force) FORCE_DOZE=0; shift;;
            --phases) [[ $# -ge 2 ]] || return 2; PHASES=$2; shift 2;;
            *) return 2;;
        esac
    done
    local phase seen=,
    [[ -n $PHASES && $PHASES != ,* && $PHASES != *, && $PHASES != *,,* ]] || return 2
    local selected; IFS=, read -r -a selected <<<"$PHASES"
    for phase in "${selected[@]}"; do
        case $phase in fg|bg|off-nowl|off-wl) ;; *) return 2;; esac
        [[ $seen != *",$phase,"* ]] || return 2
        seen+=$phase,
    done
}
run() {
    SERIAL=$1 LABEL=$2; shift 2
    [[ $LABEL =~ ^[a-zA-Z0-9_.-]+$ && $LABEL != . && $LABEL != .. ]] || { usage; return 2; }
    parse_options "$@" || { usage; return 2; }
    local base=${LONGRUN_DIR:-research/m8/longrun} day n=1 prefix state ppk prop model battery thermal t phase rc
    day=$(date +%Y%m%d)
    mkdir -p -- "$base" || return 2
    prefix=$base/$LABEL-$day-run
    # mkdir is the reservation: two simultaneous invocations cannot overwrite a run.
    while ! mkdir -- "$prefix$n" 2>/dev/null; do
        [[ -d $prefix$n ]] || return 2
        n=$((n+1))
    done
    OUT=$(cd -- "$prefix$n" && pwd)
    mkdir -p "$OUT/raw" "$OUT/.scratch" || return 2
    GUEST='' LOCAL_PORT='' APP_UID='' LOG_SINCE='' HB_PID='' KEEP_CHANGED=false
    IDLE_CHANGED=0 BATTERY_CHANGED=0 HB_STARTED=0 LAST_MEM=0 MEM_N=0 UNLOCK_TIMED_OUT=0
    if ! ADB=$(command -v adb); then ADB="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"; fi
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    engine init "$OUT" "$SERIAL" "$LABEL" "$FG_SECS" "$BG_SECS" "$OFF_SECS" || exit 2
    log "run serial=$SERIAL label=$LABEL phases=$PHASES out=$OUT"
    state=$(h get-state 2>/dev/null | tr -d '\r') || state=
    [[ $state == device ]] || { log 'FAIL device offline'; exit 3; }
    wait_unlock || exit 3
    model=$(h shell getprop ro.product.model | tr -d '\r')
    record _meta model "$model"
    ppk=$(h shell settings get global settings_enable_monitor_phantom_procs | tr -d '\r') || { log 'FAIL PPK setting read'; exit 3; }
    prop=$(h shell getprop persist.sys.fflag.override.settings_enable_monitor_phantom_procs | tr -d '\r') || { log 'FAIL PPK property read'; exit 3; }
    log "model=$model PPK global=$ppk property=$prop"
    [[ -z $ppk || $ppk == null ]] && ppk=${prop:-true}
    if [[ $(tr '[:upper:]' '[:lower:]' <<<"$ppk") == true ]]; then log 'PPK on'; exit 4; fi
    APP_UID=$(h shell pm list packages -U "$PACKAGE" | tr -d '\r' | sed -n "s/^package:$PACKAGE uid:\([0-9]*\).*/\1/p" | head -n 1)
    [[ $APP_UID =~ ^[0-9]+$ ]] || { log 'FAIL App uid missing'; exit 5; }
    battery=$(h shell dumpsys battery | tr -d '\r' | awk '/^ *(level|AC powered|USB powered):/ {printf "%s;",$0}')
    thermal=$(h shell dumpsys thermalservice | tr -d '\r' | sed -n 's/.*Thermal Status: *\([0-9]*\).*/\1/p' | head -n 1)
    log "preflight battery=$battery thermal=$thermal"
    t=$(sed -n 's/.*level: *\([0-9]*\).*/\1/p' <<<"$battery")
    [[ $t =~ ^[0-9]+$ ]] && record _meta battery_start "$t"
    LOG_SINCE=$(h shell "date '+%m-%d %H:%M:%S.000'" | tr -d '\r')
    cold_boot && wait_guest_processes || exit 5
    prepare || { log 'FAIL preparation'; exit 5; }
    local selected; IFS=, read -r -a selected <<<"$PHASES"
    for phase in "${selected[@]}"; do
        wait_online || exit 5
        case $phase in
            fg) if ! launch || ! phase_loop fg "$FG_SECS"; then log 'FAIL fg'; exit 5; fi;;
            bg)
                log 'bg HOME, Settings, Dialer'
                h shell input keyevent KEYCODE_HOME >/dev/null 2>&1 || exit 5
                sleep 2
                h shell am start -a android.settings.SETTINGS >/dev/null 2>&1 || exit 5
                sleep 3
                h shell am start -a android.intent.action.DIAL >/dev/null 2>&1 || exit 5
                sleep 2
                phase_loop bg "$BG_SECS" || exit 5
                wait_unlock || exit 3
                return_from_bg || exit 5;;
            off-nowl|off-wl)
                if [[ $phase == off-wl ]]; then off_phase "$phase" true; else off_phase "$phase" false; fi
                rc=$?
                if ((rc)); then log "FAIL $phase"; ((rc==3)) && exit 3; exit 5; fi;;
        esac
    done
    exit 0
}

[[ $# -ge 1 ]] || { usage; exit 2; }
case $1 in
    summarize) [[ $# == 2 && -d $2 ]] || { usage; exit 2; }; engine summarize "$2";;
    --verify)
        [[ $# == 2 && ( $2 == pixel5 || $2 == pixel7 ) ]] || { usage; exit 2; }
        engine verify "${LONGRUN_DIR:-research/m8/longrun}" "$2";;
    --self-test)
        [[ $# == 1 ]] || { usage; exit 2; }
        TEST_TMP=$(mktemp -d "$ROOT/.longrun-selftest.XXXXXX") || exit 1
        trap 'rm -rf -- "$TEST_TMP"' EXIT
        engine selftest "$TEST_TMP" "$SELF";;
    run) [[ $# -ge 3 ]] || { usage; exit 2; }; shift; run "$@";;
    both)
        [[ $# -ge 3 ]] || { usage; exit 2; }
        S5=$2 S7=$3; shift 3
        parse_options "$@" || { usage; exit 2; }
        bash "$SELF" run "$S5" pixel5 "$@" & P5=$!
        bash "$SELF" run "$S7" pixel7 "$@" & P7=$!
        # Signals still let each child's EXIT trap finish its own cleanup.
        trap 'kill -TERM "$P5" "$P7" 2>/dev/null || :' INT TERM HUP
        R5=0 R7=0
        wait_child() {
            local child=$1 rc
            while :; do
                wait "$child"; rc=$?
                kill -0 "$child" 2>/dev/null || return "$rc"
            done
        }
        wait_child "$P5" || R5=$?
        wait_child "$P7" || R7=$?
        trap - INT TERM HUP
        RC=$R5; ((RC==0)) && RC=$R7
        printf 'exit=%s\n' "$RC"; exit "$RC";;
    *) usage; exit 2;;
esac
