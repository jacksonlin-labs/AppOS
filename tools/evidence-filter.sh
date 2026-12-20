#!/usr/bin/env bash
# M6-14: what a device run keeps as evidence is the App's and its guest's own, never the
# host's other apps'. tools/device-run.sh and tools/release-smoke.sh source this file and
# call evidence_filter on their run directory once every check has read its data, so the
# checks read exactly what they read before; only the kept copies are cut down.
#
#   logcat*.txt   audit lines (avc / type=1400) only when they are the App's: app=com.jacksonlin.labs.appos
#                 (or app=dev.appos.m1, its name before M8-07, in older evidence),
#                 or the App uid's SELinux categories (its guest's processes; their app= field,
#                 which the host's auditd fills from its own pid table and often names some other
#                 package, is replaced by app=(not-kept)); the rest of the audit lines go.
#                 AppsFilter lines and any other line with a foreign app= go. In lines of the
#                 host's own tags, Java-style package names other than dev.appos.*,
#                 com.jacksonlin.labs.appos.*, android.*, com.android.* and the runtime's
#                 are replaced by (pkg).
#   package*.txt  only the "Package [com.jacksonlin.labs.appos]" (or "[dev.appos.m1]") section of dumpsys package.
#   netstat*.txt  snapshots ("== <source>" sections of netstat -ltn / -lun and /proc/net/<proto>):
#                 /proc/net rows of the App's uid, netstat rows whose protocol and ports match one
#                 of those; every section says how many rows were not kept.
#
# Direct use (self-check): bash tools/evidence-filter.sh <app-uid> <file|dir>...
# Every file is rewritten in place; running it twice changes nothing.
EVIDENCE_FILTER_PY='
import os, re, sys

# M8-11: the App before M8-07 was dev.appos.m1; older evidence carries that name.
PKGS = ("com.jacksonlin.labs.appos", "dev.appos.m1")
uid = sys.argv[1]
targets = sys.argv[2:]

cats = None
if uid.isdigit() and int(uid) % 100000 >= 10000:
    appid = int(uid) % 100000 - 10000
    user = int(uid) // 100000
    cats = "c%d,c%d,c%d,c%d" % (appid & 0xFF, 256 + ((appid >> 8) & 0xFF), 512 + (user & 0xFF), 768 + ((user >> 8) & 0xFF))

TAG = re.compile(r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+ +\d+ +\d+ [VDIWEFS] (.*?) *: ")
AUDIT = re.compile(r"avc: +(denied|granted)|type=1400|type=1300")
APP = re.compile(r"\bapp=([^ ]+)")
SCON = re.compile(r"\bscontext=u:r:[a-z0-9_]+:s0(?::(c[0-9,c]+))?")
OWN_TAG = re.compile(r"^(M1|M1-ERR|AppOSGfx|gfxstream|libappos.*|dev\.appos\..*)$")
JPKG = re.compile(r"(?<![A-Za-z0-9_.$])[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_$]+){2,}")
ALLOW = ("dev.appos.", "com.jacksonlin.labs.appos.", "android.", "com.android.", "java.", "javax.", "dalvik.", "libcore.",
         "kotlin.", "androidx.", "sun.", "org.json.", "org.xml.", "org.w3c.", "vendor.", "hardware.",
         "persist.", "ro.", "sys.", "debug.", "ctl.", "vold.")

def redact(text):
    def one(m):
        word = m.group(0)
        return word if word in PKGS or word.startswith(ALLOW) else "(pkg)"
    return JPKG.sub(one, text)

def logcat(lines):
    out, dropped = [], 0
    for line in lines:
        m = TAG.match(line)
        tag = m.group(1) if m else ""
        own_tag = bool(OWN_TAG.match(tag))
        apps = APP.findall(line)
        if AUDIT.search(line):
            sc = SCON.search(line)
            ours_cat = cats is not None and sc is not None and sc.group(1) == cats
            if apps and all(a in PKGS for a in apps):
                out.append(line)
            elif ours_cat:
                out.append(APP.sub(lambda a: a.group(0) if a.group(1) in PKGS else "app=(not-kept)", line))
            else:
                dropped += 1
            continue
        if tag == "AppsFilter" or any(a not in PKGS for a in apps):
            dropped += 1
            continue
        out.append(line if own_tag else redact(line))
    return out, dropped

def package(lines):
    out, inside = [], False
    heads = tuple("  Package [" + p + "]" for p in PKGS)
    for line in lines:
        if line.startswith(heads):
            inside = True
            out.append(line)
            continue
        if inside:
            indent = len(line) - len(line.lstrip(" "))
            if line.strip() and indent <= 2:
                inside = False
                continue
            out.append(line)
    return out, None

def port_hex(text):
    try:
        return int(text, 16)
    except ValueError:
        return None

def snapshot(lines):
    sections, order, name = {}, [], None
    pre = []
    for line in lines:
        if line.startswith("== "):
            name = line[3:].strip()
            order.append(name)
            sections[name] = []
        elif name is None:
            pre.append(line)
        else:
            sections[name].append(line)
    owned = set()
    for name in order:
        if not name.startswith("/proc/net/"):
            continue
        proto = name[len("/proc/net/"):]
        base = "tcp" if proto.startswith("tcp") else "udp" if proto.startswith("udp") else proto
        for row in sections[name]:
            f = row.split()
            if len(f) > 7 and f[0].endswith(":") and f[7] == uid:
                lp = port_hex(f[1].rpartition(":")[2])
                rp = port_hex(f[2].rpartition(":")[2])
                owned.add((base, lp, rp))
    out = []
    for name in order:
        rows = sections[name]
        kept, cut = [], 0
        for row in rows:
            f = row.split()
            if row.startswith("# evidence-filter:"):
                prior = row.split()[2]
                cut += int(prior) if prior.isdigit() else 0
                continue
            if name.startswith("/proc/net/"):
                if f and f[0] == "sl":
                    kept.append(row)
                elif len(f) > 7 and f[0].endswith(":") and f[7] == uid:
                    kept.append(row)
                elif row.strip():
                    cut += 1
            else:
                if f and f[0] in ("tcp", "tcp6", "udp", "udp6"):
                    if len(f) >= 5:
                        lp = f[3].rpartition(":")[2]
                        rp = f[4].rpartition(":")[2]
                        lp = int(lp) if lp.isdigit() else None
                        rp = int(rp) if rp.isdigit() else 0
                        if (f[0][:3], lp, rp) in owned:
                            kept.append(row)
                            continue
                    cut += 1
                else:
                    kept.append(row)
        out.append("== " + name)
        out.extend(kept)
        out.append("# evidence-filter: %d rows not kept (the host'"'"'s; kept: the App uid %s'"'"'s)" % (cut, uid))
    return pre + out, None

def kind(path):
    base = os.path.basename(path)
    if not base.endswith(".txt"):
        return None
    if base.startswith("logcat"):
        return logcat
    if base.startswith("package"):
        return package
    if base.startswith("netstat") or base == "udp-host.txt":
        return snapshot
    return None

files = []
for t in targets:
    if os.path.isdir(t):
        for root, _, names in os.walk(t):
            files.extend(os.path.join(root, n) for n in sorted(names))
    elif os.path.isfile(t):
        files.append(t)
for path in files:
    fn = kind(path)
    if fn is None:
        continue
    if fn is snapshot and not uid.isdigit():
        with open(path, "w", encoding="utf-8") as stream:
            stream.write("# evidence-filter: the App uid was unknown: the host table is not kept\n")
        continue
    with open(path, encoding="utf-8", errors="replace") as stream:
        lines = stream.read().splitlines()
    kept, _ = fn(lines)
    tmp = path + ".filter"
    with open(tmp, "w", encoding="utf-8") as stream:
        stream.write("".join(line + "\n" for line in kept))
    os.replace(tmp, path)
'

# evidence_filter <app-uid or empty> <file|dir>...
evidence_filter() {
    local root
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
    bash "$root/tools/py.sh" -c "$EVIDENCE_FILTER_PY" "$@"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -euo pipefail
    [[ $# -ge 2 && $1 =~ ^[0-9]+$ ]] || { printf 'usage: bash tools/evidence-filter.sh <app-uid> <file|dir>...\n' >&2; exit 2; }
    evidence_filter "$@"
fi
