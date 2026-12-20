#!/usr/bin/env bash
# M10-07: verify EN/ZH strings.xml parity, format specifiers, non-empty values,
# single repo URL constant, and forbidden marketing claims.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"

run_check() {
    python3 - "$@" <<'PY'
import os
import re
import sys
import xml.etree.ElementTree as ET

en_path, zh_path, repo_root = sys.argv[1], sys.argv[2], sys.argv[3]
doc_paths = sys.argv[4:]

FMT_RE = re.compile(r'%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?[a-zA-Z%]')

# Forbidden marketing claims. Negated disclaimers (e.g. "不是安全沙箱", "not a security sandbox",
# "不要把它当作隔离环境", "do not use it as an isolated environment") are explicitly allowed.
ALWAYS_FORBIDDEN = [
    ("多开", re.compile(r"多开")),
    ("应用分身", re.compile(r"应用分身|双开")),
    ("绕风控", re.compile(r"绕过?风控|防风控|过风控")),
    ("app cloner", re.compile(r"\b(?:app\s+cloner|multi[- ]?instance\s+clon\w*)\b", re.I)),
    ("bypass risk control", re.compile(r"\bbypass\s+risk\s+control\b", re.I)),
]

CONTEXT_FORBIDDEN = [
    (
        "安全沙箱",
        re.compile(r"安全沙箱"),
        re.compile(r"(?:不是|并非|非|不算|别当作|不要当作|不作为|不等同于)\s*\*{0,2}\s*安全沙箱"),
    ),
    (
        "隔离运行不可信应用",
        re.compile(r"隔离运行不可信应用"),
        re.compile(r"(?:不要|不能|不应|切勿|并非|不是)[^。；\n]{0,12}隔离运行不可信应用"),
    ),
    (
        "security sandbox",
        re.compile(r"\bsecurity\s+sandbox\b", re.I),
        re.compile(r"\bnot\s+\*{0,2}\s*(?:a\s+)?security\s+sandbox\b", re.I),
    ),
    (
        "isolated environment",
        re.compile(r"\bisolated\s+environment\b", re.I),
        re.compile(r"\b(?:not|never|don't|do\s+not)\s+(?:use\s+it\s+as\s+|treat\s+it\s+as\s+)?(?:an?\s+)?isolated\s+environment\b", re.I),
    ),
]

errors = []


def parse_strings(path):
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        errors.append(f"{path}: XML parse error: {exc}")
        return {}
    root = tree.getroot()
    items = {}
    for el in root.findall("string"):
        name = el.attrib.get("name", "").strip()
        if not name:
            errors.append(f"{path}: <string> without name attribute")
            continue
        if name in items:
            errors.append(f"{path}: duplicate string key '{name}'")
            continue
        trans = el.attrib.get("translatable", "true").lower() != "false"
        text = "".join(el.itertext())
        if not text.strip():
            errors.append(f"{path}: empty string value for '{name}'")
        items[name] = (trans, text)
    return items


def check_forbidden(label, text):
    for line_no, line in enumerate(text.splitlines(), 1):
        for name, pat in ALWAYS_FORBIDDEN:
            if pat.search(line):
                errors.append(f"{label}:{line_no}: forbidden claim '{name}': {line.strip()}")
        for name, pat, allow_pat in CONTEXT_FORBIDDEN:
            for m in pat.finditer(line):
                window_start = max(0, m.start() - 40)
                snippet = line[window_start : m.end() + 10]
                if not allow_pat.search(snippet):
                    errors.append(f"{label}:{line_no}: unnegated forbidden claim '{name}': {line.strip()}")


en = parse_strings(en_path)
zh = parse_strings(zh_path)

en_trans = {k: v for k, (t, v) in en.items() if t}
zh_trans = {k: v for k, (t, v) in zh.items() if t}
zh_non_trans = [k for k, (t, _) in zh.items() if not t]

for k in sorted(zh_non_trans):
    errors.append(f"{zh_path}: non-translatable key '{k}' should live only in default values/strings.xml")

for k in sorted(set(en_trans) - set(zh_trans)):
    errors.append(f"missing Chinese translation in {zh_path}: '{k}'")

for k in sorted(set(zh_trans) - set(en_trans)):
    errors.append(f"extra Chinese key without default in {en_path}: '{k}'")

for k in sorted(set(en_trans) & set(zh_trans)):
    ef = sorted(m.group(0) for m in FMT_RE.finditer(en_trans[k]) if m.group(0) != "%%")
    zf = sorted(m.group(0) for m in FMT_RE.finditer(zh_trans[k]) if m.group(0) != "%%")
    if ef != zf:
        errors.append(f"format specifier mismatch for '{k}': EN={ef} ZH={zf}")

for k, (_, v) in en.items():
    check_forbidden(f"{en_path}({k})", v)
for k, (_, v) in zh.items():
    check_forbidden(f"{zh_path}({k})", v)

for doc in doc_paths:
    if not os.path.isfile(doc):
        errors.append(f"missing doc file: {doc}")
        continue
    with open(doc, "r", encoding="utf-8") as fh:
        check_forbidden(doc, fh.read())

# Verify the repo URL lives in a single app constant (RepoLinks.java) and no placeholder is left.
if repo_root != "-":
    placeholder = "https://github.com/jacksonlin-labs/AppOS"
    stale = "https://github.com/OWNER/REPO"
    src_root = os.path.join(repo_root, "loader", "app", "src")
    res_root = os.path.join(repo_root, "loader", "app", "res")
    hits = []
    for base in (src_root, res_root):
        if not os.path.isdir(base):
            continue
        for dirpath, _, filenames in os.walk(base):
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, repo_root)
                try:
                    with open(full, "r", encoding="utf-8") as fh:
                        for i, line in enumerate(fh, 1):
                            if placeholder in line:
                                hits.append(f"{rel}:{i}")
                            if stale in line:
                                errors.append(f"placeholder repo URL '{stale}' left in {rel}:{i}")
                except UnicodeDecodeError:
                    continue
    expected = ["loader/app/src/com/jacksonlin/labs/appos/RepoLinks.java:10"]
    expected_files = {"loader/app/src/com/jacksonlin/labs/appos/RepoLinks.java"}
    actual_files = {h.split(":", 1)[0] for h in hits}
    if not hits:
        errors.append(f"repo URL '{placeholder}' not found in RepoLinks.java")
    elif actual_files != expected_files or len(hits) != 1:
        errors.append(
            f"repo URL must appear only once in RepoLinks.java, found: {', '.join(hits)}"
        )

if errors:
    for e in errors:
        print(f"strings-check: FAIL: {e}", file=sys.stderr)
    sys.exit(1)

print(
    f"strings-check: OK ({len(en_trans)} translatable keys, {len(en) - len(en_trans)} non-translatable, {len(doc_paths)} docs)"
)
PY
}

selftest() {
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' RETURN

    cat >"$tmp/en.xml" <<'XML'
<resources>
    <string name="app_name">AppOS</string>
    <string name="hello">Hello %1$s (%2$d)</string>
    <string name="note">AppOS is not a security sandbox; do not use it as an isolated environment.</string>
    <string name="fixed" translatable="false">fixed-id</string>
</resources>
XML
    cat >"$tmp/zh.xml" <<'XML'
<resources>
    <string name="app_name">AppOS</string>
    <string name="hello">你好 %1$s（%2$d）</string>
    <string name="note">AppOS 不是安全沙箱，不要把它当作隔离环境。</string>
</resources>
XML
    cat >"$tmp/doc_ok.md" <<'MD'
AppOS **不是安全沙箱**，也不是隔离运行不可信应用的工具。
AppOS is **not a security sandbox**.
MD
    run_check "$tmp/en.xml" "$tmp/zh.xml" "-" "$tmp/doc_ok.md" >/dev/null

    # 1. Missing ZH key must fail.
    cat >"$tmp/zh_missing.xml" <<'XML'
<resources>
    <string name="app_name">AppOS</string>
</resources>
XML
    if run_check "$tmp/en.xml" "$tmp/zh_missing.xml" "-" "$tmp/doc_ok.md" >/dev/null 2>&1; then
        printf 'selftest FAIL: missing ZH key was not caught\n' >&2
        exit 1
    fi

    # 2. Format specifier mismatch must fail.
    cat >"$tmp/zh_fmt.xml" <<'XML'
<resources>
    <string name="app_name">AppOS</string>
    <string name="hello">你好 %1$s</string>
    <string name="note">AppOS 不是安全沙箱。</string>
</resources>
XML
    if run_check "$tmp/en.xml" "$tmp/zh_fmt.xml" "-" "$tmp/doc_ok.md" >/dev/null 2>&1; then
        printf 'selftest FAIL: format mismatch was not caught\n' >&2
        exit 1
    fi

    # 3. Empty string value must fail.
    cat >"$tmp/zh_empty.xml" <<'XML'
<resources>
    <string name="app_name">   </string>
    <string name="hello">你好 %1$s（%2$d）</string>
    <string name="note">AppOS 不是安全沙箱。</string>
</resources>
XML
    if run_check "$tmp/en.xml" "$tmp/zh_empty.xml" "-" "$tmp/doc_ok.md" >/dev/null 2>&1; then
        printf 'selftest FAIL: empty value was not caught\n' >&2
        exit 1
    fi

    # 4. Forbidden marketing claim must fail.
    cat >"$tmp/doc_bad1.md" <<'MD'
AppOS 是一个安全沙箱，可以隔离运行不可信应用。
MD
    if run_check "$tmp/en.xml" "$tmp/zh.xml" "-" "$tmp/doc_bad1.md" >/dev/null 2>&1; then
        printf 'selftest FAIL: unnegated 安全沙箱 was not caught\n' >&2
        exit 1
    fi

    cat >"$tmp/doc_bad2.md" <<'MD'
支持微信多开与绕风控。
MD
    if run_check "$tmp/en.xml" "$tmp/zh.xml" "-" "$tmp/doc_bad2.md" >/dev/null 2>&1; then
        printf 'selftest FAIL: 多开/绕风控 was not caught\n' >&2
        exit 1
    fi

    printf 'strings-check --selftest: OK (6 cases)\n'
}

if [[ ${1:-} == "--selftest" ]]; then
    selftest
    exit 0
fi

docs=(README.md)
while IFS= read -r f; do
    docs+=("$f")
done < <(find manual -maxdepth 2 -type f -name '*.md' | LC_ALL=C sort)

run_check \
    "loader/app/res/values/strings.xml" \
    "loader/app/res/values-zh/strings.xml" \
    "$ROOT" \
    "${docs[@]}"
