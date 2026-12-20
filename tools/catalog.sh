#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"

catalog=loader/app/catalog
manifest=https://dl.google.com/android/repository/sys-img/android/sys-img2-5.xml
case "$#:${1:-}" in
    0:|1:--check) snapshot=$catalog/sys-img2-5.xml ;;
    1:--fetch)
        snapshot=$(mktemp "$catalog/sys-img2-5.xml.XXXXXX")
        trap 'rm -f -- "$snapshot"' EXIT
        curl --fail --silent --show-error --output "$snapshot" "$manifest"
        ;;
    *) printf 'usage: bash tools/catalog.sh [--check | --fetch]\n' >&2; exit 2 ;;
esac

bash tools/py.sh - "${1:-}" "$snapshot" "$manifest" <<'PY'
import difflib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

OFFICIAL = "https://dl.google.com/android/repository/"
ABI = "arm64-v8a"
DEFAULT = "aosp34-arm64-r04"
VERIFIED = ("sha256", "buildId", "indexes", "verifiedOn")
INDEXES = {"index.jsonl", "apex.jsonl", "ramdisk.jsonl", "kernel.jsonl"}
CATALOG = Path("loader/app/catalog")
OUTPUT = Path("loader/app/res/raw/images.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def packages(snapshot):
    selected = {}
    for package in ET.parse(snapshot).getroot().findall("remotePackage"):
        if not package.get("path", "").endswith(";default;" + ABI):
            continue
        api = int(package.findtext("type-details/api-level").split(".")[0])
        if not 21 <= api <= 37:
            continue
        rev = int(package.findtext("revision/major"))
        if api == 34 and rev != 4:
            continue
        if api not in selected or rev > selected[api][0]:
            selected[api] = (rev, package)
    require(34 in selected, "manifest is missing API 34 r04")
    return selected


def generate(selected, manifest, status):
    images = []
    for api, (rev, package) in selected.items():
        archives = package.findall("archives/archive")
        require(len(archives) == 1, f"API {api} must have one archive")
        archive = archives[0].find("complete")
        image_id = f"aosp{api}-arm64-r{rev:02d}"
        override = status["entries"].get(image_id, {"status": "untested"})
        entry = {
            "id": image_id,
            "api": api,
            "release": status["release"][str(api)],
            "abi": ABI,
            "url": manifest.rsplit("/", 1)[0] + "/" + archive.findtext("url"),
            "size": int(archive.findtext("size")),
            "sha1": archive.findtext("checksum[@type='sha1']"),
            "license": package.find("uses-license").attrib["ref"],
            "manifest": manifest,
            "status": override["status"],
            "storeFormat": 3,
        }
        state = entry["status"]
        require(state in ("verified", "adapting", "untested"), f"{image_id}: invalid status")
        extra = VERIFIED if state == "verified" else ("issue",) if state == "adapting" else ()
        for name in extra:
            require(name in override, f"{image_id}: missing {name}")
            entry[name] = override[name]
        if state == "verified":
            require(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), f"{image_id}: invalid sha256")
            require(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", entry["buildId"]), f"{image_id}: invalid buildId")
            require(isinstance(entry["indexes"], dict) and set(entry["indexes"]) == INDEXES
                    and all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in entry["indexes"].values()),
                    f"{image_id}: invalid indexes")
            require(isinstance(entry["verifiedOn"], list)
                    and all(isinstance(device, str) for device in entry["verifiedOn"]),
                    f"{image_id}: invalid verifiedOn")
        if state == "adapting":
            require(isinstance(entry["issue"], str) and entry["issue"].startswith("https://"),
                    f"{image_id}: invalid issue")
        images.append(entry)

    images.sort(key=lambda entry: (entry["status"] != "verified", entry["api"]))
    require(images and images[0]["id"] == DEFAULT, f"first entry must be {DEFAULT}")
    require(len({entry["id"] for entry in images}) == len(images), "duplicate image id")
    require(all(entry["url"].startswith(OFFICIAL) for entry in images), "unofficial image URL")
    default = next(entry for entry in images if entry["id"] == DEFAULT)
    require(default["size"] == 705115396 and default["sha1"] == "d9f2011131919abe952814e041f16f317242c3fa",
            f"{DEFAULT}: pinned archive size or sha1 changed")
    require(default["status"] == "verified"
            and all(default[name] == status["entries"][DEFAULT][name] for name in VERIFIED),
            f"{DEFAULT}: pinned verification data differs from status.json")
    return (json.dumps(images, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main():
    mode, snapshot, manifest = sys.argv[1:]
    selected = packages(snapshot)
    if mode == "--fetch":
        Path(snapshot).replace(CATALOG / "sys-img2-5.xml")
        return 0

    status = json.loads((CATALOG / "status.json").read_text(encoding="utf-8"))
    generated = generate(selected, manifest, status)
    if mode == "--check":
        current = OUTPUT.read_bytes()
        if current != generated:
            diff = difflib.diff_bytes(difflib.unified_diff, current.splitlines(keepends=True),
                                      generated.splitlines(keepends=True),
                                      str(OUTPUT).encode(), b"generated images.json")
            for line in diff:
                sys.stdout.buffer.write(line)
                if not line.endswith(b"\n"):
                    sys.stdout.buffer.write(b"\n")
            return 1
    else:
        OUTPUT.write_bytes(generated)
    return 0


try:
    sys.exit(main())
except (ET.ParseError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
    sys.exit(f"catalog: {error}")
PY
