#!/usr/bin/env python3
"""Rebuild the third-party license inventory using only offline local inputs."""

import argparse
from collections import Counter, defaultdict
import csv
import difflib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "THIRD_PARTY_LICENSES.txt"
TEXT_SOURCES = {
    "Apache-2.0.txt": "cargo registry: adler2 2.0.1 / LICENSE-APACHE",
    "MIT.txt": "cargo registry: adler2 2.0.1 / LICENSE-MIT",
    "BSD-3-Clause.txt": "cargo registry: brotli 8.0.4 / LICENSE.BSD-3-Clause",
    "ISC.txt": "cargo registry: hyper-rustls 0.27.10 / LICENSE-ISC",
    "LLVM-exception.txt": "NDK 28.2.13676358: toolchains/llvm/prebuilt/<host>/NOTICE (LLVM Exceptions section)",
    "bionic-NOTICE.txt": "NDK 28.2.13676358: toolchains/llvm/prebuilt/<host>/sysroot/NOTICE (complete copy)",
}
BOM_TEXTS = {
    "Apache-2.0": ("Apache-2.0.txt",),
    "Apache-2.0 WITH LLVM-exception": ("Apache-2.0.txt", "LLVM-exception.txt"),
    "MIT": ("MIT.txt",),
    "BSD": ("BSD-3-Clause.txt", "bionic-NOTICE.txt"),
    "ISC": ("ISC.txt",),
    "Apache-2.0 OR MIT": ("Apache-2.0.txt", "MIT.txt"),
    "BSD/Apache (bionic NOTICE)": ("Apache-2.0.txt", "bionic-NOTICE.txt"),
    "Apache-2.0 / BSD (bionic NOTICE)": ("Apache-2.0.txt", "bionic-NOTICE.txt"),
}


def generate():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--offline", "--locked", "--format-version", "1",
        "--manifest-path", "ukernel/Cargo.toml",
    ], cwd=ROOT))
    members = set(metadata["workspace_members"])
    packages = sorted(
        (p for p in metadata["packages"] if p["id"] not in members),
        key=lambda p: (p["name"], p["version"]),
    )
    # Compare complete bytes: identical license files share one text section.
    texts = defaultdict(list)
    rust_files = {}
    missing = []
    for package in packages:
        label = f'{package["name"]} {package["version"]}'
        directory = Path(package["manifest_path"]).parent
        files = sorted(p for p in directory.iterdir() if p.is_file()
                       and p.name.startswith(("LICENSE", "COPYING", "UNLICENSE")))
        if not files or not package["license"]:
            missing.append(label)
        rust_files[label] = []
        for path in files:
            content = path.read_bytes()
            if not content.strip():
                missing.append(f"{label} ({path.name} empty)")
                continue
            content.decode("utf-8")
            texts[content].append(f"Rust: {label} / {path.name}")
            rust_files[label].append((path.name, content))
    if missing:
        raise ValueError("missing license files or license metadata: " + ", ".join(missing))

    non_rust = {}
    for name in sorted(TEXT_SOURCES):
        content = (ROOT / "tools/license-texts" / name).read_bytes()
        if not content.strip():
            raise ValueError(f"empty license text: tools/license-texts/{name}")
        content.decode("utf-8")
        texts[content].append(f"BOM: tools/license-texts/{name}")
        non_rust[name] = content
    ordered_texts = sorted(texts, key=lambda content: sorted(texts[content]))
    references = {content: f"T{number:03d}"
                  for number, content in enumerate(ordered_texts, 1)}

    with (ROOT / "gfx/bom.tsv").open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != ["file", "origin", "license", "evidence"]:
            raise ValueError("unexpected gfx/bom.tsv columns")
        rows = list(reader)
    for row in rows:
        if not all(row.get(key) for key in ("file", "origin", "license", "evidence")):
            raise ValueError("incomplete gfx/bom.tsv row")
        if row["license"] not in BOM_TEXTS:
            raise ValueError(f'unknown BOM license: {row["license"]}')
    counts = Counter((r["origin"], r["license"]) for r in rows)
    static = sorted((r for r in rows if r["origin"] == "ndk:static"),
                    key=lambda r: (r["file"], r["license"], r["evidence"]))
    pin = (ROOT / "gfx/PIN").read_text(encoding="utf-8").strip()
    lines = [
        "AppOS 第三方许可清单 / Third-party licenses",
        "由 bash tools/licenses.sh 生成；用 bash tools/licenses.sh --check 检查过期。",
        "输入：Cargo.lock 的离线依赖图、crate 自带许可文件、gfx/bom.tsv、gfx/PIN、tools/license-texts/。",
        "相同字节的许可全文合并为一节；T 编号对应末尾全文。",
        "",
        f"1. Rust 依赖（第三方 {len(packages)} 个；不含本仓库 workspace crate）",
        "名称 | 版本 | Cargo license 字段 | 许可文件 / 全文",
    ]
    for package in packages:
        label = f'{package["name"]} {package["version"]}'
        files = "; ".join(f"{name}: {references[content]}"
                          for name, content in rust_files[label])
        lines.append(f'{package["name"]} | {package["version"]} | {package["license"]} | {files}')
    lines.extend([
        "", "2. gfxstream 与构建输入 BOM（按 origin / license 汇总）",
        "上游：https://android.googlesource.com/platform/hardware/google/gfxstream",
        f"gfx/PIN: {pin}",
        f"gfx/bom.tsv: {len(rows)} 行；{len({r['license'] for r in rows})} 种许可标签。",
        "完整覆盖 BOM；appos:entry 是本仓库入口，保留在汇总中以便核对总数。",
        "ndk:static 在下一节单列，不重复计入本节表格。",
        "组件 (origin) | 许可 | 文件数",
    ])
    for (origin, license_name), count in sorted(counts.items()):
        if origin != "ndk:static":
            lines.append(f"{origin} | {license_name} | {count}")
    lines.extend(["", f"3. NDK 静态库（ndk:static，{len(static)} 行）",
                  "文件 | 许可 | evidence"])
    for row in static:
        lines.append(f'{row["file"]} | {row["license"]} | {row["evidence"]}')
    lines.extend([
        "", "4. BOM 许可与全文索引", "许可标签 | 全文",
    ])
    for name in sorted({r["license"] for r in rows}):
        refs = "; ".join(f"{file}: {references[non_rust[file]]}" for file in BOM_TEXTS[name])
        lines.append(f"{name} | {refs}")
    lines.extend([
        "", "BOM 中 BSD 未区分条款数，不据此统一改判为 BSD-3-Clause。",
        "BSD-3-Clause 为标准参考文本；BSD / bionic 类条款同时收录 NDK sysroot NOTICE 全文（含其汇集的其他条款）。",
        "标准参考文本保留其来源文件的版权行，不将这些版权行推定为各 BOM 组件的权利人。",
        "OR 表示备选许可，WITH 表示附加例外；原始许可标签保持不变。",
        "以下来源仅记录本次入库文本的出处；重建时不读取 NDK，也不下载源码。",
    ])
    for name, source in sorted(TEXT_SOURCES.items()):
        lines.append(f"tools/license-texts/{name} <- {source}")
    # M7-04 (docs/12 §5.2): the guest agent (assets/appos-agent.apk) is signed with AOSP's
    # public platform test key; its certificate travels in the APK's signature block. The key
    # itself is never in the repository (agent/fetch-key.sh), see NOTICE.
    lines.extend([
        "", "5. 其他第三方材料",
        "名称 | 用途 | 许可 | 全文",
        "AOSP platform test key (build/target/product/security/platform.x509.pem, platform.pk8; "
        "https://android.googlesource.com/platform/build) | 签名 assets/appos-agent.apk（客户机代理）；"
        "证书随 APK 签名分发，私钥不入库、不分发 | Apache-2.0 | "
        f"Apache-2.0.txt: {references[non_rust['Apache-2.0.txt']]}",
    ])
    lines.extend(["", "6. 许可全文 / Full license texts", ""])
    output = "\n".join(lines).encode("utf-8")
    for content in ordered_texts:
        heading = f"\n===== {references[content]} =====\n" + "\n".join(sorted(texts[content])) + "\n\n"
        output += heading.encode("utf-8") + content
        if not content.endswith(b"\n"):
            output += b"\n"
    stats = (f"Rust third-party crates={len(packages)}, BOM rows={len(rows)}, "
             f"BOM license labels={len({r['license'] for r in rows})}, "
             f"ndk:static rows={len(static)}, unique license texts={len(texts)}")
    return output, stats


def check(candidate, target):
    if not target.is_file():
        print("licenses: inventory missing", file=sys.stderr)
        return 1
    expected, actual = candidate.read_bytes(), target.read_bytes()
    if actual == expected:
        print("licenses: inventory is current")
        return 0
    print(f"licenses: inventory is stale ({len(actual)} -> {len(expected)} bytes); "
          "run bash tools/licenses.sh", file=sys.stderr)
    diff = list(difflib.unified_diff(
        actual.decode("utf-8", errors="replace").splitlines(),
        expected.decode("utf-8").splitlines(),
        fromfile="checked-in inventory", tofile="regenerated inventory", lineterm="",
    ))
    for line in diff[:60]:
        print(line, file=sys.stderr)
    if len(diff) > 60:
        print(f"... {len(diff) - 60} more diff lines", file=sys.stderr)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="fail if the inventory is stale")
    modes.add_argument("--selftest", action="store_true", help="verify rejection of a deleted line")
    args = parser.parse_args()
    try:
        output, stats = generate()
        print(f"licenses: {stats}")
        if not (args.check or args.selftest):
            INVENTORY.write_bytes(output)
            print("licenses: wrote THIRD_PARTY_LICENSES.txt")
            return 0
        temporary_root = ROOT / "loader/out"
        temporary_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="licenses.", dir=temporary_root) as directory:
            candidate = Path(directory) / "regenerated.txt"
            candidate.write_bytes(output)
            if args.check:
                return check(candidate, INVENTORY)
            copy = Path(directory) / "inventory-copy.txt"
            copy.write_bytes(output)
            if check(candidate, copy) != 0:
                return 1
            copy.write_bytes(b"".join(output.splitlines(keepends=True)[1:]))
            if check(candidate, copy) == 0:
                print("licenses: selftest failed to detect deletion", file=sys.stderr)
                return 1
            print("licenses: selftest OK (deleted line rejected)")
            return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"licenses: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
