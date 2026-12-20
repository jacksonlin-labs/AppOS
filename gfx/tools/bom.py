"""File-level BOM of gfx/out/arm64-v8a/libgfxstream_backend.so, from what the compiler read.

Carried over from spike/g1/tools/bom.py (G1-01), paths moved to gfx/.

Input is ninja's dependency log, so the list is every source and header of every object
built for the target (a superset of what is linked). With --check,
exits 1 if any file is GPL-family (other than the kernel syscall exception) or unclassified.
Writes gfx/bom.tsv.
"""
import collections
import csv
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / '.deps/gfxstream'
BUILD = ROOT / '.build/backend'
OUT = ROOT / 'bom.tsv'

GPL = re.compile(r'GNU\s+(Lesser\s+|Library\s+|Affero\s+)?General\s+Public|\b[AL]?GPL-?[23v]', re.I)
GPL_OK = re.compile(r'Linux-syscall-note|GCC Runtime Library Exception|WITH\s+Linux', re.I)
TEXT_RULES = (
    (re.compile(r'LLVM[- ]exception', re.I), 'Apache-2.0 WITH LLVM-exception'),
    (re.compile(r'SPDX-License-Identifier:\s*([^\s*/]+(?:\s+(?:OR|AND|WITH)\s+[^\s*/]+)*)'), None),
    (re.compile(r'Licensed under the Apache License|Apache License,?\s+Version 2\.0'), 'Apache-2.0'),
    (re.compile(r'Permission is hereby granted,\s+free of charge'), 'MIT'),
    (re.compile(r'Permission to use, copy, modify,? and(/or)? distribute'), 'ISC'),
    (re.compile(r'Redistribution and use in source and binary forms'), 'BSD'),
    (re.compile(r'contains no copyrightable information'), 'no-copyrightable-info (bionic uapi)'),
    (re.compile(r'public domain', re.I), 'public-domain'),
    (re.compile(r'Happy Bunny', re.I), 'MIT'),
)
# What the NDK links in statically, from its own NOTICE files.
NDK_STATIC = (
    ('libc++_static.a', 'Apache-2.0 WITH LLVM-exception'),
    ('libc++abi.a', 'Apache-2.0 WITH LLVM-exception'),
    ('libunwind.a', 'Apache-2.0 WITH LLVM-exception'),
    ('libclang_rt.builtins-aarch64-android.a', 'Apache-2.0 WITH LLVM-exception'),
    ('crtbegin_so.o / crtend_so.o', 'Apache-2.0 / BSD (bionic NOTICE)'),
)


def classify_text(text):
    """Return a license name, 'GPL!' for a copyleft hit, or None when nothing matched."""
    hit = GPL.search(text)
    if hit and not GPL_OK.search(text[max(0, hit.start() - 300):hit.end() + 300]):
        return 'GPL!'
    for pattern, name in TEXT_RULES:
        match = pattern.search(text[:16384])
        if match:
            return name or match.group(1)
    return None


def fallback(path):
    """License of a file with no notice of its own: nearest LICENSE, else origin default."""
    text = str(path).replace('\\', '/')
    if '/sysroot/usr/include/c++/' in text or '/lib/clang/' in text:
        return 'Apache-2.0 WITH LLVM-exception', 'NDK libc++/clang (directory)'
    if '/sysroot/usr/include/' in text:
        return 'BSD/Apache (bionic NOTICE)', 'NDK sysroot (directory)'
    if text.startswith(str(ROOT / 'entry').replace('\\', '/')):
        return 'Apache-2.0', 'AppOS'
    for parent in path.parents:
        for name in ('LICENSE', 'LICENSE.txt', 'COPYING'):
            candidate = parent / name
            if candidate.is_file():
                license_name = classify_text(candidate.read_text(encoding='utf-8', errors='replace'))
                return license_name, f'inherited from {candidate.relative_to(SRC)}'
        if parent == SRC:
            break
    return None, 'no license found'


def origin(path):
    text = str(path).replace('\\', '/')
    match = re.search(r'/gfxstream/(third_party/[^/]+|host|common)/', text)
    if match:
        return f'gfxstream:{match.group(1)}'
    if '/gfx/entry/' in text:
        return 'appos:entry'
    if '/sysroot/' in text:
        return 'ndk:sysroot'
    if '/lib/clang/' in text:
        return 'ndk:clang'
    return 'other'


def compiled_files(ninja):
    log = subprocess.run([ninja, '-C', str(BUILD), '-t', 'deps'], check=True,
                         capture_output=True, text=True, errors='replace').stdout
    files = set()
    for line in log.splitlines():
        if line.startswith('    '):
            files.add(os.path.normpath(line.strip()))
    return sorted(files)


def self_test():
    assert classify_text('under the terms of the GNU General Public License') == 'GPL!'
    assert classify_text('GNU Lesser General Public License version 2.1') == 'GPL!'
    assert classify_text('SPDX-License-Identifier: GPL-2.0-only') == 'GPL!'
    assert classify_text('GPL-2.0 WITH Linux-syscall-note') != 'GPL!'
    assert classify_text('Licensed under the Apache License, Version 2.0') == 'Apache-2.0'
    assert classify_text('no notice here') is None


def main():
    self_test()
    ninja = os.environ.get('NINJA') or str(next(pathlib.Path(os.environ['ANDROID_HOME']).glob('cmake/*/bin/ninja*')))
    rows, bad = [], []
    for name in compiled_files(ninja):
        path = pathlib.Path(name)
        text = path.read_text(encoding='utf-8', errors='replace')
        license_name = classify_text(text)
        evidence = 'file header'
        if license_name is None:
            license_name, evidence = fallback(path)
        if license_name is None or license_name == 'GPL!':
            bad.append((name, license_name))
        rows.append((name.replace('\\', '/'), origin(path), license_name or 'UNKNOWN', evidence))
    rows.extend((name, 'ndk:static', license_name, 'NDK NOTICE') for name, license_name in NDK_STATIC)

    OUT.parent.mkdir(exist_ok=True)
    with OUT.open('w', encoding='utf-8', newline='\n') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(('file', 'origin', 'license', 'evidence'))
        for row in rows:
            writer.writerow((re.sub(r'^.*?/(gfxstream|sysroot|entry|lib/clang)/', r'\1/', row[0]),
                             *row[1:]))
    print(f'{len(rows)} files -> {OUT.relative_to(ROOT)}')
    summary = collections.Counter((row[1], row[2]) for row in rows)
    for (where, license_name), count in sorted(summary.items()):
        print(f'{count:6d}  {where:32s} {license_name}')
    for name, license_name in bad[:40]:
        print(f'FAIL: {license_name or "UNKNOWN"}: {name}')
    print(f'violations: {len(bad)}')
    return 1 if bad and '--check' in sys.argv else 0


if __name__ == '__main__':
    sys.exit(main())
