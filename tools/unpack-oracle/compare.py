"""Independent oracle: debugfs, fsck.erofs, zipfile, lz4 and GNU cpio."""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile

BUILD = 'UE1A.230829.036.A1'
# M9-03: store format 3 adds layout.json; every index header names it.
FORMAT = 3
# The r04 store's index digests in format 3 (loader/app/res/raw/images.json).
INDEX_SHA = 'b8ebd562b6ccbcaf77b800a359b9d1f743e9b523103188fc034b2c002e3ec5fa'
RAMDISK_SHA = '18119a9f708783633d6e09caf6e2d0c77630a330b80463d376a9f9ed38c8d24f'
PARTITIONS = ('system', 'system_ext', 'product', 'vendor', 'system_dlkm')


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def expected_apex(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        if line and not line.startswith('#'):
            name, version, kind, size = line.split('\t')
            rows.append((name, int(version), kind, int(size)))
    require(len(rows) == 32 and len({r[0] for r in rows}) == 32, 'APEX fixture count/identity')
    require([r[0] for r in rows] == sorted(r[0] for r in rows), 'APEX fixture order')
    require(sum(r[2] == 'capex' for r in rows) == 20, 'APEX fixture container count')
    return rows


def load_index(path):
    with open(path, encoding='utf-8') as f:
        require(json.loads(next(f)) == {'format': FORMAT, 'build': BUILD}, 'index header')
        rows = [json.loads(line) for line in f]
    paths = [r['p'] for r in rows]
    require(paths == sorted(paths, key=lambda s: s.encode()), 'index byte order')
    require(len(set(paths)) == len(paths), 'duplicate index paths')
    for r in rows:
        require(r['p'].startswith('/') and r['t'] in 'fdlcbps', 'index path/type')
        require(set(r) == set('ptmugsxo') | ({'h'} if r['t'] == 'f' else {'l'} if r['t'] == 'l' else {'r'} if r['t'] in 'cb' else set()), 'index fields: ' + r['p'])
        require(0 <= r['m'] <= 0o7777, 'mode includes type')
        for value in r['x'].values():
            base64.b64decode(value, validate=True)
    return {r['p']: r for r in rows}


def compare(index, actual):
    require(set(index) == set(actual), f'path set differs: missing={sorted(set(actual)-set(index))[:8]}, extra={sorted(set(index)-set(actual))[:8]}')
    for p, want in actual.items():
        got = index[p]
        for key, value in want.items():
            require(got.get(key) == value, f'{p}: {key}: index={got.get(key)!r}, oracle={value!r}')


def run(args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    require(result.returncode == 0, f'{args[0]} exited {result.returncode}: {result.stderr.decode(errors="replace")}')
    return result.stdout.decode('utf-8', errors='strict')


def quote(s):
    s = str(s)
    require('\n' not in s and '\r' not in s, 'debugfs command newline')
    return '"' + str(s).replace('\\', '\\\\').replace('"', '\\"') + '"'


def debug_batch(image, commands, work):
    script = work / 'debugfs.cmd'
    script.write_text('\n'.join(commands) + '\n')
    text = run(['debugfs', '-f', str(script), str(image)])
    parts = re.split(r'^debugfs: +[^\n]*\n', text, flags=re.M)[1:]
    require(len(parts) == len(commands), f'debugfs batch framing: {len(parts)} / {len(commands)}: {text[:300]}')
    return parts


def paths(root):
    result = [root]
    for parent, dirs, files in os.walk(root, followlinks=False):
        result.extend(Path(parent) / name for name in dirs + files)
    return sorted(set(result), key=lambda p: os.fsencode(str(p)))


def guest(root, p, mount):
    relative = p.relative_to(root).as_posix()
    return mount if relative == '.' else mount.rstrip('/') + '/' + relative


def host_fields(path):
    s = path.lstat()
    kind = next((v for test, v in ((stat.S_ISREG, 'f'), (stat.S_ISDIR, 'd'), (stat.S_ISLNK, 'l'), (stat.S_ISCHR, 'c'), (stat.S_ISBLK, 'b'), (stat.S_ISFIFO, 'p'), (stat.S_ISSOCK, 's')) if test(s.st_mode)), None)
    require(kind is not None, f'unknown host type {path}')
    row = {'t': kind}
    if kind == 'f':
        row.update(s=s.st_size, h=sha(path))
    elif kind == 'l':
        row.update(s=s.st_size, l=os.readlink(path))
    return row


def ext4(image, mount, origin, work):
    root = work / 'tree'
    root.mkdir()
    run(['debugfs', '-R', f'rdump / {quote(root)}', str(image)])
    tree = paths(root)
    local = ['/' if p == root else '/' + p.relative_to(root).as_posix() for p in tree]
    commands = [cmd for name in local for cmd in (f'stat {quote(name)}', f'ea_list {quote(name)}')]
    results = debug_batch(image, commands, work)
    actual, gets, values = {}, [], []
    for i, (p, name) in enumerate(zip(tree, local)):
        info, attrs = results[2*i:2*i+2]
        m = re.search(r'Inode:\s*(\d+)\s+Type:\s*(.*?)\s+Mode:\s*([0-7]+)', info)
        owners = re.search(r'User:\s*(\d+)\s+Group:\s*(\d+).*?Size:\s*(\d+)', info, re.S)
        require(m and owners, f'cannot parse debugfs stat {name}: {info}')
        inode, kind, mode = m.groups()
        kinds = {'regular': 'f', 'directory': 'd', 'symlink': 'l', 'character special': 'c', 'block special': 'b', 'FIFO': 'p', 'socket': 's'}
        require(kind in kinds, 'debugfs type: ' + kind)
        row = host_fields(p)
        require(row['t'] == kinds[kind], 'rdump/stat type mismatch: ' + name)
        uid, gid, size = map(int, owners.groups())
        if row['t'] in 'fl':
            require(row['s'] == size, 'rdump/stat size mismatch: ' + name)
        row.update(m=int(mode, 8), u=uid, g=gid, s=size, o=origin, x={})
        if row['t'] in 'cb':
            dev = re.search(r'Device major/minor number:\s*(\d+):(\d+)', info)
            require(dev, 'missing device number')
            major, minor = map(int, dev.groups())
            row['r'] = (minor & 255) | (major << 8) | ((minor & ~255) << 12)
        actual[guest(root, p, mount)] = row
        for j, match in enumerate(re.finditer(r'^\s+([^\s]+) \((\d+)\)', attrs, re.M)):
            attrname, size = match.groups()
            target = work / f'ea-{i}-{j}'
            gets.append(f'ea_get -f {quote(target)} <{inode}> {quote(attrname)}')
            values.append((row, attrname, int(size), target))
    if gets:
        debug_batch(image, gets, work)
    for row, name, size, target in values:
        value = target.read_bytes()
        require(len(value) == size, f'ea_get size: {name}')
        row['x'][name] = base64.b64encode(value).decode()
        target.unlink()
    return actual, root


def erofs(image, work):
    root = work / 'tree'
    run(['fsck.erofs', '--preserve', '--extract=' + str(root), str(image)])
    actual = {}
    for p in paths(root):
        row = host_fields(p)
        metadata = p.lstat()
        row.update(m=stat.S_IMODE(metadata.st_mode), u=metadata.st_uid, g=metadata.st_gid, o='system_dlkm')
        # Directory st_size is a host allocation detail, not the EROFS i_size.
        actual[guest(root, p, '/system_dlkm')] = row
    return actual


def protobuf(data):
    pos, fields = 0, {}
    def integer():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            require(pos < len(data), 'truncated manifest')
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError('manifest varint overflow')
    while pos < len(data):
        key = integer()
        field, wire = key >> 3, key & 7
        if wire == 0:
            value = integer()
        elif wire == 2:
            length = integer()
            require(pos + length <= len(data), 'manifest field bounds')
            value = data[pos:pos+length]
            pos += length
        elif wire in (1, 5):
            pos += 8 if wire == 1 else 4
            require(pos <= len(data), 'manifest fixed field bounds')
            continue
        else:
            raise ValueError('manifest wire type')
        if field in (1, 2):
            require(field not in fields, 'duplicate manifest field')
            fields[field] = value
    return fields[1].decode(), fields[2]


def apex_mapping(container, source):
    """Recompute from ZIP bytes, independently of appos-unpack's map/parser."""
    kind = source.rsplit('.', 1)[1]
    require(kind in ('apex', 'capex'), 'APEX suffix')
    source_h = sha(container)
    with zipfile.ZipFile(container) as outer:
        outer_id = protobuf(outer.read('apex_manifest.pb'))
        original = outer.read('original_apex') if kind == 'capex' else None
        active_h = hashlib.sha256(original).hexdigest() if original is not None else source_h
        with zipfile.ZipFile(io.BytesIO(original) if original is not None else container) as inner:
            name, version = protobuf(inner.read('apex_manifest.pb'))
            require((name, version) == outer_id, 'APEX inner/outer identity')
            info = inner.getinfo('apex_payload.img')
            require(info.compress_type == zipfile.ZIP_STORED, 'APEX payload must be stored')
            inner.fp.seek(info.header_offset)
            header = inner.fp.read(30)
            require(len(header) == 30 and header[:4] == b'PK\x03\x04', 'APEX local header')
            name_len, extra_len = struct.unpack_from('<HH', header, 26)
            offset = info.header_offset + 30 + name_len + extra_len
            with inner.open(info) as payload:
                payload_h = hashlib.file_digest(payload, 'sha256').hexdigest()
    identity = f'{name}@{version}'
    return dict(name=name, version=version, id=identity, kind=kind, source=source,
                source_h=source_h,
                active=f'/data/apex/decompressed/{identity}.decompressed.apex' if kind == 'capex' else source,
                active_h=active_h, payload_off=offset, payload_size=info.file_size,
                payload_h=payload_h, activation='dm' if kind == 'capex' else 'loop',
                root=f'/apex/{identity}')


def compare_apex(rows, actual):
    require(len(rows) == len(actual), 'APEX mapping count')
    for row, expected in zip(rows, sorted(actual, key=lambda r: r['name'].encode())):
        require(row.keys() == expected.keys(), 'APEX mapping fields')
        for key, value in expected.items():
            require(type(row[key]) is type(value) and row[key] == value,
                    f'APEX {expected["name"]}: {key}: index={row[key]!r}, oracle={value!r}')


def load_apex(path):
    rows = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
    require(rows and rows.pop(0) == dict(format=FORMAT, build=BUILD), 'APEX header')
    require(len(rows) == 32, 'APEX mapping count must be 32')
    names = [r['name'] for r in rows]
    require(names == sorted(set(names), key=lambda n: n.encode()), 'APEX name order / duplicate name')
    require(len({r['id'] for r in rows}) == 32, 'APEX duplicate id')
    require(len({(r['name'], r['version'], r['payload_h']) for r in rows}) == 32, 'APEX duplicate identity')
    return rows


def check_apex(out, expected, mapping=None):
    require(sha(out / 'index.jsonl') == INDEX_SHA, 'M2-01 index changed')
    require(sha(out / 'ramdisk.jsonl') == RAMDISK_SHA, 'M2-02 ramdisk changed')
    require({p.name for p in out.iterdir()} == {'blobs', 'index.jsonl', 'ramdisk.jsonl', 'apex.jsonl', 'kernel.jsonl', 'layout.json'}, 'store top-level layout')
    layout = json.loads((out / 'layout.json').read_text(encoding='utf-8'))
    require(layout.get('format') == 1 and layout.get('buildId') == BUILD and layout.get('api') == 34, 'layout.json header')
    require(len(layout.get('apex', [])) == 32 and layout.get('extraApex') == [], 'layout.json apex')
    # No guest names become host paths: this excludes oat/, cache/ and
    # .odex/.vdex/.art structurally, including empty directories and symlinks.
    for prefix in (out / 'blobs').iterdir():
        require(not prefix.is_symlink() and prefix.is_dir() and re.fullmatch('[0-9a-f]{2}', prefix.name), 'blob prefix')
        for p in prefix.iterdir():
            require(not p.is_symlink() and p.is_file() and re.fullmatch('[0-9a-f]{64}', p.name) and p.name.startswith(prefix.name), 'blob path')
    rows = load_apex(mapping or out / 'apex.jsonl')
    index = load_index(out / 'index.jsonl')
    containers = [r for r in index.values() if r['t'] == 'f' and r['p'].startswith('/system/apex/') and r['p'].endswith(('.apex', '.capex'))]
    require(len(containers) == 32, 'APEX source count')
    actual = [apex_mapping(out / 'blobs' / r['h'][:2] / r['h'], r['p']) for r in containers]
    compare_apex(rows, actual)
    require(sorted((r['name'], r['version'], r['kind'], r['payload_size']) for r in rows) == expected_apex(expected), 'APEX fixture mismatch')
    require(sum(r['activation'] == 'loop' for r in rows) == 12 and sum(r['activation'] == 'dm' for r in rows) == 20, 'APEX 12 loop + 20 dm')
    require(next(r for r in rows if r['name'] == 'com.android.runtime')['activation'] == 'loop', 'runtime direct loop')
    for r in rows:
        blob = out / 'blobs' / r['active_h'][:2] / r['active_h']
        require(blob.is_file() and sha(blob) == r['active_h'], 'APEX active blob: ' + r['id'])
    print('APEX ORACLE OK: 32 identities, 12 loop + 20 dm, every active blob and payload offset/size/hash; content-only store paths')


def execute(args):
    index = load_index(args.index)
    expected = expected_apex(args.expected)
    actual = {}
    with tempfile.TemporaryDirectory(prefix='unpack-oracle-') as tmp:
        work = Path(tmp)
        system_root = None
        for name in PARTITIONS:
            part = args.partitions / (name + '.img')
            area = work / name
            area.mkdir()
            if name == 'system_dlkm':
                tree = erofs(part, area)
            else:
                tree, root = ext4(part, '/' if name == 'system' else '/' + name, name, area)
                if name == 'system':
                    system_root = root
            actual.update(tree)
            print(f'oracle {name}: {len(tree)} paths', flush=True)
        containers = sorted((system_root / 'system/apex').glob('*.apex')) + sorted((system_root / 'system/apex').glob('*.capex'))
        require(len(containers) == 32, 'oracle APEX container count')
        observed, mappings = [], []
        for i, container in enumerate(containers):
            kind = container.suffix[1:]
            mappings.append(apex_mapping(container, '/system/apex/' + container.name))
            with zipfile.ZipFile(container) as outer:
                outer_id = protobuf(outer.read('apex_manifest.pb'))
                source = io.BytesIO(outer.read('original_apex')) if kind == 'capex' else container
                with zipfile.ZipFile(source) as inner:
                    identity = protobuf(inner.read('apex_manifest.pb'))
                    require(identity == outer_id, 'inner/outer manifest mismatch')
                    area = work / f'apex-{i}'
                    area.mkdir()
                    payload = area / 'payload.img'
                    with inner.open('apex_payload.img') as src, payload.open('wb') as dst:
                        shutil.copyfileobj(src, dst)
            name, version = identity
            observed.append((name, version, kind, payload.stat().st_size))
            mount = f'/apex/{name}@{version}'
            require(mount not in actual, 'duplicate APEX identity')
            tree, _ = ext4(payload, mount, 'apex', area)
            actual.update(tree)
            print(f'oracle {name}@{version}: {len(tree)} paths', flush=True)
        require(sorted(observed) == expected, f'APEX identities/versions/kinds/payload sizes: {observed}')
        compare_apex(load_apex(args.apex or args.index.with_name('apex.jsonl')), mappings)
        compare(index, actual)
        require(any('security.selinux' in r.get('x', {}) for r in actual.values()), 'no SELinux attributes compared')
        require(any('security.capability' in r.get('x', {}) for r in actual.values()), 'no capability attributes compared')
        print(f'ORACLE OK: {len(actual)} paths, 4 ext4 + 1 EROFS, 32 APEX')


def check_store(out, expected):
    index = load_index(out / 'index.jsonl')
    blob_count, blob_bytes = 0, 0
    for prefix in (out / 'blobs').iterdir():
        require(prefix.is_dir() and re.fullmatch('[0-9a-f]{2}', prefix.name), 'blob prefix')
        for p in prefix.iterdir():
            require(p.is_file() and re.fullmatch('[0-9a-f]{64}', p.name) and p.name.startswith(prefix.name), 'blob filename')
            require(sha(p) == p.name, 'blob digest: ' + str(p))
            blob_count += 1
            blob_bytes += p.stat().st_size
    for row in index.values():
        if row['t'] == 'f':
            p = out / 'blobs' / row['h'][:2] / row['h']
            require(p.is_file() and p.stat().st_size == row['s'], 'missing/wrong size blob: ' + row['p'])
    require({r['o'] for r in index.values()} == set(PARTITIONS) | {'apex'}, 'partition origins')
    for name in PARTITIONS:
        require(index['/' if name == 'system' else '/' + name]['t'] == 'd', 'partition root')
    containers = [r for r in index.values() if r['p'].startswith('/system/apex/') and r['p'].endswith(('.apex', '.capex'))]
    require(len(containers) == 32 and sum(r['p'].endswith('.capex') for r in containers) == 20, '20 capex + 12 apex')
    observed = []
    for row in containers:
        path = out / 'blobs' / row['h'][:2] / row['h']
        kind = row['p'].rsplit('.', 1)[1]
        with zipfile.ZipFile(path) as outer:
            outer_id = protobuf(outer.read('apex_manifest.pb'))
            source = io.BytesIO(outer.read('original_apex')) if kind == 'capex' else path
            with zipfile.ZipFile(source) as inner:
                identity = protobuf(inner.read('apex_manifest.pb'))
                require(identity == outer_id, 'APEX inner identity')
                observed.append((*identity, kind, inner.getinfo('apex_payload.img').file_size))
        require(index[f'/apex/{identity[0]}@{identity[1]}']['t'] == 'd', 'APEX root')
    require(sorted(observed) == expected_apex(expected), 'APEX fixture mismatch')
    require(sum(r['t'] == 'd' and r['p'].count('/') == 2 and r['p'].startswith('/apex/') and r['o'] == 'apex' for r in index.values()) == 32, 'APEX root count')
    print(f'STORE OK: {len(index)} paths, every blob digest and size, all 32 APEX identities and payload sizes')
    print(f'OUTPUT: {blob_count} blobs, {blob_bytes} blob bytes, {(out / "index.jsonl").stat().st_size} index bytes')


def check_ramdisk(out):
    index = load_index(out / 'index.jsonl')
    ramdisk = load_index(out / 'ramdisk.jsonl')
    require(sha(out / 'index.jsonl') == INDEX_SHA, 'M2-01 index changed')
    require(ramdisk['/'] == dict(p='/', t='d', m=0o755, u=0, g=0, s=0, x={}, o='ramdisk'), 'ramdisk root')
    for row in ramdisk.values():
        require(row['o'] == 'ramdisk' and row['x'] == {}, 'ramdisk origin/xattr')
        if row['t'] == 'f':
            blob = out / 'blobs' / row['h'][:2] / row['h']
            require(blob.stat().st_size == row['s'] and sha(blob) == row['h'], 'ramdisk blob: ' + row['p'])
    require(ramdisk['/init']['t'] == 'f' and ramdisk['/init']['s'] == 3208384, 'archive 1 init size')
    fstab = ramdisk['/first_stage_ramdisk/fstab.ranchu']
    require(fstab['s'] == 1233 and fstab['h'] == index['/vendor/etc/fstab.ranchu']['h'], 'archive 2 fstab/vendor digest')
    modules = {p.rsplit('/', 1)[1] for p, r in ramdisk.items() if p.startswith('/lib/modules/') and p.endswith('.ko') and r['t'] == 'f'}
    row = ramdisk['/lib/modules/modules.load']
    lines = (out / 'blobs' / row['h'][:2] / row['h']).read_text().splitlines()
    require(len(modules) == len(lines) == 9 and modules == set(lines), 'nine modules / modules.load lines')
    for p, dev in (('/dev/null', 259), ('/dev/console', 1281), ('/dev/urandom', 265)):
        require(ramdisk[p]['t'] == 'c' and ramdisk[p]['r'] == dev, 'ramdisk device: ' + p)
    print(f'RAMDISK STORE OK: {len(ramdisk)} paths, both archives, 9 modules, fstab, init, devices, blobs, M2-01 index digest')


def split_ramdisk(data):
    # Locate trailers rather than implementing a second payload decoder. GNU cpio
    # validates each slice independently and supplies all member metadata.
    archives, start = [], 0
    for match in re.finditer(b'TRAILER!!!\0', data):
        header = match.start() - 110
        if header < start or data[header:header+6] != b'070701':
            continue
        require(data[header+94:header+102] == b'0000000b', 'cpio trailer namesize')
        end = match.end()
        while end < len(data) and data[end] == 0:
            end += 1
        # Keep the archive's record padding: GNU cpio reads complete records.
        archives.append(data[start:end])
        start = end
        require(start == len(data) or data[start:start+6] == b'070701', 'cpio inter-archive padding')
    require(len(archives) == 2 and start == len(data), 'expected exactly two complete cpio archives')
    return archives


def cpio_listing(listing):
    rows = {}
    for line in listing.splitlines():
        match = re.fullmatch(r'([bcdlps-][rwxStTs-]{9})\s+\d+\s+(\d+)\s+(\d+)\s+(\d+(?:,\s*\d+)?)\s+\w{3}\s+\d+\s+(?:\d{2}:\d{2}|\d{4})\s+(.+)', line)
        require(match, 'cannot parse GNU cpio listing: ' + line)
        permissions, uid, gid, size, name = match.groups()
        kind = {'-': 'f', 'b': 'b', 'c': 'c', 'd': 'd', 'l': 'l', 'p': 'p', 's': 's'}[permissions[0]]
        mode = sum(bit for char, bit in zip(permissions[1:], (256, 128, 64, 32, 16, 8, 4, 2, 1)) if char in 'rwxst')
        mode |= (0o4000 if permissions[3] in 'sS' else 0) | (0o2000 if permissions[6] in 'sS' else 0) | (0o1000 if permissions[9] in 'tT' else 0)
        row = dict(t=kind, m=mode, u=int(uid), g=int(gid), o='ramdisk', x={})
        if kind == 'l':
            name, target = name.split(' -> ', 1)
            row['l'] = target
        if kind in 'cb':
            major, minor = map(int, size.split(','))
            row.update(s=0, r=os.makedev(major, minor))
        else:
            row['s'] = int(size)
        name = name.removeprefix('./')
        require(name and not name.startswith('/') and all(p not in ('', '..') for p in name.split('/')), 'unsafe cpio name')
        rows['/' if name == '.' else '/' + name] = row
    return rows


def execute_ramdisk(image, index):
    env = dict(os.environ, LC_ALL='C')
    result = subprocess.run(['lz4', '-dc', str(image)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    require(result.returncode == 0, 'lz4 decompression failed: ' + result.stderr.decode(errors='replace'))
    archives = split_ramdisk(result.stdout)
    actual = {}
    with tempfile.TemporaryDirectory(prefix='ramdisk-oracle-') as tmp:
        for i, archive in enumerate(archives, 1):
            root = Path(tmp) / str(i)
            root.mkdir()
            listed = subprocess.run(['cpio', '-itv', '--numeric-uid-gid'], input=archive, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            require(listed.returncode == 0, 'cpio listing failed: ' + listed.stderr.decode(errors='replace'))
            rows = cpio_listing(listed.stdout.decode())
            # Device metadata comes from -itv; no mknod capability is needed.
            devices = [p[1:] for p, r in rows.items() if r['t'] in 'cb']
            command = ['cpio', '-idvu', '--no-absolute-filenames', '--no-preserve-owner']
            if devices:
                command += ['--nonmatching', *devices]
            extracted = subprocess.run(command, input=archive, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            require(extracted.returncode == 0, 'cpio extraction failed: ' + extracted.stderr.decode(errors='replace'))
            tree = {guest(root, p, '/'): p for p in paths(root)}
            require(set(tree) - {'/'} == {p for p, r in rows.items() if p != '/' and r['t'] not in 'cb'}, 'cpio extraction path set')
            for p, row in rows.items():
                if row['t'] in 'cb':
                    continue
                host = tree[p]
                fields = host_fields(host)
                for key, value in fields.items():
                    if key == 'h':
                        row['h'] = value
                    else:
                        require(row[key] == value, f'cpio listing/extraction {p}: {key}')
                require(stat.S_IMODE(host.lstat().st_mode) == row['m'], 'cpio extracted mode: ' + p)
            actual.update(rows)
            print(f'oracle ramdisk archive {i}: {len(rows)} unique paths', flush=True)
    actual['/'] = dict(t='d', m=0o755, u=0, g=0, s=0, o='ramdisk', x={})
    compare(load_index(index), actual)
    print(f'RAMDISK ORACLE OK: {len(actual)} paths, lz4 + two GNU cpio extractions, devices from GNU cpio listing')


def ikconfig(kernel):
    """The config.gz a kernel file embeds, by Python's own gzip and a byte search: the
    image is one gzip member, the config the bytes between IKCFG_ST and IKCFG_ED."""
    image = gzip.decompress(kernel) if kernel[:2] == b'\x1f\x8b' else kernel
    require(image[56:60] == b'ARM\x64', 'arm64 Image magic')
    start = image.find(b'IKCFG_ST')
    require(start >= 0 and image.find(b'IKCFG_ST', start + 1) < 0, 'exactly one IKCFG_ST')
    end = image.find(b'IKCFG_ED', start + 8)
    require(end > start + 8, 'IKCFG_ED after IKCFG_ST')
    config = image[start + 8:end]
    require(config[:3] == b'\x1f\x8b\x08', 'embedded gzip')
    return config


def check_kernel(out, kernel):
    """M6-01: kernel.jsonl names exactly the kernel's embedded config.gz, as /proc/config.gz."""
    with open(out / 'kernel.jsonl', encoding='utf-8') as f:
        require(json.loads(next(f)) == {'format': FORMAT, 'build': BUILD}, 'kernel header')
        rows = [json.loads(line) for line in f]
    config = ikconfig(kernel.read_bytes())
    digest = hashlib.sha256(config).hexdigest()
    require(rows == [dict(p='/proc/config.gz', t='f', m=0o444, u=0, g=0, s=len(config), h=digest, x={}, o='kernel')],
            f'kernel rows: index={rows!r}, oracle size={len(config)} h={digest}')
    blob = out / 'blobs' / digest[:2] / digest
    require(blob.is_file() and blob.read_bytes() == config, 'kernel config blob')
    text = gzip.decompress(config).decode('ascii')
    require('# Linux/arm64 6.1.23 Kernel Configuration' in text.splitlines()[:4], 'config is Linux/arm64 6.1.23')
    require('CONFIG_ADVISE_SYSCALLS=y' in text.splitlines(), 'CONFIG_ADVISE_SYSCALLS=y (CR M4-04-2)')
    print(f'KERNEL ORACLE OK: /proc/config.gz {len(config)} bytes {digest}, Linux/arm64 6.1.23')


class ComparisonTests(unittest.TestCase):
    def test_ikconfig(self):
        config = gzip.compress(b'#\n# Linux/arm64 6.1.23 Kernel Configuration\n', mtime=0)
        image = bytearray(64)
        image[56:60] = b'ARM\x64'
        image += b'IKCFG_ST' + config + b'IKCFG_ED' + b'\0' * 16
        self.assertEqual(ikconfig(gzip.compress(bytes(image), mtime=0)), config)
        self.assertEqual(ikconfig(bytes(image)), config)
        for bad in (bytes(image).replace(b'ARM\x64', b'ARMx'), bytes(image).replace(b'IKCFG_ED', b'IKCFG_XX'),
                    bytes(image) + b'IKCFG_ST', bytes(image).replace(config[:3], b'xxx', 1)):
            with self.assertRaises(ValueError):
                ikconfig(bad)


    def test_apex_zip_mapping_and_negative_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'container'
            original = io.BytesIO()
            with zipfile.ZipFile(original, 'w') as z:
                z.writestr('other', b'prefix')
                info = zipfile.ZipInfo('apex_payload.img')
                info.extra = b'\xfe\xca\x04\x00abcd'
                z.writestr(info, b'payload')
                z.writestr('apex_manifest.pb', b'\x0a\x03a.b\x10\x01')
            for capex in (False, True):
                path.write_bytes(original.getvalue())
                if capex:
                    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as z:
                        z.writestr('original_apex', original.getvalue())
                        z.writestr('apex_manifest.pb', b'\x0a\x03a.b\x10\x01')
                row = apex_mapping(path, '/system/apex/a.' + ('capex' if capex else 'apex'))
                self.assertEqual(row['payload_off'], 35 + 6 + 30 + 16 + 8)
                self.assertEqual(row['payload_h'], hashlib.sha256(b'payload').hexdigest())
                self.assertEqual(row['payload_size'], 7)
                self.assertEqual(row['active_h'], hashlib.sha256(original.getvalue()).hexdigest())
                self.assertEqual(row['activation'], 'dm' if capex else 'loop')
                compare_apex([row], [row])
                for key, value in (('activation', 'loop' if capex else 'dm'), ('payload_h', '0' * 64)):
                    with self.assertRaisesRegex(ValueError, key):
                        compare_apex([dict(row, **{key: value})], [row])

    def test_ramdisk_trailer_split(self):
        header = b'070701' + b'00000000' * 11 + b'0000000b' + b'00000000'
        first = b'070701first payload' + header + b'TRAILER!!!\0'
        second = b'070701second payload' + header + b'TRAILER!!!\0'
        self.assertEqual(split_ramdisk(first + b'\0' * 94 + second + b'\0' * 210), [first + b'\0' * 94, second + b'\0' * 210])
        for bad in (first, first + b'nonzero padding' + second, first + second[:-1]):
            with self.assertRaises(ValueError):
                split_ramdisk(bad)

    def test_ramdisk_cpio_listing(self):
        rows = cpio_listing('-rwsr-x---   1 0 0 4 Jan  1  1970 init\nlrwxrwxrwx   1 0 0 4 Jan  1  1970 link -> init\ndrwxr-xr-x   2 0 0 0 Jan  1  1970 dev\ndrwx------   2 0 0 0 Jan  1  1970 dev')
        self.assertEqual(rows['/init']['m'], 0o4750)
        self.assertEqual(rows['/link']['l'], 'init')
        self.assertEqual(rows['/dev']['m'], 0o700)
        with self.assertRaises(ValueError):
            cpio_listing('-rwxr-x--- 1 0 0 4 Jan 1 1970 ../escape')

    def test_command_quoting(self):
        self.assertEqual(quote(Path('a b')), '"a b"')
        with self.assertRaises(ValueError):
            quote('/a\nb')
    def test_strict_paths_hash_and_metadata(self):
        a = {'/': {'t': 'd', 'm': 493}, '/file': {'t': 'f', 's': 3, 'h': 'abc', 'x': {'security.selinux': 'eAA='}}}
        compare(a, a)
        for mutation in ({'/': a['/']}, dict(a, **{'/extra': {}}), dict(a, **{'/file': dict(a['/file'], h='bad')}), dict(a, **{'/file': dict(a['/file'], x={})})):
            with self.assertRaises(ValueError):
                compare(mutation, a)

    def test_manifest(self):
        self.assertEqual(protobuf(b'\x0a\x03a.b\x10\x01'), ('a.b', 1))
        with self.assertRaises(ValueError):
            protobuf(b'\x0a\x05ab')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--partitions', type=Path)
    parser.add_argument('--index', type=Path)
    parser.add_argument('--expected', type=Path, default=Path(__file__).with_name('apex-expected.tsv'))
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--check-store', type=Path)
    parser.add_argument('--check-ramdisk', type=Path)
    parser.add_argument('--check-apex', type=Path)
    parser.add_argument('--apex', type=Path)
    parser.add_argument('--ramdisk', type=Path)
    parser.add_argument('--check-kernel', type=Path)
    parser.add_argument('--kernel', type=Path)
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=['compare.py'])
    elif args.check_store:
        check_store(args.check_store, args.expected)
    elif args.check_ramdisk:
        check_ramdisk(args.check_ramdisk)
    elif args.check_apex:
        check_apex(args.check_apex, args.expected, args.apex)
    elif args.check_kernel:
        require(args.kernel, '--kernel required')
        check_kernel(args.check_kernel, args.kernel)
    elif args.ramdisk:
        require(args.index, '--index required')
        execute_ramdisk(args.ramdisk, args.index)
    else:
        require(args.partitions and args.index, '--partitions and --index required')
        execute(args)
