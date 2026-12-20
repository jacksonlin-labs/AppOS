#!/usr/bin/env python3
"""A made-up store for the x86_64 loop: the shape of systems/<id>/store-<n> (tools/x86-test.sh
writes systems/<id>/store-1 and systems/<id>/store.current naming it, with APPOS_GUEST_DIR=systems/<id>)
with the names the m2_04 cases look for, and bytes of its own. No guest file is in here, and on a device
the same cases read the real image's store."""
import base64
import gzip
import hashlib
import json
import pathlib
import sys

ADBD = '6fcd2904cc868d0e17904c8273028039b77484fec5695f920db8cc6903f85014'
RUNTIME = '6feb742ae70dcbaf41b8aa99a85614cb856789efde79cc2dc497e83073b80620'
ADBD_SIZE = 6086656
RUNTIME_SIZE = 7159808
OFFSET = 4096
SELINUX = {'security.selinux': base64.b64encode(b'u:object_r:system_file:s0\0').decode()}
# M6-01: the store's kernel.jsonl names an IKCONFIG; this one is made up, with the image's
# header lines and the option CR M4-04-2 found missing (m6_01 reads it back).
CONFIG = (b'#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 6.1.23 Kernel Configuration\n#\n'
          b'# x86_64 fixture: not the image kernel\'s config\nCONFIG_ADVISE_SYSCALLS=y\n')
# M5-07: the service only takes a store whose index headers name the shipped image.
DESCRIPTOR = pathlib.Path(__file__).resolve().parents[2] / 'app' / 'res' / 'raw' / 'images.json'
GOLDEN_LAYOUT = pathlib.Path(__file__).resolve().parents[3] / 'ukernel' / 'unpack' / 'golden' / 'aosp34-layout.json'


def blob(root, name, data):
    path = root / 'blobs' / name[:2] / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def apex_file(size, seed):
    """An APEX file as far as a loop device can tell: an ext4 magic where one goes."""
    body = bytearray(seed * ((OFFSET + size + 8192) // len(seed) + 1))[:OFFSET + size + 8192]
    magic_at = OFFSET + 1024 + 56
    body[magic_at:magic_at + 2] = (0xef53).to_bytes(2, 'little')
    return bytes(body)


def row(path, kind, mode, uid, gid, size, **extra):
    return {'p': path, 't': kind, 'm': mode, 'u': uid, 'g': gid, 's': size, **extra,
            'x': SELINUX, 'o': 'apex'}


def main(out, image_id='aosp34-arm64-r04'):
    root = pathlib.Path(out)
    runtime_manifest = b'\n\x13com.android.runtime\x10\x01 fake x86 manifest bytes'
    adbd_manifest = b'\n\x10com.android.adbd\x10\x90\xc7\xb5\xa3\x01 fake x86 manifest ' + b'b' * 180
    linker = b'\x7fELF' + b'\0' * 4096
    runtime_h = '5cd36c6ec4280cbc51b9b6dec4841bd10e5c76266c28fed2e9b9ad3a0432e7f8'
    adbd_h = '749e12b5a6339d6c4bc75e411c5dd4f3934e808d7eafc6c70edffafe33045bee'
    linker_h = 'ffd6af09d964f0911365ebc0e5c8ab6a980886e62ca1df91d1a1f67684ac88dd'
    adbd_bin_h = '417852b75e5e2151e2df5de5d53cfec1f5f99c5dbdc1dec87fa8bd474099035b'
    # The image's own tree, for m2_05: names and owners as the real image has them.
    hosts = b'127.0.0.1       localhost\n::1             ip6-localhost\n'
    shared = b'shared by two paths\n'
    prop = b'ro.fixture=1\n'
    # The classes of a policy, for m2_07: what plat_sepolicy.cil says of them, in the
    # real image's shape (a common, a classcommon after its class, one classorder).
    cil = (b'; classes\n(common file (ioctl read write create getattr setattr lock relabelfrom relabelto '
           b'append map unlink link rename execute quotaon mounton audit_access open execmod))\n'
           b'(class security (compute_av compute_create load_policy setenforce read_policy))\n'
           b'(class process (fork transition sigchld sigkill sigstop signull signal ptrace))\n'
           b'(class file (execute_no_trans entrypoint))\n'
           b'(classcommon file file)\n'
           b'(class unix_stream_socket (connectto))\n'
           b'(class service_manager (add find list))\n'
           b'(classorder (security process file unix_stream_socket service_manager))\n'
           b'(type init) (typetransition kernel init_exec process init)\n')
    cil_h = hashlib.sha256(cil).hexdigest()
    hosts_h = hashlib.sha256(hosts).hexdigest()
    shared_h = hashlib.sha256(shared).hexdigest()
    prop_h = hashlib.sha256(prop).hexdigest()
    for name, data in ((hosts_h, hosts), (shared_h, shared), (prop_h, prop), (cil_h, cil)):
        blob(root, name, data)
    blob(root, RUNTIME, apex_file(RUNTIME_SIZE, b'runtime '))
    blob(root, ADBD, apex_file(ADBD_SIZE, b'adbd '))
    blob(root, runtime_h, runtime_manifest)
    blob(root, adbd_h, adbd_manifest)
    blob(root, linker_h, linker)
    blob(root, adbd_bin_h, linker)

    entries = json.loads(DESCRIPTOR.read_text(encoding='utf-8'))
    entry = next((e for e in entries if e['id'] == image_id), None)
    if entry is None:
        sys.exit(f'fixture: unknown image id in images.json: {image_id}')
    golden = json.loads(GOLDEN_LAYOUT.read_text(encoding='utf-8'))
    build_id = entry.get('buildId') or golden['buildId']
    head = json.dumps({'format': entry['storeFormat'], 'build': build_id}, separators=(',', ':'))
    # A first stage without modules: the header and nothing else.
    (root / 'ramdisk.jsonl').write_text(head + '\n')
    apexes = [
        {'name': 'com.android.adbd', 'version': 342090000, 'id': 'com.android.adbd@342090000',
         'kind': 'capex', 'source': '/system/apex/com.android.adbd.capex', 'source_h': '0' * 64,
         'active': '/data/apex/decompressed/com.android.adbd@342090000.decompressed.apex',
         'active_h': ADBD, 'payload_off': OFFSET, 'payload_size': ADBD_SIZE, 'payload_h': '1' * 64,
         'activation': 'dm', 'root': '/apex/com.android.adbd@342090000'},
        {'name': 'com.android.runtime', 'version': 1, 'id': 'com.android.runtime@1',
         'kind': 'apex', 'source': '/system/apex/com.android.runtime.apex', 'source_h': RUNTIME,
         'active': '/system/apex/com.android.runtime.apex', 'active_h': RUNTIME,
         'payload_off': OFFSET, 'payload_size': RUNTIME_SIZE, 'payload_h': '2' * 64,
         'activation': 'loop', 'root': '/apex/com.android.runtime@1'},
    ]
    (root / 'apex.jsonl').write_text(
        '\n'.join([head] + [json.dumps(a, separators=(',', ':')) for a in apexes]) + '\n')

    adbd = '/apex/com.android.adbd@342090000'
    runtime = '/apex/com.android.runtime@1'
    rows = [
        row('/apex', 'd', 0o755, 0, 0, 4096),
        row(adbd, 'd', 0o755, 1000, 1000, 4096),
        row(adbd + '/apex_manifest.pb', 'f', 0o644, 1000, 1000, len(adbd_manifest), h=adbd_h),
        row(adbd + '/bin', 'd', 0o755, 0, 2000, 4096),
        row(adbd + '/bin/adbd', 'f', 0o755, 0, 2000, len(linker), h=adbd_bin_h),
        row(runtime, 'd', 0o755, 1000, 1000, 4096),
        row(runtime + '/apex_manifest.pb', 'f', 0o644, 1000, 1000, len(runtime_manifest), h=runtime_h),
        row(runtime + '/bin', 'd', 0o755, 0, 2000, 4096),
        row(runtime + '/bin/linker64', 'f', 0o755, 0, 2000, len(linker), h=linker_h),
        row(runtime + '/bin/linker_asan64', 'l', 0o777, 0, 2000, 8, l='linker64'),
        row(runtime + '/lib64', 'd', 0o755, 0, 2000, 4096),
        row(runtime + '/lib64/libbase.so', 'l', 0o777, 0, 2000, 24, l='/system/lib64/libbase.so'),
        row(runtime + '/lib64/bionic', 'd', 0o755, 0, 2000, 4096),
        row(runtime + '/lib64/bionic/libc.so', 'f', 0o644, 1000, 1000, len(linker), h=linker_h),
    ]
    image = [
        ('/', 'd', 0o755, 0, 0, 4096, {}),
        ('/acct', 'd', 0o755, 0, 0, 4096, {}),
        ('/bin', 'l', 0o777, 0, 0, 11, {'l': '/system/bin'}),
        ('/data', 'd', 0o771, 1000, 1000, 4096, {}),
        ('/dev', 'd', 0o755, 0, 0, 4096, {}),
        ('/etc', 'l', 0o777, 0, 0, 11, {'l': '/system/etc'}),
        ('/linkerconfig', 'd', 0o755, 0, 0, 4096, {}),
        ('/mnt', 'd', 0o755, 0, 1000, 4096, {}),
        ('/proc', 'd', 0o755, 0, 0, 4096, {}),
        ('/sys', 'd', 0o755, 0, 0, 4096, {}),
        ('/system', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/apex', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/apex/com.android.runtime.apex', 'f', 0o644, 0, 0, OFFSET + RUNTIME_SIZE + 8192, {'h': RUNTIME}),
        ('/system/bin', 'd', 0o751, 0, 2000, 8192, {}),
        ('/system/bin/linker64', 'l', 0o755, 0, 2000, 38, {'l': '/apex/com.android.runtime/bin/linker64'}),
        ('/system/bin/run-as', 'f', 0o750, 0, 2000, len(linker), {'h': linker_h}),
        ('/system/bin/secilc', 'f', 0o700, 0, 0, len(linker), {'h': linker_h}),
        ('/system/bin/sh', 'f', 0o755, 0, 2000, len(linker), {'h': linker_h}),
        ('/system/build.prop', 'f', 0o600, 0, 0, len(prop), {'h': prop_h}),
        ('/system/etc', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/etc/fs_config_dirs', 'f', 0o444, 0, 0, len(shared), {'h': shared_h}),
        ('/system/etc/group', 'f', 0o644, 0, 0, len(shared), {'h': shared_h}),
        ('/system/etc/hosts', 'f', 0o644, 0, 0, len(hosts), {'h': hosts_h}),
        ('/system/etc/selinux', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/etc/selinux/plat_sepolicy.cil', 'f', 0o644, 0, 0, len(cil), {'h': cil_h}),
        ('/system/lib64', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/lib64/bootstrap', 'd', 0o755, 0, 0, 4096, {}),
        ('/system/lib64/bootstrap/libc.so', 'f', 0o644, 0, 0, len(linker), {'h': linker_h}),
        ('/system/lib64/libc.so', 'l', 0o644, 0, 0, 46, {'l': '/apex/com.android.runtime/lib64/bionic/libc.so'}),
    ]
    for path, kind, mode, uid, gid, size, extra in image:
        rows.append({**row(path, kind, mode, uid, gid, size, **extra), 'o': 'system'})
    # A path can be an APEX row or the image's /apex: the real index has both.
    rows = [r for r in rows if r['p'] != '/apex'] + [{**row('/apex', 'd', 0o755, 0, 0, 4096), 'o': 'system'}]
    rows.sort(key=lambda r: r['p'].encode())
    (root / 'index.jsonl').write_text(
        '\n'.join([head] + [json.dumps(r, separators=(',', ':')) for r in rows]) + '\n')
    config = gzip.compress(CONFIG, mtime=0)
    config_h = hashlib.sha256(config).hexdigest()
    blob(root, config_h, config)
    kernel = {'p': '/proc/config.gz', 't': 'f', 'm': 0o444, 'u': 0, 'g': 0, 's': len(config), 'h': config_h,
              'x': {}, 'o': 'kernel'}
    (root / 'kernel.jsonl').write_text(head + '\n' + json.dumps(kernel, separators=(',', ':')) + '\n')
    golden['buildId'] = build_id
    if 'api' in entry:
        golden['api'] = entry['api']
    if entry.get('id') == 'aosp34-arm64-r04':
        (root / 'layout.json').write_bytes(GOLDEN_LAYOUT.read_bytes())
    else:
        (root / 'layout.json').write_text(json.dumps(golden, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'aosp34-arm64-r04')
