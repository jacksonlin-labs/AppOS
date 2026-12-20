"""Check the built backend: arm64 ELF, public NDK dependencies only, the AppOS C entry exported.

Carried over from spike/g1/tools/check_artifact.py; the APK side is loader/app/build.sh's."""
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIB = ROOT / 'out/arm64-v8a/libgfxstream_backend.so'
# Stable NDK libraries; anything else means a platform dependency slipped in.
ALLOWED = {'libc.so', 'libm.so', 'libdl.so', 'liblog.so', 'libnativewindow.so'}
EXPORTS = (b'appos_gfx_start', b'appos_gfx_status', b'initLibrary')
PT_LOAD, PT_DYNAMIC, DT_NEEDED, DT_STRTAB, DT_TEXTREL = 1, 2, 1, 5, 22


def segments(data):
    phoff = struct.unpack_from('<Q', data, 32)[0]
    phsize, phnum = struct.unpack_from('<HH', data, 54)
    for i in range(phnum):
        kind, _flags, offset, vaddr, _paddr, filesz, _memsz, align = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + i * phsize)
        yield kind, offset, vaddr, filesz, align


def main():
    data = LIB.read_bytes()
    problems = []
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', data, 16) != (3, 183):
        problems.append('not an arm64 shared object')
    loads = [s for s in segments(data) if s[0] == PT_LOAD]
    dynamic = next(s for s in segments(data) if s[0] == PT_DYNAMIC)
    entries = [struct.unpack_from('<qQ', data, dynamic[1] + i)
               for i in range(0, dynamic[3], 16)]
    strtab_vaddr = next(v for tag, v in entries if tag == DT_STRTAB)
    strtab = next(off + strtab_vaddr - vaddr for _, off, vaddr, size, _ in loads
                  if vaddr <= strtab_vaddr < vaddr + size)
    needed = {data[strtab + v:data.index(b'\0', strtab + v)].decode()
              for tag, v in entries if tag == DT_NEEDED}
    if needed - ALLOWED:
        problems.append(f'non-NDK dependencies: {sorted(needed - ALLOWED)}')
    if any(tag == DT_TEXTREL for tag, _ in entries):
        problems.append('DT_TEXTREL present')
    if min(s[4] for s in loads) < 4096:
        problems.append('LOAD alignment below 4 KiB')
    for name in EXPORTS:
        if b'\0' + name + b'\0' not in data:
            problems.append(f'missing export {name.decode()}')
    print(f'{LIB.name}: {len(data)} bytes, NEEDED {sorted(needed)}')
    for problem in problems:
        print(f'FAIL: {problem}')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
