use crate::{
    store::{Entry, Store},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

struct Inode {
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    raw: u32,
    layout: u16,
    end: u64,
    x: BTreeMap<String, Vec<u8>>,
}
pub struct Erofs<'a> {
    r: &'a mut dyn ReadSeek,
    bs: u64,
    size: u64,
    meta: u64,
    xbase: u64,
    root: u64,
    padding: bool,
}
impl<'a> Erofs<'a> {
    pub fn open(r: &'a mut dyn ReadSeek) -> Result<Self> {
        let b = read_at(r, 1024, 128)?;
        let bits = b[12];
        if u32le(&b, 0)? != 0xe0f5e1e2 || !(9..=16).contains(&bits) {
            return Err(bad("EROFS superblock"));
        }
        let incompat = u32le(&b, 80)?;
        // 0x1 = ZERO_PADDING, 0x2 = COMPR_CFGS | BIG_PCLUSTER (API 35+ system_dlkm).
        if incompat & !3 != 0 {
            return Err(unsupported(format!(
                "EROFS unsupported incompat features {incompat:#x}"
            )));
        }
        let bs = 1u64 << bits;
        let size = u32le(&b, 36)? as u64 * bs;
        let meta = u32le(&b, 40)? as u64 * bs;
        let xbase = u32le(&b, 44)? as u64 * bs;
        if size > length(r)? || size < 1152 || meta >= size || xbase >= size {
            return Err(bad("EROFS geometry"));
        }
        Ok(Self {
            r,
            bs,
            size,
            meta,
            xbase,
            root: u16le(&b, 14)? as u64,
            padding: u32le(&b, 80)? & 1 != 0,
        })
    }
    fn read(&mut self, o: u64, n: usize) -> Result<Vec<u8>> {
        if o.checked_add(n as u64)
            .filter(|&v| v <= self.size)
            .is_none()
        {
            return Err(bad("EROFS offset"));
        }
        read_at(self.r, o, n)
    }
    fn inode(&mut self, n: u64) -> Result<Inode> {
        let off = n
            .checked_mul(32)
            .and_then(|v| self.meta.checked_add(v))
            .ok_or_else(|| bad("EROFS nid overflow"))?;
        let b = self.read(off, 32)?;
        let fmt = u16le(&b, 0)?;
        let isize = if fmt & 1 == 0 { 32 } else { 64 };
        if fmt & !15 != 0 || (fmt >> 1) > 3 {
            return Err(bad("EROFS inode layout"));
        }
        self.read(off, isize)?;
        let xc = u16le(&b, 2)? as usize;
        let xs = if xc == 0 { 0 } else { 12 + (xc - 1) * 4 };
        let end = off + isize as u64 + xs as u64;
        let mut x = BTreeMap::new();
        if xs > 0 {
            let a = self.read(off + isize as u64, xs)?;
            let count = a[4] as usize;
            let mut p = 12 + count * 4;
            bytes(&a, p, 0)?;
            for i in 0..count {
                let id = u32le(&a, 12 + i * 4)? as u64;
                let pos = self.xbase + id * 4;
                let h = self.read(pos, 4)?;
                let len = 4 + h[0] as usize + u16le(&h, 2)? as usize;
                let e = self.read(pos, len)?;
                attr(&e, &mut x)?;
            }
            while p < a.len() {
                let used = attr(&a[p..], &mut x)?;
                p += (used + 3) & !3;
            }
            if p != a.len() {
                return Err(bad("EROFS xattr alignment"));
            }
        }
        let size = if fmt & 1 == 0 {
            u32le(&b, 8)? as u64
        } else {
            u64le(&b, 8)?
        };
        if size > 1u64 << 40 {
            return Err(bad("EROFS inode size"));
        }
        Ok(Inode {
            mode: u16le(&b, 4)?,
            uid: if fmt & 1 == 0 {
                u16le(&b, 24)? as u32
            } else {
                u32le(&b, 24)?
            },
            gid: if fmt & 1 == 0 {
                u16le(&b, 26)? as u32
            } else {
                u32le(&b, 28)?
            },
            size,
            raw: u32le(&b, 16)?,
            layout: fmt >> 1,
            end,
            x,
        })
    }
    fn heads(&mut self, n: &Inode) -> Result<Vec<(u64, u64, u16, u64)>> {
        if self.bs != 4096 {
            return Err(unsupported("EROFS compressed logical cluster size unsupported"));
        }
        let map = (n.end + 7) & !7;
        let h = self.read(map, 8)?;
        let advise = u16le(&h, 4)?;
        // 0x1 = COMPACTED_2B, 0x2 = BIG_PCLUSTER_1, 0x4 = BIG_PCLUSTER_2.
        let big = advise & 6 != 0;
        if advise & !7 != 0 || h[6] != 0 || h[7] != 0 {
            return Err(unsupported(format!(
                "EROFS unsupported compression configuration advise={advise:#x} alg={} clusterbits={}",
                h[6], h[7]
            )));
        }
        let count = n.size.div_ceil(self.bs);
        if count > 16_000_000 {
            return Err(bad("EROFS index limit"));
        }
        let base = map + 8;
        let initial = ((32 - base % 32) / 4) & 7;
        let middle = if advise & 1 != 0 && count > initial {
            (count - initial) / 16 * 16
        } else {
            0
        };
        let mut heads = Vec::new();
        let mut cblk = BTreeMap::new();
        for i in 0..count {
            let (kind, ofs, physical) = if n.layout == 1 {
                let e = self.read(map + 16 + i * 8, 8)?;
                let kind = u16le(&e, 0)? & 3;
                if kind == 2 {
                    let delta = u16le(&e, 4)? as u64;
                    if big && delta & 0x800 != 0 {
                        let cnt = delta & 0x7ff;
                        if i == 0 || cnt == 0 {
                            return Err(bad("EROFS big pcluster cblkcnt"));
                        }
                        cblk.insert(i, cnt);
                        (kind, 0, 0)
                    } else if delta == 0 || delta > i {
                        return Err(bad("EROFS NONHEAD delta"));
                    } else {
                        (kind, 0, 0)
                    }
                } else {
                    (kind, u16le(&e, 2)? as u64, u32le(&e, 4)? as u64)
                }
            } else {
                let (pos, unit, vcnt) = if i < initial {
                    (base + i * 4, 4, 2)
                } else if i < initial + middle {
                    (base + initial * 4 + (i - initial) * 2, 2, 16)
                } else {
                    (
                        base + initial * 4 + middle * 2 + (i - initial - middle) * 4,
                        4,
                        2,
                    )
                };
                let packsize = unit * vcnt;
                let pack = self.read(pos / packsize * packsize, packsize as usize)?;
                let index = ((pos % packsize) / unit) as usize;
                let width = ((packsize - 4) * 8 / vcnt) as usize;
                let decoded = packed_bits(&pack, index * width, width)?;
                let kind = ((decoded >> 12) & 3) as u16;
                let ofs = (decoded & 4095) as u64;
                if kind == 2 && big && ofs & 0x800 != 0 {
                    let cnt = ofs & 0x7ff;
                    if i == 0 || cnt == 0 {
                        return Err(bad("EROFS big pcluster cblkcnt"));
                    }
                    cblk.insert(i, cnt);
                }
                let mut prior = 0u64;
                if !big {
                    for j in 0..index {
                        if (packed_bits(&pack, j * width, width)? >> 12) & 3 != 2 {
                            prior += 1;
                        }
                    }
                    prior += 1;
                } else {
                    // Linux fs/erofs/zmap.c unpack_compacted_index for BIG_PCLUSTER:
                    // walk backwards across this pack counting physical blocks per cluster.
                    let mut j = index as i64;
                    while j > 0 {
                        j -= 1;
                        let d = packed_bits(&pack, j as usize * width, width)?;
                        let (t, lo) = ((d >> 12) & 3, (d & 4095) as u64);
                        if t == 2 {
                            if lo & 0x800 != 0 {
                                let cnt = lo & 0x7ff;
                                if cnt == 0 {
                                    return Err(bad("EROFS big pcluster cblkcnt"));
                                }
                                j -= 1;
                                prior = prior
                                    .checked_add(cnt)
                                    .ok_or_else(|| bad("EROFS physical overflow"))?;
                                continue;
                            }
                            if lo <= 1 {
                                return Err(bad("EROFS big pcluster d0"));
                            }
                            j -= lo as i64 - 2;
                            continue;
                        }
                        prior = prior
                            .checked_add(1)
                            .ok_or_else(|| bad("EROFS physical overflow"))?;
                    }
                }
                let base_blk = u32le(&pack, (packsize - 4) as usize)? as u64;
                let phys = base_blk
                    .checked_add(prior)
                    .ok_or_else(|| bad("EROFS physical overflow"))?;
                (kind, ofs, phys)
            };
            if kind == 2 {
                continue;
            }
            if kind == 3 || ofs >= self.bs {
                return Err(bad("EROFS compressed index"));
            }
            let start = i * self.bs + ofs;
            if start > n.size || heads.last().is_some_and(|&(prev, _, _, _)| start <= prev) {
                return Err(bad(format!(
                    "EROFS head order: index {i}, offset {ofs}, size {}, map {map:x}",
                    n.size
                )));
            }
            // The final index can describe an empty plain tail exactly at EOF.
            if start == n.size {
                continue;
            }
            if physical >= self.size / self.bs {
                return Err(bad("EROFS physical cluster bounds"));
            }
            heads.push((start, physical, kind, i));
        }
        if n.size != 0 && heads.first().map(|v| v.0) != Some(0) {
            return Err(bad("EROFS missing first head"));
        }
        let total_blocks = self.size / self.bs;
        let mut out = Vec::with_capacity(heads.len());
        for (start, physical, kind, idx) in heads {
            let blocks = *cblk.get(&(idx + 1)).unwrap_or(&1);
            if blocks == 0
                || blocks.saturating_mul(self.bs) > 16 * 1024 * 1024
                || physical
                    .checked_add(blocks)
                    .filter(|&end| end <= total_blocks)
                    .is_none()
            {
                return Err(bad("EROFS physical cluster bounds"));
            }
            out.push((start, physical, kind, blocks));
        }
        Ok(out)
    }
    fn data(&mut self, n: &Inode, w: &mut dyn Write) -> Result<()> {
        if n.layout == 0 || n.layout == 2 {
            let inline = if n.layout == 2 { n.size % self.bs } else { 0 };
            let external = n.size - inline;
            let mut pos = 0;
            while pos < external {
                let take = (external - pos).min(self.bs) as usize;
                w.write_all(&self.read(n.raw as u64 * self.bs + pos, take)?)?;
                pos += take as u64;
            }
            if inline > 0 {
                if n.end % self.bs + inline > self.bs {
                    return Err(bad("EROFS inline tail crosses block"));
                }
                w.write_all(&self.read(n.end, inline as usize)?)?;
            }
            return Ok(());
        }
        let heads = self.heads(n)?;
        for (i, &(start, physical, kind, blocks)) in heads.iter().enumerate() {
            let end = heads.get(i + 1).map(|v| v.0).unwrap_or(n.size);
            let len = usize::try_from(end - start).map_err(|_| bad("EROFS extent size"))?;
            if len > 4 * 1024 * 1024 {
                return Err(bad("EROFS decompressed cluster limit"));
            }
            let b = self.read(physical * self.bs, (blocks * self.bs) as usize)?;
            if kind == 0 {
                w.write_all(bytes(&b, 0, len)?)?;
            } else {
                let offset = if self.padding {
                    b.iter()
                        .position(|&v| v != 0)
                        .ok_or_else(|| bad("EROFS empty compressed block"))?
                } else {
                    0
                };
                w.write_all(&lz4_prefix(&b[offset..], len).map_err(|e| {
                    bad(format!("cluster {physical} at {start}, length {len}: {e}"))
                })?)?;
            }
        }
        Ok(())
    }
    pub fn extract(&mut self, store: &mut Store, root: &str, origin: &str) -> Result<()> {
        let mut todo = vec![(self.root, root.to_string(), 0)];
        let mut dirs = BTreeSet::new();
        let mut total = 0;
        while let Some((nid, p, depth)) = todo.pop() {
            total += 1;
            if depth > 256 || total > 2_000_000 {
                return Err(bad("EROFS tree limit"));
            }
            let n = self.inode(nid)?;
            let mut e = Entry::new(p.clone(), n.mode, n.uid, n.gid, n.size, origin)?;
            e.x = n.x.clone();
            match e.t {
                'f' => {
                    e.h = Some(
                        store
                            .blob(|w| self.data(&n, w))
                            .map_err(|err| bad(format!("{p}: {err}")))?,
                    );
                }
                'l' => {
                    if n.size > 4096 {
                        return Err(bad("EROFS symlink length"));
                    }
                    let mut b = Vec::new();
                    self.data(&n, &mut b)?;
                    if b.contains(&0) {
                        return Err(bad("EROFS NUL symlink"));
                    }
                    e.l = Some(text(&b)?);
                }
                'd' => {
                    if !dirs.insert(nid) {
                        return Err(bad("EROFS directory cycle"));
                    }
                    if n.size > 64 * 1024 * 1024 {
                        return Err(bad("EROFS directory size"));
                    }
                    let mut b = Vec::new();
                    self.data(&n, &mut b)?;
                    let mut names = BTreeSet::new();
                    for block in b.chunks(self.bs as usize) {
                        let first = u16le(block, 8)? as usize;
                        if first == 0 || first % 12 != 0 || first > block.len() {
                            return Err(bad("EROFS directory name offset"));
                        }
                        let count = first / 12;
                        for i in 0..count {
                            let off = u16le(block, i * 12 + 8)? as usize;
                            let end = if i + 1 < count {
                                u16le(block, (i + 1) * 12 + 8)? as usize
                            } else {
                                block.len()
                            };
                            if off < first || end < off || end > block.len() {
                                return Err(bad("EROFS directory bounds"));
                            }
                            let mut name = &block[off..end];
                            if let Some(z) = name.iter().position(|&v| v == 0) {
                                name = &name[..z];
                            }
                            if name == b"." || name == b".." {
                                continue;
                            }
                            let path = child(&p, name)?;
                            if !names.insert(path.clone()) {
                                return Err(bad("EROFS duplicate name"));
                            }
                            todo.push((u64le(block, i * 12)?, path, depth + 1));
                        }
                    }
                }
                'c' | 'b' => e.r = Some(n.raw as u64),
                _ => {}
            }
            store.insert(e)?;
        }
        Ok(())
    }
}
fn packed_bits(b: &[u8], offset: usize, width: usize) -> Result<u32> {
    if width > 32 || offset + width > b.len() * 8 {
        return Err(bad("EROFS compact bit offset"));
    }
    let mut n = 0;
    for j in 0..width {
        n |= (((b[(offset + j) / 8] >> ((offset + j) % 8)) & 1) as u32) << j;
    }
    Ok(n)
}
fn attr(b: &[u8], out: &mut BTreeMap<String, Vec<u8>>) -> Result<usize> {
    let h = bytes(b, 0, 4)?;
    let len = h[0] as usize;
    let size = u16le(h, 2)? as usize;
    let name = xname(h[1], bytes(b, 4, len)?)?;
    if out
        .insert(name, bytes(b, 4 + len, size)?.to_vec())
        .is_some()
    {
        return Err(bad("EROFS duplicate xattr"));
    }
    Ok(4 + len + size)
}

/// EROFS may end a physical block mid-match. Decode only the indexed logical range.
fn lz4_prefix(b: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut out = vec![0; size];
    if let Ok(n) = lz4_flex::block::decompress_into(b, &mut out) {
        if n == size {
            return Ok(out);
        }
    }
    let mut p = 0;
    let mut used = 0;
    while used < size {
        let token = *b.get(p).ok_or_else(|| bad("LZ4 token"))?;
        p += 1;
        let literal = lzlen(b, &mut p, (token >> 4) as usize)?;
        let copy = literal.min(size - used);
        out[used..used + copy].copy_from_slice(bytes(b, p, copy)?);
        used += copy;
        if used == size {
            return Ok(out);
        }
        p = p
            .checked_add(literal)
            .ok_or_else(|| bad("LZ4 literal overflow"))?;
        let distance = u16le(b, p)? as usize;
        p += 2;
        if distance == 0 || distance > used {
            return Err(bad("LZ4 match distance"));
        }
        let matched = lzlen(b, &mut p, (token & 15) as usize)?
            .checked_add(4)
            .ok_or_else(|| bad("LZ4 match length"))?;
        for _ in 0..matched.min(size - used) {
            out[used] = out[used - distance];
            used += 1;
        }
    }
    Ok(out)
}
fn lzlen(b: &[u8], p: &mut usize, n: usize) -> Result<usize> {
    let mut n = n;
    if n == 15 {
        loop {
            let x = *b.get(*p).ok_or_else(|| bad("LZ4 length"))?;
            *p += 1;
            n = n
                .checked_add(x as usize)
                .ok_or_else(|| bad("LZ4 length overflow"))?;
            if x != 255 {
                break;
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn image(layout: u16) -> Vec<u8> {
        let mut b = vec![0; 16384];
        let s = &mut b[1024..1152];
        s[..4].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
        s[12] = 12;
        s[14] = 40;
        s[36] = 4;
        let n = &mut b[1280..1312];
        n[..2].copy_from_slice(&(layout << 1).to_le_bytes());
        n[4..6].copy_from_slice(&0x81a4u16.to_le_bytes());
        n[8..12].copy_from_slice(&5u32.to_le_bytes());
        n[16] = 2;
        if layout == 0 {
            b[8192..8197].copy_from_slice(b"hello");
        } else if layout == 2 {
            b[1312..1317].copy_from_slice(b"hello");
        } else if layout == 1 {
            b[1328] = 1;
            b[1332] = 2;
            b[8192..8198].copy_from_slice(b"\x50hello");
        } else {
            b[1321] = 0x10;
            b[1324] = 1;
            b[8192..8198].copy_from_slice(b"\x50hello");
        }
        b
    }
    #[test]
    fn erofs_four_layouts() {
        for layout in 0..4 {
            let b = image(layout);
            let mut r = io::Cursor::new(&b);
            let mut fs = Erofs::open(&mut r).unwrap();
            let n = fs.inode(40).unwrap();
            let mut out = Vec::new();
            fs.data(&n, &mut out).unwrap();
            assert_eq!(out, b"hello");
            assert!(fs.inode(u64::MAX).is_err());
            assert!(Erofs::open(&mut io::Cursor::new(&b[..1100])).is_err());
        }
    }
    #[test]
    fn erofs_lz4_matches() {
        let input = vec![b'x'; 10000];
        let c = lz4_flex::block::compress(&input);
        assert_eq!(lz4_prefix(&c, 10000).unwrap(), input);
        assert_eq!(lz4_prefix(&c, 5000).unwrap(), vec![b'x'; 5000]);
        for b in [b"\x00\x00\x00".as_slice(), b"\xf0", b"\x10a\x02\x00"] {
            assert!(lz4_prefix(b, 32).is_err());
        }
    }
    #[test]
    fn compact_2b_lz4_and_bounds() {
        let mut b = image(3);
        b.resize(64 * 4096, 0);
        b[1060..1064].copy_from_slice(&64u32.to_le_bytes());
        b[1104..1108].copy_from_slice(&1u32.to_le_bytes());
        b[1288..1292].copy_from_slice(&(22u32 * 4096).to_le_bytes());
        b[1312..1376].fill(0);
        b[1316] = 1;
        for (pack, count, base) in [
            (1320usize, 2usize, 9u32),
            (1328, 2, 11),
            (1336, 2, 13),
            (1344, 16, 15),
        ] {
            let size = if count == 2 { 8 } else { 32 };
            let width = (size - 4) * 8 / count;
            for i in 0..count {
                let bit = i * width + 12;
                b[pack + bit / 8] |= 1 << (bit % 8);
            }
            b[pack + size - 4..pack + size].copy_from_slice(&base.to_le_bytes());
        }
        let mut expected = Vec::new();
        for i in 0..22usize {
            let data = vec![b'a' + i as u8; 4096];
            let compressed = lz4_flex::block::compress(&data);
            let end = (11 + i) * 4096;
            b[end - compressed.len()..end].copy_from_slice(&compressed);
            expected.extend(data);
        }
        let mut r = io::Cursor::new(&b);
        let mut fs = Erofs::open(&mut r).unwrap();
        let n = fs.inode(40).unwrap();
        let mut actual = Vec::new();
        fs.data(&n, &mut actual).unwrap();
        assert_eq!(actual, expected);
        b[1324..1328].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut r = io::Cursor::new(b);
        let mut fs = Erofs::open(&mut r).unwrap();
        let n = fs.inode(40).unwrap();
        assert!(fs.data(&n, &mut Vec::new()).is_err());
    }
    #[test]
    fn directory_cycle() {
        let mut b = image(2);
        b[1284..1286].copy_from_slice(&0x41edu16.to_le_bytes());
        b[1288..1292].copy_from_slice(&13u32.to_le_bytes());
        b[1312..1325].fill(0);
        b[1312] = 40;
        b[1320] = 12;
        b[1324] = b'a';
        let path = std::env::temp_dir().join(format!("appos-erofs-cycle-{}", std::process::id()));
        let mut store = Store::new(&path, crate::store::Header { format: 1, build: "test".into() }).unwrap();
        assert!(Erofs::open(&mut io::Cursor::new(b))
            .unwrap()
            .extract(&mut store, "/system_dlkm", "system_dlkm")
            .is_err());
        std::fs::remove_dir_all(path).unwrap();
    }

    fn put_bits(buf: &mut [u8], bit_offset: usize, width: usize, value: u32) {
        for j in 0..width {
            if (value >> j) & 1 != 0 {
                buf[(bit_offset + j) / 8] |= 1 << ((bit_offset + j) % 8);
            }
        }
    }

    #[test]
    fn big_pcluster_compacted_2b_cblkcnt_and_bounds() {
        // Synthetic big pcluster (advise=7: COMPACTED_2B | BIG_PCLUSTER_1 | BIG_PCLUSTER_2).
        // 22 logical blocks:
        // - initial 6 blocks (3 x 4B packs @ 1320, 1328, 1336):
        //   0..3 = one 3-lcluster compressed cluster stored in 2 physical blocks (cblkcnt=2)
        //          idx 0: HEAD(kind=1, ofs=0) @ blk 10
        //          idx 1: NONHEAD(kind=2, CBLKCNT | 2)
        //          idx 2: NONHEAD(kind=2, d0=2)
        //   3..5 = one 2-lcluster compressed cluster stored in 2 physical blocks (cblkcnt=2)
        //          idx 3: HEAD(kind=1, ofs=0) @ blk 12
        //          idx 4: NONHEAD(kind=2, CBLKCNT | 2)
        //   5    = single-block HEAD(kind=1, ofs=0) @ blk 14
        // - middle 16 blocks (1 x 2B pack @ 1344, width=14 bits, base_blk=15):
        //   6..9 = 3-lcluster compressed cluster in 2 physical blocks (blk 15..17):
        //          slot 0: HEAD(1, 0), slot 1: NONHEAD(2, CBLKCNT|2), slot 2: NONHEAD(2, d0=2)
        //   9..22 = 13 single-block clusters @ blk 17..30
        let mut b = image(3);
        b.resize(64 * 4096, 0);
        b[1060..1064].copy_from_slice(&64u32.to_le_bytes());
        b[1104..1108].copy_from_slice(&3u32.to_le_bytes()); // ZERO_PADDING | BIG_PCLUSTER
        b[1288..1292].copy_from_slice(&(22u32 * 4096).to_le_bytes());
        b[1312..1376].fill(0);
        b[1316..1318].copy_from_slice(&7u16.to_le_bytes()); // advise = 7

        // Pack 0 @ 1320 (2 entries, 16-bit width, base = 10): [HEAD, NONHEAD CBLKCNT=2]
        put_bits(&mut b[1320..1328], 0, 16, 1 << 12);
        put_bits(&mut b[1320..1328], 16, 16, (2 << 12) | 0x800 | 2);
        b[1324..1328].copy_from_slice(&10u32.to_le_bytes());
        // Pack 1 @ 1328 (base = 12): [NONHEAD d0=2, HEAD]
        // Note: idx 3 has index=1; walking back sees idx 2 NONHEAD d0=2 -> j -= 0 -> stops at 0 -> prior=0 -> blk 12.
        put_bits(&mut b[1328..1336], 0, 16, (2 << 12) | 2);
        put_bits(&mut b[1328..1336], 16, 16, 1 << 12);
        b[1332..1336].copy_from_slice(&12u32.to_le_bytes());
        // Pack 2 @ 1336 (base = 12): [NONHEAD CBLKCNT=2, HEAD]
        // idx 5 has index=1; walking back sees idx 4 CBLKCNT=2 -> prior=2 -> blk 14.
        put_bits(&mut b[1336..1344], 0, 16, (2 << 12) | 0x800 | 2);
        put_bits(&mut b[1336..1344], 16, 16, 1 << 12);
        b[1340..1344].copy_from_slice(&12u32.to_le_bytes());

        // Middle 2B pack @ 1344 (16 entries, 14-bit width, base = 15)
        let pack = &mut b[1344..1376];
        put_bits(pack, 0 * 14, 14, 1 << 12);
        put_bits(pack, 1 * 14, 14, (2 << 12) | 0x800 | 2);
        put_bits(pack, 2 * 14, 14, (2 << 12) | 2);
        for slot in 3..16 {
            put_bits(pack, slot * 14, 14, 1 << 12);
        }
        pack[28..32].copy_from_slice(&15u32.to_le_bytes());

        // Populate incompressible-ish data requiring 2 physical blocks (> 4096 compressed) for big clusters.
        let mut expected = Vec::new();
        let make_chunk = |seed: u8, nblocks: usize| -> Vec<u8> {
            (0..nblocks * 4096)
                .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 5)) as u8))
                .collect()
        };
        let clusters: [(usize, usize, Vec<u8>); 17] = [
            (10, 2, make_chunk(1, 3)),
            (12, 2, make_chunk(2, 2)),
            (14, 1, vec![b'C'; 4096]),
            (15, 2, make_chunk(4, 3)),
            (17, 1, vec![b'd'; 4096]),
            (18, 1, vec![b'e'; 4096]),
            (19, 1, vec![b'f'; 4096]),
            (20, 1, vec![b'g'; 4096]),
            (21, 1, vec![b'h'; 4096]),
            (22, 1, vec![b'i'; 4096]),
            (23, 1, vec![b'j'; 4096]),
            (24, 1, vec![b'k'; 4096]),
            (25, 1, vec![b'l'; 4096]),
            (26, 1, vec![b'm'; 4096]),
            (27, 1, vec![b'n'; 4096]),
            (28, 1, vec![b'o'; 4096]),
            (29, 1, vec![b'p'; 4096]),
        ];
        for (pblk, nblks, plain) in &clusters {
            let compressed = lz4_flex::block::compress(plain);
            assert!(compressed.len() <= nblks * 4096);
            let end = (*pblk + *nblks) * 4096;
            b[end - compressed.len()..end].copy_from_slice(&compressed);
            expected.extend_from_slice(plain);
        }

        let mut r = io::Cursor::new(&b);
        let mut fs = Erofs::open(&mut r).unwrap();
        let n = fs.inode(40).unwrap();
        let mut actual = Vec::new();
        fs.data(&n, &mut actual).unwrap();
        assert_eq!(actual, expected);

        // Zero cblkcnt is rejected.
        let mut zero_cnt = b.clone();
        zero_cnt[1322..1324].copy_from_slice(&((2u16 << 12) | 0x800).to_le_bytes());
        let mut r = io::Cursor::new(&zero_cnt);
        let mut fs = Erofs::open(&mut r).unwrap();
        let n = fs.inode(40).unwrap();
        assert!(fs.data(&n, &mut Vec::new()).is_err());

        // Unsupported incompat bit returns ErrorKind::Unsupported.
        let mut bad_feat = b.clone();
        bad_feat[1104..1108].copy_from_slice(&0x80u32.to_le_bytes());
        let err = Erofs::open(&mut io::Cursor::new(&bad_feat)).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
