use crate::{
    store::{Entry, Store},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

#[derive(Clone)]
struct Inode {
    raw: Vec<u8>,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    flags: u32,
    acl: u64,
}
#[derive(Clone, Debug)]
struct Extent {
    logical: u64,
    physical: u64,
    count: u64,
    zero: bool,
}
pub struct Ext4<'a> {
    r: &'a mut dyn ReadSeek,
    bs: u64,
    blocks: u64,
    inodes: u32,
    ipg: u32,
    isize: usize,
    tables: Vec<u64>,
}
impl<'a> Ext4<'a> {
    pub fn open(r: &'a mut dyn ReadSeek) -> Result<Self> {
        let sb = read_at(r, 1024, 1024)?;
        if u16le(&sb, 56)? != 0xef53 {
            return Err(bad("ext4 magic"));
        }
        let log = u32le(&sb, 24)?;
        if log > 6 {
            return Err(bad("ext4 block size"));
        }
        let bs = 1024u64 << log;
        let inc = u32le(&sb, 96)?;
        let ro = u32le(&sb, 100)?;
        if inc & !(0x2 | 0x40 | 0x80 | 0x200) != 0 || ro & 0x600 != 0 || u32le(&sb, 92)? & 4 != 0 {
            return Err(bad("unsupported ext4 features"));
        }
        let blocks = u32le(&sb, 4)? as u64
            | if inc & 0x80 != 0 {
                (u32le(&sb, 336)? as u64) << 32
            } else {
                0
            };
        let first = u32le(&sb, 20)? as u64;
        let bpg = u32le(&sb, 32)? as u64;
        let ipg = u32le(&sb, 40)?;
        let inodes = u32le(&sb, 0)?;
        let isize = u16le(&sb, 88)? as usize;
        let ds = if inc & 0x80 != 0 {
            u16le(&sb, 254)? as usize
        } else {
            32
        };
        if blocks <= first
            || blocks
                .checked_mul(bs)
                .filter(|&v| v <= length(r).unwrap_or(0))
                .is_none()
            || bpg == 0
            || ipg == 0
            || inodes < 2
            || isize < 128
            || isize > bs as usize
            || isize % 4 != 0
            || ds < 32
            || ds > bs as usize
        {
            return Err(bad("ext4 geometry"));
        }
        let groups = (blocks - first).div_ceil(bpg);
        if groups > 1_000_000 || (inodes as u64).div_ceil(ipg as u64) > groups {
            return Err(bad("ext4 group count"));
        }
        let mut tables = Vec::new();
        for g in 0..groups {
            let d = read_at(r, (first + 1) * bs + g * ds as u64, ds)?;
            let t = u32le(&d, 8)? as u64
                | if ds >= 64 {
                    (u32le(&d, 40)? as u64) << 32
                } else {
                    0
                };
            if t == 0
                || t.checked_add((ipg as u64 * isize as u64).div_ceil(bs))
                    .filter(|&v| v <= blocks)
                    .is_none()
            {
                return Err(bad("ext4 inode table"));
            }
            tables.push(t);
        }
        Ok(Self {
            r,
            bs,
            blocks,
            inodes,
            ipg,
            isize,
            tables,
        })
    }
    fn block(&mut self, b: u64) -> Result<Vec<u8>> {
        if b >= self.blocks {
            return Err(bad("ext4 block outside fs"));
        }
        read_at(self.r, b * self.bs, self.bs as usize)
    }
    fn inode(&mut self, n: u32) -> Result<Inode> {
        if n == 0 || n > self.inodes {
            return Err(bad("ext4 inode number"));
        }
        let group = (n - 1) / self.ipg;
        let index = (n - 1) % self.ipg;
        let table = *self
            .tables
            .get(group as usize)
            .ok_or_else(|| bad("ext4 inode group"))?;
        let raw = read_at(
            self.r,
            table * self.bs + index as u64 * self.isize as u64,
            self.isize,
        )?;
        let mode = u16le(&raw, 0)?;
        let uid = u16le(&raw, 2)? as u32 | ((u16le(&raw, 120)? as u32) << 16);
        let gid = u16le(&raw, 24)? as u32 | ((u16le(&raw, 122)? as u32) << 16);
        let size = u32le(&raw, 4)? as u64 | ((u32le(&raw, 108)? as u64) << 32);
        let flags = u32le(&raw, 32)?;
        let acl = u32le(&raw, 104)? as u64 | ((u16le(&raw, 118)? as u64) << 32);
        // shared_blocks and sparse files can have logical sizes larger than the filesystem.
        if size > 1u64 << 40 || flags & (0x10000000 | 0x800) != 0 {
            return Err(bad(format!("ext4 inode {n} size {size}, flags {flags:x}")));
        }
        Ok(Inode {
            raw,
            mode,
            uid,
            gid,
            size,
            flags,
            acl,
        })
    }
    fn tree(
        &mut self,
        b: &[u8],
        depth: Option<u16>,
        seen: &mut BTreeSet<u64>,
        out: &mut Vec<Extent>,
        lo: u64,
        hi: u64,
    ) -> Result<()> {
        if u16le(b, 0)? != 0xf30a {
            return Err(bad("extent magic"));
        }
        let n = u16le(b, 2)? as usize;
        let max = u16le(b, 4)? as usize;
        let d = u16le(b, 6)?;
        if d > 5 || depth.is_some_and(|v| v != d) || n > max || 12 + max * 12 > b.len() {
            return Err(bad("extent header"));
        }
        let mut previous = None;
        for i in 0..n {
            let e = bytes(b, 12 + i * 12, 12)?;
            let logical = u32le(e, 0)? as u64;
            if logical < lo || logical >= hi || previous.is_some_and(|v| logical <= v) {
                return Err(bad("extent order"));
            }
            previous = Some(logical);
            let upper = if i + 1 < n {
                u32le(b, 12 + (i + 1) * 12)? as u64
            } else {
                hi
            };
            if d == 0 {
                let encoded = u16le(e, 4)?;
                let count = if encoded > 32768 {
                    encoded - 32768
                } else {
                    encoded
                } as u64;
                let physical = u32le(e, 8)? as u64 | ((u16le(e, 6)? as u64) << 32);
                if count == 0
                    || logical + count > upper
                    || physical
                        .checked_add(count)
                        .filter(|&v| v <= self.blocks)
                        .is_none()
                {
                    return Err(bad("extent bounds"));
                }
                out.push(Extent {
                    logical,
                    physical,
                    count,
                    zero: encoded > 32768,
                });
            } else {
                let p = u32le(e, 4)? as u64 | ((u16le(e, 8)? as u64) << 32);
                if !seen.insert(p) {
                    return Err(bad("extent cycle"));
                }
                let block = self.block(p)?;
                self.tree(&block, Some(d - 1), seen, out, logical, upper)?;
            }
        }
        Ok(())
    }
    fn extents(&mut self, n: &Inode) -> Result<Vec<Extent>> {
        let mut out = Vec::new();
        if n.flags & 0x80000 != 0 {
            self.tree(
                bytes(&n.raw, 40, 60)?,
                None,
                &mut BTreeSet::new(),
                &mut out,
                0,
                1u64 << 32,
            )?;
        } else {
            // The surveyed images use extents; old direct-only inodes are useful for tiny images.
            if n.size > 12 * self.bs {
                return Err(bad("ext4 indirect block layout unsupported"));
            }
            for i in 0..12 {
                let p = u32le(&n.raw, 40 + i * 4)? as u64;
                if p != 0 {
                    if p >= self.blocks {
                        return Err(bad("direct block bounds"));
                    }
                    out.push(Extent {
                        logical: i as u64,
                        physical: p,
                        count: 1,
                        zero: false,
                    });
                }
            }
        }
        Ok(out)
    }
    fn data(&mut self, n: &Inode, w: &mut dyn Write) -> Result<()> {
        if n.mode >> 12 == 10 && n.size <= 60 && n.flags & 0x80000 == 0 {
            w.write_all(bytes(&n.raw, 40, n.size as usize)?)?;
            return Ok(());
        }
        let ex = self.extents(n)?;
        let mut pos = 0u64;
        let zero = vec![0; self.bs as usize];
        for e in ex {
            let start = e.logical * self.bs;
            while pos < start.min(n.size) {
                let take = (start.min(n.size) - pos).min(self.bs) as usize;
                w.write_all(&zero[..take])?;
                pos += take as u64;
            }
            for j in 0..e.count {
                if pos >= n.size {
                    break;
                }
                let take = (n.size - pos).min(self.bs) as usize;
                if e.zero {
                    w.write_all(&zero[..take])?;
                } else {
                    let b = self.block(e.physical + j)?;
                    w.write_all(&b[..take])?;
                }
                pos += take as u64;
            }
        }
        while pos < n.size {
            let take = (n.size - pos).min(self.bs) as usize;
            w.write_all(&zero[..take])?;
            pos += take as u64;
        }
        Ok(())
    }
    fn small(&mut self, n: &Inode, limit: u64) -> Result<Vec<u8>> {
        if n.size > limit {
            return Err(bad("ext4 metadata too large"));
        }
        let mut b = Vec::new();
        self.data(n, &mut b)?;
        Ok(b)
    }
    fn attrs(&mut self, n: &Inode) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if self.isize > 128 {
            let extra = u16le(&n.raw, 128)? as usize;
            let off = 128 + extra;
            if extra > self.isize - 128 {
                return Err(bad("ext4 extra inode size"));
            }
            if extra != 0 && off + 4 <= self.isize && u32le(&n.raw, off)? == 0xea020000 {
                parse_attrs(&n.raw, off + 4, off + 4, &mut out)?;
            }
        }
        if n.acl != 0 {
            let b = self.block(n.acl)?;
            if u32le(&b, 0)? != 0xea020000 || u32le(&b, 8)? != 1 {
                return Err(bad("ext4 xattr block"));
            }
            parse_attrs(&b, 32, 0, &mut out)?;
        }
        Ok(out)
    }
    pub fn extract(&mut self, store: &mut Store, root: &str, origin: &str) -> Result<()> {
        let mut pending = vec![(2u32, root.to_string(), Vec::<u32>::new())];
        let mut dirs = BTreeSet::new();
        let mut hard = BTreeMap::<u32, Entry>::new();
        let mut total = 0;
        while let Some((ino, path, mut parents)) = pending.pop() {
            total += 1;
            if total > 2_000_000 || parents.len() > 256 {
                return Err(bad("ext4 tree limit"));
            }
            let n = self.inode(ino)?;
            let mut e = Entry::new(path.clone(), n.mode, n.uid, n.gid, n.size, origin)?;
            e.x = self.attrs(&n)?;
            match e.t {
                'd' => {
                    if parents.contains(&ino) || !dirs.insert(ino) {
                        return Err(bad("directory cycle/hard link"));
                    }
                    parents.push(ino);
                    let b = self.small(&n, 64 * 1024 * 1024)?;
                    let mut names = BTreeSet::new();
                    for block in b.chunks(self.bs as usize) {
                        let mut off = 0;
                        while off < block.len() {
                            let id = u32le(block, off)?;
                            let rec = u16le(block, off + 4)? as usize;
                            let len = *bytes(block, off + 6, 1)?
                                .first()
                                .ok_or_else(|| bad("dirent"))?
                                as usize;
                            if rec < 8 || rec % 4 != 0 || rec > block.len() - off || len > rec - 8 {
                                return Err(bad("ext4 directory record"));
                            }
                            let name = bytes(block, off + 8, len)?;
                            if id != 0 && name != b"." && name != b".." {
                                let p = child(&path, name)?;
                                if !names.insert(p.clone()) {
                                    return Err(bad("duplicate directory name"));
                                }
                                pending.push((id, p, parents.clone()));
                            }
                            off += rec;
                        }
                    }
                }
                'f' => {
                    e.h = if let Some(old) = hard.get(&ino) {
                        old.h.clone()
                    } else {
                        Some(store.blob(|w| self.data(&n, w))?)
                    };
                    hard.insert(ino, e.clone());
                }
                'l' => {
                    let b = self.small(&n, 4096)?;
                    if b.contains(&0) {
                        return Err(bad("NUL symlink"));
                    }
                    e.l = Some(text(&b)?);
                }
                'c' | 'b' => {
                    let old = u32le(&n.raw, 40)?;
                    e.r = Some(if old != 0 {
                        old as u64
                    } else {
                        u32le(&n.raw, 44)? as u64
                    });
                }
                _ => {}
            }
            store.insert(e)?;
        }
        Ok(())
    }
}
fn parse_attrs(
    b: &[u8],
    mut off: usize,
    base: usize,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    loop {
        if u32le(b, off)? == 0 {
            return Ok(());
        }
        let e = bytes(b, off, 16)?;
        let n = e[0] as usize;
        let value = u16le(e, 2)? as usize;
        let len = u32le(e, 8)? as usize;
        if u32le(e, 4)? != 0 {
            return Err(bad("ext4 external xattr inode unsupported"));
        }
        let name = xname(e[1], bytes(b, off + 16, n)?)?;
        let start = base.checked_add(value).ok_or_else(|| bad("xattr offset"))?;
        let data = bytes(b, start, len)?.to_vec();
        if out.insert(name, data).is_some() {
            return Err(bad("duplicate xattr"));
        }
        off += (16 + n + 3) & !3;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn image() -> Vec<u8> {
        let mut b = vec![0; 16384];
        let s = &mut b[1024..2048];
        for (o, v) in [(0, 8u32), (4, 16), (20, 1), (32, 16), (40, 8), (96, 0x42)] {
            s[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        s[56..58].copy_from_slice(&0xef53u16.to_le_bytes());
        s[88..90].copy_from_slice(&128u16.to_le_bytes());
        b[2056..2060].copy_from_slice(&3u32.to_le_bytes());
        let n = &mut b[3200..3328];
        n[..2].copy_from_slice(&0x41edu16.to_le_bytes());
        n[4..8].copy_from_slice(&1024u32.to_le_bytes());
        n[40..44].copy_from_slice(&5u32.to_le_bytes());
        b[5120..5124].copy_from_slice(&2u32.to_le_bytes());
        b[5124..5126].copy_from_slice(&1024u16.to_le_bytes());
        b[5126] = 1;
        b[5128] = b'.';
        b
    }
    #[test]
    fn ext4_normal_and_truncated() {
        let b = image();
        assert!(Ext4::open(&mut io::Cursor::new(&b)).is_ok());
        assert!(Ext4::open(&mut io::Cursor::new(&b[..1500])).is_err());
        let mut r = io::Cursor::new(b);
        let mut fs = Ext4::open(&mut r).unwrap();
        let n = fs.inode(2).unwrap();
        assert_eq!(fs.small(&n, 4096).unwrap()[8], b'.');
        assert!(fs.inode(9).is_err());
    }
    #[test]
    fn extent_cycle_and_holes() {
        let mut b = image();
        let mut tree = vec![0; 60];
        tree[..2].copy_from_slice(&0xf30au16.to_le_bytes());
        tree[2..4].copy_from_slice(&1u16.to_le_bytes());
        tree[4..6].copy_from_slice(&4u16.to_le_bytes());
        tree[6..8].copy_from_slice(&2u16.to_le_bytes());
        tree[16..20].copy_from_slice(&6u32.to_le_bytes());
        b[6144..6204].copy_from_slice(&tree);
        let mut r = io::Cursor::new(b);
        let mut fs = Ext4::open(&mut r).unwrap();
        assert!(fs
            .tree(&tree, None, &mut BTreeSet::new(), &mut vec![], 0, 1 << 32)
            .is_err());
        tree[6..8].fill(0);
        tree[12..16].copy_from_slice(&1u32.to_le_bytes());
        tree[16..18].copy_from_slice(&32769u16.to_le_bytes());
        tree[18..20].fill(0);
        tree[20..24].copy_from_slice(&6u32.to_le_bytes());
        let mut n = fs.inode(2).unwrap();
        n.flags = 0x80000;
        n.size = 3072;
        n.raw[40..100].copy_from_slice(&tree);
        assert_eq!(fs.small(&n, 4096).unwrap(), vec![0; 3072]);
    }
    #[test]
    fn xattrs_checked() {
        let mut b = vec![0; 64];
        b[0] = 7;
        b[1] = 6;
        b[2..4].copy_from_slice(&48u16.to_le_bytes());
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[16..23].copy_from_slice(b"selinux");
        b[48..51].copy_from_slice(b"abc");
        let mut x = BTreeMap::new();
        parse_attrs(&b, 0, 0, &mut x).unwrap();
        assert_eq!(x["security.selinux"], b"abc");
        b[2..4].copy_from_slice(&63u16.to_le_bytes());
        assert!(parse_attrs(&b, 0, 0, &mut BTreeMap::new()).is_err());
    }
    #[test]
    fn directory_cycle() {
        let mut b = image();
        b[5128] = b'a';
        let p = std::env::temp_dir().join(format!("appos-ext4-{}", std::process::id()));
        let mut s = Store::new(&p, crate::store::Header { format: 1, build: "test".into() }).unwrap();
        assert!(Ext4::open(&mut io::Cursor::new(b))
            .unwrap()
            .extract(&mut s, "/", "system")
            .is_err());
        std::fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn symlinks_and_initialized_extent_tree() {
        let mut b = image();
        b[7168..7179].copy_from_slice(b"/block/link");
        let mut root = vec![0; 60];
        root[..2].copy_from_slice(&0xf30au16.to_le_bytes());
        root[2..4].copy_from_slice(&1u16.to_le_bytes());
        root[4..6].copy_from_slice(&4u16.to_le_bytes());
        root[6..8].copy_from_slice(&1u16.to_le_bytes());
        root[16..20].copy_from_slice(&6u32.to_le_bytes());
        let leaf = &mut b[6144..7168];
        leaf[..2].copy_from_slice(&0xf30au16.to_le_bytes());
        leaf[2..4].copy_from_slice(&1u16.to_le_bytes());
        leaf[4..6].copy_from_slice(&84u16.to_le_bytes());
        leaf[16..18].copy_from_slice(&1u16.to_le_bytes());
        leaf[20..24].copy_from_slice(&7u32.to_le_bytes());
        let mut r = io::Cursor::new(b);
        let mut fs = Ext4::open(&mut r).unwrap();
        let mut n = fs.inode(2).unwrap();
        n.mode = 0xa1ff;
        n.size = 11;
        n.flags = 0x80000;
        n.raw[40..100].copy_from_slice(&root);
        assert_eq!(fs.small(&n, 100).unwrap(), b"/block/link");
        n.flags = 0;
        n.raw[40..51].copy_from_slice(b"/inode/link");
        assert_eq!(fs.small(&n, 100).unwrap(), b"/inode/link");
    }
    #[test]
    fn hardlinks_and_external_xattrs() {
        let mut b = image();
        for (off, rec, name) in [(5120usize, 12u16, b'a'), (5132, 1012, b'b')] {
            b[off..off + 4].copy_from_slice(&3u32.to_le_bytes());
            b[off + 4..off + 6].copy_from_slice(&rec.to_le_bytes());
            b[off + 6] = 1;
            b[off + 8] = name;
        }
        let n = &mut b[3328..3456];
        n[..2].copy_from_slice(&0x89edu16.to_le_bytes());
        n[4..8].copy_from_slice(&3u32.to_le_bytes());
        n[40..44].copy_from_slice(&7u32.to_le_bytes());
        n[104..108].copy_from_slice(&6u32.to_le_bytes());
        let x = &mut b[6144..7168];
        x[..4].copy_from_slice(&0xea020000u32.to_le_bytes());
        x[8] = 1;
        x[32] = 7;
        x[33] = 6;
        x[34..36].copy_from_slice(&1000u16.to_le_bytes());
        x[40..44].copy_from_slice(&4u32.to_le_bytes());
        x[48..55].copy_from_slice(b"selinux");
        x[1000..1004].copy_from_slice(b"ctx\0");
        b[7168..7171].copy_from_slice(b"abc");
        let path = std::env::temp_dir().join(format!("appos-ext4-links-{}", std::process::id()));
        let mut store = Store::new(&path, crate::store::Header { format: 1, build: "test".into() }).unwrap();
        Ext4::open(&mut io::Cursor::new(b))
            .unwrap()
            .extract(&mut store, "/", "system")
            .unwrap();
        assert_eq!(store.entries["/a"].h, store.entries["/b"].h);
        assert_eq!(store.entries["/a"].m, 0o4755);
        assert_eq!(store.entries["/a"].x["security.selinux"], b"ctx\0");
        std::fs::remove_dir_all(path).unwrap();
    }
}
