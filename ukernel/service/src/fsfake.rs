//! Instance-local filesystem state; persisted inode state lives in private xattrs.
//! Algorithms and tables here deliberately have no dependency on a channel Call.
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

pub type KeySpec = (u32, Vec<u8>);
#[derive(Default)]
pub struct FsFake {
    pub keys: BTreeMap<KeySpec, BTreeSet<u32>>,
    pub quota: Quotas,
    pub swaps: Swaps,
    pub zram: Zram,
    /// `vdc` holds a fresh ext4 filesystem, not yet encrypted in place (M3-12, `@boot`).
    pub vdc_fs: bool,
}
/// The uuid of the filesystem on `vdc` (`crate::ext4fresh`).
pub const VDC_UUID: [u8; 16] = [0x41, 0x70, 0x70, 0x4f, 0x53, 0x2d, 0x75, 0x73, 0x65, 0x72, 0x64, 0x61, 0x74, 0x61, 0x00, 0x01];
/// What `vdc` holds, M2-06: 8 GiB.
pub const VDC_SIZE: u64 = 8 << 30;
impl FsFake {
    pub fn add_key(&mut self, key: KeySpec, uid: u32) {
        self.keys.entry(key).or_default().insert(uid);
    }
    pub fn remove_key(&mut self, key: &KeySpec, uid: u32, all: bool) -> Result<u32, i32> {
        let users = self.keys.get_mut(key).ok_or(libc::ENOKEY)?;
        if key.0 == 1 || all {
            users.clear();
        } else if !users.remove(&uid) {
            return Err(libc::ENOKEY);
        }
        if users.is_empty() {
            self.keys.remove(key);
            Ok(0)
        } else {
            Ok(2)
        }
    }
    pub fn key_status(&self, key: &KeySpec, uid: u32) -> [u32; 3] {
        self.keys.get(key).map_or([1, 0, 0], |u| {
            [
                2,
                u32::from(key.0 == 2 && u.contains(&uid)),
                if key.0 == 2 { u.len() as u32 } else { 0 },
            ]
        })
    }
}

fn hmac512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut k = [0u8; 128];
    if key.len() > 128 {
        k[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha512::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(data);
    let mut outer = Sha512::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}
pub fn identifier(raw: &[u8]) -> [u8; 16] {
    let prk = hmac512(&[0; 64], raw);
    hmac512(&prk, b"fscrypt\0\x01\x01")[..16]
        .try_into()
        .unwrap()
}
pub fn policy_size(version: u8) -> Result<usize, i32> {
    match version {
        0 => Ok(12),
        2 => Ok(24),
        _ => Err(libc::EINVAL),
    }
}
pub fn validate_policy(p: &[u8]) -> Result<(), i32> {
    if p.is_empty() || p.len() != policy_size(p[0])? {
        return Err(libc::EINVAL);
    }
    let pair = (p[1], p[2]);
    let flags = p[3];
    let modes =
        matches!(pair, (1, 4) | (5, 6) | (9, 9)) || (p[0] == 2 && matches!(pair, (1, 10) | (7, 8)));
    if !modes || flags & if p[0] == 0 { !7 } else { !31 } != 0 {
        return Err(libc::EINVAL);
    }
    if (flags & 28).count_ones() > 1 || (flags & 4 != 0 && pair != (9, 9)) {
        return Err(libc::EINVAL);
    }
    if flags & 24 != 0 && pair.0 != 1 {
        return Err(libc::EINVAL);
    }
    if p[0] == 2 && p[4..8].iter().any(|b| *b != 0) {
        return Err(libc::EINVAL);
    }
    Ok(())
}
pub fn hash(alg: u32, data: &[u8]) -> Vec<u8> {
    if alg == 1 {
        Sha256::digest(data).to_vec()
    } else {
        Sha512::digest(data).to_vec()
    }
}
/// Salt is padded to the SHA compression block, then each 4096-byte block is hashed.
/// The final file digest is the *unsalted* hash of the 256-byte descriptor.
pub fn verity(
    mut input: impl Read,
    size: u64,
    alg: u32,
    salt: &[u8],
) -> io::Result<([u8; 256], Vec<u8>)> {
    if !matches!(alg, 1 | 2) || salt.len() > 32 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let digest_len = if alg == 1 { 32 } else { 64 };
    let mut prefix = salt.to_vec();
    if !salt.is_empty() {
        prefix.resize(if alg == 1 { 64 } else { 128 }, 0);
    }
    let block_hash = |data: &[u8]| {
        let mut b = prefix.clone();
        b.extend_from_slice(data);
        hash(alg, &b)
    };
    let mut level = Vec::new();
    let mut remaining = size;
    while remaining > 0 {
        let mut block = [0u8; 4096];
        let n = remaining.min(4096) as usize;
        input.read_exact(&mut block[..n])?;
        level.extend(block_hash(&block));
        remaining -= n as u64;
    }
    while level.len() > digest_len {
        let mut next = Vec::new();
        for chunk in level.chunks(4096) {
            let mut block = [0u8; 4096];
            block[..chunk.len()].copy_from_slice(chunk);
            next.extend(block_hash(&block));
        }
        level = next;
    }
    let mut desc = [0u8; 256];
    desc[..4].copy_from_slice(&[1, alg as u8, 12, salt.len() as u8]);
    desc[8..16].copy_from_slice(&size.to_le_bytes());
    desc[16..16 + level.len()].copy_from_slice(&level);
    desc[80..80 + salt.len()].copy_from_slice(salt);
    Ok((desc, hash(alg, &desc)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dqblk {
    pub values: [u64; 8],
    pub valid: u32,
}
impl Default for Dqblk {
    fn default() -> Self {
        Self {
            values: [0; 8],
            valid: 63,
        }
    }
}
#[derive(Default)]
pub struct Quotas {
    pub entries: BTreeMap<(String, u32, u32), Dqblk>,
    pub info: BTreeMap<(String, u32), [u64; 3]>,
    pub disabled: BTreeSet<(String, u32)>,
}
impl Quotas {
    pub fn get(&self, dev: &str, kind: u32, id: u32) -> Dqblk {
        self.entries
            .get(&(dev.into(), kind, id))
            .cloned()
            .unwrap_or_default()
    }
    pub fn set(&mut self, dev: &str, kind: u32, id: u32, value: Dqblk) {
        let q = self.entries.entry((dev.into(), kind, id)).or_default();
        for (i, bit) in [1, 1, 2, 4, 4, 8, 16, 32].into_iter().enumerate() {
            if value.valid & bit != 0 {
                q.values[i] = value.values[i];
            }
        }
    }
    pub fn next(&self, dev: &str, kind: u32, id: u32) -> Option<(u32, Dqblk)> {
        self.entries
            .range((dev.into(), kind, id)..)
            .next()
            .filter(|(k, _)| k.0 == dev && k.1 == kind)
            .map(|(k, v)| (k.2, v.clone()))
    }
}
pub const SWAP_HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
pub struct Swap {
    pub path: String,
    pub block: bool,
    pub kb: u64,
    pub priority: i32,
}
pub struct Swaps {
    pub entries: Vec<Swap>,
    next: i32,
}
impl Default for Swaps {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next: -2,
        }
    }
}
impl Swaps {
    pub fn on(
        &mut self,
        path: &str,
        block: bool,
        bytes: u64,
        flags: u32,
        header: &[u8],
    ) -> Result<(), i32> {
        if self.entries.iter().any(|s| s.path == path) {
            return Err(libc::EBUSY);
        }
        if bytes < 4096 || header.len() < 4096 || &header[4086..4096] != b"SWAPSPACE2" {
            return Err(libc::EINVAL);
        }
        let priority = if flags & 0x8000 != 0 {
            (flags & 0x7fff) as i32
        } else {
            let n = self.next;
            self.next -= 1;
            n
        };
        self.entries.push(Swap {
            path: path.into(),
            block,
            kb: (bytes / 4096 - 1) * 4,
            priority,
        });
        Ok(())
    }
    pub fn off(&mut self, path: &str) -> Result<(), i32> {
        let i = self
            .entries
            .iter()
            .position(|s| s.path == path)
            .ok_or(libc::EINVAL)?;
        self.entries.remove(i);
        Ok(())
    }
    pub fn text(&self) -> String {
        let mut out = SWAP_HEADER.to_owned();
        for s in &self.entries {
            // seq_file_path's escaping, then swap_show's width uses its printed length.
            let path = s
                .path
                .replace('\\', "\\134")
                .replace(' ', "\\040")
                .replace('\t', "\\011")
                .replace('\n', "\\012");
            out.push_str(&path);
            out.push_str(&" ".repeat(40usize.saturating_sub(path.len()).max(1)));
            out.push_str(&format!(
                "{}\t{}\t{}0\t\t{}\n",
                if s.block { "partition" } else { "file\t" },
                s.kb,
                if s.kb < 10000000 { "\t" } else { "" },
                s.priority
            ));
        }
        out
    }
}
pub struct Zram {
    pub disksize: u64,
    pub page: [u8; 4096],
}
impl Default for Zram {
    fn default() -> Self {
        Self {
            disksize: 0,
            page: [0; 4096],
        }
    }
}
impl Zram {
    pub fn read(&self, pos: u64, out: &mut [u8]) -> Result<usize, i32> {
        if self.disksize == 0 {
            return Err(libc::ENXIO);
        }
        let n = (self.disksize.saturating_sub(pos)).min(out.len() as u64) as usize;
        out[..n].fill(0);
        if pos < 4096 {
            let k = n.min(4096 - pos as usize);
            out[..k].copy_from_slice(&self.page[pos as usize..pos as usize + k]);
        }
        Ok(n)
    }
    pub fn write(&mut self, pos: u64, data: &[u8]) -> Result<usize, i32> {
        if self.disksize == 0 {
            return Err(libc::ENXIO);
        }
        if pos >= self.disksize && !data.is_empty() {
            return Err(libc::ENOSPC);
        }
        let n = (self.disksize.saturating_sub(pos)).min(data.len() as u64) as usize;
        if pos < 4096 {
            let k = n.min(4096 - pos as usize);
            self.page[pos as usize..pos as usize + k].copy_from_slice(&data[..k]);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn hkdf_and_key_users() {
        assert_eq!(
            hex(&identifier(&(0..64).collect::<Vec<_>>())),
            "8699c2c53707405da5aba5ae4d8583c0"
        );
        let mut f = FsFake::default();
        let k = (2, vec![1; 16]);
        f.add_key(k.clone(), 10);
        f.add_key(k.clone(), 11);
        f.add_key(k.clone(), 10);
        assert_eq!(f.key_status(&k, 10), [2, 1, 2]);
        assert_eq!(f.remove_key(&k, 10, false), Ok(2));
        assert_eq!(f.key_status(&k, 10), [2, 0, 1]);
        assert_eq!(f.remove_key(&k, 10, false), Err(libc::ENOKEY));
        assert_eq!(f.remove_key(&k, 0, true), Ok(0));
        assert_eq!(f.key_status(&k, 11), [1, 0, 0]);
    }
    #[test]
    fn merkle_vectors() {
        for (n, want) in [
            (
                0,
                "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95",
            ),
            (
                1,
                "b803429503d95915829b29fdbc8bbad142f3abfd11b1cadf5526582e685c0551",
            ),
            (
                4097,
                "b0d074abef4d544404facfab6ba242f6a8ccbde90f1325cd286f3c8aa8d0f8aa",
            ),
            (
                5242880,
                "5c971f3a0baf458bcac3f4145c30f257d1c3c6d968e32a46411be7adc9265b6e",
            ),
        ] {
            let b: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&verity(&b[..], n, 1, &[]).unwrap().1), want);
        }
        assert_eq!(hex(&verity(&[][..],0,2,&[]).unwrap().1),"ccf9e5aea1c2a64efa2f2354a6024b90dffde6bbc017825045dce374474e13d10adb9dadcc6ca8e17a3c075fbd31336e8f266ae6fa93a6c3bed66f9e784e5abf");
    }
    #[test]
    fn policies() {
        let mut p = [0u8; 24];
        p[..4].copy_from_slice(&[2, 1, 4, 3]);
        assert_eq!(validate_policy(&p), Ok(()));
        p[3] = 12;
        assert_eq!(validate_policy(&p), Err(libc::EINVAL));
        p[3] = 0;
        p[4] = 1;
        assert_eq!(validate_policy(&p), Err(libc::EINVAL));
        assert_eq!(
            validate_policy(&[0, 9, 9, 4, 0, 0, 0, 0, 0, 0, 0, 0]),
            Ok(())
        );
    }
    #[test]
    fn salted_merkle_vectors() {
        // Independent tools/py.sh script: the generator in m2_06_fsfake.c with
        // salt=bytes(range(16)), each block H(salt.ljust(H().block_size,b'\0')+block),
        // and descriptor salt_size=16, salt field=salt.ljust(32,b'\0').
        let b: Vec<_> = (0..4097).map(|i| (i % 251) as u8).collect();
        let salt: Vec<_> = (0..16).collect();
        for (alg,want) in [(1,"49fa1a1a239b7b3ef83ef2a1e72524fb561efba38c678aeaf7f8e1b440c6a812"),(2,"b1a3a1b3b5e26e676d4a0606c5f7dee4557caa62cb376a9d5764cde3024943cbad9936e76a71a6c52ea24705274d510e2eac0b5beeaa7eb07d40f5c63b893592")] {
            assert_eq!(hex(&verity(&b[..],4097,alg,&salt).unwrap().1),want);
        }
    }
    #[test]
    fn quota_masks_and_next() {
        let mut q = Quotas::default();
        q.set(
            "d",
            2,
            19,
            Dqblk {
                values: [1, 2, 3, 4, 5, 6, 7, 8],
                valid: 1,
            },
        );
        assert_eq!(q.get("d", 2, 19).values, [1, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(q.get("d", 0, 19), Dqblk::default());
        assert_eq!(q.next("d", 2, 0).unwrap().0, 19);
        assert!(q.next("d", 2, 20).is_none());
    }
    #[test]
    fn swaps_and_zram() {
        let mut z = Zram::default();
        assert_eq!(z.read(0, &mut [0]), Err(libc::ENXIO));
        z.disksize = 8192;
        z.write(4086, b"SWAPSPACE2").unwrap();
        let mut s = Swaps::default();
        s.on("/dev/block/zram0", true, z.disksize, 0, &z.page)
            .unwrap();
        assert_eq!(
            s.text(),
            format!(
                "{SWAP_HEADER}/dev/block/zram0                        partition\t4\t\t0\t\t-2\n"
            )
        );
        assert_eq!(
            s.on("/dev/block/zram0", true, 8192, 0, &z.page),
            Err(libc::EBUSY)
        );
        s.off("/dev/block/zram0").unwrap();
        assert_eq!(s.text(), SWAP_HEADER);
        s.on("/a", false, 8192, 0x8007, &z.page).unwrap();
        assert_eq!(s.entries[0].priority, 7);
        z.write(4096, b"abc").unwrap();
        let mut b = [1; 3];
        z.read(4096, &mut b).unwrap();
        assert_eq!(b, [0; 3]);
    }
}
