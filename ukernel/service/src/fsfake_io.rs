//! Guest-memory and inode adapters for fsfake. No filesystem ioctl reaches the host.
use crate::{
    channel::Call,
    fsfake::*,
    identity,
    shm::NodeAttrs,
    vfs::{mkdev, File, OpenFile, Vfs},
};
use appos_proto::*;
use std::{
    ffi::CString,
    fs,
    io::Read,
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex},
};
type Result<T> = std::result::Result<T, i64>;
fn err(n: i32) -> i64 {
    -(n as i64)
}
fn os(e: std::io::Error) -> i64 {
    err(e.raw_os_error().unwrap_or(libc::EIO))
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn put32(b: &mut [u8], i: usize, n: u32) {
    b[i..i + 4].copy_from_slice(&n.to_le_bytes());
}
fn read(call: &Call, p: u64, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0; n];
    call.read_mem(p, &mut b)?;
    Ok(b)
}
fn write(call: &Call, p: u64, b: &[u8]) -> Result<i64> {
    call.write_mem(p, b)?;
    Ok(0)
}
fn cap(call: &Call, n: u32) -> bool {
    identity::capable(call, n)
}
fn me(call: &Call) -> Arc<crate::cred::Cred> {
    call.inst()
        .identity
        .proc_cred(call.proc().host_pid, call.host_tid())
        .expect("caller credential")
}
fn xget(fd: i32, name: &str) -> Result<Vec<u8>> {
    let name = CString::new(name).unwrap();
    let mut b = vec![0; 4096];
    let n = unsafe { libc::fgetxattr(fd, name.as_ptr(), b.as_mut_ptr().cast(), b.len()) };
    if n < 0 {
        return Err(os(std::io::Error::last_os_error()));
    }
    b.truncate(n as usize);
    Ok(b)
}
fn xset(fd: i32, name: &str, b: &[u8]) -> Result<()> {
    let name = CString::new(name).unwrap();
    if unsafe { libc::fsetxattr(fd, name.as_ptr(), b.as_ptr().cast(), b.len(), 0) } < 0 {
        return Err(os(std::io::Error::last_os_error()));
    }
    Ok(())
}
fn meta(fd: i32, st: &fs::Metadata) -> Vec<u8> {
    let mut b = xget(fd, META_XATTR).unwrap_or_else(|_| {
        let mut b = vec![0; 20];
        put32(&mut b, 0, st.mode());
        b
    });
    b.resize(20, 0);
    b
}
fn mark(fd: i32, st: &fs::Metadata, flag: u32) -> Result<()> {
    let mut b = meta(fd, st);
    let flags = u32at(&b, 16) | flag;
    put32(&mut b, 16, flags);
    xset(fd, META_XATTR, &b)
}
fn policy(path: &std::path::Path, root: &std::path::Path) -> Result<Vec<u8>> {
    let mut at = path.to_owned();
    loop {
        let p = CString::new(at.as_os_str().as_encoded_bytes()).map_err(|_| err(libc::EINVAL))?;
        let mut b = [0; 24];
        let n = unsafe {
            libc::getxattr(
                p.as_ptr(),
                c"user.appos.fscrypt".as_ptr(),
                b.as_mut_ptr().cast(),
                24,
            )
        };
        if n == 12 || n == 24 {
            return Ok(b[..n as usize].to_vec());
        }
        if at == root || !at.pop() || !at.starts_with(root) {
            break;
        }
    }
    Err(err(libc::ENODATA))
}
fn key_spec(b: &[u8]) -> Result<KeySpec> {
    let t = u32at(b, 0);
    if u32at(b, 4) != 0 || !matches!(t, 1 | 2) {
        return Err(err(libc::EINVAL));
    }
    Ok((t, b[8..8 + if t == 1 { 8 } else { 16 }].to_vec()))
}
fn ioctl(call: &Call) -> Result<i64> {
    let fd = call.take_fd().ok_or(err(libc::EBADF))?;
    let raw = fd.as_raw_fd();
    let st = fs::metadata(format!("/proc/self/fd/{raw}")).map_err(os)?;
    let path = fs::read_link(format!("/proc/self/fd/{raw}")).map_err(os)?;
    // Component comparisons prevent a sibling such as rw-other being mistaken for rw.
    let guest = crate::storecheck::guest_dir();
    let rw = guest.join("rw");
    let host = path.starts_with(&rw);
    let tmp = path.starts_with(guest.join("tmpfs"));
    let cmd = call.args[0] as u32;
    let p = call.args[1] as u64;
    let flags = call.args[2] as i32;
    if tmp {
        return Err(err(if cmd == 0xc0185879 {
            libc::EOPNOTSUPP
        } else {
            libc::ENOTTY
        }));
    }
    if !host {
        return match cmd {
            0x80086601 => write(call, p, &0u32.to_le_bytes()),
            0x801c581f => write(call, p, &[0u8; 28]),
            0x40086602 | 0x800c6613 | 0x40806685 | 0x401c5820 => Err(err(libc::EROFS)),
            0xc0046686 | 0xc0286687 | 0x8010661b => Err(err(libc::ENODATA)),
            0x8004587d => Err(err(libc::ENOTTY)),
            _ => Err(err(libc::EOPNOTSUPP)),
        };
    }
    let m = meta(raw, &st);
    let owner = u32at(&m, 4) == me(call).fsuid || cap(call, 3);
    let mode = u32at(&m, 0);
    match cmd {
        0xc0506617 => {
            // ADD_KEY, including vold's NULL probe
            let b = read(call, p, 80)?;
            let mut key = key_spec(&b)?;
            if b[48..76].iter().any(|v| *v != 0) {
                return Err(err(libc::EINVAL));
            }
            if key.0 == 1 && !cap(call, 21) {
                return Err(err(libc::EACCES));
            }
            let fl = u32at(&b, 76);
            if fl & !1 != 0 || (fl != 0 && key.0 != 2) {
                return Err(err(libc::EINVAL));
            }
            let size = u32at(&b, 40) as usize;
            let key_id = u32at(&b, 44);
            let secret = if key_id != 0 {
                // get_keyring_key: the secret is a fscrypt-provisioning key's, by serial.
                if size != 0 {
                    return Err(err(libc::EINVAL));
                }
                let found = call.inst().keys.lock().expect("keys").provisioning(key_id as i32, me(call).fsuid);
                let (kind, raw) = found.map_err(err)?;
                if kind != key.0 {
                    return Err(err(libc::EKEYREJECTED));
                }
                raw
            } else {
                if size < 16 || size > if fl == 1 { 128 } else { 64 } {
                    return Err(err(libc::EINVAL));
                }
                read(call, p + 80, size)?
            };
            if key.0 == 2 {
                key.1 = identifier(&secret).to_vec();
            }
            call.inst()
                .fsfake
                .lock()
                .expect("fsfake")
                .add_key(key.clone(), me(call).fsuid);
            if key.0 == 2 {
                call.write_mem(p + 8, &key.1)?;
            }
            Ok(0)
        }
        0xc0406618 | 0xc0406619 => {
            let all = cmd == 0xc0406619;
            if all && !cap(call, 21) {
                return Err(err(libc::EACCES));
            }
            let b = read(call, p, 64)?;
            let key = key_spec(&b)?;
            if b[44..].iter().any(|v| *v != 0) {
                return Err(err(libc::EINVAL));
            }
            if key.0 == 1 && !cap(call, 21) {
                return Err(err(libc::EACCES));
            }
            let status = call
                .inst()
                .fsfake
                .lock()
                .expect("fsfake")
                .remove_key(&key, me(call).fsuid, all)
                .map_err(err)?;
            write(call, p + 40, &status.to_le_bytes())
        }
        0xc080661a => {
            let mut b = read(call, p, 128)?;
            let key = key_spec(&b)?;
            if b[40..64].iter().any(|v| *v != 0) {
                return Err(err(libc::EINVAL));
            }
            let status = call
                .inst()
                .fsfake
                .lock()
                .expect("fsfake")
                .key_status(&key, me(call).fsuid);
            b[64..].fill(0);
            for (i, n) in status.into_iter().enumerate() {
                put32(&mut b, 64 + 4 * i, n);
            }
            write(call, p, &b)
        }
        0x800c6613 => {
            let v = read(call, p, 1)?[0];
            let b = read(call, p, policy_size(v).map_err(err)?)?;
            if !owner {
                return Err(err(libc::EACCES));
            }
            if !st.is_dir() {
                return Err(err(libc::ENOTDIR));
            }
            if let Ok(old) = policy(&path, &rw) {
                return if old == b {
                    Ok(0)
                } else {
                    Err(err(libc::EEXIST))
                };
            }
            if fs::read_dir(&path).map_err(os)?.next().is_some() {
                return Err(err(libc::ENOTEMPTY));
            }
            validate_policy(&b).map_err(err)?;
            if v == 2
                && !call
                    .inst()
                    .fsfake
                    .lock()
                    .expect("fsfake")
                    .keys
                    .get(&(2, b[8..24].to_vec()))
                    .is_some_and(|u| u.contains(&me(call).fsuid) || cap(call, 3))
            {
                return Err(err(libc::ENOKEY));
            }
            xset(raw, "user.appos.fscrypt", &b)?;
            mark(raw, &st, META_F_ENCRYPTED)?;
            Ok(0)
        }
        0x400c6615 | 0xc0096616 | 0x8010661b => {
            let b = policy(&path, &rw)?;
            if cmd == 0x400c6615 {
                if b[0] != 0 {
                    return Err(err(libc::EINVAL));
                }
                return write(call, p, &b);
            }
            if cmd == 0xc0096616 {
                if u64at(&read(call, p, 8)?, 0) < b.len() as u64 {
                    return Err(err(libc::EOVERFLOW));
                }
                let mut out = (b.len() as u64).to_le_bytes().to_vec();
                out.extend(b);
                return write(call, p, &out);
            }
            let nonce = match xget(raw, "user.appos.nonce") {
                Ok(b) => b,
                Err(e) if e == err(libc::ENODATA) => {
                    let mut b = vec![0; 16];
                    fs::File::open("/dev/urandom")
                        .and_then(|mut f| f.read_exact(&mut b))
                        .map_err(os)?;
                    xset(raw, "user.appos.nonce", &b)?;
                    b
                }
                Err(e) => return Err(e),
            };
            write(call, p, &nonce)
        }
        0x40806685 => {
            let b = read(call, p, 128)?;
            if u32at(&b, 0) != 1
                || u32at(&b, 28) != 0
                || b[40..].iter().any(|v| *v != 0)
                || u32at(&b, 8) != 4096
            {
                return Err(err(libc::EINVAL));
            }
            let salt_len = u32at(&b, 12) as usize;
            if salt_len > 32 || u32at(&b, 24) > 16128 {
                return Err(err(libc::EMSGSIZE));
            }
            if !identity::node_allows(call, u32at(&m, 4), u32at(&m, 8), mode, 2, true) {
                return Err(err(libc::EACCES));
            }
            if st.is_dir() {
                return Err(err(libc::EISDIR));
            }
            if !st.is_file() {
                return Err(err(libc::EINVAL));
            }
            if flags & 3 != 0 {
                return Err(err(libc::ETXTBSY));
            }
            if xget(raw, "user.appos.verity").is_ok() {
                return Err(err(libc::EEXIST));
            }
            let alg = u32at(&b, 4);
            if !matches!(alg, 1 | 2) {
                return Err(err(libc::EINVAL));
            }
            if u64at(&b, 32) != 0 || u32at(&b, 24) != 0 {
                return Err(err(libc::EINVAL));
            }
            let salt = read(call, u64at(&b, 16), salt_len)?;
            // Reopen, so hashing never changes the caller's shared file offset.
            let f = fs::File::open(format!("/proc/self/fd/{raw}")).map_err(os)?;
            let (desc, digest) = verity(f, st.len(), alg, &salt).map_err(os)?;
            let mut out = desc.to_vec();
            out.extend(digest);
            xset(raw, "user.appos.verity", &out)?;
            mark(raw, &st, META_F_VERITY)?;
            Ok(0)
        }
        0xc0046686 => {
            let b = xget(raw, "user.appos.verity")?;
            let size = b.len() - 256;
            let a = read(call, p, 4)?;
            if u16::from_le_bytes(a[2..4].try_into().unwrap()) < size as u16 {
                return Err(err(libc::EOVERFLOW));
            }
            let mut out = (b[1] as u16).to_le_bytes().to_vec();
            out.extend((size as u16).to_le_bytes());
            out.extend(&b[256..]);
            write(call, p, &out)
        }
        0xc0286687 => {
            let b = read(call, p, 40)?;
            if u64at(&b, 32) != 0 {
                return Err(err(libc::EINVAL));
            }
            let desc = xget(raw, "user.appos.verity")?;
            if u64at(&b, 0) != 2 {
                return Err(err(libc::EOPNOTSUPP));
            }
            let off = u64at(&b, 8).min(256) as usize;
            let n = u64at(&b, 16).min((256 - off) as u64) as usize;
            call.write_mem(u64at(&b, 24), &desc[off..off + n])?;
            Ok(n as i64)
        }
        0x80086601 | 0x40086602 | 0x801c581f | 0x401c5820 => {
            // Stored flags followed by the 28-byte fsxattr, one atomic xattr update.
            let mut a = xget(raw, "user.appos.fsattr").unwrap_or_else(|_| vec![0; 32]);
            a.resize(32, 0);
            let derived = if u32at(&m, 16) & META_F_ENCRYPTED != 0 {
                0x800
            } else {
                0
            } | if u32at(&m, 16) & META_F_VERITY != 0 {
                0x100000
            } else {
                0
            };
            match cmd {
                0x80086601 => write(call, p, &(u32at(&a, 0) | derived).to_le_bytes()),
                0x801c581f => write(call, p, &a[4..32]),
                _ => {
                    if !owner {
                        return Err(err(libc::EPERM));
                    }
                    if cmd == 0x40086602 {
                        let n = u32at(&read(call, p, 4)?, 0);
                        if n & 0x100800 != derived {
                            return Err(err(libc::EOPNOTSUPP));
                        }
                        put32(&mut a, 0, n & !0x100800);
                        let mut x = u32at(&a, 4) & !0x2f8;
                        for (f, xbit) in [
                            (8, 0x20),
                            (16, 8),
                            (32, 16),
                            (64, 128),
                            (128, 64),
                            (0x20000000, 512),
                        ] {
                            if n & f != 0 {
                                x |= xbit;
                            }
                        }
                        put32(&mut a, 4, x);
                    } else {
                        a[4..32].copy_from_slice(&read(call, p, 28)?);
                        let x = u32at(&a, 4);
                        let mut n = u32at(&a, 0) & !0x200000f8;
                        for (f, xbit) in [
                            (8, 0x20),
                            (16, 8),
                            (32, 16),
                            (64, 128),
                            (128, 64),
                            (0x20000000, 512),
                        ] {
                            if x & xbit != 0 {
                                n |= f;
                            }
                        }
                        put32(&mut a, 0, n);
                    }
                    xset(raw, "user.appos.fsattr", &a)?;
                    Ok(0)
                }
            }
        }
        0xc0185879 => {
            if !cap(call, 21) {
                return Err(err(libc::EPERM));
            }
            let mut b = read(call, p, 24)?;
            b[8..16].fill(0);
            write(call, p, &b)
        }
        0xc020660b => Err(err(libc::EOPNOTSUPP)),
        _ => Err(err(libc::ENOTTY)),
    }
}

fn path_arg(call: &Call) -> Result<String> {
    let n = call.args[2] as usize;
    if n == 0 || n > 4096 {
        return Err(err(libc::ENOENT));
    }
    String::from_utf8(read(call, call.args[1] as u64, n)?).map_err(|_| err(libc::EINVAL))
}
fn quota(call: &Call) -> Result<i64> {
    let path = path_arg(call)?;
    let storage = &call.inst().storage;
    let (mode, _, _) = storage.fs_path(call.proc().ns(), &path).map_err(err)?;
    if mode & libc::S_IFMT != libc::S_IFBLK {
        return Err(err(libc::ENOTBLK));
    }
    if !storage.fs_mounted_source(call.proc().ns(), &path) {
        return Err(err(libc::ENODEV));
    }
    let cmd = (call.args[0] as u32) >> 8;
    let kind = call.args[0] as u32 & 255;
    let id = call.args[3] as u32;
    let p = call.args[4] as u64;
    if kind > 2 || !(0x800001..=0x800009).contains(&cmd) {
        return Err(err(libc::EINVAL));
    }
    let c = me(call);
    let own = kind == 0 && id == c.euid || kind == 1 && (id == c.egid || c.groups.contains(&id));
    if !cap(call, 21) && !(cmd == 0x800007 && own) {
        return Err(err(libc::EPERM));
    }
    let mut f = call.inst().fsfake.lock().expect("fsfake");
    let q = &mut f.quota;
    let key = (path.clone(), kind);
    match cmd {
        0x800001 => Ok(0),
        0x800002 => {
            q.disabled.remove(&key);
            Ok(0)
        }
        0x800003 => {
            q.disabled.insert(key);
            Ok(0)
        }
        _ if q.disabled.contains(&key) => Err(err(libc::ESRCH)),
        0x800004 => write(call, p, &4u32.to_le_bytes()),
        0x800005 => {
            let v = q.info.get(&key).copied().unwrap_or([604800, 604800, 0]);
            let mut b = vec![0; 24];
            b[..8].copy_from_slice(&v[0].to_le_bytes());
            b[8..16].copy_from_slice(&v[1].to_le_bytes());
            put32(&mut b, 16, v[2] as u32);
            put32(&mut b, 20, 7);
            write(call, p, &b)
        }
        0x800006 => {
            let b = read(call, p, 24)?;
            let v = q.info.entry(key).or_insert([604800, 604800, 0]);
            let mask = u32at(&b, 20);
            if mask & 1 != 0 {
                v[0] = u64at(&b, 0);
            }
            if mask & 2 != 0 {
                v[1] = u64at(&b, 8);
            }
            if mask & 4 != 0 {
                v[2] = u32at(&b, 16) as u64;
            }
            Ok(0)
        }
        0x800007 | 0x800009 => {
            let (id, v) = if cmd == 0x800009 {
                q.next(&path, kind, id).ok_or(err(libc::ESRCH))?
            } else {
                (id, q.get(&path, kind, id))
            };
            let mut b = vec![0; 72];
            for (i, n) in v.values.into_iter().enumerate() {
                b[i * 8..i * 8 + 8].copy_from_slice(&n.to_le_bytes());
            }
            put32(&mut b, 64, v.valid);
            if cmd == 0x800009 {
                put32(&mut b, 68, id);
            }
            write(call, p, &b)
        }
        0x800008 => {
            let b = read(call, p, 72)?;
            let mut v = Dqblk::default();
            v.valid = u32at(&b, 64);
            for (i, n) in v.values.iter_mut().enumerate() {
                *n = u64at(&b, i * 8);
            }
            q.set(&path, kind, id, v);
            Ok(0)
        }
        _ => Err(err(libc::EINVAL)),
    }
}
fn swap(call: &Call) -> Result<i64> {
    if !cap(call, 21) {
        return Err(err(libc::EPERM));
    }
    let path = path_arg(call)?;
    let (mode, host, size) = call
        .inst()
        .storage
        .fs_path(call.proc().ns(), &path)
        .map_err(err)?;
    if call.args[0] == 1 {
        call.inst()
            .fsfake
            .lock()
            .expect("fsfake")
            .swaps
            .off(&path)
            .map_err(err)?;
        return Ok(0);
    }
    let block = mode & libc::S_IFMT == libc::S_IFBLK;
    if !block && mode & libc::S_IFMT != libc::S_IFREG {
        return Err(err(libc::EINVAL));
    }
    if call
        .inst()
        .fsfake
        .lock()
        .expect("fsfake")
        .swaps
        .entries
        .iter()
        .any(|s| s.path == path)
    {
        return Err(err(libc::EBUSY));
    }
    let mut header = [0; 4096];
    if path != "/dev/block/zram0" {
        let host = host.ok_or(err(libc::EINVAL))?;
        fs::File::open(host)
            .and_then(|mut f| f.read_exact(&mut header))
            .map_err(|_| err(libc::EINVAL))?;
    }
    let mut f = call.inst().fsfake.lock().expect("fsfake");
    if path == "/dev/block/zram0" {
        header = f.zram.page;
    }
    f.swaps
        .on(&path, block, size, call.args[3] as u32, &header)
        .map_err(err)?;
    Ok(0)
}
pub fn syscall(call: &Call) -> i64 {
    match call.nr {
        NR_FS_IOCTL => ioctl(call),
        NR_FS_QUOTA => quota(call),
        NR_FS_SWAP => swap(call),
        _ => Err(err(libc::ENOSYS)),
    }
    .unwrap_or_else(|e| e)
}

struct Disk {
    state: Arc<Mutex<FsFake>>,
    zram: bool,
}
impl File for Disk {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize> {
        if self.zram {
            self.state
                .lock()
                .expect("fsfake")
                .zram
                .read(pos, out)
                .map_err(err)
        } else {
            let n = (self.size().saturating_sub(pos)).min(out.len() as u64) as usize;
            out[..n].fill(0);
            if self.state.lock().expect("fsfake").vdc_fs {
                crate::ext4fresh::read(crate::fsfake::VDC_SIZE, &crate::fsfake::VDC_UUID, pos, &mut out[..n]);
            }
            Ok(n)
        }
    }
    fn write(&self, _: &OpenFile, _: &Call, pos: u64, b: &[u8]) -> Result<usize> {
        if self.zram {
            self.state
                .lock()
                .expect("fsfake")
                .zram
                .write(pos, b)
                .map_err(err)
        } else {
            Ok((self.size().saturating_sub(pos)).min(b.len() as u64) as usize)
        }
    }
    fn size(&self) -> u64 {
        if self.zram {
            self.state.lock().expect("fsfake").zram.disksize
        } else {
            8u64 << 30
        }
    }
    fn ioctl(&self, of: &OpenFile, c: &Call, cmd: u64, p: u64) -> i64 {
        let r = match cmd {
            0x80081272 => write(c, p, &self.size().to_le_bytes()),
            0x1260 => write(c, p, &(self.size() / 512).to_le_bytes()),
            0x1268 => write(c, p, &512u32.to_le_bytes()),
            0x1277 | 0x127d => (|| {
                if of.access() == libc::O_RDONLY {
                    return Err(err(libc::EBADF));
                }
                let b = read(c, p, 16)?;
                let start = u64at(&b, 0);
                let len = u64at(&b, 8);
                if (start | len) & 511 != 0
                    || start.checked_add(len).is_none_or(|end| end > self.size())
                {
                    return Err(err(libc::EINVAL));
                }
                if self.zram && start < 4096 {
                    self.state.lock().expect("fsfake").zram.page
                        [start as usize..(start + len).min(4096) as usize]
                        .fill(0);
                }
                Ok(0)
            })(),
            _ => Err(err(libc::ENOTTY)),
        };
        r.unwrap_or_else(|e| e)
    }
}
struct SwapFile(Arc<Mutex<FsFake>>);
impl File for SwapFile {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize> {
        let text = self.0.lock().expect("fsfake").swaps.text();
        let pos = (pos as usize).min(text.len());
        let n = out.len().min(text.len() - pos);
        out[..n].copy_from_slice(&text.as_bytes()[pos..pos + n]);
        Ok(n)
    }
}
pub fn register(vfs: &Arc<Vfs>, state: Arc<Mutex<FsFake>>) {
    for (path, mode, rdev, size, zram) in [
        (
            "/dev/block/zram0",
            libc::S_IFBLK | 0o600,
            mkdev(252, 0),
            0,
            true,
        ),
        (
            "/dev/block/vdc",
            libc::S_IFBLK | 0o600,
            mkdev(8, 48),
            8u64 << 30,
            false,
        ),
        ("/proc/swaps", libc::S_IFREG | 0o444, 0, 0, false),
    ] {
        let attrs = NodeAttrs {
            path: path.into(),
            link: None,
            mode,
            rdev,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 5,
            ino: 0xf000 + u64::from(rdev),
            size,
        };
        let s = state.clone();
        let swaps = path == "/proc/swaps";
        let open = move |flags: u32| -> Result<Arc<dyn File>> {
            if swaps {
                if flags & 3 != 0 {
                    return Err(err(libc::EACCES));
                }
                Ok(Arc::new(SwapFile(s.clone())))
            } else {
                Ok(Arc::new(Disk {
                    state: s.clone(),
                    zram,
                }))
            }
        };
        vfs.register(&attrs, Arc::new(open)).expect("fsfake node");
    }
}
