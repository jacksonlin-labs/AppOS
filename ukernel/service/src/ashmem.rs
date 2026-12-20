//! Ashmem's per-open metadata and pin state; mappings share a lazily created memfd.
//! The VFS socket remains the fd identity so dup/fork/SCM_RIGHTS and last close use
//! the same mechanism as every other virtual device (M2-15).
use crate::channel::Call;
use crate::vfs::{File, Mapping, MmapReq, OpenFile};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

// 64-bit UAPI: linux/ashmem.h. Both guest architectures use size_t/ulong == 8.
const SET_NAME: u64 = 0x4100_7701;
const GET_NAME: u64 = 0x8100_7702;
const SET_SIZE: u64 = 0x4008_7703;
const GET_SIZE: u64 = 0x7704;
const SET_PROT_MASK: u64 = 0x4008_7705;
const GET_PROT_MASK: u64 = 0x7706;
const PIN: u64 = 0x4008_7707;
const UNPIN: u64 = 0x4008_7708;
const GET_PIN_STATUS: u64 = 0x7709;
const PURGE_ALL_CACHES: u64 = 0x770a;
const NAME_LEN: usize = 256;
const USER_NAME_LEN: usize = NAME_LEN - 1 - b"dev/ashmem/".len();
const PAGE: u64 = 4096;
const PROTS: i32 = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
const NOT_PURGED: i64 = 0;
const IS_UNPINNED: i64 = 0;
const IS_PINNED: i64 = 1;

fn err(errno: i32) -> i64 {
    -(errno as i64)
}
fn os_error(error: std::io::Error) -> i64 {
    err(error.raw_os_error().unwrap_or(libc::EIO))
}
fn page_align(size: u64) -> Result<u64, i64> {
    size.checked_add(PAGE - 1).map(|n| n & !(PAGE - 1)).ok_or(err(libc::EINVAL))
}

struct State {
    name: Option<Vec<u8>>,
    size: u64,
    prot_mask: u64,
    backing: Option<OwnedFd>,
    /// Sorted, disjoint half-open byte ranges. No page is ever actually purged.
    unpinned: Vec<(u64, u64)>,
}
impl State {
    fn new() -> Self {
        Self { name: None, size: 0, prot_mask: PROTS as u64, backing: None, unpinned: Vec::new() }
    }

    fn set_prot(&mut self, prot: u64) -> i64 {
        if self.prot_mask & prot != prot {
            return err(libc::EINVAL);
        }
        self.prot_mask = prot;
        0
    }

    fn range(&self, offset: u32, len: u32) -> Result<(u64, u64), i64> {
        if self.backing.is_none() || (offset as u64 | len as u64) & (PAGE - 1) != 0 {
            return Err(err(libc::EINVAL));
        }
        let limit = page_align(self.size)?;
        let start = u64::from(offset);
        let end = if len == 0 { limit } else { start.checked_add(u64::from(len)).ok_or(err(libc::EINVAL))? };
        if start > end || end > limit {
            return Err(err(libc::EINVAL));
        }
        Ok((start, end))
    }

    fn pin(&mut self, cmd: u64, (start, end): (u64, u64)) -> i64 {
        if cmd == GET_PIN_STATUS {
            return if start < end && self.unpinned.iter().any(|&(a, b)| a < end && start < b) {
                IS_UNPINNED
            } else {
                IS_PINNED
            };
        }
        if start == end {
            return NOT_PURGED;
        }
        if cmd == UNPIN {
            let (mut start, mut end) = (start, end);
            self.unpinned.retain(|&(a, b)| {
                if b < start || a > end { return true; }
                start = start.min(a);
                end = end.max(b);
                false
            });
            self.unpinned.push((start, end));
            self.unpinned.sort_unstable();
        } else {
            let mut next = Vec::new();
            for &(a, b) in &self.unpinned {
                if b <= start || a >= end {
                    next.push((a, b));
                } else {
                    if a < start { next.push((a, start)); }
                    if b > end { next.push((end, b)); }
                }
            }
            self.unpinned = next;
        }
        NOT_PURGED
    }

    fn mapping(&mut self, req: &MmapReq) -> Result<Mapping, i64> {
        let size = page_align(self.size)?;
        if size == 0 || req.len > size {
            return Err(err(libc::EINVAL));
        }
        if req.prot as u64 & !self.prot_mask & PROTS as u64 != 0 {
            return Err(err(libc::EPERM));
        }
        if self.backing.is_none() {
            let mut name = b"ashmem".to_vec();
            if let Some(user) = &self.name {
                name.push(b':');
                name.extend_from_slice(user);
            }
            // memfd has a 249-byte name limit; GET_NAME retains the full name.
            name.truncate(249);
            let name = CString::new(name).expect("ashmem name has no NUL");
            let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) };
            if fd < 0 { return Err(os_error(std::io::Error::last_os_error())); }
            let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } != 0 {
                return Err(os_error(std::io::Error::last_os_error()));
            }
            self.backing = Some(fd);
        }
        let fd = self.backing.as_ref().expect("ashmem backing").try_clone().map_err(os_error)?;
        Ok(Mapping { fd, off: req.off, prot: req.prot, flags: req.flags, notify: false, dontfork: false })
    }
}

pub struct Ashmem(Mutex<State>);
impl Ashmem {
    pub fn new() -> Self { Self(Mutex::new(State::new())) }
}
impl File for Ashmem {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        let mut state = self.0.lock().expect("ashmem");
        match cmd {
            SET_NAME => {
                if state.backing.is_some() { return err(libc::EINVAL); }
                let mut name = [0u8; NAME_LEN];
                let n = call.read_mem_short(arg, &mut name);
                let len = match name[..n].iter().position(|&b| b == 0) {
                    Some(len) => len,
                    None if n == NAME_LEN => n,
                    None => return err(libc::EFAULT),
                };
                state.name = Some(name[..len.min(USER_NAME_LEN)].to_vec());
                0
            }
            GET_NAME => {
                let mut name = state.name.as_deref().unwrap_or(b"dev/ashmem").to_vec();
                name.push(0);
                call.write_mem(arg, &name).map_or_else(|errno| errno, |()| 0)
            }
            SET_SIZE => {
                if state.backing.is_some() { return err(libc::EINVAL); }
                state.size = arg;
                0
            }
            GET_SIZE => state.size as i64,
            SET_PROT_MASK => state.set_prot(arg),
            GET_PROT_MASK => state.prot_mask as i64,
            PIN | UNPIN | GET_PIN_STATUS => {
                let mut raw = [0u8; 8];
                if let Err(errno) = call.read_mem(arg, &mut raw) { return errno; }
                let offset = u32::from_le_bytes(raw[..4].try_into().expect("offset"));
                let len = u32::from_le_bytes(raw[4..].try_into().expect("len"));
                match state.range(offset, len) {
                    Ok(range) => state.pin(cmd, range),
                    Err(errno) => errno,
                }
            }
            PURGE_ALL_CACHES => if crate::identity::capable(call, 21) { 0 } else { err(libc::EPERM) },
            _ => err(libc::ENOTTY),
        }
    }

    fn mmap(&self, _of: &OpenFile, _call: &Call, req: &MmapReq) -> Result<Mapping, i64> {
        self.0.lock().expect("ashmem").mapping(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(len: u64, prot: i32) -> MmapReq {
        MmapReq { len, prot, flags: libc::MAP_SHARED, off: 0 }
    }

    #[test]
    fn pin_ranges_merge_split_and_keep_content() {
        let mut state = State::new();
        state.size = 4 * PAGE - 1;
        assert_eq!(state.range(0, 0), Err(err(libc::EINVAL)));
        let map = state.mapping(&request(PAGE, libc::PROT_READ | libc::PROT_WRITE)).unwrap();
        assert_eq!(state.range(1, 0), Err(err(libc::EINVAL)));
        assert_eq!(state.range(0, 1), Err(err(libc::EINVAL)));
        assert_eq!(state.range(4 * PAGE as u32, PAGE as u32), Err(err(libc::EINVAL)));
        assert_eq!(state.range(0xffff_f000, PAGE as u32), Err(err(libc::EINVAL)));
        assert_eq!(state.range(0, 0), Ok((0, 4 * PAGE)));
        assert_eq!(state.pin(UNPIN, (PAGE, 2 * PAGE)), 0);
        state.pin(UNPIN, (3 * PAGE, 4 * PAGE));
        state.pin(UNPIN, (2 * PAGE, 3 * PAGE));
        assert_eq!(state.unpinned, vec![(PAGE, 4 * PAGE)]);
        assert_eq!(state.pin(GET_PIN_STATUS, (0, PAGE)), IS_PINNED);
        assert_eq!(state.pin(GET_PIN_STATUS, (0, 2 * PAGE)), IS_UNPINNED);
        assert_eq!(state.pin(PIN, (2 * PAGE, 3 * PAGE)), NOT_PURGED);
        assert_eq!(state.unpinned, vec![(PAGE, 2 * PAGE), (3 * PAGE, 4 * PAGE)]);
        state.pin(PIN, (0, 4 * PAGE));
        assert!(state.unpinned.is_empty());
        assert_eq!(state.pin(GET_PIN_STATUS, (PAGE, PAGE)), IS_PINNED);
        // The backing remains the same after pin/unpin, with the aligned size.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(map.fd.as_raw_fd(), &mut st) }, 0);
        assert_eq!(st.st_size as u64, 4 * PAGE);
    }

    #[test]
    fn mapping_checks_mask_and_shares_backing() {
        let mut state = State::new();
        assert_eq!(state.mapping(&request(PAGE, libc::PROT_READ)).err(), Some(err(libc::EINVAL)));
        state.size = PAGE + 1;
        assert_eq!(state.mapping(&request(3 * PAGE, libc::PROT_READ)).err(), Some(err(libc::EINVAL)));
        assert!(state.backing.is_none());
        assert_eq!(state.set_prot(libc::PROT_READ as u64), 0);
        assert_eq!(state.set_prot(PROTS as u64), err(libc::EINVAL));
        assert_eq!(state.mapping(&request(PAGE, libc::PROT_WRITE)).err(), Some(err(libc::EPERM)));
        assert!(state.backing.is_none());
        state.name = Some(vec![b'x'; USER_NAME_LEN]);
        let a = state.mapping(&request(PAGE, libc::PROT_READ)).unwrap();
        let b = state.mapping(&request(PAGE + 1, libc::PROT_READ)).unwrap();
        assert_eq!(crate::vfs::fstat_key(a.fd.as_raw_fd()).unwrap(), crate::vfs::fstat_key(b.fd.as_raw_fd()).unwrap());
        let path = std::fs::read_link(format!("/proc/self/fd/{}", a.fd.as_raw_fd())).unwrap();
        assert_eq!(path.to_string_lossy(), format!("/memfd:ashmem:{} (deleted)", "x".repeat(249 - 7)));
        assert_eq!(state.name.as_ref().unwrap().len(), USER_NAME_LEN);
    }
}
