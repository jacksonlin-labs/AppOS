//! Per-instance guest port ownership and AF_UNIX stand-in names (M6-03).
//! Liveness belongs to the caller; close notifications are not required.

#![allow(dead_code)] // wired by netns.rs

pub use crate::sockrec::Key;
use std::collections::HashMap;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto { Tcp, Udp }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The owner is bound to `path(proto, port)`: a listener, a bound TCP socket or any bound UDP socket.
    Path,
    /// A TCP client's ephemeral port: the owner carries an abstract name, no file.
    Client,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry { pub owner: Key, pub kind: Kind }

/// ip_local_port_range's default.
pub const EPHEMERAL_LOW: u16 = 32768;
pub const EPHEMERAL_HIGH: u16 = 60999;

pub struct PortTable {
    dir: PathBuf,
    entries: HashMap<(Proto, u16), Entry>,
    rover: u16,
    range: (u16, u16),
}

impl PortTable {
    /// Creates an empty table without touching the filesystem.
    pub fn new(dir: PathBuf) -> PortTable {
        PortTable {
            dir, entries: HashMap::new(), rover: EPHEMERAL_LOW,
            range: (EPHEMERAL_LOW, EPHEMERAL_HIGH),
        }
    }

    #[cfg(test)]
    fn with_range(dir: PathBuf, range: (u16, u16)) -> PortTable {
        assert!(range.0 != 0 && range.0 <= range.1);
        PortTable { range, rover: range.0, ..Self::new(dir) }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn ensure_dir(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
    }

    pub fn path(&self, proto: Proto, port: u16) -> PathBuf {
        let prefix = match proto { Proto::Tcp => 't', Proto::Udp => 'u' };
        self.dir.join(format!("{prefix}{port}"))
    }

    pub fn get(&self, proto: Proto, port: u16) -> Option<Entry> {
        self.entries.get(&(proto, port)).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Takes `port` (0: an ephemeral one) for `entry`. A port held by another entry is
    /// taken over only when `stale(proto, port, &held)` says its holder is gone; the old
    /// file (Kind::Path) is removed then (NotFound ignored). Ok(the port).
    /// Port 0 scans at most one full round from the rover, wrapping at the range end,
    /// and moves the rover past the free or stale port taken. Exhaustion is EADDRINUSE.
    /// A fixed port held by the same owner and kind succeeds unchanged, without probing.
    /// Other unlink errors preserve ownership and are returned as positive errnos.
    pub fn claim(&mut self, proto: Proto, port: u16, entry: Entry,
                 stale: &mut dyn FnMut(Proto, u16, &Entry) -> bool) -> Result<u16, i32> {
        if port != 0 {
            if let Some(held) = self.get(proto, port) {
                if held == entry {
                    return Ok(port);
                }
                if !stale(proto, port, &held) {
                    return Err(libc::EADDRINUSE);
                }
                self.remove_file(proto, port, held)?;
            }
            self.entries.insert((proto, port), entry);
            return Ok(port);
        }

        let start = self.rover;
        let mut candidate = start;
        loop {
            let available = match self.get(proto, candidate) {
                None => true,
                Some(held) if stale(proto, candidate, &held) => {
                    self.remove_file(proto, candidate, held)?;
                    true
                }
                Some(_) => false,
            };
            if available {
                self.entries.insert((proto, candidate), entry);
                self.rover = self.next(candidate);
                return Ok(candidate);
            }
            candidate = self.next(candidate);
            if candidate == start {
                return Err(libc::EADDRINUSE);
            }
        }
    }

    /// Removes the entry when `stale` says so, with its file; true when removed.
    /// False when absent, still live, or its file could not be removed.
    pub fn reclaim(&mut self, proto: Proto, port: u16,
                   stale: &mut dyn FnMut(Proto, u16, &Entry) -> bool) -> bool {
        let Some(held) = self.get(proto, port) else { return false };
        if !stale(proto, port, &held) {
            return false;
        }
        self.release(proto, port, held.owner)
    }

    /// Drops the entry and, for Kind::Path, its file, but only when its owner is `owner`.
    /// An unlink failure preserves the entry and returns false; NotFound is harmless.
    pub fn release(&mut self, proto: Proto, port: u16, owner: Key) -> bool {
        let Some(held) = self.get(proto, port) else { return false };
        if held.owner != owner || self.remove_file(proto, port, held).is_err() {
            return false;
        }
        self.entries.remove(&(proto, port));
        true
    }

    /// Every entry of `owner`, as (proto, port), in unspecified order.
    pub fn owned_by(&self, owner: Key) -> Vec<(Proto, u16)> {
        self.entries.iter().filter_map(|(&key, entry)| (entry.owner == owner).then_some(key)).collect()
    }

    /// The instance ends: remove its entire directory and empty the table.
    /// Filesystem cleanup is best effort, including when the directory is already gone.
    pub fn clear(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        self.entries.clear();
    }

    fn next(&self, port: u16) -> u16 {
        if port == self.range.1 { self.range.0 } else { port + 1 }
    }

    fn remove_file(&self, proto: Proto, port: u16, entry: Entry) -> Result<(), i32> {
        if entry.kind == Kind::Path {
            match fs::remove_file(self.path(proto, port)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.raw_os_error().unwrap_or(libc::EIO)),
            }
        }
        Ok(())
    }
}

/// M6-07 / M9-04: the instance's port directory, `<guest>/tmpfs/<service pid>/net` under
/// the validated `APPOS_GUEST_DIR` (default `guest`). Shared by `netns.rs`.
pub fn instance_dir() -> PathBuf {
    crate::storecheck::guest_dir()
        .join("tmpfs")
        .join(std::process::id().to_string())
        .join("net")
}

/// M6-07 (docs/12 §4.8): a blocking stream connected to whoever listens on the guest's TCP
/// `port`, the path `PortTable::path` names in `dir`. The table is not consulted: the path
/// answers for it, as `probe` does for a stale entry. ECONNREFUSED when nobody listens
/// (no file, a stale file, a bound socket not listening); EAGAIN when its backlog is full.
pub fn connect_listener(dir: &Path, port: u16) -> Result<OwnedFd, i32> {
    let (addr, len) = path_addr(&PortTable::new(dir.to_path_buf()).path(Proto::Tcp, port))?;
    // SAFETY: socket has no pointer arguments; OwnedFd closes the fresh fd on every return.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(errno());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    loop {
        // SAFETY: addr is initialized and len describes the bytes within it.
        if unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) } == 0 {
            break;
        }
        match errno() {
            libc::EINTR => continue,
            libc::ENOENT | libc::ECONNREFUSED | libc::ENOTSOCK | libc::EPROTOTYPE => return Err(libc::ECONNREFUSED),
            e => return Err(e),
        }
    }
    // SAFETY: plain fcntl on an fd we own.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(errno());
    }
    Ok(fd)
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

const PATH_OFFSET: usize = std::mem::offset_of!(libc::sockaddr_un, sun_path);

/// A nonblocking AF_UNIX connect to `path`, SOCK_STREAM when `stream`, else SOCK_DGRAM;
/// the probe socket is closed at once. Some(false): ECONNREFUSED or ENOENT, nobody holds it.
/// Some(true): connected, EINPROGRESS, EAGAIN or EPERM (a datagram socket connected
/// elsewhere): somebody does. None: anything else, the caller cannot tell.
pub fn probe(path: &Path, stream: bool) -> Option<bool> {
    let (addr, len) = path_addr(path).ok()?;
    let kind = if stream { libc::SOCK_STREAM } else { libc::SOCK_DGRAM };
    // SAFETY: socket has no pointer arguments; OwnedFd closes the fresh fd on every return.
    let raw = unsafe { libc::socket(libc::AF_UNIX, kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: addr is initialized and len describes the bytes within it.
    if unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) } == 0 {
        return Some(true);
    }
    match errno() {
        libc::ECONNREFUSED | libc::ENOENT => Some(false),
        libc::EINPROGRESS | libc::EAGAIN | libc::EPERM => Some(true),
        _ => None,
    }
}

/// A `sockaddr_un` of a path and its length (offsetof(sun_path) + bytes + 1 NUL);
/// Err(ENAMETOOLONG) when the path and its NUL do not fit sun_path (108).
/// Interior NULs are rejected with EINVAL rather than silently truncating a path.
pub fn path_addr(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t), i32> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: all-zero bytes are a valid initial sockaddr_un, including its padding.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(libc::ENAMETOOLONG);
    }
    if bytes.contains(&0) {
        return Err(libc::EINVAL);
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dest, &byte) in addr.sun_path.iter_mut().zip(bytes) {
        *dest = byte as libc::c_char;
    }
    Ok((addr, (PATH_OFFSET + bytes.len() + 1) as libc::socklen_t))
}

/// A `sockaddr_un` of an abstract name: sun_path[0] = 0 then `name`, length
/// offsetof(sun_path) + 1 + name.len(), no NUL; Err(ENAMETOOLONG) past 107 bytes.
pub fn abstract_addr(name: &[u8]) -> Result<(libc::sockaddr_un, libc::socklen_t), i32> {
    // SAFETY: all-zero bytes are a valid initial sockaddr_un.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if name.len() >= addr.sun_path.len() {
        return Err(libc::ENAMETOOLONG);
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dest, &byte) in addr.sun_path[1..].iter_mut().zip(name) {
        *dest = byte as libc::c_char;
    }
    Ok((addr, (PATH_OFFSET + 1 + name.len()) as libc::socklen_t))
}

/// bind(2) of fd to an address from the two above; Err(errno).
pub fn bind_to(fd: RawFd, addr: &(libc::sockaddr_un, libc::socklen_t)) -> Result<(), i32> {
    // Validate the length even if a caller constructed the tuple itself.
    if addr.1 as usize > std::mem::size_of::<libc::sockaddr_un>() {
        return Err(libc::EINVAL);
    }
    // SAFETY: the address is initialized and its length does not exceed the allocation.
    if unsafe { libc::bind(fd, (&addr.0 as *const libc::sockaddr_un).cast(), addr.1) } < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// The AF_UNIX name of fd by getsockname (peer = false) or getpeername (peer = true), as
/// the sun_path bytes the kernel gave (len minus offsetof(sun_path)); Err(errno).
pub fn unix_name(fd: RawFd, peer: bool) -> Result<Vec<u8>, i32> {
    // SAFETY: zeroed sockaddr_un is valid and len initially gives the full writable size.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
    let result = unsafe {
        let ptr = (&mut addr as *mut libc::sockaddr_un).cast();
        if peer { libc::getpeername(fd, ptr, &mut len) } else { libc::getsockname(fd, ptr, &mut len) }
    };
    if result < 0 {
        return Err(errno());
    }
    let size = (len as usize).saturating_sub(PATH_OFFSET).min(addr.sun_path.len());
    Ok(addr.sun_path[..size].iter().map(|&byte| byte as u8).collect())
}

/// The port a port-table name carries: the part after the last '/' or '.', "t<port>" or
/// "u<port>", 1..=65535 in decimal with no leading zero; trailing NULs ignored; a leading
/// NUL (abstract) is not content. Anything else: None.
pub fn port_of_name(name: &[u8]) -> Option<(Proto, u16)> {
    let name = name.strip_prefix(&[0]).unwrap_or(name);
    let end = name.iter().rposition(|&byte| byte != 0).map_or(0, |i| i + 1);
    let tail = name[..end].rsplit(|&byte| byte == b'/' || byte == b'.').next()?;
    let (&prefix, digits) = tail.split_first()?;
    let proto = match prefix { b't' => Proto::Tcp, b'u' => Proto::Udp, _ => return None };
    if digits.is_empty() || digits[0] == b'0' {
        return None;
    }
    let mut port = 0u16;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        port = port.checked_mul(10)?.checked_add((digit - b'0') as u16)?;
    }
    Some((proto, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!("porttable-{}-{n}", std::process::id())))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entry(owner: u64, kind: Kind) -> Entry {
        Entry { owner: (1, owner), kind }
    }

    fn socket(kind: i32) -> OwnedFd {
        // SAFETY: no pointers; the successful fresh descriptor is owned exactly once.
        let fd = unsafe { libc::socket(libc::AF_UNIX, kind | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "socket: {}", errno());
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn directory_and_protocol_names() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        assert_eq!(table.dir(), dir.0);
        assert!(!dir.0.exists());
        assert_eq!(table.path(Proto::Tcp, 53), dir.0.join("t53"));
        assert_eq!(table.path(Proto::Udp, 53), dir.0.join("u53"));
        table.ensure_dir().unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        table.ensure_dir().unwrap();
        assert_eq!(fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777, 0o700);
        let held = entry(1, Kind::Path);
        assert_eq!(table.claim(Proto::Tcp, 53, held, &mut |_, _, _| false), Ok(53));
        assert_eq!(table.claim(Proto::Udp, 53, entry(2, Kind::Path), &mut |_, _, _| false), Ok(53));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn fixed_claims_are_idempotent_conflict_or_reclaim() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        table.ensure_dir().unwrap();
        let old = entry(1, Kind::Path);
        let new = entry(2, Kind::Client);
        assert_eq!(table.claim(Proto::Tcp, 5555, old, &mut |_, _, _| panic!("free")), Ok(5555));
        let path = table.path(Proto::Tcp, 5555);
        fs::write(&path, b"old").unwrap();
        assert_eq!(table.claim(Proto::Tcp, 5555, old, &mut |_, _, _| panic!("same")), Ok(5555));
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(table.claim(Proto::Tcp, 5555, entry(1, Kind::Client), &mut |_, _, _| false), Err(libc::EADDRINUSE));
        assert_eq!(table.claim(Proto::Tcp, 5555, new, &mut |proto, port, held| {
            assert_eq!((proto, port, *held), (Proto::Tcp, 5555, old));
            false
        }), Err(libc::EADDRINUSE));
        assert_eq!(table.get(Proto::Tcp, 5555), Some(old));
        assert!(path.exists());
        assert_eq!(table.claim(Proto::Tcp, 5555, new, &mut |_, _, _| true), Ok(5555));
        assert!(!path.exists());
        assert_eq!(table.get(Proto::Tcp, 5555), Some(new));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn ephemeral_rover_advances_and_wraps() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        let owner = entry(1, Kind::Client);
        assert_eq!(table.claim(Proto::Tcp, 0, owner, &mut |_, _, _| false), Ok(32768));
        assert_eq!(table.rover, 32769);
        assert_eq!(table.claim(Proto::Tcp, 0, owner, &mut |_, _, _| false), Ok(32769));
        table.rover = EPHEMERAL_HIGH - 1;
        assert_eq!(table.claim(Proto::Tcp, 0, owner, &mut |_, _, _| false), Ok(60998));
        assert_eq!(table.claim(Proto::Tcp, 0, owner, &mut |_, _, _| false), Ok(60999));
        assert_eq!(table.rover, EPHEMERAL_LOW);
        assert_eq!(table.claim(Proto::Tcp, 0, owner, &mut |_, _, _| false), Ok(32770));
        assert_eq!(table.rover, 32771);
        assert!(!dir.0.exists());
    }

    #[test]
    fn full_range_scans_once_and_takes_a_stale_port() {
        let dir = TempDir::new();
        let mut table = PortTable::with_range(dir.0.clone(), (40000, 40002));
        table.ensure_dir().unwrap();
        for port in 40000..=40002 {
            assert_eq!(table.claim(Proto::Tcp, port, entry(1, Kind::Path), &mut |_, _, _| false), Ok(port));
        }
        let path = table.path(Proto::Tcp, 40001);
        fs::write(&path, b"stale").unwrap();
        table.rover = 40002;
        let mut visited = Vec::new();
        assert_eq!(table.claim(Proto::Tcp, 0, entry(1, Kind::Path), &mut |_, port, _| {
            visited.push(port);
            false
        }), Err(libc::EADDRINUSE));
        assert_eq!(visited, [40002, 40000, 40001]);
        assert_eq!(table.rover, 40002);
        assert_eq!(table.claim(Proto::Tcp, 0, entry(2, Kind::Client), &mut |_, port, _| port == 40001), Ok(40001));
        assert!(!path.exists());
        assert_eq!(table.rover, 40002);
        let mut single = PortTable::with_range(dir.0.clone(), (u16::MAX, u16::MAX));
        assert_eq!(single.claim(Proto::Udp, 0, entry(1, Kind::Client), &mut |_, _, _| false), Ok(u16::MAX));
        assert_eq!(single.rover, u16::MAX);
        assert_eq!(single.claim(Proto::Udp, 0, entry(1, Kind::Client), &mut |_, _, _| false), Err(libc::EADDRINUSE));
    }

    #[test]
    fn reclaim_release_and_owned_by_respect_owner_and_kind() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        table.ensure_dir().unwrap();
        let old = entry(1, Kind::Path);
        table.claim(Proto::Tcp, 80, old, &mut |_, _, _| false).unwrap();
        table.claim(Proto::Udp, 53, entry(1, Kind::Client), &mut |_, _, _| false).unwrap();
        table.claim(Proto::Tcp, 81, entry(2, Kind::Path), &mut |_, _, _| false).unwrap();
        let path = table.path(Proto::Tcp, 80);
        let client_path = table.path(Proto::Udp, 53);
        fs::write(&path, b"owner").unwrap();
        fs::write(&client_path, b"not the client's file").unwrap();
        let owned = table.owned_by(old.owner);
        assert_eq!(owned.len(), 2);
        assert!(owned.contains(&(Proto::Tcp, 80)) && owned.contains(&(Proto::Udp, 53)));
        assert!(table.owned_by((9, 9)).is_empty());
        assert!(!table.reclaim(Proto::Tcp, 82, &mut |_, _, _| panic!("absent")));
        assert!(!table.reclaim(Proto::Tcp, 80, &mut |_, _, _| false));
        assert!(!table.release(Proto::Tcp, 80, (1, 2)));
        assert!(path.exists());
        assert_eq!(table.get(Proto::Tcp, 80), Some(old));
        assert!(table.reclaim(Proto::Tcp, 80, &mut |proto, port, held| {
            assert_eq!((proto, port, *held), (Proto::Tcp, 80, old));
            true
        }));
        assert!(!path.exists());
        assert_eq!(table.get(Proto::Tcp, 80), None);
        assert!(table.release(Proto::Udp, 53, old.owner));
        assert!(client_path.exists());
        assert!(table.release(Proto::Tcp, 81, (1, 2))); // Missing path is harmless.
        assert!(!table.release(Proto::Tcp, 81, (1, 2)));
        assert_eq!(table.len(), 0);
        table.claim(Proto::Tcp, 80, old, &mut |_, _, _| false).unwrap();
        fs::write(&path, b"owner").unwrap();
        assert!(table.release(Proto::Tcp, 80, old.owner));
        assert!(!path.exists());
    }

    #[test]
    fn unlink_errors_preserve_ownership() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        let old = entry(1, Kind::Path);
        table.claim(Proto::Tcp, 80, old, &mut |_, _, _| false).unwrap();
        fs::create_dir_all(table.path(Proto::Tcp, 80)).unwrap();
        assert_eq!(table.claim(Proto::Tcp, 80, entry(2, Kind::Path), &mut |_, _, _| true), Err(libc::EISDIR));
        assert!(!table.reclaim(Proto::Tcp, 80, &mut |_, _, _| true));
        assert!(!table.release(Proto::Tcp, 80, old.owner));
        assert_eq!(table.get(Proto::Tcp, 80), Some(old));
    }

    #[test]
    fn clear_removes_the_whole_directory_and_is_repeatable() {
        let dir = TempDir::new();
        let mut table = PortTable::new(dir.0.clone());
        table.ensure_dir().unwrap();
        table.claim(Proto::Tcp, 80, entry(1, Kind::Path), &mut |_, _, _| false).unwrap();
        fs::write(table.path(Proto::Tcp, 80), b"socket").unwrap();
        fs::create_dir(dir.0.join("nested")).unwrap();
        fs::write(dir.0.join("nested/other"), b"other").unwrap();
        table.clear();
        assert_eq!(table.len(), 0);
        assert!(!dir.0.exists());
        table.claim(Proto::Udp, 53, entry(1, Kind::Client), &mut |_, _, _| false).unwrap();
        table.clear();
        assert_eq!(table.len(), 0);
        assert!(!dir.0.exists());
    }

    #[test]
    fn probe_checks_datagrams_listeners_and_unlistened_streams() {
        let dir = TempDir::new();
        fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("u53");
        let udp = UnixDatagram::bind(&path).unwrap();
        assert_eq!(probe(&path, false), Some(true));
        drop(udp);
        assert!(path.exists());
        assert_eq!(probe(&path, false), Some(false));
        let path = dir.0.join("t80");
        let listener = UnixListener::bind(&path).unwrap();
        assert_eq!(probe(&path, true), Some(true));
        assert_eq!(probe(&path, false), None); // Wrong socket type is inconclusive.
        drop(listener);
        assert_eq!(probe(&path, true), Some(false));
        let path = dir.0.join("t81");
        let bound = socket(libc::SOCK_STREAM);
        bind_to(bound.as_raw_fd(), &path_addr(&path).unwrap()).unwrap();
        assert_eq!(probe(&path, true), Some(false));
        assert_eq!(probe(&dir.0.join("missing"), true), Some(false));
        assert_eq!(probe(&dir.0.join("missing"), false), Some(false));
    }

    #[test]
    fn address_lengths_and_bytes() {
        let (addr, len) = path_addr(Path::new("/x/net/t5555")).unwrap();
        assert_eq!(addr.sun_family, libc::AF_UNIX as libc::sa_family_t);
        assert_eq!(len as usize, PATH_OFFSET + b"/x/net/t5555".len() + 1);
        assert_eq!(addr.sun_path[b"/x/net/t5555".len()], 0);
        let long = "x".repeat(107);
        let (addr, len) = path_addr(Path::new(&long)).unwrap();
        assert_eq!(len as usize, PATH_OFFSET + 108);
        assert_eq!(addr.sun_path[106], b'x' as libc::c_char);
        assert_eq!(addr.sun_path[107], 0);
        assert_eq!(path_addr(Path::new(&"x".repeat(108))).err(), Some(libc::ENAMETOOLONG));
        let nul = std::ffi::OsStr::from_bytes(b"x\0t1");
        assert_eq!(path_addr(Path::new(nul)).err(), Some(libc::EINVAL));
        let (addr, len) = abstract_addr(b"a\0b").unwrap();
        assert_eq!(len as usize, PATH_OFFSET + 4);
        assert_eq!(&addr.sun_path[..4], &[0, b'a' as libc::c_char, 0, b'b' as libc::c_char]);
        assert_eq!(abstract_addr(&[b'x'; 107]).unwrap().1 as usize, PATH_OFFSET + 108);
        assert_eq!(abstract_addr(&[b'x'; 108]).err(), Some(libc::ENAMETOOLONG));
        assert_eq!(abstract_addr(b"").unwrap().1 as usize, PATH_OFFSET + 1);
    }

    #[test]
    fn bind_and_read_abstract_path_and_peer_names() {
        let dir = TempDir::new();
        fs::create_dir_all(&dir.0).unwrap();
        let name = format!("appos-net.{}.{}.t40001", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let fd = socket(libc::SOCK_DGRAM);
        bind_to(fd.as_raw_fd(), &abstract_addr(name.as_bytes()).unwrap()).unwrap();
        let raw = unix_name(fd.as_raw_fd(), false).unwrap();
        assert_eq!(&raw[1..], name.as_bytes());
        assert_eq!(raw[0], 0);
        assert_eq!(port_of_name(&raw), Some((Proto::Tcp, 40001)));
        let path = dir.0.join("u53");
        let udp = socket(libc::SOCK_DGRAM);
        bind_to(udp.as_raw_fd(), &path_addr(&path).unwrap()).unwrap();
        let raw = unix_name(udp.as_raw_fd(), false).unwrap();
        let bytes = path.as_os_str().as_bytes();
        assert!(raw == bytes || raw == [bytes, &[0]].concat());
        assert_eq!(port_of_name(&raw), Some((Proto::Udp, 53)));
        assert_eq!(port_of_name(bytes), Some((Proto::Udp, 53)));
        let path = dir.0.join("t5555");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        assert_eq!(unix_name(client.as_raw_fd(), true).unwrap(), unix_name(listener.as_raw_fd(), false).unwrap());
        assert_eq!(unix_name(-1, false), Err(libc::EBADF));
        assert_eq!(unix_name(-1, true), Err(libc::EBADF));
        assert_eq!(bind_to(-1, &abstract_addr(b"badfd").unwrap()), Err(libc::EBADF));
    }

    #[test]
    fn connect_listener_reaches_only_a_listening_path() {
        let dir = TempDir::new();
        fs::create_dir_all(&dir.0).unwrap();
        let path = PortTable::new(dir.0.clone()).path(Proto::Tcp, 5555);
        assert_eq!(connect_listener(&dir.0, 5555).err(), Some(libc::ECONNREFUSED));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let fd = connect_listener(&dir.0, 5555).expect("connected");
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0, "handed out blocking");
        let (mut theirs, _) = listener.accept().unwrap();
        let mut ours = std::os::unix::net::UnixStream::from(fd);
        use std::io::{Read, Write};
        ours.write_all(b"hi").unwrap();
        let mut got = [0u8; 2];
        theirs.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hi");
        drop(listener);
        assert_eq!(connect_listener(&dir.0, 5555).err(), Some(libc::ECONNREFUSED));
        let _ = std::fs::remove_file(&path);
        let bound = socket(libc::SOCK_STREAM);
        bind_to(bound.as_raw_fd(), &path_addr(&path).unwrap()).unwrap();
        assert_eq!(connect_listener(&dir.0, 5555).err(), Some(libc::ECONNREFUSED));
        assert!(instance_dir().ends_with(format!("guest/tmpfs/{}/net", std::process::id())));
    }

    #[test]
    fn parses_only_canonical_port_names() {
        for (name, expected) in [
            (&b"/x/net/t5555"[..], (Proto::Tcp, 5555)),
            (&b"\0appos-net.123.t40001"[..], (Proto::Tcp, 40001)),
            (&b"/x/net/u53"[..], (Proto::Udp, 53)),
            (&b"t1"[..], (Proto::Tcp, 1)),
            (&b"u65535"[..], (Proto::Udp, 65535)),
        ] {
            assert_eq!(port_of_name(name), Some(expected));
            assert_eq!(port_of_name(&[name, &[0, 0]].concat()), Some(expected));
        }
        for name in [
            &b"t05"[..], &b"t0"[..], &b"t70000"[..], &b"x12"[..], &b"t12a"[..],
            &b""[..], &b"t"[..], &b"t+1"[..], &b"t-1"[..], &b"t12\0a"[..], &b"\0"[..],
        ] {
            assert_eq!(port_of_name(name), None, "{name:?}");
        }
    }
}
