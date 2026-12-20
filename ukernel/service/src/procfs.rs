//! `/proc/<pid>/status` and `stat` as the guest should read them. The host's own text is
//! the base, so memory, state and everything else we do not model stay true, and only
//! what names a pid or a credential is rewritten. `loader/shim/proto.h`, ID_PROC.

use crate::channel::Call;
use crate::cred::Cred;
use appos_proto::{
    PROC_ATTR, PROC_CGROUP, PROC_CGROUPS, PROC_FILESYSTEMS, PROC_MAPS, PROC_MOUNTINFO, PROC_MOUNTS, PROC_STATUS,
    SEC_ATTR_SOCKCREATE,
};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Seek, SeekFrom, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use crate::mntns::NsId;
use crate::shm::NodeAttrs;
use crate::storage::Storage;
use crate::vfs::{File, Node, OpenFile, Vfs};
use appos_proto::{NODE_F_POLL_IDLE, NODE_F_POLL_PRI, NODE_F_SYNC};

const MFD_CLOEXEC: libc::c_uint = 1;
const MFD_ALLOW_SEALING: libc::c_uint = 2;
const F_ADD_SEALS: libc::c_int = 1033;
/// SEAL, SHRINK, GROW, WRITE: the file reads and nothing else.
const SEALS: libc::c_int = 1 | 2 | 4 | 8;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// What `/proc/<pid>/stat` says of a host process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostIds {
    pub tgid: u32,
    pub ppid: u32,
    pub pgrp: u32,
    pub session: u32,
}

/// The fields after the command, which may itself hold spaces and parentheses.
fn after_comm(stat: &str) -> Option<(&str, &str, &str)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    Some((&stat[..open], &stat[open..=close], stat.get(close + 1..)?))
}

pub fn parse_ids(status: &str, stat: &str) -> Option<HostIds> {
    let (_, _, rest) = after_comm(stat)?;
    let mut fields = rest.split_whitespace().skip(1);
    let ppid = fields.next()?.parse().ok()?;
    let pgrp = fields.next()?.parse().ok()?;
    let session = fields.next()?.parse().ok()?;
    let tgid = status.lines().find_map(|l| l.strip_prefix("Tgid:"))?.trim().parse().ok()?;
    Some(HostIds { tgid, ppid, pgrp, session })
}

/// What `/proc` lists, which for this uid is the App, this service and the guests.
pub fn host_pids() -> Vec<u32> {
    let Ok(dir) = fs::read_dir("/proc") else { return Vec::new() };
    dir.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect()
}

pub fn host_ids(host: u32) -> Option<HostIds> {
    let status = fs::read_to_string(format!("/proc/{host}/status")).ok()?;
    let stat = fs::read_to_string(format!("/proc/{host}/stat")).ok()?;
    parse_ids(&status, &stat)
}

/// What a guest's view adds to the host's text.
pub struct View<'a> {
    pub cred: &'a Cred,
    /// Host pid to guest pid.
    pub map: &'a dyn Fn(i64) -> i64,
    pub is_init: bool,
    /// The caller's own guest mask, for its own status: the host's SigBlk is then the
    /// shim handler's mask, not the guest's (`ID_PROC` args[3], args[4]).
    pub blocked: Option<u64>,
}

impl View<'_> {
    fn parent(&self, host: i64) -> i64 {
        if self.is_init {
            0
        } else {
            (self.map)(host)
        }
    }
}

fn mapped_line(out: &mut String, key: &str, value: &str, map: impl Fn(i64) -> i64) {
    let _ = write!(out, "{key}:");
    for field in value.split_whitespace() {
        let _ = match field.parse::<i64>() {
            Ok(id) => write!(out, "\t{}", map(id)),
            Err(_) => write!(out, "\t{field}"),
        };
    }
    out.push('\n');
}

/// Each `NS*` line holds one value per pid namespace; a guest has one.
fn ns_line(out: &mut String, key: &str, value: &str, map: impl Fn(i64) -> i64) {
    let first = value.split_whitespace().next().unwrap_or("0");
    let id = first.parse::<i64>().map_or(0, &map);
    let _ = writeln!(out, "{key}:\t{id}");
}

pub fn status_text(host: &str, view: &View) -> String {
    let cred = view.cred;
    let cap = |out: &mut String, key: &str, value: u64| {
        let _ = writeln!(out, "{key}:\t{value:016x}");
    };
    let mut out = String::with_capacity(host.len() + 128);
    let mut filters_done = false;
    let mut seccomp_done = false;
    for line in host.lines() {
        let Some((key, value)) = line.split_once(':') else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        match key {
            "Tgid" | "Pid" | "TracerPid" => mapped_line(&mut out, key, value, view.map),
            "PPid" => mapped_line(&mut out, key, value, |id| view.parent(id)),
            "NStgid" | "NSpid" | "NSpgid" | "NSsid" => ns_line(&mut out, key, value, view.map),
            "SigBlk" if view.blocked.is_some() => cap(&mut out, key, view.blocked.unwrap_or(0)),
            "Uid" => {
                let _ = writeln!(
                    out,
                    "Uid:\t{}\t{}\t{}\t{}",
                    cred.uid, cred.euid, cred.suid, cred.fsuid
                );
            }
            "Gid" => {
                let _ = writeln!(
                    out,
                    "Gid:\t{}\t{}\t{}\t{}",
                    cred.gid, cred.egid, cred.sgid, cred.fsgid
                );
            }
            "Groups" => {
                out.push_str("Groups:\t");
                for group in &cred.groups {
                    let _ = write!(out, "{group} ");
                }
                out.push('\n');
            }
            "CapInh" => cap(&mut out, key, cred.cap_inh),
            "CapPrm" => cap(&mut out, key, cred.cap_prm),
            "CapEff" => cap(&mut out, key, cred.cap_eff),
            "CapBnd" => cap(&mut out, key, cred.cap_bnd),
            "CapAmb" => cap(&mut out, key, cred.cap_amb),
            "NoNewPrivs" => {
                let _ = writeln!(out, "NoNewPrivs:\t{}", cred.no_new_privs as u32);
            }
            "Seccomp" => {
                let _ = writeln!(out, "Seccomp:\t{}", cred.seccomp_mode);
                seccomp_done = true;
            }
            "Seccomp_filters" => {
                let _ = writeln!(out, "Seccomp_filters:\t{}", cred.seccomp_filters);
                filters_done = true;
            }
            // 4.19 has no such line, and the guest's kernel reports 6.1.
            _ if seccomp_done && !filters_done => {
                let _ = writeln!(out, "Seccomp_filters:\t{}", cred.seccomp_filters);
                filters_done = true;
                out.push_str(line);
                out.push('\n');
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if seccomp_done && !filters_done {
        let _ = writeln!(out, "Seccomp_filters:\t{}", cred.seccomp_filters);
    }
    out
}

pub fn stat_text(host: &str, view: &View) -> Option<String> {
    let (pid, comm, rest) = after_comm(host)?;
    let pid = pid.trim().parse::<i64>().ok()?;
    let mut out = format!("{} {}", (view.map)(pid), comm);
    for (i, field) in rest.split_whitespace().enumerate() {
        out.push(' ');
        let value = field.parse::<i64>();
        let _ = match (i, value) {
            // state, ppid, pgrp, session, tty_nr, tpgid
            (1, Ok(id)) => write!(out, "{}", view.parent(id)),
            (2 | 3, Ok(id)) => write!(out, "{}", (view.map)(id)),
            (5, Ok(id)) if id > 0 => write!(out, "{}", (view.map)(id)),
            _ => write!(out, "{field}"),
        };
    }
    out.push('\n');
    Some(out)
}

/// The namespace a mount table shows: /proc/mounts names no pid, and the shim sends 0,
/// which is the caller.
fn mounts_ns(call: &Call, pid: u32) -> Result<NsId, i64> {
    match pid {
        0 => Ok(call.proc().ns()),
        pid => call.inst().identity.ns_of(pid).ok_or(err(libc::ENOENT)),
    }
}

fn render(call: &Call, pid: u32, tid: u32, kind: i64) -> Result<Vec<u8>, i64> {
    if kind == PROC_MOUNTS || kind == PROC_MOUNTINFO {
        let ns = mounts_ns(call, pid)?;
        return Ok(call.inst().storage.mounts_text(ns, kind == PROC_MOUNTINFO).into_bytes());
    }
    if kind == PROC_FILESYSTEMS {
        let host = fs::read_to_string("/proc/filesystems").unwrap_or_default();
        return Ok(filesystems_text(&host).into_bytes());
    }
    // M3-08: the guest's cgroups, never the host's.
    if kind == PROC_CGROUPS {
        return Ok(call.inst().storage.cgroups.cgroups_text().into_bytes());
    }
    if kind == PROC_CGROUP {
        let inst = call.inst();
        return inst.storage.cgroups.proc_text(inst, pid, tid).map(String::into_bytes).ok_or(err(libc::ENOENT));
    }
    if (PROC_ATTR..=PROC_ATTR + SEC_ATTR_SOCKCREATE).contains(&kind) {
        return crate::selinuxfs::attr_text(call, pid, tid, kind - PROC_ATTR).ok_or(err(libc::ENOENT));
    }
    if kind == PROC_MAPS {
        let host = fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|_| err(libc::ENOENT))?;
        let ns = call.inst().identity.ns_of(pid).unwrap_or_else(|| call.proc().ns());
        let mut view = call.inst().storage.guest_of_host_many(ns);
        return Ok(maps_text(&host, |path| view(path)).into_bytes());
    }
    let identity = &call.inst().identity;
    let cred = identity.proc_cred(pid, tid).ok_or(err(libc::ENOENT))?;
    let map = |host: i64| identity.h2g(host);
    let blocked = (kind == PROC_STATUS && call.args[3] == 1).then_some(call.args[4] as u64);
    let view = View { cred: &cred, map: &map, is_init: pid == identity.init_host(), blocked };
    let leaf = if kind == PROC_STATUS { "status" } else { "stat" };
    let path = match tid {
        0 => format!("/proc/{pid}/{leaf}"),
        tid => format!("/proc/{pid}/task/{tid}/{leaf}"),
    };
    let host = fs::read_to_string(path).map_err(|_| err(libc::ENOENT))?;
    let text = match kind {
        PROC_STATUS => status_text(&host, &view),
        _ => stat_text(&host, &view).ok_or(err(libc::EIO))?,
    };
    Ok(text.into_bytes())
}

/// M6-01 (CR M4-04-2): `/proc/config.gz`, the image kernel's own IKCONFIG, from the store
/// (`apexstore::kernel_config`). libvintf reads it for the kernel compatibility check
/// at boot; the host's is absent or denied to an App (EACCES) and would describe the
/// host's kernel. A store without it (none, or format 1) registers nothing: the path then
/// falls to the host as before. Read-only, as the kernel's: mode 0444, opened for writing
/// EACCES, and `st_size` the length (the kernel sets the proc entry's size so).
pub fn register_config(vfs: &Arc<Vfs>, store: Option<(&std::path::Path, &str)>) {
    let owned = crate::storecheck::current_store();
    let Some((dir, header)) = store.or_else(|| {
        owned
            .as_deref()
            .map(|vs| (vs.dir.as_path(), vs.header.as_str()))
    }) else {
        return;
    };
    let Some(bytes) = crate::apexstore::kernel_config(dir, header) else { return };
    let bytes: Arc<[u8]> = bytes.into();
    let attrs = NodeAttrs {
        path: crate::apexstore::CONFIG_PATH.into(),
        link: None,
        mode: libc::S_IFREG | 0o444,
        rdev: 0,
        uid: 0,
        gid: 0,
        flags: NODE_F_SYNC,
        dev: 3,
        ino: CONFIG_INO,
        size: bytes.len() as u64,
    };
    let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
        if flags & libc::O_ACCMODE as u32 != 0 {
            return Err(err(libc::EACCES));
        }
        Ok(Arc::new(Config(bytes.clone())))
    };
    if vfs.register(&attrs, Arc::new(open)).is_err() {
        eprintln!("appos-kernel: no node for /proc/config.gz");
    }
}
/// Beside sysctl's 0x20a00 and psi's 0x20c00.
const CONFIG_INO: u64 = 0x20b00;
struct Config(Arc<[u8]>);
impl File for Config {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        Ok(crate::bootconfig::copy_text(&self.0, pos, out))
    }
    fn write(&self, _: &OpenFile, _: &Call, _: u64, _: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EACCES))
    }
}

/// `/proc/filesystems`: the host's, which may be unreadable to an App, and it must name
/// selinuxfs, libselinux's way to a mount that is not at /sys/fs/selinux.
pub fn filesystems_text(host: &str) -> String {
    let mut text = host.to_owned();
    let listed = host.lines().any(|l| l.split_whitespace().last() == Some("selinuxfs"));
    if !listed {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("nodev\tselinuxfs\n");
    }
    text
}

/// `/proc/<pid>/maps` with host paths taken out. The shared region is the guest's to not
/// know about, and a receive area is what the kernel would call the device.
pub fn maps_text(host: &str, mut view: impl FnMut(&str) -> Option<String>) -> String {
    const PATH_COLUMN: usize = 5;
    let mut out = String::with_capacity(host.len());
    for line in host.lines() {
        let mut at = 0;
        for _ in 0..PATH_COLUMN {
            at += line[at..].find(' ').map_or(line.len() - at, |n| n + 1);
            at += line[at..].len() - line[at..].trim_start().len();
        }
        let (head, path) = line.split_at(at);
        if path.starts_with("/memfd:appos-shm") {
            continue;
        }
        out.push_str(head);
        if path.starts_with("/memfd:binder-area") {
            out.push_str("/dev/binderfs/binder");
        } else if let Some(name) = path.strip_prefix("/memfd:ashmem:") {
            out.push_str("/dev/ashmem/");
            out.push_str(name);
        } else if path == "/memfd:ashmem (deleted)" {
            out.push_str("/dev/ashmem (deleted)");
        } else if path.starts_with("/memfd:goldfish_address_space") {
            out.push_str("/dev/goldfish_address_space");
        } else if path.starts_with('/') {
            let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
            out.push_str(view(clean).as_deref().unwrap_or(path));
        } else {
            out.push_str(path);
        }
        out.push('\n');
    }
    out
}

fn sealed(text: &[u8]) -> io::Result<OwnedFd> {
    let name = c"appos-proc";
    let flags = MFD_CLOEXEC | MFD_ALLOW_SEALING;
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let mut file = fs::File::from(fd);
    file.write_all(text)?;
    file.seek(SeekFrom::Start(0))?;
    let fd = OwnedFd::from(file);
    if unsafe { libc::fcntl(fd.as_raw_fd(), F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// `NR_ID_PROC`. The text is fixed at open, where the kernel's changes on each read
/// from offset 0: nothing we know of holds one of these open to read it twice.
/// The mount tables are a node instead: `mounts_poll` makes them pollable, and init's
/// MountHandler adds one to its epoll set and dies if it cannot. RESULT args[0] is the
/// node to open, no fd.
pub fn open(call: &Call) -> i64 {
    let [pid, tid, kind, ..] = call.args;
    if kind == PROC_MOUNTS || kind == PROC_MOUNTINFO {
        return match mounts_ns(call, pid as u32) {
            Ok(ns) => mounts_node(call, ns, kind == PROC_MOUNTINFO),
            Err(errno) => errno,
        };
    }
    let text = match render(call, pid as u32, tid as u32, kind) {
        Ok(text) => text,
        Err(errno) => return errno,
    };
    match sealed(&text) {
        Ok(fd) => {
            call.reply_fd(fd, [0; 3]);
            0
        }
        Err(_) => err(libc::ENOMEM),
    }
}

static MOUNTS_INO: AtomicU64 = AtomicU64::new(0x30000);

/// One open of a mount table: the node lives as long as the open (M3-15). Its
/// namespace is fixed at open, as `proc_mounts`' is. A read from offset 0 renders the
/// table again, as `seq_file` walks the namespace again after a rewind; a read past it
/// continues that text. Each event of the namespace after the open is a byte on the
/// placeholder, which the shim reports as EPOLLPRI|EPOLLERR (`NODE_F_POLL_PRI`).
struct MountsFile {
    vfs: Weak<Vfs>,
    storage: Weak<Storage>,
    node: OnceLock<u32>,
    ns: NsId,
    info: bool,
    text: Mutex<Vec<u8>>,
}

struct MountsNode(Arc<MountsFile>);

impl Node for MountsNode {
    fn open(&self, flags: u32) -> Result<Arc<dyn File>, i64> {
        if flags & libc::O_ACCMODE as u32 != libc::O_RDONLY as u32 {
            return Err(err(libc::EACCES));
        }
        Ok(self.0.clone())
    }
}

impl File for MountsFile {
    fn attached(&self, of: Weak<OpenFile>) {
        if let Some(storage) = self.storage.upgrade() {
            storage.watch_mounts(self.ns, of);
        }
    }

    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let mut text = self.text.lock().expect("mounts text");
        if pos == 0 {
            if let Some(storage) = self.storage.upgrade() {
                *text = storage.mounts_text(self.ns, self.info).into_bytes();
            }
        }
        Ok(crate::bootconfig::copy_text(&text, pos, out))
    }

    fn on_last_close(&self) {
        if let (Some(vfs), Some(&node)) = (self.vfs.upgrade(), self.node.get()) {
            vfs.unregister(node);
        }
    }
}

fn mounts_node(call: &Call, ns: NsId, info: bool) -> i64 {
    let inst = call.inst();
    let vfs = &inst.vfs;
    let file = Arc::new(MountsFile {
        vfs: Arc::downgrade(vfs),
        storage: Arc::downgrade(&inst.storage),
        node: OnceLock::new(),
        ns,
        info,
        text: Mutex::new(Vec::new()),
    });
    let ino = MOUNTS_INO.fetch_add(1, Ordering::Relaxed);
    let attrs = NodeAttrs {
        path: format!("mounts:{ino}"),
        link: None,
        mode: libc::S_IFREG | 0o444,
        rdev: 0,
        uid: 0,
        gid: 0,
        flags: NODE_F_SYNC | NODE_F_POLL_IDLE | NODE_F_POLL_PRI,
        dev: 3,
        ino,
        size: 0,
    };
    match vfs.register(&attrs, Arc::new(MountsNode(file.clone()))) {
        Ok(node) => {
            let _ = file.node.set(node);
            call.reply_args([i64::from(node), 0, 0]);
            0
        }
        Err(_) => err(libc::ENFILE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cred;

    const STATUS_419: &str = "Name:\tinit\nState:\tS (sleeping)\nTgid:\t500\nNgid:\t0\nPid:\t500\n\
        PPid:\t400\nTracerPid:\t0\nUid:\t10123\t10123\t10123\t10123\n\
        Gid:\t10123\t10123\t10123\t10123\nFDSize:\t64\nGroups:\t3003 9997 \nNStgid:\t500\n\
        NSpid:\t500\nNSpgid:\t500\nNSsid:\t500\nVmRSS:\t100 kB\nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n\
        CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n\
        Speculation_Store_Bypass:\tthread vulnerable\n";

    fn map(host: i64) -> i64 {
        if host == 500 {
            1
        } else {
            host
        }
    }

    fn lookup<'a>(text: &'a str, key: &str) -> &'a str {
        let prefix = format!("{key}:\t");
        text.lines().find_map(|l| l.strip_prefix(prefix.as_str())).unwrap_or_else(|| panic!("{key}"))
    }

    #[test]
    fn filesystems_always_name_selinuxfs() {
        assert_eq!(filesystems_text(""), "nodev\tselinuxfs\n");
        assert_eq!(filesystems_text("nodev\tsysfs\n\text4"), "nodev\tsysfs\n\text4\nnodev\tselinuxfs\n");
        let host = "nodev\tsysfs\nnodev\tselinuxfs\n\text4\n";
        assert_eq!(filesystems_text(host), host);
    }

    #[test]
    fn status_shows_the_guest() {
        let mut cred = Cred::init();
        cred.setresuid(1000, 1001, 1002).unwrap();
        cred.groups = vec![3, 1004];
        cred.seccomp_mode = 2;
        cred.seccomp_filters = 3;
        let view = View { cred: &cred, map: &map, is_init: true, blocked: None };
        let text = status_text(STATUS_419, &view);
        assert_eq!(lookup(&text, "Tgid"), "1");
        assert_eq!(lookup(&text, "Pid"), "1");
        assert_eq!(lookup(&text, "PPid"), "0");
        assert_eq!(lookup(&text, "Uid"), "1000\t1001\t1002\t1001");
        assert_eq!(lookup(&text, "Gid"), "0\t0\t0\t0");
        assert_eq!(lookup(&text, "Groups"), "3 1004 ");
        assert_eq!(lookup(&text, "NSpid"), "1");
        assert_eq!(lookup(&text, "CapBnd"), format!("{:016x}", cred::CAP_FULL));
        assert_eq!(lookup(&text, "NoNewPrivs"), "0");
        assert_eq!(lookup(&text, "Seccomp"), "2");
        assert_eq!(lookup(&text, "Seccomp_filters"), "3");
        assert_eq!(lookup(&text, "VmRSS"), "100 kB");
        assert_eq!(lookup(&text, "Name"), "init");
        // The filters line comes right after Seccomp, where 6.1 has it.
        let at = |key: &str| text.find(key).unwrap();
        assert!(at("Seccomp_filters") < at("Speculation_Store_Bypass"));
    }

    #[test]
    fn own_status_shows_the_guest_mask() {
        let cred = Cred::init();
        let host = "SigPnd:\t0000000000000000\nSigBlk:\tffffffffbffbfa27\nSigIgn:\t0000000000000004\n";
        let view = View { cred: &cred, map: &map, is_init: false, blocked: Some(0x200) };
        let text = status_text(host, &view);
        assert_eq!(lookup(&text, "SigBlk"), "0000000000000200");
        assert_eq!(lookup(&text, "SigIgn"), "0000000000000004");
        let view = View { cred: &cred, map: &map, is_init: false, blocked: None };
        assert_eq!(lookup(&status_text(host, &view), "SigBlk"), "ffffffffbffbfa27");
    }

    #[test]
    fn child_of_init_sees_parent_one() {
        let cred = Cred::init();
        let view = View { cred: &cred, map: &map, is_init: false, blocked: None };
        let text = status_text("Pid:\t600\nPPid:\t500\n", &view);
        assert_eq!(lookup(&text, "Pid"), "600");
        assert_eq!(lookup(&text, "PPid"), "1");
    }

    #[test]
    fn stat_rewrites_only_ids() {
        let cred = Cred::init();
        let view = View { cred: &cred, map: &map, is_init: false, blocked: None };
        let host = "600 (a) (b) c) S 500 500 500 34816 500 4194304 1 2\n";
        assert_eq!(
            stat_text(host, &view).unwrap(),
            "600 (a) (b) c) S 1 1 1 34816 1 4194304 1 2\n"
        );
        let view = View { cred: &cred, map: &map, is_init: true, blocked: None };
        let host = "500 (init) S 400 500 500 0 -1 4194304\n";
        assert_eq!(stat_text(host, &view).unwrap(), "1 (init) S 0 1 1 0 -1 4194304\n");
    }

    #[test]
    fn maps_show_guest_paths() {
        let host = "5a00000000-5a00001000 r-xp 00000000 fe:2c 12 /data/x/libapposloader.so\n\
            7f0000000000-7f0000300000 r--s 00000000 00:01 9 /memfd:appos-shm (deleted)\n\
            7f0000300000-7f0000400000 r--s 00000000 00:01 10 /memfd:binder-area (deleted)\n\
            7f0000400000-7f0000500000 r-xp 00000000 fe:2c 13 /data/x/guest/store/blobs/ab/abcd\n\
            7f0000500000-7f0000501000 rw-p 00000000 00:00 0 \n\
            7ffc00000000-7ffc00001000 rw-p 00000000 00:00 0 [stack]\n\
            7f0000600000-7f0000601000 rw-s 00000000 00:01 14 /memfd:ashmem:test (deleted)\n\
            7f0000601000-7f0000602000 rw-s 00000000 00:01 15 /memfd:ashmem (deleted)\n";
        let text = maps_text(host, |path| path.ends_with("abcd").then(|| "/system/lib64/libc.so".to_owned()));
        assert!(!text.contains("appos-shm"));
        assert!(text.contains("r--s 00000000 00:01 10 /dev/binderfs/binder\n"));
        assert!(text.contains("r-xp 00000000 fe:2c 13 /system/lib64/libc.so\n"));
        assert!(text.contains("/data/x/libapposloader.so\n"));
        assert!(text.contains("[stack]\n"));
        assert!(text.contains("rw-s 00000000 00:01 14 /dev/ashmem/test (deleted)\n"));
        assert!(text.contains("rw-s 00000000 00:01 15 /dev/ashmem (deleted)\n"));
        assert_eq!(text.lines().count(), 7);
    }

    #[test]
    fn host_ids_come_from_both_files() {
        let ids = parse_ids("Tgid:\t7\n", "9 (x y) R 3 4 5 0 -1\n").unwrap();
        assert_eq!(ids, HostIds { tgid: 7, ppid: 3, pgrp: 4, session: 5 });
        assert_eq!(parse_ids("", "9 (x) R 3 4 5"), None);
    }
}
