//! selinuxfs and the process contexts (M2-07): what libselinux, init and servicemanager
//! need from a kernel with SELinux, under one consistent story. The guest sees an
//! SELinux that loads its policy, goes enforcing when told, and allows everything.
//!
//! - One selinuxfs per instance, like the kernel's one superblock. Every mount of it is
//!   a row on one host directory (`Storage::mount_pseudo`), with `ROW_F_SELINUXFS` so
//!   `statfs` says SELINUX_MAGIC, and the files with behaviour are nodes at the mount's
//!   path, shadowing placeholders of the same name that make the directory list right.
//!   `null` is a character device file there, 1:3, so it opens the host's /dev/null.
//! - `load` keeps the policy as written and `policy` reads it back; nothing parses it.
//!   The first load writes `class/` from the image's plat_sepolicy.cil, numbered as the
//!   CIL compiler numbers classes and permissions (`crate::sepolicy`): libselinux reads
//!   those before any `selinux_check_access`.
//! - `status` is one page of shared memory under the kernel's seqlock, mapped read-only.
//! - `access` allows everything; `create`, `relabel` and `member` give the kernel's
//!   answer for a policy with no transition rules, except that a process created from
//!   an `X_exec` file becomes `X`: `sepolicy::compute_context`.
//! - A thread's six contexts are in its `Cred` (`crate::cred::SecCtx`). Reading
//!   `/proc/<pid>/attr/<name>` is `ID_PROC`; writing goes through a node per open
//!   (`SEC_ATTR`), and an exec moves them like `selinux_bprm_creds_for_exec`.

use crate::channel::Call;
use crate::identity;
use crate::sepolicy::{self, ClassTable, Compute, Genfs, StatusPage};
use crate::shm::NodeAttrs;
use crate::vfs::{File, Mapping, MmapReq, Node, OpenFile, Vfs};
use appos_proto::*;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

/// `include/security.h` of the 6.1 kernel: POLICYDB_VERSION_COMP_FTRANS.
pub const POLICYDB_VERSION_MAX: u32 = 33;
pub const SELINUX_MAGIC: u32 = 0xf97c_ff8c;
/// `sel_write_load` refuses more.
const MAX_POLICY: usize = 64 << 20;
/// SIMPLE_TRANSACTION_LIMIT: a page less the size word.
const TRANSACTION_LIMIT: usize = 4096 - 8;
const PAGE: usize = 4096;
const MFD_CLOEXEC: libc::c_uint = 1;
/// A transient node's st_dev, as /proc's.
const PROC_DEV: u64 = 3;
pub const PLAT_CIL: &str = "/system/etc/selinux/plat_sepolicy.cil";

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// What a node of selinuxfs does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Load,
    Enforce,
    CheckReqProt,
    Status,
    Policy,
    PolicyVers,
    Text(&'static str),
    Txn(Txn),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Txn {
    Context,
    Access,
    Create,
    Relabel,
    Member,
    User,
}

/// `selinux_files[]` of `security/selinux/selinuxfs.c`, those a guest can tell apart.
const FILES: [(&str, u32, Kind); 15] = [
    ("load", 0o600, Kind::Load),
    ("enforce", 0o644, Kind::Enforce),
    ("context", 0o666, Kind::Txn(Txn::Context)),
    ("access", 0o666, Kind::Txn(Txn::Access)),
    ("create", 0o666, Kind::Txn(Txn::Create)),
    ("relabel", 0o666, Kind::Txn(Txn::Relabel)),
    ("user", 0o666, Kind::Txn(Txn::User)),
    ("policyvers", 0o444, Kind::PolicyVers),
    ("mls", 0o444, Kind::Text("1")),
    ("member", 0o666, Kind::Txn(Txn::Member)),
    ("checkreqprot", 0o644, Kind::CheckReqProt),
    ("reject_unknown", 0o444, Kind::Text("0")),
    ("deny_unknown", 0o444, Kind::Text("0")),
    ("status", 0o444, Kind::Status),
    ("policy", 0o444, Kind::Policy),
];
const DIRS: [&str; 6] = ["booleans", "class", "policy_capabilities", "initial_contexts", "avc", "ss"];

struct State {
    enforcing: bool,
    checkreqprot: bool,
    policy: Arc<Vec<u8>>,
    loads: u32,
    classes: Arc<ClassTable>,
    /// The image's `genfscon bpf` rules, read with the classes (M3-04).
    genfs_bpf: Arc<Genfs>,
    /// The host directory every mount shows, and its device, once mounted.
    dir: Option<PathBuf>,
    dev: Option<(u32, u32)>,
    /// Mount targets that have the nodes, and each one's `policy` node.
    targets: HashMap<String, u32>,
    classes_written: bool,
}

pub struct SeLinux {
    vfs: Arc<Vfs>,
    status_fd: OwnedFd,
    status_path: Option<PathBuf>,
    page: &'static [AtomicU32],
    st: Mutex<State>,
    /// The image's plat_sepolicy.cil, when a load wants the classes.
    cil: OnceLock<Box<dyn Fn() -> Option<Vec<u8>> + Send + Sync>>,
    next_ino: AtomicU64,
}

/// Where the status page lives. A file of the App's own: a read-only open of it is
/// what the guest maps, and a mapping of a read-only fd can never be made writable. A
/// memfd has no read-only open an App can make (/proc/self/fd/N is refused on the
/// devices), so it is only the fallback, and then the guest could write the page.
fn status_memory(path: Option<&Path>) -> io::Result<(OwnedFd, Option<PathBuf>, &'static [AtomicU32])> {
    let file = path.and_then(|path| {
        fs::create_dir_all(path.parent()?).ok()?;
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path).ok()?;
        Some((OwnedFd::from(file), path.to_owned()))
    });
    let (fd, path) = match file {
        Some((fd, path)) => (fd, Some(path)),
        None => {
            let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"selinux-status".as_ptr(), MFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            (unsafe { OwnedFd::from_raw_fd(fd as RawFd) }, None)
        }
    };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), PAGE as libc::off_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let map = unsafe {
        libc::mmap(std::ptr::null_mut(), PAGE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0)
    };
    if map == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // A page, zero-filled, never unmapped.
    let words = unsafe { std::slice::from_raw_parts(map as *const AtomicU32, PAGE / 4) };
    Ok((fd, path, words))
}

impl SeLinux {
    pub fn new(vfs: Arc<Vfs>, status_path: Option<&Path>) -> io::Result<Arc<SeLinux>> {
        let (status_fd, status_path, page) = status_memory(status_path)?;
        // The kernel boots permissive, deny_unknown off until a policy says.
        StatusPage::new(page).init(false, false);
        Ok(Arc::new(SeLinux {
            vfs,
            status_fd,
            status_path,
            page,
            st: Mutex::new(State {
                enforcing: false,
                checkreqprot: false,
                policy: Arc::new(Vec::new()),
                loads: 0,
                classes: Arc::new(ClassTable::default()),
                genfs_bpf: Arc::new(Genfs::default()),
                dir: None,
                dev: None,
                targets: HashMap::new(),
                classes_written: false,
            }),
            cil: OnceLock::new(),
            next_ino: AtomicU64::new(1),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().expect("selinux")
    }

    fn status(&self) -> StatusPage<'static> {
        StatusPage::new(self.page)
    }

    fn ino(&self) -> u64 {
        self.next_ino.fetch_add(1, Ordering::Relaxed)
    }

    /// Where the classes come from: `Storage` reads the image.
    pub fn set_cil_source(&self, source: Box<dyn Fn() -> Option<Vec<u8>> + Send + Sync>) {
        let _ = self.cil.set(source);
    }

    pub fn loaded(&self) -> bool {
        self.lock().loads > 0
    }

    pub fn enforcing(&self) -> bool {
        self.lock().enforcing
    }

    pub fn dev(&self) -> Option<(u32, u32)> {
        self.lock().dev
    }

    /// The domain an exec of a file labelled `label` enters on its own. None before a
    /// policy is loaded: the kernel has no types to transition between.
    pub fn exec_domain(&self, current: &str, label: &str) -> Option<Arc<str>> {
        if !self.loaded() {
            return None;
        }
        sepolicy::exec_domain(current, label).map(Arc::from)
    }

    /// A mount of selinuxfs at `target`: the host directory it shows, made on the first
    /// one under `root`, and the nodes at `target`, made once per target. `dev` is the
    /// device the first mount brings; later ones keep it.
    pub fn mount(self: &Arc<Self>, target: &str, root: &Path, dev: (u32, u32)) -> Result<(String, (u32, u32)), i32> {
        let mut st = self.lock();
        if st.dir.is_none() {
            let dir = root.join("selinuxfs");
            self.make_tree(&dir).map_err(|_| libc::EIO)?;
            st.dir = Some(dir);
            st.dev = Some(dev);
        }
        let dir = st.dir.clone().expect("made above");
        let dev = st.dev.expect("made with the directory");
        if !st.targets.contains_key(target) {
            let policy = self.register_nodes(&st, target, dev)?;
            st.targets.insert(target.to_owned(), policy);
        }
        Ok((dir.to_string_lossy().into_owned(), dev))
    }

    fn make_tree(&self, dir: &Path) -> io::Result<()> {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir)?;
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let meta = |p: &Path, m: [u32; 4]| crate::storage::meta_set(&text(p), m).map_err(io::Error::from_raw_os_error);
        meta(dir, [libc::S_IFDIR | 0o755, 0, 0, 0])?;
        for (name, mode, _) in FILES {
            let path = dir.join(name);
            fs::File::create(&path)?;
            meta(&path, [libc::S_IFREG | mode, 0, 0, 0])?;
        }
        let null = dir.join("null");
        fs::File::create(&null)?;
        meta(&null, [libc::S_IFCHR | 0o666, 0, 0, 0x103])?;
        for name in DIRS {
            let path = dir.join(name);
            fs::create_dir(&path)?;
            meta(&path, [libc::S_IFDIR | 0o555, 0, 0, 0])?;
        }
        Ok(())
    }

    fn register_nodes(self: &Arc<Self>, st: &State, target: &str, dev: (u32, u32)) -> Result<u32, i32> {
        let mut policy = 0;
        for (name, mode, kind) in FILES {
            let size = match kind {
                Kind::Policy => st.policy.len() as u64,
                Kind::Status => 20,
                _ => 0,
            };
            let attrs = NodeAttrs {
                path: format!("{}/{name}", target.trim_end_matches('/')),
                link: None,
                mode: libc::S_IFREG | mode,
                rdev: 0,
                uid: 0,
                gid: 0,
                flags: NODE_F_SYNC,
                dev: crate::blockabi::new_encode_dev(dev.0, dev.1),
                ino: self.ino(),
                size,
            };
            let node = SeNode { se: Arc::downgrade(self), kind };
            let id = self.vfs.register(&attrs, Arc::new(node)).map_err(|_| libc::ENOMEM)?;
            if kind == Kind::Policy {
                policy = id;
            }
        }
        Ok(policy)
    }

    /// The whole of one write to `load`.
    fn load(&self, policy: Vec<u8>) -> i64 {
        if policy.len() < 4 || u32::from_le_bytes(policy[..4].try_into().expect("4 bytes")) != SELINUX_MAGIC {
            return err(libc::EINVAL);
        }
        let len = policy.len();
        let mut st = self.lock();
        st.policy = Arc::new(policy);
        st.loads += 1;
        self.status().policy_loaded(false);
        if !st.classes_written {
            if let Some(source) = self.cil.get() {
                let cil = source().unwrap_or_default();
                let text = String::from_utf8_lossy(&cil);
                st.classes = Arc::new(ClassTable::from_cil(&[&text]));
                st.genfs_bpf = Arc::new(Genfs::from_cil(&text, "bpf"));
            }
            if let Some(dir) = st.dir.clone() {
                if let Err(error) = write_classes(&dir.join("class"), &st.classes) {
                    eprintln!("appos-kernel: selinuxfs classes: {error}");
                }
            }
            st.classes_written = true;
        }
        for &node in st.targets.values() {
            self.vfs.set_size(node, len as u64);
        }
        len as i64
    }

    fn set_enforcing(&self, on: bool) {
        let mut st = self.lock();
        if st.enforcing != on {
            st.enforcing = on;
            self.status().set_enforcing(on);
        }
    }

    fn transaction(&self, txn: Txn, data: &[u8]) -> Result<Vec<u8>, i32> {
        let text = |s: String| {
            let mut v = s.into_bytes();
            v.push(0);
            v
        };
        match txn {
            Txn::Context => sepolicy::context_answer(data),
            Txn::User => sepolicy::user_answer(data),
            Txn::Access => {
                sepolicy::parse_access(data)?;
                Ok(sepolicy::access_answer(self.lock().loads).into_bytes())
            }
            Txn::Create | Txn::Relabel | Txn::Member => {
                let req = sepolicy::parse_compute(data)?;
                let classes = self.lock().classes.clone();
                let class = classes.by_index(req.tclass).map_or("", |c| c.name.as_str());
                let kind = match txn {
                    Txn::Create => Compute::Create,
                    Txn::Relabel => Compute::Relabel,
                    _ => Compute::Member,
                };
                Ok(text(sepolicy::compute_context(kind, &req.scon, &req.tcon, class)))
            }
        }
    }

    /// A fd for a read-only mapping of the status page: the guest cannot make it
    /// writable later, as the kernel takes VM_MAYWRITE away.
    fn status_reader(&self) -> io::Result<OwnedFd> {
        match &self.status_path {
            Some(path) => fs::File::open(path).map(OwnedFd::from),
            None => self.status_fd.try_clone(),
        }
    }
}

/// `class/<name>/index` and `class/<name>/perms/<perm>`, as `sel_make_classes` lays
/// them out: libselinux's `discover_class` reads them.
fn write_classes(dir: &Path, classes: &ClassTable) -> io::Result<()> {
    // The owner and mode are the guest's view only; without them the files still read.
    let meta = |p: &Path, m: [u32; 4]| {
        let _ = crate::storage::meta_set(&p.to_string_lossy(), m);
    };
    for class in classes.classes() {
        let at = dir.join(&class.name);
        fs::create_dir_all(at.join("perms"))?;
        meta(&at, [libc::S_IFDIR | 0o555, 0, 0, 0]);
        meta(&at.join("perms"), [libc::S_IFDIR | 0o555, 0, 0, 0]);
        let mut files = vec![(at.join("index"), class.index.to_string())];
        files.extend(class.perms.iter().map(|(perm, value)| (at.join("perms").join(perm), value.to_string())));
        for (path, body) in files {
            fs::write(&path, body)?;
            meta(&path, [libc::S_IFREG | 0o444, 0, 0, 0]);
        }
    }
    Ok(())
}

struct SeNode {
    se: Weak<SeLinux>,
    kind: Kind,
}

impl Node for SeNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        let se = self.se.upgrade().ok_or(err(libc::ENODEV))?;
        // sel_open_policy also refuses a second opener with EBUSY. Not here: a close
        // reaches the service after the guest's next call may, and a reader that closed
        // and opened again would be refused for nothing.
        let snapshot = (self.kind == Kind::Policy).then(|| se.lock().policy.clone());
        Ok(Arc::new(SeFile { se, kind: self.kind, pending: Mutex::new(Vec::new()), answer: Mutex::new(None), snapshot }))
    }
}

struct SeFile {
    se: Arc<SeLinux>,
    kind: Kind,
    /// What this open file's current write has brought so far.
    pending: Mutex<Vec<u8>>,
    /// A transaction file's answer.
    answer: Mutex<Option<Vec<u8>>>,
    /// `policy`, as of open: `sel_open_policy` copies it.
    snapshot: Option<Arc<Vec<u8>>>,
}

fn read_at(body: &[u8], pos: u64, out: &mut [u8]) -> usize {
    let start = (pos as usize).min(body.len());
    let n = out.len().min(body.len() - start);
    out[..n].copy_from_slice(&body[start..start + n]);
    n
}

impl SeFile {
    fn limit(&self) -> usize {
        match self.kind {
            Kind::Load => MAX_POLICY,
            Kind::Txn(_) => TRANSACTION_LIMIT,
            _ => PAGE,
        }
    }
}

impl File for SeFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let body: Vec<u8> = match self.kind {
            Kind::Load => return Err(err(libc::EINVAL)),
            Kind::Enforce => u8::from(self.se.enforcing()).to_string().into_bytes(),
            Kind::CheckReqProt => u8::from(self.se.lock().checkreqprot).to_string().into_bytes(),
            Kind::Status => self.se.status().bytes().to_vec(),
            Kind::Text(text) => text.as_bytes().to_vec(),
            Kind::PolicyVers => POLICYDB_VERSION_MAX.to_string().into_bytes(),
            Kind::Policy => {
                let policy = self.snapshot.as_ref().expect("opened with one");
                return Ok(read_at(policy, pos, out));
            }
            Kind::Txn(_) => self.answer.lock().expect("answer").clone().unwrap_or_default(),
        };
        Ok(read_at(&body, pos, out))
    }

    fn write(&self, _of: &OpenFile, _call: &Call, pos: u64, data: &[u8]) -> Result<usize, i64> {
        if matches!(self.kind, Kind::Status | Kind::Policy | Kind::PolicyVers | Kind::Text(_)) {
            return Err(err(libc::EINVAL));
        }
        let mut pending = self.pending.lock().expect("pending");
        if pos == 0 {
            pending.clear();
        } else if pos as usize != pending.len() {
            return Err(err(libc::EINVAL));
        }
        if pending.len() + data.len() > self.limit() {
            pending.clear();
            return Err(err(if self.kind == Kind::Load { libc::EFBIG } else { libc::ENOMEM }));
        }
        pending.extend_from_slice(data);
        Ok(data.len())
    }

    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("pending"));
        if result < 0 {
            return result;
        }
        match self.kind {
            Kind::Load => self.se.load(data),
            Kind::Enforce => match sepolicy::parse_int(&data) {
                Ok(value) => {
                    self.se.set_enforcing(value != 0);
                    result
                }
                Err(errno) => err(errno),
            },
            Kind::CheckReqProt => match sepolicy::parse_int(&data) {
                Ok(value) => {
                    self.se.lock().checkreqprot = value != 0;
                    result
                }
                Err(errno) => err(errno),
            },
            Kind::Txn(txn) => {
                let mut answer = self.answer.lock().expect("answer");
                if answer.is_some() {
                    return err(libc::EBUSY);
                }
                match self.se.transaction(txn, &data) {
                    Ok(reply) => {
                        *answer = Some(reply);
                        result
                    }
                    Err(errno) => err(errno),
                }
            }
            _ => err(libc::EINVAL),
        }
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }

    fn size(&self) -> u64 {
        match (&self.snapshot, self.kind) {
            (Some(policy), _) => policy.len() as u64,
            (None, Kind::Status) => 20,
            _ => 0,
        }
    }

    fn mmap(&self, _of: &OpenFile, _call: &Call, req: &MmapReq) -> Result<Mapping, i64> {
        if self.kind != Kind::Status {
            return Err(err(libc::ENODEV));
        }
        // sel_mmap_handle_status.
        if req.off != 0 || req.len != PAGE as u64 {
            return Err(err(libc::EIO));
        }
        if req.prot & libc::PROT_WRITE != 0 {
            return Err(err(libc::EPERM));
        }
        let fd = self.se.status_reader().map_err(|_| err(libc::ENOMEM))?;
        Ok(Mapping { fd, off: 0, prot: req.prot, flags: req.flags, notify: false, dontfork: false })
    }

}

// -- /proc/<pid>/attr/<name> --------------------------------------------------------

/// One open of an attr file for writing: the node exists as long as the open does.
struct AttrFile {
    vfs: Weak<Vfs>,
    node: OnceLock<u32>,
    host: u32,
    /// 0 for the thread-group leader.
    tid: u32,
    which: i64,
    pending: Mutex<Vec<u8>>,
}

struct AttrNode(Arc<AttrFile>);

impl Node for AttrNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(self.0.clone())
    }
}

impl AttrFile {
    fn task(&self) -> u32 {
        if self.tid == 0 {
            self.host
        } else {
            self.tid
        }
    }

    /// `proc_pid_attr_write`: a task may only write its own attributes.
    fn is_caller(&self, call: &Call) -> bool {
        call.proc().host_pid == self.host && call.host_tid() == self.task()
    }
}

impl File for AttrFile {
    fn read(&self, _of: &OpenFile, call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let body = attr_text(call, self.host, self.tid, self.which).ok_or(err(libc::ESRCH))?;
        Ok(read_at(&body, pos, out))
    }

    fn write(&self, _of: &OpenFile, call: &Call, pos: u64, data: &[u8]) -> Result<usize, i64> {
        if !self.is_caller(call) {
            return Err(err(libc::EACCES));
        }
        let mut pending = self.pending.lock().expect("pending");
        if pos == 0 {
            pending.clear();
        } else if pos as usize != pending.len() {
            return Err(err(libc::EINVAL));
        }
        // proc_pid_attr_write takes a page at most.
        let room = PAGE.saturating_sub(pending.len());
        let n = data.len().min(room);
        pending.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn write_done(&self, _of: &OpenFile, call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("pending"));
        if result < 0 {
            return result;
        }
        if !self.is_caller(call) {
            return err(libc::EACCES);
        }
        let value = match sepolicy::procattr_value(&data) {
            Ok(value) => value.map(Arc::<str>::from),
            Err(errno) => return err(errno),
        };
        let mut next = (*identity::caller(call)).clone();
        match self.which {
            SEC_ATTR_CURRENT => match value {
                Some(value) => next.sec.current = value,
                None => return err(libc::EINVAL),
            },
            SEC_ATTR_EXEC => next.sec.exec = value,
            SEC_ATTR_FSCREATE => next.sec.fscreate = value,
            SEC_ATTR_KEYCREATE => next.sec.keycreate = value,
            SEC_ATTR_SOCKCREATE => next.sec.sockcreate = value,
            _ => return err(libc::EINVAL),
        }
        let snapshot_at = call.args[5] as u64;
        if snapshot_at == 0 {
            return err(libc::EINVAL);
        }
        match identity::set_caller(call, next, snapshot_at) {
            0 => result,
            errno => errno,
        }
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }

    fn on_last_close(&self) {
        if let (Some(vfs), Some(&node)) = (self.vfs.upgrade(), self.node.get()) {
            vfs.unregister(node);
        }
    }
}

/// What reading `/proc/<host>[/task/<tid>]/attr/<which>` gives: the context with its
/// NUL, as `selinux_getprocattr` counts it, or nothing for one unset.
pub fn attr_text(call: &Call, host: u32, tid: u32, which: i64) -> Option<Vec<u8>> {
    let cred = call.inst().identity.proc_cred(host, tid)?;
    Some(cred.sec.get(which).map_or_else(Vec::new, |value| {
        let mut body = value.as_bytes().to_vec();
        body.push(0);
        body
    }))
}

/// SEC_ATTR: a node to open `/proc/<host>[/task/<tid>]/attr/<which>` for writing.
fn attr_open(call: &Call) -> i64 {
    let [host, tid, which, ..] = call.args;
    if !(SEC_ATTR_CURRENT..=SEC_ATTR_SOCKCREATE).contains(&which) {
        return err(libc::EINVAL);
    }
    let (host, tid) = (host as u32, tid as u32);
    if call.inst().identity.proc_cred(host, tid).is_none() {
        return err(libc::ESRCH);
    }
    let vfs = &call.inst().vfs;
    let se = &call.inst().selinux;
    let file = Arc::new(AttrFile {
        vfs: Arc::downgrade(vfs),
        node: OnceLock::new(),
        host,
        tid,
        which,
        pending: Mutex::new(Vec::new()),
    });
    let ino = se.ino();
    let attrs = NodeAttrs {
        path: format!("procattr:{ino}"),
        link: None,
        mode: libc::S_IFREG | 0o666,
        rdev: 0,
        uid: 0,
        gid: 0,
        flags: NODE_F_SYNC,
        dev: PROC_DEV,
        ino,
        size: 0,
    };
    match vfs.register(&attrs, Arc::new(AttrNode(file.clone()))) {
        Ok(node) => {
            let _ = file.node.set(node);
            call.reply_args([i64::from(node), 0, 0]);
            0
        }
        Err(_) => err(libc::ENFILE),
    }
}

/// SEC_GENFS (M3-04): the label genfscon gives an inode of a bpf mount at `path` from the
/// mount's root, for one that has none of its own: the label with its NUL, ERANGE, or
/// ENODATA before a policy is loaded or with no rule.
fn genfs_label(call: &Call) -> i64 {
    let [fs, addr, len, buf, size, ..] = call.args;
    if fs != appos_proto::GENFS_BPF || !(1..=PAGE as i64).contains(&len) {
        return err(libc::EINVAL);
    }
    let mut raw = vec![0u8; len as usize];
    if let Err(errno) = call.read_mem(addr as u64, &mut raw) {
        return errno;
    }
    let Ok(path) = std::str::from_utf8(&raw) else { return err(libc::EINVAL) };
    let rules = call.inst().selinux.lock().genfs_bpf.clone();
    let Some(label) = rules.label(path) else { return err(libc::ENODATA) };
    let mut value = label.as_bytes().to_vec();
    value.push(0);
    if size == 0 {
        return value.len() as i64;
    }
    if (value.len() as i64) > size {
        return err(libc::ERANGE);
    }
    match call.write_mem(buf as u64, &value) {
        Ok(()) => value.len() as i64,
        Err(e) => e,
    }
}

/// SEC_EXEC: the label of what the coming exec runs.
fn exec_label(call: &Call) -> i64 {
    take_exec_label(call, call.args[0], call.args[1])
}

pub fn take_exec_label(call: &Call, addr: i64, len: i64) -> i64 {
    if !(0..=PAGE as i64).contains(&len) {
        return err(libc::EINVAL);
    }
    let mut raw = vec![0u8; len as usize];
    if let Err(errno) = call.read_mem(addr as u64, &mut raw) {
        return errno;
    }
    while raw.last() == Some(&0) {
        raw.pop();
    }
    let label = String::from_utf8(raw).ok().filter(|l| !l.is_empty());
    call.proc().set_exec_label(label);
    0
}

pub fn syscall(call: &Call) -> i64 {
    match call.nr {
        NR_SEC_ATTR => attr_open(call),
        NR_SEC_EXEC => exec_label(call),
        appos_proto::NR_SEC_GENFS => genfs_label(call),
        _ => err(libc::ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_table_matches_the_kernel_values() {
        let text = |name: &str| FILES.iter().find(|f| f.0 == name).map(|f| f.2);
        assert_eq!(text("policyvers"), Some(Kind::PolicyVers));
        assert_eq!(POLICYDB_VERSION_MAX, 33);
        assert_eq!(text("mls"), Some(Kind::Text("1")));
        assert_eq!(text("deny_unknown"), Some(Kind::Text("0")));
        let modes: HashMap<&str, u32> = FILES.iter().map(|f| (f.0, f.1)).collect();
        assert_eq!((modes["load"], modes["enforce"], modes["status"], modes["access"]), (0o600, 0o644, 0o444, 0o666));
    }

    #[test]
    fn read_at_reads_from_the_offset() {
        let mut out = [0u8; 4];
        assert_eq!(read_at(b"abcdef", 0, &mut out), 4);
        assert_eq!(&out, b"abcd");
        assert_eq!(read_at(b"abcdef", 4, &mut out), 2);
        assert_eq!(&out[..2], b"ef");
        assert_eq!(read_at(b"abcdef", 9, &mut out), 0);
    }

    #[test]
    fn write_classes_lays_out_index_and_perms() {
        let dir = std::env::temp_dir().join(format!("appos-classes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let table = ClassTable::from_cil(&["(common file (read write)) (class file (open)) (classcommon file file) (class process (fork)) (classorder (process file))"]);
        write_classes(&dir, &table).unwrap();
        let read = |p: &str| fs::read_to_string(dir.join(p)).unwrap_or_default();
        assert_eq!(read("process/index"), "1");
        assert_eq!(read("file/index"), "2");
        assert_eq!(read("file/perms/read"), "1");
        assert_eq!(read("file/perms/open"), "3");
        let _ = fs::remove_dir_all(&dir);
    }
}
