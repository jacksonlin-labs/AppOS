//! bpf(2) for the guest (M3-01). `crate::bpf` holds the objects and their rules; this
//! file reaches them from a call: the attr in guest memory, the fds named in it, the pins
//! in a bpf mount. `loader/shim/proto.h`, bpf, has the wire.
//!
//! A guest fd of an object is a placeholder of a node standing for that object, one node
//! per live object, opened as any node is (`VFD_OPEN`). The object lives while a guest
//! fd, a pin or an attachment holds it: the node goes with the last close of an object
//! nothing else holds. A pin is a file of the bpf mount whose `BPF_XATTR` names the
//! object, so rename, chmod, chown and unlink of it are the ROW_HOST tree's; a pinned
//! object stays for the instance's life, unlink or not.

use crate::bpf::{self, Attr, FdMode, Kind, Obj};
use crate::channel::Call;
use crate::identity;
use crate::shm::NodeAttrs;
use crate::vfs::{File, Node, OpenFile, Vfs};
use appos_proto::{BPF_OPEN, BPF_XATTR, META_XATTR};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex, Weak};

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

const PAGE: u64 = 4096;
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_BPF: u32 = 39;
/// `struct appos_meta`: mode, uid, gid, rdev, flags.
const META_SIZE: usize = 20;
/// anon_inodefs, whose one inode every bpf fd shares.
const ANON_DEV: u64 = crate::blockabi::new_encode_dev(0, 13);
const ANON_INO: u64 = 1;
const PROG_TYPE_SOCKET_FILTER: u32 = 1;
const PROG_TYPE_CGROUP_SKB: u32 = 8;
const BPF_F_QUERY_EFFECTIVE: u32 = 1;

struct Entry {
    obj: Obj,
    node: u32,
    /// Open files of the node.
    opens: usize,
    /// Handed out by a call, not opened yet.
    pending: usize,
    pinned: bool,
}

pub struct Bpf {
    vfs: Arc<Vfs>,
    me: Weak<Bpf>,
    table: Mutex<bpf::Table>,
    live: Mutex<HashMap<(Kind, u32), Entry>>,
}

fn key_of(obj: &Obj) -> (Kind, u32) {
    match obj {
        Obj::Map(m) => (Kind::Map, m.id),
        Obj::Prog(p) => (Kind::Prog, p.id),
        Obj::Btf(b) => (Kind::Btf, b.id),
    }
}

fn kind_text(kind: Kind) -> &'static str {
    match kind {
        Kind::Map => "map",
        Kind::Prog => "prog",
        Kind::Btf => "btf",
    }
}

/// num_possible_cpus as the guest reads it: the host's `/sys/devices/system/cpu/possible`.
fn possible_cpus() -> usize {
    let text = std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_default();
    let mut top = 0usize;
    for part in text.trim().split(',') {
        let last = part.rsplit('-').next().unwrap_or("");
        if let Ok(n) = last.parse::<usize>() {
            top = top.max(n + 1);
        }
    }
    top.max(1)
}

fn boottime_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn mode_flags(mode: FdMode) -> i64 {
    let access = match mode {
        FdMode::ReadWrite => libc::O_RDWR,
        FdMode::ReadOnly => libc::O_RDONLY,
        FdMode::WriteOnly => libc::O_WRONLY,
    };
    i64::from(access | libc::O_CLOEXEC)
}

fn mode_of_flags(flags: u32) -> FdMode {
    match flags as i32 & libc::O_ACCMODE {
        libc::O_RDONLY => FdMode::ReadOnly,
        libc::O_WRONLY => FdMode::WriteOnly,
        _ => FdMode::ReadWrite,
    }
}

fn errno_i64(e: i32) -> i64 {
    err(e)
}

impl Bpf {
    pub fn new(vfs: Arc<Vfs>) -> Arc<Bpf> {
        Arc::new_cyclic(|me| Bpf {
            vfs,
            me: me.clone(),
            table: Mutex::new(bpf::Table::new(possible_cpus())),
            live: Mutex::new(HashMap::new()),
        })
    }

    /// The node of `obj`, made the first time, with one more open to come.
    fn hand_out(&self, call: &Call, obj: Obj, mode: FdMode) -> i64 {
        let key = key_of(&obj);
        let mut live = self.live.lock().expect("bpf live");
        let node = match live.get_mut(&key) {
            Some(entry) => {
                entry.pending += 1;
                entry.node
            }
            None => {
                let attrs = NodeAttrs {
                    path: format!("bpf:{}:{}", kind_text(key.0), key.1),
                    link: Some(format!("anon_inode:{}", obj.kind_name())),
                    mode: 0o600,
                    rdev: 0,
                    uid: 0,
                    gid: 0,
                    flags: 0,
                    dev: ANON_DEV,
                    ino: ANON_INO,
                    size: 0,
                };
                let node = match self.vfs.register(&attrs, Arc::new(ObjNode { owner: self.me.clone(), key })) {
                    Ok(node) => node,
                    Err(_) => return err(libc::ENFILE),
                };
                live.insert(key, Entry { obj, node, opens: 0, pending: 1, pinned: false });
                node
            }
        };
        call.reply_args([i64::from(node), mode_flags(mode), 0]);
        BPF_OPEN
    }

    fn opened(&self, key: (Kind, u32), mode: FdMode) -> Result<Arc<dyn File>, i64> {
        let mut live = self.live.lock().expect("bpf live");
        let entry = live.get_mut(&key).ok_or(err(libc::ENXIO))?;
        entry.pending = entry.pending.saturating_sub(1);
        entry.opens += 1;
        Ok(Arc::new(BpfFd { owner: self.me.clone(), key, obj: entry.obj.clone(), mode }))
    }

    fn closed(&self, key: (Kind, u32)) {
        let gone = {
            let mut live = self.live.lock().expect("bpf live");
            let Some(entry) = live.get_mut(&key) else { return };
            entry.opens = entry.opens.saturating_sub(1);
            if entry.opens == 0 && entry.pending == 0 && !entry.pinned {
                live.remove(&key).map(|e| e.node)
            } else {
                None
            }
        };
        if let Some(node) = gone {
            self.vfs.unregister(node);
        }
    }

    /// The object behind guest fd `fd`, as `__bpf_map_get` and friends find it: no fd is
    /// EBADF, a file that is no bpf object EINVAL.
    fn object(&self, call: &Call, fd: u32) -> Result<(Obj, FdMode), i64> {
        let file = call.guest_file(fd as i32)?;
        let st = fstat(&file).map_err(errno_i64)?;
        let of = self.vfs.file_by_key(st.st_dev as u64, st.st_ino as u64).ok_or(err(libc::EINVAL))?;
        object_of(&of).ok_or(err(libc::EINVAL))
    }

    fn map(&self, call: &Call, fd: u32) -> Result<(Arc<bpf::Map>, FdMode), i64> {
        match self.object(call, fd)? {
            (Obj::Map(m), mode) => Ok((m, mode)),
            _ => Err(err(libc::EINVAL)),
        }
    }

    fn prog(&self, call: &Call, fd: u32) -> Result<Arc<bpf::Prog>, i64> {
        match self.object(call, fd)? {
            (Obj::Prog(p), _) => Ok(p),
            _ => Err(err(libc::EINVAL)),
        }
    }

    /// A cgroup directory fd, as `cgroup_get_from_fd` takes it: its inode is the key.
    fn target(&self, call: &Call, fd: u32) -> Result<(u64, u64), i64> {
        let file = call.guest_file(fd as i32)?;
        let st = fstat(&file).map_err(errno_i64)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(err(libc::EBADF));
        }
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    fn call(&self, call: &Call) -> i64 {
        let [cmd, addr, size, path, len, meta] = call.args;
        let (cmd, addr, size) = (cmd as u32, addr as u64, size as u32 as u64);
        if size > PAGE {
            return err(libc::E2BIG);
        }
        let mut raw = vec![0u8; size as usize];
        if let Err(e) = call.read_mem(addr, &mut raw) {
            return e;
        }
        let attr = match Attr::new(&raw, size as usize) {
            Ok(attr) => attr,
            Err(e) => return err(e),
        };
        if let Err(e) = attr.check(cmd) {
            return err(e);
        }
        let r = match cmd {
            bpf::BPF_MAP_CREATE => self.map_create(call, &attr),
            bpf::BPF_MAP_LOOKUP_ELEM
            | bpf::BPF_MAP_UPDATE_ELEM
            | bpf::BPF_MAP_DELETE_ELEM
            | bpf::BPF_MAP_GET_NEXT_KEY
            | bpf::BPF_MAP_LOOKUP_AND_DELETE_ELEM => self.elem(call, cmd, &attr),
            bpf::BPF_MAP_FREEZE => self.freeze(call, &attr),
            bpf::BPF_PROG_LOAD => self.prog_load(call, &attr),
            bpf::BPF_BTF_LOAD => self.btf_load(call, &attr),
            bpf::BPF_OBJ_PIN => self.pin(call, &attr, path as u64, len, meta as u64),
            bpf::BPF_OBJ_GET => self.get(call, &attr, path as u64, len),
            bpf::BPF_PROG_ATTACH => self.attach(call, &attr),
            bpf::BPF_PROG_DETACH => self.detach(call, &attr),
            bpf::BPF_PROG_QUERY => self.query(call, addr, &attr),
            bpf::BPF_OBJ_GET_INFO_BY_FD => self.info(call, addr, &attr),
            bpf::BPF_PROG_GET_NEXT_ID | bpf::BPF_MAP_GET_NEXT_ID | bpf::BPF_BTF_GET_NEXT_ID | bpf::BPF_LINK_GET_NEXT_ID => {
                self.next_id(call, cmd, addr, &attr)
            }
            bpf::BPF_PROG_GET_FD_BY_ID | bpf::BPF_MAP_GET_FD_BY_ID | bpf::BPF_BTF_GET_FD_BY_ID | bpf::BPF_LINK_GET_FD_BY_ID => {
                self.fd_by_id(call, cmd, &attr)
            }
            // Known to 6.1 and not modelled: nothing runs here, so nothing to test-run,
            // trace, link or iterate.
            _ => Err(err(libc::EOPNOTSUPP)),
        };
        r.unwrap_or_else(|e| e)
    }

    fn map_create(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::MapCreate::decode(attr);
        let mode = bpf::fd_mode(req.map_flags & (bpf::BPF_F_RDONLY | bpf::BPF_F_WRONLY)).map_err(errno_i64)?;
        if matches!(req.map_type, bpf::BPF_MAP_TYPE_ARRAY_OF_MAPS | bpf::BPF_MAP_TYPE_HASH_OF_MAPS) {
            self.map(call, req.inner_map_fd)?;
        }
        let mut btf_id = 0;
        if req.btf_key_type_id != 0 || req.btf_value_type_id != 0 || req.btf_vmlinux_value_type_id != 0 {
            match self.object(call, req.btf_fd)? {
                (Obj::Btf(b), _) => btf_id = b.id,
                _ => return Err(err(libc::EINVAL)),
            }
        }
        let map = self.table.lock().expect("bpf table").create_map_with(&req, btf_id).map_err(errno_i64)?;
        Ok(self.hand_out(call, Obj::Map(map), mode))
    }

    fn elem(&self, call: &Call, cmd: u32, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::Elem::decode(attr);
        let (map, mode) = self.map(call, req.map_fd)?;
        let write = !matches!(cmd, bpf::BPF_MAP_LOOKUP_ELEM | bpf::BPF_MAP_GET_NEXT_KEY);
        let read = !matches!(cmd, bpf::BPF_MAP_UPDATE_ELEM | bpf::BPF_MAP_DELETE_ELEM);
        if write {
            map.check_access(mode, true).map_err(errno_i64)?;
        }
        if read {
            map.check_access(mode, false).map_err(errno_i64)?;
        }
        let key_len = map.def.key_size as usize;
        let key = |addr: u64| -> Result<Vec<u8>, i64> {
            let mut key = vec![0u8; key_len];
            call.read_mem(addr, &mut key)?;
            Ok(key)
        };
        match cmd {
            bpf::BPF_MAP_LOOKUP_ELEM | bpf::BPF_MAP_LOOKUP_AND_DELETE_ELEM => {
                let k = key(req.key)?;
                let value = if cmd == bpf::BPF_MAP_LOOKUP_ELEM {
                    map.lookup(&k, req.flags)
                } else {
                    map.lookup_and_delete(&k, req.flags)
                }
                .map_err(errno_i64)?;
                call.write_mem(req.value, &value)?;
            }
            bpf::BPF_MAP_UPDATE_ELEM => {
                let k = key(req.key)?;
                let mut value = vec![0u8; map.value_len()];
                call.read_mem(req.value, &mut value)?;
                map.update(&k, &value, req.flags).map_err(errno_i64)?;
            }
            bpf::BPF_MAP_DELETE_ELEM => {
                let k = key(req.key)?;
                map.delete(&k).map_err(errno_i64)?;
            }
            _ => {
                let k = if req.key == 0 { None } else { Some(key(req.key)?) };
                let next = map.next_key(k.as_deref()).map_err(errno_i64)?;
                call.write_mem(req.value, &next)?;
            }
        }
        Ok(0)
    }

    fn freeze(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let (map, mode) = self.map(call, attr.u32_at(0))?;
        if matches!(mode, FdMode::ReadOnly) {
            return Err(err(libc::EPERM));
        }
        map.freeze().map_err(errno_i64)?;
        Ok(0)
    }

    fn prog_load(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::ProgLoad::decode(attr);
        let cred = identity::caller(call);
        let privileged = cred.capable(CAP_BPF) || cred.capable(CAP_SYS_ADMIN);
        if !privileged && !matches!(req.prog_type, PROG_TYPE_SOCKET_FILTER | PROG_TYPE_CGROUP_SKB) {
            return Err(err(libc::EPERM));
        }
        // strncpy_from_user into char license[128].
        let mut license = vec![0u8; 128];
        let got = call.read_mem_short(req.license, &mut license);
        if got == 0 && req.license != 0 {
            return Err(err(libc::EFAULT));
        }
        license.truncate(got);
        if let Some(nul) = license.iter().position(|&b| b == 0) {
            license.truncate(nul);
        }
        let mut insns = Vec::new();
        if req.insn_cnt > 0 && req.insn_cnt <= 1_000_000 {
            insns = vec![0u8; req.insn_cnt as usize * 8];
            call.read_mem(req.insns, &mut insns)?;
        }
        let prog = self
            .table
            .lock()
            .expect("bpf table")
            .load_prog(&req, &license, &insns, cred.uid, boottime_ns())
            .map_err(errno_i64)?;
        // The verifier said nothing: an empty log.
        if req.log_level != 0 && req.log_buf != 0 && req.log_size != 0 {
            let _ = call.write_mem(req.log_buf, &[0]);
        }
        Ok(self.hand_out(call, Obj::Prog(prog), FdMode::ReadWrite))
    }

    fn btf_load(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::BtfLoad::decode(attr);
        let cred = identity::caller(call);
        if !(cred.capable(CAP_BPF) || cred.capable(CAP_SYS_ADMIN)) {
            return Err(err(libc::EPERM));
        }
        let btf = self.table.lock().expect("bpf table").load_btf(req.btf_size).map_err(errno_i64)?;
        if req.log_level != 0 && req.log_buf != 0 && req.log_size != 0 {
            let _ = call.write_mem(req.log_buf, &[0]);
        }
        Ok(self.hand_out(call, Obj::Btf(btf), FdMode::ReadWrite))
    }

    /// The walked host path the shim sent, or its walk's error.
    fn host_path(call: &Call, path: u64, len: i64) -> Result<String, i64> {
        if len < 0 {
            return Err(len);
        }
        if path == 0 || len == 0 || len as u64 > PAGE {
            return Err(err(libc::EINVAL));
        }
        let mut text = vec![0u8; len as usize];
        call.read_mem(path, &mut text)?;
        String::from_utf8(text).map_err(|_| err(libc::EINVAL))
    }

    fn pin(&self, call: &Call, attr: &Attr, path: u64, len: i64, meta: u64) -> Result<i64, i64> {
        let req = bpf::ObjPath::decode(attr);
        if req.file_flags != 0 {
            return Err(err(libc::EINVAL));
        }
        // bpf_fd_probe_obj: a map, a program or a link; BTF cannot be pinned.
        let obj = match self.object(call, req.bpf_fd)? {
            (Obj::Btf(_), _) => return Err(err(libc::EINVAL)),
            (obj, _) => obj,
        };
        let host = Self::host_path(call, path, len)?;
        let mut m = [0u8; META_SIZE];
        call.read_mem(meta, &mut m)?;
        let key = key_of(&obj);
        let c = CString::new(host).map_err(|_| err(libc::EINVAL))?;
        let fd = unsafe {
            libc::open(c.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600 as libc::c_uint)
        };
        if fd < 0 {
            return Err(err(last_errno()));
        }
        let file = unsafe { OwnedFd::from_raw_fd(fd) };
        let tag = format!("{}:{}", kind_text(key.0), key.1);
        let ok = xset(&file, META_XATTR, &m) && xset(&file, BPF_XATTR, tag.as_bytes());
        drop(file);
        if !ok {
            let e = last_errno();
            unsafe { libc::unlink(c.as_ptr()) };
            return Err(err(e));
        }
        if let Some(entry) = self.live.lock().expect("bpf live").get_mut(&key) {
            entry.pinned = true;
        }
        self.table.lock().expect("bpf table").pin(&obj);
        Ok(0)
    }

    fn get(&self, call: &Call, attr: &Attr, path: u64, len: i64) -> Result<i64, i64> {
        let req = bpf::ObjPath::decode(attr);
        if req.bpf_fd != 0 {
            return Err(err(libc::EINVAL));
        }
        let mode = bpf::fd_mode(req.file_flags).map_err(errno_i64)?;
        let host = Self::host_path(call, path, len)?;
        // bpf_inode_type: a file of the mount that is no pin is EACCES.
        let tag = xget(&host, BPF_XATTR).ok_or(err(libc::EACCES))?;
        let tag = String::from_utf8(tag).map_err(|_| err(libc::EACCES))?;
        let (kind, id) = tag.split_once(':').ok_or(err(libc::EACCES))?;
        let kind = match kind {
            "map" => Kind::Map,
            "prog" => Kind::Prog,
            _ => return Err(err(libc::EACCES)),
        };
        let id: u32 = id.parse().map_err(|_| err(libc::EACCES))?;
        let obj = self.live.lock().expect("bpf live").get(&(kind, id)).map(|e| e.obj.clone());
        let obj = obj.or_else(|| self.table.lock().expect("bpf table").get(kind, id)).ok_or(err(libc::ENOENT))?;
        // A program's fd is O_RDWR whatever was asked (bpf_prog_new_fd).
        let mode = if kind == Kind::Prog { FdMode::ReadWrite } else { mode };
        Ok(self.hand_out(call, obj, mode))
    }

    fn attach(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::Attach::decode(attr);
        let prog = self.prog(call, req.attach_bpf_fd)?;
        let target = self.target(call, req.target_fd)?;
        let replace = if req.attach_flags & bpf::BPF_F_REPLACE != 0 {
            Some(self.prog(call, req.replace_bpf_fd)?)
        } else {
            None
        };
        self.table
            .lock()
            .expect("bpf table")
            .attach(target, req.attach_type, &prog, req.attach_flags, replace.as_ref())
            .map_err(errno_i64)?;
        Ok(0)
    }

    fn detach(&self, call: &Call, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::Attach::decode(attr);
        let target = self.target(call, req.target_fd)?;
        let prog = if req.attach_bpf_fd != 0 { self.prog(call, req.attach_bpf_fd).ok() } else { None };
        self.table.lock().expect("bpf table").detach(target, req.attach_type, prog.as_ref()).map_err(errno_i64)?;
        Ok(0)
    }

    fn query(&self, call: &Call, addr: u64, attr: &Attr) -> Result<i64, i64> {
        if !identity::capable(call, CAP_NET_ADMIN) {
            return Err(err(libc::EPERM));
        }
        let req = bpf::Query::decode(attr);
        if req.query_flags & !BPF_F_QUERY_EFFECTIVE != 0 {
            return Err(err(libc::EINVAL));
        }
        let target = self.target(call, req.target_fd)?;
        let (flags, ids) = self.table.lock().expect("bpf table").query(target, req.attach_type);
        call.write_mem(addr + bpf::QUERY_ATTACH_FLAGS_OFF as u64, &flags.to_le_bytes())?;
        call.write_mem(addr + bpf::QUERY_PROG_CNT_OFF as u64, &(ids.len() as u32).to_le_bytes())?;
        if req.prog_ids == 0 || req.prog_cnt == 0 || ids.is_empty() {
            return Ok(0);
        }
        let n = ids.len().min(req.prog_cnt as usize);
        let bytes: Vec<u8> = ids[..n].iter().flat_map(|id| id.to_le_bytes()).collect();
        call.write_mem(req.prog_ids, &bytes)?;
        Ok(if n < ids.len() { err(libc::ENOSPC) } else { 0 })
    }

    fn info(&self, call: &Call, addr: u64, attr: &Attr) -> Result<i64, i64> {
        let req = bpf::InfoByFd::decode(attr);
        let (obj, _) = self.object(call, req.bpf_fd)?;
        if u64::from(req.info_len) > PAGE {
            return Err(err(libc::E2BIG));
        }
        let mut user = vec![0u8; req.info_len as usize];
        call.read_mem(req.info, &mut user)?;
        let out = bpf::info_out(&obj.info(), &user).map_err(errno_i64)?;
        call.write_mem(req.info, &out)?;
        call.write_mem(addr + 4, &(out.len() as u32).to_le_bytes())?;
        Ok(0)
    }

    fn id_kind(cmd: u32) -> Option<Kind> {
        match cmd {
            bpf::BPF_PROG_GET_NEXT_ID | bpf::BPF_PROG_GET_FD_BY_ID => Some(Kind::Prog),
            bpf::BPF_MAP_GET_NEXT_ID | bpf::BPF_MAP_GET_FD_BY_ID => Some(Kind::Map),
            bpf::BPF_BTF_GET_NEXT_ID | bpf::BPF_BTF_GET_FD_BY_ID => Some(Kind::Btf),
            _ => None,
        }
    }

    fn next_id(&self, call: &Call, cmd: u32, addr: u64, attr: &Attr) -> Result<i64, i64> {
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return Err(err(libc::EPERM));
        }
        let req = bpf::IdReq::decode(attr);
        let kind = Self::id_kind(cmd).ok_or(err(libc::ENOENT))?;
        let next = self.table.lock().expect("bpf table").next_id(kind, req.id).map_err(errno_i64)?;
        call.write_mem(addr + bpf::ID_NEXT_OFF as u64, &next.to_le_bytes())?;
        Ok(0)
    }

    fn fd_by_id(&self, call: &Call, cmd: u32, attr: &Attr) -> Result<i64, i64> {
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return Err(err(libc::EPERM));
        }
        let req = bpf::IdReq::decode(attr);
        let kind = Self::id_kind(cmd).ok_or(err(libc::ENOENT))?;
        let mode = if kind == Kind::Map { bpf::fd_mode(req.open_flags).map_err(errno_i64)? } else { FdMode::ReadWrite };
        let obj = self.table.lock().expect("bpf table").get(kind, req.id).ok_or(err(libc::ENOENT))?;
        Ok(self.hand_out(call, obj, mode))
    }
}

fn object_of(of: &OpenFile) -> Option<(Obj, FdMode)> {
    let fd = of.file().as_any()?.downcast_ref::<BpfFd>()?;
    Some((fd.obj.clone(), fd.mode))
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn fstat(file: &OwnedFd) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } < 0 {
        return Err(last_errno());
    }
    Ok(st)
}

fn xset(file: &OwnedFd, name: &str, value: &[u8]) -> bool {
    let Ok(name) = CString::new(name) else { return false };
    unsafe { libc::fsetxattr(file.as_raw_fd(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) == 0 }
}

fn xget(path: &str, name: &str) -> Option<Vec<u8>> {
    let (path, name) = (CString::new(path).ok()?, CString::new(name).ok()?);
    let mut buf = vec![0u8; 64];
    let n = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

/// What a guest open of an object's node becomes.
struct ObjNode {
    owner: Weak<Bpf>,
    key: (Kind, u32),
}

impl Node for ObjNode {
    fn open(&self, flags: u32) -> Result<Arc<dyn File>, i64> {
        let owner = self.owner.upgrade().ok_or(err(libc::ENXIO))?;
        owner.opened(self.key, mode_of_flags(flags))
    }

    fn mode_checked(&self) -> bool {
        false
    }
}

/// One guest open of an object: an fd of it, with the access it was made with.
struct BpfFd {
    owner: Weak<Bpf>,
    key: (Kind, u32),
    obj: Obj,
    mode: FdMode,
}

impl File for BpfFd {
    fn on_last_close(&self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.closed(self.key);
        }
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

pub fn syscall(call: &Call) -> i64 {
    call.inst().bpf.call(call)
}
