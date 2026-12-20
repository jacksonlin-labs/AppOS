//! Guest-memory, fd and virtual-node adapters for the module table.
use crate::{
    bootconfig::copy_text,
    channel::Call,
    identity,
    modules::Table,
    shm::NodeAttrs,
    vfs::{File, OpenFile, Vfs},
};
use appos_proto::{NODE_F_SYNC, NR_MOD_DELETE};
use std::{
    collections::HashMap,
    os::unix::fs::FileExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

#[derive(Default)]
struct State {
    table: Table,
    nodes: HashMap<String, Vec<u32>>,
    next_ino: u64,
}
#[derive(Default)]
pub struct Modules {
    active: AtomicBool,
    state: Mutex<State>,
}
#[derive(Clone, Copy)]
enum Attr {
    Proc,
    Dir,
    Initstate,
    Refcnt,
    Taint,
    Coresize,
    Initsize,
}
struct ModuleFile {
    modules: Arc<Modules>,
    name: String,
    attr: Attr,
}
impl File for ModuleFile {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let st = self.modules.state.lock().expect("modules");
        let text = match self.attr {
            Attr::Proc => st.table.text(),
            Attr::Dir => return Err(-i64::from(libc::EISDIR)),
            attr => {
                let m = st.table.get(&self.name).ok_or(-i64::from(libc::ENOENT))?;
                match attr {
                    Attr::Initstate => "live\n".into(),
                    Attr::Refcnt => format!("{}\n", m.refcount),
                    Attr::Taint => "E\n".into(),
                    Attr::Coresize => format!("{}\n", m.size),
                    Attr::Initsize => "0\n".into(),
                    _ => unreachable!(),
                }
            }
        };
        Ok(copy_text(text.as_bytes(), pos, out))
    }
    fn write(&self, _: &OpenFile, _: &Call, _: u64, _: &[u8]) -> Result<usize, i64> {
        Err(-i64::from(libc::EACCES))
    }
    fn getdents(&self, _: &OpenFile, _: &Call, _: &mut u64, _: u64, _: u64) -> i64 {
        if matches!(self.attr, Attr::Dir) {
            0
        } else {
            -i64::from(libc::ENOTDIR)
        }
    }
}
impl Modules {
    fn node(
        self: &Arc<Self>,
        vfs: &Arc<Vfs>,
        path: String,
        name: &str,
        attr: Attr,
        ino: u64,
    ) -> Result<u32, i64> {
        let mode = if matches!(attr, Attr::Dir) {
            libc::S_IFDIR | 0o555
        } else {
            libc::S_IFREG | 0o444
        };
        let attrs = NodeAttrs {
            path,
            link: None,
            mode,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 20,
            ino,
            size: 0,
        };
        let file = Arc::new(ModuleFile {
            modules: self.clone(),
            name: name.into(),
            attr,
        });
        let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
            if flags & libc::O_ACCMODE as u32 != 0 {
                return Err(-i64::from(libc::EACCES));
            }
            Ok(file.clone())
        };
        vfs.register(&attrs, Arc::new(open))
            .map_err(|_| -i64::from(libc::ENFILE))
    }
    pub fn register(self: &Arc<Self>, vfs: &Arc<Vfs>) {
        self.node(vfs, "/proc/modules".into(), "", Attr::Proc, 0x20810)
            .expect("proc modules");
        self.active.store(true, Ordering::Release);
    }
    fn load(
        self: &Arc<Self>,
        vfs: &Arc<Vfs>,
        image: &[u8],
        params: Vec<u8>,
        flags: u32,
    ) -> Result<(), i64> {
        let mut st = self.state.lock().expect("modules");
        let name = st
            .table
            .load(image, params, flags)
            .map_err(|e| -i64::from(e))?;
        let mut nodes = Vec::new();
        for (suffix, attr) in [
            ("", Attr::Dir),
            ("/initstate", Attr::Initstate),
            ("/refcnt", Attr::Refcnt),
            ("/taint", Attr::Taint),
            ("/coresize", Attr::Coresize),
            ("/initsize", Attr::Initsize),
            ("/holders", Attr::Dir),
            ("/parameters", Attr::Dir),
        ] {
            st.next_ino += 1;
            match self.node(
                vfs,
                format!("/sys/module/{name}{suffix}"),
                &name,
                attr,
                0x20820 + st.next_ino,
            ) {
                Ok(id) => nodes.push(id),
                Err(e) => {
                    for id in nodes {
                        vfs.unregister(id);
                    }
                    st.table.delete(&name, 0).expect("rollback module load");
                    return Err(e);
                }
            }
        }
        st.nodes.insert(name, nodes);
        Ok(())
    }
    /// first_stage's LoadKernelModules: a module of the ramdisk, no caller.
    pub fn load_boot(self: &Arc<Self>, vfs: &Arc<Vfs>, image: &[u8]) -> Result<(), i64> {
        self.load(vfs, image, Vec::new(), 0)
    }
    fn delete(&self, vfs: &Arc<Vfs>, name: &str, flags: u32) -> Result<(), i64> {
        let mut st = self.state.lock().expect("modules");
        st.table.delete(name, flags).map_err(|e| -i64::from(e))?;
        for id in st.nodes.remove(&name.replace('-', "_")).unwrap_or_default() {
            vfs.unregister(id);
        }
        Ok(())
    }
}
fn guest_string(call: &Call, mut addr: u64) -> Result<Vec<u8>, i64> {
    let mut out = Vec::new();
    while out.len() < 4096 {
        let mut buf = [0; 4096];
        let len = ((4096 - addr % 4096) as usize).min(4096 - out.len());
        let n = call.read_mem_short(addr, &mut buf[..len]);
        if let Some(end) = buf[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..end]);
            return Ok(out);
        }
        if n == 0 {
            return Err(-i64::from(libc::EFAULT));
        }
        out.extend_from_slice(&buf[..n]);
        addr = addr.checked_add(n as u64).ok_or(-i64::from(libc::EFAULT))?;
    }
    Err(-i64::from(libc::ENAMETOOLONG))
}
fn image_buffer(len: u64) -> Result<Vec<u8>, i64> {
    if len > i32::MAX as u64 {
        return Err(-i64::from(libc::EFBIG));
    }
    let mut b = Vec::new();
    b.try_reserve_exact(len as usize)
        .map_err(|_| -i64::from(libc::ENOMEM))?;
    b.resize(len as usize, 0);
    Ok(b)
}
pub fn syscall(call: &Call) -> i64 {
    let modules = &call.inst().modules;
    if !modules.active.load(Ordering::Acquire) {
        return 0;
    }
    if !identity::capable(call, 16) {
        return -i64::from(libc::EPERM);
    }
    let run = || -> Result<(), i64> {
        if call.nr == NR_MOD_DELETE {
            let raw = guest_string(call, call.args[0] as u64)?;
            let name = std::str::from_utf8(&raw).map_err(|_| -i64::from(libc::ENOENT))?;
            modules.delete(&call.inst().vfs, name, call.args[1] as u32)
        } else {
            let flags = call.args[4] as u32;
            if flags & !3 != 0 {
                return Err(-i64::from(libc::EINVAL));
            }
            let image = match call.args[0] {
                0 => {
                    let fd = call.take_fd().ok_or(-i64::from(libc::EBADF))?;
                    let f = std::fs::File::from(fd);
                    let meta = f.metadata().map_err(os_error)?;
                    if !meta.is_file() {
                        return Err(-i64::from(libc::ENOEXEC));
                    }
                    let mut b = image_buffer(meta.len())?;
                    f.read_exact_at(&mut b, 0).map_err(os_error)?;
                    b
                }
                1 => {
                    let mut b = image_buffer(call.args[2] as u64)?;
                    call.read_mem(call.args[1] as u64, &mut b)?;
                    b
                }
                _ => return Err(-i64::from(libc::EINVAL)),
            };
            let params = guest_string(call, call.args[3] as u64)?;
            modules.load(&call.inst().vfs, &image, params, flags)
        }
    };
    run().map_or_else(|e| e, |()| 0)
}
fn os_error(e: std::io::Error) -> i64 {
    -i64::from(e.raw_os_error().unwrap_or(libc::EIO))
}
