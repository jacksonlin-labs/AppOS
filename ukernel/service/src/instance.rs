//! The instance: generations, the process table, and the thread that accepts
//! registrations. Protocol in `loader/shim/proto.h`.

use crate::binderfs;
use crate::channel;
use crate::cred::ExecFile;
use crate::identity::{self, Identity};
use crate::net::Sock;
use crate::storage::Storage;
#[cfg(feature = "debug-switches")]
use crate::testdev;
use crate::vfs::Vfs;
#[cfg(feature = "debug-switches")]
use appos_proto::REG_VFORK;
use appos_proto::{
    Msg, ACK_KNOWN, ACK_NO_IMAGE, KIND_ACK_PROCESS, KIND_REG_PROCESS, KIND_REG_THREAD,
    KIND_REG_WATCH, MSG_SIZE, REG_BOOT, REG_IMAGE, REG_WANT_SHM,
};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Proc {
    pub gen: u32,
    #[cfg(feature = "debug-switches")]
    pub parent: u32,
    #[cfg(feature = "debug-switches")]
    pub vfork: bool,
    pub host_pid: u32,
    #[cfg(feature = "debug-switches")]
    pub cancels: AtomicU64,
    pub channels: AtomicU64,
    #[cfg(feature = "debug-switches")]
    pub channels_ever: AtomicU64,
    /// Cred id of the main thread, what `/proc/<pid>` and other processes see.
    cred: AtomicU64,
    /// Threads with a channel: credentials are per thread, and only these can differ.
    threads: Mutex<HashMap<u32, u64>>,
    /// What the next exec runs under, when another thread is about to make it.
    exec_cred: AtomicU64,
    exec_file: Mutex<ExecFile>,
    /// security.selinux of the file the coming exec runs: SEC_EXEC, taken by ID_EXEC.
    exec_label: Mutex<Option<String>>,
    nofile: Mutex<[u64; 2]>,
    /// Its mount namespace, one reference held: `Storage`.
    ns: AtomicU32,
}

impl Proc {
    pub fn ns(&self) -> u32 {
        self.ns.load(Ordering::Acquire)
    }

    pub fn set_ns(&self, ns: u32) {
        self.ns.store(ns, Ordering::Release);
    }

    pub fn main_cred(&self) -> u64 {
        self.cred.load(Ordering::Acquire)
    }

    pub fn cred_of(&self, host_tid: u32) -> u64 {
        let threads = self.threads.lock().expect("threads");
        threads.get(&host_tid).copied().unwrap_or_else(|| self.main_cred())
    }

    pub fn set_cred(&self, host_tid: u32, cred: u64) {
        self.threads.lock().expect("threads").insert(host_tid, cred);
        if host_tid == self.host_pid {
            self.cred.store(cred, Ordering::Release);
        }
    }

    pub fn thread_left(&self, host_tid: u32) {
        self.threads.lock().expect("threads").remove(&host_tid);
    }

    pub fn note_exec(&self, cred: u64, file: ExecFile) {
        self.exec_cred.store(cred, Ordering::Release);
        *self.exec_file.lock().expect("exec file") = file;
    }

    pub fn exec_file(&self) -> ExecFile {
        self.exec_file.lock().expect("exec file").clone()
    }

    pub fn set_exec_label(&self, label: Option<String>) {
        *self.exec_label.lock().expect("exec label") = label;
    }

    pub fn take_exec_label(&self) -> Option<String> {
        self.exec_label.lock().expect("exec label").take()
    }

    pub fn exec_cred(&self) -> u64 {
        match self.exec_cred.load(Ordering::Acquire) {
            0 => self.main_cred(),
            cred => cred,
        }
    }

    pub fn nofile(&self) -> [u64; 2] {
        *self.nofile.lock().expect("nofile")
    }

    pub fn set_nofile(&self, value: [u64; 2]) {
        *self.nofile.lock().expect("nofile") = value;
    }
}

pub struct Instance {
    pub gen: u32,
    #[cfg(feature = "debug-switches")]
    pub test_ops: bool,
    pub vfs: Arc<Vfs>,
    pub storage: Arc<Storage>,
    pub fsfake: Arc<Mutex<crate::fsfake::FsFake>>,
    pub modules: Arc<crate::modules_io::Modules>,
    pub selinux: Arc<crate::selinuxfs::SeLinux>,
    pub identity: Identity,
    /// The instance's kernel log: `/dev/kmsg` once the image is the root.
    pub kmsg: Arc<crate::kmsg::Kmsg>,
    /// The guest's keys (`crate::keys`).
    pub keys: Mutex<crate::keys::Keys>,
    /// The guest's bpf maps, programs and pins (`crate::bpf_io`, M3-01).
    pub bpf: Arc<crate::bpf_io::Bpf>,
    /// The guest's network namespace: iptables tables and netlink (`crate::netns`, M3-02).
    pub netns: crate::netns::NetNs,
    /// M3-07 debugging (`--host-root`): a peer outside the instance that runs as the
    /// service's own host uid (the shell App's side) reads as root, so a host-side reader
    /// gets logd's privileged view. Never set by the App's own boots.
    #[cfg(feature = "debug-switches")]
    pub host_root: std::sync::atomic::AtomicBool,
    /// M3-03 debugging: TRACE prints (`--trace`).
    #[cfg(feature = "debug-switches")]
    pub trace: std::sync::atomic::AtomicBool,
    kmsg_node: std::sync::Once,
    /// What `/proc/<pid>/fd/<SHIM_FD_INSTANCE>` reads for a guest: every process of the
    /// instance holds that end, registered or not, orphaned or not.
    instance_link: std::sync::OnceLock<String>,
    next_proc: AtomicU32,
    procs: Mutex<HashMap<u32, Arc<Proc>>>,
    /// M4-02: the machine is going down (`stop`); set once.
    stopping: AtomicBool,
    /// M4-02: a power-off was asked of init (`crate::power::shutdown`); set once.
    pub power_off: AtomicBool,
}

/// `SHIM_FD_INSTANCE` in `loader/shim/shim.h`: never CLOEXEC, so every guest has it.
const SHIM_FD_INSTANCE: u32 = 0x7000;

fn instance_link(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/fd/{SHIM_FD_INSTANCE}")).ok().map(|p| p.to_string_lossy().into_owned())
}

fn holds(pid: u32, link: &str) -> bool {
    pid != std::process::id() && instance_link(pid).is_some_and(|l| l == link)
}

/// `PF_EXITING`: set first thing in `do_exit`, before the files close; an exec never
/// sets it, so a control socket that closed for an exec leaves the process alive.
const PF_EXITING: u64 = 0x4;

/// Not dead, not a zombie, not on its way out.
fn host_alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| stat_alive(&stat))
}

fn stat_alive(stat: &str) -> bool {
    // The fields follow the last ')' of the command name: state, ppid, pgrp, session,
    // tty_nr, tpgid, flags.
    let Some(i) = stat.rfind(')') else { return false };
    let fields: Vec<&str> = stat[i + 1..].split_whitespace().collect();
    let state = fields.first().copied().unwrap_or("X");
    let flags = fields.get(6).and_then(|f| f.parse::<u64>().ok()).unwrap_or(0);
    state != "Z" && state != "X" && flags & PF_EXITING == 0
}

fn random_gen() -> u32 {
    let mut bytes = [0u8; 4];
    let read = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    let value = u32::from_ne_bytes(bytes);
    // Only uniqueness across restarts matters, so the pid will do without urandom.
    if read.is_err() || value == 0 {
        std::process::id() | 0x8000_0000
    } else {
        value
    }
}

impl Instance {
    pub fn new(test_ops: bool) -> io::Result<Instance> {
        let vfs = Vfs::new(test_ops)?;
        binderfs::register(&vfs);
        let storage = Storage::new(vfs.clone());
        #[cfg(feature = "debug-switches")]
        if test_ops {
            testdev::register(&vfs);
        }
        let bpf = crate::bpf_io::Bpf::new(vfs.clone());
        Ok(Instance {
            gen: random_gen(),
            #[cfg(feature = "debug-switches")]
            test_ops,
            fsfake: storage.fsfake.clone(),
            modules: storage.modules.clone(),
            selinux: storage.selinux.clone(),
            vfs,
            storage,
            identity: Identity::new(),
            kmsg: crate::kmsg::Kmsg::new(true),
            keys: Mutex::new(crate::keys::Keys::new()),
            bpf,
            netns: crate::netns::NetNs::new(),
            #[cfg(feature = "debug-switches")]
            host_root: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "debug-switches")]
            trace: std::sync::atomic::AtomicBool::new(false),
            kmsg_node: std::sync::Once::new(),
            instance_link: std::sync::OnceLock::new(),
            next_proc: AtomicU32::new(1),
            procs: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            power_off: AtomicBool::new(false),
        })
    }

    #[cfg(feature = "debug-switches")]
    pub fn process_count(&self) -> usize {
        self.procs.lock().expect("process table").len()
    }

    fn add_process(&self, msg: &Msg) -> (Arc<Proc>, bool) {
        let parent = msg.args[1] as u32;
        #[cfg(feature = "debug-switches")]
        let vfork = msg.flags & REG_VFORK != 0;
        let host_pid = msg.args[0] as u32;
        let from = self.procs.lock().expect("process table").get(&parent).cloned();
        let replaces = msg.args[4] as u32;
        let start = self.identity.admit(host_pid, from.as_deref(), msg.args[2] as u64, msg.args[3] as u32, replaces);
        let gen = self.next_proc.fetch_add(1, Ordering::Relaxed);
        let ns = self.storage.ns_enter(start.ns);
        let proc = Arc::new(Proc {
            gen,
            #[cfg(feature = "debug-switches")]
            parent,
            #[cfg(feature = "debug-switches")]
            vfork,
            host_pid,
            #[cfg(feature = "debug-switches")]
            cancels: AtomicU64::new(0),
            channels: AtomicU64::new(0),
            #[cfg(feature = "debug-switches")]
            channels_ever: AtomicU64::new(0),
            cred: AtomicU64::new(start.cred),
            threads: Mutex::new(HashMap::new()),
            exec_cred: AtomicU64::new(0),
            exec_file: Mutex::new(ExecFile::default()),
            exec_label: Mutex::new(None),
            nofile: Mutex::new(start.nofile),
            ns: AtomicU32::new(ns),
        });
        self.procs.lock().expect("process table").insert(gen, proc.clone());
        for ns in self.identity.enter(proc.clone(), start.replaces) {
            self.storage.ns_leave(ns);
        }
        // A new process, not a new image: it starts in its parent's cgroups.
        if !start.known {
            let parent = from.as_ref().map_or(msg.args[3] as u32, |p| p.host_pid);
            self.storage.cgroups.fork(self, parent, host_pid);
        }
        (proc, start.known)
    }

    fn remove_process(self: &Arc<Self>, proc: &Proc) {
        self.procs.lock().expect("process table").remove(&proc.gen);
        for ns in self.identity.left(proc) {
            self.storage.ns_leave(ns);
        }
        // An exec closes the control socket too, and the process lives on. Only a dead
        // init takes the rest with it, as `zap_pid_ns_processes` does.
        if proc.host_pid != 0 && proc.host_pid == self.identity.init_host() && !host_alive(proc.host_pid) {
            self.stop_quietly();
        }
    }

    /// Every live process of the instance. The table misses a child that never called in
    /// and lost its parent; the instance socket every guest inherits does not. Once that
    /// socket is known, a table entry counts only while it holds it: a pid the table still
    /// has may already be someone else's.
    fn holders(&self) -> Vec<u32> {
        let table = self.identity.all_hosts();
        let Some(link) = self.instance_link.get() else {
            return table.into_iter().filter(|&pid| host_alive(pid)).collect();
        };
        let mut hosts: Vec<u32> = table.into_iter().filter(|&pid| holds(pid, link)).collect();
        for pid in crate::procfs::host_pids() {
            if !hosts.contains(&pid) && holds(pid, link) {
                hosts.push(pid);
            }
        }
        hosts
    }

    /// The machine stops: every guest process, init included, is killed. One pass; a
    /// process that forks while it runs can leave a child behind, so `stop` repeats it.
    /// The number of processes it killed.
    pub fn zap(&self) -> usize {
        let hosts = self.holders();
        for &host in &hosts {
            // SAFETY: a plain syscall on a pid; a stale pid can at worst be ESRCH.
            unsafe { libc::kill(host as libc::pid_t, libc::SIGKILL) };
        }
        hosts.len()
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// M4-02: the machine is off for good (reboot(2), init's end, the App's end, a
    /// power-off past its grace). Kill passes until no process of the instance is left;
    /// the instance socket then ends with its last holder and `run` returns. Should one
    /// survive every pass, or the socket outlive them all, the service still goes:
    /// nothing is left for it to serve.
    pub fn stop(self: &Arc<Self>, why: &str) {
        self.stop_as(Some(why));
    }

    /// `stop` for the ordinary ends, init's own and reboot(2), which the guest's console
    /// already tells: nothing printed unless a process outlives the kills.
    pub fn stop_quietly(self: &Arc<Self>) {
        self.stop_as(None);
    }

    fn stop_as(self: &Arc<Self>, why: Option<&str>) {
        self.zap();
        if self.stopping.swap(true, Ordering::AcqRel) {
            return;
        }
        let loud = why.is_some();
        if let Some(why) = why {
            eprintln!("appos-kernel: stop: {why}");
        }
        let inst = self.clone();
        let spawned = std::thread::Builder::new().name("reaper".into()).spawn(move || {
            let start = Instant::now();
            let mut passes = 1u32;
            loop {
                std::thread::sleep(REAP_POLL);
                let left = inst.zap();
                if left == 0 {
                    if loud {
                        eprintln!("appos-kernel: stop: no guest process left, {passes} passes, {} ms", start.elapsed().as_millis());
                    }
                    break;
                }
                passes += 1;
                if start.elapsed() >= REAP_BUDGET {
                    eprintln!("appos-kernel: stop: {left} processes outlived {} ms of kills", REAP_BUDGET.as_millis());
                    break;
                }
            }
            std::thread::sleep(EXIT_GRACE);
            if !cfg!(test) {
                inst.netns.end();
                eprintln!("appos-kernel: stop: the instance socket is still open, exiting");
                std::process::exit(0);
            }
        });
        if let Err(error) = spawned {
            eprintln!("appos-kernel: stop: no reaper thread: {error}");
        }
    }
}

/// M4-02: kill passes of `stop`, and how long they may go on.
const REAP_POLL: Duration = Duration::from_millis(50);
const REAP_BUDGET: Duration = Duration::from_secs(10);
/// After the last pass: `run` normally returns well before this.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// How often the App's process is looked at (`watch_app`).
const APP_POLL: Duration = Duration::from_millis(200);

/// `starttime`, field 22 of `/proc/<pid>/stat`, while the process is alive.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat_start(&stat)
}

fn stat_start(stat: &str) -> Option<u64> {
    if !stat_alive(stat) {
        return None;
    }
    let i = stat.rfind(')')?;
    // After the name: state is field 3, so starttime (22) is the 20th.
    stat[i + 1..].split_whitespace().nth(19)?.parse().ok()
}

/// M4-02, path 3: the shell App that started the loader (`--app-pid`, the loader's parent
/// when the shim spawned us) is watched, by pid and start time; when it is gone, killed
/// by the user, the Phantom Process Killer, lmkd or `am force-stop`, so is the machine.
/// PR_SET_PDEATHSIG cannot do this (M0-07: the signal never came on either device).
///
/// M4-04: a release App is not debuggable, so not dumpable, and `hidepid=2` hides its
/// `/proc/<pid>` from everyone else of its uid, this service included: the start time
/// could not be read and a release instance stopped at once ("already gone", exit 126).
/// Where `/proc` is hidden the App is watched by `kill(pid, 0)`, which a same-uid
/// process may always do; a pid taken by some other uid's process says EPERM, and
/// counts as gone. Only a reuse of the pid by a process of the App's own uid could
/// pass for it, within one 200 ms poll.
fn app_alive(pid: u32, started: Option<u64>) -> bool {
    match started {
        Some(started) => start_time(pid) == Some(started),
        None => unsafe { libc::kill(pid as libc::pid_t, 0) == 0 },
    }
}

pub fn watch_app(inst: &Arc<Instance>, pid: u32) {
    let started = start_time(pid);
    if !app_alive(pid, started) {
        eprintln!("appos-kernel: app {pid}: already gone");
        inst.stop("the App was gone before the instance began");
        return;
    }
    let inst = inst.clone();
    let spawned = std::thread::Builder::new().name("app-watch".into()).spawn(move || loop {
        std::thread::sleep(APP_POLL);
        if !app_alive(pid, started) {
            eprintln!("appos-kernel: app {pid}: gone");
            inst.stop("the App has ended");
            return;
        }
        if inst.stopping() {
            return;
        }
    });
    if let Err(error) = spawned {
        eprintln!("appos-kernel: app {pid}: no watch thread: {error}");
    }
}

pub struct Epoll(OwnedFd);

impl Epoll {
    pub fn new() -> io::Result<Epoll> {
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Epoll(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn add(&self, fd: RawFd) -> io::Result<()> {
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: fd as u64 };
        let r = unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event) };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn remove(&self, fd: RawFd) -> io::Result<()> {
        let r = unsafe {
            libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut())
        };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn wait(&self) -> io::Result<Vec<RawFd>> {
        let mut events: [libc::epoll_event; 32] = unsafe { mem::zeroed() };
        loop {
            let n = unsafe {
                libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), events.len() as i32, -1)
            };
            if n >= 0 {
                return Ok(events[..n as usize].iter().map(|e| e.u64 as RawFd).collect());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

struct Control {
    sock: Sock,
    proc: Arc<Proc>,
}

/// Watch sockets carry nothing: their closing is how a process learns we are gone. So
/// one closes here only after its client end has. An exec drops its fds at the very end
/// of the call, latest opened first, so the control socket can read EOF while the watch
/// still has O_ASYNC armed, and a close from here would be a SIGSYS to a new image that
/// has no handler yet.
type Watches = HashMap<RawFd, Sock>;

fn register_process(inst: &Arc<Instance>, msg: &Msg, peer: OwnedFd) -> io::Result<Control> {
    let sock = Sock::from(peer);
    let image = msg.flags & REG_IMAGE == 0
        || if msg.flags & REG_BOOT != 0 { inst.storage.first_stage() } else { inst.storage.image_root() };
    if msg.flags & REG_IMAGE != 0 && image {
        inst.kmsg_node.call_once(|| inst.kmsg.register(&inst.vfs));
    }
    let (proc, known) = inst.add_process(msg);
    if inst.instance_link.get().is_none() {
        if let Some(link) = instance_link(proc.host_pid).filter(|l| l.starts_with("socket:")) {
            let _ = inst.instance_link.set(link);
        }
    }
    let mut ack = Msg::new(KIND_ACK_PROCESS);
    ack.instance_gen = inst.gen;
    ack.proc_gen = proc.gen;
    ack.flags = if known { ACK_KNOWN } else { 0 } | if image { 0 } else { ACK_NO_IMAGE };
    let nofile = proc.nofile();
    ack.args[0] = inst.identity.init_host() as i64;
    ack.args[1] = nofile[0] as i64;
    ack.args[2] = nofile[1] as i64;
    ack.args[3] = inst.storage.ns_slot(proc.ns()) as i64;
    let wants_all = msg.flags & REG_WANT_SHM != 0;
    let sent = if wants_all {
        sock.send_with_fd(&ack, inst.vfs.shm_fd().as_raw_fd())
            .and_then(|()| sock.send_bytes(&identity::snapshot(inst, proc.main_cred())))
    } else {
        sock.send(&ack)
    };
    if let Err(error) = sent {
        inst.remove_process(&proc);
        return Err(error);
    }
    Ok(Control { sock, proc })
}

/// A bad datagram costs the sender its registration and nothing else: it was the
/// shim, so this is a bug to log, and the closed peer makes it visible there.
fn on_instance(inst: &Arc<Instance>, buf: &[u8], fd: Option<OwnedFd>) -> Option<Control> {
    let msg = match Msg::decode(buf) {
        Ok(msg) if msg.kind == KIND_REG_PROCESS => msg,
        other => {
            eprintln!("appos-kernel: bad datagram on the instance socket: {other:?}");
            return None;
        }
    };
    let Some(peer) = fd else {
        eprintln!("appos-kernel: REG_PROCESS without a control fd");
        return None;
    };
    match register_process(inst, &msg, peer) {
        Ok(control) => Some(control),
        Err(error) => {
            eprintln!("appos-kernel: process died while registering: {error}");
            None
        }
    }
}

fn on_control(inst: &Arc<Instance>, control: &Control, buf: &[u8], fd: Option<OwnedFd>, watches: &mut Watches, epoll: &Epoll) {
    let msg = match Msg::decode(buf) {
        Ok(msg) if msg.kind == KIND_REG_WATCH && msg.proc_gen == control.proc.gen => {
            let Some(fd) = fd else { return };
            let watch = Sock::from(fd);
            if let Err(error) = epoll.add(watch.raw()) {
                eprintln!("appos-kernel: watch of {}: {error}", control.proc.gen);
                return;
            }
            watches.insert(watch.raw(), watch);
            return;
        }
        Ok(msg) if msg.kind == KIND_REG_THREAD && msg.proc_gen == control.proc.gen => msg,
        other => {
            eprintln!("appos-kernel: bad datagram on control {}: {other:?}", control.proc.gen);
            return;
        }
    };
    let Some(peer) = fd else {
        eprintln!("appos-kernel: REG_THREAD without a channel fd");
        return;
    };
    let host_tid = msg.args[0] as u32;
    let proc = &control.proc;
    proc.set_cred(host_tid, inst.identity.cred_or(msg.args[1] as u64, proc.main_cred()));
    let chan = channel::Channel::new(inst.clone(), proc.clone(), msg.guest_tid, host_tid, Sock::from(peer));
    if let Err(error) = chan.spawn() {
        // The channel closes with the failed thread; the client reads that as EOF.
        eprintln!("appos-kernel: cannot start a channel thread: {error}");
    }
}

/// Runs until every guest process has closed the instance socket.
pub fn run(inst: &Arc<Instance>, listener: Sock) -> io::Result<()> {
    let result = serve(inst, listener);
    // M6-03: the instance is over; its port directory goes with it (docs/12 §4.4).
    inst.netns.end();
    result
}

fn serve(inst: &Arc<Instance>, listener: Sock) -> io::Result<()> {
    let epoll = Epoll::new()?;
    epoll.add(listener.raw())?;
    let mut controls: HashMap<RawFd, Control> = HashMap::new();
    let mut watches = Watches::new();
    let mut buf = [0u8; MSG_SIZE];
    loop {
        for fd in epoll.wait()? {
            if fd == listener.raw() {
                let (n, peer) = listener.recv_fd(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                if let Some(control) = on_instance(inst, &buf[..n], peer) {
                    let raw = control.sock.raw();
                    epoll.add(raw)?;
                    controls.insert(raw, control);
                }
                continue;
            }
            if let Some(watch) = watches.get(&fd) {
                // This batch may be older than the number: only a real hangup counts.
                if !matches!(watch.try_recv(&mut buf), Ok(None)) {
                    watches.remove(&fd);
                }
                continue;
            }
            let Some(control) = controls.get(&fd) else { continue };
            let received = control.sock.recv_fd(&mut buf);
            match received {
                Ok((n, peer)) if n > 0 => on_control(inst, control, &buf[..n], peer, &mut watches, &epoll),
                other => {
                    if let Err(error) = other {
                        eprintln!("appos-kernel: control {}: {error}", control.proc.gen);
                    }
                    // Closing an fd takes it out of the epoll set.
                    if let Some(control) = controls.remove(&fd) {
                        inst.remove_process(&control.proc);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod alive_tests {
    use super::stat_alive;

    #[test]
    fn exiting_zombie_and_live() {
        assert!(stat_alive("7137 (init) S 1 7137 7137 0 -1 4194560 300 0"));
        assert!(!stat_alive("7137 (init) S 1 7137 7137 0 -1 4194564 300 0"));
        assert!(!stat_alive("7137 (in) it) Z 1 7137 7137 0 -1 4194560 300 0"));
        assert!(!stat_alive("garbage"));
    }

    #[test]
    fn start_time_field() {
        let stat = "7137 (a b) c) S 1 7137 7137 0 -1 4194560 300 0 0 0 5 6 0 0 20 0 1 0 98765 1000 50";
        assert_eq!(super::stat_start(stat), Some(98765));
        assert_eq!(super::stat_start("7137 (x) Z 1 7137 7137 0 -1 4194560 300 0 0 0 5 6 0 0 20 0 1 0 98765"), None);
        assert_eq!(super::stat_start("7137 (x) S 1 2"), None);
    }

    /// M4-04: with the App's /proc hidden (a release App is not dumpable) the watch falls
    /// back to kill(pid, 0); with it readable, the start time still has to match.
    #[test]
    fn app_alive_without_and_with_proc() {
        let me = std::process::id();
        assert!(super::app_alive(me, None));
        assert!(!super::app_alive(0x3fff_fff0, None));
        let started = super::start_time(me);
        assert!(started.is_some());
        assert!(super::app_alive(me, started));
        assert!(!super::app_alive(me, started.map(|t| t + 1)));
    }
}
