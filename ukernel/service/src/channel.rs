//! One guest thread's channel: requests, guest memory, cancellation.

use crate::dispatch;
use crate::instance::{Instance, Proc};
use crate::net::{Ready, Sock};
use appos_proto::{
    decode_preload, Msg, Preload, CALL_PRELOAD, KIND_CANCEL, KIND_FD_CLOSE, KIND_FD_DATA,
    KIND_FD_GET, KIND_FD_PUT, KIND_MEM_DATA, KIND_MEM_READ, KIND_MEM_READV, KIND_MEM_STATUS,
    KIND_MEM_WRITE, KIND_MEM_WRITEV, KIND_RESULT, KIND_SYSCALL, MEM_CHUNK, MEM_RANGES, MSG_SIZE,
    REQUEST_MAX, RESULT_DONTFORK, RESULT_DRAIN, RESULT_FD, RESULT_NOTIFY,
};
use std::cell::{Cell, RefCell};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Enough for the dispatch code and its callees; large buffers live on the heap.
const STACK_SIZE: usize = 256 * 1024;
const GUEST_PAGE: u64 = 4096;

pub struct Channel {
    pub inst: Arc<Instance>,
    pub proc: Arc<Proc>,
    /// The thread's guest tid, what the channel is bound to.
    tid: u32,
    host_tid: u32,
    sock: Sock,
}

/// How a blocking wait in a handler ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The guest thread was interrupted or is gone. Answer now, with a restart
    /// code if the call can run again.
    Cancelled,
    Timeout,
    /// The caller's wake fd became readable.
    Woken,
}

/// One forwarded call. A handler that blocks must do it through `wait`: a host
/// call that sleeps cannot see a cancel, and the guest thread would stay stuck
/// in its handler with signals held.
pub struct Call<'a> {
    chan: &'a Channel,
    pub nr: i64,
    pub args: [i64; 6],
    seq: u64,
    cancelled: Cell<bool>,
    /// The client went away mid-call; only the channel loop still cares.
    gone: Cell<bool>,
    /// The fd the request came with, until a handler takes it.
    fd: RefCell<Option<OwnedFd>>,
    reply: RefCell<Reply>,
    /// Guest memory the request came with, as of the trap (proto.h, Preload). Good
    /// until this call first writes guest memory.
    preload: RefCell<Vec<Preload>>,
}

/// What a handler adds to its return value: `loader/shim/proto.h`, RESULT.flags.
#[derive(Default)]
struct Reply {
    flags: u32,
    args: [i64; 3],
    fd: Option<OwnedFd>,
}

impl Channel {
    pub fn new(inst: Arc<Instance>, proc: Arc<Proc>, tid: u32, host_tid: u32, sock: Sock) -> Channel {
        proc.channels.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "debug-switches")]
        proc.channels_ever.fetch_add(1, Ordering::Relaxed);
        Channel { inst, proc, tid, host_tid, sock }
    }

    pub fn spawn(self) -> io::Result<()> {
        thread::Builder::new()
            .name(format!("chan-{}", self.tid))
            .stack_size(STACK_SIZE)
            .spawn(move || self.serve())
            .map(|_| ())
    }

    fn header(&self, kind: u16, seq: u64) -> Msg {
        let mut msg = Msg::new(kind);
        msg.instance_gen = self.inst.gen;
        msg.proc_gen = self.proc.gen;
        msg.guest_tid = self.tid;
        msg.seq = seq;
        msg
    }

    fn bound(&self, msg: &Msg) -> bool {
        msg.instance_gen == self.inst.gen && msg.proc_gen == self.proc.gen && msg.guest_tid == self.tid
    }

    /// Ends when the thread closes the channel or it breaks. A protocol error is
    /// a bug in the shim: closing makes the process end, which is the visible way.
    fn serve(self) {
        let mut buf = vec![0u8; REQUEST_MAX];
        loop {
            let (n, fd) = match self.sock.recv_fd(&mut buf) {
                Ok((0, _)) | Err(_) => break,
                Ok(received) => received,
            };
            let msg = match Msg::decode(&buf[..n]) {
                Ok(msg) => msg,
                Err(error) => {
                    eprintln!("appos-kernel: bad datagram on channel {}: {error}", self.tid);
                    break;
                }
            };
            match msg.kind {
                KIND_SYSCALL if self.bound(&msg) => {
                    let preload = if msg.flags & CALL_PRELOAD != 0 {
                        match decode_preload(Msg::payload(&buf[..n])) {
                            Ok(ranges) => ranges,
                            Err(error) => {
                                eprintln!("appos-kernel: bad request on channel {}: {error}", self.tid);
                                break;
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    let call = Call {
                        chan: &self,
                        nr: msg.nr,
                        args: msg.args,
                        seq: msg.seq,
                        cancelled: Cell::new(false),
                        gone: Cell::new(false),
                        fd: RefCell::new(fd),
                        reply: RefCell::new(Reply::default()),
                        preload: RefCell::new(preload),
                    };
                    #[cfg(feature = "debug-switches")]
                    let watched = call.inst().trace.load(Ordering::Relaxed);
                    #[cfg(feature = "debug-switches")]
                    if watched {
                        slow::begin(call.host_tid(), call.tid(), call.nr, call.args);
                    }
                    let ret = dispatch::syscall(&call);
                    #[cfg(feature = "debug-switches")]
                    if watched {
                        slow::end(call.host_tid());
                    }
                    if call.gone.get() {
                        break;
                    }
                    let extra = call.reply.take();
                    let mut reply = self.header(KIND_RESULT, msg.seq);
                    reply.flags = extra.flags;
                    reply.args[0] = ret;
                    reply.args[1..4].copy_from_slice(&extra.args);
                    let sent = match &extra.fd {
                        Some(fd) => self.sock.send_with_fd(&reply, fd.as_raw_fd()),
                        None => self.sock.send(&reply),
                    };
                    if sent.is_err() {
                        break;
                    }
                }
                KIND_SYSCALL => {
                    let mut reply = self.header(KIND_RESULT, msg.seq);
                    reply.args[0] = -libc::ESTALE as i64;
                    if self.sock.send(&reply).is_err() {
                        break;
                    }
                }
                // It raced with the result: the call it names has already ended.
                KIND_CANCEL => {}
                kind => {
                    eprintln!("appos-kernel: kind {kind} outside a call on channel {}", self.tid);
                    break;
                }
            }
        }
        self.proc.channels.fetch_sub(1, Ordering::Relaxed);
        self.proc.thread_left(self.host_tid);
    }
}

impl Call<'_> {
    pub fn inst(&self) -> &Instance {
        &self.chan.inst
    }

    pub fn proc(&self) -> &Proc {
        &self.chan.proc
    }

    /// For an object that outlives this call.
    pub fn owners(&self) -> (Arc<Instance>, Arc<Proc>) {
        (self.chan.inst.clone(), self.chan.proc.clone())
    }

    pub fn tid(&self) -> u32 {
        self.chan.tid
    }

    pub fn host_tid(&self) -> u32 {
        self.chan.host_tid
    }

    /// The fd sent with the request, once.
    pub fn take_fd(&self) -> Option<OwnedFd> {
        self.fd.borrow_mut().take()
    }

    /// Have the shim take `n` bytes off the placeholder before the guest resumes.
    pub fn reply_drain(&self, n: usize) {
        let mut reply = self.reply.borrow_mut();
        reply.flags |= RESULT_DRAIN;
        reply.args[0] = n as i64;
    }

    /// `args` go back as RESULT args[1..3].
    pub fn reply_args(&self, args: [i64; 3]) {
        self.reply.borrow_mut().args = args;
    }

    /// Send `fd` with the result, and `args` as RESULT args[1..3].
    pub fn reply_fd(&self, fd: OwnedFd, args: [i64; 3]) {
        let mut reply = self.reply.borrow_mut();
        reply.flags |= RESULT_FD;
        reply.args = args;
        reply.fd = Some(fd);
    }

    /// Have the shim report where the fd of `reply_fd` got mapped (`VFD_MAPPED`).
    pub fn reply_notify(&self) {
        self.reply.borrow_mut().flags |= RESULT_NOTIFY;
    }

    /// Have the shim apply MADV_DONTFORK to the mapping of `reply_fd`
    /// (`APPOS_RESULT_DONTFORK`).
    pub fn reply_dontfork(&self) {
        self.reply.borrow_mut().flags |= RESULT_DONTFORK;
    }

    /// Send a raw datagram on the channel, for test operations only.
    #[cfg(feature = "debug-switches")]
    pub fn send_raw(&self, msg: &Msg) -> io::Result<()> {
        self.chan.sock.send(msg)
    }

    #[cfg(feature = "debug-switches")]
    pub fn header(&self, kind: u16) -> Msg {
        self.chan.header(kind, self.seq)
    }

    fn lost(&self) -> i64 {
        self.gone.set(true);
        self.cancelled.set(true);
        -(libc::EFAULT as i64)
    }

    /// Take one datagram of kind `want` for this call into `buf`, returning its
    /// length. A CANCEL for the call is noted and skipped, since the client keeps
    /// serving memory until RESULT.
    fn next(&self, buf: &mut [u8], want: u16) -> Result<usize, i64> {
        loop {
            let n = match self.chan.sock.recv(buf) {
                Ok(n) if n > 0 => n,
                _ => return Err(self.lost()),
            };
            match Msg::decode(&buf[..n]) {
                Ok(msg) if msg.kind == KIND_CANCEL => {
                    if msg.seq == self.seq {
                        self.cancelled.set(true);
                    }
                }
                Ok(msg) if msg.kind == want && msg.seq == self.seq => return Ok(n),
                other => {
                    eprintln!("appos-kernel: {other:?} during a call on channel {}", self.chan.tid);
                    return Err(self.lost());
                }
            }
        }
    }

    /// Like `next`, keeping the fd a datagram came with.
    fn next_fd(&self, buf: &mut [u8], want: u16) -> Result<(usize, Option<OwnedFd>), i64> {
        loop {
            let (n, fd) = match self.chan.sock.recv_fd(buf) {
                Ok((n, fd)) if n > 0 => (n, fd),
                _ => return Err(self.lost()),
            };
            match Msg::decode(&buf[..n]) {
                Ok(msg) if msg.kind == KIND_CANCEL => {
                    if msg.seq == self.seq {
                        self.cancelled.set(true);
                    }
                }
                Ok(msg) if msg.kind == want && msg.seq == self.seq => return Ok((n, fd)),
                other => {
                    eprintln!("appos-kernel: {other:?} during a call on channel {}", self.chan.tid);
                    return Err(self.lost());
                }
            }
        }
    }

    fn fd_status(&self) -> Result<i64, i64> {
        let mut buf = [0u8; MSG_SIZE];
        let n = self.next(&mut buf, KIND_MEM_STATUS)?;
        let msg = Msg::decode(&buf[..n]).map_err(|_| self.lost())?;
        Ok(msg.args[0])
    }

    /// The file behind the guest's `fd`, kept open on this side. Errors are what fget's
    /// would be: `-EBADF`.
    pub fn guest_file(&self, fd: i32) -> Result<OwnedFd, i64> {
        let mut msg = self.chan.header(KIND_FD_GET, self.seq);
        msg.args[0] = i64::from(fd);
        if self.chan.sock.send(&msg).is_err() {
            return Err(self.lost());
        }
        let mut buf = [0u8; MSG_SIZE];
        let (n, file) = self.next_fd(&mut buf, KIND_FD_DATA)?;
        let msg = Msg::decode(&buf[..n]).map_err(|_| self.lost())?;
        if msg.args[0] != 0 {
            return Err(msg.args[0]);
        }
        file.ok_or_else(|| self.lost())
    }

    /// Give the guest `file`, as its next free fd, close-on-exec.
    pub fn install_file(&self, file: RawFd) -> Result<i32, i64> {
        let msg = self.chan.header(KIND_FD_PUT, self.seq);
        if self.chan.sock.send(&msg).is_err() || self.chan.sock.send_with_fd(&msg, file).is_err() {
            return Err(self.lost());
        }
        let fd = self.fd_status()?;
        if fd < 0 {
            return Err(fd);
        }
        Ok(fd as i32)
    }

    /// Close a guest fd, as if the guest had.
    pub fn close_guest_fd(&self, fd: i32) -> Result<(), i64> {
        let mut msg = self.chan.header(KIND_FD_CLOSE, self.seq);
        msg.args[0] = i64::from(fd);
        if self.chan.sock.send(&msg).is_err() {
            return Err(self.lost());
        }
        match self.fd_status()? {
            0 => Ok(()),
            errno => Err(errno),
        }
    }

    fn mem_chunk(&self, kind: u16, addr: u64, len: usize) -> io::Result<()> {
        let mut msg = self.chan.header(kind, self.seq);
        msg.args[0] = addr as i64;
        msg.args[1] = len as i64;
        self.chan.sock.send(&msg)
    }

    /// Copy what the request's preload has of `addr..` into the front of `out`, and
    /// say how much that was.
    fn preloaded(&self, addr: u64, out: &mut [u8]) -> usize {
        let preload = self.preload.borrow();
        for range in preload.iter() {
            let off = addr.wrapping_sub(range.addr);
            if off < range.bytes.len() as u64 {
                let have = &range.bytes[off as usize..];
                let n = have.len().min(out.len());
                out[..n].copy_from_slice(&have[..n]);
                return n;
            }
        }
        0
    }

    /// Fill `out` from guest memory, all of it or `Err(-EFAULT)`.
    pub fn read_mem(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        let have = self.preloaded(addr, out);
        self.read_wire(addr.wrapping_add(have as u64), &mut out[have..])
    }

    /// `read_mem` past the preload: one MEM_READ per chunk.
    fn read_wire(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        let mut buf = vec![0u8; MSG_SIZE + MEM_CHUNK];
        let mut done = 0;
        while done < out.len() {
            let len = (out.len() - done).min(MEM_CHUNK);
            if self.mem_chunk(KIND_MEM_READ, addr.wrapping_add(done as u64), len).is_err() {
                return Err(self.lost());
            }
            let n = self.next(&mut buf, KIND_MEM_DATA)?;
            let msg = Msg::decode(&buf[..n]).map_err(|_| self.lost())?;
            if msg.args[0] != 0 {
                return Err(msg.args[0]);
            }
            let data = Msg::payload(&buf[..n]);
            if data.len() != len {
                eprintln!("appos-kernel: short MEM_DATA on channel {}", self.chan.tid);
                return Err(self.lost());
            }
            out[done..done + len].copy_from_slice(data);
            done += len;
        }
        Ok(())
    }

    /// Several `read_mem`s in one trip where they fit one MEM_READV. All of them or an
    /// error, which says only that some range failed: a caller that has to know which
    /// one reads them again one by one.
    pub fn read_mems(&self, ranges: &mut [(u64, &mut [u8])]) -> Result<(), i64> {
        let mut wire: Vec<(u64, &mut [u8])> = Vec::with_capacity(ranges.len());
        for (addr, out) in ranges.iter_mut() {
            let have = self.preloaded(*addr, out);
            let rest = &mut out[have..];
            if !rest.is_empty() {
                wire.push((addr.wrapping_add(have as u64), rest));
            }
        }
        let total: usize = wire.iter().map(|(_, out)| out.len()).sum();
        if wire.len() < 2 || wire.len() > MEM_RANGES || total > MEM_CHUNK {
            for (addr, out) in wire {
                self.read_wire(addr, out)?;
            }
            return Ok(());
        }
        let mut msg = self.chan.header(KIND_MEM_READV, self.seq);
        for (i, (addr, out)) in wire.iter().enumerate() {
            msg.args[2 * i] = *addr as i64;
            msg.args[2 * i + 1] = out.len() as i64;
        }
        if self.chan.sock.send(&msg).is_err() {
            return Err(self.lost());
        }
        let mut buf = vec![0u8; MSG_SIZE + MEM_CHUNK];
        let n = self.next(&mut buf, KIND_MEM_DATA)?;
        let msg = Msg::decode(&buf[..n]).map_err(|_| self.lost())?;
        if msg.args[0] != 0 {
            return Err(msg.args[0]);
        }
        let mut data = Msg::payload(&buf[..n]);
        if data.len() != total {
            eprintln!("appos-kernel: short MEM_DATA on channel {}", self.chan.tid);
            return Err(self.lost());
        }
        for (_, out) in wire {
            let (head, tail) = data.split_at(out.len());
            out.copy_from_slice(head);
            data = tail;
        }
        Ok(())
    }

    /// Store `data` in guest memory, all of it or `Err(-EFAULT)`. On a fault some
    /// of it may already be there, as with the kernel's copy_to_user.
    pub fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        // From here on the guest's memory may differ from what came with the request.
        self.preload.borrow_mut().clear();
        let mut buf = [0u8; MSG_SIZE];
        for (i, chunk) in data.chunks(MEM_CHUNK).enumerate() {
            let at = addr.wrapping_add((i * MEM_CHUNK) as u64);
            if self.mem_chunk(KIND_MEM_WRITE, at, chunk.len()).is_err()
                || self.chan.sock.send_bytes(chunk).is_err()
            {
                return Err(self.lost());
            }
            let n = self.next(&mut buf, KIND_MEM_STATUS)?;
            let msg = Msg::decode(&buf[..n]).map_err(|_| self.lost())?;
            if msg.args[0] != 0 {
                return Err(msg.args[0]);
            }
        }
        Ok(())
    }

    /// `write_mem` for each range in order, in one MEM_WRITEV where they fit. Stops at
    /// the first that fails and names it: the vectored store cannot say which, so then
    /// the ranges go again one by one, which rewrites the stored ones with the same
    /// bytes and finds the bad one exactly as single stores would have.
    pub fn write_mems(&self, ranges: &[(u64, &[u8])]) -> Result<(), (usize, i64)> {
        self.preload.borrow_mut().clear();
        let wire: Vec<(usize, u64, &[u8])> = ranges
            .iter()
            .enumerate()
            .filter(|(_, (_, data))| !data.is_empty())
            .map(|(i, (addr, data))| (i, *addr, *data))
            .collect();
        let total: usize = wire.iter().map(|(_, _, data)| data.len()).sum();
        if wire.len() >= 2 && wire.len() <= MEM_RANGES && total <= MEM_CHUNK {
            let mut msg = self.chan.header(KIND_MEM_WRITEV, self.seq);
            let mut bytes = Vec::with_capacity(total);
            for (k, (_, addr, data)) in wire.iter().enumerate() {
                msg.args[2 * k] = *addr as i64;
                msg.args[2 * k + 1] = data.len() as i64;
                bytes.extend_from_slice(data);
            }
            if self.chan.sock.send(&msg).is_err() || self.chan.sock.send_bytes(&bytes).is_err() {
                return Err((wire[0].0, self.lost()));
            }
            let mut buf = [0u8; MSG_SIZE];
            let n = self.next(&mut buf, KIND_MEM_STATUS).map_err(|e| (wire[0].0, e))?;
            let msg = Msg::decode(&buf[..n]).map_err(|_| (wire[0].0, self.lost()))?;
            if msg.args[0] == 0 {
                return Ok(());
            }
        }
        for (i, addr, data) in wire {
            self.write_mem(addr, data).map_err(|e| (i, e))?;
        }
        Ok(())
    }

    /// Read as much of `out` as the guest has mapped, the Linux short-read rule:
    /// the count of bytes before the first bad page. Only the failing case pays
    /// for the page-by-page walk.
    pub fn read_mem_short(&self, addr: u64, out: &mut [u8]) -> usize {
        let have = self.preloaded(addr, out);
        have + self.read_wire_short(addr.wrapping_add(have as u64), &mut out[have..])
    }

    fn read_wire_short(&self, addr: u64, out: &mut [u8]) -> usize {
        if out.is_empty() || self.read_wire(addr, out).is_ok() {
            return out.len();
        }
        let mut done = 0;
        while done < out.len() && !self.gone.get() {
            let at = addr.wrapping_add(done as u64);
            let to_page = (GUEST_PAGE - at % GUEST_PAGE) as usize;
            let end = (done + to_page).min(out.len());
            if self.read_wire(at, &mut out[done..end]).is_err() {
                break;
            }
            done = end;
        }
        done
    }

    /// Block until the guest thread is interrupted, `timeout` passes, or `wake`
    /// (typically an eventfd) becomes readable.
    pub fn wait(&self, timeout: Option<Duration>, wake: Option<RawFd>) -> Wait {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut buf = [0u8; MSG_SIZE];
        loop {
            if self.cancelled.get() {
                return Wait::Cancelled;
            }
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let ms = match left {
                None => -1,
                // Round up, so a wait never ends just before its deadline.
                Some(left) => left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32,
            };
            match self.chan.sock.wait(wake, ms) {
                Ok(Ready::Timeout) => return Wait::Timeout,
                Ok(Ready::Extra) => return Wait::Woken,
                Err(_) => {
                    self.lost();
                }
                Ok(Ready::Sock) => match self.chan.sock.recv(&mut buf) {
                    Ok(n) if n > 0 => match Msg::decode(&buf[..n]) {
                        Ok(msg) if msg.kind == KIND_CANCEL && msg.seq == self.seq => {
                            self.cancelled.set(true);
                        }
                        // An earlier call's late cancel.
                        Ok(msg) if msg.kind == KIND_CANCEL => {}
                        _ => {
                            self.lost();
                        }
                    },
                    _ => {
                        self.lost();
                    }
                },
            }
        }
    }
}

/// `--trace` (M3-04 debugging): the calls guests are inside of right now, so a guest
/// that stops making progress inside one shows where. `watch` prints, every 5 s, each call
/// in flight for longer than that: `appos-kernel: slow TID/HOST COMM: nr NR args for Ns`.
#[cfg(feature = "debug-switches")]
pub mod slow {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    struct InFlight {
        tid: u32,
        nr: i64,
        args: [i64; 6],
        since: Instant,
        told: u32,
    }

    fn table() -> &'static Mutex<HashMap<u32, InFlight>> {
        static T: OnceLock<Mutex<HashMap<u32, InFlight>>> = OnceLock::new();
        T.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn begin(host: u32, tid: u32, nr: i64, args: [i64; 6]) {
        let call = InFlight { tid, nr, args, since: Instant::now(), told: 0 };
        table().lock().expect("slow calls").insert(host, call);
    }

    pub fn end(host: u32) {
        table().lock().expect("slow calls").remove(&host);
    }

    pub fn watch() {
        let _ = std::thread::Builder::new().name("slow-calls".into()).spawn(|| loop {
            std::thread::sleep(Duration::from_secs(5));
            let mut lines = Vec::new();
            for (host, c) in table().lock().expect("slow calls").iter_mut() {
                let age = c.since.elapsed().as_secs();
                // Once at 5 s, then every 10 s: a thread parked for good shows a few times.
                if age >= 5 && age >= 5 + 10 * u64::from(c.told) {
                    c.told += 1;
                    lines.push((*host, c.tid, c.nr, c.args, age));
                }
            }
            for (host, tid, nr, a, age) in lines.into_iter().take(400) {
                let comm = std::fs::read_to_string(format!("/proc/{host}/comm")).unwrap_or_default();
                eprintln!(
                    "appos-kernel: slow {tid}/{host} {}: nr {nr:#x} {:#x} {:#x} {:#x} {:#x} for {age}s",
                    comm.trim_end(),
                    a[0], a[1], a[2], a[3]
                );
            }
        });
    }
}
