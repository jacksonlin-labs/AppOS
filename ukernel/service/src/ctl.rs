//! M6-07: the control channel between the shell App and this service (docs/12 §6.2).
//!
//! A connection of its own beside the graphics one (gfxhost.rs): the App listens on an
//! abstract name, hands it to the loader as APPOS_CTL_HOST, the shim passes it on as
//! `--ctl-host=NAME`, and the service connects before the guest runs. The listener must
//! be this uid (SO_PEERCRED), as for the graphics backend.
//!
//! Frames are `appos_proto::ctl`'s: a u32le length, one JSON line, and at most one fd by
//! SCM_RIGHTS. A request carries `op` and an `id`; its reply has the same `id`; events
//! from the service have `id` 0. The connection closing is the App's death: the machine is
//! stopped through the reaper path (`Instance::stop`), as `watch_app` does.
//!
//! Requests of this card, both of which hand the App the other end of a stream and are
//! done with it (that stream's own protocol runs on it; its buffers are the backpressure):
//! - `{"op":"open-local","proto":"tcp","port":P}`: the service connects to whoever listens
//!   on the guest's TCP port P in the instance's port table (porttable.rs, docs/12 §4.8)
//!   and replies with the connected fd. No host port is involved anywhere.
//! - `{"op":"open-pipe","name":N}`: a guest's `pipe:N` connection, bridged. Only names
//!   registered with `bridge` are served (ENOENT otherwise); when the guest has not
//!   connected yet the reply waits for it. A guest connection the App has not asked for
//!   yet waits (at most `QUEUED_MAX` per name) until it does.
//!   M6-11: a name with a `PipeProvider` (`provide`) is answered at once with the stream
//!   its provider makes; the provider stands between the guest's connections and the App
//!   (clipboard.rs: one App stream across the guest's reconnects).
//!   M7-04: `appos.agent` (docs/12 §5.2) is bridged in every build, but checked: the
//!   guest agent's pipe has no authentication (any guest process can connect and claim to
//!   be the agent), so each guest connection's bytes go through `appos_proto::agent`'s
//!   `GuestReader` and only whitelisted messages reach the App, re-encoded canonically;
//!   a frame above the length cap, a message of another type, or anything malformed hangs
//!   the guest up (it reads EOF), ends the App's stream of that connection, and is logged
//!   in one line (the reason, never the bytes). The App's direction is copied unchanged,
//!   frame by frame (M7-07): the service writes frames of its own on the same connection
//!   (fuse.rs, the media notifications `scan` / `delete` / `scan-all`, once that
//!   connection has said hello), and never into the middle of one of the App's.
//! M7-05 (docs/12 §5.4): the first request the service makes of the App, `dns-query`
//!   `{"id":N,"op":"dns-query","q":"<base64 of one DNS query>"}`, answered by the App's
//!   `{"id":N,"ok":true,"a":"<base64 of the answer>"}` or an error reply (`Hub::resolve`;
//!   appos_proto::dns has both forms). The query is the guest's, checked by dns.rs before it
//!   is sent; the answer is checked there again. A reply to no query waiting is dropped.
//! M7-08 (docs/12 §8.4): `import` (with the App's fd), `list-dir`, `export` (replied with a
//!   read-only fd): fileio.rs. An import copies on a thread of its own (at most
//!   `fileio::IMPORTS_MAX` at once, EBUSY past that), so DNS answers and the rest go on.
//! M7-09 (docs/12 §11.2): the App's small message `battery` (an event, `id` 0), first after
//!   the hello and then at each change of the host's battery: battery.rs.
//! M8-01 (docs/12 §11.3): `open-pipe appos.pcm` is answered by snd.rs's provider: a stream
//!   that starts with a 20-byte PCM header and carries the guest's playback (appos_proto::alsa).
//! M8-02 (docs/12 §11.4): the App's small message `sensor` (an accelerometer sample) goes to
//!   qemud.rs's sensors hub, which sends the App `sensor-ctl` events (id 0) when the guest's
//!   sensors HAL turns the accelerometer on or off or changes its period. The App's `sensors`
//!   (right after the hello: it has an accelerometer) is what makes `list-sensors` offer it.
//! Other requests and small messages are later cards' (docs/12 §6.2's table).
//!
//! Everything the App sends is checked; nothing here comes from the guest except pipe
//! bytes, which are only copied.
// The release build bridges `appos.agent` (checked, M7-04); the test build also TEST_PIPE.
#![cfg_attr(not(feature = "debug-switches"), allow(dead_code))]

use crate::gfxdev::{Endpoint, Gfx, GuestTx, Service};
use crate::instance::Instance;
use crate::porttable;
use appos_proto::agent;
use appos_proto::ctl::{self as wire, FrameReader, Header, IdPairs, Kind, Value};
use appos_proto::fileio as fio;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

/// The hello event's protocol version.
pub const VERSION: i64 = 1;
/// Guest connections of one bridged name that wait for the App's open-pipe.
const QUEUED_MAX: usize = 4;
/// Bytes from the guest queued for an App that does not read; past this they are dropped.
const TO_APP_CAP: usize = 16 << 20;
/// fds one recvmsg takes; the App sends at most one per frame.
const FDS_MAX: usize = 4;

/// The test-build bridge the x86 case drives (loader/tests/cases/m6_07_ctl.c).
#[cfg(feature = "debug-switches")]
pub const TEST_PIPE: &str = "appos.ctltest";

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// A stream to the App's abstract socket, refused unless the listener is this uid.
fn connect(name: &str) -> Result<UnixStream, i32> {
    let (addr, len) = crate::gfxwire::abstract_addr(name)?;
    // SAFETY: no pointer arguments; the fd is owned at once.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(errno());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: addr is initialized and len covers it.
    if unsafe { libc::connect(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, len) } != 0 {
        return Err(errno());
    }
    if peer_uid(fd.as_raw_fd())? != unsafe { libc::getuid() } {
        return Err(libc::EACCES);
    }
    Ok(UnixStream::from(fd))
}

fn peer_uid(fd: RawFd) -> Result<u32, i32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut clen = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and clen are valid for the kernel to fill.
    let r = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut clen)
    };
    if r != 0 {
        return Err(errno());
    }
    Ok(cred.uid)
}

/// One frame, `fd` riding on its first byte. The whole frame goes out or an error.
fn send_frame(stream: &UnixStream, bytes: &[u8], fd: Option<RawFd>) -> Result<(), i32> {
    let mut sent = 0usize;
    let mut fd = fd;
    while sent < bytes.len() {
        let mut iov = libc::iovec { iov_base: bytes[sent..].as_ptr() as *mut libc::c_void, iov_len: bytes.len() - sent };
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut control = vec![0u8; space];
        // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            // SAFETY: control has room for one header and one fd (CMSG_SPACE above).
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut RawFd, fd);
            }
        }
        // SAFETY: msg describes memory valid for the call.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        // The fd went with the first byte the kernel took.
        fd = None;
        sent += n as usize;
    }
    Ok(())
}

/// Bytes and any fds of one recvmsg. Ok(0 bytes) is the App's end.
fn recv_some(stream: &UnixStream, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> Result<usize, i32> {
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE((FDS_MAX * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];
    loop {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: as in send_frame.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        // SAFETY: msg describes memory valid for the call.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let e = errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(e);
        }
        // SAFETY: walking the control buffer the kernel filled, within msg_controllen.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c) as *const RawFd;
                    let bytes = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for i in 0..bytes / std::mem::size_of::<RawFd>() {
                        fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        return Ok(n as usize);
    }
}

/// The App's connection: one writer at a time, frames whole.
pub struct Conn {
    name: String,
    stream: UnixStream,
    writer: Mutex<()>,
}

impl Conn {
    fn send(&self, header: &Header, fd: Option<&OwnedFd>) {
        let bytes = match wire::encode_frame(header) {
            Ok(bytes) => bytes,
            Err(class) => {
                eprintln!("appos-kernel: ctl @{}: frame not sent: {}", self.name, class.name());
                return;
            }
        };
        let _guard = self.writer.lock().expect("ctl writer");
        if let Err(e) = send_frame(&self.stream, &bytes, fd.map(|f| f.as_raw_fd())) {
            eprintln!("appos-kernel: ctl @{}: write: errno {e}", self.name);
        }
    }

    fn reply(&self, id: i64, result: Result<OwnedFd, i32>) {
        match result {
            Ok(fd) => self.send(&Header::ok_fd(id), Some(&fd)),
            Err(e) => self.send(&Header::err(id, e), None),
        }
    }
}

/// M6-11: a pipe name whose stream for the App is made by the service itself, at once,
/// instead of bridging one guest connection (`open-pipe` of it never waits).
pub trait PipeProvider: Send + Sync {
    /// The App's end of a new stream, or a positive errno for the reply.
    fn open(&self) -> Result<OwnedFd, i32>;
}

/// A bridged pipe name: the App's waiting request, or guest connections waiting for one.
#[derive(Default)]
struct Slot {
    waiting: Option<i64>,
    queued: VecDeque<(u64, OwnedFd)>,
}

/// The control channel of this instance.
pub struct Hub {
    conn: OnceLock<Arc<Conn>>,
    slots: Mutex<HashMap<String, Slot>>,
    providers: Mutex<HashMap<String, Arc<dyn PipeProvider>>>,
    serial: AtomicU64,
    dir: std::path::PathBuf,
    /// M7-05: the service's own requests waiting for the App's reply, by id.
    pending: Mutex<IdPairs<mpsc::Sender<Result<Vec<u8>, i32>>>>,
    /// M7-08: the guest's shared volume, for import / list-dir / export.
    files: OnceLock<Arc<crate::fileio::Files>>,
    /// M7-09: the instance's battery, for the App's `battery` messages.
    battery: OnceLock<Arc<crate::battery::Battery>>,
}

static HUB: OnceLock<Arc<Hub>> = OnceLock::new();

/// The instance's hub; the first call fixes the port directory.
pub fn hub() -> &'static Arc<Hub> {
    HUB.get_or_init(|| Arc::new(Hub::new(porttable::instance_dir())))
}

impl Hub {
    fn new(dir: std::path::PathBuf) -> Hub {
        Hub {
            conn: OnceLock::new(),
            slots: Mutex::new(HashMap::new()),
            providers: Mutex::new(HashMap::new()),
            serial: AtomicU64::new(1),
            dir,
            pending: Mutex::new(IdPairs::new()),
            files: OnceLock::new(),
            battery: OnceLock::new(),
        }
    }

    /// Whether the App is attached.
    pub fn attached(&self) -> bool {
        self.conn.get().is_some()
    }

    /// `pipe:name` from now on bridges to the App's `open-pipe name` (docs/12 §6.2).
    pub fn bridge(self: &Arc<Self>, gfx: &Gfx, name: &str) {
        self.bridge_as(gfx, name, false);
    }

    /// M7-04: as `bridge`, with every guest message checked as `appos.agent`'s.
    pub fn bridge_agent(self: &Arc<Self>, gfx: &Gfx) {
        self.bridge_as(gfx, agent::PIPE, true);
    }

    fn bridge_as(self: &Arc<Self>, gfx: &Gfx, name: &str, checked: bool) {
        self.slots.lock().expect("ctl slots").entry(name.to_string()).or_default();
        gfx.set_service(name, Arc::new(Bridge { hub: Arc::downgrade(self), name: name.to_string(), checked }));
    }

    /// `open-pipe name` from now on is answered by `provider` (M6-11).
    pub fn provide(&self, name: &str, provider: Arc<dyn PipeProvider>) {
        self.providers.lock().expect("ctl providers").insert(name.to_string(), provider);
    }

    /// M7-05: the App's answer to one DNS query (dns.rs), raw bytes in and out, waiting up
    /// to `wait`. ENOTCONN with no App, ETIMEDOUT when it does not answer in time, EPIPE when
    /// the connection ends first, the App's errno when it says one, EPROTO for a reply that
    /// is not a well-formed answer.
    pub fn resolve(&self, q: &[u8], wait: Duration) -> Result<Vec<u8>, i32> {
        let conn = self.conn.get().ok_or(libc::ENOTCONN)?;
        let (tx, rx) = mpsc::channel();
        let id = self.pending.lock().expect("ctl pending").alloc(tx);
        conn.send(&appos_proto::dns::query_request(id, q), None);
        match rx.recv_timeout(wait) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.pending.lock().expect("ctl pending").take(id);
                Err(libc::ETIMEDOUT)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(libc::EPIPE),
        }
    }

    /// A reply from the App: to the request of ours that waits for it, if any.
    fn replied(&self, header: &Header) {
        let waiting = self.pending.lock().expect("ctl pending").take(header.id);
        if let Some(tx) = waiting {
            let _ = tx.send(appos_proto::dns::answer_of(header));
        }
    }

    /// A small message of the App's (an event, `id` 0; the fd of one, if any, is closed).
    /// M7-09: `battery`, checked there; M8-02: `sensor`, checked in qemud.rs; others are no
    /// card's yet and are ignored.
    fn event(&self, header: &Header) {
        if let Kind::Event { name } = &header.kind {
            if name == appos_proto::battery::EVENT {
                if let Some(battery) = self.battery.get() {
                    battery.receive(header);
                }
            } else if name == appos_proto::sensor::SAMPLE {
                crate::qemud::sensors().sample(header);
            } else if name == appos_proto::sensor::AVAILABLE {
                crate::qemud::sensors().announce(header);
            }
        }
    }

    /// The App is gone: every request of ours waiting ends now (EPIPE).
    fn abandon(&self) {
        drop(self.pending.lock().expect("ctl pending").drain());
    }

    /// A request of the App's, with the fd that came with its frame, if any (only `import`
    /// takes one; the others' is closed).
    fn request(&self, conn: &Arc<Conn>, header: &Header, fd: Option<OwnedFd>) {
        let Kind::Request { op } = &header.kind else { return };
        let id = header.id;
        match op.as_str() {
            "import" => self.import(conn, header, fd),
            "list-dir" => {
                let path = header.get("path").and_then(Value::as_str);
                let reply = match (self.files.get(), path) {
                    (None, _) => Header::err(id, libc::ENOENT),
                    (_, None) => Header::err(id, libc::EINVAL),
                    (Some(files), Some(path)) => match files.list(path) {
                        Ok((entries, skipped, cut)) => {
                            let mut h = fio::list_reply(id, path, &entries, skipped);
                            if cut {
                                for (k, v) in h.fields.iter_mut() {
                                    if k == "more" {
                                        *v = Value::Bool(true);
                                    }
                                }
                            }
                            h
                        }
                        Err(e) => Header::err(id, e),
                    },
                };
                conn.send(&reply, None);
            }
            "export" => {
                let path = header.get("path").and_then(Value::as_str);
                match (self.files.get(), path) {
                    (None, _) => conn.send(&Header::err(id, libc::ENOENT), None),
                    (_, None) => conn.send(&Header::err(id, libc::EINVAL), None),
                    (Some(files), Some(path)) => match files.export(path) {
                        Ok((name, size, fd)) => conn.send(&fio::export_reply(id, &name, size), Some(&fd)),
                        Err(e) => conn.send(&Header::err(id, e), None),
                    },
                }
            }
            "open-local" => {
                let proto = header.get("proto").and_then(Value::as_str);
                let port = header.get("port").and_then(Value::as_i64);
                conn.reply(id, self.open_local(proto, port));
            }
            "open-pipe" => {
                let name = header.get("name").and_then(Value::as_str).unwrap_or("");
                if let Some(result) = self.open_pipe(name, id) {
                    conn.reply(id, result);
                }
            }
            _ => conn.reply(id, Err(libc::ENOSYS)),
        }
    }

    /// M7-08: `import name` with the App's fd, copied on a thread of its own; its reply
    /// comes when the file is in place.
    fn import(&self, conn: &Arc<Conn>, header: &Header, fd: Option<OwnedFd>) {
        let id = header.id;
        let (Some(files), Some(name), Some(src)) =
            (self.files.get().cloned(), header.get("name").and_then(Value::as_str), fd)
        else {
            let e = if self.files.get().is_none() { libc::ENOENT } else { libc::EINVAL };
            return conn.send(&Header::err(id, e), None);
        };
        if !files.begin_import() {
            return conn.send(&Header::err(id, libc::EBUSY), None);
        }
        let (conn, name, slot) = (conn.clone(), name.to_string(), files.clone());
        let spawned = std::thread::Builder::new().name("ctl-import".into()).spawn(move || {
            let reply = match files.import(&name, src) {
                Ok((written, size)) => fio::import_reply(id, &written, size),
                Err(e) => Header::err(id, e),
            };
            files.done_import();
            conn.send(&reply, None);
        });
        if spawned.is_err() {
            slot.done_import();
        }
    }

    /// docs/12 §4.8: a stream to the guest's listener on TCP `port`; ECONNREFUSED when
    /// nobody listens there.
    fn open_local(&self, proto: Option<&str>, port: Option<i64>) -> Result<OwnedFd, i32> {
        match proto {
            Some("tcp") => {}
            Some(_) => return Err(libc::EPROTONOSUPPORT),
            None => return Err(libc::EINVAL),
        }
        let port = match port {
            Some(p) if (1..=65535).contains(&p) => p as u16,
            _ => return Err(libc::EINVAL),
        };
        porttable::connect_listener(&self.dir, port)
    }

    /// None: the reply waits for the guest.
    fn open_pipe(&self, name: &str, id: i64) -> Option<Result<OwnedFd, i32>> {
        let provider = self.providers.lock().expect("ctl providers").get(name).cloned();
        if let Some(provider) = provider {
            return Some(provider.open());
        }
        let mut slots = self.slots.lock().expect("ctl slots");
        let Some(slot) = slots.get_mut(name) else { return Some(Err(libc::ENOENT)) };
        if slot.waiting.is_some() {
            return Some(Err(libc::EBUSY));
        }
        if let Some((_, fd)) = slot.queued.pop_front() {
            return Some(Ok(fd));
        }
        slot.waiting = Some(id);
        None
    }

    /// A guest connected to `pipe:name`: the App's end of it goes to the App's waiting
    /// request, or waits for one. Err(EBUSY) when too many already wait.
    fn guest_connected(&self, name: &str, app_end: OwnedFd) -> Result<u64, i32> {
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut slots = self.slots.lock().expect("ctl slots");
        let slot = slots.get_mut(name).ok_or(libc::ENOENT)?;
        if let Some(id) = slot.waiting.take() {
            drop(slots);
            match self.conn.get() {
                Some(conn) => conn.reply(id, Ok(app_end)),
                None => return Err(libc::ECONNREFUSED),
            }
            return Ok(serial);
        }
        if slot.queued.len() >= QUEUED_MAX {
            return Err(libc::EBUSY);
        }
        slot.queued.push_back((serial, app_end));
        Ok(serial)
    }

    /// The guest closed a connection the App never took: it is not handed out any more.
    fn guest_closed(&self, name: &str, serial: u64) {
        if let Some(slot) = self.slots.lock().expect("ctl slots").get_mut(name) {
            slot.queued.retain(|(s, _)| *s != serial);
        }
    }

    fn serve(&self, conn: Arc<Conn>) {
        let mut reader = FrameReader::new();
        let mut buf = vec![0u8; 16 << 10];
        let mut fds: Vec<OwnedFd> = Vec::new();
        loop {
            match recv_some(&conn.stream, &mut buf, &mut fds) {
                Ok(0) => {
                    eprintln!("appos-kernel: ctl @{}: closed", conn.name);
                    return;
                }
                Ok(n) => reader.push(&buf[..n]),
                Err(e) => {
                    eprintln!("appos-kernel: ctl @{}: read: errno {e}", conn.name);
                    return;
                }
            }
            loop {
                match reader.next() {
                    None => break,
                    Some(Err(class)) => {
                        eprintln!("appos-kernel: ctl @{}: bad frame: {}", conn.name, class.name());
                        return;
                    }
                    Some(Ok(header)) => {
                        // The App's fds belong to the frame they came with.
                        let mut got = std::mem::take(&mut fds);
                        if header.fd != (got.len() == 1) {
                            if let Kind::Request { .. } = header.kind {
                                conn.reply(header.id, Err(libc::EPROTO));
                            }
                            continue;
                        }
                        let fd = got.pop();
                        match header.kind {
                            Kind::Reply { .. } => self.replied(&header),
                            Kind::Event { .. } => self.event(&header),
                            Kind::Request { .. } => self.request(&conn, &header, fd),
                        }
                    }
                }
            }
        }
    }
}

/// `--ctl-host=NAME`: connect to the App, say hello, and serve it on a thread of its
/// own. The machine ends when the connection does. Err: no control channel (the App is not
/// listening, or the listener is not this uid); the instance runs without one.
pub fn attach(inst: &Arc<Instance>, name: &str) -> Result<(), String> {
    let stream = connect(name).map_err(|e| format!("connect: errno {e}"))?;
    let conn = Arc::new(Conn { name: name.to_string(), stream, writer: Mutex::new(()) });
    let hub = hub().clone();
    if hub.conn.set(conn.clone()).is_err() {
        return Err("already attached".into());
    }
    #[cfg(feature = "debug-switches")]
    hub.bridge(&inst.storage.gfx, TEST_PIPE);
    // M7-04 (docs/12 §5.2): the guest agent's channel, checked message by message.
    hub.bridge_agent(&inst.storage.gfx);
    // M6-11 (docs/12 §11.1): the guest's clipboard, for the App's open-pipe clipboard.
    hub.provide(crate::clipboard::PIPE, inst.storage.gfx.clipboard().clone());
    // M8-01 (docs/12 §11.3): the guest's PCM output, for the App's open-pipe appos.pcm.
    hub.provide(crate::snd::PIPE, inst.storage.snd.clone());
    // M7-08 (docs/12 §8.4): the shared volume as init sees it, looked up per request.
    let storage = Arc::downgrade(&inst.storage);
    let _ = hub.files.set(Arc::new(crate::fileio::Files::new(Box::new(move || {
        storage.upgrade()?.host_path("/data/media/0")
    }))));
    // M7-09 (docs/12 §11.2): the App's readings of the host battery, after the hello.
    let _ = hub.battery.set(inst.storage.battery.clone());
    // M8-02 (docs/12 §11.4): sensor-ctl events go to the App (once it said it has an
    // accelerometer).
    let to_app = Arc::downgrade(&conn);
    crate::qemud::sensors().attach(Box::new(move |h: &Header| {
        if let Some(conn) = to_app.upgrade() {
            conn.send(h, None);
        }
    }));
    conn.send(
        &Header::event("hello", vec![
            ("version".into(), Value::Int(VERSION)),
            ("pid".into(), Value::Int(i64::from(std::process::id()))),
        ]),
        None,
    );
    let weak: Weak<Instance> = Arc::downgrade(inst);
    std::thread::Builder::new()
        .name("ctl".into())
        .spawn(move || {
            hub.serve(conn);
            hub.abandon();
            if let Some(inst) = weak.upgrade() {
                inst.stop("the App's control connection closed");
            }
        })
        .map_err(|e| format!("no thread: {e}"))?;
    Ok(())
}

/// M9-07: tells the App over the authenticated control channel that the guest's init/CAP_SYS_BOOT
/// caller ended the machine via a clean `reboot(2)` power-off/halt/restart, so the shell App can
/// distinguish guest-initiated shutdown from an unexpected crash without relying on guest kmsg.
pub fn notify_shutdown(kind: &str) {
    if let Some(conn) = hub().conn.get() {
        conn.send(
            &Header::event("shutdown", vec![("kind".into(), Value::Str(kind.into()))]),
            None,
        );
    }
}

// ---------------------------------------------------------------------------------
// open-pipe: a guest pipe bridged to a socketpair whose other end the App gets.

struct Bridge {
    hub: Weak<Hub>,
    name: String,
    /// M7-04: guest bytes are `appos.agent` messages, checked (see the module comment).
    checked: bool,
}

/// One checked connection's reader, and the guest it hangs up.
struct Check {
    reader: agent::GuestReader,
    tx: GuestTx,
    /// Held while whole frames go to the guest (the App's, the service's own).
    lane: Arc<Mutex<()>>,
    /// The connection said hello and was handed to the media notifications.
    agent: bool,
}

/// M7-07: the App's bytes to a checked connection, cut into whole frames (a u32le length
/// and that many bytes), so that the service's own frames go between them. A length past
/// any frame's goes on unframed: the guest's reader takes it as the bad frame it is.
struct HostFramer {
    held: Vec<u8>,
    raw: bool,
}

impl HostFramer {
    const FRAME_MAX: usize = 1 << 16;

    fn new() -> HostFramer {
        HostFramer { held: Vec::new(), raw: false }
    }

    /// What of `data` (after what was held) can go now.
    fn push(&mut self, data: &[u8]) -> Vec<u8> {
        if self.raw {
            return data.to_vec();
        }
        self.held.extend_from_slice(data);
        let mut at = 0;
        while self.held.len() - at >= 4 {
            let n = u32::from_le_bytes(self.held[at..at + 4].try_into().unwrap()) as usize;
            if n > Self::FRAME_MAX {
                self.raw = true;
                return std::mem::take(&mut self.held);
            }
            if self.held.len() - at < 4 + n {
                break;
            }
            at += 4 + n;
        }
        let rest = self.held.split_off(at);
        std::mem::replace(&mut self.held, rest)
    }
}

struct BridgeEnd {
    hub: Weak<Hub>,
    name: String,
    serial: AtomicU64,
    to_app: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    queued: Arc<AtomicU64>,
    check: Option<Mutex<Check>>,
}

impl BridgeEnd {
    /// The checked path: whole whitelisted messages go on, re-encoded; the first bad one
    /// hangs the guest up and ends this connection on the App's side.
    fn from_guest_checked(&self, check: &Mutex<Check>, data: &[u8]) {
        let mut check = check.lock().expect("ctl check");
        if check.reader.poisoned() {
            return;
        }
        let mut out = Vec::new();
        check.reader.push(data, &mut out);
        for item in out {
            match item {
                Ok(msg) => {
                    if matches!(msg, agent::GuestMsg::Hello { .. }) && !check.agent {
                        check.agent = true;
                        let (tx, lane) = (check.tx.clone(), check.lane.clone());
                        crate::fuse::media().agent_hello(
                            self.serial.load(Ordering::Relaxed),
                            Arc::new(move |frame: &[u8]| {
                                let _held = lane.lock().expect("ctl lane");
                                tx.send(frame) == frame.len()
                            }),
                        );
                    }
                    self.forward(&agent::encode_guest(&msg));
                }
                Err(bad) => {
                    let serial = self.serial.load(Ordering::Relaxed);
                    crate::fuse::media().agent_gone(serial);
                    eprintln!("appos-kernel: agent: guest connection #{serial} hung up: {bad:?}");
                    // M7-12: the App's side is cut first, then the guest's. A connection
                    // still queued for the App leaves the queue, and its stream to the App
                    // ends, before the guest can read EOF: whatever the guest (or anyone
                    // who watches it) does after the hang-up, open-pipe never hands this
                    // connection out (m7_04_queued CHECK 5).
                    self.to_app.lock().expect("ctl bridge").take();
                    if let Some(hub) = self.hub.upgrade() {
                        hub.guest_closed(&self.name, serial);
                    }
                    check.tx.hang_up();
                    return;
                }
            }
        }
    }

    fn forward(&self, data: &[u8]) {
        if let Some(tx) = self.to_app.lock().expect("ctl bridge").as_ref() {
            if self.queued.load(Ordering::Relaxed) as usize + data.len() > TO_APP_CAP {
                return;
            }
            self.queued.fetch_add(data.len() as u64, Ordering::Relaxed);
            let _ = tx.send(data.to_vec());
        }
    }
}

impl Endpoint for BridgeEnd {
    fn from_guest(&self, data: &[u8]) {
        match &self.check {
            Some(check) => self.from_guest_checked(check, data),
            None => self.forward(data),
        }
    }
    fn closed(&self) {
        if self.check.is_some() {
            crate::fuse::media().agent_gone(self.serial.load(Ordering::Relaxed));
        }
        // The writer drains what is queued, then shuts its end: the App reads EOF.
        self.to_app.lock().expect("ctl bridge").take();
        if let Some(hub) = self.hub.upgrade() {
            hub.guest_closed(&self.name, self.serial.load(Ordering::Relaxed));
        }
    }
}

fn socketpair() -> Result<(OwnedFd, OwnedFd), i32> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: fds has room for the two descriptors.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(errno());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

impl Service for Bridge {
    fn connect(&self, _args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        let hub = self.hub.upgrade().ok_or(libc::ECONNREFUSED)?;
        if !hub.attached() {
            return Err(libc::ECONNREFUSED);
        }
        let (app_end, mine) = socketpair()?;
        let stream = UnixStream::from(mine);
        let mut writer = stream.try_clone().map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let mut reader = stream;
        let (to_app, queue) = mpsc::channel::<Vec<u8>>();
        let queued = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(Mutex::new(()));
        let check = self.checked.then(|| {
            Mutex::new(Check { reader: agent::GuestReader::new(), tx: tx.clone(), lane: lane.clone(), agent: false })
        });
        let checked = self.checked;
        let end = Arc::new(BridgeEnd {
            hub: self.hub.clone(),
            name: self.name.clone(),
            serial: AtomicU64::new(0),
            to_app: Mutex::new(Some(to_app)),
            queued: queued.clone(),
            check,
        });
        let serial = hub.guest_connected(&self.name, app_end)?;
        end.serial.store(serial, Ordering::Relaxed);
        std::thread::Builder::new()
            .name("ctl-pipe-out".into())
            .spawn(move || {
                for data in queue {
                    queued.fetch_sub(data.len() as u64, Ordering::Relaxed);
                    if writer.write_all(&data).is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown(std::net::Shutdown::Write);
            })
            .map_err(|_| libc::EAGAIN)?;
        std::thread::Builder::new()
            .name("ctl-pipe-in".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 << 10];
                let mut framer = HostFramer::new();
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) if checked => {
                            let whole = framer.push(&buf[..n]);
                            if !whole.is_empty() {
                                let _held = lane.lock().expect("ctl lane");
                                tx.send(&whole);
                            }
                        }
                        Ok(n) => {
                            tx.send(&buf[..n]);
                        }
                    }
                }
                tx.hang_up();
            })
            .map_err(|_| libc::EAGAIN)?;
        Ok(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_proto::ctl::ErrorClass;
    use std::os::unix::net::UnixListener;

    fn read_header(stream: &UnixStream) -> (Header, Option<OwnedFd>) {
        let mut reader = FrameReader::new();
        let mut fds = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(next) = reader.next() {
                return (next.expect("frame"), fds.pop());
            }
            let n = recv_some(stream, &mut buf, &mut fds).expect("recv");
            assert!(n > 0, "eof");
            reader.push(&buf[..n]);
        }
    }

    fn pair() -> (Arc<Conn>, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        (Arc::new(Conn { name: "t".into(), stream: a, writer: Mutex::new(()) }), b)
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("appos-ctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn request(op: &str, id: i64, args: Vec<(&str, Value)>) -> Header {
        Header::request(id, op, args.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[test]
    fn open_local_connects_to_the_listener_path() {
        let dir = temp_dir("local");
        let hub = Arc::new(Hub::new(dir.clone()));
        let listener = UnixListener::bind(dir.join("t5555")).unwrap();
        let (conn, app) = pair();
        hub.request(&conn, &request("open-local", 3, vec![("proto", Value::Str("tcp".into())), ("port", Value::Int(5555))]), None);
        let (h, fd) = read_header(&app);
        assert_eq!(h, Header::ok_fd(3));
        let mut ours = UnixStream::from(fd.expect("fd"));
        let (mut theirs, _) = listener.accept().unwrap();
        ours.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        theirs.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        // Nobody on the port, a bad port, another protocol, an unknown op.
        for (args, want) in [
            (vec![("proto", Value::Str("tcp".into())), ("port", Value::Int(5556))], libc::ECONNREFUSED),
            (vec![("proto", Value::Str("tcp".into())), ("port", Value::Int(0))], libc::EINVAL),
            (vec![("proto", Value::Str("tcp".into())), ("port", Value::Int(65536))], libc::EINVAL),
            (vec![("proto", Value::Str("udp".into())), ("port", Value::Int(5555))], libc::EPROTONOSUPPORT),
            (vec![("port", Value::Int(5555))], libc::EINVAL),
        ] {
            hub.request(&conn, &request("open-local", 4, args), None);
            let (h, fd) = read_header(&app);
            assert_eq!(h, Header::err(4, want));
            assert!(fd.is_none());
        }
        // A bound path nobody listens on refuses as well.
        drop(listener);
        hub.request(&conn, &request("open-local", 5, vec![("proto", Value::Str("tcp".into())), ("port", Value::Int(5555))]), None);
        assert_eq!(read_header(&app).0, Header::err(5, libc::ECONNREFUSED));
        hub.request(&conn, &request("frobnicate", 6, vec![]), None);
        assert_eq!(read_header(&app).0, Header::err(6, libc::ENOSYS));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_pipe_waits_and_queues() {
        let hub = Arc::new(Hub::new(temp_dir("pipe")));
        hub.slots.lock().unwrap().insert("p".into(), Slot::default());
        let (conn, app) = pair();
        let _ = hub.conn.set(conn.clone());
        // Unknown name.
        hub.request(&conn, &request("open-pipe", 1, vec![("name", Value::Str("nope".into()))]), None);
        assert_eq!(read_header(&app).0, Header::err(1, libc::ENOENT));
        // The App first: the reply waits for the guest; a second request is EBUSY.
        hub.request(&conn, &request("open-pipe", 2, vec![("name", Value::Str("p".into()))]), None);
        hub.request(&conn, &request("open-pipe", 3, vec![("name", Value::Str("p".into()))]), None);
        assert_eq!(read_header(&app).0, Header::err(3, libc::EBUSY));
        let (a, mut b) = UnixStream::pair().unwrap();
        hub.guest_connected("p", OwnedFd::from(a)).unwrap();
        let (h, fd) = read_header(&app);
        assert_eq!(h, Header::ok_fd(2));
        let mut got = UnixStream::from(fd.unwrap());
        b.write_all(b"x").unwrap();
        let mut one = [0u8; 1];
        got.read_exact(&mut one).unwrap();
        assert_eq!(&one, b"x");
        // The guest first: queued, handed out at once; a closed one is not handed out.
        let (c, _c2) = UnixStream::pair().unwrap();
        let first = hub.guest_connected("p", OwnedFd::from(c)).unwrap();
        let (d, _d2) = UnixStream::pair().unwrap();
        let second = hub.guest_connected("p", OwnedFd::from(d)).unwrap();
        hub.guest_closed("p", first);
        assert_eq!(hub.slots.lock().unwrap()["p"].queued.len(), 1);
        assert_eq!(hub.slots.lock().unwrap()["p"].queued[0].0, second);
        hub.request(&conn, &request("open-pipe", 4, vec![("name", Value::Str("p".into()))]), None);
        let (h, fd) = read_header(&app);
        assert_eq!(h, Header::ok_fd(4));
        assert!(fd.is_some());
        // At most QUEUED_MAX wait.
        for _ in 0..QUEUED_MAX {
            let (e, _) = UnixStream::pair().unwrap();
            hub.guest_connected("p", OwnedFd::from(e)).unwrap();
        }
        let (f, _) = UnixStream::pair().unwrap();
        assert_eq!(hub.guest_connected("p", OwnedFd::from(f)), Err(libc::EBUSY));
    }

    #[test]
    fn serve_ends_on_close_and_on_a_bad_frame() {
        let hub = Arc::new(Hub::new(temp_dir("serve")));
        let (conn, mut app) = pair();
        let worker = {
            let hub = hub.clone();
            let conn = conn.clone();
            std::thread::spawn(move || hub.serve(conn))
        };
        app.write_all(&wire::encode_frame(&request("nope", 9, vec![])).unwrap()).unwrap();
        assert_eq!(read_header(&app).0, Header::err(9, libc::ENOSYS));
        app.write_all(&[0, 0, 0, 0]).unwrap();
        worker.join().unwrap();
        let (conn, app) = pair();
        let worker = std::thread::spawn(move || hub.serve(conn));
        drop(app);
        worker.join().unwrap();
    }

    #[test]
    fn connect_refuses_absent_listener() {
        assert!(connect("appos.ctl.test-absent").is_err());
        assert_eq!(connect("bad/name").err(), Some(libc::EINVAL));
    }

    #[test]
    fn error_class_is_reported_by_name() {
        assert_eq!(ErrorClass::Length.name(), "length");
    }

    // M7-08: import with the App's fd (the reply once the copy is done, from its own
    // thread), list-dir, export with a read-only fd; the errors of each without a volume or
    // without the fd.
    #[test]
    fn import_list_export_through_requests() {
        let root = temp_dir("files");
        std::fs::create_dir_all(root.join("Download")).unwrap();
        let hub = Arc::new(Hub::new(temp_dir("files-ports")));
        let (conn, app) = pair();
        hub.request(&conn, &request("list-dir", 1, vec![("path", Value::Str("".into()))]), None);
        assert_eq!(read_header(&app).0, Header::err(1, libc::ENOENT));
        let r = root.to_str().unwrap().to_string();
        let _ = hub.files.set(Arc::new(crate::fileio::Files::new(Box::new(move || Some(r.clone())))));
        let (src, mut feed) = UnixStream::pair().unwrap();
        feed.write_all(b"guest bytes").unwrap();
        drop(feed);
        hub.request(&conn, &request("import", 2, vec![("name", Value::Str("x.txt".into()))]), Some(OwnedFd::from(src)));
        assert_eq!(read_header(&app).0, fio::import_reply(2, "x.txt", 11));
        hub.request(&conn, &request("import", 3, vec![("name", Value::Str("x.txt".into()))]), None);
        assert_eq!(read_header(&app).0, Header::err(3, libc::EINVAL));
        hub.request(&conn, &request("list-dir", 4, vec![("path", Value::Str("Download".into()))]), None);
        let (h, fd) = read_header(&app);
        assert!(fd.is_none());
        let (entries, more, skipped) = fio::parse_list_reply(&h).expect("listing");
        assert_eq!((entries.len(), more, skipped), (1, false, 0));
        assert_eq!((entries[0].name.as_str(), entries[0].size), ("x.txt", 11));
        hub.request(&conn, &request("export", 5, vec![("path", Value::Str("Download/x.txt".into()))]), None);
        let (h, fd) = read_header(&app);
        assert_eq!(h, fio::export_reply(5, "x.txt", 11));
        let mut got = String::new();
        std::fs::File::from(fd.expect("fd")).read_to_string(&mut got).unwrap();
        assert_eq!(got, "guest bytes");
        hub.request(&conn, &request("export", 6, vec![("path", Value::Str("../x".into()))]), None);
        assert_eq!(read_header(&app).0, Header::err(6, libc::EINVAL));
        hub.request(&conn, &request("export", 7, vec![]), None);
        assert_eq!(read_header(&app).0, Header::err(7, libc::EINVAL));
        let _ = std::fs::remove_dir_all(&root);
    }

    // M7-12 (m7_04_queued CHECK 5): a checked connection still queued for the App leaves
    // the queue, and its stream to the App ends, before the guest is hung up. The test holds
    // the slot table while the bad frame comes in: the hang-up must wait for it.
    #[test]
    fn bad_frame_unqueues_before_the_guest_is_hung_up() {
        let hub = Arc::new(Hub::new(temp_dir("hangup")));
        hub.slots.lock().unwrap().insert(agent::PIPE.into(), Slot::default());
        let (app_end, _guest_side) = UnixStream::pair().unwrap();
        let serial = hub.guest_connected(agent::PIPE, OwnedFd::from(app_end)).unwrap();
        let tx = GuestTx::detached();
        let (to_app, _queue) = mpsc::channel::<Vec<u8>>();
        let end = Arc::new(BridgeEnd {
            hub: Arc::downgrade(&hub),
            name: agent::PIPE.into(),
            serial: AtomicU64::new(serial),
            to_app: Mutex::new(Some(to_app)),
            queued: Arc::new(AtomicU64::new(0)),
            check: Some(Mutex::new(Check {
                reader: agent::GuestReader::new(),
                tx: tx.clone(),
                lane: Arc::new(Mutex::new(())),
                agent: false,
            })),
        });
        let held = hub.slots.lock().unwrap();
        let worker = {
            let end = end.clone();
            std::thread::spawn(move || {
                let body = br#"{"type":"install"}"#;
                end.from_guest(&[&(body.len() as u32).to_le_bytes()[..], body].concat());
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!tx.hung_up(), "the guest was hung up while the App could still be handed it");
        drop(held);
        worker.join().unwrap();
        assert!(tx.hung_up());
        assert!(end.to_app.lock().unwrap().is_none());
        assert!(hub.slots.lock().unwrap()[agent::PIPE].queued.iter().all(|(s, _)| *s != serial));
    }

    // M7-07: the App's frames stay whole between the service's own.
    #[test]
    fn host_framer_cuts_whole_frames() {
        let frame = |body: &[u8]| [&(body.len() as u32).to_le_bytes()[..], body].concat();
        let (a, b) = (frame(b"{\"x\":1}"), frame(b"{}"));
        let stream = [a.clone(), b.clone()].concat();
        for cut in 0..=stream.len() {
            let mut f = HostFramer::new();
            let mut out = f.push(&stream[..cut]);
            let first = out.clone();
            assert!(first.is_empty() || first == a || first == stream, "{cut}");
            out.extend(f.push(&stream[cut..]));
            assert_eq!(out, stream);
        }
        let mut f = HostFramer::new();
        let huge = (1u32 << 20).to_le_bytes();
        assert_eq!(f.push(&huge[..2]), Vec::<u8>::new());
        assert_eq!(f.push(&huge[2..]), huge.to_vec());
        assert_eq!(f.push(b"abc"), b"abc".to_vec());
    }
}
