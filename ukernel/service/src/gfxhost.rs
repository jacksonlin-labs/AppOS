//! The guest graphics devices' host side when the shell App runs the backend (M3-06).
//!
//! `--gfx-host=NAME` (the shim passes it when the loader's environment has
//! APPOS_GFX_HOST) makes this instance attach to the App's abstract socket NAME before
//! any guest runs; without it, or when the App does not answer, M3-05's stubs stay. The
//! wire is `gfxwire.rs` / `gfx/entry/appos_gfx_wire.h`:
//! - one CONTROL connection: the address_space area memfd goes over with its header, so
//!   the backend reads guest-physical addresses from the same pages; goldfish_sync's
//!   waits go out as TRIGGER_WAIT and come back as TIMELINE_INC; GLProcessPipe's
//!   processes and refcount's last references are told as they happen.
//! - one PIPE connection per guest `opengles` pipe, the guest's bytes both ways.
//! - M4-01: right after HELLO the App says what display it gives the guest (DISPLAY);
//!   the density reaches the guest as `qemu.sf.lcd_density` over qemud's
//!   `boot-properties`, as the emulator tells it. The App's touches and keys come as
//!   INPUT records, one evdev event each, and go to `/dev/input/eventN` a SYN_REPORT
//!   at a time.
//! - M4-02: an INPUT record for device MACHINE (`u32::MAX`) of type EV_PWR, value 1, is
//!   the machine's power button, the App's 关机: `POWER_BUTTON` runs (`power::shutdown`).
//!
//! The vfs reactor hands guest bytes to `Endpoint::from_guest`, which must not block and
//! gets no backpressure; each pipe has a writer thread fed by an unbounded channel, and
//! a reader thread that queues the App's bytes for the guest through `GuestTx`.

use crate::evdev::{self, Input};
use crate::gfxdev::{Endpoint, Gfx, GuestTx, Service, SyncHost, TimelineRef};
use crate::gfxwire::{self, Header, Record, Records, Waits};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// M4-02: the INPUT device index of the machine itself, and the event type of its button.
pub const MACHINE: u32 = u32::MAX;
pub const EV_PWR: u16 = 0x16;

/// What the machine's power button does: main.rs sets it, to `power::shutdown`.
pub static POWER_BUTTON: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

/// An INPUT record that is the power button pressed.
fn power_press(a: u64, b: u64) -> bool {
    (a >> 32) as u32 == MACHINE && (a >> 16) as u16 == EV_PWR && b as i64 as i32 == 1
}

/// How long the App may take to bring the renderer up on the first attach.
const HELLO_TIMEOUT: Duration = Duration::from_secs(20);

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// A stream to the App's socket, refused unless the listener is this uid.
fn connect(name: &str) -> Result<UnixStream, i32> {
    let (addr, len) = gfxwire::abstract_addr(name)?;
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(errno());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let r = unsafe { libc::connect(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, len) };
    if r != 0 {
        return Err(errno());
    }
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut clen = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut clen,
        )
    };
    if r != 0 || cred.uid != unsafe { libc::getuid() } {
        return Err(libc::EACCES);
    }
    Ok(UnixStream::from(fd))
}

/// The header, with `fd` riding on it when given.
fn send_header(stream: &UnixStream, header: Header, fd: Option<RawFd>) -> Result<(), i32> {
    let bytes = header.encode();
    let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u8; space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(fd) = fd {
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut RawFd, fd);
        }
    }
    loop {
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if n == bytes.len() as isize {
            return Ok(());
        }
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        return Err(if n < 0 { errno() } else { libc::EIO });
    }
}

/// One instance's attachment to the App.
pub struct Host {
    name: String,
    token: u64,
    control: Mutex<UnixStream>,
    waits: Mutex<Waits<TimelineRef>>,
    puids: gfxwire::Puids,
    flags: u64,
}

impl Host {
    fn send(&self, record: Record) {
        let mut control = self.control.lock().expect("gfx control");
        if let Err(error) = control.write_all(&record.encode()) {
            eprintln!("appos-kernel: gfx host {}: control write: {error}", self.name);
        }
    }

    fn open_pipe(&self) -> Result<UnixStream, i32> {
        let stream = connect(&self.name)?;
        send_header(&stream, Header { kind: gfxwire::KIND_PIPE, arg: self.token }, None)?;
        Ok(stream)
    }

    pub fn flags(&self) -> u64 {
        self.flags
    }
}

/// The display the App gives the guest (REC_DISPLAY).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Display {
    pub width: u32,
    pub height: u32,
    pub density: u32,
}

/// What the emulator's `boot-properties` says for this display: qemu-props sets them
/// as they come (`qemu.*` without a `vendor.` prefix, device/generic/goldfish
/// qemu-props.cpp). `qemu.hw.mainkeys=0`: no hardware navigation keys, a navigation bar.
pub fn boot_properties(display: &Display) -> Vec<(String, String)> {
    vec![
        ("qemu.sf.lcd_density".into(), display.density.to_string()),
        ("qemu.hw.mainkeys".into(), "0".into()),
    ]
}

/// Attach the instance's devices to the App's backend at `name`. On success `opengles`,
/// `GLProcessPipe`, `refcount` and the sync host are the App's from now on, and so are
/// the guest's display density and its input devices' events.
pub fn attach(gfx: &Arc<Gfx>, input: &Arc<Input>, name: &str) -> Result<(Arc<Host>, Display), String> {
    let token = std::process::id();
    let area = gfx.area().map_err(|e| format!("address_space area: errno {}", -e))?;
    let stream = connect(name).map_err(|e| format!("connect @{name}: errno {e}"))?;
    send_header(&stream, Header { kind: gfxwire::KIND_CONTROL, arg: token as u64 }, Some(area.as_raw_fd()))
        .map_err(|e| format!("control header: errno {e}"))?;
    stream.set_read_timeout(Some(HELLO_TIMEOUT)).map_err(|e| format!("timeout: {e}"))?;
    let mut hello = [0u8; gfxwire::RECORD_SIZE];
    (&stream).read_exact(&mut hello).map_err(|e| format!("no HELLO: {e}"))?;
    let hello = Record::decode(&hello).filter(|r| r.ty == gfxwire::REC_HELLO).ok_or("bad HELLO")?;
    if hello.a != 0 {
        return Err(format!("backend refused: {}", hello.a as i64));
    }
    let mut shown = [0u8; gfxwire::RECORD_SIZE];
    (&stream).read_exact(&mut shown).map_err(|e| format!("no DISPLAY: {e}"))?;
    let shown = Record::decode(&shown).filter(|r| r.ty == gfxwire::REC_DISPLAY).ok_or("bad DISPLAY")?;
    let display = Display { width: shown.a as u32, height: shown.b as u32, density: shown.c as u32 };
    if display.width == 0 || display.height == 0 || display.density == 0 {
        return Err(format!("bad DISPLAY {display:?}"));
    }
    stream.set_read_timeout(None).map_err(|e| format!("timeout: {e}"))?;
    let reader = stream.try_clone().map_err(|e| format!("clone: {e}"))?;
    let host = Arc::new(Host {
        name: name.to_string(),
        token: token as u64,
        control: Mutex::new(stream),
        waits: Mutex::new(Waits::new()),
        puids: gfxwire::Puids::new(token),
        flags: hello.b,
    });
    let weak = Arc::downgrade(&host);
    let input = input.clone();
    std::thread::Builder::new()
        .name("gfx-host-ctl".into())
        .spawn(move || control_loop(reader, weak, input))
        .map_err(|e| format!("thread: {e}"))?;
    gfx.set_service("qemud", Arc::new(crate::qemud::QemudService::with_properties(0, boot_properties(&display))));
    gfx.set_service("opengles", Arc::new(PipeService(host.clone())));
    gfx.set_service("GLProcessPipe", Arc::new(ProcessService(host.clone())));
    gfx.set_service("refcount", Arc::new(RefcountService(host.clone())));
    gfx.set_sync_host(host.clone());
    Ok((host, display))
}

/// INPUT records gathered per device until their SYN_REPORT, as a driver's
/// `input_event` calls are until its `input_sync`.
#[derive(Default)]
pub struct InputBatches {
    pending: Vec<(u32, Vec<evdev::Event>)>,
}

/// A batch never grows past this: a peer that never syncs loses what it sent.
const BATCH_MAX: usize = 512;

impl InputBatches {
    /// The record's event; the device's batch when this event ended it.
    pub fn push(&mut self, a: u64, b: u64) -> Option<(u32, Vec<evdev::Event>)> {
        let index = (a >> 32) as u32;
        let event = evdev::Event { ty: (a >> 16) as u16, code: a as u16, value: b as i64 as i32 };
        let at = match self.pending.iter().position(|(n, _)| *n == index) {
            Some(at) => at,
            None => {
                self.pending.push((index, Vec::new()));
                self.pending.len() - 1
            }
        };
        let batch = &mut self.pending[at].1;
        if batch.len() == BATCH_MAX {
            batch.clear();
        }
        batch.push(event);
        if event.ty == evdev::EV_SYN && event.code == evdev::SYN_REPORT {
            return Some(self.pending.swap_remove(at));
        }
        None
    }
}

fn control_loop(mut stream: UnixStream, host: std::sync::Weak<Host>, input: Arc<Input>) {
    let mut batches = InputBatches::default();
    let mut records = Records::default();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let Some(host) = host.upgrade() else { break };
        for record in records.push(&buf[..n]) {
            if record.ty == gfxwire::REC_TIMELINE_INC {
                let wait = host.waits.lock().expect("gfx waits").take(record.a);
                if let Some(timeline) = wait {
                    timeline.inc(record.b as u32);
                }
            } else if record.ty == gfxwire::REC_INPUT && (record.a >> 32) as u32 == MACHINE {
                if power_press(record.a, record.b) {
                    eprintln!("appos-kernel: gfx host: power button");
                    if let Some(press) = POWER_BUTTON.get() {
                        press();
                    }
                }
            } else if record.ty == gfxwire::REC_INPUT {
                if let Some((index, batch)) = batches.push(record.a, record.b) {
                    input.inject(index, &batch);
                }
            }
        }
    }
    eprintln!("appos-kernel: gfx host: control connection closed");
}

impl SyncHost for Host {
    fn trigger_wait(&self, glsync: u64, thread: u64, timeline: TimelineRef) {
        let id = self.waits.lock().expect("gfx waits").insert(timeline);
        self.send(Record::new(gfxwire::REC_TRIGGER_WAIT, glsync, thread, id));
    }
}

// ---------------------------------------------------------------------------------
// opengles: the guest's stream to a RenderChannel in the App.

struct Pipe {
    to_app: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
}

impl Endpoint for Pipe {
    fn from_guest(&self, data: &[u8]) {
        if let Some(tx) = self.to_app.lock().expect("gfx pipe").as_ref() {
            let _ = tx.send(data.to_vec());
        }
    }
    fn closed(&self) {
        // The writer drains what is queued, then shuts the stream: the render thread ends.
        self.to_app.lock().expect("gfx pipe").take();
    }
}

struct PipeService(Arc<Host>);

impl Service for PipeService {
    fn connect(&self, _args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        let stream = self.0.open_pipe()?;
        let mut writer = stream.try_clone().map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        let mut reader = stream;
        let (to_app, queue) = mpsc::channel::<Vec<u8>>();
        std::thread::Builder::new()
            .name("gfx-pipe-out".into())
            .spawn(move || {
                for data in queue {
                    if writer.write_all(&data).is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown(std::net::Shutdown::Both);
            })
            .map_err(|_| libc::EAGAIN)?;
        std::thread::Builder::new()
            .name("gfx-pipe-in".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 << 10];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            tx.send(&buf[..n]);
                        }
                    }
                }
                tx.hang_up();
            })
            .map_err(|_| libc::EAGAIN)?;
        Ok(Arc::new(Pipe { to_app: Mutex::new(Some(to_app)) }))
    }
}

// ---------------------------------------------------------------------------------
// GLProcessPipe: the guest writes int32 100 and reads its puid (ProcessPipe.cpp); the
// backend hears of the process, and cleans up after it when the pipe closes.

struct Process {
    host: Arc<Host>,
    tx: GuestTx,
    st: Mutex<(Vec<u8>, u64)>,
}

impl Endpoint for Process {
    fn from_guest(&self, data: &[u8]) {
        let mut st = self.st.lock().expect("gfx process");
        if st.1 != 0 {
            return;
        }
        st.0.extend_from_slice(data);
        if st.0.len() < 4 {
            return;
        }
        let puid = self.host.puids.next();
        st.1 = puid;
        drop(st);
        self.host.send(Record::new(gfxwire::REC_PROCESS_CREATE, puid, 0, 0));
        self.tx.send(&puid.to_le_bytes());
    }
    fn closed(&self) {
        let puid = self.st.lock().expect("gfx process").1;
        if puid != 0 {
            self.host.send(Record::new(gfxwire::REC_PROCESS_CLEANUP, puid, 0, 0));
        }
    }
}

struct ProcessService(Arc<Host>);

impl Service for ProcessService {
    fn connect(&self, _args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        Ok(Arc::new(Process { host: self.0.clone(), tx, st: Mutex::new((Vec::new(), 0)) }))
    }
}

// ---------------------------------------------------------------------------------
// refcount: gralloc opens one per imported ColorBuffer and writes its 4-byte handle; the
// close is the guest's last reference, which the backend gets as onLastColorBufferRef.

struct Refcount {
    host: Arc<Host>,
    got: Mutex<Vec<u8>>,
}

impl Endpoint for Refcount {
    fn from_guest(&self, data: &[u8]) {
        let mut got = self.got.lock().expect("gfx refcount");
        let room = 4usize.saturating_sub(got.len());
        got.extend_from_slice(&data[..data.len().min(room)]);
    }
    fn closed(&self) {
        let got = self.got.lock().expect("gfx refcount");
        if got.len() == 4 {
            let handle = u32::from_le_bytes([got[0], got[1], got[2], got[3]]);
            self.host.send(Record::new(gfxwire::REC_CB_CLOSE, handle as u64, 0, 0));
        }
    }
}

struct RefcountService(Arc<Host>);

impl Service for RefcountService {
    fn connect(&self, _args: &str, _tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        Ok(Arc::new(Refcount { host: self.0.clone(), got: Mutex::new(Vec::new()) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfxwire::{KIND_CONTROL, KIND_PIPE, RECORD_SIZE};
    use std::os::unix::net::UnixListener;

    /// A fake App: listen on an abstract name, as the backend does.
    fn listen(name: &str) -> UnixListener {
        let (addr, len) = gfxwire::abstract_addr(name).unwrap();
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0);
        unsafe {
            assert_eq!(libc::bind(raw, &addr as *const _ as *const libc::sockaddr, len), 0);
            assert_eq!(libc::listen(raw, 8), 0);
            UnixListener::from(OwnedFd::from_raw_fd(raw))
        }
    }

    fn read_header(stream: &mut UnixStream) -> (Header, Option<OwnedFd>) {
        let mut bytes = [0u8; gfxwire::HEADER_SIZE];
        let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr() as *mut libc::c_void, iov_len: bytes.len() };
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
        assert_eq!(n, bytes.len() as isize);
        let mut fd = None;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS {
                fd = Some(OwnedFd::from_raw_fd(std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const RawFd)));
            }
        }
        (Header::decode(&bytes).unwrap(), fd)
    }

    #[test]
    fn connect_refuses_absent_listener() {
        assert_eq!(connect("appos.test.nobody.here").err(), Some(libc::ECONNREFUSED));
        assert_eq!(connect("bad/name").err(), Some(libc::EINVAL));
    }

    #[test]
    fn header_carries_fd() {
        let name = format!("appos.test.hdr.{}", std::process::id());
        let listener = listen(&name);
        let client = connect(&name).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let memfd = unsafe { libc::memfd_create(c"t".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(memfd >= 0);
        assert_eq!(unsafe { libc::ftruncate(memfd, 8192) }, 0);
        send_header(&client, Header { kind: KIND_CONTROL, arg: 77 }, Some(memfd)).unwrap();
        let (header, fd) = read_header(&mut server);
        assert_eq!(header, Header { kind: KIND_CONTROL, arg: 77 });
        let fd = fd.expect("fd rides on the header");
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
        assert_eq!(st.st_size, 8192);
        unsafe { libc::close(memfd) };
    }

    /// The App answers HELLO; a TRIGGER_WAIT goes out and its TIMELINE_INC finds the wait;
    /// a pipe connection says PIPE with the same token.
    #[test]
    fn attach_hello_and_records() {
        let name = format!("appos.test.att.{}", std::process::id());
        let listener = listen(&name);
        let app = std::thread::spawn(move || {
            let (mut control, _) = listener.accept().unwrap();
            let (header, fd) = read_header(&mut control);
            assert_eq!(header.kind, KIND_CONTROL);
            assert!(fd.is_some());
            control.write_all(&Record::new(gfxwire::REC_HELLO, 0, gfxwire::HELLO_GLES, 0).encode()).unwrap();
            control.write_all(&Record::new(gfxwire::REC_DISPLAY, 480, 800, 240).encode()).unwrap();
            let mut rec = [0u8; RECORD_SIZE];
            control.read_exact(&mut rec).unwrap();
            let trigger = Record::decode(&rec).unwrap();
            assert_eq!((trigger.ty, trigger.a, trigger.b), (gfxwire::REC_TRIGGER_WAIT, 11, 22));
            control.write_all(&Record::new(gfxwire::REC_TIMELINE_INC, trigger.c, 1, 0).encode()).unwrap();
            let (mut pipe, _) = listener.accept().unwrap();
            let (ph, _) = read_header(&mut pipe);
            assert_eq!(ph, Header { kind: KIND_PIPE, arg: header.arg });
            let mut got = [0u8; 5];
            pipe.read_exact(&mut got).unwrap();
            pipe.write_all(b"pong").unwrap();
            (control, got)
        });
        let vfs = crate::vfs::Vfs::new(false).unwrap();
        let gfx = Gfx::new(vfs);
        let input = crate::evdev::Input::new();
        let (host, display) = attach(&gfx, &input, &name).unwrap();
        assert_eq!(host.flags(), gfxwire::HELLO_GLES);
        assert_eq!(display, Display { width: 480, height: 800, density: 240 });
        // No TimelineRef can be made outside gfxdev, so check the table's bookkeeping.
        let id = host.waits.lock().unwrap().len();
        assert_eq!(id, 0);
        host.send(Record::new(gfxwire::REC_TRIGGER_WAIT, 11, 22, 1));
        let mut stream = host.open_pipe().unwrap();
        stream.write_all(b"ping!").unwrap();
        let mut back = [0u8; 4];
        stream.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"pong");
        let (_control, got) = app.join().unwrap();
        assert_eq!(&got, b"ping!");
    }

    /// An App without DISPLAY is refused: the guest's density would be a guess.
    #[test]
    fn attach_needs_display() {
        let name = format!("appos.test.nodisp.{}", std::process::id());
        let listener = listen(&name);
        let app = std::thread::spawn(move || {
            let (mut control, _) = listener.accept().unwrap();
            let _ = read_header(&mut control);
            control.write_all(&Record::new(gfxwire::REC_HELLO, 0, 0, 0).encode()).unwrap();
            control.write_all(&Record::new(gfxwire::REC_DISPLAY, 480, 800, 0).encode()).unwrap();
            control
        });
        let gfx = Gfx::new(crate::vfs::Vfs::new(false).unwrap());
        let input = crate::evdev::Input::new();
        assert!(attach(&gfx, &input, &name).err().unwrap().contains("bad DISPLAY"));
        drop(app.join().unwrap());
    }

    fn rec_input(n: u32, ty: u16, code: u16, value: i32) -> (u64, u64) {
        ((u64::from(n) << 32) | (u64::from(ty) << 16) | u64::from(code), value as i64 as u64)
    }

    /// Records gather per device and leave as one batch at SYN_REPORT, values signed.
    #[test]
    fn input_batches_end_at_syn_report() {
        let mut b = InputBatches::default();
        let (a, v) = rec_input(1, evdev::EV_ABS, 0x39, -1);
        assert!(b.push(a, v).is_none());
        let (a, v) = rec_input(12, evdev::EV_KEY, 158, 1);
        assert!(b.push(a, v).is_none());
        let (a, v) = rec_input(1, evdev::EV_SYN, evdev::SYN_REPORT, 0);
        let (n, batch) = b.push(a, v).unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            batch,
            vec![
                evdev::Event { ty: evdev::EV_ABS, code: 0x39, value: -1 },
                evdev::Event { ty: evdev::EV_SYN, code: evdev::SYN_REPORT, value: 0 }
            ]
        );
        let (a, v) = rec_input(12, evdev::EV_SYN, evdev::SYN_REPORT, 0);
        let (n, batch) = b.push(a, v).unwrap();
        assert_eq!((n, batch.len()), (12, 2));
        assert_eq!(batch[0], evdev::Event { ty: evdev::EV_KEY, code: 158, value: 1 });
    }

    #[test]
    fn power_button_record() {
        let machine = |ty: u16, code: u16| (u64::from(MACHINE) << 32) | (u64::from(ty) << 16) | u64::from(code);
        assert!(power_press(machine(EV_PWR, 116), 1));
        assert!(!power_press(machine(EV_PWR, 116), 0));
        assert!(!power_press(machine(1, 116), 1));
        // The App's int -1 is the device index, as appos_gfx_input packs it.
        let packed = ((-1i32 as u32 as u64) << 32) | ((0x16u64 & 0xffff) << 16) | 116;
        assert!(power_press(packed, 1i32 as i64 as u64));
        assert!(!power_press((1u64 << 32) | (u64::from(EV_PWR) << 16), 1));
    }

    #[test]
    fn boot_properties_carry_density() {
        let props = boot_properties(&Display { width: 1080, height: 2400, density: 420 });
        assert!(props.contains(&("qemu.sf.lcd_density".into(), "420".into())));
        assert!(props.contains(&("qemu.hw.mainkeys".into(), "0".into())));
    }
}
