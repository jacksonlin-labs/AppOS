//! M8-01 (docs/12 §11.3, §6.2): sound output. `/dev/snd/controlC0` and `/dev/snd/pcmC0D0p`
//! (116:4 and 116:2, the reference AVD's numbers: research/capture/avd-api34-20261105-193305/
//! dev-ls-lRZ.txt) answer the guest audio HAL's libtinyalsav2, and the PCM it writes goes to the
//! shell App on the `appos.pcm` stream (`open-pipe appos.pcm`, ctl.rs's `PipeProvider`).
//!
//! The ABI, the PCM state machine and the stream header are `appos_proto::alsa`'s; this file is
//! the device around them:
//! - Nodes: found by rdev, as evdev's (a node at the guest path would shadow ueventd's mknod),
//!   with the uevents that make ueventd create `/dev/snd/*` (0660 system:audio, its ueventd.rc).
//! - controlC0: PVERSION, CARD_INFO, ELEM_LIST (zero controls), SUBSCRIBE_EVENTS, PCM_NEXT_DEVICE
//!   and PCM_INFO; ELEM_INFO is ENOENT. The HAL needs `mixer_open` to succeed (TinyalsaSink
//!   checks its Mixer), and with no controls tinyalsa asks nothing more.
//! - pcmC0D0p: one open at a time (one substream; a second open is EBUSY, as the kernel's is for
//!   tinyalsa's O_NONBLOCK open). mmap is refused (ENXIO) for the data area and for the status /
//!   control pages alike, so tinyalsa runs on SYNC_PTR. WRITEI_FRAMES copies the guest's frames
//!   into a ring of exactly the buffer's size; a writer blocks while the ring is full (or gets
//!   EAGAIN when its file is O_NONBLOCK at that moment, F_GETFL in the call's args[3]).
//! - Draining the ring (`Pump`, one thread per running PCM): whole frames move from the ring to
//!   the App's stream, nonblocking; hw_ptr advances by the frames that left the ring. With no App
//!   stream, or when the stream has taken nothing for longer than a period (the App frozen or not
//!   reading), the ring is drained by the wall clock instead and those frames are dropped, so the
//!   guest's AudioFlinger never waits on the App. Frames already started on the stream are always
//!   finished first, so the App never sees a torn frame.
//! - The stream: the App's `open-pipe appos.pcm` makes a new one (an older one is closed). Its
//!   first bytes are the 20-byte header of the PCM configuration that first sends on it; when the
//!   PCM is reconfigured (HW_PARAMS again, HW_FREE) or closed, that stream is closed, and the App
//!   opens a new one (docs/12 §6.2). The stream's send buffer is a few periods, so the App's
//!   blocking `AudioTrack.write` is the backpressure.
//!
//! Every ioctl argument is guest memory and untrusted; `alsa` decodes it without panicking and
//! the sizes read are fixed by the command, never by the guest. Log lines: the first call of
//! each command per instance (the HAL's actual ioctl set, for the card's trace), every call
//! under `--trace`, and one line per PCM close with the frames sent and dropped.
#![allow(dead_code)]

use crate::channel::{Call, Wait};
use crate::shm::NodeAttrs;
use crate::uevent::Device as UeventDevice;
use crate::uevent_io::Uevents;
use crate::vfs::{File, Mapping, MmapReq, OpenFile, Vfs};
use appos_proto::alsa::{self, Config, Pcm};
use appos_proto::{NODE_F_POLL_IDLE, NODE_F_SYNC};
use std::collections::{HashSet, VecDeque};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// The control-channel pipe name (docs/12 §6.2).
pub const PIPE: &str = "appos.pcm";
pub const SND_MAJOR: u32 = 116;
pub const CONTROL_MINOR: u32 = 4;
pub const PCM_PLAYBACK_MINOR: u32 = 2;
/// The `audio` group, owner of the AVD's nodes (system:audio).
const AID_SYSTEM: u32 = 1000;
const AID_AUDIO: u32 = 1005;
/// Guest memory one WRITEI_FRAMES step copies at most.
const COPY_MAX: usize = 64 << 10;
/// The pump's tick, bounded on both sides of half a period.
const TICK_MIN: Duration = Duration::from_millis(2);
const TICK_MAX: Duration = Duration::from_millis(20);
/// The longest a blocked writer sleeps before it looks again (a pump wakes it sooner).
const WAIT_MAX: Duration = Duration::from_millis(50);

/// CTL ioctls this file answers beyond `alsa`'s list.
const CTL_IOCTL_PCM_NEXT_DEVICE: u32 = 0x8004_5530;
const CTL_IOCTL_PCM_INFO: u32 = 0xC120_5531;
const CTL_IOCTL_PCM_PREFER_SUBDEVICE: u32 = 0x4004_5532;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

fn now_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec to fill.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
}

fn eventfd() -> OwnedFd {
    // SAFETY: plain syscall; the result is checked.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    assert!(fd >= 0, "snd: eventfd: {}", std::io::Error::last_os_error());
    // SAFETY: fd is a new descriptor we own.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn kick(fd: RawFd) {
    let one = 1u64.to_ne_bytes();
    // SAFETY: fd is an eventfd; 8 bytes are written from a valid buffer.
    unsafe { libc::write(fd, one.as_ptr().cast(), 8) };
}

fn unkick(fd: RawFd) {
    let mut b = [0u8; 8];
    // SAFETY: fd is a nonblocking eventfd; at most 8 bytes are read into b.
    unsafe { libc::read(fd, b.as_mut_ptr().cast(), 8) };
}

fn load<const N: usize>(call: &Call, arg: u64) -> Result<[u8; N], i64> {
    let mut b = [0u8; N];
    call.read_mem(arg, &mut b)?;
    Ok(b)
}

// -- the App's stream --------------------------------------------------------------------------

/// The service end of the App's `appos.pcm` stream.
struct Stream {
    fd: OwnedFd,
    /// The PCM session whose header went out first; None until one has sent.
    session: Option<u64>,
    /// Bytes taken off a ring (or the header) and not yet all on the stream: they go first.
    pending: VecDeque<u8>,
}

enum Sent {
    /// Everything pending went out.
    All,
    /// The stream is full.
    Full,
    /// The stream is gone (the App closed it).
    Gone,
}

impl Stream {
    fn flush(&mut self) -> Sent {
        while !self.pending.is_empty() {
            let (a, _) = self.pending.as_slices();
            // SAFETY: a is a valid slice; MSG_NOSIGNAL so a closed peer is EPIPE, not a signal.
            let n = unsafe {
                libc::send(self.fd.as_raw_fd(), a.as_ptr().cast(), a.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
            };
            if n > 0 {
                self.pending.drain(..n as usize);
                continue;
            }
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            return match e {
                libc::EINTR => continue,
                libc::EAGAIN => Sent::Full,
                _ => Sent::Gone,
            };
        }
        Sent::All
    }
}

// -- the card ----------------------------------------------------------------------------------

struct Shared {
    stream: Option<Stream>,
    /// Whether pcmC0D0p is open (one substream).
    busy: bool,
    /// Commands already logged once.
    seen: HashSet<(bool, u32)>,
}

/// The instance's sound card.
pub struct Snd {
    shared: Mutex<Shared>,
    sessions: AtomicU64,
    /// Frames on their way to the App and frames dropped, over the instance's life.
    sent_total: AtomicU64,
    dropped_total: AtomicU64,
}

impl Snd {
    pub fn new() -> Arc<Snd> {
        Arc::new(Snd {
            shared: Mutex::new(Shared { stream: None, busy: false, seen: HashSet::new() }),
            sessions: AtomicU64::new(1),
            sent_total: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
        })
    }

    /// The two nodes and their uevents. Called once, from `Storage::new`.
    pub fn register(self: &Arc<Self>, vfs: &Arc<Vfs>, uevents: &Uevents) {
        for (name, minor) in [("controlC0", CONTROL_MINOR), ("pcmC0D0p", PCM_PLAYBACK_MINOR)] {
            let attrs = NodeAttrs {
                path: format!("dev:snd/{name}"),
                link: Some(format!("/dev/snd/{name}")),
                mode: libc::S_IFCHR | 0o660,
                rdev: (SND_MAJOR << 8) | minor,
                uid: AID_SYSTEM,
                gid: AID_AUDIO,
                flags: NODE_F_SYNC | NODE_F_POLL_IDLE,
                dev: crate::storage::DEVTMPFS_DEV,
                ino: 0x20f00 + minor as u64,
                size: 0,
            };
            let snd = self.clone();
            let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
                if minor == CONTROL_MINOR {
                    Ok(Arc::new(Control { snd: snd.clone() }))
                } else {
                    PcmFile::open(&snd, flags)
                }
            };
            vfs.register(&attrs, Arc::new(open)).expect("snd node");
            uevents.add(UeventDevice {
                devpath: format!("{}/sound/card0/{name}", crate::uevent_io::VIRTUAL),
                subsystem: "sound".into(),
                major: SND_MAJOR,
                minor,
                devname: format!("snd/{name}"),
                devmode: None,
                devtype: None,
            });
        }
    }

    /// Frames sent toward the App and dropped so far (tests, diagnostics).
    pub fn totals(&self) -> (u64, u64) {
        (self.sent_total.load(Ordering::Relaxed), self.dropped_total.load(Ordering::Relaxed))
    }

    fn note(&self, call: &Call, pcm: bool, cmd: u32, result: i64) {
        #[cfg(feature = "debug-switches")]
        let trace = call.inst().trace.load(Ordering::Relaxed);
        #[cfg(not(feature = "debug-switches"))]
        let trace = {
            let _ = call;
            false
        };
        let first = self.shared.lock().expect("snd").seen.insert((pcm, cmd));
        if first || trace {
            let dev = if pcm { "pcmC0D0p" } else { "controlC0" };
            let name = match cmd {
                CTL_IOCTL_PCM_NEXT_DEVICE => "CTL_PCM_NEXT_DEVICE",
                CTL_IOCTL_PCM_INFO => "CTL_PCM_INFO",
                CTL_IOCTL_PCM_PREFER_SUBDEVICE => "CTL_PCM_PREFER_SUBDEVICE",
                _ => alsa::ioctl_name(cmd),
            };
            let when = if first { "first" } else { "trace" };
            eprintln!("appos-kernel: snd: {dev} ioctl {name} ({cmd:#x}) {when}: {result}");
        }
    }

    /// A PCM session ended (reconfigured, freed or closed): its stream ends with it.
    fn end_session(&self, session: u64) {
        let mut shared = self.shared.lock().expect("snd");
        if shared.stream.as_ref().is_some_and(|s| s.session == Some(session)) {
            shared.stream = None;
        }
    }

    /// Whole frames from `ring` toward the App for `session`. Ok(frames taken off the ring), or
    /// Err(()) when there is no stream for it (none, or one already used by another session,
    /// which is then closed so the App opens a new one) or the stream is full of earlier bytes.
    fn send(&self, session: u64, cfg: &Config, ring: &mut VecDeque<u8>) -> Result<u64, bool> {
        let mut shared = self.shared.lock().expect("snd");
        let Some(stream) = shared.stream.as_mut() else { return Err(false) };
        match stream.session {
            Some(s) if s != session => {
                shared.stream = None;
                return Err(false);
            }
            Some(_) => {}
            None => {
                stream.session = Some(session);
                stream.pending.extend(alsa::stream_header(cfg));
            }
        }
        match stream.flush() {
            Sent::All => {}
            Sent::Full => return Err(true),
            Sent::Gone => {
                shared.stream = None;
                return Err(false);
            }
        }
        let fb = cfg.frame_bytes() as usize;
        let take = (ring.len() / fb).min(cfg.period_frames as usize) * fb;
        stream.pending.extend(ring.drain(..take));
        if let Sent::Gone = stream.flush() {
            shared.stream = None;
        }
        Ok((take / fb) as u64)
    }
}

impl crate::ctl::PipeProvider for Snd {
    fn open(&self) -> Result<OwnedFd, i32> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: fds has room for the two descriptors.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        // SAFETY: two new descriptors we own.
        let (mine, app) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // A few periods in flight at most: the App's blocking AudioTrack.write is the brake. The
        // kernel doubles this and keeps its own floor.
        let sndbuf: libc::c_int = 32 << 10;
        // SAFETY: a valid int option on our own socket.
        unsafe {
            libc::setsockopt(
                mine.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        let mut shared = self.shared.lock().expect("snd");
        if shared.stream.is_some() {
            eprintln!("appos-kernel: snd: a new appos.pcm stream replaces the old one");
        }
        shared.stream = Some(Stream { fd: mine, session: None, pending: VecDeque::new() });
        Ok(app)
    }
}

// -- controlC0 ---------------------------------------------------------------------------------

struct Control {
    snd: Arc<Snd>,
}

impl Control {
    fn control(&self, call: &Call, cmd: u32, arg: u64) -> Result<i64, i64> {
        match cmd {
            alsa::CTL_IOCTL_PVERSION => call.write_mem(arg, &alsa::CTL_VERSION.to_le_bytes())?,
            alsa::CTL_IOCTL_CARD_INFO => call.write_mem(arg, &alsa::card_info())?,
            alsa::CTL_IOCTL_ELEM_LIST => {
                let mut b = load::<{ alsa::ELEM_LIST_SIZE }>(call, arg)?;
                alsa::elem_list(&mut b);
                call.write_mem(arg, &b)?;
            }
            alsa::CTL_IOCTL_ELEM_INFO => return Err(err(libc::ENOENT)),
            alsa::CTL_IOCTL_SUBSCRIBE_EVENTS => {
                // A negative value asks whether events are subscribed: they never are (no
                // controls, no events); anything else is taken and changes nothing.
                let v = i32::from_le_bytes(load::<4>(call, arg)?);
                if v < 0 {
                    call.write_mem(arg, &0i32.to_le_bytes())?;
                }
            }
            CTL_IOCTL_PCM_NEXT_DEVICE => {
                let v = i32::from_le_bytes(load::<4>(call, arg)?);
                let next: i32 = if v < 0 { 0 } else { -1 };
                call.write_mem(arg, &next.to_le_bytes())?;
            }
            CTL_IOCTL_PCM_INFO => {
                let b = load::<{ alsa::PCM_INFO_SIZE }>(call, arg)?;
                let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
                // device, subdevice, stream: only playback 0/0 exists.
                if word(0) != 0 || word(4) != 0 || word(8) != 0 {
                    return Err(err(libc::ENOENT));
                }
                call.write_mem(arg, &alsa::pcm_info())?;
            }
            CTL_IOCTL_PCM_PREFER_SUBDEVICE => {
                load::<4>(call, arg)?;
            }
            _ => return Err(err(libc::ENOTTY)),
        }
        Ok(0)
    }
}

impl File for Control {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        let cmd = cmd as u32;
        let result = self.control(call, cmd, arg).unwrap_or_else(|e| e);
        self.snd.note(call, false, cmd, result);
        result
    }
    fn mmap(&self, _of: &OpenFile, _call: &Call, _req: &MmapReq) -> Result<Mapping, i64> {
        Err(err(libc::ENXIO))
    }
}

// -- pcmC0D0p ----------------------------------------------------------------------------------

struct PcmState {
    pcm: Pcm,
    /// The current configuration's session (one per HW_PARAMS); 0 before any.
    session: u64,
    /// Frames queued in the PCM, as bytes: exactly `pcm.queued()` frames.
    ring: VecDeque<u8>,
    /// SYNC_PTR's clock (TTSTAMP).
    clock: libc::clockid_t,
    pump: bool,
    closed: bool,
    sent: u64,
    dropped: u64,
}

struct PcmFile {
    snd: Arc<Snd>,
    st: Mutex<PcmState>,
    /// Kicked when frames leave the ring or the PCM stops: a blocked writer or drain looks again.
    wake: OwnedFd,
    /// One WRITEI_FRAMES or DRAIN at a time.
    writer: Mutex<()>,
    me: Mutex<Weak<PcmFile>>,
}

impl PcmFile {
    fn open(snd: &Arc<Snd>, _flags: u32) -> Result<Arc<dyn File>, i64> {
        {
            let mut shared = snd.shared.lock().expect("snd");
            if shared.busy {
                return Err(err(libc::EBUSY));
            }
            shared.busy = true;
        }
        let file = Arc::new(PcmFile {
            snd: snd.clone(),
            st: Mutex::new(PcmState {
                pcm: Pcm::new(),
                session: 0,
                ring: VecDeque::new(),
                clock: libc::CLOCK_MONOTONIC,
                pump: false,
                closed: false,
                sent: 0,
                dropped: 0,
            }),
            wake: eventfd(),
            writer: Mutex::new(()),
            me: Mutex::new(Weak::new()),
        });
        *file.me.lock().expect("snd me") = Arc::downgrade(&file);
        Ok(file)
    }

    /// The ring follows the PCM after a state change that empties it.
    fn resync(st: &mut PcmState) {
        if st.pcm.queued() == 0 {
            st.ring.clear();
        }
    }

    /// Start the pump if the PCM runs and none does yet.
    fn pump_if_running(&self, st: &mut PcmState) {
        let running = matches!(st.pcm.state(), alsa::STATE_RUNNING | alsa::STATE_DRAINING);
        if !running || st.pump || st.closed {
            return;
        }
        let Some(me) = self.me.lock().expect("snd me").upgrade() else { return };
        st.pump = true;
        let weak = Arc::downgrade(&me);
        let spawned = std::thread::Builder::new().name("snd-pump".into()).spawn(move || pump(weak));
        if spawned.is_err() {
            st.pump = false;
            eprintln!("appos-kernel: snd: no pump thread");
        }
    }

    fn new_session(&self, st: &mut PcmState) {
        if st.session != 0 {
            self.snd.end_session(st.session);
        }
        st.session = self.snd.sessions.fetch_add(1, Ordering::Relaxed);
    }

    fn control(&self, call: &Call, cmd: u32, arg: u64) -> Result<i64, i64> {
        let nonblock = call.args[3] as i32 & libc::O_NONBLOCK != 0;
        let e = |errno: alsa::Errno| err(errno);
        match cmd {
            alsa::PCM_IOCTL_PVERSION => call.write_mem(arg, &alsa::PCM_VERSION.to_le_bytes())?,
            alsa::PCM_IOCTL_USER_PVERSION => {
                load::<4>(call, arg)?;
            }
            alsa::PCM_IOCTL_INFO => call.write_mem(arg, &alsa::pcm_info())?,
            alsa::PCM_IOCTL_TSTAMP => {
                let v = i32::from_le_bytes(load::<4>(call, arg)?);
                if !(0..=1).contains(&v) {
                    return Err(err(libc::EINVAL));
                }
            }
            alsa::PCM_IOCTL_TTSTAMP => {
                let v = i32::from_le_bytes(load::<4>(call, arg)?);
                let clock = match v {
                    0 => libc::CLOCK_REALTIME,
                    1 => libc::CLOCK_MONOTONIC,
                    2 => libc::CLOCK_MONOTONIC_RAW,
                    _ => return Err(err(libc::EINVAL)),
                };
                self.st.lock().expect("snd pcm").clock = clock;
            }
            alsa::PCM_IOCTL_HW_REFINE => {
                let mut b = load::<{ alsa::HW_PARAMS_SIZE }>(call, arg)?;
                alsa::hw_refine(&mut b).map_err(e)?;
                call.write_mem(arg, &b)?;
            }
            alsa::PCM_IOCTL_HW_PARAMS => {
                let mut b = load::<{ alsa::HW_PARAMS_SIZE }>(call, arg)?;
                let _w = self.writer.lock().expect("snd writer");
                let mut st = self.st.lock().expect("snd pcm");
                if !matches!(st.pcm.state(), alsa::STATE_OPEN | alsa::STATE_SETUP | alsa::STATE_PREPARED) {
                    return Err(err(libc::EBADFD));
                }
                let cfg = alsa::hw_refine(&mut b).map_err(e)?;
                st.pcm.hw_params(cfg).map_err(e)?;
                st.ring = VecDeque::with_capacity((cfg.buffer_frames() * cfg.frame_bytes() as u64) as usize);
                self.new_session(&mut st);
                drop(st);
                eprintln!(
                    "appos-kernel: snd: pcmC0D0p configured: {} Hz, {} ch, S16_LE, period {} x {}",
                    cfg.rate, cfg.channels, cfg.period_frames, cfg.periods
                );
                call.write_mem(arg, &b)?;
            }
            alsa::PCM_IOCTL_HW_FREE => {
                let _w = self.writer.lock().expect("snd writer");
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.hw_free().map_err(e)?;
                st.ring = VecDeque::new();
                self.snd.end_session(st.session);
            }
            alsa::PCM_IOCTL_SW_PARAMS => {
                let mut b = load::<{ alsa::SW_PARAMS_SIZE }>(call, arg)?;
                let mut st = self.st.lock().expect("snd pcm");
                let cfg = st.pcm.config().ok_or(err(libc::EBADFD))?;
                let sw = alsa::sw_params(&mut b, &cfg).map_err(e)?;
                st.pcm.set_sw(sw).map_err(e)?;
                drop(st);
                call.write_mem(arg, &b)?;
            }
            alsa::PCM_IOCTL_SYNC_PTR => {
                let mut b = load::<{ alsa::SYNC_PTR_SIZE }>(call, arg)?;
                let input = alsa::sync_ptr_decode(&b);
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.sync_ptr(&input).map_err(e)?;
                let out = st.pcm.sync_ptr_out(now_ns(st.clock));
                drop(st);
                alsa::sync_ptr_encode(&mut b, &out);
                call.write_mem(arg, &b)?;
            }
            alsa::PCM_IOCTL_HWSYNC => {
                if self.st.lock().expect("snd pcm").pcm.state() == alsa::STATE_OPEN {
                    return Err(err(libc::EBADFD));
                }
            }
            alsa::PCM_IOCTL_DELAY => {
                let d = self.st.lock().expect("snd pcm").pcm.delay().map_err(e)?;
                call.write_mem(arg, &d.to_le_bytes())?;
            }
            alsa::PCM_IOCTL_PREPARE => {
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.prepare().map_err(e)?;
                Self::resync(&mut st);
            }
            alsa::PCM_IOCTL_START => {
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.start().map_err(e)?;
                self.pump_if_running(&mut st);
            }
            alsa::PCM_IOCTL_DROP => {
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.drop_frames().map_err(e)?;
                Self::resync(&mut st);
                drop(st);
                kick(self.wake.as_raw_fd());
            }
            alsa::PCM_IOCTL_RESET => {
                let mut st = self.st.lock().expect("snd pcm");
                st.pcm.reset().map_err(e)?;
                Self::resync(&mut st);
                drop(st);
                kick(self.wake.as_raw_fd());
            }
            alsa::PCM_IOCTL_DRAIN => {
                let _w = self.writer.lock().expect("snd writer");
                loop {
                    let mut st = self.st.lock().expect("snd pcm");
                    if st.pcm.drain().map_err(e)? {
                        Self::resync(&mut st);
                        break;
                    }
                    if nonblock {
                        return Err(err(libc::EAGAIN));
                    }
                    self.pump_if_running(&mut st);
                    drop(st);
                    if let Wait::Cancelled = self.sleep(call) {
                        return Err(err(libc::EINTR));
                    }
                }
            }
            alsa::PCM_IOCTL_WRITEI_FRAMES => return self.writei(call, arg, nonblock),
            alsa::PCM_IOCTL_PAUSE => return Err(err(libc::ENOSYS)),
            alsa::PCM_IOCTL_READI_FRAMES | alsa::PCM_IOCTL_LINK | alsa::PCM_IOCTL_UNLINK => {
                return Err(err(libc::EINVAL))
            }
            _ => return Err(err(libc::ENOTTY)),
        }
        Ok(0)
    }

    fn sleep(&self, call: &Call) -> Wait {
        let w = call.wait(Some(WAIT_MAX), Some(self.wake.as_raw_fd()));
        unkick(self.wake.as_raw_fd());
        w
    }

    /// WRITEI_FRAMES: as many of the guest's frames as fit, blocking for room unless nonblocking.
    /// The result goes into the guest's `snd_xferi`; the ioctl returns 0, or an error when not
    /// one frame went in.
    fn writei(&self, call: &Call, arg: u64, nonblock: bool) -> Result<i64, i64> {
        let mut x = load::<{ alsa::XFERI_SIZE }>(call, arg)?;
        let req = alsa::xferi_decode(&x);
        let _w = self.writer.lock().expect("snd writer");
        let (fb, period) = {
            let st = self.st.lock().expect("snd pcm");
            st.pcm.can_write().map_err(err)?;
            let cfg = st.pcm.config().ok_or(err(libc::EBADFD))?;
            (cfg.frame_bytes() as u64, cfg.period_frames as u64)
        };
        let mut done: u64 = 0;
        let mut fail: Option<i64> = None;
        let mut buf = Vec::new();
        while done < req.frames {
            let room = {
                let st = self.st.lock().expect("snd pcm");
                if let Err(errno) = st.pcm.can_write() {
                    fail = Some(err(errno));
                    break;
                }
                st.pcm.room()
            };
            if room == 0 {
                if nonblock {
                    fail = Some(err(libc::EAGAIN));
                    break;
                }
                if let Wait::Cancelled = self.sleep(call) {
                    fail = Some(err(libc::EINTR));
                    break;
                }
                continue;
            }
            let n = room.min(req.frames - done).min((COPY_MAX as u64 / fb).max(1)).min(period.max(1) * 4);
            let Some(addr) = done.checked_mul(fb).and_then(|o| req.buf.checked_add(o)) else {
                fail = Some(err(libc::EFAULT));
                break;
            };
            buf.resize((n * fb) as usize, 0);
            if let Err(errno) = call.read_mem(addr, &mut buf) {
                fail = Some(errno);
                break;
            }
            let mut st = self.st.lock().expect("snd pcm");
            // The PCM may have been dropped or reset while the frames were read.
            if st.pcm.can_write().is_err() || st.pcm.room() < n {
                continue;
            }
            st.ring.extend(&buf);
            st.pcm.wrote(n);
            self.pump_if_running(&mut st);
            done += n;
        }
        if done == 0 && req.frames != 0 {
            if let Some(e) = fail {
                return Err(e);
            }
        }
        alsa::xferi_set_result(&mut x, done as i64);
        call.write_mem(arg, &x)?;
        Ok(0)
    }
}

/// The pump of one running PCM: drains its ring toward the App, or by the wall clock.
fn pump(weak: Weak<PcmFile>) {
    let mut last = Instant::now();
    let mut stalled: Option<Instant> = None;
    loop {
        let Some(file) = weak.upgrade() else { return };
        let tick = {
            let mut st = file.st.lock().expect("snd pcm");
            let running = matches!(st.pcm.state(), alsa::STATE_RUNNING | alsa::STATE_DRAINING);
            let Some(cfg) = st.pcm.config() else {
                st.pump = false;
                return;
            };
            if st.closed || !running {
                st.pump = false;
                drop(st);
                kick(file.wake.as_raw_fd());
                return;
            }
            let now = Instant::now();
            let due = cfg.frames_in(now.duration_since(last).as_nanos().min(u64::MAX as u128) as u64);
            last = now;
            let session = st.session;
            let mut moved = 0u64;
            let mut dropped = 0u64;
            let mut full = false;
            // To the App: whole frames, as much as the stream takes, a period at a time.
            loop {
                if st.ring.is_empty() {
                    break;
                }
                match file.snd.send(session, &cfg, &mut st.ring) {
                    Ok(0) => break,
                    Ok(n) => {
                        st.pcm.consumed(n);
                        moved += n;
                    }
                    Err(f) => {
                        full = f;
                        break;
                    }
                }
            }
            // No stream, or one that took nothing for a period: the wall clock drains instead.
            let to_app = moved > 0 || (!full && st.ring.is_empty());
            if to_app {
                stalled = None;
            } else {
                let since = *stalled.get_or_insert(now);
                let blocked_long = now.duration_since(since) >= Duration::from_nanos(cfg.period_ns());
                let has_stream = full;
                if !has_stream || blocked_long {
                    let fb = cfg.frame_bytes() as u64;
                    let n = due.min(st.pcm.queued()).min(st.ring.len() as u64 / fb);
                    st.ring.drain(..(n * fb) as usize);
                    st.pcm.consumed(n);
                    dropped = n;
                }
            }
            st.sent += moved;
            st.dropped += dropped;
            file.snd.sent_total.fetch_add(moved, Ordering::Relaxed);
            file.snd.dropped_total.fetch_add(dropped, Ordering::Relaxed);
            if moved + dropped > 0 {
                kick(file.wake.as_raw_fd());
            }
            if st.pcm.state() == alsa::STATE_DRAINING && st.pcm.queued() == 0 {
                kick(file.wake.as_raw_fd());
            }
            Duration::from_nanos(cfg.period_ns() / 2).clamp(TICK_MIN, TICK_MAX)
        };
        drop(file);
        std::thread::sleep(tick);
    }
}

impl File for PcmFile {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        let cmd = cmd as u32;
        let result = self.control(call, cmd, arg).unwrap_or_else(|e| e);
        self.snd.note(call, true, cmd, result);
        result
    }
    /// No mmap at all: not the data area (RW access only), not the status / control pages
    /// (tinyalsa then runs on SYNC_PTR).
    fn mmap(&self, _of: &OpenFile, _call: &Call, _req: &MmapReq) -> Result<Mapping, i64> {
        Err(err(libc::ENXIO))
    }
    fn on_last_close(&self) {
        let (session, sent, dropped) = {
            let mut st = self.st.lock().expect("snd pcm");
            st.closed = true;
            st.ring.clear();
            (st.session, st.sent, st.dropped)
        };
        kick(self.wake.as_raw_fd());
        if session != 0 {
            self.snd.end_session(session);
            eprintln!("appos-kernel: snd: pcmC0D0p closed: {sent} frames to the App, {dropped} dropped");
        }
        self.snd.shared.lock().expect("snd").busy = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config { rate: 48000, channels: 2, period_frames: 4, periods: 4 }
    }

    fn snd_with_stream() -> (Arc<Snd>, std::os::unix::net::UnixStream) {
        let snd = Snd::new();
        let app = crate::ctl::PipeProvider::open(&*snd).expect("open");
        (snd, std::os::unix::net::UnixStream::from(app))
    }

    #[test]
    fn header_then_whole_frames_to_the_app() {
        use std::io::Read;
        let (snd, mut app) = snd_with_stream();
        let mut ring: VecDeque<u8> = (0u8..40).collect(); // 10 frames of 4 bytes
        assert_eq!(snd.send(7, &cfg(), &mut ring), Ok(4));
        assert_eq!(ring.len(), 24);
        let mut got = [0u8; alsa::STREAM_HEADER_SIZE + 16];
        app.read_exact(&mut got).unwrap();
        assert_eq!(&got[..alsa::STREAM_HEADER_SIZE], &alsa::stream_header(&cfg()));
        assert_eq!(&got[alsa::STREAM_HEADER_SIZE..], &(0u8..16).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn another_session_closes_the_stream() {
        use std::io::Read;
        let (snd, mut app) = snd_with_stream();
        let mut ring: VecDeque<u8> = (0u8..8).collect();
        assert_eq!(snd.send(1, &cfg(), &mut ring), Ok(2));
        let mut ring2: VecDeque<u8> = (0u8..8).collect();
        assert_eq!(snd.send(2, &cfg(), &mut ring2), Err(false));
        assert_eq!(ring2.len(), 8, "nothing taken for a stream that is not its own");
        let mut all = Vec::new();
        app.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), alsa::STREAM_HEADER_SIZE + 8, "EOF after the first session's bytes");
    }

    #[test]
    fn end_session_closes_only_its_own_stream() {
        let (snd, _app) = snd_with_stream();
        let mut ring: VecDeque<u8> = (0u8..8).collect();
        snd.send(3, &cfg(), &mut ring).unwrap();
        snd.end_session(4);
        assert!(snd.shared.lock().unwrap().stream.is_some());
        snd.end_session(3);
        assert!(snd.shared.lock().unwrap().stream.is_none());
    }

    #[test]
    fn no_stream_is_err_false_and_a_full_one_err_true() {
        let snd = Snd::new();
        let mut ring: VecDeque<u8> = (0u8..8).collect();
        assert_eq!(snd.send(1, &cfg(), &mut ring), Err(false));
        let app = crate::ctl::PipeProvider::open(&*snd).expect("open");
        let mut big: VecDeque<u8> = std::iter::repeat(0u8).take(4 << 20).collect();
        let mut full = false;
        for _ in 0..100_000 {
            match snd.send(1, &cfg(), &mut big) {
                Ok(_) => {}
                Err(f) => {
                    full = f;
                    break;
                }
            }
        }
        assert!(full, "an unread stream fills");
        drop(app);
    }

    #[test]
    fn second_open_is_busy_until_the_first_closes() {
        let snd = Snd::new();
        let first = PcmFile::open(&snd, 0).ok().expect("first");
        assert_eq!(PcmFile::open(&snd, 0).err(), Some(err(libc::EBUSY)));
        first.on_last_close();
        assert!(PcmFile::open(&snd, 0).is_ok());
    }
}
