//! M6-11: the host side of `pipe:clipboard` (docs/12 §11.1, docs/10 T5).
//!
//! The guest's end is system_server's `EmulatorClipboardMonitor` (vsock, `pipe:clipboard`;
//! frames per `appos_proto::clipboard`: i32le length + UTF-8). It reconnects 100 ms after
//! any disconnect, so a hang-up is how a bad stream is resynchronized. The shell App's end
//! is the stream `open-pipe clipboard` hands it over the control channel (ctl.rs,
//! `PipeProvider`): the same frames, guest → host on one side, host → guest on the other.
//!
//! Unlike ctl.rs's `Bridge`, the App's stream is not tied to one guest connection: the
//! App opens it once, it outlives the monitor's reconnects, and the service sits between
//! the two, splitting frames incrementally in both directions:
//! - no App stream: a Sink, as before (M3-04). Guest frames are read and dropped; nothing
//!   is cached for an App that may come later.
//! - guest → App: a frame of at most `TO_APP_MAX` goes to the App unless it is the guest
//!   echoing what the service just gave it (the dedup below). Larger frames are skipped
//!   (`Piece::Skipped`, one log line). A length below 0 or above `GUEST_MAX`: the guest is
//!   hung up (it reconnects).
//! - App → guest: a frame of at most `TO_GUEST_MAX` (so the whole frame stays below
//!   gfxdev's `TX_CAP`, past which `GuestTx` would drop bytes silently) goes to the guest
//!   unless the guest already holds that text. Larger frames are skipped with one log
//!   line. A bad length closes the App's stream (back to Sink; the App opens it again).
//!   With no guest connected, the latest App frame waits (one, latest wins) and goes to
//!   the guest when it connects. If `GuestTx::send` takes less than the whole frame, the
//!   guest is hung up so that it never reads half a frame.
//!
//! Dedup (docs/12 §11.1, P0-17): digests are SHA-256 over a per-service random salt and
//! the text, so the digest prefix in a log line cannot be checked against guesses of the
//! text. Only lengths, digest prefixes and counters are ever logged, never the text.
//!
//! Threads: `from_guest` runs on the vfs reactor and must not block, so frames for the App
//! go into a latest-wins slot that a writer thread of the App link drains; a reader thread
//! of the App link reads the App's stream. Opening a new App stream ends the old link.
#![allow(dead_code)]

use crate::gfxdev::{Endpoint, GuestTx, Service};
use appos_proto::clipboard::{encode, Piece, Splitter};
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};

/// The pipe service name, and the `open-pipe` name the App asks for.
pub const PIPE: &str = "clipboard";

/// Largest payload forwarded to the App.
pub const TO_APP_MAX: usize = crate::gfxdev::TX_CAP - 5;
/// Largest payload forwarded to the guest: header and payload stay below `TX_CAP`.
pub const TO_GUEST_MAX: usize = crate::gfxdev::TX_CAP - 5;

/// A salted SHA-256 of one text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The first 4 bytes in hex (8 characters): all a log line shows.
    pub fn short(&self) -> String {
        self.0[..4].iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Digests under one random salt (16 bytes from /dev/urandom; the pid and time when
/// that cannot be read).
pub struct Salted {
    salt: [u8; 16],
}

impl Salted {
    pub fn new() -> Salted {
        let mut salt = [0; 16];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut salt))
            .is_err()
        {
            let mut h = Sha256::new();
            h.update(std::process::id().to_le_bytes());
            h.update(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .to_le_bytes(),
            );
            salt.copy_from_slice(&h.finalize()[..16]);
        }
        Salted { salt }
    }
    /// For tests: a fixed salt.
    pub fn with_salt(salt: [u8; 16]) -> Salted {
        Salted { salt }
    }
    pub fn digest(&self, text: &[u8]) -> Digest {
        let mut h = Sha256::new();
        h.update(self.salt);
        h.update(text);
        Digest(h.finalize().into())
    }
}

/// What the service believes about the guest's clipboard (docs/12 §11.1's dedup).
/// - `guest_has`: the digest of the text the guest holds as far as the service knows: the
///   last frame the guest sent, or the last frame the service delivered to it. Reset when
///   a new guest connection arrives (system_server may have restarted).
/// - `echo`: the digest of the last frame delivered to the guest, until the next guest
///   frame. The monitor sends back what it was given (12 §11.1); that one frame is dropped.
#[derive(Default, Debug)]
pub struct Dedup {
    guest_has: Option<Digest>,
    echo: Option<Digest>,
}

/// A guest frame's fate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FromGuest {
    /// To the App (or, with no App stream, sunk).
    Forward,
    /// The guest echoing the text just delivered to it: dropped.
    Echo,
}

impl Dedup {
    /// A frame from the guest. Echo iff `d == echo`; either way `echo` is cleared and
    /// `guest_has` becomes `d`. So the guest copying the same text again later is
    /// forwarded.
    pub fn from_guest(&mut self, d: Digest) -> FromGuest {
        let echo = self.echo.take() == Some(d);
        self.guest_has = Some(d);
        if echo {
            FromGuest::Echo
        } else {
            FromGuest::Forward
        }
    }
    /// Whether a frame from the App should go to the guest: not when `guest_has == d`.
    pub fn wanted_by_guest(&self, d: Digest) -> bool {
        self.guest_has != Some(d)
    }
    /// A frame was delivered to the guest: `guest_has` and `echo` become `d`.
    pub fn delivered(&mut self, d: Digest) {
        self.guest_has = Some(d);
        self.echo = Some(d);
    }
    /// A new guest connection: `guest_has` is unknown again (`echo` is kept).
    pub fn reconnected(&mut self) {
        self.guest_has = None;
    }
}

/// Frame counters since the service started (the log lines and P0-17's measurement).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Counts {
    /// Guest connections accepted.
    pub guest_connects: u64,
    /// Whole guest frames (any fate).
    pub guest_frames: u64,
    /// Guest frames handed to the App's link.
    pub to_app: u64,
    /// Guest frames dropped as the echo of a delivered frame.
    pub echo_dropped: u64,
    /// Guest frames dropped because no App stream was open.
    pub sunk: u64,
    /// Guest frames over `TO_APP_MAX`, skipped.
    pub guest_skipped: u64,
    /// Guest connections hung up for a bad length.
    pub guest_bad: u64,
    /// App streams opened.
    pub app_opens: u64,
    /// Whole App frames (any fate).
    pub app_frames: u64,
    /// App frames delivered to the guest (at once or, waiting, on its connect).
    pub to_guest: u64,
    /// App frames dropped because the guest already holds that text.
    pub same_dropped: u64,
    /// App frames over `TO_GUEST_MAX`, skipped.
    pub app_skipped: u64,
    /// App streams closed for a bad length.
    pub app_bad: u64,
    /// A waiting App frame replaced by a later one before any guest connected.
    pub pending_replaced: u64,
    /// Guest hung up because `GuestTx::send` took less than a whole frame.
    pub short_sends: u64,
}

/// The `clipboard` pipe service; also the `PipeProvider` of `open-pipe clipboard`.
/// Registered by `Gfx::new` in place of the old `SinkService`.
pub struct ClipboardService {
    shared: Arc<Shared>,
}

impl ClipboardService {
    pub fn new() -> Arc<ClipboardService> {
        Arc::new(ClipboardService {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    core: Core::new(),
                    guest: None,
                    app: None,
                    serial: 0,
                }),
                ready: Condvar::new(),
            }),
        })
    }

    /// The counters now.
    pub fn counts(&self) -> Counts {
        self.shared.state.lock().expect("clipboard").core.counts
    }

    /// Whether an App stream is open.
    pub fn app_open(&self) -> bool {
        self.shared.state.lock().expect("clipboard").core.app
    }
}

impl Service for ClipboardService {
    /// A guest connection: it becomes the current guest (an older one's frames are still
    /// split and judged, but frames for the guest go to the newest); `Dedup::reconnected`;
    /// a waiting App frame is delivered now if `wanted_by_guest`.
    fn connect(&self, _args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        let mut st = self.shared.state.lock().expect("clipboard");
        st.serial += 1;
        let id = st.serial;
        st.guest = Some((id, tx.clone()));
        let pending = st.core.connect(id);
        st.log("connect", 0, None);
        if let Some(frame) = pending {
            st.deliver(frame);
        }
        Ok(Arc::new(GuestEnd {
            shared: self.shared.clone(),
            id,
            tx,
            splitter: Mutex::new(Splitter::new(TO_APP_MAX)),
        }))
    }
}

impl crate::ctl::PipeProvider for ClipboardService {
    /// A new App stream: a socketpair, one end returned for the App, the other served by
    /// this link's reader and writer threads. An App link already open is ended first
    /// (both directions shut down, its threads finish, the App's old fd reads EOF).
    fn open(&self) -> Result<OwnedFd, i32> {
        // UnixStream::pair is socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC).
        let (app, stream) = UnixStream::pair().map_err(io_errno)?;
        let mut reader = stream.try_clone().map_err(io_errno)?;
        let mut writer = stream.try_clone().map_err(io_errno)?;
        let mut st = self.shared.state.lock().expect("clipboard");
        st.close_app();
        st.serial += 1;
        let generation = st.serial;
        st.core.open();
        st.app = Some(AppLink {
            generation,
            stream,
            slot: None,
        });
        st.log("open", 0, None);
        self.shared.ready.notify_all();
        drop(st);

        let shared = self.shared.clone();
        if std::thread::Builder::new()
            .name("clipboard-out".into())
            .spawn(move || {
                loop {
                    let frame = {
                        let mut st = shared.state.lock().expect("clipboard");
                        loop {
                            let Some(link) = st.app.as_mut().filter(|a| a.generation == generation)
                            else {
                                return;
                            };
                            if let Some(frame) = link.slot.take() {
                                break frame;
                            }
                            st = shared.ready.wait(st).expect("clipboard");
                        }
                    };
                    if writer.write_all(&encode(&frame)).is_err() {
                        break;
                    }
                }
                shared.close(generation);
            })
            .is_err()
        {
            self.shared.close(generation);
            return Err(libc::EAGAIN);
        }
        let shared = self.shared.clone();
        if std::thread::Builder::new()
            .name("clipboard-in".into())
            .spawn(move || {
                let mut splitter = Splitter::new(TO_GUEST_MAX);
                let mut buf = [0; 64 << 10];
                loop {
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    let mut pieces = Vec::new();
                    splitter.push(&buf[..n], &mut pieces);
                    let mut st = shared.state.lock().expect("clipboard");
                    if !st.is_app(generation) {
                        return;
                    }
                    for piece in pieces {
                        let decision = st.core.from_app(piece);
                        match decision.action {
                            Action::Deliver(frame) => {
                                st.deliver(frame);
                                continue;
                            }
                            Action::CloseApp => {
                                st.close_app();
                                shared.ready.notify_all();
                            }
                            Action::None => {}
                            _ => unreachable!(),
                        }
                        st.log(decision.event, decision.len, decision.digest);
                    }
                    if !st.is_app(generation) {
                        return;
                    }
                }
                shared.close(generation);
            })
            .is_err()
        {
            self.shared.close(generation);
            return Err(libc::EAGAIN);
        }
        Ok(app.into())
    }
}

// Core owns only protocol decisions; no sockets or GuestTx are needed to exercise it.
struct Pending {
    text: Vec<u8>,
    digest: Digest,
}

enum Action {
    None,
    ToApp(Vec<u8>),
    Deliver(Pending),
    HangGuest,
    CloseApp,
}

struct Decision {
    action: Action,
    event: &'static str,
    len: i64,
    digest: Option<Digest>,
}

struct Core {
    salted: Salted,
    dedup: Dedup,
    counts: Counts,
    guest: Option<u64>,
    app: bool,
    pending: Option<Pending>,
}

impl Core {
    fn new() -> Self {
        Self {
            salted: Salted::new(),
            dedup: Dedup::default(),
            counts: Counts::default(),
            guest: None,
            app: false,
            pending: None,
        }
    }

    fn open(&mut self) {
        self.app = true;
        self.counts.app_opens += 1;
    }

    fn close_app(&mut self) {
        self.app = false;
        self.pending = None;
    }

    fn connect(&mut self, id: u64) -> Option<Pending> {
        self.guest = Some(id);
        self.counts.guest_connects += 1;
        self.dedup.reconnected();
        self.pending
            .take()
            .filter(|p| self.dedup.wanted_by_guest(p.digest))
    }

    fn close_guest(&mut self, id: u64) {
        if self.guest == Some(id) {
            self.guest = None;
        }
    }

    fn from_guest(&mut self, piece: Piece) -> Decision {
        let (event, len, digest, action) = match piece {
            Piece::Frame(text) => {
                self.counts.guest_frames += 1;
                let d = self.salted.digest(&text);
                let len = text.len() as i64;
                if self.dedup.from_guest(d) == FromGuest::Echo {
                    self.counts.echo_dropped += 1;
                    ("echo", len, Some(d), Action::None)
                } else if !self.app {
                    self.counts.sunk += 1;
                    ("sink", len, Some(d), Action::None)
                } else {
                    self.counts.to_app += 1;
                    ("to-app", len, Some(d), Action::ToApp(text))
                }
            }
            Piece::Skipped { len } => {
                self.counts.guest_frames += 1;
                self.counts.guest_skipped += 1;
                // The guest now holds text whose digest we did not retain. This frame
                // also consumes the one-shot echo, even though its payload was skipped.
                self.dedup.guest_has = None;
                self.dedup.echo = None;
                ("guest-skipped", len as i64, None, Action::None)
            }
            Piece::Bad { len } => {
                self.counts.guest_bad += 1;
                ("guest-bad", len, None, Action::HangGuest)
            }
        };
        Decision {
            action,
            event,
            len,
            digest,
        }
    }

    fn from_app(&mut self, piece: Piece) -> Decision {
        let (event, len, digest, action) = match piece {
            Piece::Frame(text) => {
                self.counts.app_frames += 1;
                let d = self.salted.digest(&text);
                let len = text.len() as i64;
                if !self.dedup.wanted_by_guest(d) {
                    self.counts.same_dropped += 1;
                    ("same", len, Some(d), Action::None)
                } else {
                    let frame = Pending { text, digest: d };
                    if self.guest.is_some() {
                        ("app-frame", len, Some(d), Action::Deliver(frame))
                    } else {
                        if self.pending.replace(frame).is_some() {
                            self.counts.pending_replaced += 1;
                        }
                        ("pending", len, Some(d), Action::None)
                    }
                }
            }
            Piece::Skipped { len } => {
                self.counts.app_frames += 1;
                self.counts.app_skipped += 1;
                ("app-skipped", len as i64, None, Action::None)
            }
            Piece::Bad { len } => {
                self.counts.app_bad += 1;
                self.close_app();
                ("app-bad", len, None, Action::CloseApp)
            }
        };
        Decision {
            action,
            event,
            len,
            digest,
        }
    }

    fn sent(&mut self, frame: &Pending, complete: bool) {
        if complete {
            self.counts.to_guest += 1;
            self.dedup.delivered(frame.digest);
        } else {
            self.counts.short_sends += 1;
            self.guest = None;
        }
    }
}

struct AppLink {
    generation: u64,
    stream: UnixStream,
    slot: Option<Vec<u8>>,
}

struct State {
    core: Core,
    guest: Option<(u64, GuestTx)>,
    app: Option<AppLink>,
    serial: u64,
}

impl State {
    fn log(&self, event: &str, len: i64, digest: Option<Digest>) {
        // Skipped/invalid frames and lifecycle events have no text digest.
        eprintln!(
            "appos-kernel: clipboard: {event} len={len} #{} {:?}",
            digest
                .map(|d| d.short())
                .unwrap_or_else(|| "00000000".into()),
            self.core.counts
        );
    }

    fn is_app(&self, generation: u64) -> bool {
        self.app
            .as_ref()
            .is_some_and(|a| a.generation == generation)
    }

    fn close_app(&mut self) {
        if let Some(link) = self.app.take() {
            let _ = link.stream.shutdown(Shutdown::Both);
            self.core.close_app();
            self.log("app-close", 0, None);
        }
    }

    fn deliver(&mut self, frame: Pending) {
        let Some((_, tx)) = self.guest.as_ref() else {
            return;
        };
        let wire = encode(&frame.text);
        let complete = tx.send(&wire) == wire.len();
        if !complete {
            tx.hang_up();
        }
        self.core.sent(&frame, complete);
        if !complete {
            self.guest = None;
        }
        self.log(
            if complete { "to-guest" } else { "short-send" },
            frame.text.len() as i64,
            Some(frame.digest),
        );
    }
}

struct Shared {
    state: Mutex<State>,
    ready: Condvar,
}

impl Shared {
    fn close(&self, generation: u64) {
        let mut st = self.state.lock().expect("clipboard");
        if st.is_app(generation) {
            st.close_app();
            self.ready.notify_all();
        }
    }
}

struct GuestEnd {
    shared: Arc<Shared>,
    id: u64,
    tx: GuestTx,
    splitter: Mutex<Splitter>,
}

impl Endpoint for GuestEnd {
    fn from_guest(&self, data: &[u8]) {
        let mut splitter = self.splitter.lock().expect("clipboard splitter");
        let mut pieces = Vec::new();
        splitter.push(data, &mut pieces);
        let mut st = self.shared.state.lock().expect("clipboard");
        for piece in pieces {
            let decision = st.core.from_guest(piece);
            match decision.action {
                Action::ToApp(text) => {
                    if let Some(link) = st.app.as_mut() {
                        link.slot = Some(text);
                    }
                    self.shared.ready.notify_all();
                }
                Action::HangGuest => {
                    self.tx.hang_up();
                    st.core.close_guest(self.id);
                    if st.guest.as_ref().is_some_and(|(id, _)| *id == self.id) {
                        st.guest = None;
                    }
                }
                Action::None => {}
                _ => unreachable!(),
            }
            st.log(decision.event, decision.len, decision.digest);
        }
    }

    fn closed(&self) {
        let mut st = self.shared.state.lock().expect("clipboard");
        st.core.close_guest(self.id);
        if st.guest.as_ref().is_some_and(|(id, _)| *id == self.id) {
            st.guest = None;
        }
        st.log("guest-close", 0, None);
    }
}

fn io_errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::PipeProvider;

    #[test]
    fn salted_digests_and_short() {
        let a = Salted::with_salt([1; 16]);
        let b = Salted::with_salt([2; 16]);
        assert_eq!(a.digest(b"text"), a.digest(b"text"));
        assert_ne!(a.digest(b"text"), b.digest(b"text"));
        assert_eq!(Digest([0xab; 32]).short(), "abababab");
        let short = a.digest(b"text").short();
        assert_eq!(short.len(), 8);
        assert!(short.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn dedup_sequence() {
        let a = Digest([1; 32]);
        let b = Digest([2; 32]);
        let mut d = Dedup::default();
        assert_eq!(d.from_guest(a), FromGuest::Forward);
        assert!(!d.wanted_by_guest(a));
        assert!(d.wanted_by_guest(b));
        d.delivered(b);
        assert_eq!(d.from_guest(b), FromGuest::Echo);
        assert_eq!(d.from_guest(b), FromGuest::Forward);
        assert!(!d.wanted_by_guest(b));
        d.delivered(b);
        d.reconnected();
        assert!(d.wanted_by_guest(b));
        assert_eq!(d.from_guest(b), FromGuest::Echo);
        d.delivered(b);
        assert_eq!(d.from_guest(a), FromGuest::Forward);
        assert_eq!(d.from_guest(b), FromGuest::Forward);
    }

    #[test]
    fn sink_and_pending_latest_wins() {
        let mut c = Core::new();
        assert!(matches!(
            c.from_guest(Piece::Frame(b"A".to_vec())).action,
            Action::None
        ));
        assert_eq!(c.counts.sunk, 1);
        assert!(c.pending.is_none());
        c.open();
        c.from_app(Piece::Frame(b"one".to_vec()));
        c.from_app(Piece::Frame(b"two".to_vec()));
        assert_eq!(c.counts.pending_replaced, 1);
        let p = c.connect(1).unwrap();
        assert_eq!(p.text, b"two");
        assert!(c.pending.is_none());
        c.sent(&p, true);
        assert_eq!(c.counts.to_guest, 1);
        assert!(matches!(
            c.from_guest(Piece::Frame(b"two".to_vec())).action,
            Action::None
        ));
        assert_eq!(c.counts.echo_dropped, 1);
        assert!(matches!(
            c.from_guest(Piece::Frame(b"two".to_vec())).action,
            Action::ToApp(_)
        ));
        c.from_app(Piece::Frame(b"two".to_vec()));
        assert_eq!(c.counts.same_dropped, 1);
        assert_eq!(c.counts.to_app, 1);
    }

    fn split(keep: usize, data: &[u8]) -> Piece {
        let mut out = Vec::new();
        Splitter::new(keep).push(data, &mut out);
        assert_eq!(out.len(), 1);
        out.pop().unwrap()
    }

    #[test]
    fn bounds_and_bad_lengths() {
        let mut c = Core::new();
        c.open();
        c.connect(1);
        let oversized = encode(&vec![0; TO_APP_MAX + 1]);
        assert!(matches!(
            c.from_guest(split(TO_APP_MAX, &oversized)).action,
            Action::None
        ));
        assert_eq!(c.counts.guest_skipped, 1);
        let oversized = encode(&vec![0; TO_GUEST_MAX + 1]);
        assert!(matches!(
            c.from_app(split(TO_GUEST_MAX, &oversized)).action,
            Action::None
        ));
        assert_eq!(c.counts.app_skipped, 1);
        assert_eq!(c.counts.to_guest, 0);
        for len in [-1i32, appos_proto::clipboard::GUEST_MAX as i32 + 1] {
            assert!(matches!(
                c.from_guest(split(TO_APP_MAX, &len.to_le_bytes())).action,
                Action::HangGuest
            ));
            assert!(matches!(
                c.from_app(split(TO_GUEST_MAX, &len.to_le_bytes())).action,
                Action::CloseApp
            ));
            assert!(!c.app);
            c.open();
        }
        assert_eq!(c.counts.guest_bad, 2);
        assert_eq!(c.counts.app_bad, 2);
    }

    #[test]
    fn skipped_guest_frame_invalidates_stale_dedup() {
        let mut c = Core::new();
        c.open();
        c.connect(1);
        let d = c.salted.digest(b"old");
        c.dedup.delivered(d);
        c.from_guest(Piece::Skipped {
            len: TO_APP_MAX + 1,
        });
        assert!(c.dedup.wanted_by_guest(d));
        assert_eq!(c.dedup.from_guest(d), FromGuest::Forward);
    }

    #[test]
    fn short_send_does_not_mark_delivered_and_old_close_preserves_new_guest() {
        let mut c = Core::new();
        c.open();
        c.connect(1);
        c.connect(2);
        c.close_guest(1);
        assert_eq!(c.guest, Some(2));
        let Action::Deliver(p) = c.from_app(Piece::Frame(b"B".to_vec())).action else {
            panic!()
        };
        c.sent(&p, false);
        assert_eq!(c.counts.short_sends, 1);
        assert_eq!(c.counts.to_guest, 0);
        assert!(c.dedup.wanted_by_guest(p.digest));
        assert!(c.guest.is_none());
        c.from_app(Piece::Frame(b"pending".to_vec()));
        c.close_app();
        assert!(c.pending.is_none());
    }

    #[test]
    fn reopening_shuts_down_old_fd_and_old_generation_cannot_close_new() {
        let service = ClipboardService::new();
        let mut first = UnixStream::from(service.open().unwrap());
        first
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let old = service
            .shared
            .state
            .lock()
            .unwrap()
            .app
            .as_ref()
            .unwrap()
            .generation;
        let mut second = UnixStream::from(service.open().unwrap());
        let mut b = [0];
        assert_eq!(first.read(&mut b).unwrap(), 0);
        service.shared.close(old);
        assert!(service.app_open());
        assert_eq!(service.counts().app_opens, 2);
        // A bad App header closes the current socket and returns the service to Sink.
        second
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        second.write_all(&(-5i32).to_le_bytes()).unwrap();
        assert_eq!(second.read(&mut b).unwrap(), 0);
        assert!(!service.app_open());
        assert_eq!(service.counts().app_bad, 1);
    }
}
