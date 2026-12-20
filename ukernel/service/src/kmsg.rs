//! `/dev/kmsg`, 1:11: the kernel log as user space sees it. One write is one record
//! (`devkmsg_write`): a leading `<N>` gives facility and level, the default is
//! LOG_USER at the default message level. One read is one record in the
//! `prefix,seq,usec,flag;text` form (`devkmsg_read`), `-EINVAL` when it does not fit,
//! `-EPIPE` once when the reader's place fell off the ring.
//!
//! The console: every record below `CONSOLE_LOGLEVEL` also goes to the service's
//! stderr as the kernel prints it on `console=`. That is the instance's boot log,
//! and the only way to see init before anything in the guest reads the ring.

use crate::channel::{Call, Wait};
use crate::shm::NodeAttrs;
use crate::vfs::{File, OpenFile, Vfs};
use appos_proto::NODE_F_SYNC;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const KMSG_RDEV: u32 = (1 << 8) | 11;
/// `CONFIG_LOG_BUF_SHIFT` 17 is what GKI builds with: 128 KiB of text.
const RING_BYTES: usize = 128 * 1024;
/// `LOG_LINE_MAX`: a longer write is cut, as `printk` cuts it.
const LINE_MAX: usize = 1024 - 32;
const DEFAULT_LEVEL: u8 = 4;
const LOG_USER: u8 = 1;
/// The kernel's default console level 7 prints levels 0 to 6.
const CONSOLE_LOGLEVEL: u8 = 7;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub usec: u64,
    pub facility: u8,
    pub level: u8,
    pub text: Vec<u8>,
}

impl Record {
    /// `msg_print_ext_header` + `msg_print_ext_body`, without the dictionary.
    pub fn render(&self) -> Vec<u8> {
        let prefix = (u32::from(self.facility) << 3) | u32::from(self.level);
        let mut out = format!("{prefix},{},{},-;", self.seq, self.usec).into_bytes();
        for &c in &self.text {
            if c < b' ' || c >= 127 || c == b'\\' {
                out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
            } else {
                out.push(c);
            }
        }
        out.push(b'\n');
        out
    }

    pub fn console_line(&self) -> Vec<u8> {
        let mut out = format!("[{:5}.{:06}] ", self.usec / 1_000_000, self.usec % 1_000_000).into_bytes();
        out.extend_from_slice(&self.text);
        out.push(b'\n');
        out
    }
}

/// The `<N>` prefix and the trailing newline, as `devkmsg_write` and `vprintk_store`
/// strip them. Facility 0 is the kernel's own and user space cannot claim it.
pub fn parse(data: &[u8]) -> (u8, u8, &[u8]) {
    let mut level = DEFAULT_LEVEL;
    let mut facility = LOG_USER;
    let mut text = data;
    if data.first() == Some(&b'<') {
        let digits = data[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 && data.get(1 + digits) == Some(&b'>') {
            if let Ok(v) = std::str::from_utf8(&data[1..1 + digits]).unwrap_or("x").parse::<u32>() {
                level = (v & 7) as u8;
                let f = ((v >> 3) & 0xff) as u8;
                if f != 0 {
                    facility = f;
                }
                text = &data[2 + digits..];
            }
        }
    }
    if text.last() == Some(&b'\n') {
        text = &text[..text.len() - 1];
    }
    if text.len() > LINE_MAX {
        text = &text[..LINE_MAX];
    }
    (facility, level, text)
}

struct Ring {
    records: VecDeque<Record>,
    bytes: usize,
    next: u64,
}

pub struct Kmsg {
    ring: Mutex<Ring>,
    start: Instant,
    console: bool,
}

impl Kmsg {
    pub fn new(console: bool) -> Arc<Kmsg> {
        Arc::new(Kmsg {
            ring: Mutex::new(Ring { records: VecDeque::new(), bytes: 0, next: 0 }),
            start: Instant::now(),
            console,
        })
    }

    pub fn log(&self, data: &[u8]) {
        let (facility, level, text) = parse(data);
        self.push(facility, level, text);
    }

    /// A line of the kernel's own, facility 0.
    pub fn log_kernel(&self, level: u8, text: &str) {
        self.push(0, level & 7, text.as_bytes());
    }

    fn push(&self, facility: u8, level: u8, text: &[u8]) {
        let usec = self.start.elapsed().as_micros() as u64;
        let mut ring = self.ring.lock().expect("kmsg");
        let rec = Record { seq: ring.next, usec, facility, level, text: text.to_vec() };
        ring.next += 1;
        if self.console && level < CONSOLE_LOGLEVEL {
            let _ = std::io::stderr().lock().write_all(&rec.console_line());
        }
        ring.bytes += rec.text.len() + 16;
        ring.records.push_back(rec);
        while ring.bytes > RING_BYTES {
            let Some(old) = ring.records.pop_front() else { break };
            ring.bytes -= old.text.len() + 16;
        }
    }

    fn first(&self) -> u64 {
        let ring = self.ring.lock().expect("kmsg");
        ring.records.front().map_or(ring.next, |r| r.seq)
    }

    #[cfg(test)]
    fn next(&self) -> u64 {
        self.ring.lock().expect("kmsg").next
    }

    /// The record at `seq`, or where the reader has to go instead.
    fn at(&self, seq: u64) -> Result<Option<Record>, u64> {
        let ring = self.ring.lock().expect("kmsg");
        let first = ring.records.front().map_or(ring.next, |r| r.seq);
        if seq < first {
            return Err(first);
        }
        Ok(ring.records.get((seq - first) as usize).cloned())
    }

    pub fn register(self: &Arc<Self>, vfs: &Arc<Vfs>) {
        let attrs = NodeAttrs {
            path: "/dev/kmsg".into(),
            link: None,
            mode: libc::S_IFCHR | 0o600,
            rdev: KMSG_RDEV,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 5,
            ino: 0x20900,
            size: 0,
        };
        let kmsg = self.clone();
        let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
            // `devkmsg_open`: a reader starts at the oldest record still held.
            Ok(Arc::new(Reader {
                seq: Mutex::new(kmsg.first()),
                kmsg: kmsg.clone(),
                nonblock: flags & libc::O_NONBLOCK as u32 != 0,
                pending: Mutex::new(Vec::new()),
            }))
        };
        vfs.register(&attrs, Arc::new(open)).expect("kmsg node");
    }
}

struct Reader {
    kmsg: Arc<Kmsg>,
    seq: Mutex<u64>,
    nonblock: bool,
    /// The bytes of one write, which may come in several rounds.
    pending: Mutex<Vec<u8>>,
}

impl File for Reader {
    fn read(&self, _of: &OpenFile, call: &Call, _pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        loop {
            let mut seq = self.seq.lock().expect("kmsg reader");
            match self.kmsg.at(*seq) {
                Err(first) => {
                    *seq = first;
                    return Err(err(libc::EPIPE));
                }
                Ok(Some(rec)) => {
                    let text = rec.render();
                    if text.len() > out.len() {
                        return Err(err(libc::EINVAL));
                    }
                    out[..text.len()].copy_from_slice(&text);
                    *seq += 1;
                    return Ok(text.len());
                }
                Ok(None) if self.nonblock => return Err(err(libc::EAGAIN)),
                Ok(None) => {}
            }
            drop(seq);
            if matches!(call.wait(Some(Duration::from_millis(50)), None), Wait::Cancelled) {
                return Err(err(libc::EINTR));
            }
        }
    }

    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        self.pending.lock().expect("kmsg write").extend_from_slice(data);
        Ok(data.len())
    }

    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("kmsg write"));
        if result >= 0 && !data.is_empty() {
            self.kmsg.log(&data);
        }
        result
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_newline() {
        assert_eq!(parse(b"<6>init: hello\n"), (1, 6, &b"init: hello"[..]));
        assert_eq!(parse(b"<11>x"), (1, 3, &b"x"[..]));
        assert_eq!(parse(b"<30>y"), (3, 6, &b"y"[..]));
        assert_eq!(parse(b"plain"), (1, 4, &b"plain"[..]));
        assert_eq!(parse(b"<x>z"), (1, 4, &b"<x>z"[..]));
        assert_eq!(parse(b"<>z"), (1, 4, &b"<>z"[..]));
    }

    #[test]
    fn render_escapes() {
        let r = Record { seq: 7, usec: 1_500_000, facility: 1, level: 6, text: b"a\\b\nc".to_vec() };
        assert_eq!(r.render(), b"14,7,1500000,-;a\\x5cb\\x0ac\n");
        assert_eq!(r.console_line(), b"[    1.500000] a\\b\nc\n");
    }

    #[test]
    fn ring_drops_oldest() {
        let k = Kmsg::new(false);
        let line = vec![b'x'; 1000];
        for _ in 0..200 {
            k.log(&line);
        }
        assert_eq!(k.next(), 200);
        assert!(k.first() > 0);
        assert_eq!(k.at(0), Err(k.first()));
        assert!(matches!(k.at(199), Ok(Some(_))));
        assert_eq!(k.at(200), Ok(None));
    }
}

/// `/dev/hvc1` (M3-04): the emulator's second virtio console, which ranchu's
/// `goldfish-logcat` (`logcat -f /dev/hvc1`) writes the guest's log to for the emulator
/// host. There is no such host here, so what is written is taken and dropped. As the
/// reference AVD shows it: crw-rw---- system logd, 229:1. Without it logcat exits at
/// once, init restarts it every 5 s, and four of those before boot_completed count as an
/// updatable component crashing (`flags_health_check UPDATABLE_CRASHING`).
pub fn register_hvc(vfs: &Arc<Vfs>) {
    struct Sink;
    impl File for Sink {
        fn on_stream(&self, _of: &OpenFile, _data: &[u8]) {}
    }
    let attrs = NodeAttrs {
        path: "/dev/hvc1".into(),
        link: None,
        mode: libc::S_IFCHR | 0o660,
        rdev: (229 << 8) | 1,
        uid: 1000,
        gid: 1036,
        flags: 0,
        dev: crate::storage::DEVTMPFS_DEV,
        ino: 0x20901,
        size: 0,
    };
    let open = |_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(Sink)) };
    vfs.register(&attrs, Arc::new(open)).expect("hvc1 node");
}

/// `/dev/hvc5` (M7-10, CR M4-04-3): the UART the guest's Bluetooth HAL
/// (`android.hardware.bluetooth-service.default`, `vendor.ser.bt-uart` unset) opens when it
/// cannot have an AF_BLUETOOTH user channel, as here. Behind it is `hci::Controller`, a
/// controller just able to bring the stack up with nothing to talk to, so the stack no
/// longer aborts on the HAL's init error. A placeholder stream: the HAL's writes arrive at
/// `on_stream` and the events go back for its `read` and poll. Each open is a fresh
/// controller. No AVD rule names it (there it is an unused root 0600 console), so the
/// node is the HAL's: crw-rw---- bluetooth bluetooth 229:5. Like `/dev/hvc1` it has no
/// sysfs device and no uevent: ueventd's default for one would make it root's 0600.
pub fn register_bt(vfs: &Arc<Vfs>) {
    struct Uart(Mutex<crate::hci::Controller>);
    impl File for Uart {
        fn on_stream(&self, of: &OpenFile, data: &[u8]) {
            let mut out = Vec::new();
            let mut ctl = self.0.lock().expect("hci");
            ctl.feed(data, &mut out);
            for op in ctl.take_unknown() {
                eprintln!("appos-kernel: hci: {op:#06x} answered as an unknown command");
            }
            drop(ctl);
            // Answers are small and the HAL reads them at once; what a full socket refuses
            // is lost, as on a UART nobody reads.
            if !out.is_empty() && of.send(&out) < out.len() {
                eprintln!("appos-kernel: hci: the guest is not reading; events lost");
            }
        }
    }
    let attrs = NodeAttrs {
        path: "/dev/hvc5".into(),
        link: None,
        mode: libc::S_IFCHR | 0o660,
        rdev: (229 << 8) | 5,
        uid: 1002,
        gid: 1002,
        flags: 0,
        dev: crate::storage::DEVTMPFS_DEV,
        ino: 0x20905,
        size: 0,
    };
    let open = |_flags: u32| -> Result<Arc<dyn File>, i64> {
        Ok(Arc::new(Uart(Mutex::new(crate::hci::Controller::new()))))
    };
    vfs.register(&attrs, Arc::new(open)).expect("hvc5 node");
}
