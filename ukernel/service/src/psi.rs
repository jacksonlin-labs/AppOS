//! PSI accounting facade: immutable zero statistics, per-open recorded triggers.
//! The live socket placeholder deliberately carries no readiness notification.
use crate::{
    channel::Call,
    shm::NodeAttrs,
    vfs::{File, OpenFile, Vfs},
};
use appos_proto::{NODE_F_META, NODE_F_POLL_IDLE, NODE_F_SYNC};
use std::sync::{Arc, Mutex};
const fn err(e: i32) -> i64 {
    -(e as i64)
}
pub const TEXT: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
#[derive(Debug, PartialEq, Eq)]
struct Trigger {
    stall: &'static str,
    threshold: u32,
    window: u32,
}
fn parse(data: &[u8]) -> Result<Trigger, i64> {
    if data.is_empty() || data.len() > 32 {
        return Err(err(libc::EINVAL));
    }
    // libpsi writes strlen(buf)+1. psi_write's C string ends at the first NUL.
    let data = data.split(|&c| c == 0).next().unwrap_or_default();
    let text = std::str::from_utf8(data).map_err(|_| err(libc::EINVAL))?;
    let mut words = text.split_ascii_whitespace();
    let stall = match words.next() {
        Some("some") => "some",
        Some("full") => "full",
        _ => return Err(err(libc::EINVAL)),
    };
    let mut number = || {
        words
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(err(libc::EINVAL))
    };
    let threshold = number()?;
    let window = number()?;
    if words.next().is_some()
        || !(500_000..=10_000_000).contains(&window)
        || threshold == 0
        || threshold > window
    {
        return Err(err(libc::EINVAL));
    }
    Ok(Trigger {
        stall,
        threshold,
        window,
    })
}
#[derive(Default)]
struct State {
    trigger: Option<Trigger>,
    pending: Vec<u8>,
}
impl State {
    fn accept(&mut self, data: &[u8]) -> Result<&Trigger, i64> {
        let trigger = parse(data)?;
        if self.trigger.is_some() {
            return Err(err(libc::EBUSY));
        }
        self.trigger = Some(trigger);
        Ok(self.trigger.as_ref().unwrap())
    }
}
struct Pressure {
    resource: &'static str,
    state: Mutex<State>,
}
impl File for Pressure {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        Ok(crate::bootconfig::copy_text(TEXT.as_bytes(), pos, out))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        let mut s = self.state.lock().expect("psi");
        if s.pending.len().saturating_add(data.len()) > 32 {
            return Err(err(libc::EINVAL));
        }
        s.pending.extend_from_slice(data);
        Ok(data.len())
    }
    fn write_keeps_offset(&self) -> bool {
        true
    }
    fn write_done(&self, _of: &OpenFile, call: &Call, result: i64) -> i64 {
        let mut state = self.state.lock().expect("psi");
        let data = std::mem::take(&mut state.pending);
        if result < 0 {
            return result;
        }
        let trigger = match state.accept(&data) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let comm =
            std::fs::read_to_string(format!("/proc/{}/comm", call.host_tid())).unwrap_or_default();
        call.inst().kmsg.log_kernel(
            6,
            &format!(
                "appos-kernel: psi trigger {} {} {} {} comm={}",
                self.resource,
                trigger.stall,
                trigger.threshold,
                trigger.window,
                comm.trim_end()
            ),
        );
        result
    }
}
pub fn register(vfs: &Arc<Vfs>) {
    for (i, resource) in ["memory", "cpu", "io"].into_iter().enumerate() {
        // 6.1 psi_proc_init creates all three files with 0666. init changes memory.
        let attrs = NodeAttrs {
            path: format!("/proc/pressure/{resource}"),
            link: None,
            mode: libc::S_IFREG | 0o666,
            uid: 0,
            gid: 0,
            rdev: 0,
            flags: NODE_F_SYNC | NODE_F_POLL_IDLE | NODE_F_META,
            dev: 3,
            ino: 0x20c00 + i as u64,
            size: 0,
        };
        let open = move |_flags| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(Pressure {
                resource,
                state: Mutex::new(State::default()),
            }))
        };
        vfs.register(&attrs, Arc::new(open)).expect("psi node");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn triggers() {
        for stall in ["some", "full"] {
            for window in [500_000, 10_000_000] {
                assert_eq!(
                    parse(format!("{stall} {window} {window}\0").as_bytes()),
                    Ok(Trigger {
                        stall,
                        threshold: window,
                        window
                    })
                );
            }
        }
        for bad in [
            "",
            "bogus 1 2",
            "some",
            "some x 1000000",
            "some 1 x",
            "some -1 1000000",
            "some 4294967296 1000000",
            "some 0 1000000",
            "some 1 499999",
            "some 1 10000001",
            "some 2000000 1000000",
            "full 1 1000000 extra",
            "                                 ",
        ] {
            assert_eq!(parse(bad.as_bytes()), Err(-22), "{bad:?}");
        }
        assert_eq!(parse(b"some 1 1000000\xff"), Err(-22));
        let mut state = State::default();
        assert!(state.accept(b"some 70000 1000000").is_ok());
        assert_eq!(state.accept(b"some 1 1000000"), Err(-16));
    }
}
