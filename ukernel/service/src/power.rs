//! reboot(2) when the instance is the machine. The guest believes it runs on the real
//! kernel, so this is `kernel/reboot.c` as `init_pid_ns` sees it: CAP_SYS_BOOT first,
//! then the magic numbers, then the command. Restart, halt and power-off end the
//! instance: every guest process is killed, the caller with them (`Instance::stop`).
//!
//! M4-02: the machine's power button, for the shell App's 关机 (`shutdown`). An AVD is
//! turned off from the host with `adb shell setprop sys.powerctl shutdown`; so is this
//! one, by the service itself on init's property socket, where it reads as that shell
//! (`identity::query`). init then runs its shutdown (services, vold, sync, umount) and
//! ends in reboot(2) above. Should it not have ended the machine in SHUTDOWN_GRACE, or
//! not take the request at all, the machine is stopped from here.

use crate::channel::Call;
use crate::identity;
use crate::instance::Instance;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// init's own budget is `ro.build.shutdown_timeout` (6 s unset) for the services, then
/// vold, sync and the unmounts: this covers it with room to spare.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// property_service's socket timeout for one request is 2 s.
const PROP_TIMEOUT: Duration = Duration::from_secs(5);
const PROP_SOCKET: &str = "/dev/socket/property_service";
/// bionic's `PROP_MSG_SETPROP2` and `PROP_SUCCESS` (system_properties/include/.../prop_msg.h).
const PROP_MSG_SETPROP2: u32 = 0x0002_0001;
const PROP_SUCCESS: u32 = 0;

const CAP_SYS_BOOT: u32 = 22;
const MAGIC1: u32 = 0xfee1_dead;
const MAGIC2: [u32; 4] = [672_274_793, 85_072_278, 369_367_448, 537_993_216];
const CMD_RESTART: u32 = 0x0123_4567;
const CMD_HALT: u32 = 0xcdef_0123;
const CMD_CAD_ON: u32 = 0x89ab_cdef;
const CMD_CAD_OFF: u32 = 0x0000_0000;
const CMD_POWER_OFF: u32 = 0x4321_fedc;
const CMD_RESTART2: u32 = 0xa1b2_c3d4;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// M9-07: classifies a `reboot(2)` command that ends the machine as a clean user/guest shutdown
/// ("power_off" / "halt" / "restart"), or `None` for non-stopping commands and fatal/error
/// restart targets (e.g. init's fatal `bootloader` / `recovery` / `panic` reboot).
pub fn clean_shutdown_kind(cmd: u32, arg: Option<&str>) -> Option<&'static str> {
    match cmd {
        CMD_POWER_OFF => Some("power_off"),
        CMD_HALT => Some("halt"),
        CMD_RESTART => Some("restart"),
        CMD_RESTART2 => match arg {
            None | Some("") | Some("userrequested") => Some("restart"),
            Some(_) => None,
        },
        _ => None,
    }
}

/// What the kernel prints before it stops, or None for a command that does not stop.
pub fn decide(magic1: u32, magic2: u32, cmd: u32, arg: Option<&str>) -> Result<Option<String>, i64> {
    if magic1 != MAGIC1 || !MAGIC2.contains(&magic2) {
        return Err(err(libc::EINVAL));
    }
    match cmd {
        CMD_CAD_ON | CMD_CAD_OFF => Ok(None),
        CMD_RESTART => Ok(Some("reboot: Restarting system".into())),
        CMD_RESTART2 => Ok(Some(format!("reboot: Restarting system with command '{}'", arg.unwrap_or("")))),
        CMD_HALT => Ok(Some("reboot: System halted".into())),
        CMD_POWER_OFF => Ok(Some("reboot: Power down".into())),
        _ => Err(err(libc::EINVAL)),
    }
}

pub fn reboot(call: &Call) -> i64 {
    if !identity::capable(call, CAP_SYS_BOOT) {
        return err(libc::EPERM);
    }
    let [magic1, magic2, cmd, arg, ..] = call.args;
    let (magic1, magic2, cmd) = (magic1 as u32, magic2 as u32, cmd as u32);
    let text = if cmd == CMD_RESTART2 && magic1 == MAGIC1 && MAGIC2.contains(&magic2) {
        // `strncpy_from_user` of 256 bytes: a bad pointer is EFAULT.
        let mut buf = [0u8; 256];
        let n = call.read_mem_short(arg as u64, &mut buf);
        if n == 0 {
            return err(libc::EFAULT);
        }
        let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    } else {
        None
    };
    match decide(magic1, magic2, cmd, text.as_deref()) {
        Err(errno) => errno,
        Ok(None) => 0,
        Ok(Some(line)) => {
            call.inst().kmsg.log_kernel(0, &line);
            if let Some(kind) = clean_shutdown_kind(cmd, text.as_deref()) {
                crate::ctl::notify_shutdown(kind);
            }
            call.owners().0.stop_quietly();
            0
        }
    }
}

/// What a `SETPROP2` request is on the wire: the command, then each string as its
/// length and bytes.
fn setprop2(name: &str, value: &str) -> Vec<u8> {
    let mut out = PROP_MSG_SETPROP2.to_ne_bytes().to_vec();
    for text in [name, value] {
        out.extend_from_slice(&(text.len() as u32).to_ne_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// One property set on init's socket at the host path `socket`: init's answer.
fn set_property(socket: &str, name: &str, value: &str) -> std::io::Result<u32> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(PROP_TIMEOUT))?;
    stream.set_write_timeout(Some(PROP_TIMEOUT))?;
    stream.write_all(&setprop2(name, value))?;
    let mut answer = [0u8; 4];
    stream.read_exact(&mut answer)?;
    Ok(u32::from_ne_bytes(answer))
}

/// The App's 关机: once per instance; the rest of it runs on a thread of its own.
pub fn shutdown(inst: &Arc<Instance>) {
    if inst.power_off.swap(true, Ordering::AcqRel) || inst.stopping() {
        return;
    }
    let inst = inst.clone();
    let spawned = std::thread::Builder::new().name("power".into()).spawn(move || {
        let Some(socket) = inst.storage.host_path(PROP_SOCKET) else {
            inst.stop("power button: no property socket, nothing to shut down gracefully");
            return;
        };
        match set_property(&socket, "sys.powerctl", "shutdown") {
            Ok(PROP_SUCCESS) => {
                inst.kmsg.log_kernel(5, "appos: power button: sys.powerctl=shutdown");
                eprintln!("appos-kernel: power: sys.powerctl=shutdown taken, {} s grace", SHUTDOWN_GRACE.as_secs());
            }
            Ok(code) => {
                inst.stop(&format!("power button: init refused sys.powerctl ({code:#x})"));
                return;
            }
            Err(error) => {
                inst.stop(&format!("power button: property socket: {error}"));
                return;
            }
        }
        std::thread::sleep(SHUTDOWN_GRACE);
        if !inst.stopping() {
            inst.stop(&format!("power button: init's shutdown did not end in {} s", SHUTDOWN_GRACE.as_secs()));
        }
    });
    if let Err(error) = spawned {
        eprintln!("appos-kernel: power: no thread: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setprop2_wire() {
        let bytes = setprop2("sys.powerctl", "shutdown");
        assert_eq!(&bytes[..4], &0x0002_0001u32.to_ne_bytes());
        assert_eq!(&bytes[4..8], &12u32.to_ne_bytes());
        assert_eq!(&bytes[8..20], b"sys.powerctl");
        assert_eq!(&bytes[20..24], &8u32.to_ne_bytes());
        assert_eq!(&bytes[24..], b"shutdown");
    }

    #[test]
    fn clean_shutdown_classification() {
        assert_eq!(clean_shutdown_kind(CMD_POWER_OFF, None), Some("power_off"));
        assert_eq!(clean_shutdown_kind(CMD_HALT, None), Some("halt"));
        assert_eq!(clean_shutdown_kind(CMD_RESTART, None), Some("restart"));
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, None), Some("restart"));
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, Some("")), Some("restart"));
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, Some("userrequested")), Some("restart"));
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, Some("bootloader")), None);
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, Some("recovery")), None);
        assert_eq!(clean_shutdown_kind(CMD_RESTART2, Some("panic")), None);
        assert_eq!(clean_shutdown_kind(CMD_CAD_ON, None), None);
        assert_eq!(clean_shutdown_kind(CMD_CAD_OFF, None), None);
    }

    /// A stand-in for init's property socket: the request as sent, and init's answer back.
    #[test]
    fn set_property_round_trip() {
        let dir = std::env::temp_dir().join(format!("appos-power-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("property_service");
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; 32];
            s.read_exact(&mut got).unwrap();
            s.write_all(&0u32.to_ne_bytes()).unwrap();
            got
        });
        let answer = set_property(path.to_str().unwrap(), "sys.powerctl", "shutdown").unwrap();
        assert_eq!(answer, PROP_SUCCESS);
        assert_eq!(server.join().unwrap(), setprop2("sys.powerctl", "shutdown"));
        assert!(set_property(dir.join("absent").to_str().unwrap(), "a", "b").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commands() {
        let m2 = MAGIC2[0];
        assert_eq!(decide(1, m2, CMD_RESTART, None), Err(-22));
        assert_eq!(decide(MAGIC1, 7, CMD_RESTART, None), Err(-22));
        assert_eq!(decide(MAGIC1, m2, CMD_CAD_OFF, None), Ok(None));
        assert_eq!(decide(MAGIC1, MAGIC2[3], CMD_CAD_ON, None), Ok(None));
        assert_eq!(decide(MAGIC1, m2, CMD_POWER_OFF, None).unwrap().unwrap(), "reboot: Power down");
        assert_eq!(decide(MAGIC1, m2, CMD_RESTART2, Some("bootloader")).unwrap().unwrap(),
                   "reboot: Restarting system with command 'bootloader'");
        assert_eq!(decide(MAGIC1, m2, 0x45584543, None), Err(-22));
    }
}
