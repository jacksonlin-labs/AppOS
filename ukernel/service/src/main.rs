//! appos-kernel: the user-space kernel service of one AppOS instance.
//!
//! The shim starts this process before any guest exists and hands it the service
//! end of the instance socket (`--instance-fd=N`). `loader/shim/proto.h` has the
//! wire protocol. One thread reads the instance and control sockets
//! (`instance::run`); each guest thread gets a service thread of its own
//! (`channel::serve`), so a blocked call holds up nobody else. New syscalls go in
//! `dispatch::syscall`.

/// M7-12: the service's log lines go to its stderr, a pipe the shell App may close first
/// (it drops the control connection, the machine is on its way down). std's `eprintln!`
/// panics when the write fails (EPIPE), and with `panic = "abort"` that took the service
/// down mid-shutdown (research/m7/m7-08/pixel7-20261117/files-run1). This one, defined
/// before every module so it shadows std's in all of them, drops a line it cannot write.
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod apexstore;
mod ashmem;
mod binderfs;
mod battery;
mod bootconfig;
mod bpf;
mod bpf_io;
#[allow(dead_code)] mod blockabi;
mod cgroupfs;
mod clipboard;
mod ctl;
#[allow(dead_code, unused_variables)] mod cgtree;
mod channel;
#[allow(dead_code)] mod cred;
mod devpts;
mod dispatch;
/// M7-05: the guest's DNS server 10.0.2.3:53.
mod dns;
mod evdev;
mod fsfake;
mod fileio;
mod fuse;
#[allow(dead_code, unused_variables)] mod gfxabi;
mod gfxdev;
mod gfxhost;
#[allow(dead_code)] mod gfxwire;
mod fsfake_io;
mod dmtable;
mod ext4fresh;
mod firststage;
mod hci;
mod identity;
mod instance;
mod keys;
mod keys_io;
mod kmsg;
mod layoutfacts;
#[allow(dead_code)] mod looptable;
#[allow(dead_code)] mod mntns;
mod net;
#[allow(dead_code)] mod netlink;
mod netns;
mod modules;
mod modules_io;
mod objtable;
mod power;
mod procfs;
#[allow(dead_code)] mod sepolicy;
mod selinuxfs;
mod shm;
mod snd;
#[allow(dead_code)] mod sockrec;
mod porttable;
mod storage;
mod storecheck;
mod sysctl;
mod psi;
mod qemud;
// M6-04: Peers keeps a full table API; not every part has a caller yet.
#[allow(dead_code)]
mod relay;
#[cfg(feature = "debug-switches")]
mod testdev;
#[cfg(feature = "debug-switches")]
mod testops;
mod uevent;
mod uevent_io;
mod vfs;
#[allow(dead_code)] mod xtables;
mod xtquota;
#[cfg(test)]
mod e2e_tests;

use std::os::fd::{FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::sync::Arc;

struct Options {
    instance_fd: i32,
    test_ops: bool,
    /// M3-06: the shell App's graphics backend, an abstract socket name.
    gfx_host: Option<String>,
    /// M3-07 debugging: the App's side reads as root (`Instance::host_root`).
    #[cfg(feature = "debug-switches")]
    host_root: bool,
    /// M3-03 debugging: print the shim's TRACE lines (`Instance::trace`).
    #[cfg(feature = "debug-switches")]
    trace: bool,
    /// M4-02: the shell App's process, which the machine does not outlive.
    app_pid: Option<u32>,
    /// M6-07: the shell App's control socket, an abstract socket name (ctl.rs).
    ctl_host: Option<String>,
    /// M6-04 (docs/12 §4.0): the outbound gate, shut unless the App launched the instance
    /// with it open (its --outbound-open test build, or a debug build's test run). M7-06: or
    /// the App's setting 客户机联网 opened it for this boot (docs/12 §5.6; service.c).
    outbound_open: bool,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut instance_fd = None;
    #[cfg(feature = "debug-switches")]
    let mut test_ops = false;
    #[cfg(not(feature = "debug-switches"))]
    let test_ops = false;
    let mut gfx_host = None;
    #[cfg(feature = "debug-switches")]
    let mut host_root = false;
    #[cfg(feature = "debug-switches")]
    let mut trace = false;
    let mut app_pid = None;
    let mut ctl_host = None;
    let mut outbound_open = false;
    for arg in args {
        #[cfg(feature = "debug-switches")]
        match arg.as_str() {
            "--test-ops" => { test_ops = true; continue; }
            "--host-root" => { host_root = true; continue; }
            "--trace" => { trace = true; continue; }
            _ => {}
        }
        if arg == "--outbound-open" {
            outbound_open = true;
        } else if let Some(value) = arg.strip_prefix("--instance-fd=") {
            instance_fd = Some(value.parse::<i32>().map_err(|e| format!("{arg}: {e}"))?);
        } else if let Some(value) = arg.strip_prefix("--app-pid=") {
            match value.parse::<u32>() {
                Ok(pid) if pid > 0 => app_pid = Some(pid),
                _ => return Err(format!("{arg}: bad pid")),
            }
        } else if let Some(name) = arg.strip_prefix("--gfx-host=") {
            if !gfxwire::valid_host_name(name) {
                return Err(format!("{arg}: bad socket name"));
            }
            gfx_host = Some(name.to_string());
        } else if let Some(name) = arg.strip_prefix("--ctl-host=") {
            if !gfxwire::valid_host_name(name) {
                return Err(format!("{arg}: bad socket name"));
            }
            ctl_host = Some(name.to_string());
        } else {
            return Err(format!("unknown argument {arg}"));
        }
    }
    match instance_fd {
        Some(fd) if fd >= 0 => Ok(Options {
            instance_fd: fd, test_ops, gfx_host, app_pid, ctl_host, outbound_open,
            #[cfg(feature = "debug-switches")]
            host_root,
            #[cfg(feature = "debug-switches")]
            trace,
        }),
        _ => Err("--instance-fd=N is required".into()),
    }
}

fn main() -> ExitCode {
    // M6-13 (M6-16 known limit 1, docs/12 §3.2): the guest shares this process's uid, and
    // guest code that jumps to a `svc` in the loader's text reaches the kernel without the
    // shim's pid checks. What stands between it and this process's memory and fds
    // (ptrace, process_vm_readv/writev, pidfd_getfd, /proc/<pid>/mem) is then the kernel's
    // dumpable check alone; the exec that started this process set the flag again, so it
    // goes before anything else. Nothing reads this process from outside: it reads guests,
    // not the other way round. (hidepid=2 also hides it from the App's own /proc walk,
    // Power.sweep, as it already hides every non-dumpable process; the service ends with
    // its instance socket and with the App.)
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        eprintln!("appos-kernel: PR_SET_DUMPABLE: {}", std::io::Error::last_os_error());
        return ExitCode::FAILURE;
    }
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("appos-kernel: {message}");
            return ExitCode::from(2);
        }
    };
    // M5-07 / M5-09 / M9-04: resolve APPOS_GUEST_DIR (relative to cwd, default "guest"),
    // locate store.current, validate format 3 + layout.json + optional shell-App expectations.
    let cwd = std::env::current_dir().unwrap_or_default();
    let guest = match storecheck::resolve_guest_dir(
        &cwd,
        std::env::var_os(storecheck::GUEST_DIR_ENV).as_deref(),
    ) {
        Ok(dir) => dir,
        Err(why) => {
            eprintln!("appos-kernel: invalid {}: {why}", storecheck::GUEST_DIR_ENV);
            return ExitCode::from(2);
        }
    };
    let expect = match storecheck::Expect::from_env() {
        Ok(expect) => expect,
        Err(why) => {
            eprintln!("{}{why}", storecheck::MARKER);
            return ExitCode::from(appos_proto::EXIT_STORE_MISMATCH);
        }
    };
    let checked = match storecheck::locate(&guest) {
        Ok(None) => {
            eprintln!("appos-kernel: no store: no {}", guest.join("store.current").display());
            Ok(None)
        }
        Ok(Some(dir)) => storecheck::check(&dir, &expect).map(|store| match store {
            storecheck::Store::Absent => {
                eprintln!("appos-kernel: no store at {}", dir.display());
                None
            }
            storecheck::Store::Current(verified) => Some(Arc::new(verified)),
        }),
        Err(why) => Err(why),
    };
    let verified = match checked {
        Ok(verified) => verified,
        Err(why) => {
            eprintln!("{}{why}", storecheck::MARKER);
            return ExitCode::from(appos_proto::EXIT_STORE_MISMATCH);
        }
    };
    storecheck::init_runtime(guest, verified);
    // Sole owner: the fd was inherited and nothing else in this process names it.
    let fd = unsafe { OwnedFd::from_raw_fd(options.instance_fd) };
    let instance = match instance::Instance::new(options.test_ops) {
        Ok(instance) => Arc::new(instance),
        Err(error) => {
            eprintln!("appos-kernel: shared region: {error}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(feature = "debug-switches")]
    if options.host_root {
        instance.host_root.store(true, std::sync::atomic::Ordering::Relaxed);
        eprintln!("appos-kernel: host-root: the App's side reads as root");
    }
    #[cfg(feature = "debug-switches")]
    if options.trace {
        instance.trace.store(true, std::sync::atomic::Ordering::Relaxed);
        eprintln!("appos-kernel: trace: failed calls are printed");
        channel::slow::watch();
    }
    if options.outbound_open {
        instance.netns.set_outbound(true);
        eprintln!("appos-kernel: outbound gate: OPEN (docs/12 §4.0, §5.6)");
    }
    if let Some(pid) = options.app_pid {
        instance::watch_app(&instance, pid);
    }
    {
        let inst = instance.clone();
        let _ = gfxhost::POWER_BUTTON.set(Box::new(move || power::shutdown(&inst)));
    }
    // M6-07: the App's control channel, before any guest runs (docs/12 §6.2). Without it
    // the instance runs as before; once attached, its end is the App's end.
    if let Some(name) = &options.ctl_host {
        match ctl::attach(&instance, name) {
            Ok(()) => eprintln!("appos-kernel: ctl host @{name}: attached"),
            Err(error) => eprintln!("appos-kernel: ctl host @{name}: {error}"),
        }
    }
    // Before any guest runs: the guest's EGL does not retry a failed host connection.
    // Without the App the M3-05 stubs stay, so a broken backend never stops a boot.
    if let Some(name) = &options.gfx_host {
        match gfxhost::attach(&instance.storage.gfx, &instance.storage.input, name) {
            Ok((host, display)) => {
                bootconfig::set_display(true);
                eprintln!(
                    "appos-kernel: gfx host @{name}: attached, flags {:#x}, display {}x{} density {}",
                    host.flags(),
                    display.width,
                    display.height,
                    display.density
                )
            }
            Err(error) => eprintln!("appos-kernel: gfx host @{name}: {error}"),
        }
    }
    match instance::run(&instance, net::Sock::from(fd)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("appos-kernel: instance socket: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    fn parse(args: &[&str]) -> Result<(i32, bool), String> {
        parse_args(args.iter().map(|s| s.to_string())).map(|o| (o.instance_fd, o.test_ops))
    }

    /// M6-04: the gate is shut unless the launch says otherwise, in every build.
    #[test]
    fn outbound_gate_argument() {
        let args = |a: &[&str]| parse_args(a.iter().map(|s| s.to_string())).unwrap().outbound_open;
        assert!(!args(&["--instance-fd=3"]));
        assert!(args(&["--instance-fd=3", "--outbound-open"]));
        assert!(parse(&["--instance-fd=3", "--outbound-open=1"]).is_err());
    }

    #[test]
    fn gfx_host_argument() {
        let o = parse_args(["--instance-fd=3", "--gfx-host=com.jacksonlin.labs.appos.gfx"].iter().map(|s| s.to_string())).unwrap();
        assert_eq!(o.gfx_host.as_deref(), Some("com.jacksonlin.labs.appos.gfx"));
        assert!(parse(&["--instance-fd=3", "--gfx-host="]).is_err());
        assert!(parse(&["--instance-fd=3", "--gfx-host=a/b"]).is_err());
        assert_eq!(parse_args(["--instance-fd=3"].iter().map(|s| s.to_string())).unwrap().gfx_host, None);
        #[cfg(feature = "debug-switches")]
        {
        assert!(!parse_args(["--instance-fd=3"].iter().map(|s| s.to_string())).unwrap().host_root);
        let o = parse_args(["--instance-fd=3", "--gfx-host=g", "--host-root"].iter().map(|s| s.to_string())).unwrap();
        assert!(o.host_root && o.gfx_host.as_deref() == Some("g"));
        assert!(!o.trace);
        assert!(parse_args(["--instance-fd=3", "--trace"].iter().map(|s| s.to_string())).unwrap().trace);
        }
        assert_eq!(parse_args(["--instance-fd=3", "--app-pid=4242"].iter().map(|s| s.to_string())).unwrap().app_pid, Some(4242));
        assert_eq!(parse_args(["--instance-fd=3"].iter().map(|s| s.to_string())).unwrap().app_pid, None);
        assert!(parse(&["--instance-fd=3", "--app-pid=0"]).is_err());
        assert!(parse(&["--instance-fd=3", "--app-pid=x"]).is_err());
    }

    #[test]
    fn ctl_host_argument() {
        let o = parse_args(["--instance-fd=3", "--ctl-host=com.jacksonlin.labs.appos.ctl.0a1b"].iter().map(|s| s.to_string())).unwrap();
        assert_eq!(o.ctl_host.as_deref(), Some("com.jacksonlin.labs.appos.ctl.0a1b"));
        assert!(parse(&["--instance-fd=3", "--ctl-host="]).is_err());
        assert!(parse(&["--instance-fd=3", "--ctl-host=a b"]).is_err());
        assert_eq!(parse_args(["--instance-fd=3"].iter().map(|s| s.to_string())).unwrap().ctl_host, None);
    }

    #[cfg(not(feature = "debug-switches"))]
    #[test]
    fn debug_switches_rejected() {
        for switch in ["--host-root", "--trace", "--test-ops"] {
            assert_eq!(parse(&["--instance-fd=3", switch]), Err(format!("unknown argument {switch}")));
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&["--instance-fd=3"]), Ok((3, false)));
        #[cfg(feature = "debug-switches")]
        assert_eq!(parse(&["--instance-fd=3", "--test-ops"]), Ok((3, true)));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--instance-fd=x"]).is_err());
        assert!(parse(&["--instance-fd=-1"]).is_err());
        assert!(parse(&["--instance-fd=3", "--other"]).is_err());
    }
}
