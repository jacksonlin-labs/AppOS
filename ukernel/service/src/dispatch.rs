//! Where a forwarded syscall meets its implementation. Fd-based calls on virtual
//! files arrive as private numbers and go to `crate::vfs`.

use crate::channel::Call;
use crate::identity;
use crate::storage;
#[cfg(feature = "debug-switches")]
use crate::testops;
use crate::vfs;
#[cfg(feature = "debug-switches")]
use appos_proto::NR_TEST;
use appos_proto::{NR_CRED, NR_ID_PROC, NR_MNT_MOUNT, NR_NS_SET, NR_PRIVATE};

pub fn syscall(call: &Call) -> i64 {
    if matches!(call.nr, appos_proto::NR_MOD_LOAD | appos_proto::NR_MOD_DELETE) {
        return crate::modules_io::syscall(call);
    }
    if (appos_proto::NR_KEY_ADD..=appos_proto::NR_KEY_REQUEST).contains(&call.nr) {
        return crate::keys_io::syscall(call);
    }
    if call.nr == appos_proto::NR_BPF {
        return crate::bpf_io::syscall(call);
    }
    if call.nr == appos_proto::NR_VSOCK {
        return crate::gfxdev::vsock(call);
    }
    if (appos_proto::NR_XT..=appos_proto::NR_NL_OPT).contains(&call.nr) || call.nr == appos_proto::NR_SOCK
        || call.nr == appos_proto::NR_NET_IFREQ
    {
        return crate::netns::syscall(call);
    }
    if call.nr == appos_proto::NR_TRACE {
        #[cfg(feature = "debug-switches")]
        return trace(call);
        #[cfg(not(feature = "debug-switches"))]
        return -(libc::ENOSYS as i64);
    }
    if call.nr == appos_proto::NR_REBOOT {
        return crate::power::reboot(call);
    }
    if (appos_proto::NR_CG_MKDIR..=appos_proto::NR_CG_OPEN).contains(&call.nr) {
        return crate::cgroupfs::syscall(call);
    }
    if (appos_proto::NR_FS_IOCTL..=appos_proto::NR_FS_SWAP).contains(&call.nr) {
        return crate::fsfake_io::syscall(call);
    }
    if (appos_proto::NR_SEC_ATTR..=appos_proto::NR_SEC_GENFS).contains(&call.nr) {
        return crate::selinuxfs::syscall(call);
    }
    if (NR_CRED..=NR_ID_PROC).contains(&call.nr) {
        return identity::syscall(call);
    }
    if (NR_MNT_MOUNT..=NR_NS_SET).contains(&call.nr)
        || matches!(call.nr, appos_proto::NR_PTS_NOTE | appos_proto::NR_PTS_DIR | appos_proto::NR_UEVENT_OPEN | appos_proto::NR_MEDIA_NOTE)
    {
        return storage::syscall(call);
    }
    if call.nr >= NR_PRIVATE {
        return vfs::syscall(call);
    }
    #[cfg(feature = "debug-switches")]
    if call.nr == NR_TEST && call.inst().test_ops {
        return testops::run(call);
    }
    -(libc::ENOSYS as i64)
}

/// M3-03 debugging: one line of the shim's on the console, when the service has `--trace`.
#[cfg(feature = "debug-switches")]
fn trace(call: &Call) -> i64 {
    if !call.inst().trace.load(std::sync::atomic::Ordering::Relaxed) {
        return -(libc::ENOSYS as i64);
    }
    let len = (call.args[1].clamp(0, 256)) as usize;
    let mut text = vec![0u8; len];
    if let Err(e) = call.read_mem(call.args[0] as u64, &mut text) {
        return e;
    }
    let host = call.host_tid();
    let comm = std::fs::read_to_string(format!("/proc/{host}/comm")).unwrap_or_default();
    eprintln!(
        "appos-kernel: trace {}/{} {}: {}",
        call.tid(),
        host,
        comm.trim_end(),
        String::from_utf8_lossy(&text)
    );
    0
}
