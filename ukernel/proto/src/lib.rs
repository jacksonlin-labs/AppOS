//! Wire protocol of appos-kernel. `loader/shim/proto.h` is the source of truth.
#![forbid(unsafe_code)]
/// Control-channel frames and request/reply ids (docs/12 §6.2).
pub mod ctl;
/// `pipe:clipboard` frames (docs/12 §11.1).
pub mod clipboard;
pub mod agent;
pub mod media;
/// DNS validation and control-channel payloads (docs/12 §6.2).
pub mod dns;
/// Battery control messages and power_supply text (docs/12 §6.2 / §11.2).
pub mod battery;
pub mod fileio;
/// M8-01: the ALSA ABI of /dev/snd and the `appos.pcm` stream header (docs/12 §11.3).
pub mod alsa;
/// Accelerometer control messages and qemud frames (docs/12 §6.2 / §11.4).
pub mod sensor;

use std::fmt;

pub const PROTO_MAGIC: u32 = 0x3150_4141;
/// 2: M3-16, MEM_READV/MEM_WRITEV and preloaded requests.
pub const PROTO_VERSION: u16 = 2;
pub const MAGIC: u32 = PROTO_MAGIC;
pub const VERSION: u16 = PROTO_VERSION;
pub const MSG_SIZE: usize = 88;
pub const MEM_CHUNK: usize = 65536;

pub const KIND_REG_PROCESS: u16 = 1;
pub const KIND_REG_THREAD: u16 = 2;
pub const KIND_SYSCALL: u16 = 3;
pub const KIND_CANCEL: u16 = 4;
pub const KIND_MEM_DATA: u16 = 5;
pub const KIND_MEM_STATUS: u16 = 6;
pub const KIND_FD_DATA: u16 = 7;
pub const KIND_REG_WATCH: u16 = 8;
pub const KIND_ACK_PROCESS: u16 = 16;
pub const KIND_RESULT: u16 = 17;
pub const KIND_MEM_READ: u16 = 18;
pub const KIND_MEM_WRITE: u16 = 19;
pub const KIND_FD_GET: u16 = 20;
pub const KIND_FD_PUT: u16 = 21;
pub const KIND_FD_CLOSE: u16 = 22;
pub const KIND_MEM_READV: u16 = 23;
pub const KIND_MEM_WRITEV: u16 = 24;
/// Ranges in one MEM_READV / MEM_WRITEV, as (args[2i], args[2i+1]) pairs.
pub const MEM_RANGES: usize = 3;
/// SYSCALL.flags: guest memory follows the header (`decode_preload`).
pub const CALL_PRELOAD: u32 = 1;
pub const PRELOAD_SEGS: usize = 2;
pub const PRELOAD_CAP: usize = 4096;
/// The longest SYSCALL datagram: header, count, ranges and their bytes.
pub const REQUEST_MAX: usize = MSG_SIZE + 8 + 16 * PRELOAD_SEGS + PRELOAD_CAP;
pub const REG_VFORK: u32 = 1;
pub const REG_WANT_SHM: u32 = 2;
pub const REG_IMAGE: u32 = 4;
pub const REG_BOOT: u32 = 8;
pub const ACK_KNOWN: u32 = 1;
pub const ACK_NO_IMAGE: u32 = 2;

/// M5-07 (docs/12 §7.1): the service's own exit status when the store under its cwd
/// was not unpacked for this build (`format` or `build` of an index header differs from
/// the descriptor the App ships). Not a wire constant, so not in proto.h: the service
/// runs orphaned and the loader only sees it gone (SHIM_EXIT_SERVICE_LOST). The App
/// learns it from the service's one stderr line, `appos-kernel: store version
/// mismatch (exit 78): …`, which carries this value.
pub const EXIT_STORE_MISMATCH: u8 = 78;
pub const RESULT_FD: u32 = 1;
pub const RESULT_DRAIN: u32 = 2;
pub const RESULT_NOTIFY: u32 = 4;
pub const RESULT_DONTFORK: u32 = 8;

pub const ERESTARTSYS: i64 = 512;
pub const ERESTARTNOINTR: i64 = 513;
pub const ERESTARTNOHAND: i64 = 514;
pub const ERESTART_RESTARTBLOCK: i64 = 516;
pub const NR_PRIVATE: i64 = 0x10000;
pub const NR_VFD_OPEN: i64 = 0x10001;
pub const NR_VFD_IOCTL: i64 = 0x10002;
pub const NR_VFD_READ: i64 = 0x10003;
pub const NR_VFD_WRITE: i64 = 0x10004;
pub const NR_VFD_READV: i64 = 0x10005;
pub const NR_VFD_WRITEV: i64 = 0x10006;
pub const NR_VFD_LSEEK: i64 = 0x10007;
pub const NR_VFD_MMAP: i64 = 0x10008;
pub const NR_VFD_MAPPED: i64 = 0x10009;
pub const NR_VFD_ACCESS: i64 = 0x1000a;
pub const NR_VFD_GETDENTS: i64 = 0x1000b;
/// node, op (0 get / 1 chmod / 2 chown), mode-or-uid, gid; RESULT mode,uid,gid.
/// op 3 / 4: security.selinux of any node, get (buffer, size) or set (value, length).
pub const NR_VFD_META: i64 = 0x1000c;
pub const NR_CRED: i64 = 0x10010;
pub const NR_ID_QUERY: i64 = 0x10011;
/// ID_QUERY args[3]: the pid is a unix socket's peer (M4-02; proto.h).
pub const ID_PEER: i64 = 1;
pub const NR_ID_SIGNAL: i64 = 0x10012;
pub const NR_ID_LIST: i64 = 0x10013;
pub const NR_ID_WAIT: i64 = 0x10014;
pub const NR_ID_NOFILE: i64 = 0x10015;
pub const NR_ID_EXEC: i64 = 0x10016;
pub const NR_ID_PROC: i64 = 0x10017;
pub const NR_MNT_MOUNT: i64 = 0x10020;
pub const NR_MNT_UMOUNT: i64 = 0x10021;
pub const NR_VIEW_DIR: i64 = 0x10022;
pub const NR_VIEW_DEVICE: i64 = 0x10024;
pub const NR_NS_UNSHARE: i64 = 0x10025;
pub const NR_NS_OPEN: i64 = 0x10026;
pub const NR_NS_SET: i64 = 0x10027;
pub const NR_FS_IOCTL: i64 = 0x10030;
pub const NR_FS_QUOTA: i64 = 0x10031;
pub const NR_FS_SWAP: i64 = 0x10032;
pub const NR_SEC_ATTR: i64 = 0x10040;
pub const NR_SEC_EXEC: i64 = 0x10041;
/// M3-04: genfscon's label for an inode of a bpf mount; proto.h.
pub const NR_SEC_GENFS: i64 = 0x10042;
pub const GENFS_BPF: i64 = 1;
pub const NR_MOD_LOAD: i64 = 0x10050;
pub const NR_MOD_DELETE: i64 = 0x10051;
pub const NR_REBOOT: i64 = 0x10060;
pub const NR_CG_MKDIR: i64 = 0x10070;
pub const NR_CG_RMDIR: i64 = 0x10071;
pub const NR_CG_OPEN: i64 = 0x10072;
pub const NR_PTS_NOTE: i64 = 0x10080;
pub const NR_PTS_DIR: i64 = 0x10081;
pub const NR_KEY_ADD: i64 = 0x10090;
pub const NR_KEY_CTL: i64 = 0x10091;
pub const NR_KEY_REQUEST: i64 = 0x10092;
/// No args; SCM_RIGHTS the service's end of a guest uevent socket (M3-14).
pub const NR_UEVENT_OPEN: i64 = 0x100a0;
/// cmd, attr, size, walked path, its length or -errno, new pin's meta (M3-01).
pub const NR_BPF: i64 = 0x100b0;
/// BPF: open RESULT args[1], the object's node, with flags args[2].
pub const BPF_OPEN: i64 = 1;
/// Network (M3-02): iptables sockopts and the guest's netlink sockets; proto.h, Network.
pub const NR_XT: i64 = 0x100c0;
/// M3-03 debugging: text, length; printed when the service has `--trace`.
pub const NR_TRACE: i64 = 0x100d0;
pub const NR_NL_OPEN: i64 = 0x100c1;
pub const NR_NL_BIND: i64 = 0x100c2;
pub const NR_NL_NAME: i64 = 0x100c3;
pub const NR_NL_SEND: i64 = 0x100c4;
pub const NR_NL_OPT: i64 = 0x100c5;
/// M3-04: an AF_VSOCK stream socket, a pipe connection to the emulator's host; proto.h.
pub const NR_VSOCK: i64 = 0x100c6;
pub const VSOCK_SOCKET: i64 = 0;
pub const VSOCK_CONNECT: i64 = 1;
/// M6-02: a guest inet socket's stand-in and its record (12 §4.2); proto.h, Network.
pub const NR_SOCK: i64 = 0x100c7;
pub const SOCK_OPEN: i64 = 0;
pub const SOCK_BIND: i64 = 1;
pub const SOCK_CONNECT: i64 = 2;
pub const SOCK_QUERY: i64 = 3;
/// M6-03: the port table (12 §4.4); proto.h, Network.
pub const SOCK_AUTOBIND: i64 = 4;
pub const SOCK_RECLAIM: i64 = 5;
pub const SOCK_NETDIR: i64 = 6;
pub const SOCK_OPT: i64 = 7;
pub const SOCK_ADDR: i64 = 8;
/// M6-04: a datagram stand-in's route to an external destination (proto.h).
pub const SOCK_ROUTE: i64 = 9;
/// M6-05: a stand-in's options read back (12 §4.6; proto.h).
pub const SOCK_GETOPT: i64 = 10;
/// M7-03: an interface ioctl (SIOCGIF* and the rest) on any guest socket; proto.h.
pub const NR_NET_IFREQ: i64 = 0x100c8;
/// M7-07: a file below a FUSE view changed (docs/12 §8.3); proto.h, Shared storage.
pub const NR_MEDIA_NOTE: i64 = 0x100e0;
pub const META_F_VERITY: u32 = 1;
pub const META_F_ENCRYPTED: u32 = 2;
pub const PROC_STATUS: i64 = 1;
pub const PROC_STAT: i64 = 2;
pub const PROC_MOUNTS: i64 = 3;
pub const PROC_MOUNTINFO: i64 = 4;
pub const PROC_MAPS: i64 = 5;
pub const PROC_FILESYSTEMS: i64 = 6;
pub const PROC_CGROUP: i64 = 7;
pub const PROC_CGROUPS: i64 = 8;
/// `/proc/<pid>/attr/<name>`: PROC_ATTR + one of the SEC_ATTR_*.
pub const PROC_ATTR: i64 = 16;
pub const SEC_ATTR_CURRENT: i64 = 0;
pub const SEC_ATTR_PREV: i64 = 1;
pub const SEC_ATTR_EXEC: i64 = 2;
pub const SEC_ATTR_FSCREATE: i64 = 3;
pub const SEC_ATTR_KEYCREATE: i64 = 4;
pub const SEC_ATTR_SOCKCREATE: i64 = 5;
pub const SIGNAL_PROCESS: i64 = 1;
pub const SIGNAL_THREAD: i64 = 2;
pub const SIGNAL_GROUP: i64 = 3;
pub const CRED_SECCOMP: i64 = 0x20001;
pub const NR_TEST: i64 = 0x0fa5;
pub const TEST_ECHO: i64 = 1;
pub const TEST_SUM: i64 = 2;
pub const TEST_ERRNO: i64 = 3;
pub const TEST_WHOAMI: i64 = 4;
pub const TEST_PID: i64 = 5;
pub const TEST_PEEK: i64 = 6;
pub const TEST_POKE: i64 = 7;
pub const TEST_PEEK_SHORT: i64 = 8;
pub const TEST_BLOCK: i64 = 9;
pub const TEST_STALE: i64 = 10;
pub const TEST_STATS: i64 = 11;
pub const STAT_CANCELS: i64 = 1;
pub const STAT_CHANNELS: i64 = 2;
pub const STAT_CHANNELS_EVER: i64 = 3;
pub const STAT_PROCESSES: i64 = 4;
pub const STAT_PARENT: i64 = 5;
pub const STAT_VFORK: i64 = 6;
pub const TEST_VSTAT: i64 = 12;
pub const VSTAT_ALIVE: i64 = 1;
pub const VSTAT_CLOSES: i64 = 2;
pub const VSTAT_OBJECTS: i64 = 3;
pub const VSTAT_CLOSES_ALL: i64 = 4;
pub const TEST_VWAKE: i64 = 13;
pub const TEST_VADOPT: i64 = 14;
pub const TEST_VDROP: i64 = 15;
pub const TEST_EXEC_NOTE: i64 = 16;
pub const TEST_PEEKV: i64 = 17;
pub const TEST_POKEV: i64 = 18;
pub const TEST_GFX: i64 = 19;
pub const TEST_INPUT: i64 = 20;
pub const GFX_PIPE_STAT: i64 = 1;
pub const GFX_PIPE_NAME: i64 = 2;
pub const GFX_PIPE_RECORD: i64 = 3;
pub const GFX_AS_STAT: i64 = 4;
pub const GFX_SYNC_INC: i64 = 5;
pub const GFX_SYNC_STAT: i64 = 6;
pub const GFX_FENCE_STATUS: i64 = 7;
pub const TDEV_ECHO: i64 = 0x7401;
pub const TDEV_SEEN: i64 = 0x7402;
pub const TDEV_LOWER: i64 = 0x7403;
pub const TDEV_BLOCK: i64 = 0x7404;

pub const SHM_MAGIC: u32 = 0x4d50_4141;
pub const SHM_VERSION: u32 = 3;
pub const SHM_STORE_PATH: usize = 1024;
pub const SHM_SIZE: usize = 0x530_1000;
pub const SHM_NODE_OFFSET: usize = 0x1000;
pub const SHM_NODE_CAP: usize = 4096;
pub const SHM_NODE_SIZE: usize = 256;
pub const SHM_NODE_PATH: usize = 192;
pub const SHM_SLOT_OFFSET: usize = 0x10_1000;
pub const SHM_SLOT_CAP: usize = 65536;
pub const SHM_SLOT_SIZE: usize = 32;
pub const SHM_SLOT_MUL: u64 = 0x1e37_79b9_7f4a_7c15;
pub const SHM_NS_OFFSET: usize = 0x30_1000;
pub const SHM_NS_CAP: usize = 1024;
pub const SHM_NS_SIZE: usize = 0x1_0000;
pub const SHM_INDEX_OFFSET: usize = 0x430_1000;
pub const SHM_INDEX_SIZE: usize = 0x100_0000;
pub const NS_HASH: usize = 2048;
pub const NS_ROWS: usize = 1024;
pub const NS_ROW_SIZE: usize = 32;
pub const NS_TEXT_OFFSET: usize = 0xa000;
pub const NS_TEXT_SIZE: usize = 0x6000;
pub const NS_HASH_OFFSET: usize = 0x18;
pub const NS_ROWS_OFFSET: usize = 0x1018;
pub const ROW_PASS: u32 = 1;
pub const ROW_HOST: u32 = 2;
pub const ROW_TREE: u32 = 3;
pub const ROW_NODES: u32 = 4;
pub const ROW_F_RDONLY: u32 = 1;
pub const ROW_F_NOSUID: u32 = 2;
pub const ROW_F_NODEV: u32 = 4;
pub const ROW_F_NOEXEC: u32 = 8;
pub const ROW_F_PAYLOAD: u32 = 16;
/// A selinuxfs mount: `statfs` says SELINUX_MAGIC.
pub const ROW_F_SELINUXFS: u32 = 32;
pub const ROW_F_ABSENT: u32 = 64;
/// A cgroup v1 mount: `statfs` says CGROUP_SUPER_MAGIC.
pub const ROW_F_CGROUP: u32 = 128;
/// A cgroup2 mount: `statfs` says CGROUP2_SUPER_MAGIC.
pub const ROW_F_CGROUP2: u32 = 256;
/// A devpts mount: ROW_PASS onto the host's /dev/pts, its root listed by the service.
pub const ROW_F_DEVPTS: u32 = 512;
/// A bpf mount: `statfs` says BPF_FS_MAGIC; pins are files carrying `BPF_XATTR`.
pub const ROW_F_BPF: u32 = 1024;
/// M7-07: a FUSE mount or a bind of one, a view of the lower /data/media (proto.h).
pub const ROW_F_FUSE: u32 = 2048;
/// M7-07: `media_rw`, the group of the shared volume's owner view (proto.h).
pub const AID_MEDIA_RW: u32 = 1023;
pub const BPF_XATTR: &str = "user.appos.bpf";
pub const IENTRY_SIZE: usize = 96;
pub const IENTRY_F_PAYLOAD: u32 = 1;
pub const META_XATTR: &str = "user.appos.meta";
pub const XATTR_PREFIX: &str = "user.appos.x.";
pub const SHM_FNV_OFFSET: u32 = 0x811c_9dc5;
pub const SHM_FNV_PRIME: u32 = 0x0100_0193;
pub const NODE_EMPTY: u32 = 0;
pub const NODE_LIVE: u32 = 1;
pub const NODE_TOMB: u32 = 2;
pub const NODE_F_SYNC: u32 = 1;
/// Keep both socket directions live; no readiness bytes for synchronous reads.
pub const NODE_F_POLL_IDLE: u32 = 2;
pub const NODE_F_SYSCTL: u32 = 4;
/// Per-instance mutable node metadata, queried via NR_VFD_META.
pub const NODE_F_META: u32 = 8;
/// M3-15: a mount table's open. The placeholder stays idle and each change of the
/// opener's namespace sends one byte; the shim reports a pending byte as
/// EPOLLPRI|EPOLLERR and drains it (`loader/shim/pollpri.c`).
pub const NODE_F_POLL_PRI: u32 = 16;
pub const CRED_GROUPS: usize = 64;
pub const CRED_SIZE: usize = 360;
pub const CRED_F_NNP: u32 = 1;

/// All C wire constants, using their original macro names.
pub const CONSTANTS: &[(&str, i64)] = &[
    ("APPOS_PROTO_MAGIC", PROTO_MAGIC as i64),
    ("APPOS_PROTO_VERSION", PROTO_VERSION as i64),
    ("APPOS_MSG_SIZE", MSG_SIZE as i64),
    ("APPOS_MEM_CHUNK", MEM_CHUNK as i64),
    ("APPOS_KIND_REG_PROCESS", KIND_REG_PROCESS as i64),
    ("APPOS_KIND_REG_THREAD", KIND_REG_THREAD as i64),
    ("APPOS_KIND_SYSCALL", KIND_SYSCALL as i64),
    ("APPOS_KIND_CANCEL", KIND_CANCEL as i64),
    ("APPOS_KIND_MEM_DATA", KIND_MEM_DATA as i64),
    ("APPOS_KIND_MEM_STATUS", KIND_MEM_STATUS as i64),
    ("APPOS_KIND_FD_DATA", KIND_FD_DATA as i64),
    ("APPOS_KIND_REG_WATCH", KIND_REG_WATCH as i64),
    ("APPOS_KIND_ACK_PROCESS", KIND_ACK_PROCESS as i64),
    ("APPOS_KIND_RESULT", KIND_RESULT as i64),
    ("APPOS_KIND_MEM_READ", KIND_MEM_READ as i64),
    ("APPOS_KIND_MEM_WRITE", KIND_MEM_WRITE as i64),
    ("APPOS_KIND_FD_GET", KIND_FD_GET as i64),
    ("APPOS_KIND_FD_PUT", KIND_FD_PUT as i64),
    ("APPOS_KIND_FD_CLOSE", KIND_FD_CLOSE as i64),
    ("APPOS_KIND_MEM_READV", KIND_MEM_READV as i64),
    ("APPOS_KIND_MEM_WRITEV", KIND_MEM_WRITEV as i64),
    ("APPOS_MEM_RANGES", MEM_RANGES as i64),
    ("APPOS_CALL_PRELOAD", CALL_PRELOAD as i64),
    ("APPOS_PRELOAD_SEGS", PRELOAD_SEGS as i64),
    ("APPOS_PRELOAD_CAP", PRELOAD_CAP as i64),
    ("APPOS_REG_VFORK", REG_VFORK as i64),
    ("APPOS_REG_WANT_SHM", REG_WANT_SHM as i64),
    ("APPOS_REG_IMAGE", REG_IMAGE as i64),
    ("APPOS_REG_BOOT", REG_BOOT as i64),
    ("APPOS_ACK_KNOWN", ACK_KNOWN as i64),
    ("APPOS_ACK_NO_IMAGE", ACK_NO_IMAGE as i64),
    ("APPOS_RESULT_FD", RESULT_FD as i64),
    ("APPOS_RESULT_DRAIN", RESULT_DRAIN as i64),
    ("APPOS_RESULT_NOTIFY", RESULT_NOTIFY as i64),
    ("APPOS_RESULT_DONTFORK", RESULT_DONTFORK as i64),
    ("APPOS_ERESTARTSYS", ERESTARTSYS),
    ("APPOS_ERESTARTNOINTR", ERESTARTNOINTR),
    ("APPOS_ERESTARTNOHAND", ERESTARTNOHAND),
    ("APPOS_ERESTART_RESTARTBLOCK", ERESTART_RESTARTBLOCK),
    ("APPOS_NR_PRIVATE", NR_PRIVATE),
    ("APPOS_NR_VFD_OPEN", NR_VFD_OPEN),
    ("APPOS_NR_VFD_IOCTL", NR_VFD_IOCTL),
    ("APPOS_NR_VFD_READ", NR_VFD_READ),
    ("APPOS_NR_VFD_WRITE", NR_VFD_WRITE),
    ("APPOS_NR_VFD_READV", NR_VFD_READV),
    ("APPOS_NR_VFD_WRITEV", NR_VFD_WRITEV),
    ("APPOS_NR_VFD_LSEEK", NR_VFD_LSEEK),
    ("APPOS_NR_VFD_MMAP", NR_VFD_MMAP),
    ("APPOS_NR_VFD_MAPPED", NR_VFD_MAPPED),
    ("APPOS_NR_VFD_ACCESS", NR_VFD_ACCESS),
    ("APPOS_NR_VFD_GETDENTS", NR_VFD_GETDENTS),
    ("APPOS_NR_VFD_META", NR_VFD_META),
    ("APPOS_NR_CRED", NR_CRED),
    ("APPOS_NR_ID_QUERY", NR_ID_QUERY),
    ("APPOS_ID_PEER", ID_PEER),
    ("APPOS_NR_ID_SIGNAL", NR_ID_SIGNAL),
    ("APPOS_NR_ID_LIST", NR_ID_LIST),
    ("APPOS_NR_ID_WAIT", NR_ID_WAIT),
    ("APPOS_NR_ID_NOFILE", NR_ID_NOFILE),
    ("APPOS_NR_ID_EXEC", NR_ID_EXEC),
    ("APPOS_NR_ID_PROC", NR_ID_PROC),
    ("APPOS_NR_MNT_MOUNT", NR_MNT_MOUNT),
    ("APPOS_NR_MNT_UMOUNT", NR_MNT_UMOUNT),
    ("APPOS_NR_VIEW_DIR", NR_VIEW_DIR),
    ("APPOS_NR_VIEW_DEVICE", NR_VIEW_DEVICE),
    ("APPOS_NR_NS_UNSHARE", NR_NS_UNSHARE),
    ("APPOS_NR_NS_OPEN", NR_NS_OPEN),
    ("APPOS_NR_NS_SET", NR_NS_SET),
    ("APPOS_NR_FS_IOCTL", NR_FS_IOCTL),
    ("APPOS_NR_FS_QUOTA", NR_FS_QUOTA),
    ("APPOS_NR_FS_SWAP", NR_FS_SWAP),
    ("APPOS_NR_SEC_ATTR", NR_SEC_ATTR),
    ("APPOS_NR_SEC_EXEC", NR_SEC_EXEC),
    ("APPOS_NR_SEC_GENFS", NR_SEC_GENFS),
    ("APPOS_GENFS_BPF", GENFS_BPF),
    ("APPOS_NR_MOD_LOAD", NR_MOD_LOAD),
    ("APPOS_NR_MOD_DELETE", NR_MOD_DELETE),
    ("APPOS_NR_REBOOT", NR_REBOOT),
    ("APPOS_NR_CG_MKDIR", NR_CG_MKDIR),
    ("APPOS_NR_CG_RMDIR", NR_CG_RMDIR),
    ("APPOS_NR_CG_OPEN", NR_CG_OPEN),
    ("APPOS_NR_PTS_NOTE", NR_PTS_NOTE),
    ("APPOS_NR_PTS_DIR", NR_PTS_DIR),
    ("APPOS_NR_KEY_ADD", NR_KEY_ADD),
    ("APPOS_NR_KEY_CTL", NR_KEY_CTL),
    ("APPOS_NR_KEY_REQUEST", NR_KEY_REQUEST),
    ("APPOS_NR_UEVENT_OPEN", NR_UEVENT_OPEN),
    ("APPOS_NR_TRACE", NR_TRACE),
    ("APPOS_NR_BPF", NR_BPF),
    ("APPOS_BPF_OPEN", BPF_OPEN),
    ("APPOS_NR_XT", NR_XT),
    ("APPOS_NR_NL_OPEN", NR_NL_OPEN),
    ("APPOS_NR_NL_BIND", NR_NL_BIND),
    ("APPOS_NR_NL_NAME", NR_NL_NAME),
    ("APPOS_NR_NL_SEND", NR_NL_SEND),
    ("APPOS_NR_NL_OPT", NR_NL_OPT),
    ("APPOS_NR_VSOCK", NR_VSOCK),
    ("APPOS_VSOCK_SOCKET", VSOCK_SOCKET),
    ("APPOS_VSOCK_CONNECT", VSOCK_CONNECT),
    ("APPOS_NR_SOCK", NR_SOCK),
    ("APPOS_NR_NET_IFREQ", NR_NET_IFREQ),
    ("APPOS_NR_MEDIA_NOTE", NR_MEDIA_NOTE),
    ("APPOS_SOCK_OPEN", SOCK_OPEN),
    ("APPOS_SOCK_BIND", SOCK_BIND),
    ("APPOS_SOCK_CONNECT", SOCK_CONNECT),
    ("APPOS_SOCK_QUERY", SOCK_QUERY),
    ("APPOS_SOCK_AUTOBIND", SOCK_AUTOBIND),
    ("APPOS_SOCK_RECLAIM", SOCK_RECLAIM),
    ("APPOS_SOCK_NETDIR", SOCK_NETDIR),
    ("APPOS_SOCK_OPT", SOCK_OPT),
    ("APPOS_SOCK_ADDR", SOCK_ADDR),
    ("APPOS_SOCK_ROUTE", SOCK_ROUTE),
    ("APPOS_SOCK_GETOPT", SOCK_GETOPT),
    ("APPOS_PROC_CGROUP", PROC_CGROUP),
    ("APPOS_PROC_CGROUPS", PROC_CGROUPS),
    ("APPOS_PROC_FILESYSTEMS", PROC_FILESYSTEMS),
    ("APPOS_PROC_ATTR", PROC_ATTR),
    ("APPOS_SEC_ATTR_CURRENT", SEC_ATTR_CURRENT),
    ("APPOS_SEC_ATTR_PREV", SEC_ATTR_PREV),
    ("APPOS_SEC_ATTR_EXEC", SEC_ATTR_EXEC),
    ("APPOS_SEC_ATTR_FSCREATE", SEC_ATTR_FSCREATE),
    ("APPOS_SEC_ATTR_KEYCREATE", SEC_ATTR_KEYCREATE),
    ("APPOS_SEC_ATTR_SOCKCREATE", SEC_ATTR_SOCKCREATE),
    ("APPOS_ROW_F_SELINUXFS", ROW_F_SELINUXFS as i64),
    ("APPOS_ROW_F_ABSENT", ROW_F_ABSENT as i64),
    ("APPOS_ROW_F_CGROUP", ROW_F_CGROUP as i64),
    ("APPOS_ROW_F_CGROUP2", ROW_F_CGROUP2 as i64),
    ("APPOS_ROW_F_DEVPTS", ROW_F_DEVPTS as i64),
    ("APPOS_ROW_F_BPF", ROW_F_BPF as i64),
    ("APPOS_ROW_F_FUSE", ROW_F_FUSE as i64),
    ("APPOS_AID_MEDIA_RW", AID_MEDIA_RW as i64),
    ("APPOS_META_F_VERITY", META_F_VERITY as i64),
    ("APPOS_META_F_ENCRYPTED", META_F_ENCRYPTED as i64),
    ("APPOS_PROC_STATUS", PROC_STATUS),
    ("APPOS_PROC_STAT", PROC_STAT),
    ("APPOS_PROC_MOUNTS", PROC_MOUNTS),
    ("APPOS_PROC_MOUNTINFO", PROC_MOUNTINFO),
    ("APPOS_PROC_MAPS", PROC_MAPS),
    ("APPOS_SIGNAL_PROCESS", SIGNAL_PROCESS),
    ("APPOS_SIGNAL_THREAD", SIGNAL_THREAD),
    ("APPOS_SIGNAL_GROUP", SIGNAL_GROUP),
    ("APPOS_CRED_SECCOMP", CRED_SECCOMP),
    ("APPOS_CRED_GROUPS", CRED_GROUPS as i64),
    ("APPOS_CRED_SIZE", CRED_SIZE as i64),
    ("APPOS_CRED_F_NNP", CRED_F_NNP as i64),
    ("APPOS_NR_TEST", NR_TEST),
    ("APPOS_TEST_ECHO", TEST_ECHO),
    ("APPOS_TEST_SUM", TEST_SUM),
    ("APPOS_TEST_ERRNO", TEST_ERRNO),
    ("APPOS_TEST_WHOAMI", TEST_WHOAMI),
    ("APPOS_TEST_PID", TEST_PID),
    ("APPOS_TEST_PEEK", TEST_PEEK),
    ("APPOS_TEST_POKE", TEST_POKE),
    ("APPOS_TEST_PEEK_SHORT", TEST_PEEK_SHORT),
    ("APPOS_TEST_BLOCK", TEST_BLOCK),
    ("APPOS_TEST_STALE", TEST_STALE),
    ("APPOS_TEST_STATS", TEST_STATS),
    ("APPOS_STAT_CANCELS", STAT_CANCELS),
    ("APPOS_STAT_CHANNELS", STAT_CHANNELS),
    ("APPOS_STAT_CHANNELS_EVER", STAT_CHANNELS_EVER),
    ("APPOS_STAT_PROCESSES", STAT_PROCESSES),
    ("APPOS_STAT_PARENT", STAT_PARENT),
    ("APPOS_STAT_VFORK", STAT_VFORK),
    ("APPOS_TEST_VSTAT", TEST_VSTAT),
    ("APPOS_VSTAT_ALIVE", VSTAT_ALIVE),
    ("APPOS_VSTAT_CLOSES", VSTAT_CLOSES),
    ("APPOS_VSTAT_OBJECTS", VSTAT_OBJECTS),
    ("APPOS_VSTAT_CLOSES_ALL", VSTAT_CLOSES_ALL),
    ("APPOS_TEST_VWAKE", TEST_VWAKE),
    ("APPOS_TEST_VADOPT", TEST_VADOPT),
    ("APPOS_TEST_VDROP", TEST_VDROP),
    ("APPOS_TEST_EXEC_NOTE", TEST_EXEC_NOTE),
    ("APPOS_TEST_PEEKV", TEST_PEEKV),
    ("APPOS_TEST_POKEV", TEST_POKEV),
    ("APPOS_TEST_GFX", TEST_GFX),
    ("APPOS_TEST_INPUT", TEST_INPUT),
    ("APPOS_GFX_PIPE_STAT", GFX_PIPE_STAT),
    ("APPOS_GFX_PIPE_NAME", GFX_PIPE_NAME),
    ("APPOS_GFX_PIPE_RECORD", GFX_PIPE_RECORD),
    ("APPOS_GFX_AS_STAT", GFX_AS_STAT),
    ("APPOS_GFX_SYNC_INC", GFX_SYNC_INC),
    ("APPOS_GFX_SYNC_STAT", GFX_SYNC_STAT),
    ("APPOS_GFX_FENCE_STATUS", GFX_FENCE_STATUS),
    ("APPOS_TDEV_ECHO", TDEV_ECHO),
    ("APPOS_TDEV_SEEN", TDEV_SEEN),
    ("APPOS_TDEV_LOWER", TDEV_LOWER),
    ("APPOS_TDEV_BLOCK", TDEV_BLOCK),
    ("APPOS_SHM_MAGIC", SHM_MAGIC as i64),
    ("APPOS_SHM_VERSION", SHM_VERSION as i64),
    ("APPOS_SHM_STORE_PATH", SHM_STORE_PATH as i64),
    ("APPOS_SHM_SIZE", SHM_SIZE as i64),
    ("APPOS_SHM_NODE_OFFSET", SHM_NODE_OFFSET as i64),
    ("APPOS_SHM_NODE_CAP", SHM_NODE_CAP as i64),
    ("APPOS_SHM_NODE_SIZE", SHM_NODE_SIZE as i64),
    ("APPOS_SHM_NODE_PATH", SHM_NODE_PATH as i64),
    ("APPOS_SHM_SLOT_OFFSET", SHM_SLOT_OFFSET as i64),
    ("APPOS_SHM_SLOT_CAP", SHM_SLOT_CAP as i64),
    ("APPOS_SHM_SLOT_SIZE", SHM_SLOT_SIZE as i64),
    ("APPOS_SHM_SLOT_MUL", SHM_SLOT_MUL as i64),
    ("APPOS_SHM_NS_OFFSET", SHM_NS_OFFSET as i64),
    ("APPOS_SHM_NS_CAP", SHM_NS_CAP as i64),
    ("APPOS_SHM_NS_SIZE", SHM_NS_SIZE as i64),
    ("APPOS_SHM_INDEX_OFFSET", SHM_INDEX_OFFSET as i64),
    ("APPOS_SHM_INDEX_SIZE", SHM_INDEX_SIZE as i64),
    ("APPOS_NS_HASH", NS_HASH as i64),
    ("APPOS_NS_ROWS", NS_ROWS as i64),
    ("APPOS_NS_ROW_SIZE", NS_ROW_SIZE as i64),
    ("APPOS_NS_TEXT_OFFSET", NS_TEXT_OFFSET as i64),
    ("APPOS_NS_TEXT_SIZE", NS_TEXT_SIZE as i64),
    ("APPOS_NS_HASH_OFFSET", NS_HASH_OFFSET as i64),
    ("APPOS_NS_ROWS_OFFSET", NS_ROWS_OFFSET as i64),
    ("APPOS_ROW_PASS", ROW_PASS as i64),
    ("APPOS_ROW_HOST", ROW_HOST as i64),
    ("APPOS_ROW_TREE", ROW_TREE as i64),
    ("APPOS_ROW_NODES", ROW_NODES as i64),
    ("APPOS_ROW_F_RDONLY", ROW_F_RDONLY as i64),
    ("APPOS_ROW_F_NOSUID", ROW_F_NOSUID as i64),
    ("APPOS_ROW_F_NODEV", ROW_F_NODEV as i64),
    ("APPOS_ROW_F_NOEXEC", ROW_F_NOEXEC as i64),
    ("APPOS_ROW_F_PAYLOAD", ROW_F_PAYLOAD as i64),
    ("APPOS_IENTRY_SIZE", IENTRY_SIZE as i64),
    ("APPOS_IENTRY_F_PAYLOAD", IENTRY_F_PAYLOAD as i64),
    ("APPOS_SHM_FNV_OFFSET", SHM_FNV_OFFSET as i64),
    ("APPOS_SHM_FNV_PRIME", SHM_FNV_PRIME as i64),
    ("APPOS_NODE_EMPTY", NODE_EMPTY as i64),
    ("APPOS_NODE_LIVE", NODE_LIVE as i64),
    ("APPOS_NODE_TOMB", NODE_TOMB as i64),
    ("APPOS_NODE_F_SYNC", NODE_F_SYNC as i64),
    ("APPOS_NODE_F_POLL_IDLE", NODE_F_POLL_IDLE as i64),
    ("APPOS_NODE_F_POLL_PRI", NODE_F_POLL_PRI as i64),
    ("APPOS_NODE_F_SYSCTL", NODE_F_SYSCTL as i64),
    ("APPOS_NODE_F_META", NODE_F_META as i64),
];

/// `struct appos_cred`, the snapshot a shim caches, field for field.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CredWire {
    pub id: u64,
    pub ids: [u32; 8],
    /// inh, prm, eff, bnd, amb.
    pub caps: [u64; 5],
    pub securebits: u32,
    pub flags: u32,
    pub seccomp_mode: u32,
    pub seccomp_filters: u32,
    pub groups: Vec<u32>,
}

impl CredWire {
    pub fn encode(&self) -> [u8; CRED_SIZE] {
        let mut out = [0u8; CRED_SIZE];
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        let mut at = 8;
        for id in self.ids {
            out[at..at + 4].copy_from_slice(&id.to_le_bytes());
            at += 4;
        }
        for cap in self.caps {
            out[at..at + 8].copy_from_slice(&cap.to_le_bytes());
            at += 8;
        }
        let tail = [
            self.securebits,
            self.flags,
            self.seccomp_mode,
            self.seccomp_filters,
            self.groups.len() as u32,
            0,
        ];
        for word in tail {
            out[at..at + 4].copy_from_slice(&word.to_le_bytes());
            at += 4;
        }
        for group in self.groups.iter().take(CRED_GROUPS) {
            out[at..at + 4].copy_from_slice(&group.to_le_bytes());
            at += 4;
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Msg {
    pub magic: u32,
    pub version: u16,
    pub kind: u16,
    pub instance_gen: u32,
    pub proc_gen: u32,
    pub guest_tid: u32,
    pub flags: u32,
    pub seq: u64,
    pub nr: i64,
    pub args: [i64; 6],
}

impl Msg {
    pub fn new(kind: u16) -> Msg {
        Msg {
            magic: MAGIC,
            version: VERSION,
            kind,
            ..Msg::default()
        }
    }

    /// Encode the fixed header in little-endian wire order, without native padding.
    pub fn encode(&self) -> [u8; MSG_SIZE] {
        let mut buf = [0; MSG_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.kind.to_le_bytes());
        buf[8..12].copy_from_slice(&self.instance_gen.to_le_bytes());
        buf[12..16].copy_from_slice(&self.proc_gen.to_le_bytes());
        buf[16..20].copy_from_slice(&self.guest_tid.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..32].copy_from_slice(&self.seq.to_le_bytes());
        buf[32..40].copy_from_slice(&self.nr.to_le_bytes());
        for (i, arg) in self.args.iter().enumerate() {
            let offset = 40 + i * 8;
            buf[offset..offset + 8].copy_from_slice(&arg.to_le_bytes());
        }
        buf
    }

    /// Decode a header; any bytes after it belong to the payload.
    pub fn decode(buf: &[u8]) -> Result<Msg, DecodeError> {
        if buf.len() < MSG_SIZE {
            return Err(DecodeError::Short(buf.len()));
        }
        // All slices below have fixed lengths and are covered by the size check.
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != MAGIC {
            return Err(DecodeError::Magic(magic));
        }
        let version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if version != VERSION {
            return Err(DecodeError::Version(version));
        }
        let kind = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        if !matches!(
            kind,
            KIND_REG_PROCESS
                | KIND_REG_THREAD
                | KIND_SYSCALL
                | KIND_CANCEL
                | KIND_MEM_DATA
                | KIND_MEM_STATUS
                | KIND_REG_WATCH
                | KIND_ACK_PROCESS
                | KIND_RESULT
                | KIND_MEM_READ
                | KIND_MEM_WRITE
                | KIND_FD_DATA
                | KIND_FD_GET
                | KIND_FD_PUT
                | KIND_FD_CLOSE
                | KIND_MEM_READV
                | KIND_MEM_WRITEV
        ) {
            return Err(DecodeError::Kind(kind));
        }
        let mut args = [0; 6];
        for (i, arg) in args.iter_mut().enumerate() {
            let offset = 40 + i * 8;
            *arg = i64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap());
        }
        Ok(Msg {
            magic,
            version,
            kind,
            instance_gen: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            proc_gen: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            guest_tid: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            seq: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            nr: i64::from_le_bytes(buf[32..40].try_into().unwrap()),
            args,
        })
    }

    pub fn payload(buf: &[u8]) -> &[u8] {
        buf.get(MSG_SIZE..).unwrap_or(&[])
    }
}

/// One range of guest memory the shim sent with a request, as of the trap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preload {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

/// The ranges after a SYSCALL header with `CALL_PRELOAD`: a u64 count, that many
/// (addr, len) u64 pairs, then their bytes back to back, nothing after.
pub fn decode_preload(payload: &[u8]) -> Result<Vec<Preload>, DecodeError> {
    let word = |at: usize| -> Result<u64, DecodeError> {
        payload
            .get(at..at + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .ok_or(DecodeError::Preload)
    };
    let count = word(0)?;
    if count > PRELOAD_SEGS as u64 {
        return Err(DecodeError::Preload);
    }
    let count = count as usize;
    let mut at = 8 + 16 * count;
    let mut out = Vec::with_capacity(count);
    let mut total = 0u64;
    for i in 0..count {
        let (addr, len) = (word(8 + 16 * i)?, word(16 + 16 * i)?);
        total = total.saturating_add(len);
        if total > PRELOAD_CAP as u64 {
            return Err(DecodeError::Preload);
        }
        let bytes = payload.get(at..at + len as usize).ok_or(DecodeError::Preload)?;
        out.push(Preload { addr, bytes: bytes.to_vec() });
        at += len as usize;
    }
    if at != payload.len() {
        return Err(DecodeError::Preload);
    }
    Ok(out)
}

/// The inverse of `decode_preload`, for tests and tools.
pub fn encode_preload(ranges: &[Preload]) -> Vec<u8> {
    let mut out = (ranges.len() as u64).to_le_bytes().to_vec();
    for r in ranges {
        out.extend_from_slice(&r.addr.to_le_bytes());
        out.extend_from_slice(&(r.bytes.len() as u64).to_le_bytes());
    }
    for r in ranges {
        out.extend_from_slice(&r.bytes);
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Short(usize),
    Magic(u32),
    Version(u16),
    Kind(u16),
    /// A preload payload that does not add up.
    Preload,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short(len) => write!(f, "short appos header: {len} bytes, expected {MSG_SIZE}"),
            Self::Magic(magic) => write!(f, "invalid appos magic: {magic:#010x}"),
            Self::Version(version) => write!(f, "unsupported appos version: {version}"),
            Self::Kind(kind) => write!(f, "unknown appos kind: {kind}"),
            Self::Preload => write!(f, "malformed preload payload"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn header_constants(header: &str) -> BTreeMap<&str, i64> {
        let mut constants = BTreeMap::new();
        for line in header.lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("#define") {
                continue;
            }
            let Some(name) = words.next() else { continue };
            if !name.starts_with("APPOS_") || name.contains('(') || name == "APPOS_SHIM_PROTO_H" {
                continue;
            }
            let value = words.next().expect("wire constant must have a value");
            // Text, not a number: `xattr_names_match` checks these.
            if value.starts_with('"') {
                continue;
            }
            let digits = value.trim_end_matches(['u', 'U', 'l', 'L']);
            let value = if let Some(hex) = digits
                .strip_prefix("0x")
                .or_else(|| digits.strip_prefix("0X"))
            {
                i64::from_str_radix(hex, 16)
            } else {
                digits.parse()
            }
            .unwrap_or_else(|_| panic!("unsupported value for {name}: {value}"));
            assert!(
                constants.insert(name, value).is_none(),
                "duplicate C macro: {name}"
            );
        }
        constants
    }

    #[test]
    fn constants_match_c_header_in_both_directions() {
        let c = header_constants(include_str!("../../../loader/shim/proto.h"));
        let rust: BTreeMap<_, _> = CONSTANTS.iter().copied().collect();
        assert_eq!(rust.len(), CONSTANTS.len(), "duplicate Rust macro name");
        assert!(!c.is_empty());
        assert_eq!(c, rust, "C and Rust wire constants differ");
        assert_eq!(MAGIC, PROTO_MAGIC);
        assert_eq!(VERSION, PROTO_VERSION);
    }

    #[test]
    fn xattr_names_match() {
        let header = include_str!("../../../loader/shim/proto.h");
        assert!(header.contains(&format!("APPOS_META_XATTR \"{META_XATTR}\"")));
        assert!(header.contains(&format!("APPOS_XATTR_PREFIX \"{XATTR_PREFIX}\"")));
        assert!(header.contains(&format!("APPOS_BPF_XATTR \"{BPF_XATTR}\"")));
    }

    #[test]
    fn header_parser_handles_crlf_suffixes_and_function_macros() {
        let parsed = header_constants(
            "#define APPOS_SHIM_PROTO_H\r\n\
            #define APPOS_DEC 42UL /* comment */\r\n\
            #define APPOS_HEX 0xFfLLU\r\n\
            #define APPOS_NEG -512L\r\n\
            #define APPOS_FUNCTION(x) (x)\r\n",
        );
        assert_eq!(
            parsed,
            BTreeMap::from([("APPOS_DEC", 42), ("APPOS_HEX", 255), ("APPOS_NEG", -512)])
        );
    }

    #[test]
    fn little_endian_wire_layout() {
        let msg = Msg {
            magic: MAGIC,
            version: VERSION,
            kind: KIND_RESULT,
            instance_gen: 0x04030201,
            proc_gen: 0x08070605,
            guest_tid: 0x0c0b0a09,
            flags: 0x100f0e0d,
            seq: 0x1817161514131211,
            nr: -2,
            args: [i64::MIN, i64::MAX, -1, 0, 0x0807060504030201, 42],
        };
        let buf = msg.encode();
        assert_eq!(buf.len(), 88);
        assert_eq!(&buf[0..8], &[0x41, 0x41, 0x50, 0x31, VERSION as u8, 0, 17, 0]);
        assert_eq!(&buf[8..24], &(1..=16).collect::<Vec<u8>>());
        assert_eq!(&buf[24..32], &[17, 18, 19, 20, 21, 22, 23, 24]);
        assert_eq!(
            &buf[32..40],
            &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        let expected_args = [
            [0, 0, 0, 0, 0, 0, 0, 0x80],
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
            [0xff; 8],
            [0; 8],
            [1, 2, 3, 4, 5, 6, 7, 8],
            [42, 0, 0, 0, 0, 0, 0, 0],
        ];
        for (i, expected) in expected_args.iter().enumerate() {
            assert_eq!(&buf[40 + i * 8..48 + i * 8], expected);
        }
    }

    #[test]
    fn round_trip_all_kinds_and_integer_extremes_with_payload() {
        // Derive kinds from the aligned constants so a new C kind must be accepted too.
        for &(_, kind) in CONSTANTS
            .iter()
            .filter(|(name, _)| name.starts_with("APPOS_KIND_"))
        {
            let base = Msg::new(kind as u16);
            assert_eq!(
                base,
                Msg {
                    magic: MAGIC,
                    version: VERSION,
                    kind: kind as u16,
                    ..Msg::default()
                }
            );
            for seq in [0, 1, u64::MAX] {
                for nr in [i64::MIN, -1, 0, i64::MAX] {
                    let msg = Msg {
                        instance_gen: u32::MAX,
                        proc_gen: 0x12345678,
                        guest_tid: 0x87654321,
                        flags: REG_VFORK,
                        seq,
                        nr,
                        args: [i64::MIN, i64::MAX, -1, 0, 1, nr],
                        ..base
                    };
                    let mut buf = msg.encode().to_vec();
                    assert_eq!(Msg::decode(&buf), Ok(msg));
                    assert!(Msg::payload(&buf).is_empty());
                    let payload = [0, 0xff, 1, 0x80];
                    buf.extend_from_slice(&payload);
                    assert_eq!(Msg::decode(&buf), Ok(msg));
                    assert_eq!(Msg::payload(&buf), payload);
                }
            }
        }
    }

    #[test]
    fn preload_round_trips_and_rejects_what_does_not_add_up() {
        let ranges = vec![
            Preload { addr: 0x7f00_0000_1000, bytes: (0..48).collect() },
            Preload { addr: u64::MAX - 3, bytes: vec![1, 2, 3, 4] },
        ];
        let wire = encode_preload(&ranges);
        assert_eq!(wire.len(), 8 + 32 + 52);
        assert_eq!(decode_preload(&wire), Ok(ranges.clone()));
        assert_eq!(decode_preload(&encode_preload(&[])), Ok(vec![]));
        // Short, long, too many ranges, too many bytes.
        assert_eq!(decode_preload(&wire[..wire.len() - 1]), Err(DecodeError::Preload));
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(decode_preload(&long), Err(DecodeError::Preload));
        let three = vec![ranges[1].clone(); PRELOAD_SEGS + 1];
        assert_eq!(decode_preload(&encode_preload(&three)), Err(DecodeError::Preload));
        let big = vec![Preload { addr: 0, bytes: vec![0; PRELOAD_CAP + 1] }];
        assert_eq!(decode_preload(&encode_preload(&big)), Err(DecodeError::Preload));
        let mut huge = encode_preload(&ranges[..1]);
        huge[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(decode_preload(&huge), Err(DecodeError::Preload));
        assert_eq!(decode_preload(&[]), Err(DecodeError::Preload));
        assert!(REQUEST_MAX >= MSG_SIZE + wire.len());
    }

    #[test]
    fn rejects_invalid_headers() {
        let valid = Msg::new(KIND_SYSCALL);
        let buf = valid.encode();
        for len in 0..MSG_SIZE {
            assert_eq!(Msg::decode(&buf[..len]), Err(DecodeError::Short(len)));
            assert!(Msg::payload(&buf[..len]).is_empty());
        }
        assert_eq!(
            Msg::decode(
                &Msg {
                    magic: 0xdeadbeef,
                    ..valid
                }
                .encode()
            ),
            Err(DecodeError::Magic(0xdeadbeef))
        );
        assert_eq!(
            Msg::decode(
                &Msg {
                    version: VERSION + 1,
                    ..valid
                }
                .encode()
            ),
            Err(DecodeError::Version(VERSION + 1))
        );
        for kind in [0, 9, 15, 25, u16::MAX] {
            assert_eq!(
                Msg::decode(&Msg { kind, ..valid }.encode()),
                Err(DecodeError::Kind(kind))
            );
        }
    }
}
