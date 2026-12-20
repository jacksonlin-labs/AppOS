//! Pure Linux 6.1 BPF UAPI codecs and simulated objects; no guest memory or I/O.
//! Layouts follow research/src/aosp/kernel_common/include/uapi/linux/bpf.h
//! (android14-6.1): attr=144, map_info=88, prog_info=232, btf_info=32 bytes.
//! This ACK header additionally exposes PROG_TYPE_FUSE after SYSCALL.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};

pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_OBJ_PIN: u32 = 6;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_PROG_ATTACH: u32 = 8;
pub const BPF_PROG_DETACH: u32 = 9;
pub const BPF_PROG_TEST_RUN: u32 = 10;
pub const BPF_PROG_RUN: u32 = 10;
pub const BPF_PROG_GET_NEXT_ID: u32 = 11;
pub const BPF_MAP_GET_NEXT_ID: u32 = 12;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_MAP_GET_FD_BY_ID: u32 = 14;
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub const BPF_PROG_QUERY: u32 = 16;
pub const BPF_RAW_TRACEPOINT_OPEN: u32 = 17;
pub const BPF_BTF_LOAD: u32 = 18;
pub const BPF_BTF_GET_FD_BY_ID: u32 = 19;
pub const BPF_TASK_FD_QUERY: u32 = 20;
pub const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
pub const BPF_MAP_FREEZE: u32 = 22;
pub const BPF_BTF_GET_NEXT_ID: u32 = 23;
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub const BPF_MAP_LOOKUP_AND_DELETE_BATCH: u32 = 25;
pub const BPF_MAP_UPDATE_BATCH: u32 = 26;
pub const BPF_MAP_DELETE_BATCH: u32 = 27;
pub const BPF_LINK_CREATE: u32 = 28;
pub const BPF_LINK_UPDATE: u32 = 29;
pub const BPF_LINK_GET_FD_BY_ID: u32 = 30;
pub const BPF_LINK_GET_NEXT_ID: u32 = 31;
pub const BPF_ENABLE_STATS: u32 = 32;
pub const BPF_ITER_CREATE: u32 = 33;
pub const BPF_LINK_DETACH: u32 = 34;
pub const BPF_PROG_BIND_MAP: u32 = 35;

pub const BPF_MAP_TYPE_UNSPEC: u32 = 0;
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;
pub const BPF_MAP_TYPE_PERF_EVENT_ARRAY: u32 = 4;
pub const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_STACK_TRACE: u32 = 7;
pub const BPF_MAP_TYPE_CGROUP_ARRAY: u32 = 8;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_LRU_PERCPU_HASH: u32 = 10;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;
pub const BPF_MAP_TYPE_HASH_OF_MAPS: u32 = 13;
pub const BPF_MAP_TYPE_DEVMAP: u32 = 14;
pub const BPF_MAP_TYPE_SOCKMAP: u32 = 15;
pub const BPF_MAP_TYPE_CPUMAP: u32 = 16;
pub const BPF_MAP_TYPE_XSKMAP: u32 = 17;
pub const BPF_MAP_TYPE_SOCKHASH: u32 = 18;
pub const BPF_MAP_TYPE_CGROUP_STORAGE: u32 = 19;
pub const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;
pub const BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE: u32 = 21;
pub const BPF_MAP_TYPE_QUEUE: u32 = 22;
pub const BPF_MAP_TYPE_STACK: u32 = 23;
pub const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;
pub const BPF_MAP_TYPE_DEVMAP_HASH: u32 = 25;
pub const BPF_MAP_TYPE_STRUCT_OPS: u32 = 26;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
pub const BPF_MAP_TYPE_INODE_STORAGE: u32 = 28;
pub const BPF_MAP_TYPE_TASK_STORAGE: u32 = 29;
pub const BPF_MAP_TYPE_BLOOM_FILTER: u32 = 30;
pub const BPF_MAP_TYPE_USER_RINGBUF: u32 = 31;

pub const BPF_PROG_TYPE_UNSPEC: u32 = 0;
pub const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
pub const BPF_PROG_TYPE_KPROBE: u32 = 2;
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_SCHED_ACT: u32 = 4;
pub const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_PROG_TYPE_PERF_EVENT: u32 = 7;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;
pub const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
pub const BPF_PROG_TYPE_LWT_IN: u32 = 10;
pub const BPF_PROG_TYPE_LWT_OUT: u32 = 11;
pub const BPF_PROG_TYPE_LWT_XMIT: u32 = 12;
pub const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
pub const BPF_PROG_TYPE_SK_SKB: u32 = 14;
pub const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
pub const BPF_PROG_TYPE_SK_MSG: u32 = 16;
pub const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
pub const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const BPF_PROG_TYPE_LWT_SEG6LOCAL: u32 = 19;
pub const BPF_PROG_TYPE_LIRC_MODE2: u32 = 20;
pub const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;
pub const BPF_PROG_TYPE_FLOW_DISSECTOR: u32 = 22;
pub const BPF_PROG_TYPE_CGROUP_SYSCTL: u32 = 23;
pub const BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE: u32 = 24;
pub const BPF_PROG_TYPE_CGROUP_SOCKOPT: u32 = 25;
pub const BPF_PROG_TYPE_TRACING: u32 = 26;
pub const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;
pub const BPF_PROG_TYPE_EXT: u32 = 28;
pub const BPF_PROG_TYPE_LSM: u32 = 29;
pub const BPF_PROG_TYPE_SK_LOOKUP: u32 = 30;
pub const BPF_PROG_TYPE_SYSCALL: u32 = 31;
pub const BPF_PROG_TYPE_FUSE: u32 = 32;

pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
pub const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
pub const BPF_CGROUP_SOCK_OPS: u32 = 3;
pub const BPF_SK_SKB_STREAM_PARSER: u32 = 4;
pub const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;
pub const BPF_CGROUP_DEVICE: u32 = 6;
pub const BPF_SK_MSG_VERDICT: u32 = 7;
pub const BPF_CGROUP_INET4_BIND: u32 = 8;
pub const BPF_CGROUP_INET6_BIND: u32 = 9;
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
pub const BPF_CGROUP_INET4_POST_BIND: u32 = 12;
pub const BPF_CGROUP_INET6_POST_BIND: u32 = 13;
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
pub const BPF_LIRC_MODE2: u32 = 16;
pub const BPF_FLOW_DISSECTOR: u32 = 17;
pub const BPF_CGROUP_SYSCTL: u32 = 18;
pub const BPF_CGROUP_UDP4_RECVMSG: u32 = 19;
pub const BPF_CGROUP_UDP6_RECVMSG: u32 = 20;
pub const BPF_CGROUP_GETSOCKOPT: u32 = 21;
pub const BPF_CGROUP_SETSOCKOPT: u32 = 22;
pub const BPF_TRACE_RAW_TP: u32 = 23;
pub const BPF_TRACE_FENTRY: u32 = 24;
pub const BPF_TRACE_FEXIT: u32 = 25;
pub const BPF_MODIFY_RETURN: u32 = 26;
pub const BPF_LSM_MAC: u32 = 27;
pub const BPF_TRACE_ITER: u32 = 28;
pub const BPF_CGROUP_INET4_GETPEERNAME: u32 = 29;
pub const BPF_CGROUP_INET6_GETPEERNAME: u32 = 30;
pub const BPF_CGROUP_INET4_GETSOCKNAME: u32 = 31;
pub const BPF_CGROUP_INET6_GETSOCKNAME: u32 = 32;
pub const BPF_XDP_DEVMAP: u32 = 33;
pub const BPF_CGROUP_INET_SOCK_RELEASE: u32 = 34;
pub const BPF_XDP_CPUMAP: u32 = 35;
pub const BPF_SK_LOOKUP: u32 = 36;
pub const BPF_XDP: u32 = 37;
pub const BPF_SK_SKB_VERDICT: u32 = 38;
pub const BPF_SK_REUSEPORT_SELECT: u32 = 39;
pub const BPF_SK_REUSEPORT_SELECT_OR_MIGRATE: u32 = 40;
pub const BPF_PERF_EVENT: u32 = 41;
pub const BPF_TRACE_KPROBE_MULTI: u32 = 42;
pub const BPF_LSM_CGROUP: u32 = 43;
pub const __MAX_BPF_ATTACH_TYPE: u32 = 44;

pub const CMD_MAX: u32 = 36;
pub const ATTR_KNOWN: usize = 144;
pub const ENOTSUPP: i32 = 524;
pub const BPF_ANY: u64 = 0;
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;
pub const BPF_F_LOCK: u64 = 4;
pub const BPF_F_NO_PREALLOC: u32 = 1 << 0;
pub const BPF_F_NO_COMMON_LRU: u32 = 1 << 1;
pub const BPF_F_NUMA_NODE: u32 = 1 << 2;
pub const BPF_F_RDONLY: u32 = 1 << 3;
pub const BPF_F_WRONLY: u32 = 1 << 4;
pub const BPF_F_STACK_BUILD_ID: u32 = 1 << 5;
pub const BPF_F_ZERO_SEED: u32 = 1 << 6;
pub const BPF_F_RDONLY_PROG: u32 = 1 << 7;
pub const BPF_F_WRONLY_PROG: u32 = 1 << 8;
pub const BPF_F_CLONE: u32 = 1 << 9;
pub const BPF_F_MMAPABLE: u32 = 1 << 10;
pub const BPF_F_PRESERVE_ELEMS: u32 = 1 << 11;
pub const BPF_F_INNER_MAP: u32 = 1 << 12;
pub const BPF_F_ALLOW_OVERRIDE: u32 = 1;
pub const BPF_F_ALLOW_MULTI: u32 = 2;
pub const BPF_F_REPLACE: u32 = 4;
pub const BPF_F_QUERY_EFFECTIVE: u32 = 1;
pub const QUERY_ATTACH_FLAGS_OFF: usize = 12;
pub const QUERY_PROG_CNT_OFF: usize = 24;
pub const ID_NEXT_OFF: usize = 4;

#[derive(Clone, Debug)]
pub struct Attr {
    bytes: [u8; ATTR_KNOWN],
}
impl Attr {
    pub fn new(raw: &[u8], size: usize) -> Result<Self, i32> {
        if size > 4096 {
            return Err(libc::E2BIG);
        }
        // The caller promises min(size, 4096) bytes; reject a short read safely.
        if raw.len() < size {
            return Err(libc::EFAULT);
        }
        if size > ATTR_KNOWN && raw[ATTR_KNOWN..size].iter().any(|&b| b != 0) {
            return Err(libc::E2BIG);
        }
        let mut bytes = [0; ATTR_KNOWN];
        let len = size.min(ATTR_KNOWN);
        bytes[..len].copy_from_slice(&raw[..len]);
        Ok(Self { bytes })
    }
    pub fn check(&self, cmd: u32) -> Result<(), i32> {
        // End of each command's last UAPI field, excluding trailing C padding.
        let end = match cmd {
            BPF_MAP_CREATE => 72,
            BPF_MAP_LOOKUP_ELEM | BPF_MAP_UPDATE_ELEM | BPF_MAP_LOOKUP_AND_DELETE_ELEM => 32,
            BPF_MAP_DELETE_ELEM => 16,
            BPF_MAP_GET_NEXT_KEY => 24,
            BPF_PROG_LOAD => 140, // core_relo_rec_size
            BPF_OBJ_PIN | BPF_OBJ_GET => 16,
            BPF_PROG_ATTACH => 20,
            BPF_PROG_DETACH => 12,
            BPF_PROG_TEST_RUN => 76, // test.batch_size
            BPF_PROG_GET_NEXT_ID
            | BPF_MAP_GET_NEXT_ID
            | BPF_BTF_GET_NEXT_ID
            | BPF_LINK_GET_NEXT_ID
            | BPF_PROG_GET_FD_BY_ID
            | BPF_MAP_GET_FD_BY_ID
            | BPF_BTF_GET_FD_BY_ID
            | BPF_LINK_GET_FD_BY_ID => 12,
            BPF_OBJ_GET_INFO_BY_FD => 16,
            BPF_PROG_QUERY => 40, // query.prog_attach_flags
            BPF_RAW_TRACEPOINT_OPEN => 12,
            BPF_BTF_LOAD => 28,
            BPF_TASK_FD_QUERY => 48, // task_fd_query.probe_addr
            BPF_MAP_FREEZE | BPF_ENABLE_STATS | BPF_LINK_DETACH => 4,
            BPF_MAP_LOOKUP_BATCH
            | BPF_MAP_LOOKUP_AND_DELETE_BATCH
            | BPF_MAP_UPDATE_BATCH
            | BPF_MAP_DELETE_BATCH => 56,
            BPF_LINK_CREATE => 48, // end of link_create's largest union member
            BPF_LINK_UPDATE => 16,
            BPF_ITER_CREATE => 8,
            BPF_PROG_BIND_MAP => 12,
            _ => return Err(libc::EINVAL),
        };
        if self.bytes[end..].iter().any(|&b| b != 0) {
            Err(libc::EINVAL)
        } else {
            Ok(())
        }
    }
    pub fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.bytes[off..off + 4].try_into().unwrap())
    }
    pub fn u64_at(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.bytes[off..off + 8].try_into().unwrap())
    }
    pub fn bytes_at(&self, off: usize, n: usize) -> &[u8] {
        &self.bytes[off..off + n]
    }
    pub fn set_u32(&mut self, off: usize, v: u32) {
        put32(&mut self.bytes, off, v);
    }
    pub fn set_u64(&mut self, off: usize, v: u64) {
        put64(&mut self.bytes, off, v);
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[derive(Clone, Debug, Default)]
pub struct MapCreate {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub inner_map_fd: u32,
    pub numa_node: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub btf_fd: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub map_extra: u64,
}
impl MapCreate {
    pub fn decode(a: &Attr) -> Self {
        Self {
            map_type: a.u32_at(0),
            key_size: a.u32_at(4),
            value_size: a.u32_at(8),
            max_entries: a.u32_at(12),
            map_flags: a.u32_at(16),
            inner_map_fd: a.u32_at(20),
            numa_node: a.u32_at(24),
            name: a.bytes_at(28, 16).try_into().unwrap(),
            ifindex: a.u32_at(44),
            btf_fd: a.u32_at(48),
            btf_key_type_id: a.u32_at(52),
            btf_value_type_id: a.u32_at(56),
            btf_vmlinux_value_type_id: a.u32_at(60),
            map_extra: a.u64_at(64),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Elem {
    pub map_fd: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}
impl Elem {
    pub fn decode(a: &Attr) -> Self {
        Self {
            map_fd: a.u32_at(0),
            key: a.u64_at(8),
            value: a.u64_at(16),
            flags: a.u64_at(24),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProgLoad {
    pub prog_type: u32,
    pub insn_cnt: u32,
    pub insns: u64,
    pub license: u64,
    pub log_level: u32,
    pub log_size: u32,
    pub log_buf: u64,
    pub kern_version: u32,
    pub prog_flags: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub expected_attach_type: u32,
    pub prog_btf_fd: u32,
    pub attach_btf_id: u32,
    pub attach_prog_fd: u32,
}
impl ProgLoad {
    pub fn decode(a: &Attr) -> Self {
        Self {
            prog_type: a.u32_at(0),
            insn_cnt: a.u32_at(4),
            insns: a.u64_at(8),
            license: a.u64_at(16),
            log_level: a.u32_at(24),
            log_size: a.u32_at(28),
            log_buf: a.u64_at(32),
            kern_version: a.u32_at(40),
            prog_flags: a.u32_at(44),
            name: a.bytes_at(48, 16).try_into().unwrap(),
            ifindex: a.u32_at(64),
            expected_attach_type: a.u32_at(68),
            prog_btf_fd: a.u32_at(72),
            attach_btf_id: a.u32_at(108),
            attach_prog_fd: a.u32_at(112),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ObjPath {
    pub pathname: u64,
    pub bpf_fd: u32,
    pub file_flags: u32,
}
impl ObjPath {
    pub fn decode(a: &Attr) -> Self {
        Self {
            pathname: a.u64_at(0),
            bpf_fd: a.u32_at(8),
            file_flags: a.u32_at(12),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Attach {
    pub target_fd: u32,
    pub attach_bpf_fd: u32,
    pub attach_type: u32,
    pub attach_flags: u32,
    pub replace_bpf_fd: u32,
}
impl Attach {
    pub fn decode(a: &Attr) -> Self {
        Self {
            target_fd: a.u32_at(0),
            attach_bpf_fd: a.u32_at(4),
            attach_type: a.u32_at(8),
            attach_flags: a.u32_at(12),
            replace_bpf_fd: a.u32_at(16),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct InfoByFd {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}
impl InfoByFd {
    pub fn decode(a: &Attr) -> Self {
        Self {
            bpf_fd: a.u32_at(0),
            info_len: a.u32_at(4),
            info: a.u64_at(8),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BtfLoad {
    pub btf: u64,
    pub log_buf: u64,
    pub btf_size: u32,
    pub log_size: u32,
    pub log_level: u32,
}
impl BtfLoad {
    pub fn decode(a: &Attr) -> Self {
        Self {
            btf: a.u64_at(0),
            log_buf: a.u64_at(8),
            btf_size: a.u32_at(16),
            log_size: a.u32_at(20),
            log_level: a.u32_at(24),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Query {
    pub target_fd: u32,
    pub attach_type: u32,
    pub query_flags: u32,
    pub attach_flags: u32,
    pub prog_ids: u64,
    pub prog_cnt: u32,
}
impl Query {
    pub fn decode(a: &Attr) -> Self {
        Self {
            target_fd: a.u32_at(0),
            attach_type: a.u32_at(4),
            query_flags: a.u32_at(8),
            attach_flags: a.u32_at(12),
            prog_ids: a.u64_at(16),
            prog_cnt: a.u32_at(24),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct IdReq {
    pub id: u32,
    pub next_id: u32,
    pub open_flags: u32,
}
impl IdReq {
    pub fn decode(a: &Attr) -> Self {
        Self {
            id: a.u32_at(0),
            next_id: a.u32_at(4),
            open_flags: a.u32_at(8),
        }
    }
}

pub fn name_ok(name: &[u8; 16]) -> bool {
    for &c in name {
        if c == 0 {
            return true;
        }
        if !c.is_ascii_alphanumeric() && c != b'_' && c != b'.' {
            return false;
        }
    }
    false
}
// bpf_obj_name_cpy stops at the first NUL, ignoring the remaining source bytes.
fn object_name(mut name: [u8; 16]) -> [u8; 16] {
    if let Some(end) = name.iter().position(|&b| b == 0) {
        name[end..].fill(0);
    }
    name
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdMode {
    ReadWrite,
    ReadOnly,
    WriteOnly,
}
pub fn fd_mode(file_flags: u32) -> Result<FdMode, i32> {
    match file_flags {
        0 => Ok(FdMode::ReadWrite),
        BPF_F_RDONLY => Ok(FdMode::ReadOnly),
        BPF_F_WRONLY => Ok(FdMode::WriteOnly),
        _ => Err(libc::EINVAL),
    }
}

#[derive(Clone, Debug)]
pub struct MapDef {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub map_extra: u64,
}
fn is_array(t: u32) -> bool {
    matches!(
        t,
        BPF_MAP_TYPE_ARRAY
            | BPF_MAP_TYPE_PERCPU_ARRAY
            | BPF_MAP_TYPE_PROG_ARRAY
            | BPF_MAP_TYPE_PERF_EVENT_ARRAY
            | BPF_MAP_TYPE_CGROUP_ARRAY
            | BPF_MAP_TYPE_ARRAY_OF_MAPS
            | BPF_MAP_TYPE_DEVMAP
            | BPF_MAP_TYPE_CPUMAP
            | BPF_MAP_TYPE_XSKMAP
    )
}
fn is_hash(t: u32) -> bool {
    matches!(
        t,
        BPF_MAP_TYPE_HASH
            | BPF_MAP_TYPE_PERCPU_HASH
            | BPF_MAP_TYPE_LRU_HASH
            | BPF_MAP_TYPE_LRU_PERCPU_HASH
            | BPF_MAP_TYPE_HASH_OF_MAPS
            | BPF_MAP_TYPE_DEVMAP_HASH
            | BPF_MAP_TYPE_LPM_TRIE
    )
}
fn is_percpu(t: u32) -> bool {
    matches!(
        t,
        BPF_MAP_TYPE_PERCPU_ARRAY
            | BPF_MAP_TYPE_PERCPU_HASH
            | BPF_MAP_TYPE_LRU_PERCPU_HASH
            | BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE
    )
}
struct Entry {
    key: Vec<u8>,
    value: Vec<u8>,
    used: u64,
}
#[derive(Default)]
struct MapState {
    entries: Vec<Entry>,
    clock: u64,
    frozen: bool,
}
impl MapState {
    fn touch(&mut self, index: usize) {
        // Rebase before overflow, retaining the LRU order, however long lived.
        if self.clock == u64::MAX {
            let mut order: Vec<usize> = (0..self.entries.len()).collect();
            order.sort_by_key(|&i| self.entries[i].used);
            for (age, i) in order.into_iter().enumerate() {
                self.entries[i].used = age as u64;
            }
            self.clock = self.entries.len() as u64;
        }
        self.clock += 1;
        self.entries[index].used = self.clock;
    }
}
pub struct Map {
    pub id: u32,
    pub def: MapDef,
    ncpus: usize,
    state: Mutex<MapState>,
}
impl Map {
    pub fn value_len(&self) -> usize {
        let size = self.def.value_size as usize;
        if is_percpu(self.def.map_type) {
            ((size + 7) & !7) * self.ncpus
        } else {
            size
        }
    }
    fn key_ok(&self, key: &[u8]) -> Result<(), i32> {
        // Unsupported element families (including percpu cgroup storage) are
        // approximated by ENOTSUPP, not their specialized Linux operations.
        if !is_array(self.def.map_type) && !is_hash(self.def.map_type) {
            return Err(ENOTSUPP);
        }
        if key.len() != self.def.key_size as usize {
            return Err(libc::EINVAL);
        }
        Ok(())
    }
    fn access(&self, mode: FdMode, write: bool, state: &MapState) -> Result<(), i32> {
        if (write
            && (mode == FdMode::ReadOnly || self.def.map_flags & BPF_F_RDONLY != 0 || state.frozen))
            || (!write && (mode == FdMode::WriteOnly || self.def.map_flags & BPF_F_WRONLY != 0))
        {
            Err(libc::EPERM)
        } else {
            Ok(())
        }
    }
    pub fn check_access(&self, mode: FdMode, write: bool) -> Result<(), i32> {
        self.access(mode, write, &self.state.lock().expect("bpf map"))
    }
    pub fn freeze(&self) -> Result<(), i32> {
        let mut state = self.state.lock().expect("bpf map");
        if state.frozen {
            return Err(libc::EBUSY);
        }
        state.frozen = true;
        Ok(())
    }
    fn lookup_flags(flags: u64) -> Result<(), i32> {
        if flags != 0 && flags != BPF_F_LOCK {
            Err(libc::EINVAL)
        } else {
            Ok(())
        }
    }
    pub fn lookup(&self, key: &[u8], flags: u64) -> Result<Vec<u8>, i32> {
        self.key_ok(key)?;
        Self::lookup_flags(flags)?;
        let mut state = self.state.lock().expect("bpf map");
        self.access(FdMode::ReadWrite, false, &state)?;
        if is_array(self.def.map_type)
            && u32::from_le_bytes(key.try_into().unwrap()) >= self.def.max_entries
        {
            return Err(libc::ENOENT);
        }
        if let Some(i) = state.entries.iter().position(|entry| entry.key == key) {
            state.touch(i);
            Ok(state.entries[i].value.clone())
        } else if is_array(self.def.map_type) {
            Ok(vec![0; self.value_len()])
        } else {
            Err(libc::ENOENT)
        }
    }
    pub fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), i32> {
        self.key_ok(key)?;
        if value.len() != self.value_len() || flags & !7 != 0 || flags & 3 == 3 {
            return Err(libc::EINVAL);
        }
        let mut state = self.state.lock().expect("bpf map");
        self.access(FdMode::ReadWrite, true, &state)?;
        let array = is_array(self.def.map_type);
        if array {
            if u32::from_le_bytes(key.try_into().unwrap()) >= self.def.max_entries {
                return Err(libc::E2BIG);
            }
            if flags & BPF_NOEXIST != 0 {
                return Err(libc::EEXIST);
            }
        }
        let pos = state.entries.iter().position(|entry| entry.key == key);
        if !array {
            if pos.is_some() && flags & BPF_NOEXIST != 0 {
                return Err(libc::EEXIST);
            }
            if pos.is_none() && flags & BPF_EXIST != 0 {
                return Err(libc::ENOENT);
            }
        }
        let i = if let Some(i) = pos {
            state.entries[i].value = value.to_vec();
            i
        } else {
            if !array && state.entries.len() >= self.def.max_entries as usize {
                if matches!(
                    self.def.map_type,
                    BPF_MAP_TYPE_LRU_HASH | BPF_MAP_TYPE_LRU_PERCPU_HASH
                ) {
                    let oldest = state
                        .entries
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.used)
                        .unwrap()
                        .0;
                    state.entries.remove(oldest);
                } else {
                    return Err(libc::E2BIG);
                }
            }
            state.entries.push(Entry {
                key: key.to_vec(),
                value: value.to_vec(),
                used: 0,
            });
            state.entries.len() - 1
        };
        state.touch(i);
        Ok(())
    }
    pub fn delete(&self, key: &[u8]) -> Result<(), i32> {
        self.key_ok(key)?;
        let mut state = self.state.lock().expect("bpf map");
        self.access(FdMode::ReadWrite, true, &state)?;
        if matches!(
            self.def.map_type,
            BPF_MAP_TYPE_ARRAY | BPF_MAP_TYPE_PERCPU_ARRAY
        ) {
            return Err(libc::EINVAL);
        }
        if is_array(self.def.map_type) {
            if u32::from_le_bytes(key.try_into().unwrap()) >= self.def.max_entries {
                return Err(libc::EINVAL);
            }
            state.entries.retain(|e| e.key != key);
            return Ok(());
        }
        let i = state
            .entries
            .iter()
            .position(|e| e.key == key)
            .ok_or(libc::ENOENT)?;
        state.entries.remove(i);
        Ok(())
    }
    pub fn next_key(&self, key: Option<&[u8]>) -> Result<Vec<u8>, i32> {
        if !is_array(self.def.map_type) && !is_hash(self.def.map_type) {
            return Err(ENOTSUPP);
        }
        if let Some(key) = key {
            self.key_ok(key)?;
        }
        let state = self.state.lock().expect("bpf map");
        self.access(FdMode::ReadWrite, false, &state)?;
        if is_array(self.def.map_type) {
            let index = key.map(|k| u32::from_le_bytes(k.try_into().unwrap()));
            let next = match index {
                None => 0,
                Some(i) if i >= self.def.max_entries => 0,
                Some(i) if i == self.def.max_entries - 1 => return Err(libc::ENOENT),
                Some(i) => i + 1,
            };
            return Ok(next.to_le_bytes().to_vec());
        }
        let next = key
            .and_then(|k| state.entries.iter().position(|e| e.key == k))
            .map_or(0, |i| i + 1);
        state
            .entries
            .get(next)
            .map(|e| e.key.clone())
            .ok_or(libc::ENOENT)
    }
    pub fn lookup_and_delete(&self, key: &[u8], flags: u64) -> Result<Vec<u8>, i32> {
        self.key_ok(key)?;
        Self::lookup_flags(flags)?;
        let mut state = self.state.lock().expect("bpf map");
        self.access(FdMode::ReadWrite, false, &state)?;
        self.access(FdMode::ReadWrite, true, &state)?;
        if is_array(self.def.map_type) {
            return Err(libc::EINVAL);
        }
        let i = state
            .entries
            .iter()
            .position(|e| e.key == key)
            .ok_or(libc::ENOENT)?;
        Ok(state.entries.remove(i).value)
    }
    pub fn info(&self) -> Vec<u8> {
        let mut out = vec![0; 88];
        for (off, v) in [
            (0, self.def.map_type),
            (4, self.id),
            (8, self.def.key_size),
            (12, self.def.value_size),
            (16, self.def.max_entries),
            (20, self.def.map_flags),
            (44, self.def.btf_vmlinux_value_type_id),
            (64, self.def.btf_id),
            (68, self.def.btf_key_type_id),
            (72, self.def.btf_value_type_id),
        ] {
            put32(&mut out, off, v);
        }
        out[24..40].copy_from_slice(&self.def.name);
        put64(&mut out, 80, self.def.map_extra);
        out
    }
}

pub struct Prog {
    pub id: u32,
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub name: [u8; 16],
    pub tag: [u8; 8],
    pub insn_cnt: u32,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub gpl_compatible: bool,
}
impl Prog {
    pub fn info(&self) -> Vec<u8> {
        let mut out = vec![0; 232];
        put32(&mut out, 0, self.prog_type);
        put32(&mut out, 4, self.id);
        out[8..16].copy_from_slice(&self.tag);
        put64(&mut out, 40, self.load_time);
        put32(&mut out, 48, self.created_by_uid);
        out[64..80].copy_from_slice(&self.name);
        put32(&mut out, 84, u32::from(self.gpl_compatible));
        out
    }
}
pub fn license_gpl(license: &[u8]) -> bool {
    let license = license.split(|&b| b == 0).next().unwrap_or_default();
    matches!(
        license,
        b"GPL"
            | b"GPL v2"
            | b"GPL and additional rights"
            | b"Dual BSD/GPL"
            | b"Dual MIT/GPL"
            | b"Dual MPL/GPL"
    )
}
pub struct Btf {
    pub id: u32,
    pub size: u32,
}
impl Btf {
    pub fn info(&self) -> Vec<u8> {
        let mut out = vec![0; 32];
        put32(&mut out, 8, self.size);
        put32(&mut out, 12, self.id);
        out
    }
}
pub fn info_out(info: &[u8], user: &[u8]) -> Result<Vec<u8>, i32> {
    if user.len() > info.len() && user[info.len()..].iter().any(|&b| b != 0) {
        return Err(libc::E2BIG);
    }
    Ok(info[..user.len().min(info.len())].to_vec())
}

#[derive(Clone)]
pub enum Obj {
    Map(Arc<Map>),
    Prog(Arc<Prog>),
    Btf(Arc<Btf>),
}
impl Obj {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Map(_) => "bpf-map",
            Self::Prog(_) => "bpf-prog",
            Self::Btf(_) => "btf",
        }
    }
    pub fn info(&self) -> Vec<u8> {
        match self {
            Self::Map(o) => o.info(),
            Self::Prog(o) => o.info(),
            Self::Btf(o) => o.info(),
        }
    }
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Map(a), Self::Map(b)) => Arc::ptr_eq(a, b),
            (Self::Prog(a), Self::Prog(b)) => Arc::ptr_eq(a, b),
            (Self::Btf(a), Self::Btf(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Map,
    Prog,
    Btf,
}
struct Attachment {
    flags: u32,
    progs: Vec<Arc<Prog>>,
}
pub struct Table {
    ncpus: usize,
    map_id: u32,
    prog_id: u32,
    btf_id: u32,
    maps: BTreeMap<u32, Weak<Map>>,
    progs: BTreeMap<u32, Weak<Prog>>,
    btfs: BTreeMap<u32, Weak<Btf>>,
    pins: Vec<Obj>,
    attachments: BTreeMap<((u64, u64), u32), Attachment>,
}
impl Table {
    pub fn new(ncpus: usize) -> Self {
        Self {
            ncpus: ncpus.max(1),
            map_id: 0,
            prog_id: 0,
            btf_id: 0,
            maps: BTreeMap::new(),
            progs: BTreeMap::new(),
            btfs: BTreeMap::new(),
            pins: Vec::new(),
            attachments: BTreeMap::new(),
        }
    }
    pub fn create_map(&mut self, req: &MapCreate) -> Result<Arc<Map>, i32> {
        self.create_map_with(req, 0)
    }
    pub fn create_map_with(&mut self, req: &MapCreate, btf_id: u32) -> Result<Arc<Map>, i32> {
        let t = req.map_type;
        if t == 0
            || t > BPF_MAP_TYPE_USER_RINGBUF
            || !name_ok(&req.name)
            || req.map_flags & !0x1fff != 0
        {
            return Err(libc::EINVAL);
        }
        if is_array(t) && (req.key_size != 4 || req.value_size == 0 || req.max_entries == 0) {
            return Err(libc::EINVAL);
        }
        if matches!(
            t,
            BPF_MAP_TYPE_PROG_ARRAY
                | BPF_MAP_TYPE_PERF_EVENT_ARRAY
                | BPF_MAP_TYPE_CGROUP_ARRAY
                | BPF_MAP_TYPE_ARRAY_OF_MAPS
                | BPF_MAP_TYPE_HASH_OF_MAPS
        ) && req.value_size != 4
        {
            return Err(libc::EINVAL);
        }
        if matches!(t, BPF_MAP_TYPE_DEVMAP | BPF_MAP_TYPE_DEVMAP_HASH)
            && !matches!(req.value_size, 4 | 8)
        {
            return Err(libc::EINVAL);
        }
        if is_hash(t) {
            if req.key_size == 0 || req.value_size == 0 || req.max_entries == 0 {
                return Err(libc::EINVAL);
            }
            if req.key_size > 512 {
                return Err(libc::E2BIG);
            }
        }
        if req.value_size >= 1 << 20 {
            return Err(libc::E2BIG);
        }
        if matches!(t, BPF_MAP_TYPE_RINGBUF | BPF_MAP_TYPE_USER_RINGBUF)
            && (req.key_size != 0
                || req.value_size != 0
                || req.max_entries < 4096
                || !req.max_entries.is_power_of_two())
        {
            return Err(libc::EINVAL);
        }
        if t == BPF_MAP_TYPE_LPM_TRIE && req.map_flags & BPF_F_NO_PREALLOC == 0 {
            return Err(libc::EINVAL);
        }
        if is_percpu(t)
            && (((req.value_size as usize + 7) & !7)
                .checked_mul(self.ncpus)
                .is_none())
        {
            return Err(libc::E2BIG);
        }
        let mut map_flags = req.map_flags;
        if matches!(t, BPF_MAP_TYPE_DEVMAP | BPF_MAP_TYPE_DEVMAP_HASH) {
            map_flags |= BPF_F_RDONLY_PROG;
        }
        self.map_id = self.map_id.checked_add(1).ok_or(libc::ENOSPC)?;
        let map = Arc::new(Map {
            id: self.map_id,
            ncpus: self.ncpus,
            def: MapDef {
                map_type: t,
                key_size: req.key_size,
                value_size: req.value_size,
                max_entries: req.max_entries,
                map_flags,
                name: object_name(req.name),
                btf_id,
                btf_key_type_id: req.btf_key_type_id,
                btf_value_type_id: req.btf_value_type_id,
                btf_vmlinux_value_type_id: req.btf_vmlinux_value_type_id,
                map_extra: req.map_extra,
            },
            state: Mutex::new(MapState::default()),
        });
        self.maps.insert(map.id, Arc::downgrade(&map));
        Ok(map)
    }
    pub fn load_prog(
        &mut self,
        req: &ProgLoad,
        license: &[u8],
        insns: &[u8],
        uid: u32,
        now_ns: u64,
    ) -> Result<Arc<Prog>, i32> {
        if req.prog_type == 0 || req.prog_type > BPF_PROG_TYPE_FUSE {
            return Err(libc::EINVAL);
        }
        if req.insn_cnt == 0 {
            return Err(libc::EINVAL);
        }
        if req.insn_cnt > 1_000_000 {
            return Err(libc::E2BIG);
        }
        if insns.len() != req.insn_cnt as usize * 8
            || !name_ok(&req.name)
            || req.prog_flags & !63 != 0
        {
            return Err(libc::EINVAL);
        }
        // Linux uses the first 8 SHA-1 bytes of insns; this emulator substitutes
        // FNV-1a 64 over the supplied bytes, encoded little endian (no verifier).
        let mut hash = 0xcbf29ce484222325u64;
        for &byte in insns {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
        self.prog_id = self.prog_id.checked_add(1).ok_or(libc::ENOSPC)?;
        let prog = Arc::new(Prog {
            id: self.prog_id,
            prog_type: req.prog_type,
            expected_attach_type: req.expected_attach_type,
            name: object_name(req.name),
            tag: hash.to_le_bytes(),
            insn_cnt: req.insn_cnt,
            load_time: now_ns,
            created_by_uid: uid,
            gpl_compatible: license_gpl(license),
        });
        self.progs.insert(prog.id, Arc::downgrade(&prog));
        Ok(prog)
    }
    pub fn load_btf(&mut self, size: u32) -> Result<Arc<Btf>, i32> {
        if size == 0 {
            return Err(libc::EINVAL);
        }
        if size > 16 * 1024 * 1024 {
            return Err(libc::E2BIG);
        }
        self.btf_id = self.btf_id.checked_add(1).ok_or(libc::ENOSPC)?;
        let btf = Arc::new(Btf {
            id: self.btf_id,
            size,
        });
        self.btfs.insert(btf.id, Arc::downgrade(&btf));
        Ok(btf)
    }
    pub fn pin(&mut self, obj: &Obj) {
        self.pins.push(obj.clone());
    }
    pub fn unpin(&mut self, obj: &Obj) {
        if let Some(i) = self.pins.iter().position(|o| o.same(obj)) {
            self.pins.remove(i);
        }
    }
    pub fn get(&self, kind: Kind, id: u32) -> Option<Obj> {
        match kind {
            Kind::Map => self.maps.get(&id)?.upgrade().map(Obj::Map),
            Kind::Prog => self.progs.get(&id)?.upgrade().map(Obj::Prog),
            Kind::Btf => self.btfs.get(&id)?.upgrade().map(Obj::Btf),
        }
    }
    pub fn next_id(&self, kind: Kind, start: u32) -> Result<u32, i32> {
        use std::ops::Bound::{Excluded, Unbounded};
        match kind {
            Kind::Map => self
                .maps
                .range((Excluded(start), Unbounded))
                .find(|(_, o)| o.strong_count() != 0)
                .map(|(&id, _)| id),
            Kind::Prog => self
                .progs
                .range((Excluded(start), Unbounded))
                .find(|(_, o)| o.strong_count() != 0)
                .map(|(&id, _)| id),
            Kind::Btf => self
                .btfs
                .range((Excluded(start), Unbounded))
                .find(|(_, o)| o.strong_count() != 0)
                .map(|(&id, _)| id),
        }
        .ok_or(libc::ENOENT)
    }
    pub fn attach(
        &mut self,
        target: (u64, u64),
        attach_type: u32,
        prog: &Arc<Prog>,
        flags: u32,
        replace: Option<&Arc<Prog>>,
    ) -> Result<(), i32> {
        if flags & !7 != 0
            || flags & 3 == 3
            || (flags & BPF_F_REPLACE != 0 && (flags & BPF_F_ALLOW_MULTI == 0 || replace.is_none()))
            || !attach_matches(prog, attach_type)
        {
            return Err(libc::EINVAL);
        }
        // REPLACE describes this operation, not the persistent attachment mode.
        let mode = flags & !BPF_F_REPLACE;
        let key = (target, attach_type);
        if let Some(a) = self.attachments.get_mut(&key) {
            if a.flags != mode {
                return Err(libc::EPERM);
            }
            if mode & BPF_F_ALLOW_MULTI == 0 {
                a.progs = vec![prog.clone()];
                return Ok(());
            }
            if a.progs.iter().any(|p| Arc::ptr_eq(p, prog)) {
                return Err(libc::EEXIST);
            }
            if flags & BPF_F_REPLACE != 0 {
                let old = replace.unwrap();
                let i = a
                    .progs
                    .iter()
                    .position(|p| Arc::ptr_eq(p, old))
                    .ok_or(libc::ENOENT)?;
                a.progs[i] = prog.clone();
            } else {
                a.progs.push(prog.clone());
            }
        } else {
            if flags & BPF_F_REPLACE != 0 {
                return Err(libc::ENOENT);
            }
            self.attachments.insert(
                key,
                Attachment {
                    flags: mode,
                    progs: vec![prog.clone()],
                },
            );
        }
        Ok(())
    }
    pub fn detach(
        &mut self,
        target: (u64, u64),
        attach_type: u32,
        prog: Option<&Arc<Prog>>,
    ) -> Result<(), i32> {
        let key = (target, attach_type);
        let a = self.attachments.get_mut(&key).ok_or(libc::ENOENT)?;
        if let Some(prog) = prog {
            let i = a
                .progs
                .iter()
                .position(|p| Arc::ptr_eq(p, prog))
                .ok_or(libc::ENOENT)?;
            a.progs.remove(i);
            if !a.progs.is_empty() {
                return Ok(());
            }
        }
        self.attachments.remove(&key);
        Ok(())
    }
    pub fn query(&self, target: (u64, u64), attach_type: u32) -> (u32, Vec<u32>) {
        match self.attachments.get(&(target, attach_type)) {
            Some(a) => (a.flags, a.progs.iter().map(|p| p.id).collect()),
            None => (0, Vec::new()),
        }
    }
}
fn attach_matches(prog: &Prog, t: u32) -> bool {
    match prog.prog_type {
        BPF_PROG_TYPE_CGROUP_SKB => matches!(t, BPF_CGROUP_INET_INGRESS | BPF_CGROUP_INET_EGRESS),
        BPF_PROG_TYPE_CGROUP_SOCK => matches!(
            t,
            BPF_CGROUP_INET_SOCK_CREATE
                | BPF_CGROUP_INET4_POST_BIND
                | BPF_CGROUP_INET6_POST_BIND
                | BPF_CGROUP_INET_SOCK_RELEASE
        ),
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR => {
            prog.expected_attach_type == t
                && matches!(
                    t,
                    BPF_CGROUP_INET4_BIND
                        | BPF_CGROUP_INET6_BIND
                        | BPF_CGROUP_INET4_CONNECT
                        | BPF_CGROUP_INET6_CONNECT
                        | BPF_CGROUP_UDP4_SENDMSG
                        | BPF_CGROUP_UDP6_SENDMSG
                        | BPF_CGROUP_UDP4_RECVMSG
                        | BPF_CGROUP_UDP6_RECVMSG
                        | BPF_CGROUP_INET4_GETPEERNAME
                        | BPF_CGROUP_INET6_GETPEERNAME
                        | BPF_CGROUP_INET4_GETSOCKNAME
                        | BPF_CGROUP_INET6_GETSOCKNAME
                )
        }
        BPF_PROG_TYPE_SOCK_OPS => t == BPF_CGROUP_SOCK_OPS,
        BPF_PROG_TYPE_CGROUP_DEVICE => t == BPF_CGROUP_DEVICE,
        BPF_PROG_TYPE_CGROUP_SYSCTL => t == BPF_CGROUP_SYSCTL,
        BPF_PROG_TYPE_CGROUP_SOCKOPT => {
            prog.expected_attach_type == t
                && matches!(t, BPF_CGROUP_GETSOCKOPT | BPF_CGROUP_SETSOCKOPT)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> [u8; 4] {
        n.to_le_bytes()
    }
    fn u32v(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
    }
    fn u64v(bytes: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
    }
    fn named(s: &[u8]) -> [u8; 16] {
        let mut out = [0; 16];
        out[..s.len()].copy_from_slice(s);
        out
    }
    fn map_req(t: u32) -> MapCreate {
        MapCreate {
            map_type: t,
            key_size: 4,
            value_size: 4,
            max_entries: 2,
            name: named(b"test.map"),
            ..Default::default()
        }
    }
    fn prog_req(t: u32, a: u32) -> ProgLoad {
        ProgLoad {
            prog_type: t,
            expected_attach_type: a,
            insn_cnt: 1,
            name: named(b"test_prog"),
            ..Default::default()
        }
    }
    fn prog(table: &mut Table, t: u32, a: u32) -> Arc<Prog> {
        table
            .load_prog(&prog_req(t, a), b"GPL\0", &[0; 8], 1000, 123456789)
            .unwrap()
    }

    #[test]
    fn attr_size_and_tail_checks() {
        assert_eq!(Attr::new(&[], 4097).unwrap_err(), libc::E2BIG);
        assert_eq!(Attr::new(&[], 1).unwrap_err(), libc::EFAULT);
        let mut raw = [0; 160];
        raw[159] = 1;
        assert_eq!(Attr::new(&raw, 160).unwrap_err(), libc::E2BIG);
        assert!(Attr::new(&raw, 159).is_ok()); // only size bytes are meaningful
        raw[159] = 0;
        assert!(Attr::new(&raw, 160).is_ok());
        let a = Attr::new(&[7], 1).unwrap();
        assert_eq!(a.u32_at(0), 7);
        assert!(a.bytes_at(1, 143).iter().all(|&b| b == 0));
        assert_eq!(a.check(CMD_MAX), Err(libc::EINVAL));
        assert_eq!(a.check(u32::MAX), Err(libc::EINVAL));
    }

    #[test]
    fn check_attr_last_fields_and_padding() {
        // Linux CHECK_ATTR ends at the last field, not sizeof its C struct.
        let ends = [
            72, 32, 32, 16, 24, 140, 16, 16, 20, 12, 76, 12, 12, 12, 12, 16, 40, 12, 28, 12, 48,
            32, 4, 12, 56, 56, 56, 56, 48, 16, 12, 12, 4, 8, 4, 12,
        ];
        for (cmd, end) in ends.into_iter().enumerate() {
            let mut a = Attr::new(&[], 0).unwrap();
            a.bytes[end - 1] = 1;
            assert_eq!(a.check(cmd as u32), Ok(()), "cmd {cmd}");
            a.bytes[end] = 1;
            assert_eq!(a.check(cmd as u32), Err(libc::EINVAL), "cmd {cmd}");
        }
    }

    #[test]
    fn attr_decode_map_and_program() {
        let mut a = Attr::new(&[], 0).unwrap();
        for off in (0..144).step_by(4) {
            a.set_u32(off, off as u32 + 10);
        }
        a.bytes[28..44].copy_from_slice(&named(b"map.name"));
        a.set_u64(64, 0x123456789abcdef0);
        let m = MapCreate::decode(&a);
        assert_eq!(
            (m.map_type, m.key_size, m.value_size, m.max_entries),
            (10, 14, 18, 22)
        );
        assert_eq!((m.map_flags, m.inner_map_fd, m.numa_node), (26, 30, 34));
        assert_eq!(m.name, named(b"map.name"));
        assert_eq!(
            (
                m.ifindex,
                m.btf_fd,
                m.btf_key_type_id,
                m.btf_value_type_id,
                m.btf_vmlinux_value_type_id
            ),
            (54, 58, 62, 66, 70)
        );
        assert_eq!(m.map_extra, 0x123456789abcdef0);
        a.bytes[48..64].copy_from_slice(&named(b"program"));
        a.set_u64(8, 0xfedcba9876543210);
        a.set_u64(16, 0x1122334455667788);
        a.set_u64(32, 0x8877665544332211);
        let p = ProgLoad::decode(&a);
        assert_eq!(
            (p.prog_type, p.insn_cnt, p.insns, p.license),
            (10, 14, 0xfedcba9876543210, 0x1122334455667788)
        );
        assert_eq!(
            (p.log_level, p.log_size, p.log_buf),
            (34, u32::from_le_bytes(*b"map."), 0x8877665544332211)
        );
        // Set explicit scalar fields after the independent map fixture.
        a.set_u32(40, 11);
        a.set_u32(44, 12);
        a.set_u32(64, 13);
        a.set_u32(68, 14);
        a.set_u32(72, 15);
        a.set_u32(108, 16);
        a.set_u32(112, 17);
        let p = ProgLoad::decode(&a);
        assert_eq!(p.name, named(b"program"));
        assert_eq!(
            (
                p.kern_version,
                p.prog_flags,
                p.ifindex,
                p.expected_attach_type,
                p.prog_btf_fd,
                p.attach_btf_id,
                p.attach_prog_fd
            ),
            (11, 12, 13, 14, 15, 16, 17)
        );
        assert_eq!(a.as_bytes().len(), 144);
    }

    #[test]
    fn attr_decode_other_commands_and_output_fields() {
        let mut a = Attr::new(&[], 0).unwrap();
        for off in (0..144).step_by(4) {
            a.set_u32(off, 100 + off as u32);
        }
        let e = Elem::decode(&a);
        assert_eq!(
            (e.map_fd, e.key, e.value, e.flags),
            (
                100,
                112u64 << 32 | 108,
                120u64 << 32 | 116,
                128u64 << 32 | 124
            )
        );
        let o = ObjPath::decode(&a);
        assert_eq!(
            (o.pathname, o.bpf_fd, o.file_flags),
            (104u64 << 32 | 100, 108, 112)
        );
        let at = Attach::decode(&a);
        assert_eq!(
            (
                at.target_fd,
                at.attach_bpf_fd,
                at.attach_type,
                at.attach_flags,
                at.replace_bpf_fd
            ),
            (100, 104, 108, 112, 116)
        );
        let i = InfoByFd::decode(&a);
        assert_eq!(
            (i.bpf_fd, i.info_len, i.info),
            (100, 104, 112u64 << 32 | 108)
        );
        let b = BtfLoad::decode(&a);
        assert_eq!(
            (b.btf, b.log_buf, b.btf_size, b.log_size, b.log_level),
            (104u64 << 32 | 100, 112u64 << 32 | 108, 116, 120, 124)
        );
        a.set_u32(QUERY_ATTACH_FLAGS_OFF, 2);
        a.set_u32(QUERY_PROG_CNT_OFF, 7);
        let q = Query::decode(&a);
        assert_eq!(
            (
                q.target_fd,
                q.attach_type,
                q.query_flags,
                q.attach_flags,
                q.prog_ids,
                q.prog_cnt
            ),
            (100, 104, 108, 2, 120u64 << 32 | 116, 7)
        );
        a.set_u32(ID_NEXT_OFF, 9);
        let id = IdReq::decode(&a);
        assert_eq!((id.id, id.next_id, id.open_flags), (100, 9, 108));
    }

    #[test]
    fn bpfloader_array_selftest_and_boundaries() {
        let map = Table::new(8)
            .create_map(&map_req(BPF_MAP_TYPE_ARRAY))
            .unwrap();
        assert_eq!(map.update(&key(1), &key(123), BPF_ANY), Ok(()));
        assert_eq!(map.lookup(&key(1), 0), Ok(key(123).to_vec()));
        assert_eq!(map.lookup(&key(0), 0), Ok(key(0).to_vec()));
        assert_eq!(map.update(&key(2), &key(123), 0), Err(libc::E2BIG));
        assert_eq!(map.lookup(&key(2), 0), Err(libc::ENOENT));
        assert_eq!(
            map.update(&key(0), &key(123), BPF_NOEXIST),
            Err(libc::EEXIST)
        );
        assert_eq!(map.delete(&key(1)), Err(libc::EINVAL));
        assert_eq!(map.lookup_and_delete(&key(1), 0), Err(libc::EINVAL));
        assert_eq!(map.next_key(None), Ok(key(0).to_vec()));
        assert_eq!(map.next_key(Some(&key(2))), Ok(key(0).to_vec()));
        assert_eq!(map.next_key(Some(&key(0))), Ok(key(1).to_vec()));
        assert_eq!(map.next_key(Some(&key(1))), Err(libc::ENOENT));
        assert_eq!(map.state.lock().unwrap().entries.len(), 1);
        let huge = MapCreate {
            max_entries: u32::MAX,
            ..map_req(BPF_MAP_TYPE_ARRAY)
        };
        let map = Table::new(1).create_map(&huge).unwrap();
        assert!(map.state.lock().unwrap().entries.is_empty());
        assert_eq!(map.next_key(Some(&key(u32::MAX))), Ok(key(0).to_vec()));
    }

    #[test]
    fn all_array_families_and_fd_array_clear() {
        for t in [
            BPF_MAP_TYPE_ARRAY,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            BPF_MAP_TYPE_PROG_ARRAY,
            BPF_MAP_TYPE_PERF_EVENT_ARRAY,
            BPF_MAP_TYPE_CGROUP_ARRAY,
            BPF_MAP_TYPE_ARRAY_OF_MAPS,
            BPF_MAP_TYPE_DEVMAP,
            BPF_MAP_TYPE_CPUMAP,
            BPF_MAP_TYPE_XSKMAP,
        ] {
            let map = Table::new(1).create_map(&map_req(t)).unwrap();
            let value = vec![7; map.value_len()];
            map.update(&key(1), &value, BPF_EXIST | BPF_F_LOCK).unwrap();
            assert_eq!(map.lookup(&key(1), BPF_F_LOCK).unwrap(), value);
            if matches!(t, BPF_MAP_TYPE_ARRAY | BPF_MAP_TYPE_PERCPU_ARRAY) {
                assert_eq!(map.delete(&key(1)), Err(libc::EINVAL));
            } else {
                assert_eq!(map.delete(&key(1)), Ok(()));
                assert_eq!(map.lookup(&key(1), 0).unwrap(), vec![0; map.value_len()]);
                assert_eq!(map.delete(&key(1)), Ok(()));
            }
        }
    }

    #[test]
    fn hash_flags_capacity_iteration_and_lookup_delete() {
        let map = Table::new(1)
            .create_map(&map_req(BPF_MAP_TYPE_HASH))
            .unwrap();
        assert_eq!(map.next_key(None), Err(libc::ENOENT));
        assert_eq!(map.lookup(&key(1), 0), Err(libc::ENOENT));
        assert_eq!(map.delete(&key(1)), Err(libc::ENOENT));
        assert_eq!(map.update(&key(1), &key(10), BPF_EXIST), Err(libc::ENOENT));
        map.update(&key(1), &key(10), BPF_NOEXIST).unwrap();
        assert_eq!(
            map.update(&key(1), &key(11), BPF_NOEXIST),
            Err(libc::EEXIST)
        );
        map.update(&key(1), &key(11), BPF_EXIST).unwrap();
        map.update(&key(2), &key(20), 0).unwrap();
        assert_eq!(map.update(&key(3), &key(30), 0), Err(libc::E2BIG));
        assert_eq!(map.next_key(Some(&key(99))), Ok(key(1).to_vec()));
        let mut keys = Vec::new();
        let mut next = map.next_key(None);
        while let Ok(k) = next {
            next = map.next_key(Some(&k));
            keys.push(k);
        }
        assert_eq!(keys, vec![key(1).to_vec(), key(2).to_vec()]);
        assert_eq!(
            map.lookup_and_delete(&key(1), BPF_F_LOCK),
            Ok(key(11).to_vec())
        );
        assert_eq!(map.lookup_and_delete(&key(1), 0), Err(libc::ENOENT));
        map.delete(&key(2)).unwrap();
        assert_eq!(map.next_key(None), Err(libc::ENOENT));
    }

    #[test]
    fn lru_lookup_and_update_refresh_usage() {
        for t in [BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_LRU_PERCPU_HASH] {
            let map = Table::new(1).create_map(&map_req(t)).unwrap();
            let value = vec![1; map.value_len()];
            map.update(&key(1), &value, 0).unwrap();
            map.update(&key(2), &value, 0).unwrap();
            map.lookup(&key(1), 0).unwrap();
            map.update(&key(3), &value, 0).unwrap();
            assert_eq!(map.lookup(&key(2), 0), Err(libc::ENOENT));
            map.update(&key(1), &value, BPF_EXIST).unwrap();
            map.update(&key(4), &value, 0).unwrap();
            assert_eq!(map.lookup(&key(3), 0), Err(libc::ENOENT));
            assert_eq!(map.next_key(None), Ok(key(1).to_vec()));
            assert_eq!(map.next_key(Some(&key(1))), Ok(key(4).to_vec()));
        }
    }

    #[test]
    fn hash_families_preserve_keys_and_percpu_values() {
        for t in [
            BPF_MAP_TYPE_HASH,
            BPF_MAP_TYPE_PERCPU_HASH,
            BPF_MAP_TYPE_LRU_HASH,
            BPF_MAP_TYPE_LRU_PERCPU_HASH,
            BPF_MAP_TYPE_HASH_OF_MAPS,
            BPF_MAP_TYPE_DEVMAP_HASH,
            BPF_MAP_TYPE_LPM_TRIE,
        ] {
            let req = MapCreate {
                key_size: 512,
                map_flags: BPF_F_NO_PREALLOC,
                ..map_req(t)
            };
            let map = Table::new(3).create_map(&req).unwrap();
            let first = vec![1; 512];
            let second = vec![2; 512];
            let value = vec![123; map.value_len()];
            assert_eq!(
                map.update(&first, &value[..value.len() - 1], 0),
                Err(libc::EINVAL)
            );
            map.update(&first, &value, BPF_NOEXIST).unwrap();
            map.update(&second, &value, BPF_NOEXIST).unwrap();
            assert_eq!(map.lookup(&first, 0), Ok(value.clone()));
            assert_eq!(map.next_key(None), Ok(first.clone()));
            assert_eq!(map.next_key(Some(&first)), Ok(second.clone()));
            assert_eq!(map.next_key(Some(&second)), Err(libc::ENOENT));
            assert_eq!(map.lookup_and_delete(&first, 0), Ok(value));
        }
    }

    #[test]
    fn percpu_value_size_rounding() {
        for t in [
            BPF_MAP_TYPE_PERCPU_ARRAY,
            BPF_MAP_TYPE_PERCPU_HASH,
            BPF_MAP_TYPE_LRU_PERCPU_HASH,
            BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE,
        ] {
            let map = Table::new(6)
                .create_map(&MapCreate {
                    value_size: 9,
                    ..map_req(t)
                })
                .unwrap();
            assert_eq!(map.value_len(), 16 * 6);
            assert_eq!(u32v(&map.info(), 12), 9); // info reports the unrounded size
        }
        let map = Table::new(6)
            .create_map(&map_req(BPF_MAP_TYPE_HASH))
            .unwrap();
        assert_eq!(map.value_len(), 4);
        assert_eq!(
            Table::new(0)
                .create_map(&map_req(BPF_MAP_TYPE_PERCPU_ARRAY))
                .unwrap()
                .value_len(),
            8
        );
    }

    #[test]
    fn element_lengths_flags_and_unsupported_maps() {
        let map = Table::new(1)
            .create_map(&map_req(BPF_MAP_TYPE_HASH))
            .unwrap();
        assert_eq!(map.lookup(&[], 0), Err(libc::EINVAL));
        assert_eq!(map.update(&[], &key(1), 0), Err(libc::EINVAL));
        assert_eq!(map.update(&key(1), &[], 0), Err(libc::EINVAL));
        assert_eq!(map.delete(&[]), Err(libc::EINVAL));
        assert_eq!(map.next_key(Some(&[])), Err(libc::EINVAL));
        assert_eq!(map.lookup_and_delete(&[], 0), Err(libc::EINVAL));
        for flags in [1, 2, 3, 5, 8, u64::MAX] {
            assert_eq!(map.lookup(&key(1), flags), Err(libc::EINVAL));
            assert_eq!(map.lookup_and_delete(&key(1), flags), Err(libc::EINVAL));
        }
        for flags in [3, 7, 8, u64::MAX] {
            assert_eq!(map.update(&key(1), &key(1), flags), Err(libc::EINVAL));
        }
        map.update(&key(1), &key(1), BPF_NOEXIST | BPF_F_LOCK)
            .unwrap();
        map.update(&key(1), &key(2), BPF_EXIST | BPF_F_LOCK)
            .unwrap();
        assert_eq!(map.lookup(&key(1), BPF_F_LOCK), Ok(key(2).to_vec()));
        for t in [
            BPF_MAP_TYPE_RINGBUF,
            BPF_MAP_TYPE_USER_RINGBUF,
            BPF_MAP_TYPE_QUEUE,
            BPF_MAP_TYPE_STACK,
            BPF_MAP_TYPE_STACK_TRACE,
            BPF_MAP_TYPE_SOCKMAP,
            BPF_MAP_TYPE_SOCKHASH,
            BPF_MAP_TYPE_SK_STORAGE,
            BPF_MAP_TYPE_INODE_STORAGE,
            BPF_MAP_TYPE_TASK_STORAGE,
            BPF_MAP_TYPE_STRUCT_OPS,
            BPF_MAP_TYPE_BLOOM_FILTER,
            BPF_MAP_TYPE_CGROUP_STORAGE,
            BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE,
            BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
        ] {
            let mut req = map_req(t);
            if matches!(t, BPF_MAP_TYPE_RINGBUF | BPF_MAP_TYPE_USER_RINGBUF) {
                req.key_size = 0;
                req.value_size = 0;
                req.max_entries = 4096;
            }
            let map = Table::new(1).create_map(&req).unwrap();
            assert_eq!(map.lookup(&key(1), 0), Err(ENOTSUPP));
            assert_eq!(map.update(&key(1), &key(1), 0), Err(ENOTSUPP));
            assert_eq!(map.delete(&key(1)), Err(ENOTSUPP));
            assert_eq!(map.next_key(None), Err(ENOTSUPP));
            assert_eq!(map.lookup_and_delete(&key(1), 0), Err(ENOTSUPP));
        }
    }

    #[test]
    fn devmap_flags_and_map_info_layout() {
        let mut table = Table::new(1);
        for t in [BPF_MAP_TYPE_DEVMAP, BPF_MAP_TYPE_DEVMAP_HASH] {
            let req = MapCreate {
                btf_key_type_id: 17,
                btf_value_type_id: 18,
                btf_vmlinux_value_type_id: 19,
                map_extra: 0x123456789abcdef0,
                ..map_req(t)
            };
            let map = table.create_map_with(&req, 77).unwrap();
            assert_eq!(map.def.map_flags, BPF_F_RDONLY_PROG);
            let info = map.info();
            assert_eq!(info.len(), 88);
            for (off, val) in [
                (0, t),
                (4, map.id),
                (8, 4),
                (12, 4),
                (16, 2),
                (20, BPF_F_RDONLY_PROG),
                (40, 0),
                (44, 19),
                (64, 77),
                (68, 17),
                (72, 18),
                (76, 0),
            ] {
                assert_eq!(u32v(&info, off), val, "offset {off}");
            }
            assert_eq!(&info[24..40], &req.name);
            assert_eq!(&info[48..64], &[0; 16]);
            assert_eq!(u64v(&info, 80), 0x123456789abcdef0);
            map.update(&key(0), &key(1), 0).unwrap(); // RDONLY_PROG permits syscall writes
        }
    }

    #[test]
    fn map_creation_validation() {
        let mut table = Table::new(1);
        for req in [
            MapCreate {
                map_type: 0,
                ..map_req(1)
            },
            MapCreate {
                map_type: 32,
                ..map_req(1)
            },
            MapCreate {
                name: [b'x'; 16],
                ..map_req(1)
            },
            MapCreate {
                map_flags: 1 << 13,
                ..map_req(1)
            },
            MapCreate {
                key_size: 8,
                ..map_req(BPF_MAP_TYPE_ARRAY)
            },
            MapCreate {
                value_size: 0,
                ..map_req(BPF_MAP_TYPE_ARRAY)
            },
            MapCreate {
                max_entries: 0,
                ..map_req(BPF_MAP_TYPE_ARRAY)
            },
            MapCreate {
                key_size: 0,
                ..map_req(BPF_MAP_TYPE_HASH)
            },
            MapCreate {
                value_size: 0,
                ..map_req(BPF_MAP_TYPE_HASH)
            },
            MapCreate {
                max_entries: 0,
                ..map_req(BPF_MAP_TYPE_HASH)
            },
            map_req(BPF_MAP_TYPE_LPM_TRIE),
        ] {
            assert_eq!(table.create_map(&req).err(), Some(libc::EINVAL));
        }
        for t in [
            BPF_MAP_TYPE_PROG_ARRAY,
            BPF_MAP_TYPE_PERF_EVENT_ARRAY,
            BPF_MAP_TYPE_CGROUP_ARRAY,
            BPF_MAP_TYPE_ARRAY_OF_MAPS,
            BPF_MAP_TYPE_HASH_OF_MAPS,
        ] {
            assert_eq!(
                table
                    .create_map(&MapCreate {
                        value_size: 8,
                        ..map_req(t)
                    })
                    .err(),
                Some(libc::EINVAL)
            );
        }
        for t in [BPF_MAP_TYPE_DEVMAP, BPF_MAP_TYPE_DEVMAP_HASH] {
            assert_eq!(
                table
                    .create_map(&MapCreate {
                        value_size: 16,
                        ..map_req(t)
                    })
                    .err(),
                Some(libc::EINVAL)
            );
            assert!(table
                .create_map(&MapCreate {
                    value_size: 8,
                    ..map_req(t)
                })
                .is_ok());
        }
        assert_eq!(
            table
                .create_map(&MapCreate {
                    key_size: 513,
                    ..map_req(1)
                })
                .err(),
            Some(libc::E2BIG)
        );
        assert_eq!(
            table
                .create_map(&MapCreate {
                    value_size: 1 << 20,
                    ..map_req(1)
                })
                .err(),
            Some(libc::E2BIG)
        );
        assert!(table
            .create_map(&MapCreate {
                map_flags: BPF_F_NO_PREALLOC,
                ..map_req(BPF_MAP_TYPE_LPM_TRIE)
            })
            .is_ok());
        let ring = MapCreate {
            map_type: BPF_MAP_TYPE_RINGBUF,
            max_entries: 4096,
            ..Default::default()
        };
        assert!(table.create_map(&ring).is_ok());
        for size in [0, 2048, 4097, 12288] {
            assert_eq!(
                table
                    .create_map(&MapCreate {
                        max_entries: size,
                        ..ring.clone()
                    })
                    .err(),
                Some(libc::EINVAL)
            );
        }
        assert_eq!(
            table
                .create_map(&MapCreate {
                    key_size: 4,
                    ..ring.clone()
                })
                .err(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            table
                .create_map(&MapCreate {
                    value_size: 4,
                    ..ring
                })
                .err(),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn fd_modes_permissions_and_freeze() {
        assert_eq!(fd_mode(0), Ok(FdMode::ReadWrite));
        assert_eq!(fd_mode(BPF_F_RDONLY), Ok(FdMode::ReadOnly));
        assert_eq!(fd_mode(BPF_F_WRONLY), Ok(FdMode::WriteOnly));
        for flags in [1, BPF_F_RDONLY | BPF_F_WRONLY, 1 << 31] {
            assert_eq!(fd_mode(flags), Err(libc::EINVAL));
        }
        let map = Table::new(1).create_map(&map_req(1)).unwrap();
        assert_eq!(map.check_access(FdMode::ReadOnly, true), Err(libc::EPERM));
        assert_eq!(map.check_access(FdMode::WriteOnly, false), Err(libc::EPERM));
        assert_eq!(map.check_access(FdMode::ReadOnly, false), Ok(()));
        assert_eq!(map.check_access(FdMode::WriteOnly, true), Ok(()));
        map.update(&key(1), &key(1), 0).unwrap();
        assert_eq!(map.freeze(), Ok(()));
        assert_eq!(map.freeze(), Err(libc::EBUSY));
        assert_eq!(map.check_access(FdMode::ReadWrite, true), Err(libc::EPERM));
        assert_eq!(map.update(&key(1), &key(2), 0), Err(libc::EPERM));
        assert_eq!(map.delete(&key(1)), Err(libc::EPERM));
        assert_eq!(map.lookup_and_delete(&key(1), 0), Err(libc::EPERM));
        assert_eq!(map.lookup(&key(1), 0), Ok(key(1).to_vec()));
        for (flag, write) in [(BPF_F_RDONLY, true), (BPF_F_WRONLY, false)] {
            let map = Table::new(1)
                .create_map(&MapCreate {
                    map_flags: flag,
                    ..map_req(1)
                })
                .unwrap();
            assert_eq!(map.check_access(FdMode::ReadWrite, write), Err(libc::EPERM));
            if write {
                assert_eq!(map.update(&key(1), &key(1), 0), Err(libc::EPERM));
            } else {
                assert_eq!(map.lookup(&key(1), 0), Err(libc::EPERM));
            }
        }
    }

    #[test]
    fn names_and_gpl_licenses() {
        assert!(name_ok(&[0; 16]));
        assert!(name_ok(&named(b"aZ09_.")));
        assert!(name_ok(&named(b"123456789012345")));
        assert!(!name_ok(&[b'a'; 16]));
        for c in [b'/', b'-', b' ', 128] {
            assert!(!name_ok(&named(&[c])));
        }
        let mut source = named(b"ok");
        source[4] = b'/';
        assert!(name_ok(&source));
        let map = Table::new(1)
            .create_map(&MapCreate {
                name: source,
                ..map_req(1)
            })
            .unwrap();
        assert_eq!(&map.info()[24..40], &named(b"ok"));
        for license in [
            b"GPL".as_slice(),
            b"GPL v2",
            b"GPL and additional rights",
            b"Dual BSD/GPL",
            b"Dual MIT/GPL",
            b"Dual MPL/GPL",
        ] {
            assert!(license_gpl(license));
        }
        assert!(license_gpl(b"GPL\0ignored"));
        for license in [b"".as_slice(), b"MIT", b"GPLv2", b"gpl", b"GPL "] {
            assert!(!license_gpl(license));
        }
    }

    #[test]
    fn prog_info_tag_and_load_validation() {
        let mut table = Table::new(1);
        let p = prog(&mut table, BPF_PROG_TYPE_CGROUP_SKB, 0);
        let info = p.info();
        assert_eq!(info.len(), 232);
        assert_eq!(
            (u32v(&info, 0), u32v(&info, 4)),
            (BPF_PROG_TYPE_CGROUP_SKB, 1)
        );
        assert_eq!(&info[8..16], &p.tag);
        assert_eq!(&info[16..40], &[0; 24]);
        assert_eq!(u64v(&info, 40), 123456789);
        assert_eq!(u32v(&info, 48), 1000);
        assert_eq!(&info[52..64], &[0; 12]);
        assert_eq!(&info[64..80], &named(b"test_prog"));
        assert_eq!(u32v(&info, 84), 1);
        assert!(info[88..].iter().all(|&b| b == 0));
        let same = table
            .load_prog(&prog_req(8, 0), b"MIT", &[0; 8], 0, 0)
            .unwrap();
        assert_eq!(p.tag, same.tag);
        assert_eq!(u32v(&same.info(), 84), 0);
        let different = table
            .load_prog(&prog_req(8, 0), b"GPL", &[1; 8], 0, 0)
            .unwrap();
        assert_ne!(p.tag, different.tag);
        for req in [
            ProgLoad {
                prog_type: 0,
                ..prog_req(8, 0)
            },
            ProgLoad {
                prog_type: BPF_PROG_TYPE_FUSE + 1,
                ..prog_req(8, 0)
            },
            ProgLoad {
                insn_cnt: 0,
                ..prog_req(8, 0)
            },
            ProgLoad {
                name: [b'x'; 16],
                ..prog_req(8, 0)
            },
            ProgLoad {
                prog_flags: 64,
                ..prog_req(8, 0)
            },
        ] {
            assert_eq!(
                table.load_prog(&req, b"GPL", &[0; 8], 0, 0).err(),
                Some(libc::EINVAL)
            );
        }
        assert_eq!(
            table
                .load_prog(
                    &ProgLoad {
                        insn_cnt: 1_000_001,
                        ..prog_req(8, 0)
                    },
                    b"GPL",
                    &[],
                    0,
                    0
                )
                .err(),
            Some(libc::E2BIG)
        );
        assert_eq!(
            table
                .load_prog(&prog_req(8, 0), b"GPL", &[0; 7], 0, 0)
                .err(),
            Some(libc::EINVAL)
        );
        assert!(table
            .load_prog(
                &ProgLoad {
                    prog_flags: 63,
                    ..prog_req(BPF_PROG_TYPE_FUSE, 0)
                },
                b"GPL",
                &[0; 8],
                0,
                0
            )
            .is_ok());
    }

    #[test]
    fn btf_info_and_info_out() {
        let mut table = Table::new(1);
        assert_eq!(table.load_btf(0).err(), Some(libc::EINVAL));
        assert_eq!(
            table.load_btf(16 * 1024 * 1024 + 1).err(),
            Some(libc::E2BIG)
        );
        let b = table.load_btf(16 * 1024 * 1024).unwrap();
        let info = b.info();
        assert_eq!(info.len(), 32);
        assert_eq!(u64v(&info, 0), 0);
        assert_eq!(u32v(&info, 8), b.size);
        assert_eq!(u32v(&info, 12), 1);
        assert_eq!(&info[16..], &[0; 16]);
        assert_eq!(info_out(&info, &[0; 12]), Ok(info[..12].to_vec()));
        assert_eq!(info_out(&info, &[]), Ok(vec![]));
        assert_eq!(info_out(&info, &[255; 32]), Ok(info.clone()));
        assert_eq!(info_out(&info, &[0; 64]), Ok(info.clone()));
        let mut user = [0; 64];
        user[63] = 1;
        assert_eq!(info_out(&info, &user), Err(libc::E2BIG));
    }

    #[test]
    fn ids_weak_lifetime_pins_and_object_dispatch() {
        let mut table = Table::new(1);
        let m1 = table.create_map(&map_req(1)).unwrap();
        let m2 = table.create_map(&map_req(1)).unwrap();
        let m3 = table.create_map(&map_req(1)).unwrap();
        let p = prog(&mut table, 8, 0);
        let b = table.load_btf(42).unwrap();
        assert_eq!((m1.id, p.id, b.id), (1, 1, 1));
        for (kind, obj, label) in [
            (Kind::Map, Obj::Map(m1.clone()), "bpf-map"),
            (Kind::Prog, Obj::Prog(p.clone()), "bpf-prog"),
            (Kind::Btf, Obj::Btf(b.clone()), "btf"),
        ] {
            assert_eq!(obj.kind_name(), label);
            assert_eq!(table.get(kind, 1).unwrap().info(), obj.info());
            assert_eq!(table.next_id(kind, 0), Ok(1));
            assert_eq!(table.next_id(kind, u32::MAX), Err(libc::ENOENT));
        }
        drop(m2);
        assert!(table.get(Kind::Map, 2).is_none());
        assert_eq!(table.next_id(Kind::Map, 1), Ok(3));
        assert_eq!(table.next_id(Kind::Map, 3), Err(libc::ENOENT));
        let obj = Obj::Map(m1.clone());
        table.pin(&obj);
        table.pin(&obj);
        drop(obj);
        drop(m1);
        let obj = table.get(Kind::Map, 1).unwrap();
        table.unpin(&obj);
        drop(obj);
        assert!(table.get(Kind::Map, 1).is_some());
        let obj = table.get(Kind::Map, 1).unwrap();
        table.unpin(&obj);
        drop(obj);
        assert!(table.get(Kind::Map, 1).is_none());
        drop(m3);
        drop(p);
        drop(b);
        for kind in [Kind::Map, Kind::Prog, Kind::Btf] {
            assert!(table.get(kind, 1).is_none());
            assert_eq!(table.next_id(kind, 0), Err(libc::ENOENT));
        }
        assert_eq!(table.create_map(&map_req(1)).unwrap().id, 4);
    }

    #[test]
    fn attach_query_detach_and_lifetime() {
        let mut table = Table::new(1);
        let p1 = prog(&mut table, 8, 0);
        let p2 = prog(&mut table, 8, 0);
        let p3 = prog(&mut table, 8, 0);
        let target = (7, 99);
        let t = BPF_CGROUP_INET_INGRESS;
        assert_eq!(table.query(target, t), (0, vec![]));
        assert_eq!(table.detach(target, t, None), Err(libc::ENOENT));
        table.attach(target, t, &p1, 0, None).unwrap();
        table.attach(target, t, &p2, 0, None).unwrap(); // single mode replaces
        assert_eq!(table.query(target, t), (0, vec![p2.id]));
        assert_eq!(
            table.attach(target, t, &p1, BPF_F_ALLOW_MULTI, None),
            Err(libc::EPERM)
        );
        assert_eq!(table.detach(target, t, Some(&p1)), Err(libc::ENOENT));
        table.detach(target, t, None).unwrap();
        table
            .attach(target, t, &p1, BPF_F_ALLOW_MULTI, None)
            .unwrap();
        table
            .attach(target, t, &p2, BPF_F_ALLOW_MULTI, None)
            .unwrap();
        assert_eq!(
            table.attach(target, t, &p2, BPF_F_ALLOW_MULTI, None),
            Err(libc::EEXIST)
        );
        assert_eq!(
            table.attach(target, t, &p3, 6, Some(&p3)),
            Err(libc::ENOENT)
        );
        table.attach(target, t, &p3, 6, Some(&p1)).unwrap();
        assert_eq!(
            table.query(target, t),
            (BPF_F_ALLOW_MULTI, vec![p3.id, p2.id])
        );
        assert_eq!(table.query((8, 99), t), (0, vec![]));
        table.detach(target, t, Some(&p2)).unwrap();
        let id = p3.id;
        drop(p3);
        assert!(table.get(Kind::Prog, id).is_some());
        table.detach(target, t, None).unwrap();
        assert!(table.get(Kind::Prog, id).is_none());
        assert_eq!(table.query(target, t), (0, vec![]));
    }

    #[test]
    fn attach_flags_and_program_type_validation() {
        let mut table = Table::new(1);
        let p = prog(&mut table, 8, 0);
        for flags in [3, 4, 5, 7, 8, u32::MAX] {
            assert_eq!(
                table.attach((1, 1), 0, &p, flags, Some(&p)),
                Err(libc::EINVAL)
            );
        }
        assert_eq!(table.attach((1, 1), 0, &p, 6, None), Err(libc::EINVAL));
        assert_eq!(table.attach((1, 1), 0, &p, 6, Some(&p)), Err(libc::ENOENT));
        table
            .attach((1, 1), 0, &p, BPF_F_ALLOW_OVERRIDE, None)
            .unwrap();
        assert_eq!(table.query((1, 1), 0), (BPF_F_ALLOW_OVERRIDE, vec![p.id]));
        assert_eq!(table.attach((1, 1), 0, &p, 0, None), Err(libc::EPERM));
        for (pt, types) in [
            (
                BPF_PROG_TYPE_CGROUP_SKB,
                vec![BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS],
            ),
            (
                BPF_PROG_TYPE_CGROUP_SOCK,
                vec![
                    BPF_CGROUP_INET_SOCK_CREATE,
                    BPF_CGROUP_INET4_POST_BIND,
                    BPF_CGROUP_INET6_POST_BIND,
                    BPF_CGROUP_INET_SOCK_RELEASE,
                ],
            ),
            (
                BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                vec![
                    BPF_CGROUP_INET4_BIND,
                    BPF_CGROUP_INET6_BIND,
                    BPF_CGROUP_INET4_CONNECT,
                    BPF_CGROUP_INET6_CONNECT,
                    BPF_CGROUP_UDP4_SENDMSG,
                    BPF_CGROUP_UDP6_SENDMSG,
                    BPF_CGROUP_UDP4_RECVMSG,
                    BPF_CGROUP_UDP6_RECVMSG,
                    BPF_CGROUP_INET4_GETPEERNAME,
                    BPF_CGROUP_INET6_GETPEERNAME,
                    BPF_CGROUP_INET4_GETSOCKNAME,
                    BPF_CGROUP_INET6_GETSOCKNAME,
                ],
            ),
            (BPF_PROG_TYPE_SOCK_OPS, vec![BPF_CGROUP_SOCK_OPS]),
            (BPF_PROG_TYPE_CGROUP_DEVICE, vec![BPF_CGROUP_DEVICE]),
            (BPF_PROG_TYPE_CGROUP_SYSCTL, vec![BPF_CGROUP_SYSCTL]),
            (
                BPF_PROG_TYPE_CGROUP_SOCKOPT,
                vec![BPF_CGROUP_GETSOCKOPT, BPF_CGROUP_SETSOCKOPT],
            ),
        ] {
            for t in types {
                let p = prog(&mut table, pt, t);
                table.attach((2, 2), t, &p, 0, None).unwrap();
                assert_eq!(
                    table.attach((2, 2), u32::MAX, &p, 0, None),
                    Err(libc::EINVAL)
                );
                if matches!(
                    pt,
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR | BPF_PROG_TYPE_CGROUP_SOCKOPT
                ) {
                    let p = prog(&mut table, pt, u32::MAX);
                    assert_eq!(table.attach((2, 2), t, &p, 0, None), Err(libc::EINVAL));
                }
            }
        }
        let p = prog(&mut table, BPF_PROG_TYPE_SOCKET_FILTER, 0);
        assert_eq!(table.attach((3, 3), 0, &p, 0, None), Err(libc::EINVAL));
    }
}
