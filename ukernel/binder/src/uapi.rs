//! The Binder user API: numbers and layouts from
//! `include/uapi/linux/android/binder.h` and `binderfs.h`, which the Linux syscall
//! note lets user space use. Everything here is the wire, nothing here is behaviour.

const fn ioc(dir: u32, kind: u8, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((kind as u32) << 8) | nr
}
const NONE: u32 = 0;
const WRITE: u32 = 1;
const READ: u32 = 2;

pub const CURRENT_PROTOCOL_VERSION: i32 = 8;

pub const SIZE_BWR: usize = 48;
pub const SIZE_TXN: usize = 64;
pub const SIZE_TXN_SG: usize = 72;
pub const SIZE_FLAT: usize = 24;
pub const SIZE_BUFFER_OBJECT: usize = 40;
pub const SIZE_FD_ARRAY: usize = 32;
pub const SIZE_BINDERFS_DEVICE: usize = 264;
/// `struct binder_freeze_info`: pid, enable, timeout_ms.
pub const SIZE_FREEZE_INFO: usize = 12;
/// `struct binder_frozen_status_info`: pid, sync_recv, async_recv.
pub const SIZE_FROZEN_STATUS: usize = 12;

pub const BINDER_WRITE_READ: u32 = ioc(READ | WRITE, b'b', 1, SIZE_BWR as u32);
pub const BINDER_SET_MAX_THREADS: u32 = ioc(WRITE, b'b', 5, 4);
pub const BINDER_SET_CONTEXT_MGR: u32 = ioc(WRITE, b'b', 7, 4);
pub const BINDER_THREAD_EXIT: u32 = ioc(WRITE, b'b', 8, 4);
pub const BINDER_VERSION: u32 = ioc(READ | WRITE, b'b', 9, 4);
pub const BINDER_GET_NODE_DEBUG_INFO: u32 = ioc(READ | WRITE, b'b', 11, 24);
pub const BINDER_GET_NODE_INFO_FOR_REF: u32 = ioc(READ | WRITE, b'b', 12, 24);
pub const BINDER_SET_CONTEXT_MGR_EXT: u32 = ioc(WRITE, b'b', 13, SIZE_FLAT as u32);
pub const BINDER_FREEZE: u32 = ioc(WRITE, b'b', 14, SIZE_FREEZE_INFO as u32);
pub const BINDER_GET_FROZEN_INFO: u32 = ioc(READ | WRITE, b'b', 15, SIZE_FROZEN_STATUS as u32);
pub const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u32 = ioc(WRITE, b'b', 16, 4);
pub const BINDER_GET_EXTENDED_ERROR: u32 = ioc(READ | WRITE, b'b', 17, 12);
pub const BINDER_CTL_ADD: u32 = ioc(READ | WRITE, b'b', 1, SIZE_BINDERFS_DEVICE as u32);

pub const TF_ONE_WAY: u32 = 0x01;
pub const TF_ACCEPT_FDS: u32 = 0x10;
pub const TF_CLEAR_BUF: u32 = 0x20;

pub const FLAT_BINDER_FLAG_TXN_SECURITY_CTX: u32 = 0x1000;
pub const FLAT_BINDER_FLAG_ACCEPTS_FDS: u32 = 0x100;
pub const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 1;

const fn pack(a: u8, b: u8, c: u8, d: u8) -> u32 {
    ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | d as u32
}
const LARGE: u8 = 0x85;
pub const BINDER_TYPE_BINDER: u32 = pack(b's', b'b', b'*', LARGE);
pub const BINDER_TYPE_WEAK_BINDER: u32 = pack(b'w', b'b', b'*', LARGE);
pub const BINDER_TYPE_HANDLE: u32 = pack(b's', b'h', b'*', LARGE);
pub const BINDER_TYPE_WEAK_HANDLE: u32 = pack(b'w', b'h', b'*', LARGE);
pub const BINDER_TYPE_FD: u32 = pack(b'f', b'd', b'*', LARGE);
pub const BINDER_TYPE_PTR: u32 = pack(b'p', b't', b'*', LARGE);
pub const BINDER_TYPE_FDA: u32 = pack(b'f', b'd', b'a', LARGE);

const SZ_PTR_COOKIE: u32 = 16;
pub const BR_OK: u32 = ioc(NONE, b'r', 1, 0);
pub const BR_TRANSACTION_SEC_CTX: u32 = ioc(READ, b'r', 2, 72);
pub const BR_TRANSACTION: u32 = ioc(READ, b'r', 2, SIZE_TXN as u32);
pub const BR_REPLY: u32 = ioc(READ, b'r', 3, SIZE_TXN as u32);
pub const BR_DEAD_REPLY: u32 = ioc(NONE, b'r', 5, 0);
pub const BR_TRANSACTION_COMPLETE: u32 = ioc(NONE, b'r', 6, 0);
pub const BR_INCREFS: u32 = ioc(READ, b'r', 7, SZ_PTR_COOKIE);
pub const BR_ACQUIRE: u32 = ioc(READ, b'r', 8, SZ_PTR_COOKIE);
pub const BR_RELEASE: u32 = ioc(READ, b'r', 9, SZ_PTR_COOKIE);
pub const BR_DECREFS: u32 = ioc(READ, b'r', 10, SZ_PTR_COOKIE);
pub const BR_NOOP: u32 = ioc(NONE, b'r', 12, 0);
pub const BR_SPAWN_LOOPER: u32 = ioc(NONE, b'r', 13, 0);
pub const BR_DEAD_BINDER: u32 = ioc(READ, b'r', 15, 8);
pub const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = ioc(READ, b'r', 16, 8);
pub const BR_FAILED_REPLY: u32 = ioc(NONE, b'r', 17, 0);
pub const BR_FROZEN_REPLY: u32 = ioc(NONE, b'r', 18, 0);
pub const BR_ONEWAY_SPAM_SUSPECT: u32 = ioc(NONE, b'r', 19, 0);

pub const BC_TRANSACTION: u32 = ioc(WRITE, b'c', 0, SIZE_TXN as u32);
pub const BC_REPLY: u32 = ioc(WRITE, b'c', 1, SIZE_TXN as u32);
pub const BC_FREE_BUFFER: u32 = ioc(WRITE, b'c', 3, 8);
pub const BC_INCREFS: u32 = ioc(WRITE, b'c', 4, 4);
pub const BC_ACQUIRE: u32 = ioc(WRITE, b'c', 5, 4);
pub const BC_RELEASE: u32 = ioc(WRITE, b'c', 6, 4);
pub const BC_DECREFS: u32 = ioc(WRITE, b'c', 7, 4);
pub const BC_INCREFS_DONE: u32 = ioc(WRITE, b'c', 8, SZ_PTR_COOKIE);
pub const BC_ACQUIRE_DONE: u32 = ioc(WRITE, b'c', 9, SZ_PTR_COOKIE);
pub const BC_REGISTER_LOOPER: u32 = ioc(NONE, b'c', 11, 0);
pub const BC_ENTER_LOOPER: u32 = ioc(NONE, b'c', 12, 0);
pub const BC_EXIT_LOOPER: u32 = ioc(NONE, b'c', 13, 0);
pub const BC_REQUEST_DEATH_NOTIFICATION: u32 = ioc(WRITE, b'c', 14, 12);
pub const BC_CLEAR_DEATH_NOTIFICATION: u32 = ioc(WRITE, b'c', 15, 12);
pub const BC_DEAD_BINDER_DONE: u32 = ioc(WRITE, b'c', 16, 8);
pub const BC_TRANSACTION_SG: u32 = ioc(WRITE, b'c', 17, SIZE_TXN_SG as u32);
pub const BC_REPLY_SG: u32 = ioc(WRITE, b'c', 18, SIZE_TXN_SG as u32);

/// `struct binder_transaction_data`, as the guest lays it out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxnData {
    /// `target`: a handle going in, a node's ptr coming out.
    pub target: u64,
    pub cookie: u64,
    pub code: u32,
    pub flags: u32,
    pub sender_pid: i32,
    pub sender_euid: u32,
    pub data_size: u64,
    pub offsets_size: u64,
    pub buffer: u64,
    pub offsets: u64,
}

pub fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

pub fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

impl TxnData {
    pub fn decode(b: &[u8]) -> TxnData {
        TxnData {
            target: u64_at(b, 0),
            cookie: u64_at(b, 8),
            code: u32_at(b, 16),
            flags: u32_at(b, 20),
            sender_pid: u32_at(b, 24) as i32,
            sender_euid: u32_at(b, 28),
            data_size: u64_at(b, 32),
            offsets_size: u64_at(b, 40),
            buffer: u64_at(b, 48),
            offsets: u64_at(b, 56),
        }
    }

    pub fn encode(&self) -> [u8; SIZE_TXN] {
        let mut b = [0u8; SIZE_TXN];
        b[0..8].copy_from_slice(&self.target.to_le_bytes());
        b[8..16].copy_from_slice(&self.cookie.to_le_bytes());
        b[16..20].copy_from_slice(&self.code.to_le_bytes());
        b[20..24].copy_from_slice(&self.flags.to_le_bytes());
        b[24..28].copy_from_slice(&self.sender_pid.to_le_bytes());
        b[28..32].copy_from_slice(&self.sender_euid.to_le_bytes());
        b[32..40].copy_from_slice(&self.data_size.to_le_bytes());
        b[40..48].copy_from_slice(&self.offsets_size.to_le_bytes());
        b[48..56].copy_from_slice(&self.buffer.to_le_bytes());
        b[56..64].copy_from_slice(&self.offsets.to_le_bytes());
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_match_the_header() {
        assert_eq!(BINDER_WRITE_READ, 0xc030_6201);
        assert_eq!(BINDER_VERSION, 0xc004_6209);
        assert_eq!(BINDER_SET_MAX_THREADS, 0x4004_6205);
        assert_eq!(BINDER_SET_CONTEXT_MGR_EXT, 0x4018_620d);
        assert_eq!(BINDER_ENABLE_ONEWAY_SPAM_DETECTION, 0x4004_6210);
        assert_eq!(BINDER_GET_EXTENDED_ERROR, 0xc00c_6211);
        assert_eq!(BINDER_CTL_ADD, 0xc108_6201);
        assert_eq!(BC_TRANSACTION, 0x4040_6300);
        assert_eq!(BR_TRANSACTION, 0x8040_7202);
        assert_eq!(BR_TRANSACTION_SEC_CTX, 0x8048_7202);
        assert_eq!(BR_NOOP, 0x0000_720c);
        assert_eq!(BC_REQUEST_DEATH_NOTIFICATION, 0x400c_630e);
        assert_eq!(BINDER_TYPE_BINDER, 0x7362_2a85);
        assert_eq!(BINDER_TYPE_HANDLE, 0x7368_2a85);
        assert_eq!(BINDER_TYPE_FD, 0x6664_2a85);
        assert_eq!(BINDER_TYPE_PTR, 0x7074_2a85);
        assert_eq!(BINDER_TYPE_FDA, 0x6664_6185);
    }

    #[test]
    fn transaction_data_round_trips() {
        let txn = TxnData {
            target: 1,
            cookie: 2,
            code: 3,
            flags: 4,
            sender_pid: -5,
            sender_euid: 6,
            data_size: 7,
            offsets_size: 8,
            buffer: 9,
            offsets: 10,
        };
        assert_eq!(TxnData::decode(&txn.encode()), txn);
    }
}
