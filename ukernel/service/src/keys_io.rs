//! `add_key`, `keyctl` and `request_key` of a guest (M3-12): its arguments out of guest
//! memory as `security/keys/keyctl.c` takes them, the state in `crate::keys`.
//! `loader/shim/proto.h`, Keys.

use crate::channel::Call;
use appos_proto::{NR_KEY_ADD, NR_KEY_CTL, NR_KEY_REQUEST};

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

const KEYCTL_GET_KEYRING_ID: i64 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: i64 = 1;
const KEYCTL_REVOKE: i64 = 3;
const KEYCTL_SETPERM: i64 = 5;
const KEYCTL_DESCRIBE: i64 = 6;
const KEYCTL_CLEAR: i64 = 7;
const KEYCTL_LINK: i64 = 8;
const KEYCTL_UNLINK: i64 = 9;
const KEYCTL_SEARCH: i64 = 10;
const KEYCTL_READ: i64 = 11;
const KEYCTL_INVALIDATE: i64 = 21;
/// `KEY_MAX_DESC_SIZE`, and what `strndup_user` takes for a description.
const MAX_DESC: usize = 4096;
/// `key_get_type_from_user`: a type name is shorter than this.
const MAX_TYPE: usize = 32;
/// `add_key`'s payload limit.
const MAX_PAYLOAD: usize = 1024 * 1024 - 1;

pub fn syscall(call: &Call) -> i64 {
    let uid = call.inst().identity.proc_cred(call.proc().host_pid, call.host_tid()).map_or(0, |c| c.fsuid);
    let r = match call.nr {
        NR_KEY_ADD => add(call, uid),
        NR_KEY_CTL => keyctl(call, uid),
        NR_KEY_REQUEST => request(call),
        _ => Err(err(libc::ENOSYS)),
    };
    r.unwrap_or_else(|e| e)
}

fn errno(e: i32) -> i64 {
    err(e)
}

/// A NUL-terminated guest string of at most `max` bytes with its NUL: EFAULT for a bad
/// pointer, EINVAL for an empty or overlong one.
fn string(call: &Call, addr: u64, max: usize) -> Result<String, i64> {
    let mut buf = vec![0u8; max];
    let n = call.read_mem_short(addr, &mut buf);
    if n == 0 {
        return Err(err(libc::EFAULT));
    }
    let end = buf[..n].iter().position(|&b| b == 0).ok_or_else(|| err(if n < max { libc::EFAULT } else { libc::EINVAL }))?;
    if end == 0 {
        return Err(err(libc::EINVAL));
    }
    String::from_utf8(buf[..end].to_vec()).map_err(|_| err(libc::EINVAL))
}

fn kind(call: &Call, addr: u64) -> Result<String, i64> {
    string(call, addr, MAX_TYPE)
}

fn add(call: &Call, uid: u32) -> Result<i64, i64> {
    let [kind_at, desc_at, payload_at, plen, ring, ..] = call.args;
    let kind = kind(call, kind_at as u64)?;
    let desc = if desc_at == 0 { String::new() } else { string(call, desc_at as u64, MAX_DESC)? };
    let plen = plen as usize;
    if plen > MAX_PAYLOAD {
        return Err(err(libc::E2BIG));
    }
    let mut payload = vec![0u8; plen];
    if plen > 0 {
        if payload_at == 0 {
            return Err(err(libc::EFAULT));
        }
        call.read_mem(payload_at as u64, &mut payload)?;
    }
    let mut keys = call.inst().keys.lock().expect("keys");
    keys.add(&kind, &desc, &payload, ring as i32, uid).map(i64::from).map_err(errno)
}

/// `request_key`: there is no upcall to construct a key, so only one already there.
fn request(call: &Call) -> Result<i64, i64> {
    let [kind_at, desc_at, ..] = call.args;
    let kind = kind(call, kind_at as u64)?;
    let desc = string(call, desc_at as u64, MAX_DESC)?;
    let uid = call.inst().identity.proc_cred(call.proc().host_pid, call.host_tid()).map_or(0, |c| c.fsuid);
    let mut keys = call.inst().keys.lock().expect("keys");
    keys.search(crate::keys::KEY_SPEC_SESSION_KEYRING, &kind, &desc, uid).map(i64::from).map_err(errno)
}

/// What `keyctl_describe_key` and `keyctl_read_key` do with a buffer: the whole length,
/// copied only when it all fits.
fn give(call: &Call, bytes: &[u8], buf: u64, len: u64) -> Result<i64, i64> {
    if buf != 0 && len as usize >= bytes.len() {
        call.write_mem(buf, bytes)?;
    }
    Ok(bytes.len() as i64)
}

fn keyctl(call: &Call, uid: u32) -> Result<i64, i64> {
    let [option, a2, a3, a4, a5, ..] = call.args;
    let id = |v: i64| v as i32;
    let inst = call.inst();
    match option {
        KEYCTL_GET_KEYRING_ID => {
            inst.keys.lock().expect("keys").resolve(id(a2), uid, a3 != 0).map(i64::from).map_err(errno)
        }
        KEYCTL_JOIN_SESSION_KEYRING => {
            let mut keys = inst.keys.lock().expect("keys");
            keys.resolve(crate::keys::KEY_SPEC_SESSION_KEYRING, uid, true).map(i64::from).map_err(errno)
        }
        KEYCTL_REVOKE | KEYCTL_INVALIDATE => {
            let mut keys = inst.keys.lock().expect("keys");
            keys.revoke(id(a2), uid, option == KEYCTL_INVALIDATE).map(|()| 0).map_err(errno)
        }
        KEYCTL_SETPERM => inst.keys.lock().expect("keys").setperm(id(a2), a3 as u32, uid).map(|()| 0).map_err(errno),
        KEYCTL_DESCRIBE => {
            let text = inst.keys.lock().expect("keys").describe(id(a2), uid).map_err(errno)?;
            let mut bytes = text.into_bytes();
            bytes.push(0);
            give(call, &bytes, a3 as u64, a4 as u64)
        }
        KEYCTL_CLEAR => inst.keys.lock().expect("keys").clear(id(a2), uid).map(|()| 0).map_err(errno),
        KEYCTL_LINK => inst.keys.lock().expect("keys").link(id(a2), id(a3), uid).map(|()| 0).map_err(errno),
        KEYCTL_UNLINK => inst.keys.lock().expect("keys").unlink(id(a2), id(a3), uid).map(|()| 0).map_err(errno),
        KEYCTL_SEARCH => {
            let kind = kind(call, a3 as u64)?;
            let desc = string(call, a4 as u64, MAX_DESC)?;
            let mut keys = inst.keys.lock().expect("keys");
            let found = keys.search(id(a2), &kind, &desc, uid).map_err(errno)?;
            if a5 != 0 {
                keys.link(found, id(a5), uid).map_err(errno)?;
            }
            Ok(i64::from(found))
        }
        KEYCTL_READ => {
            let bytes = inst.keys.lock().expect("keys").read(id(a2), uid).map_err(errno)?;
            give(call, &bytes, a3 as u64, a4 as u64)
        }
        _ => Err(err(libc::EOPNOTSUPP)),
    }
}
