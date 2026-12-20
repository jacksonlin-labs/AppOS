//! Operations behind `APPOS_NR_TEST`, compiled only with `debug-switches` and reachable with
//! `--test-ops`. They exist so `loader/tests/cases/m2_16_*` can observe the
//! transport from a guest; see the list in `loader/shim/proto.h`.

use crate::channel::{Call, Wait};
use crate::testdev;
use crate::vfs;
use appos_proto::*;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::time::Duration;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const MAX_LEN: usize = 16 * 1024 * 1024;

fn fnv1a(bytes: &[u8]) -> i64 {
    bytes.iter().fold(FNV_OFFSET, |h, b| (h ^ *b as u64).wrapping_mul(FNV_PRIME)) as i64
}

fn peek(call: &Call, addr: i64, len: i64) -> i64 {
    if len < 0 || len as usize > MAX_LEN {
        return -(libc::EINVAL as i64);
    }
    let mut data = vec![0u8; len as usize];
    match call.read_mem(addr as u64, &mut data) {
        Ok(()) => fnv1a(&data),
        Err(errno) => errno,
    }
}

fn poke(call: &Call, addr: i64, len: i64, seed: i64) -> i64 {
    if len < 0 || len as usize > MAX_LEN {
        return -(libc::EINVAL as i64);
    }
    let data: Vec<u8> = (0..len).map(|i| seed.wrapping_add(i) as u8).collect();
    match call.write_mem(addr as u64, &data) {
        Ok(()) => 0,
        Err(errno) => errno,
    }
}

fn peek_short(call: &Call, addr: i64, len: i64) -> i64 {
    if len < 0 || len as usize > MAX_LEN {
        return -(libc::EINVAL as i64);
    }
    let mut data = vec![0u8; len as usize];
    call.read_mem_short(addr as u64, &mut data) as i64
}

fn peekv(call: &Call, addr0: i64, len0: i64, addr1: i64, len1: i64) -> i64 {
    if [len0, len1].iter().any(|&len| len < 0 || len as usize > MAX_LEN) {
        return -(libc::EINVAL as i64);
    }
    let mut buf0 = vec![0u8; len0 as usize];
    let mut buf1 = vec![0u8; len1 as usize];
    let mut ranges = [(addr0 as u64, buf0.as_mut_slice()), (addr1 as u64, buf1.as_mut_slice())];
    if call.read_mems(&mut ranges).is_err() {
        // A vector fault names no range; retry in order to exercise fault isolation.
        for (addr, out) in &mut ranges {
            if let Err(errno) = call.read_mem(*addr, out) {
                return errno;
            }
        }
    }
    buf0.extend_from_slice(&buf1);
    fnv1a(&buf0)
}

fn pokev(call: &Call, addr0: i64, len0: i64, addr1: i64, len1: i64, seed: i64) -> i64 {
    if [len0, len1].iter().any(|&len| len < 0 || len as usize > MAX_LEN) {
        return -(libc::EINVAL as i64);
    }
    let pattern = |k: i64, len: i64| -> Vec<u8> {
        (0..len).map(|j| seed.wrapping_add(0x100 * k).wrapping_add(j) as u8).collect()
    };
    let buf0 = pattern(0, len0);
    let buf1 = pattern(1, len1);
    match call.write_mems(&[(addr0 as u64, &buf0), (addr1 as u64, &buf1)]) {
        Ok(()) => 0,
        Err((i, errno)) => -(1000 * (i as i64 + 1) + (-errno)),
    }
}

fn block(call: &Call, ms: i64, on_cancel: i64) -> i64 {
    match call.wait(Some(Duration::from_millis(ms.max(0) as u64)), None) {
        Wait::Cancelled => {
            call.proc().cancels.fetch_add(1, Ordering::Relaxed);
            on_cancel
        }
        Wait::Timeout | Wait::Woken => 0,
    }
}

/// Each datagram differs from the true RESULT in one field the client must check.
fn stale(call: &Call, value: i64) -> i64 {
    let mut reply = call.header(KIND_RESULT);
    reply.args[0] = -(libc::EIO as i64);
    let good = reply;
    reply.proc_gen = good.proc_gen.wrapping_sub(1);
    let _ = call.send_raw(&reply);
    reply = good;
    reply.instance_gen = good.instance_gen ^ 1;
    let _ = call.send_raw(&reply);
    reply = good;
    reply.seq = good.seq.wrapping_sub(1);
    let _ = call.send_raw(&reply);
    reply = good;
    reply.guest_tid = good.guest_tid ^ 1;
    let _ = call.send_raw(&reply);
    value
}

fn stats(call: &Call, which: i64) -> i64 {
    let proc = call.proc();
    match which {
        STAT_CANCELS => proc.cancels.load(Ordering::Relaxed) as i64,
        STAT_CHANNELS => proc.channels.load(Ordering::Relaxed) as i64,
        STAT_CHANNELS_EVER => proc.channels_ever.load(Ordering::Relaxed) as i64,
        STAT_PROCESSES => call.inst().process_count() as i64,
        STAT_PARENT => proc.parent as i64,
        STAT_VFORK => proc.vfork as i64,
        _ => -(libc::EINVAL as i64),
    }
}

fn vstat(call: &Call, reference: i64, which: i64) -> i64 {
    let vfs = &call.inst().vfs;
    match which {
        VSTAT_ALIVE => vfs.alive(reference) as i64,
        VSTAT_CLOSES => vfs.closes_of(reference) as i64,
        VSTAT_OBJECTS => vfs.objects() as i64,
        VSTAT_CLOSES_ALL => vfs.closes_all() as i64,
        _ => -(libc::EINVAL as i64),
    }
}

/// Stands for any object whose backing has an inode of its own. The test re-adopts
/// one inode to show what a reused key does; the object has no socket to close.
fn vadopt(call: &Call, addr: i64, len: i64) -> i64 {
    if !(1..=4096).contains(&len) {
        return -(libc::EINVAL as i64);
    }
    let mut path = vec![0u8; len as usize];
    if let Err(errno) = call.read_mem(addr as u64, &mut path) {
        return errno;
    }
    let Ok(path) = String::from_utf8(path) else { return -(libc::EINVAL as i64) };
    let key = File::open(&path).and_then(|file| vfs::fstat_key(file.as_raw_fd()));
    let (Ok(key), Some(node)) = (key, call.inst().vfs.node_id(testdev::STREAM_PATH)) else {
        return -(libc::ENOENT as i64);
    };
    call.inst().vfs.adopt(key, node, testdev::stream_file())
}

/// APPOS_TEST_INPUT: inject up to 256 {u16 type, u16 code, i32 value} records as one batch.
fn input(call: &Call, index: i64, addr: i64, n: i64) -> i64 {
    if !(0..=256).contains(&n) {
        return -(libc::EINVAL as i64);
    }
    let mut bytes = vec![0; n as usize * 8];
    if let Err(errno) = call.read_mem(addr as u64, &mut bytes) {
        return errno;
    }
    let events: Vec<crate::evdev::Event> = bytes.chunks_exact(8).map(|b| crate::evdev::Event {
        ty: u16::from_le_bytes(b[..2].try_into().unwrap()),
        code: u16::from_le_bytes(b[2..4].try_into().unwrap()),
        value: i32::from_le_bytes(b[4..].try_into().unwrap()),
    }).collect();
    if u32::try_from(index).is_ok_and(|index| call.inst().storage.input.inject(index, &events)) {
        n
    } else {
        -(libc::ENODEV as i64)
    }
}

pub fn run(call: &Call) -> i64 {
    let a = &call.args;
    match a[0] {
        TEST_ECHO => a[1],
        TEST_SUM => a[1..6].iter().fold(call.nr, |sum, v| sum.wrapping_add(*v)),
        TEST_ERRNO => -a[1],
        TEST_WHOAMI => ((call.proc().gen as i64) << 32) | call.host_tid() as i64,
        TEST_PID => std::process::id() as i64,
        TEST_PEEK => peek(call, a[1], a[2]),
        TEST_POKE => poke(call, a[1], a[2], a[3]),
        TEST_PEEK_SHORT => peek_short(call, a[1], a[2]),
        TEST_PEEKV => peekv(call, a[1], a[2], a[3], a[4]),
        TEST_POKEV => pokev(call, a[1], a[2], a[3], a[4], a[5]),
        TEST_BLOCK => block(call, a[1], a[2]),
        TEST_STALE => stale(call, a[1]),
        TEST_STATS => stats(call, a[1]),
        TEST_VSTAT => vstat(call, a[1], a[2]),
        TEST_VWAKE => call.inst().vfs.wake(a[1], a[2].clamp(0, 4096) as usize),
        TEST_VADOPT => vadopt(call, a[1], a[2]),
        TEST_VDROP => call.inst().vfs.drop_object(a[1]) as i64,
        TEST_GFX => crate::gfxdev::test_op(call),
        TEST_INPUT => input(call, a[1], a[2], a[3]),
        TEST_EXEC_NOTE => match crate::selinuxfs::take_exec_label(call, a[1], a[2]) {
            0 => crate::identity::note_exec(call, [0, a[3], 0, 0, 0, 0]),
            errno => errno,
        },
        _ => -(libc::EINVAL as i64),
    }
}
