//! The service against a fake client over real sockets: everything the shim does
//! on the wire, plus what a correct shim never does (stale generations).

use crate::instance::{run, Instance};
use crate::net::{pair, send_with_fd, Sock};
use appos_proto::*;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const EFAULT: i64 = libc::EFAULT as i64;

struct Service {
    client: Sock,
    runner: JoinHandle<()>,
}

fn start(test_ops: bool) -> Service {
    let (client, server) = pair();
    let inst = Arc::new(Instance::new(test_ops).unwrap());
    let runner = thread::spawn(move || run(&inst, server).unwrap());
    Service { client, runner }
}

struct Process {
    control: Sock,
    instance_gen: u32,
    proc_gen: u32,
}

fn register(service: &Service, parent: u32, flags: u32) -> Process {
    let (control, peer) = pair();
    let mut msg = Msg::new(KIND_REG_PROCESS);
    msg.flags = flags;
    msg.args[0] = 1234;
    msg.args[1] = parent as i64;
    send_with_fd(&service.client, &msg, peer.raw());
    drop(peer);
    let mut buf = [0u8; MSG_SIZE];
    assert_eq!(control.recv(&mut buf).unwrap(), MSG_SIZE);
    let ack = Msg::decode(&buf).unwrap();
    assert_eq!(ack.kind, KIND_ACK_PROCESS);
    assert_ne!(ack.instance_gen, 0);
    assert_ne!(ack.proc_gen, 0);
    Process { control, instance_gen: ack.instance_gen, proc_gen: ack.proc_gen }
}

struct Thread<'a> {
    process: &'a Process,
    tid: u32,
    chan: Sock,
    seq: u64,
}

impl Process {
    fn thread(&self, tid: u32) -> Thread<'_> {
        let (chan, peer) = pair();
        let mut msg = Msg::new(KIND_REG_THREAD);
        msg.instance_gen = self.instance_gen;
        msg.proc_gen = self.proc_gen;
        msg.guest_tid = tid;
        msg.args[0] = tid as i64;
        send_with_fd(&self.control, &msg, peer.raw());
        Thread { process: self, tid, chan, seq: 0 }
    }
}

impl Thread<'_> {
    fn header(&self, kind: u16, seq: u64) -> Msg {
        let mut msg = Msg::new(kind);
        msg.instance_gen = self.process.instance_gen;
        msg.proc_gen = self.process.proc_gen;
        msg.guest_tid = self.tid;
        msg.seq = seq;
        msg
    }

    fn send_call(&mut self, nr: i64, args: [i64; 6]) -> u64 {
        self.seq += 1;
        let mut msg = self.header(KIND_SYSCALL, self.seq);
        msg.nr = nr;
        msg.args = args;
        self.chan.send(&msg).unwrap();
        self.seq
    }

    fn recv(&self) -> Msg {
        let mut buf = [0u8; MSG_SIZE];
        let n = self.chan.recv(&mut buf).unwrap();
        assert_ne!(n, 0, "channel closed");
        Msg::decode(&buf[..n]).unwrap()
    }

    fn result(&self, seq: u64) -> i64 {
        let msg = self.recv();
        assert_eq!(msg.kind, KIND_RESULT);
        assert_eq!(msg.seq, seq);
        msg.args[0]
    }

    fn test(&mut self, op: i64, a: i64, b: i64, c: i64) -> i64 {
        let seq = self.send_call(NR_TEST, [op, a, b, c, 0, 0]);
        self.result(seq)
    }
}

/// Polled, since channels and processes end on their own threads.
fn eventually(mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < deadline, "condition not reached");
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn run_ends_when_every_client_is_gone() {
    let service = start(true);
    let process = register(&service, 0, 0);
    drop(process);
    drop(service.client);
    service.runner.join().unwrap();
}

#[test]
fn generations_grow_and_the_instance_keeps_one() {
    let service = start(true);
    let first = register(&service, 0, 0);
    let second = register(&service, first.proc_gen, 0);
    assert!(second.proc_gen > first.proc_gen);
    assert_eq!(second.instance_gen, first.instance_gen);
}

#[test]
fn forwarded_call_returns_its_value_and_arguments_arrive_in_order() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    assert_eq!(thread.test(TEST_ECHO, i64::MIN, 0, 0), i64::MIN);
    assert_eq!(thread.test(TEST_ERRNO, 13, 0, 0), -13);
    let seq = thread.send_call(NR_TEST, [TEST_SUM, 1, 2, 4, 8, 16]);
    assert_eq!(thread.result(seq), NR_TEST + 31);
    assert_eq!(thread.test(TEST_WHOAMI, 0, 0, 0), ((process.proc_gen as i64) << 32) | 7);
}

#[test]
fn unknown_syscall_is_enosys_and_test_ops_need_the_flag() {
    let service = start(false);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_ECHO, 5, 0, 0, 0, 0]);
    assert_eq!(thread.result(seq), -(libc::ENOSYS as i64));
    let seq = thread.send_call(51, [0; 6]);
    assert_eq!(thread.result(seq), -(libc::ENOSYS as i64));
}

#[test]
fn request_from_an_old_generation_is_refused_with_the_bound_one() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    assert_eq!(thread.test(TEST_ECHO, 1, 0, 0), 1);
    for tamper in 0..3 {
        let mut msg = thread.header(KIND_SYSCALL, 99);
        msg.nr = NR_TEST;
        msg.args[0] = TEST_ECHO;
        match tamper {
            0 => msg.proc_gen ^= 1,
            1 => msg.instance_gen ^= 1,
            _ => msg.guest_tid ^= 1,
        }
        thread.chan.send(&msg).unwrap();
        let reply = thread.recv();
        assert_eq!(reply.kind, KIND_RESULT);
        assert_eq!(reply.args[0], -(libc::ESTALE as i64));
        assert_eq!(reply.proc_gen, process.proc_gen);
        assert_eq!(reply.instance_gen, process.instance_gen);
    }
    assert_eq!(thread.test(TEST_ECHO, 2, 0, 0), 2);
}

#[test]
fn registration_for_another_process_is_ignored() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let (chan, peer) = pair();
    let mut msg = Msg::new(KIND_REG_THREAD);
    msg.instance_gen = process.instance_gen;
    msg.proc_gen = process.proc_gen + 1;
    send_with_fd(&process.control, &msg, peer.raw());
    drop(peer);
    let mut buf = [0u8; MSG_SIZE];
    assert_eq!(chan.recv(&mut buf).unwrap(), 0);
}

#[test]
fn guest_memory_is_read_in_chunks_and_errors_come_back() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let len = MEM_CHUNK + 10;
    let seq = thread.send_call(NR_TEST, [TEST_PEEK, 0x1000, len as i64, 0, 0, 0]);
    let mut left = len;
    let mut at = 0x1000;
    while left > 0 {
        let ask = thread.recv();
        assert_eq!(ask.kind, KIND_MEM_READ);
        assert_eq!(ask.args[0], at);
        let n = (ask.args[1] as usize).min(left);
        assert!(n <= MEM_CHUNK);
        let mut data = thread.header(KIND_MEM_DATA, seq).encode().to_vec();
        data.resize(MSG_SIZE + n, 0xab);
        thread.chan.send_bytes(&data).unwrap();
        at += n as i64;
        left -= n;
    }
    let expected = (0..len).fold(0xcbf2_9ce4_8422_2325u64, |h, _| (h ^ 0xab).wrapping_mul(0x100_0000_01b3));
    assert_eq!(thread.result(seq), expected as i64);

    let seq = thread.send_call(NR_TEST, [TEST_PEEK, 8, 4, 0, 0, 0]);
    assert_eq!(thread.recv().kind, KIND_MEM_READ);
    let mut refused = thread.header(KIND_MEM_DATA, seq);
    refused.args[0] = -EFAULT;
    thread.chan.send(&refused).unwrap();
    assert_eq!(thread.result(seq), -EFAULT);
}

#[test]
fn guest_memory_is_written_as_a_header_then_raw_bytes() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_POKE, 0x2000, 3, 0x10, 0, 0]);
    let ask = thread.recv();
    assert_eq!(ask.kind, KIND_MEM_WRITE);
    assert_eq!((ask.args[0], ask.args[1]), (0x2000, 3));
    let mut buf = [0u8; 16];
    assert_eq!(thread.chan.recv(&mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], &[0x10, 0x11, 0x12]);
    thread.chan.send(&thread.header(KIND_MEM_STATUS, seq)).unwrap();
    assert_eq!(thread.result(seq), 0);
}

#[test]
fn short_read_stops_at_the_first_bad_page() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    // 100 bytes left in the page at 0xf9c, and the next page is bad.
    let seq = thread.send_call(NR_TEST, [TEST_PEEK_SHORT, 0xf9c, 300, 0, 0, 0]);
    let answer = |thread: &Thread, ok: bool| {
        let ask = thread.recv();
        assert_eq!(ask.kind, KIND_MEM_READ);
        let mut msg = thread.header(KIND_MEM_DATA, seq).encode().to_vec();
        if ok {
            msg.resize(MSG_SIZE + ask.args[1] as usize, 0);
        } else {
            let mut refused = thread.header(KIND_MEM_DATA, seq);
            refused.args[0] = -EFAULT;
            msg = refused.encode().to_vec();
        }
        thread.chan.send_bytes(&msg).unwrap();
        (ask.args[0], ask.args[1])
    };
    assert_eq!(answer(&thread, false), (0xf9c, 300));
    assert_eq!(answer(&thread, true), (0xf9c, 100));
    assert_eq!(answer(&thread, false), (0x1000, 200));
    assert_eq!(thread.result(seq), 100);
}

#[test]
fn cancel_ends_a_blocked_call_with_the_code_it_chose() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let code = -ERESTARTSYS;
    let seq = thread.send_call(NR_TEST, [TEST_BLOCK, 60_000, code, 0, 0, 0]);
    let started = Instant::now();
    thread.chan.send(&thread.header(KIND_CANCEL, seq)).unwrap();
    assert_eq!(thread.result(seq), code);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(thread.test(TEST_STATS, STAT_CANCELS, 0, 0), 1);
}

#[test]
fn a_late_cancel_touches_nothing() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_ECHO, 1, 0, 0, 0, 0]);
    assert_eq!(thread.result(seq), 1);
    thread.chan.send(&thread.header(KIND_CANCEL, seq)).unwrap();
    assert_eq!(thread.test(TEST_BLOCK, 10, -EFAULT, 0), 0);
    assert_eq!(thread.test(TEST_STATS, STAT_CANCELS, 0, 0), 0);
}

#[test]
fn a_blocked_call_does_not_hold_up_another_thread_of_its_process() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut blocked = process.thread(7);
    let mut other = process.thread(8);
    let seq = blocked.send_call(NR_TEST, [TEST_BLOCK, 60_000, -4, 0, 0, 0]);
    for i in 0..100 {
        assert_eq!(other.test(TEST_ECHO, i, 0, 0), i);
    }
    blocked.chan.send(&blocked.header(KIND_CANCEL, seq)).unwrap();
    assert_eq!(blocked.result(seq), -4);
}

#[test]
fn a_thread_that_dies_mid_call_frees_its_channel() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut watcher = process.thread(7);
    let mut blocked = process.thread(8);
    blocked.send_call(NR_TEST, [TEST_BLOCK, 60_000, 0, 0, 0, 0]);
    eventually(|| watcher.test(TEST_STATS, STAT_CHANNELS, 0, 0) == 2);
    drop(blocked);
    eventually(|| watcher.test(TEST_STATS, STAT_CHANNELS, 0, 0) == 1);
    assert_eq!(watcher.test(TEST_STATS, STAT_CHANNELS_EVER, 0, 0), 2);
}

#[test]
fn a_closed_control_socket_removes_the_process() {
    let service = start(true);
    let watcher = register(&service, 0, 0);
    let mut thread = watcher.thread(7);
    let other = register(&service, watcher.proc_gen, REG_VFORK);
    let mut child = other.thread(9);
    assert_eq!(child.test(TEST_STATS, STAT_PARENT, 0, 0), watcher.proc_gen as i64);
    assert_eq!(child.test(TEST_STATS, STAT_VFORK, 0, 0), 1);
    assert_eq!(thread.test(TEST_STATS, STAT_VFORK, 0, 0), 0);
    assert_eq!(thread.test(TEST_STATS, STAT_PROCESSES, 0, 0), 2);
    drop(child);
    drop(other);
    eventually(|| thread.test(TEST_STATS, STAT_PROCESSES, 0, 0) == 1);
}

#[test]
fn stale_op_sends_one_bad_reply_per_checked_field() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_STALE, 42, 0, 0, 0, 0]);
    let mut bad = 0;
    loop {
        let msg = thread.recv();
        let good = msg.proc_gen == process.proc_gen
            && msg.instance_gen == process.instance_gen
            && msg.guest_tid == thread.tid
            && msg.seq == seq;
        if good {
            assert_eq!(msg.args[0], 42);
            break;
        }
        bad += 1;
    }
    assert_eq!(bad, 4);
}

fn stream_pair() -> (Sock, Sock) {
    let mut fds = [0; 2];
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) }, 0);
    unsafe { (Sock::from(OwnedFd::from_raw_fd(fds[0])), Sock::from(OwnedFd::from_raw_fd(fds[1]))) }
}

impl Thread<'_> {
    /// Open the first test node under `key`: which index that is depends on its hash.
    fn vopen(&mut self, key: u64) -> Sock {
        let (guest, service) = stream_pair();
        for node in 0..SHM_NODE_CAP as i64 {
            self.seq += 1;
            let mut msg = self.header(KIND_SYSCALL, self.seq);
            msg.nr = NR_VFD_OPEN;
            msg.args = [node, libc::O_RDWR as i64, 7, key as i64, 0, 0];
            send_with_fd(&self.chan, &msg, service.raw());
            match self.result(self.seq) {
                0 => return guest,
                errno => assert_eq!(errno, -(libc::ENOENT as i64)),
            }
        }
        panic!("no test node");
    }

    fn vcount(&mut self, which: i64) -> i64 {
        self.test(TEST_VSTAT, 0, which, 0)
    }
}

#[test]
fn last_close_is_seen_once() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(1);
    let guest = thread.vopen(1000);
    assert_eq!(thread.vcount(VSTAT_OBJECTS), 1);
    drop(guest);
    eventually(|| thread.vcount(VSTAT_OBJECTS) == 0);
    assert_eq!(thread.vcount(VSTAT_CLOSES_ALL), 1);
}

/// The inode came back before the EOF of its last owner was read. The new open takes
/// the key, the old object ends there, and its late EOF must change nothing.
#[test]
fn reused_key_races_the_eof_it_replaces() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(1);
    let first = thread.vopen(1000);
    let second = thread.vopen(1000);
    assert_eq!(thread.vcount(VSTAT_OBJECTS), 1);
    assert_eq!(thread.vcount(VSTAT_CLOSES_ALL), 1);
    drop(first);
    thread::sleep(Duration::from_millis(20));
    assert_eq!(thread.vcount(VSTAT_OBJECTS), 1);
    assert_eq!(thread.vcount(VSTAT_CLOSES_ALL), 1);
    drop(second);
    eventually(|| thread.vcount(VSTAT_OBJECTS) == 0);
    assert_eq!(thread.vcount(VSTAT_CLOSES_ALL), 2);
}

fn register_host(service: &Service, host: i64, parent: u32, replaces: u32) -> (Process, u32) {
    let (control, peer) = pair();
    let mut msg = Msg::new(KIND_REG_PROCESS);
    msg.args[0] = host;
    msg.args[1] = parent as i64;
    msg.args[4] = replaces as i64;
    send_with_fd(&service.client, &msg, peer.raw());
    drop(peer);
    let mut buf = [0u8; MSG_SIZE];
    assert_eq!(control.recv(&mut buf).unwrap(), MSG_SIZE);
    let ack = Msg::decode(&buf).unwrap();
    (Process { control, instance_gen: ack.instance_gen, proc_gen: ack.proc_gen }, ack.flags)
}

const ROOT_SETUID: i64 = (libc::S_ISUID | 0o755) as i64;

/// Exec under a file that is set-uid to `uid`, and let the old image go.
fn exec_as(process: Process, tid: u32, uid: i64) {
    {
        let mut thread = process.thread(tid);
        let seq = thread.send_call(NR_ID_EXEC, [0, ROOT_SETUID, uid, 0, 0, 0]);
        assert_eq!(thread.result(seq), 0);
    }
    drop(process);
}

fn euid_of(process: &Process, tid: u32, host: i64) -> i64 {
    let mut thread = process.thread(tid);
    let seq = thread.send_call(NR_ID_QUERY, [host, 0, 0, 0, 0, 0]);
    let reply = thread.recv();
    assert_eq!((reply.seq, reply.args[0]), (seq, 0));
    reply.args[1] >> 32
}

#[test]
fn a_set_id_file_changes_the_image_it_starts() {
    let service = start(false);
    let (init, _) = register_host(&service, 7000, 0, 0);
    let (child, _) = register_host(&service, 7001, init.proc_gen, 0);
    let gen = child.proc_gen;
    exec_as(child, 7001, 3000);
    let (next, flags) = register_host(&service, 7001, 0, gen);
    assert_ne!(flags & ACK_KNOWN, 0);
    assert_ne!(next.proc_gen, gen);
    assert_eq!(euid_of(&next, 7001, 7001), 3000);
}

/// The host reuses pids, so an old record can wait under the same one.
#[test]
fn an_exec_takes_the_record_of_the_image_it_replaces() {
    let service = start(true);
    let (init, _) = register_host(&service, 7000, 0, 0);
    let mut thread = init.thread(7000);
    let mut settled = || eventually(|| thread.test(TEST_STATS, STAT_PROCESSES, 0, 0) == 1);
    let (old, _) = register_host(&service, 7002, init.proc_gen, 0);
    let old_gen = old.proc_gen;
    exec_as(old, 7002, 1111);
    settled();
    let (reused, _) = register_host(&service, 7002, init.proc_gen, 0);
    let reused_gen = reused.proc_gen;
    exec_as(reused, 7002, 2222);
    settled();
    let (next, flags) = register_host(&service, 7002, 0, reused_gen);
    assert_ne!(flags & ACK_KNOWN, 0);
    assert_eq!(euid_of(&next, 7002, 7002), 2222);
    drop(next);
    let (first, flags) = register_host(&service, 7002, 0, old_gen);
    assert_ne!(flags & ACK_KNOWN, 0);
    assert_eq!(euid_of(&first, 7002, 7002), 1111);
}

// M3-16 helpers keep payload-bearing requests and raw write datagrams explicit.
impl Thread<'_> {
    fn send_preloaded_call(&mut self, args: [i64; 6], payload: &[u8]) -> u64 {
        self.seq += 1;
        let mut msg = self.header(KIND_SYSCALL, self.seq);
        msg.nr = NR_TEST;
        msg.args = args;
        msg.flags = CALL_PRELOAD;
        let mut bytes = msg.encode().to_vec();
        bytes.extend_from_slice(payload);
        self.chan.send_bytes(&bytes).unwrap();
        self.seq
    }

    fn expect_memory(&self, seq: u64, kind: u16, args: [i64; 6]) {
        let msg = self.recv();
        assert_eq!(msg, Msg { args, ..self.header(kind, seq) });
    }

    fn answer_data(&self, seq: u64, bytes: &[u8]) {
        let mut data = self.header(KIND_MEM_DATA, seq).encode().to_vec();
        data.extend_from_slice(bytes);
        self.chan.send_bytes(&data).unwrap();
    }

    fn answer_memory_error(&self, seq: u64, kind: u16, errno: i64) {
        let mut msg = self.header(kind, seq);
        msg.args[0] = errno;
        self.chan.send(&msg).unwrap();
    }

    fn expect_raw(&self, expected: &[u8]) {
        let mut bytes = vec![0; expected.len() + 1];
        let n = self.chan.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], expected);
    }

    fn expect_idle(&self) {
        assert_eq!(self.chan.try_recv(&mut [0; MSG_SIZE]).unwrap(), None);
    }
}

fn vec_fnv(bytes: &[u8]) -> i64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)
    }) as i64
}

#[test]
fn peekv_reads_both_ranges_in_one_datagram() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_PEEKV, 0x1000, 3, 0x2000, 4, 0]);
    thread.expect_memory(seq, KIND_MEM_READV, [0x1000, 3, 0x2000, 4, 0, 0]);
    let bytes = [0x10, 0x20, 0x30, 0xab, 0xcd, 0xef, 0x42];
    thread.answer_data(seq, &bytes);
    assert_eq!(thread.result(seq), vec_fnv(&bytes));
    thread.expect_idle();
}

#[test]
fn peekv_retries_a_vector_fault_in_range_order() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_PEEKV, 0x1000, 3, 0x2000, 4, 0]);
    thread.expect_memory(seq, KIND_MEM_READV, [0x1000, 3, 0x2000, 4, 0, 0]);
    thread.answer_memory_error(seq, KIND_MEM_DATA, -EFAULT);
    thread.expect_memory(seq, KIND_MEM_READ, [0x1000, 3, 0, 0, 0, 0]);
    thread.answer_data(seq, &[1, 2, 3]);
    thread.expect_memory(seq, KIND_MEM_READ, [0x2000, 4, 0, 0, 0, 0]);
    thread.answer_memory_error(seq, KIND_MEM_DATA, -EFAULT);
    assert_eq!(thread.result(seq), -EFAULT);
    thread.expect_idle();
}

#[test]
fn pokev_writes_one_concatenated_raw_datagram() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_POKEV, 0x1000, 3, 0x2000, 4, 0xfe]);
    thread.expect_memory(seq, KIND_MEM_WRITEV, [0x1000, 3, 0x2000, 4, 0, 0]);
    thread.expect_raw(&[0xfe, 0xff, 0, 0xfe, 0xff, 0, 1]);
    thread.answer_memory_error(seq, KIND_MEM_STATUS, 0);
    assert_eq!(thread.result(seq), 0);
    thread.expect_idle();
}

#[test]
fn pokev_retries_a_vector_fault_and_reports_the_original_index() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let seq = thread.send_call(NR_TEST, [TEST_POKEV, 0x1000, 3, 0x2000, 4, 0xfe]);
    thread.expect_memory(seq, KIND_MEM_WRITEV, [0x1000, 3, 0x2000, 4, 0, 0]);
    thread.expect_raw(&[0xfe, 0xff, 0, 0xfe, 0xff, 0, 1]);
    thread.answer_memory_error(seq, KIND_MEM_STATUS, -EFAULT);
    thread.expect_memory(seq, KIND_MEM_WRITE, [0x1000, 3, 0, 0, 0, 0]);
    thread.expect_raw(&[0xfe, 0xff, 0]);
    thread.answer_memory_error(seq, KIND_MEM_STATUS, 0);
    thread.expect_memory(seq, KIND_MEM_WRITE, [0x2000, 4, 0, 0, 0, 0]);
    thread.expect_raw(&[0xfe, 0xff, 0, 1]);
    thread.answer_memory_error(seq, KIND_MEM_STATUS, -EFAULT);
    assert_eq!(thread.result(seq), -2014);
    thread.expect_idle();
}

#[test]
fn peekv_skips_empty_ranges_and_uses_a_single_read() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    for args in [[TEST_PEEKV, 0, 0, 0x2000, 3, 0], [TEST_PEEKV, 0x2000, 3, 0, 0, 0]] {
        let seq = thread.send_call(NR_TEST, args);
        thread.expect_memory(seq, KIND_MEM_READ, [0x2000, 3, 0, 0, 0, 0]);
        thread.answer_data(seq, &[4, 5, 6]);
        assert_eq!(thread.result(seq), vec_fnv(&[4, 5, 6]));
        thread.expect_idle();
    }
}

#[test]
fn preloaded_peek_reads_only_the_missing_suffix() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    let bytes: Vec<u8> = (0..64).collect();
    let payload = encode_preload(&[Preload { addr: 0x1000, bytes: bytes.clone() }]);
    let seq = thread.send_preloaded_call([TEST_PEEK, 0x1000, 64, 0, 0, 0], &payload);
    assert_eq!(thread.result(seq), vec_fnv(&bytes));
    thread.expect_idle();

    let seq = thread.send_preloaded_call([TEST_PEEK, 0x1020, 64, 0, 0, 0], &payload);
    thread.expect_memory(seq, KIND_MEM_READ, [0x1040, 32, 0, 0, 0, 0]);
    let suffix: Vec<u8> = (0x80..0xa0).collect();
    thread.answer_data(seq, &suffix);
    let mut expected = bytes[32..].to_vec();
    expected.extend_from_slice(&suffix);
    assert_eq!(thread.result(seq), vec_fnv(&expected));
    thread.expect_idle();
}

#[test]
fn malformed_preload_closes_the_channel() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    thread.send_preloaded_call([TEST_PEEK, 0x1000, 64, 0, 0, 0], &3u64.to_le_bytes());
    assert_eq!(thread.chan.wait(None, 5000).unwrap(), crate::net::Ready::Sock);
    assert_eq!(thread.chan.recv(&mut [0; MSG_SIZE]).unwrap(), 0);
}

#[test]
fn vector_test_ops_reject_invalid_lengths_without_memory_requests() {
    let service = start(true);
    let process = register(&service, 0, 0);
    let mut thread = process.thread(7);
    for op in [TEST_PEEKV, TEST_POKEV] {
        for bad in [-1, 16 * 1024 * 1024 + 1] {
            for (len0, len1) in [(bad, 1), (1, bad)] {
                let seq = thread.send_call(NR_TEST, [op, 0x1000, len0, 0x2000, len1, 0]);
                assert_eq!(thread.result(seq), -(libc::EINVAL as i64));
                thread.expect_idle();
            }
        }
    }
}
