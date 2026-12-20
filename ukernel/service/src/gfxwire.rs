//! The wire to the shell App's graphics backend (M3-06), pure half: framing, records,
//! wait ids, puids, the abstract socket address. `gfx/entry/appos_gfx_wire.h` is the
//! other side's copy of every constant (a test reads it); `gfxhost.rs` does the I/O.
//!
//! Every connection to the App starts with a 16-byte header (u32 magic, u32 kind, u64
//! arg). A CONTROL connection then carries 32-byte records both ways (u32 type, u32 0,
//! u64 a, u64 b, u64 c); a PIPE connection the guest's raw `opengles` bytes; a QUERY
//! connection asks for a status JSON and Surface pixels. Little-endian throughout.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAGIC: u32 = 0x5846_4741; // "AGFX"
pub const HEADER_SIZE: usize = 16;
pub const RECORD_SIZE: usize = 32;
pub const QUERY_POINTS: usize = 32;

pub const KIND_CONTROL: u32 = 1;
pub const KIND_PIPE: u32 = 2;
pub const KIND_QUERY: u32 = 3;
pub const KIND_GESTURE: u32 = 4;
pub const GESTURE_STEPS: usize = 64;

pub const GESTURE_DOWN: u32 = 0;
pub const GESTURE_MOVE: u32 = 1;
pub const GESTURE_UP: u32 = 2;
pub const GESTURE_KEY: u32 = 3;

// service -> App
pub const REC_TRIGGER_WAIT: u32 = 1;
pub const REC_PROCESS_CREATE: u32 = 2;
pub const REC_PROCESS_CLEANUP: u32 = 3;
pub const REC_CB_CLOSE: u32 = 4;
// App -> service
pub const REC_HELLO: u32 = 16;
pub const REC_TIMELINE_INC: u32 = 17;
/// M4-01: the display the App gives the guest, right after HELLO.
pub const REC_DISPLAY: u32 = 18;
/// M4-01: one evdev event, a = N<<32 | type<<16 | code, b = value.
pub const REC_INPUT: u32 = 19;

pub const HELLO_GLES: u64 = 1;
pub const HELLO_NATIVE_SYNC: u64 = 2;

/// Bits of a puid that count within one instance; the rest is the instance token.
pub const PUID_COUNTER_BITS: u32 = 24;
/// The longest name an abstract sockaddr_un holds after its leading NUL.
pub const ABSTRACT_NAME_MAX: usize = 107;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: u32,
    pub arg: u64,
}

impl Header {
    /// magic, kind, arg.
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0; HEADER_SIZE];
        bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.kind.to_le_bytes());
        bytes[8..].copy_from_slice(&self.arg.to_le_bytes());
        bytes
    }

    /// None when the magic is wrong.
    pub fn decode(bytes: &[u8; HEADER_SIZE]) -> Option<Header> {
        if u32::from_le_bytes(bytes[..4].try_into().unwrap()) != MAGIC {
            return None;
        }
        Some(Header {
            kind: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            arg: u64::from_le_bytes(bytes[8..].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub ty: u32,
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

impl Record {
    pub fn new(ty: u32, a: u64, b: u64, c: u64) -> Record {
        Record { ty, a, b, c }
    }

    /// ty, a zero u32, a, b, c.
    pub fn encode(&self) -> [u8; RECORD_SIZE] {
        let mut bytes = [0; RECORD_SIZE];
        bytes[..4].copy_from_slice(&self.ty.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.a.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.b.to_le_bytes());
        bytes[24..].copy_from_slice(&self.c.to_le_bytes());
        bytes
    }

    /// None when the reserved u32 at byte 4 is not zero.
    pub fn decode(bytes: &[u8; RECORD_SIZE]) -> Option<Record> {
        if bytes[4..8] != [0; 4] {
            return None;
        }
        Some(Record {
            ty: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            a: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            b: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            c: u64::from_le_bytes(bytes[24..].try_into().unwrap()),
        })
    }
}

/// Reassembles records from a stream that may split them at any byte.
#[derive(Default)]
pub struct Records {
    buf: Vec<u8>,
    bad: u64,
}

impl Records {
    /// Every whole record `data` completes, in order. A whole record that does not
    /// decode is dropped and counted in `bad`; the rest of the stream stays in step.
    pub fn push(&mut self, data: &[u8]) -> Vec<Record> {
        self.buf.extend_from_slice(data);
        let mut records = Vec::new();
        let complete = self.buf.len() / RECORD_SIZE * RECORD_SIZE;
        for bytes in self.buf[..complete].chunks_exact(RECORD_SIZE) {
            match Record::decode(bytes.try_into().unwrap()) {
                Some(record) => records.push(record),
                None => self.bad += 1,
            }
        }
        self.buf.drain(..complete);
        records
    }

    /// Bytes held towards the next record (always < RECORD_SIZE).
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    pub fn bad(&self) -> u64 {
        self.bad
    }
}

/// Waits the App has not answered yet. Ids start at 1 and are never reused; `take`
/// returns the entry once and then None.
pub struct Waits<T> {
    next: u64,
    map: HashMap<u64, T>,
}

impl<T> Waits<T> {
    pub fn new() -> Waits<T> {
        Waits {
            next: 1,
            map: HashMap::new(),
        }
    }

    pub fn insert(&mut self, value: T) -> u64 {
        let id = self.next;
        self.next = id.checked_add(1).expect("gfx wait ids exhausted");
        self.map.insert(id, value);
        id
    }

    pub fn take(&mut self, id: u64) -> Option<T> {
        self.map.remove(&id)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

impl<T> Default for Waits<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// GLProcessPipe's process ids: `(token << PUID_COUNTER_BITS) | counter`, the counter
/// from 1 and wrapping within its bits without ever giving 0, so ids are nonzero and
/// distinct between instances (different tokens) of one App.
pub struct Puids {
    token: u64,
    next: AtomicU64,
}

impl Puids {
    pub fn new(token: u32) -> Puids {
        Puids {
            token: u64::from(token) << PUID_COUNTER_BITS,
            next: AtomicU64::new(1),
        }
    }

    pub fn next(&self) -> u64 {
        let mask = (1u64 << PUID_COUNTER_BITS) - 1;
        // Only uniqueness of the counter is shared; no other data is published.
        let counter = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |counter| {
                Some(if counter == mask { 1 } else { counter + 1 })
            })
            .unwrap();
        self.token | counter
    }
}

/// The token a puid was made with.
pub fn puid_token(puid: u64) -> u64 {
    puid >> PUID_COUNTER_BITS
}

/// What `--gfx-host=` and APPOS_GFX_HOST may name: 1..=64 of [A-Za-z0-9._-].
pub fn valid_host_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// The abstract address `\0<name>` and its length (offsetof(sun_path) + 1 + name.len()).
/// Err(EINVAL) for a name `valid_host_name` refuses.
pub fn abstract_addr(name: &str) -> Result<(libc::sockaddr_un, libc::socklen_t), i32> {
    if !valid_host_name(name) {
        return Err(libc::EINVAL);
    }
    // SAFETY: sockaddr_un consists solely of integer fields, all valid at zero.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dest, byte) in addr.sun_path[1..].iter_mut().zip(name.bytes()) {
        *dest = byte as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    Ok((addr, len as libc::socklen_t))
}

/// A QUERY connection's request: the header (arg = points.len()) and the points as
/// i32 x, i32 y. Err(EINVAL) past QUERY_POINTS.
pub fn query_request(points: &[(i32, i32)]) -> Result<Vec<u8>, i32> {
    if points.len() > QUERY_POINTS {
        return Err(libc::EINVAL);
    }
    let mut bytes = Vec::with_capacity(HEADER_SIZE + points.len() * 8);
    bytes.extend_from_slice(
        &Header {
            kind: KIND_QUERY,
            arg: points.len() as u64,
        }
        .encode(),
    );
    for (x, y) in points {
        bytes.extend_from_slice(&x.to_le_bytes());
        bytes.extend_from_slice(&y.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn header_round_trip_and_layout() {
        let header = Header {
            kind: 0x0403_0201,
            arg: 0x0c0b_0a09_0807_0605,
        };
        let bytes = [
            0x41, 0x47, 0x46, 0x58, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        assert_eq!(header.encode(), bytes);
        assert_eq!(Header::decode(&bytes), Some(header));
    }

    #[test]
    fn header_rejects_wrong_magic() {
        let original = Header {
            kind: KIND_PIPE,
            arg: u64::MAX,
        }
        .encode();
        for offset in 0..4 {
            let mut bytes = original;
            bytes[offset] ^= 1;
            assert_eq!(Header::decode(&bytes), None);
        }
    }

    #[test]
    fn record_round_trip_and_layout() {
        let record = Record::new(
            0x0403_0201,
            0x0c0b_0a09_0807_0605,
            0x1413_1211_100f_0e0d,
            0x1c1b_1a19_1817_1615,
        );
        let bytes = [
            1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
            22, 23, 24, 25, 26, 27, 28,
        ];
        assert_eq!(record.encode(), bytes);
        assert_eq!(Record::decode(&bytes), Some(record));
    }

    #[test]
    fn record_rejects_each_reserved_byte() {
        let original = Record::new(REC_HELLO, 0, u64::MAX, 1).encode();
        for offset in 4..8 {
            let mut bytes = original;
            bytes[offset] = 1;
            assert_eq!(Record::decode(&bytes), None);
        }
    }

    fn sample_records() -> [Record; 3] {
        [
            Record::new(REC_HELLO, 0, HELLO_GLES | HELLO_NATIVE_SYNC, 0),
            Record::new(REC_TRIGGER_WAIT, 1, 2, 3),
            Record::new(REC_TIMELINE_INC, 3, u64::MAX, 0),
        ]
    }

    #[test]
    fn records_reassemble_at_every_split() {
        let expected = sample_records();
        let bytes: Vec<_> = expected.iter().flat_map(Record::encode).collect();
        for split in 0..=bytes.len() {
            let mut records = Records::default();
            let mut decoded = records.push(&bytes[..split]);
            assert_eq!(records.pending(), split % RECORD_SIZE);
            assert_eq!(decoded, expected[..split / RECORD_SIZE]);
            decoded.extend(records.push(&bytes[split..]));
            assert_eq!(decoded, expected, "split at {split}");
            assert_eq!(records.pending(), 0);
            assert_eq!(records.bad(), 0);
        }
    }

    #[test]
    fn records_accept_single_bytes_and_empty_input() {
        let expected = sample_records();
        let mut records = Records::default();
        let mut decoded = Vec::new();
        for record in expected {
            for (offset, byte) in record.encode().into_iter().enumerate() {
                decoded.extend(records.push(&[byte]));
                assert_eq!(records.pending(), (offset + 1) % RECORD_SIZE);
                assert!(records.push(&[]).is_empty());
                assert_eq!(records.pending(), (offset + 1) % RECORD_SIZE);
            }
        }
        assert_eq!(decoded, expected);
        assert_eq!(records.bad(), 0);
    }

    #[test]
    fn records_drop_bad_record_without_losing_alignment() {
        let expected = sample_records();
        let mut bytes: Vec<_> = expected.iter().flat_map(Record::encode).collect();
        bytes[RECORD_SIZE + 4] = 1;
        for split in 0..=bytes.len() {
            let mut records = Records::default();
            let mut decoded = records.push(&bytes[..split]);
            assert_eq!(records.pending(), split % RECORD_SIZE);
            assert_eq!(records.bad(), u64::from(split >= RECORD_SIZE * 2));
            decoded.extend(records.push(&bytes[split..]));
            assert_eq!(decoded, [expected[0], expected[2]]);
            assert_eq!(records.bad(), 1);
            assert_eq!(records.pending(), 0);
        }
    }

    #[test]
    fn waits_increase_ids_and_take_only_once() {
        let mut waits = Waits::new();
        assert_eq!(waits.len(), 0);
        assert_eq!(waits.take(0), None);
        let first = waits.insert("first");
        let second = waits.insert("second");
        assert_eq!((first, second), (1, 2));
        assert_eq!(waits.len(), 2);
        assert_eq!(waits.take(second), Some("second"));
        assert_eq!(waits.take(second), None);
        assert_eq!(waits.len(), 1);
        assert_eq!(waits.take(first), Some("first"));
        assert_eq!(waits.len(), 0);
        assert_eq!(waits.insert("third"), 3);
        assert_eq!(Waits::<String>::default().len(), 0);
    }

    #[test]
    #[should_panic(expected = "gfx wait ids exhausted")]
    fn waits_never_wrap_ids() {
        let mut waits = Waits::<()>::new();
        waits.next = u64::MAX;
        waits.insert(());
    }

    #[test]
    fn puids_start_nonzero_and_preserve_tokens() {
        for token in [0, 1, 0x1234_5678, u32::MAX] {
            let puids = Puids::new(token);
            for counter in 1..=3 {
                let puid = puids.next();
                assert_ne!(puid, 0);
                assert_eq!(puid, (u64::from(token) << PUID_COUNTER_BITS) | counter);
                assert_eq!(puid_token(puid), u64::from(token));
            }
        }
    }

    #[test]
    fn puids_wrap_within_24_bits_skipping_zero() {
        assert_eq!(PUID_COUNTER_BITS, 24);
        for token in [0, 42, u32::MAX] {
            let puids = Puids::new(token);
            puids.next.store(0xff_fffe, Ordering::Relaxed);
            for counter in [0xff_fffe, 0xff_ffff, 1, 2] {
                let puid = puids.next();
                assert_eq!(puid, (u64::from(token) << 24) | counter);
                assert_ne!(puid, 0);
                assert_eq!(puid_token(puid), u64::from(token));
            }
        }
    }

    #[test]
    fn host_name_alphabet_and_boundaries() {
        assert!(valid_host_name("a"));
        assert!(valid_host_name(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._"
        ));
        assert!(valid_host_name("-"));
        assert!(valid_host_name(&"a".repeat(64)));
        for name in ["", &"a".repeat(65), "/", "a/b", "a\0b", "a b", "é", "a\n"] {
            assert!(!valid_host_name(name), "accepted {name:?}");
        }
    }

    #[test]
    fn abstract_address_bytes_and_length() {
        assert_eq!(ABSTRACT_NAME_MAX, 107);
        for name in ["gfx-Host_1.2", &"x".repeat(64)] {
            let (addr, len) = abstract_addr(name).unwrap();
            assert_eq!(addr.sun_family, libc::AF_UNIX as libc::sa_family_t);
            let path: Vec<_> = addr.sun_path.iter().map(|byte| *byte as u8).collect();
            assert_eq!(path[0], 0);
            assert_eq!(&path[1..1 + name.len()], name.as_bytes());
            assert!(path[1 + name.len()..].iter().all(|byte| *byte == 0));
            let offset = std::ptr::addr_of!(addr.sun_path) as usize - &addr as *const _ as usize;
            assert_eq!(len as usize, offset + 1 + name.len());
        }
        for name in ["", "/", "a\0b", &"x".repeat(65)] {
            assert!(matches!(abstract_addr(name), Err(libc::EINVAL)));
        }
    }

    #[test]
    fn query_request_layout() {
        assert_eq!(
            query_request(&[(0x0403_0201, -2), (i32::MIN, i32::MAX)]).unwrap(),
            [
                0x41, 0x47, 0x46, 0x58, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0xfe, 0xff,
                0xff, 0xff, 0, 0, 0, 0x80, 0xff, 0xff, 0xff, 0x7f,
            ]
        );
    }

    #[test]
    fn query_request_point_limits() {
        let empty = query_request(&[]).unwrap();
        assert_eq!(
            empty,
            Header {
                kind: KIND_QUERY,
                arg: 0
            }
            .encode()
        );
        assert_eq!(QUERY_POINTS, 32);
        let maximum = query_request(&[(1, -1); 32]).unwrap();
        assert_eq!(maximum.len(), HEADER_SIZE + 32 * 8);
        assert_eq!(
            Header::decode(maximum[..HEADER_SIZE].try_into().unwrap()),
            Some(Header {
                kind: KIND_QUERY,
                arg: 32
            })
        );
        assert_eq!(query_request(&[(0, 0); 33]), Err(libc::EINVAL));
    }

    #[test]
    fn constants_match_c_header_in_both_directions() {
        let mut c = BTreeMap::new();
        for line in include_str!("../../../gfx/entry/appos_gfx_wire.h").lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("#define") {
                continue;
            }
            let Some(name) = words.next() else { continue };
            if !name.starts_with("APPOS_GFX_") || name == "APPOS_GFX_WIRE_H" {
                continue;
            }
            let value = words.next().expect("wire constant must have a value");
            let digits = value.trim_end_matches(['u', 'U', 'l', 'L']);
            let value = if let Some(hex) = digits
                .strip_prefix("0x")
                .or_else(|| digits.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                digits.parse()
            }
            .unwrap_or_else(|_| panic!("unsupported value for {name}: {value}"));
            assert!(c.insert(name, value).is_none(), "duplicate C macro: {name}");
        }
        // The counter width and socket capacity are local helpers, not C macros.
        let constants = [
            ("APPOS_GFX_MAGIC", u64::from(MAGIC)),
            ("APPOS_GFX_HEADER_SIZE", HEADER_SIZE as u64),
            ("APPOS_GFX_RECORD_SIZE", RECORD_SIZE as u64),
            ("APPOS_GFX_QUERY_POINTS", QUERY_POINTS as u64),
            ("APPOS_GFX_KIND_CONTROL", u64::from(KIND_CONTROL)),
            ("APPOS_GFX_KIND_PIPE", u64::from(KIND_PIPE)),
            ("APPOS_GFX_KIND_QUERY", u64::from(KIND_QUERY)),
            ("APPOS_GFX_KIND_GESTURE", u64::from(KIND_GESTURE)),
            ("APPOS_GFX_GESTURE_STEPS", GESTURE_STEPS as u64),
            ("APPOS_GFX_GESTURE_DOWN", u64::from(GESTURE_DOWN)),
            ("APPOS_GFX_GESTURE_MOVE", u64::from(GESTURE_MOVE)),
            ("APPOS_GFX_GESTURE_UP", u64::from(GESTURE_UP)),
            ("APPOS_GFX_GESTURE_KEY", u64::from(GESTURE_KEY)),
            ("APPOS_GFX_REC_TRIGGER_WAIT", u64::from(REC_TRIGGER_WAIT)),
            (
                "APPOS_GFX_REC_PROCESS_CREATE",
                u64::from(REC_PROCESS_CREATE),
            ),
            (
                "APPOS_GFX_REC_PROCESS_CLEANUP",
                u64::from(REC_PROCESS_CLEANUP),
            ),
            ("APPOS_GFX_REC_CB_CLOSE", u64::from(REC_CB_CLOSE)),
            ("APPOS_GFX_REC_HELLO", u64::from(REC_HELLO)),
            ("APPOS_GFX_REC_TIMELINE_INC", u64::from(REC_TIMELINE_INC)),
            ("APPOS_GFX_REC_DISPLAY", u64::from(REC_DISPLAY)),
            ("APPOS_GFX_REC_INPUT", u64::from(REC_INPUT)),
            ("APPOS_GFX_HELLO_GLES", HELLO_GLES),
            ("APPOS_GFX_HELLO_NATIVE_SYNC", HELLO_NATIVE_SYNC),
        ];
        let rust: BTreeMap<_, _> = constants.iter().copied().collect();
        assert_eq!(rust.len(), constants.len(), "duplicate Rust macro name");
        assert!(!c.is_empty());
        assert_eq!(
            c.len(),
            constants.len(),
            "C and Rust constant counts differ"
        );
        assert_eq!(c, rust, "C and Rust wire constants differ");
    }
}
