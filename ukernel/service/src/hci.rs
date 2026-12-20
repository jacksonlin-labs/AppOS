//! A minimal virtual HCI controller: streaming H4 input and command/event replies,
//! implemented in pure Rust without I/O. It offers no scanning or pairing, only
//! enough initialization for the Android Bluetooth stack to come up idle.
//!
//! Sources in AOSP: `hardware/interfaces/bluetooth/aidl/default/BluetoothHci.cpp`
//! sends HCI Reset and waits one second for its Command Complete before reporting
//! success. `packages/modules/Bluetooth/system/gd/hci/controller.cc` implements
//! `Controller::impl::Start`; its initialization handlers ASSERT a valid Command
//! Complete with status SUCCESS. `gd/hci/hci_layer.cc` asserts that the event type
//! (Command Complete versus Command Status) matches the command's expectation;
//! vendor-specific commands answered with Unknown HCI Command are tolerated.

#![allow(dead_code)]

/// Wire order of 02:41:50:50:4F:53, a fixed locally administered address.
pub const BD_ADDR: [u8; 6] = [0x53, 0x4f, 0x50, 0x50, 0x41, 0x02];

const FEATURES: [u8; 8] = [0x04, 0, 0, 0, 0x40, 0, 0x09, 0];

#[derive(Clone, Copy)]
enum Reply {
    Fixed(&'static [u8]),
    LocalName,
    Commands,
    ExtendedFeatures,
    Rand,
}

struct Command {
    opcode: u16,
    bit: Option<(usize, u8)>,
    reply: Reply,
}

impl Command {
    const fn supported(opcode: u16, octet: usize, bit: u8, reply: Reply) -> Self {
        Self { opcode, bit: Some((octet, bit)), reply }
    }
}

// The success replies and advertised bits share one table. Read Local Supported
// Commands itself has no advertised bit in the supplied HCI command bitmap.
const COMMANDS: &[Command] = &[
    Command::supported(0x0402, 0, 1, Reply::Fixed(&[])),
    Command::supported(0x080e, 5, 3, Reply::Fixed(&[0, 0])),
    Command::supported(0x080f, 5, 4, Reply::Fixed(&[])),
    Command::supported(0x0c01, 5, 6, Reply::Fixed(&[])),
    Command::supported(0x0c03, 5, 7, Reply::Fixed(&[])),
    Command::supported(0x0c05, 6, 0, Reply::Fixed(&[])),
    Command::supported(0x0c12, 6, 7, Reply::Fixed(&[0, 0])),
    Command::supported(0x0c13, 7, 0, Reply::Fixed(&[])),
    Command::supported(0x0c14, 7, 1, Reply::LocalName),
    Command::supported(0x0c15, 7, 2, Reply::Fixed(&[0x40, 0x1f])),
    Command::supported(0x0c16, 7, 3, Reply::Fixed(&[])),
    Command::supported(0x0c17, 7, 4, Reply::Fixed(&[0, 0x20])),
    Command::supported(0x0c18, 7, 5, Reply::Fixed(&[])),
    Command::supported(0x0c19, 7, 6, Reply::Fixed(&[0])),
    Command::supported(0x0c1a, 7, 7, Reply::Fixed(&[])),
    Command::supported(0x0c1b, 8, 0, Reply::Fixed(&[0, 8, 0x12, 0])),
    Command::supported(0x0c1c, 8, 1, Reply::Fixed(&[])),
    Command::supported(0x0c1d, 8, 2, Reply::Fixed(&[0, 0x10, 0x12, 0])),
    Command::supported(0x0c1e, 8, 3, Reply::Fixed(&[])),
    Command::supported(0x0c20, 8, 5, Reply::Fixed(&[])),
    Command::supported(0x0c23, 9, 0, Reply::Fixed(&[0, 0, 0])),
    Command::supported(0x0c24, 9, 1, Reply::Fixed(&[])),
    Command::supported(0x0c25, 9, 2, Reply::Fixed(&[0x60, 0])),
    Command::supported(0x0c26, 9, 3, Reply::Fixed(&[])),
    Command::supported(0x0c33, 10, 6, Reply::Fixed(&[])),
    Command::supported(0x0c38, 11, 2, Reply::Fixed(&[1])),
    Command::supported(0x0c39, 11, 3, Reply::Fixed(&[1, 0x33, 0x8b, 0x9e])),
    Command::supported(0x0c3a, 11, 4, Reply::Fixed(&[])),
    Command::supported(0x0c42, 12, 4, Reply::Fixed(&[0])),
    Command::supported(0x0c43, 12, 5, Reply::Fixed(&[])),
    Command::supported(0x0c44, 12, 6, Reply::Fixed(&[0])),
    Command::supported(0x0c45, 12, 7, Reply::Fixed(&[])),
    Command::supported(0x0c46, 13, 0, Reply::Fixed(&[0])),
    Command::supported(0x0c47, 13, 1, Reply::Fixed(&[])),
    Command::supported(0x1001, 14, 3, Reply::Fixed(&[9, 0, 0, 9, 0xff, 0xff, 0, 0])),
    Command::supported(0x1003, 14, 5, Reply::Fixed(&FEATURES)),
    Command::supported(0x1004, 14, 6, Reply::ExtendedFeatures),
    Command::supported(0x1005, 14, 7, Reply::Fixed(&[0xfd, 3, 60, 8, 0, 8, 0])),
    Command::supported(0x1009, 15, 1, Reply::Fixed(&BD_ADDR)),
    Command::supported(0x0c52, 17, 1, Reply::Fixed(&[])),
    Command::supported(0x0c56, 17, 6, Reply::Fixed(&[])),
    Command::supported(0x0c58, 18, 0, Reply::Fixed(&[0])),
    Command::supported(0x0c59, 18, 1, Reply::Fixed(&[])),
    Command::supported(0x0c63, 22, 2, Reply::Fixed(&[])),
    Command::supported(0x0c6c, 24, 5, Reply::Fixed(&[1, 0])),
    Command::supported(0x0c6d, 24, 6, Reply::Fixed(&[])),
    Command::supported(0x0c79, 32, 2, Reply::Fixed(&[0])),
    Command::supported(0x0c7a, 32, 3, Reply::Fixed(&[])),
    Command::supported(0x2001, 25, 0, Reply::Fixed(&[])),
    Command::supported(0x2002, 25, 1, Reply::Fixed(&[0xfb, 0, 8])),
    Command::supported(0x2003, 25, 2, Reply::Fixed(&[1, 0, 0, 0, 0, 0, 0, 0])),
    Command::supported(0x2005, 25, 4, Reply::Fixed(&[])),
    Command::supported(0x2006, 25, 5, Reply::Fixed(&[])),
    Command::supported(0x2007, 25, 6, Reply::Fixed(&[0])),
    Command::supported(0x2008, 25, 7, Reply::Fixed(&[])),
    Command::supported(0x2009, 26, 0, Reply::Fixed(&[])),
    Command::supported(0x200a, 26, 1, Reply::Fixed(&[])),
    Command::supported(0x200b, 26, 2, Reply::Fixed(&[])),
    Command::supported(0x200c, 26, 3, Reply::Fixed(&[])),
    Command::supported(0x200e, 26, 5, Reply::Fixed(&[])),
    Command::supported(0x200f, 26, 6, Reply::Fixed(&[8])),
    Command::supported(0x2010, 26, 7, Reply::Fixed(&[])),
    Command::supported(0x2011, 27, 0, Reply::Fixed(&[])),
    Command::supported(0x2012, 27, 1, Reply::Fixed(&[])),
    Command::supported(0x2018, 27, 7, Reply::Rand),
    Command::supported(0x201c, 28, 3, Reply::Fixed(&[0xff, 0xff, 0xff, 0xff, 0xff, 3, 0, 0])),
    Command { opcode: 0x1002, bit: None, reply: Reply::Commands },
];

const STATUS_COMMANDS: &[u16] = &[
    0x0401, 0x0405, 0x0406, 0x0409, 0x040a, 0x0411, 0x0413, 0x0419, 0x041b, 0x041c, 0x041d, 0x041f,
    0x0428, 0x0429, 0x043d, 0x0803, 0x0804, 0x080b, 0x200d, 0x2013, 0x2016, 0x2019, 0x2025, 0x2026,
    0x2032, 0x2043,
];

fn supported_commands() -> [u8; 64] {
    let mut bits = [0; 64];
    for command in COMMANDS {
        if let Some((octet, bit)) = command.bit {
            bits[octet] |= 1 << bit;
        }
    }
    bits
}

#[derive(Clone, Copy)]
enum State {
    Type,
    Header { kind: u8, used: usize },
    Command { used: usize, total: usize },
    Skip { remaining: usize },
}

pub struct Controller {
    state: State,
    // Commands retain their three-byte header and at most 255 parameter bytes.
    // Data packets use only the first four bytes for their header, never payload.
    buffer: [u8; 258],
    rng: u64,
    unknown_seen: Vec<u16>,
    unknown_pending: Vec<u16>,
    resync_bytes: u64,
    data_packets: u64,
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}

impl Controller {
    pub fn new() -> Self {
        Self {
            state: State::Type,
            buffer: [0; 258],
            rng: 0x4150_504f_5348_4349,
            unknown_seen: Vec::with_capacity(64),
            unknown_pending: Vec::with_capacity(64),
            resync_bytes: 0,
            data_packets: 0,
        }
    }

    /// Feed bytes the guest wrote (any split, possibly mid-packet). Appends H4-framed
    /// events for the guest to `out`, in order.
    pub fn feed(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        while !data.is_empty() {
            match self.state {
                State::Type => {
                    let kind = data[0];
                    data = &data[1..];
                    if (0x01..=0x05).contains(&kind) {
                        self.state = State::Header { kind, used: 0 };
                    } else {
                        self.resync_bytes = self.resync_bytes.saturating_add(1);
                    }
                }
                State::Header { kind, used } => {
                    let header_len = match kind {
                        0x02 | 0x05 => 4,
                        0x04 => 2,
                        _ => 3,
                    };
                    let take = (header_len - used).min(data.len());
                    self.buffer[used..used + take].copy_from_slice(&data[..take]);
                    data = &data[take..];
                    let used = used + take;
                    if used < header_len {
                        self.state = State::Header { kind, used };
                        continue;
                    }
                    let len = match kind {
                        0x02 => u16::from_le_bytes([self.buffer[2], self.buffer[3]]) as usize,
                        0x05 => {
                            (u16::from_le_bytes([self.buffer[2], self.buffer[3]]) & 0x3fff) as usize
                        }
                        0x04 => self.buffer[1] as usize,
                        _ => self.buffer[2] as usize,
                    };
                    if kind == 0x01 {
                        if len == 0 {
                            self.finish_command(out);
                        } else {
                            self.state = State::Command { used: 3, total: 3 + len };
                        }
                    } else if len == 0 {
                        self.drop_packet();
                    } else {
                        self.state = State::Skip { remaining: len };
                    }
                }
                State::Command { used, total } => {
                    let take = (total - used).min(data.len());
                    self.buffer[used..used + take].copy_from_slice(&data[..take]);
                    data = &data[take..];
                    let used = used + take;
                    if used == total {
                        self.finish_command(out);
                    } else {
                        self.state = State::Command { used, total };
                    }
                }
                State::Skip { remaining } => {
                    let take = remaining.min(data.len());
                    data = &data[take..];
                    if take == remaining {
                        self.drop_packet();
                    } else {
                        self.state = State::Skip { remaining: remaining - take };
                    }
                }
            }
        }
    }

    /// Opcodes answered as unknown since the last call, each reported once per
    /// Controller lifetime. At most 64 distinct opcodes are remembered; after
    /// that, recording stops. Intended for logging.
    pub fn take_unknown(&mut self) -> Vec<u16> {
        std::mem::take(&mut self.unknown_pending)
    }

    /// Bytes discarded while resyncing and data packets dropped, respectively.
    pub fn dropped(&self) -> (u64, u64) {
        (self.resync_bytes, self.data_packets)
    }

    fn drop_packet(&mut self) {
        self.data_packets = self.data_packets.saturating_add(1);
        self.state = State::Type;
    }

    fn finish_command(&mut self, out: &mut Vec<u8>) {
        self.state = State::Type;
        let opcode = u16::from_le_bytes([self.buffer[0], self.buffer[1]]);
        if opcode == 0x0c35 {
            return;
        }
        if let Some(command) = COMMANDS.iter().find(|command| command.opcode == opcode) {
            match command.reply {
                Reply::Fixed(data) => complete(out, opcode, 0, data),
                Reply::LocalName => complete(out, opcode, 0, &[0; 248]),
                Reply::Commands => complete(out, opcode, 0, &supported_commands()),
                Reply::ExtendedFeatures => {
                    let page = if self.buffer[2] == 0 { 0 } else { self.buffer[3] };
                    let mut data = [0; 10];
                    data[0] = page;
                    if page == 0 {
                        data[2..].copy_from_slice(&FEATURES);
                    }
                    complete(out, opcode, 0, &data);
                }
                Reply::Rand => {
                    // Deterministic xorshift64, not a cryptographic entropy source.
                    self.rng ^= self.rng << 13;
                    self.rng ^= self.rng >> 7;
                    self.rng ^= self.rng << 17;
                    complete(out, opcode, 0, &self.rng.to_le_bytes());
                }
            }
        } else {
            if self.unknown_seen.len() < 64 && !self.unknown_seen.contains(&opcode) {
                self.unknown_seen.push(opcode);
                self.unknown_pending.push(opcode);
            }
            if STATUS_COMMANDS.contains(&opcode) {
                out.extend_from_slice(&[0x04, 0x0f, 4, 1, 1, opcode as u8, (opcode >> 8) as u8]);
            } else {
                complete(out, opcode, 1, &[]);
            }
        }
    }
}

fn complete(out: &mut Vec<u8>, opcode: u16, status: u8, data: &[u8]) {
    out.extend_from_slice(&[
        0x04,
        0x0e,
        (4 + data.len()) as u8,
        1,
        opcode as u8,
        (opcode >> 8) as u8,
        status,
    ]);
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(opcode: u16, params: &[u8]) -> Vec<u8> {
        assert!(params.len() <= 255);
        let mut bytes = vec![1, opcode as u8, (opcode >> 8) as u8, params.len() as u8];
        bytes.extend_from_slice(params);
        bytes
    }

    // Checks exactly one complete event, including both H4 and HCI framing.
    fn return_data(event: &[u8], opcode: u16, status: u8, len: usize) -> &[u8] {
        assert_eq!(event.len(), 7 + len, "opcode {opcode:04x}");
        assert_eq!(
            &event[..7],
            &[4, 0x0e, (4 + len) as u8, 1, opcode as u8, (opcode >> 8) as u8, status],
            "opcode {opcode:04x}",
        );
        &event[7..]
    }

    fn init_sequence() -> Vec<(u16, Vec<u8>, usize)> {
        vec![
            (0x0c03, vec![], 0),
            (0x0c01, vec![0xff; 8], 0),
            (0x0c6d, vec![1, 0], 0),
            (0x0c14, vec![], 248),
            (0x1001, vec![], 8),
            (0x1002, vec![], 64),
            (0x2003, vec![], 8),
            (0x201c, vec![], 8),
            (0x1004, vec![0], 10),
            (0x2001, vec![0xff; 8], 0),
            (0x1005, vec![], 7),
            (0x2002, vec![], 3),
            (0x200f, vec![], 1),
            (0x0c56, vec![1], 0),
            (0x1009, vec![], 6),
        ]
    }

    #[test]
    fn aosp_init_sequence() {
        let mut controller = Controller::new();
        for (opcode, params, len) in init_sequence() {
            let mut out = Vec::new();
            controller.feed(&command(opcode, &params), &mut out);
            let data = return_data(&out, opcode, 0, len);
            match opcode {
                0x0c14 => {
                    assert_eq!(out[2], 252);
                    assert_eq!(data, &[0; 248]);
                }
                0x1001 => assert_eq!(data, &[9, 0, 0, 9, 0xff, 0xff, 0, 0]),
                0x1002 => assert_eq!(out[2], 3 + 65),
                0x2003 => assert_eq!(data, &[1, 0, 0, 0, 0, 0, 0, 0]),
                0x201c => assert_eq!(data, &[0xff, 0xff, 0xff, 0xff, 0xff, 3, 0, 0]),
                0x1004 => {
                    assert_eq!(&data[..2], &[0, 0]);
                    assert_eq!(&data[2..], &FEATURES);
                }
                0x1005 => {
                    assert_eq!(data, &[0xfd, 3, 60, 8, 0, 8, 0]);
                    assert_ne!(u16::from_le_bytes([data[3], data[4]]), 0);
                }
                0x2002 => assert_eq!(data, &[0xfb, 0, 8]),
                0x200f => assert_eq!(data, &[8]),
                0x1009 => {
                    assert_eq!(data, &BD_ADDR);
                    assert_ne!(BD_ADDR[5] & 0x02, 0);
                }
                _ => {}
            }
        }
        assert!(controller.take_unknown().is_empty());
        assert_eq!(controller.dropped(), (0, 0));
    }

    #[test]
    fn init_bytewise_and_coalesced_match() {
        let mut input = Vec::new();
        let mut expected = Vec::new();
        let mut separate = Controller::new();
        for (opcode, params, _) in init_sequence() {
            let bytes = command(opcode, &params);
            input.extend_from_slice(&bytes);
            separate.feed(&bytes, &mut expected);
        }
        let mut bytewise = Controller::default();
        let mut actual = Vec::new();
        for byte in &input {
            bytewise.feed(&[*byte], &mut actual);
        }
        assert_eq!(actual, expected);
        let mut coalesced = Controller::new();
        actual.clear();
        coalesced.feed(&input, &mut actual);
        assert_eq!(actual, expected);
    }

    #[test]
    fn fixed_success_replies_and_ignored_parameters() {
        let status_only = [
            0x0c01, 0x0c03, 0x0c05, 0x0c13, 0x0c16, 0x0c18, 0x0c1a, 0x0c1c, 0x0c1e, 0x0c20, 0x0c24,
            0x0c26, 0x0c33, 0x0c3a, 0x0c43, 0x0c45, 0x0c47, 0x0c52, 0x0c56, 0x0c59, 0x0c63, 0x0c6d,
            0x0c7a, 0x080f, 0x0402, 0x2001, 0x2005, 0x2006, 0x2008, 0x2009, 0x200a, 0x200b, 0x200c,
            0x200e, 0x2010, 0x2011, 0x2012,
        ];
        let data_replies: &[(u16, &[u8])] = &[
            (0x0c12, &[0, 0]),
            (0x0c15, &[0x40, 0x1f]),
            (0x0c17, &[0, 0x20]),
            (0x0c19, &[0]),
            (0x0c1b, &[0, 8, 0x12, 0]),
            (0x0c1d, &[0, 0x10, 0x12, 0]),
            (0x0c23, &[0, 0, 0]),
            (0x0c25, &[0x60, 0]),
            (0x0c38, &[1]),
            (0x0c39, &[1, 0x33, 0x8b, 0x9e]),
            (0x0c42, &[0]),
            (0x0c44, &[0]),
            (0x0c46, &[0]),
            (0x0c58, &[0]),
            (0x0c6c, &[1, 0]),
            (0x0c79, &[0]),
            (0x080e, &[0, 0]),
            (0x1003, &[4, 0, 0, 0, 0x40, 0, 9, 0]),
            (0x2007, &[0]),
        ];
        let mut controller = Controller::new();
        // Even missing or maximally long parameters must receive the table reply.
        for params in [&[][..], &[0xa5; 255][..]] {
            for &opcode in &status_only {
                let mut out = Vec::new();
                controller.feed(&command(opcode, params), &mut out);
                return_data(&out, opcode, 0, 0);
            }
            for &(opcode, expected) in data_replies {
                let mut out = Vec::new();
                controller.feed(&command(opcode, params), &mut out);
                assert_eq!(return_data(&out, opcode, 0, expected.len()), expected);
            }
        }
    }

    #[test]
    fn extended_features_missing_zero_and_other_pages() {
        let mut controller = Controller::new();
        for (params, page) in [(&[][..], 0), (&[0][..], 0), (&[1][..], 1), (&[255][..], 255)] {
            let mut out = Vec::new();
            controller.feed(&command(0x1004, params), &mut out);
            let data = return_data(&out, 0x1004, 0, 10);
            assert_eq!(&data[..2], &[page, 0]);
            assert_eq!(&data[2..], if page == 0 { &FEATURES } else { &[0; 8] });
        }
    }

    #[test]
    fn bitmap_exactly_matches_success_table() {
        let mut controller = Controller::new();
        let mut out = Vec::new();
        controller.feed(&command(0x1002, &[]), &mut out);
        let bits: [u8; 64] = return_data(&out, 0x1002, 0, 64).try_into().unwrap();
        let mut expected = [0; 64];
        for (octet, value) in [
            (0, 0x02),
            (5, 0xd8),
            (6, 0x81),
            (7, 0xff),
            (8, 0x2f),
            (9, 0x0f),
            (10, 0x40),
            (11, 0x1c),
            (12, 0xf0),
            (13, 0x03),
            (14, 0xe8),
            (15, 0x02),
            (17, 0x42),
            (18, 0x03),
            (22, 0x04),
            (24, 0x60),
            (25, 0xf7),
            (26, 0xef),
            (27, 0x83),
            (28, 0x08),
            (32, 0x0c),
        ] {
            expected[octet] = value;
        }
        assert_eq!(bits, expected);
        for (index, entry) in COMMANDS.iter().enumerate() {
            assert!(!COMMANDS[..index].iter().any(|other| other.opcode == entry.opcode));
            out.clear();
            controller.feed(&command(entry.opcode, &[]), &mut out);
            assert_eq!(out[6], 0, "opcode {:04x}", entry.opcode);
            if entry.opcode == 0x1002 {
                assert!(entry.bit.is_none());
            } else {
                let (octet, bit) = entry.bit.expect("every other success has a bit");
                assert_ne!(bits[octet] & (1 << bit), 0);
            }
        }
        for (octet, value) in bits.iter().enumerate() {
            for bit in 0..8 {
                let owners =
                    COMMANDS.iter().filter(|entry| entry.bit == Some((octet, bit))).count();
                assert_eq!(owners, usize::from(value & (1 << bit) != 0));
            }
        }
        assert!(controller.take_unknown().is_empty());
    }

    #[test]
    fn unknown_complete_and_status_events_are_logged_once() {
        let mut controller = Controller::new();
        for opcode in [0x0c7f, 0xfd53, 0x0c7f, 0xfd53] {
            let mut out = Vec::new();
            controller.feed(&command(opcode, &[]), &mut out);
            return_data(&out, opcode, 1, 0);
            assert_eq!(out[2], 4);
        }
        assert_eq!(controller.take_unknown(), vec![0x0c7f, 0xfd53]);
        assert!(controller.take_unknown().is_empty());
        for &opcode in STATUS_COMMANDS {
            let mut out = Vec::new();
            controller.feed(&command(opcode, &[]), &mut out);
            assert_eq!(out, [4, 0x0f, 4, 1, 1, opcode as u8, (opcode >> 8) as u8]);
        }
        assert_eq!(controller.take_unknown(), STATUS_COMMANDS);
        for opcode in [0x0c7f, 0xfd53, 0x0401] {
            controller.feed(&command(opcode, &[]), &mut Vec::new());
        }
        assert!(controller.take_unknown().is_empty());
    }

    #[test]
    fn unknown_recording_stops_at_64_for_lifetime() {
        let mut controller = Controller::new();
        for opcode in 0xfc00..0xfc46 {
            let mut out = Vec::new();
            controller.feed(&command(opcode, &[]), &mut out);
            return_data(&out, opcode, 1, 0);
        }
        assert_eq!(controller.take_unknown(), (0xfc00..0xfc40).collect::<Vec<_>>());
        assert_eq!(controller.unknown_seen.len(), 64);
        for opcode in 0xfc00..0xfc46 {
            controller.feed(&command(opcode, &[]), &mut Vec::new());
        }
        assert!(controller.take_unknown().is_empty());
        assert_eq!(controller.unknown_seen.len(), 64);
    }

    #[test]
    fn completed_packets_has_no_event() {
        let mut controller = Controller::new();
        let mut out = vec![0xaa];
        controller.feed(&command(0x0c35, &[0, 0, 0]), &mut out);
        assert_eq!(out, [0xaa]);
        assert!(controller.take_unknown().is_empty());
        controller.feed(&command(0x0c03, &[]), &mut out);
        return_data(&out[1..], 0x0c03, 0, 0);
    }

    #[test]
    fn data_packet_types_are_skipped_and_counted() {
        let mut input = vec![2, 0, 0, 0xe8, 3]; // ACL: 1000 bytes.
        input.extend_from_slice(&[1; 1000]);
        input.extend_from_slice(&[3, 0, 0, 3, 1, 2, 3]); // SCO.
        input.extend_from_slice(&[5, 0, 0, 7, 0xc0, 1, 2, 3, 4, 5, 0, 255]); // ISO: flags masked.
        input.extend_from_slice(&[4, 0x0e, 4, 1, 2, 3, 4]); // Host-sent event.
        let mut controller = Controller::new();
        let mut out = Vec::new();
        for byte in input {
            controller.feed(&[byte], &mut out);
            assert!(out.is_empty());
        }
        assert_eq!(controller.dropped(), (0, 4));
        controller.feed(&command(0x0c03, &[]), &mut out);
        return_data(&out, 0x0c03, 0, 0);
    }

    #[test]
    fn zero_length_data_packets_finish_at_header_boundary() {
        let mut controller = Controller::new();
        let mut out = Vec::new();
        for packet in [&[2, 0, 0, 0, 0][..], &[3, 0, 0, 0], &[4, 0, 0], &[5, 0, 0, 0, 0xc0]] {
            controller.feed(packet, &mut out);
        }
        assert!(out.is_empty());
        assert_eq!(controller.dropped(), (0, 4));
        controller.feed(&command(0x0c03, &[]), &mut out);
        return_data(&out, 0x0c03, 0, 0);
    }

    #[test]
    fn largest_acl_uses_only_fixed_header_storage() {
        let mut controller = Controller::new();
        let mut out = Vec::new();
        controller.feed(&[2, 0, 0, 255, 255], &mut out);
        let chunk = [1; 257];
        let mut remaining = 65535;
        while remaining != 0 {
            assert!(matches!(controller.state, State::Skip { .. }));
            assert_eq!(controller.buffer.len(), 258); // Fixed array: cannot grow.
            assert_eq!(controller.dropped(), (0, 0));
            let take = remaining.min(chunk.len());
            controller.feed(&chunk[..take], &mut out);
            remaining -= take;
            assert!(out.is_empty());
        }
        assert_eq!(controller.dropped(), (0, 1));
        controller.feed(&command(0x0c03, &[]), &mut out);
        return_data(&out, 0x0c03, 0, 0);
    }

    #[test]
    fn garbage_resyncs_to_reset() {
        let mut controller = Controller::new();
        let mut out = Vec::new();
        let mut rng = 12345u32;
        let garbage: Vec<u8> = (0..1000)
            .map(|index| {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                if index % 7 == 0 {
                    0
                } else {
                    6 + (rng % 250) as u8
                }
            })
            .collect();
        controller.feed(&garbage, &mut out);
        assert!(out.is_empty());
        assert_eq!(controller.dropped(), (1000, 0));
        controller.feed(&command(0x0c03, &[]), &mut out);
        return_data(&out, 0x0c03, 0, 0);
    }

    #[test]
    fn truncated_command_waits_for_all_parameters() {
        let mut controller = Controller::new();
        let mut out = Vec::new();
        controller.feed(&[1, 3, 0x0c, 10, 1, 2, 3], &mut out);
        controller.feed(&[], &mut out);
        assert!(out.is_empty());
        controller.feed(&[1; 6], &mut out);
        assert!(out.is_empty());
        controller.feed(&[1], &mut out);
        return_data(&out, 0x0c03, 0, 0);
    }

    #[test]
    fn mixed_stream_matches_at_every_split_and_appends_in_order() {
        let mut input = vec![0, 6, 255, 3, 0, 0, 2, 1, 4];
        input.extend(command(0x0c03, &[1, 2, 3]));
        input.extend(command(0xfd53, &[]));
        input.extend(command(0x0401, &[]));
        input.extend(command(0x1004, &[2]));
        let mut expected = vec![0xaa];
        let mut whole = Controller::new();
        whole.feed(&input, &mut expected);
        for split in 0..=input.len() {
            let mut controller = Controller::new();
            let mut out = vec![0xaa];
            controller.feed(&input[..split], &mut out);
            controller.feed(&[], &mut out);
            controller.feed(&input[split..], &mut out);
            assert_eq!(out, expected, "split {split}");
            assert_eq!(controller.dropped(), (3, 1));
            assert_eq!(controller.take_unknown(), vec![0xfd53, 0x0401]);
        }
    }

    #[test]
    fn le_rand_advances_each_call_even_across_reset() {
        let mut controller = Controller::new();
        let mut first = Vec::new();
        let mut second = Vec::new();
        controller.feed(&command(0x2018, &[]), &mut first);
        controller.feed(&command(0x2018, &[]), &mut second);
        let first = return_data(&first, 0x2018, 0, 8);
        let second = return_data(&second, 0x2018, 0, 8);
        assert_ne!(first, second);
        controller.feed(&command(0x0c03, &[]), &mut Vec::new());
        let mut third = Vec::new();
        controller.feed(&command(0x2018, &[]), &mut third);
        assert_ne!(return_data(&third, 0x2018, 0, 8), first);
    }

    #[test]
    fn counters_saturate_instead_of_overflowing() {
        let mut controller = Controller::new();
        controller.resync_bytes = u64::MAX;
        controller.data_packets = u64::MAX;
        controller.feed(&[0, 4, 0, 0], &mut Vec::new());
        assert_eq!(controller.dropped(), (u64::MAX, u64::MAX));
    }
}
