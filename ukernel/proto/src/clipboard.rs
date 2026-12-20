//! M6-11: `pipe:clipboard` frames (docs/12 §11.1), without I/O.
//!
//! The guest's end is system_server's `EmulatorClipboardMonitor`: over `AF_VSOCK` to
//! `CID_HOST:5000`, `pipe:clipboard` and a NUL, then in both directions frames of a 4-byte
//! **little-endian signed** length followed by that many bytes of UTF-8 text (MIME
//! `text/plain`). No handshake, no acknowledgement. The monitor refuses a length above
//! `GUEST_MAX` (it throws `ProtocolException` and reconnects); a negative length is not a
//! frame either. The shell App's stream (`open-pipe clipboard`) carries the same frames.
//!
//! Nothing here looks at the text: it is never decoded, logged or kept beyond the frame.

/// The guest's own limit on one frame's payload (`MAX_CLIPBOARD_BYTES`, `128 << 20`).
pub const GUEST_MAX: usize = 128 << 20;
/// The length prefix.
pub const HEADER: usize = 4;

/// One frame for `payload`: its length as i32 little-endian, then the payload.
/// Panics when `payload.len() > GUEST_MAX` (callers check against their own, smaller caps).
pub fn encode(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= GUEST_MAX);
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend_from_slice(&(payload.len() as i32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// What `Splitter::push` found, in stream order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// A whole frame of at most `keep` bytes: its payload.
    Frame(Vec<u8>),
    /// A frame longer than `keep` (and within `GUEST_MAX`) went by; its bytes were dropped
    /// as they streamed, never buffered. Reported once, when its last byte has passed.
    Skipped { len: usize },
    /// A length below 0 or above `GUEST_MAX`. The stream cannot be resynchronized: the
    /// splitter takes nothing more (every later `push` yields nothing) and the caller
    /// hangs up the connection.
    Bad { len: i64 },
}

/// Incremental frame splitter for one direction of one connection. Bytes arrive in any
/// chunking (a length prefix split across pushes included); memory held is at most
/// `HEADER + keep` bytes.
#[derive(Debug)]
pub struct Splitter {
    keep: usize,
    header: [u8; HEADER],
    partial: usize,
    len: usize,
    payload: Vec<u8>,
    poisoned: bool,
}

impl Splitter {
    /// Frames longer than `keep` are skipped. `keep` must be at most `GUEST_MAX`.
    pub fn new(keep: usize) -> Splitter {
        assert!(keep <= GUEST_MAX);
        Splitter {
            keep,
            header: [0; HEADER],
            partial: 0,
            len: 0,
            payload: Vec::new(),
            poisoned: false,
        }
    }

    /// The cap given to `new`.
    pub fn keep(&self) -> usize {
        self.keep
    }

    /// Feed bytes; complete pieces are appended to `out` in order.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<Piece>) {
        let mut data = data;
        while !data.is_empty() && !self.poisoned {
            if self.partial < HEADER {
                let n = (HEADER - self.partial).min(data.len());
                self.header[self.partial..self.partial + n].copy_from_slice(&data[..n]);
                self.partial += n;
                data = &data[n..];
                if self.partial < HEADER {
                    break;
                }
                let len = i32::from_le_bytes(self.header) as i64;
                if len < 0 || len > GUEST_MAX as i64 {
                    self.poisoned = true;
                    out.push(Piece::Bad { len });
                    break;
                }
                self.len = len as usize;
                if self.len <= self.keep {
                    self.payload.reserve_exact(self.len);
                }
            }
            let n = (HEADER + self.len - self.partial).min(data.len());
            if self.len <= self.keep {
                self.payload.extend_from_slice(&data[..n]);
            }
            self.partial += n;
            data = &data[n..];
            if self.partial == HEADER + self.len {
                out.push(if self.len <= self.keep {
                    Piece::Frame(std::mem::take(&mut self.payload))
                } else {
                    Piece::Skipped { len: self.len }
                });
                self.partial = 0;
            }
        }
    }

    /// After a `Bad`: nothing more is taken.
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    /// Bytes of a frame begun but not finished (header included), buffered or skipped:
    /// 0 exactly at a frame boundary.
    pub fn partial(&self) -> usize {
        self.partial
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_utf8() {
        for text in [b"hello".as_slice(), "剪贴板测试 m6_11".as_bytes(), b""] {
            let wire = encode(text);
            assert_eq!(&wire[..4], &(text.len() as i32).to_le_bytes());
            let mut s = Splitter::new(100);
            let mut out = Vec::new();
            s.push(&wire, &mut out);
            assert_eq!(out, vec![Piece::Frame(text.to_vec())]);
            assert_eq!(s.partial(), 0);
            assert!(!s.poisoned());
            assert_eq!(s.keep(), 100);
        }
    }

    #[test]
    fn bytewise_multiple_frames_and_split_header() {
        let wire = [encode(b"abc"), encode(b""), encode(b"de")].concat();
        let mut s = Splitter::new(3);
        let mut out = Vec::new();
        for (i, b) in wire.iter().enumerate() {
            s.push(&[*b], &mut out);
            let partial = match i {
                0..=5 => i + 1,
                6 => 0,
                7..=9 => i - 6,
                10 => 0,
                11..=15 => i - 10,
                _ => 0,
            };
            assert_eq!(s.partial(), partial);
        }
        assert_eq!(
            out,
            vec![
                Piece::Frame(b"abc".to_vec()),
                Piece::Frame(vec![]),
                Piece::Frame(b"de".to_vec())
            ]
        );
        let mut s = Splitter::new(3);
        out.clear();
        s.push(&wire[..2], &mut out);
        assert!(out.is_empty());
        s.push(&wire[2..], &mut out);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn skip_only_reports_at_end_and_resynchronizes() {
        let mut s = Splitter::new(3);
        let mut out = Vec::new();
        s.push(&encode(b"abc"), &mut out);
        assert_eq!(out, vec![Piece::Frame(b"abc".to_vec())]);
        out.clear();
        let wire = encode(b"abcd");
        s.push(&wire[..7], &mut out);
        assert!(out.is_empty());
        assert!(s.payload.is_empty());
        assert_eq!(s.partial(), 7);
        s.push(&[wire[7..].to_vec(), encode(b"x")].concat(), &mut out);
        assert_eq!(
            out,
            vec![Piece::Skipped { len: 4 }, Piece::Frame(b"x".to_vec())]
        );
        assert_eq!(s.partial(), 0);
        let mut zero = Splitter::new(0);
        out.clear();
        zero.push(&[encode(b""), encode(b"x")].concat(), &mut out);
        assert_eq!(out, vec![Piece::Frame(vec![]), Piece::Skipped { len: 1 }]);
    }

    #[test]
    fn bad_lengths_poison_the_stream() {
        for len in [-1, GUEST_MAX as i32 + 1] {
            let mut s = Splitter::new(10);
            let mut out = Vec::new();
            s.push(
                &[len.to_le_bytes().to_vec(), encode(b"ignored")].concat(),
                &mut out,
            );
            assert_eq!(out, vec![Piece::Bad { len: len as i64 }]);
            assert!(s.poisoned());
            s.push(&encode(b"ignored again"), &mut out);
            assert_eq!(out.len(), 1);
        }
    }
}
