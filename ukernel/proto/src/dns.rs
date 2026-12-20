//! DNS validation and control-channel payloads, without transport or platform APIs.
//! Normative bytes are shared with Ctl.Dns in `fixtures/dns/samples.txt`.

use crate::ctl::{Header, Kind, Value};

pub const PORT: u16 = 53;
pub const QUERY_MAX: usize = 1024;
pub const ANSWER_MAX: usize = 16384;
pub const UDP_MIN: usize = 512;
pub const UDP_MAX: usize = 4096;
pub const TIMEOUT_MS: u64 = 5000;
pub const OP: &str = "dns-query";
pub const SERVFAIL: u8 = 2;
pub const FORMERR: u8 = 1;
pub const REFUSED: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    Short,
    Long,
    Response,
    Opcode,
    Qdcount,
    Counts,
    Name,
    Opt,
    Trailing,
    Notresponse,
}

impl Bad {
    pub fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Long => "long",
            Self::Response => "response",
            Self::Opcode => "opcode",
            Self::Qdcount => "qdcount",
            Self::Counts => "counts",
            Self::Name => "name",
            Self::Opt => "opt",
            Self::Trailing => "trailing",
            Self::Notresponse => "notresponse",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub question_end: usize,
    pub udp_limit: usize,
}

fn word(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub fn check_query(q: &[u8]) -> Result<Query, Bad> {
    if q.len() < 12 {
        return Err(Bad::Short);
    }
    if q.len() > QUERY_MAX {
        return Err(Bad::Long);
    }
    if q[2] & 0x80 != 0 {
        return Err(Bad::Response);
    }
    if (q[2] >> 3) & 15 != 0 {
        return Err(Bad::Opcode);
    }
    if word(q, 4) != 1 {
        return Err(Bad::Qdcount);
    }
    let ar = word(q, 10);
    if word(q, 6) != 0 || word(q, 8) != 0 || ar > 1 {
        return Err(Bad::Counts);
    }
    let mut at = 12;
    loop {
        let len = usize::from(*q.get(at).ok_or(Bad::Name)?);
        at += 1;
        if len & 0xc0 != 0 || len > q.len() - at {
            return Err(Bad::Name);
        }
        at += len;
        if at - 12 > 255 {
            return Err(Bad::Name);
        }
        if len == 0 {
            break;
        }
    }
    if q.len() - at < 4 {
        return Err(Bad::Name);
    }
    let question_end = at + 4;
    let udp_limit = if ar == 0 {
        if question_end != q.len() {
            return Err(Bad::Trailing);
        }
        UDP_MIN
    } else {
        at = question_end;
        if q.len() - at < 11 || q[at] != 0 || word(q, at + 1) != 41 {
            return Err(Bad::Opt);
        }
        if at + 11 + usize::from(word(q, at + 9)) != q.len() {
            return Err(Bad::Opt);
        }
        usize::from(word(q, at + 3)).clamp(UDP_MIN, UDP_MAX)
    };
    Ok(Query {
        id: word(q, 0),
        question_end,
        udp_limit,
    })
}

fn header(id: u16, byte2: u8, byte3: u8, question: bool) -> Vec<u8> {
    let mut out = vec![0; 12];
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2] = byte2;
    out[3] = byte3;
    out[5] = u8::from(question);
    out
}

/// Caller supplies the query and its successful validation result.
pub fn error_reply(q: &[u8], query: &Query, rcode: u8) -> Vec<u8> {
    let mut out = header(
        query.id,
        0x80 | (q[2] & 1),
        0x80 | (q[3] & 0x10) | (rcode & 15),
        true,
    );
    out.extend_from_slice(&q[12..query.question_end]);
    out
}

pub fn formerr(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 || q[2] & 0x80 != 0 {
        return None;
    }
    Some(header(
        word(q, 0),
        0x80 | (q[2] & 0x79),
        0x80 | FORMERR,
        false,
    ))
}

/// Caller supplies the original query and its successful validation result.
pub fn fit_answer(q: &[u8], query: &Query, a: &[u8], udp: bool) -> Result<Vec<u8>, Bad> {
    if a.len() < 12 {
        return Err(Bad::Short);
    }
    if a.len() > ANSWER_MAX {
        return Err(Bad::Long);
    }
    if a[2] & 0x80 == 0 {
        return Err(Bad::Notresponse);
    }
    if udp && a.len() > query.udp_limit {
        let mut out = header(query.id, a[2] | 2, a[3], true);
        out.extend_from_slice(&q[12..query.question_end]);
        Ok(out)
    } else {
        let mut out = a.to_vec();
        out[..2].copy_from_slice(&query.id.to_be_bytes());
        Ok(out)
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let a = c[0];
        let b = c.get(1).copied().unwrap_or(0);
        let d = c.get(2).copied().unwrap_or(0);
        out.push(B64[usize::from(a >> 2)] as char);
        out.push(B64[usize::from((a & 3) << 4 | b >> 4)] as char);
        out.push(if c.len() > 1 {
            B64[usize::from((b & 15) << 2 | d >> 6)] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[usize::from(d & 63)] as char
        } else {
            '='
        });
    }
    out
}

fn digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    for (i, c) in s.as_bytes().chunks(4).enumerate() {
        let a = digit(c[0])?;
        let b = digit(c[1])?;
        let last = (i + 1) * 4 == s.len();
        out.push(a << 2 | b >> 4);
        if c[2] == b'=' {
            if !last || c[3] != b'=' || b & 15 != 0 {
                return None;
            }
        } else {
            let d = digit(c[2])?;
            out.push(b << 4 | d >> 2);
            if c[3] == b'=' {
                if !last || d & 3 != 0 {
                    return None;
                }
            } else {
                out.push(d << 6 | digit(c[3])?);
            }
        }
    }
    Some(out)
}

pub fn query_request(id: i64, q: &[u8]) -> Header {
    Header::request(id, OP, vec![("q".into(), Value::Str(b64_encode(q)))])
}

pub fn answer_of(reply: &Header) -> Result<Vec<u8>, i32> {
    const EPROTO: i32 = 71; // Linux EPROTO, without a libc dependency.
    const EIO: i32 = 5; // Linux EIO.
    match reply.kind {
        Kind::Reply { ok: false } => Err(match reply.get("errno").and_then(Value::as_i64) {
            Some(n @ 1..=4095) => n as i32,
            _ => EIO,
        }),
        Kind::Reply { ok: true }
            if reply.fields.len() == 3
                && ["id", "ok", "a"].iter().all(|k| reply.get(k).is_some()) =>
        {
            let a = reply
                .get("a")
                .and_then(Value::as_str)
                .and_then(b64_decode)
                .ok_or(EPROTO)?;
            if (12..=ANSWER_MAX).contains(&a.len()) {
                Ok(a)
            } else {
                Err(EPROTO)
            }
        }
        _ => Err(EPROTO),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::{decode_frame, encode_frame};

    fn hex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn frame(s: &str) -> Header {
        let b = hex(s);
        let (h, used) = decode_frame(&b).unwrap();
        assert_eq!(used, b.len());
        assert_eq!(encode_frame(&h).unwrap(), b);
        h
    }

    // Mirror Java's receiving contract to check every shared request sample here too.
    fn query_of(h: &Header) -> Option<Vec<u8>> {
        if !matches!(&h.kind, Kind::Request { op } if op == OP)
            || h.fields.len() != 3
            || !["id", "op", "q"].iter().all(|k| h.get(k).is_some())
        {
            return None;
        }
        let q = b64_decode(h.get("q")?.as_str()?)?;
        check_query(&q).ok()?;
        Some(q)
    }

    #[test]
    fn dns_shared_samples() {
        let mut count = 0;
        for line in include_str!("../../../loader/app/test/fixtures/dns/samples.txt").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            count += 1;
            let p: Vec<_> = line.split_whitespace().collect();
            match p[0] {
                "query" => {
                    let result = check_query(&hex(p[3]));
                    if p[1] == "ok" {
                        assert_eq!(
                            result.unwrap(),
                            Query {
                                id: p[4].parse().unwrap(),
                                question_end: p[5].parse().unwrap(),
                                udp_limit: p[6].parse().unwrap()
                            },
                            "sample {count}"
                        );
                    } else {
                        assert_eq!(result.unwrap_err().name(), p[2], "sample {count}");
                    }
                }
                "error" => {
                    let q = hex(p[2]);
                    assert_eq!(
                        error_reply(&q, &check_query(&q).unwrap(), p[1].parse().unwrap()),
                        hex(p[3]),
                        "sample {count}"
                    );
                }
                "formerr" => assert_eq!(
                    formerr(&hex(p[1])),
                    if p[2] == "-" { None } else { Some(hex(p[2])) },
                    "sample {count}"
                ),
                "fit" => {
                    let off = usize::from(p[1] == "bad");
                    let q = hex(p[2 + off]);
                    let a = hex(p[4 + off]);
                    let before = (q.clone(), a.clone());
                    let result = fit_answer(&q, &check_query(&q).unwrap(), &a, p[3 + off] == "1");
                    assert_eq!((q, a), before);
                    if off == 0 {
                        assert_eq!(result.unwrap(), hex(p[5]), "sample {count}");
                    } else {
                        assert_eq!(result.unwrap_err().name(), p[2], "sample {count}");
                    }
                }
                "b64" => {
                    if p[1] == "ok" {
                        let b = hex(p[2]);
                        let s = String::from_utf8(hex(p[3])).unwrap();
                        assert_eq!(b64_encode(&b), s, "sample {count}");
                        assert_eq!(b64_decode(&s), Some(b), "sample {count}");
                    } else {
                        assert_eq!(
                            b64_decode(&String::from_utf8(hex(p[2])).unwrap()),
                            None,
                            "sample {count}"
                        );
                    }
                }
                "request" => {
                    if p[1] == "ok" {
                        let q = hex(p[3]);
                        assert_eq!(
                            encode_frame(&query_request(p[2].parse().unwrap(), &q)).unwrap(),
                            hex(p[4])
                        );
                        assert_eq!(query_of(&frame(p[4])), Some(q));
                    } else {
                        assert_eq!(query_of(&frame(p[2])), None, "sample {count}");
                    }
                }
                "answer" => {
                    if p[1] == "ok" {
                        let a = hex(p[3]);
                        let mut h = Header::ok(p[2].parse().unwrap());
                        h.fields.push(("a".into(), Value::Str(b64_encode(&a))));
                        assert_eq!(encode_frame(&h).unwrap(), hex(p[4]));
                        assert_eq!(answer_of(&frame(p[4])), Ok(a));
                    } else {
                        assert_eq!(
                            answer_of(&frame(p[3])),
                            Err(p[2].parse().unwrap()),
                            "sample {count}"
                        );
                    }
                }
                _ => panic!("unknown sample {count}"),
            }
        }
        assert_eq!(count, 110);
    }

    #[test]
    fn dns_constants_and_headers() {
        assert_eq!(
            (PORT, QUERY_MAX, ANSWER_MAX, UDP_MIN, UDP_MAX, TIMEOUT_MS),
            (53, 1024, 16384, 512, 4096, 5000)
        );
        assert_eq!((OP, SERVFAIL, FORMERR, REFUSED), ("dns-query", 2, 1, 5));
        let q = hex("123401ff00010000000000000000010001");
        let query = check_query(&q).unwrap();
        assert_eq!(
            &error_reply(&q, &query, SERVFAIL)[..12],
            &hex("123481920001000000000000")
        );
        assert_eq!(
            &error_reply(&q, &query, REFUSED)[..12],
            &hex("123481950001000000000000")
        );
        assert_eq!(answer_of(&Header::err(1, 13)), Err(13));
        assert_eq!(answer_of(&Header::err(1, -1)), Err(5));
        for n in 0..=256 {
            let b: Vec<_> = (0..n).map(|v| v as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&b)), Some(b));
        }
    }
}
