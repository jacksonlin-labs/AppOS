//! `pipe:appos.agent` v1, pure logic without I/O. The pipe has no authentication:
//! any guest process can impersonate the agent. Hosts accept only the guest whitelist,
//! canonicalize validated messages with `encode_guest`, and disconnect on the first BAD.
//!
//! Wire specification (both directions): a u32 little-endian length N followed by N
//! payload bytes, with 1 <= N <= MSG_MAX (1024). Arbitrary chunking, including split
//! prefixes, is allowed; the reader buffers at most 4 + MSG_MAX bytes. A bad length or
//! payload poisons the reader permanently. Errors contain reasons, never payload text.
//! Payloads are strict UTF-8, contain no raw LF (0x0a), CR (0x0d), or NUL, and are
//! exactly one JSON object, without duplicate keys, with container depth <= 4.
//! Key sets must match exactly; integers have no fraction or exponent.
//!
//! Guest -> host whitelist, in canonical key order:
//! - {"type":"hello","version":V}, integer V in 1..=2147483647.
//! - {"type":"net-state","registered":B,"validated":B}, JSON booleans.
//! Host -> guest, in canonical key order:
//! - {"type":"net","up":true,"metered":B,"mtu":M}, integer M in 1280..=65535.
//! - {"type":"net","up":false}.
//! - {"type":"probe","http":S1,"https":S2}. Each string is empty (delete the
//!   setting, use the image default) or <= 512 UTF-8 bytes, beginning with http://
//!   for S1 or https:// for S2. After the scheme only ASCII 0x21..=0x7e is allowed,
//!   excluding quote and backslash. The host before the first slash must be nonempty.
//! - {"type":"scan","path":P} and {"type":"delete","path":P}.
//!   P is a volume-relative UTF-8 path of 1..=768 bytes, with no empty, dot or
//!   dot-dot components. The first component is a 1..=5 digit ASCII user id,
//!   without leading zeroes except "0". Controls below 0x20, DEL, quote and
//!   backslash are forbidden; other UTF-8 and spaces are allowed.
//! - {"type":"scan-all"}, requesting a full-volume rescan.
//! Unknown types, missing/extra keys, or wrong JSON types are BAD. Encoders emit the
//! key orders above without whitespace and return complete frames, with no newline.
//! Host encodings must also fit MSG_MAX. Shared normative bytes are in
//! `loader/app/test/fixtures/agent/samples.txt`.

use crate::ctl::{parse_json, Value};

pub const PIPE: &str = "appos.agent";
pub const MSG_MAX: usize = 1024;
pub const URL_MAX: usize = 512;
pub const MEDIA_PATH_MAX: usize = 768;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestMsg {
    Hello { version: u32 },
    NetState { registered: bool, validated: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMsg {
    NetUp { metered: bool, mtu: u16 },
    NetDown,
    Probe { http: String, https: String },
    Scan { path: String },
    Delete { path: String },
    ScanAll,
}

/// Safe one-line log reasons; never include the untrusted payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    Length(u32),
    Utf8,
    Control,
    Json,
    Schema,
}

/// Fixed-capacity incremental reader; no payload-dependent buffer allocation.
pub struct GuestReader {
    bytes: [u8; 4 + MSG_MAX],
    have: usize,
    length: usize,
    poisoned: bool,
}

impl Default for GuestReader {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestReader {
    pub fn new() -> Self {
        Self {
            bytes: [0; 4 + MSG_MAX],
            have: 0,
            length: 0,
            poisoned: false,
        }
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<Result<GuestMsg, Bad>>) {
        while !data.is_empty() && !self.poisoned {
            let target = if self.have < 4 { 4 } else { 4 + self.length };
            let take = (target - self.have).min(data.len());
            self.bytes[self.have..self.have + take].copy_from_slice(&data[..take]);
            self.have += take;
            data = &data[take..];
            if self.have < 4 {
                continue;
            }
            if self.length == 0 {
                let n = u32::from_le_bytes(self.bytes[..4].try_into().unwrap());
                if n == 0 || n > MSG_MAX as u32 {
                    self.poisoned = true;
                    out.push(Err(Bad::Length(n)));
                    return;
                }
                self.length = n as usize;
            }
            if self.have == 4 + self.length {
                let result = decode_guest_payload(&self.bytes[4..self.have]);
                self.poisoned = result.is_err();
                out.push(result);
                self.have = 0;
                self.length = 0;
            }
        }
    }
}

fn object(payload: &[u8]) -> Result<Value, Bad> {
    if payload.is_empty() || payload.len() > MSG_MAX {
        return Err(Bad::Length(payload.len() as u32));
    }
    std::str::from_utf8(payload).map_err(|_| Bad::Utf8)?;
    if payload.iter().any(|b| matches!(b, 0 | 10 | 13)) {
        return Err(Bad::Control);
    }
    // Bound nesting before invoking the shared strict JSON parser (whose own cap is 16).
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for &b in payload {
        if quoted {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = false;
            }
        } else {
            match b {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 4 {
                        return Err(Bad::Json);
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => (),
            }
        }
    }
    let v = parse_json(payload).map_err(|_| Bad::Json)?;
    if !matches!(v, Value::Object(_)) {
        return Err(Bad::Json);
    }
    Ok(v)
}

fn keys(v: &Value, expected: &[&str]) -> bool {
    matches!(v, Value::Object(fields) if fields.len() == expected.len()
        && expected.iter().all(|key| v.get(key).is_some()))
}

pub fn decode_guest_payload(payload: &[u8]) -> Result<GuestMsg, Bad> {
    let v = object(payload)?;
    match v.get("type").and_then(Value::as_str) {
        Some("hello") if keys(&v, &["type", "version"]) => {
            match v.get("version").and_then(Value::as_i64) {
                Some(version @ 1..=2147483647) => Ok(GuestMsg::Hello {
                    version: version as u32,
                }),
                _ => Err(Bad::Schema),
            }
        }
        Some("net-state") if keys(&v, &["type", "registered", "validated"]) => {
            match (
                v.get("registered").and_then(Value::as_bool),
                v.get("validated").and_then(Value::as_bool),
            ) {
                (Some(registered), Some(validated)) => Ok(GuestMsg::NetState {
                    registered,
                    validated,
                }),
                _ => Err(Bad::Schema),
            }
        }
        _ => Err(Bad::Schema),
    }
}

fn frame(text: String) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4 + text.len());
    bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// Canonical frame. Caller supplies a validated message; invalid versions panic.
pub fn encode_guest(m: &GuestMsg) -> Vec<u8> {
    frame(match m {
        GuestMsg::Hello { version } => {
            assert!((1..=2147483647).contains(version));
            format!(r#"{{"type":"hello","version":{version}}}"#)
        }
        GuestMsg::NetState {
            registered,
            validated,
        } => {
            format!(r#"{{"type":"net-state","registered":{registered},"validated":{validated}}}"#)
        }
    })
}

pub fn probe_url_ok(https: bool, s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > URL_MAX {
        return false;
    }
    let scheme = if https { "https://" } else { "http://" };
    let Some(rest) = s.strip_prefix(scheme) else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('/')
        && rest
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// A volume-relative media path whose canonical JSON needs no escaping.
pub fn media_path_ok(p: &str) -> bool {
    if p.is_empty()
        || p.len() > MEDIA_PATH_MAX
        || p.bytes()
            .any(|b| b < 0x20 || matches!(b, 0x7f | b'"' | b'\\'))
    {
        return false;
    }
    let mut parts = p.split('/');
    let user = parts.next().unwrap();
    !user.is_empty()
        && user.len() <= 5
        && user.bytes().all(|b| b.is_ascii_digit())
        && (user == "0" || !user.starts_with('0'))
        && parts.all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Keep a valid path, or its nearest valid ancestor below the user root.
pub fn media_path_fallback(p: &str) -> Option<String> {
    if media_path_ok(p) {
        return Some(p.into());
    }
    for (end, _) in p.rmatch_indices('/') {
        let prefix = &p[..end];
        if prefix.len() <= MEDIA_PATH_MAX && prefix.contains('/') && media_path_ok(prefix) {
            return Some(prefix.into());
        }
    }
    None
}

/// Invalid MTU, URL, path, or an aggregate payload above MSG_MAX returns None.
pub fn encode_host(m: &HostMsg) -> Option<Vec<u8>> {
    let text = match m {
        HostMsg::NetUp { metered, mtu } => {
            if *mtu < 1280 {
                return None;
            }
            format!(r#"{{"type":"net","up":true,"metered":{metered},"mtu":{mtu}}}"#)
        }
        HostMsg::NetDown => r#"{"type":"net","up":false}"#.into(),
        HostMsg::Probe { http, https } => {
            if !probe_url_ok(false, http) || !probe_url_ok(true, https) {
                return None;
            }
            format!(r#"{{"type":"probe","http":"{http}","https":"{https}"}}"#)
        }
        HostMsg::Scan { path } | HostMsg::Delete { path } => {
            if !media_path_ok(path) {
                return None;
            }
            let kind = if matches!(m, HostMsg::Scan { .. }) {
                "scan"
            } else {
                "delete"
            };
            format!(r#"{{"type":"{kind}","path":"{path}"}}"#)
        }
        HostMsg::ScanAll => r#"{"type":"scan-all"}"#.into(),
    };
    if text.len() > MSG_MAX {
        None
    } else {
        Some(frame(text))
    }
}

pub fn decode_host_payload(payload: &[u8]) -> Result<HostMsg, Bad> {
    let v = object(payload)?;
    match v.get("type").and_then(Value::as_str) {
        Some("net") => match v.get("up").and_then(Value::as_bool) {
            Some(false) if keys(&v, &["type", "up"]) => Ok(HostMsg::NetDown),
            Some(true) if keys(&v, &["type", "up", "metered", "mtu"]) => {
                match (
                    v.get("metered").and_then(Value::as_bool),
                    v.get("mtu").and_then(Value::as_i64),
                ) {
                    (Some(metered), Some(mtu @ 1280..=65535)) => Ok(HostMsg::NetUp {
                        metered,
                        mtu: mtu as u16,
                    }),
                    _ => Err(Bad::Schema),
                }
            }
            _ => Err(Bad::Schema),
        },
        Some("probe") if keys(&v, &["type", "http", "https"]) => {
            match (
                v.get("http").and_then(Value::as_str),
                v.get("https").and_then(Value::as_str),
            ) {
                (Some(http), Some(https))
                    if probe_url_ok(false, http) && probe_url_ok(true, https) =>
                {
                    Ok(HostMsg::Probe {
                        http: http.into(),
                        https: https.into(),
                    })
                }
                _ => Err(Bad::Schema),
            }
        }
        Some(kind @ ("scan" | "delete")) if keys(&v, &["type", "path"]) => {
            match v.get("path").and_then(Value::as_str) {
                Some(path) if media_path_ok(path) => Ok(if kind == "scan" {
                    HostMsg::Scan { path: path.into() }
                } else {
                    HostMsg::Delete { path: path.into() }
                }),
                _ => Err(Bad::Schema),
            }
        }
        Some("scan-all") if keys(&v, &["type"]) => Ok(HostMsg::ScanAll),
        _ => Err(Bad::Schema),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn reason(b: Bad) -> &'static str {
        match b {
            Bad::Length(_) => "length",
            Bad::Utf8 => "utf8",
            Bad::Control => "control",
            Bad::Json => "json",
            Bad::Schema => "schema",
        }
    }

    #[test]
    fn agent_shared_samples() {
        let mut count = 0;
        let mut media_count = 0;
        for line in include_str!("../../../loader/app/test/fixtures/agent/samples.txt").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            count += 1;
            let p: Vec<_> = line.split_whitespace().collect();
            let input = hex(p[3]);
            match (p[0], p[1]) {
                ("guest", status) => {
                    let mut reader = GuestReader::new();
                    let mut out = Vec::new();
                    for b in &input {
                        reader.push(&[*b], &mut out);
                    }
                    assert_eq!(out.len(), 1, "{line}");
                    if status == "ok" {
                        let m = out[0].as_ref().unwrap();
                        assert_eq!(encode_guest(m), hex(p[4]), "{line}");
                        assert_eq!(decode_guest_payload(&input[4..]), Ok(m.clone()));
                        assert!(!reader.poisoned());
                    } else {
                        assert_eq!(status, "bad");
                        assert_eq!(reason(*out[0].as_ref().unwrap_err()), p[2], "{line}");
                        assert!(reader.poisoned());
                        reader.push(&encode_guest(&GuestMsg::Hello { version: 1 }), &mut out);
                        assert_eq!(out.len(), 1);
                    }
                }
                ("host", "ok") => {
                    assert_eq!(
                        u32::from_le_bytes(input[..4].try_into().unwrap()) as usize,
                        input.len() - 4
                    );
                    let m = decode_host_payload(&input[4..]).unwrap();
                    if matches!(
                        m,
                        HostMsg::Scan { .. } | HostMsg::Delete { .. } | HostMsg::ScanAll
                    ) {
                        media_count += 1;
                    }
                    assert_eq!(encode_host(&m).unwrap(), hex(p[4]), "{line}");
                    // Hosts must never accept host-originating message types from guests.
                    assert_eq!(decode_guest_payload(&input[4..]), Err(Bad::Schema));
                }
                ("host", "bad") => assert_eq!(
                    reason(decode_host_payload(&input[4..]).unwrap_err()),
                    p[2],
                    "{line}"
                ),
                _ => panic!("unknown sample: {line}"),
            }
        }
        assert!(count >= 30);
        assert_eq!(media_count, 5);
    }

    #[test]
    fn media_paths_and_fallbacks() {
        for path in ["0", "1", "99999", "10/a b", "0/图片/😀", "0/.../.a"] {
            assert!(media_path_ok(path), "{path}");
            assert_eq!(media_path_fallback(path), Some(path.into()));
        }
        for path in [
            "", "00", "01/a", "00000", "100000/a", "x/a", "١/a", "+1/a", "/0/a", "0/", "0//a",
            "0/.", "0/../a", "0/a\"b", "0/a\\b",
        ] {
            assert!(!media_path_ok(path), "{path}");
            for m in [
                HostMsg::Scan { path: path.into() },
                HostMsg::Delete { path: path.into() },
            ] {
                assert!(encode_host(&m).is_none());
            }
        }
        for c in (0u8..0x20).chain([0x7f]) {
            assert!(!media_path_ok(&format!("0/a{}b", c as char)));
        }
        for n in [767, 768, 769] {
            let path = format!("0/{}", "a".repeat(n - 2));
            assert_eq!(media_path_ok(&path), n <= MEDIA_PATH_MAX);
            let unicode = format!("0/{}{}", "é".repeat((n - 2) / 2), "a".repeat(n % 2));
            assert_eq!(unicode.len(), n);
            assert_eq!(media_path_ok(&unicode), n <= MEDIA_PATH_MAX);
        }
        for (path, expected) in [
            ("0/Download/a\"b.jpg", Some("0/Download")),
            ("0/a\\b", None),
            ("x/Download", None),
            ("0//a", None),
            ("0/Download//a", Some("0/Download")),
            ("0/Download/a/../b", Some("0/Download/a")),
            ("0/Download/a\n/b", Some("0/Download")),
        ] {
            assert_eq!(media_path_fallback(path).as_deref(), expected);
        }
        let ancestor = format!("0/{}", "é".repeat(383));
        assert_eq!(ancestor.len(), MEDIA_PATH_MAX);
        assert_eq!(
            media_path_fallback(&format!("{ancestor}/a/b")),
            Some(ancestor)
        );
        assert_eq!(media_path_fallback(&format!("0/{}", "a".repeat(769))), None);
        for m in [
            HostMsg::Scan { path: "0".into() },
            HostMsg::Delete { path: "0".into() },
            HostMsg::ScanAll,
        ] {
            let bytes = encode_host(&m).unwrap();
            assert_eq!(decode_host_payload(&bytes[4..]), Ok(m));
            assert_eq!(decode_guest_payload(&bytes[4..]), Err(Bad::Schema));
        }
    }

    #[test]
    fn agent_chunking_and_poison() {
        let messages = vec![
            GuestMsg::Hello { version: 3 },
            GuestMsg::NetState {
                registered: true,
                validated: false,
            },
            GuestMsg::Hello {
                version: 2147483647,
            },
        ];
        let stream: Vec<_> = messages.iter().flat_map(encode_guest).collect();
        let expected: Vec<_> = messages.into_iter().map(Ok).collect();
        for seed in 0..64u32 {
            let (mut rng, mut at) = (seed, 0);
            let mut reader = GuestReader::new();
            let mut out = Vec::new();
            while at < stream.len() {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                let n = if seed == 0 {
                    1
                } else {
                    (rng as usize % 19) + 1
                };
                let end = (at + n).min(stream.len());
                reader.push(&stream[at..end], &mut out);
                at = end;
            }
            assert_eq!(out, expected);
            assert!(!reader.poisoned());
        }
        for bad in [frame("{}".into()), 0u32.to_le_bytes().to_vec()] {
            let mut reader = GuestReader::new();
            let mut out = Vec::new();
            reader.push(&[bad, stream.clone()].concat(), &mut out);
            reader.push(&stream, &mut out);
            assert!(reader.poisoned());
            assert_eq!(out.len(), 1);
            assert!(out[0].is_err());
        }
    }

    #[test]
    fn agent_memory_and_boundaries() {
        for n in [0, 1025, u32::MAX] {
            let mut reader = GuestReader::new();
            let mut out = Vec::new();
            reader.push(&n.to_le_bytes()[..3], &mut out);
            assert!(out.is_empty());
            reader.push(&n.to_le_bytes()[3..], &mut out);
            assert_eq!(out, vec![Err(Bad::Length(n))]);
            assert_eq!(reader.have, 4);
            assert_eq!(reader.bytes.len(), 4 + MSG_MAX);
        }
        let mut payload = br#"{"type":"hello","version":1}"#.to_vec();
        payload.resize(MSG_MAX, b' ');
        assert_eq!(
            decode_guest_payload(&payload),
            Ok(GuestMsg::Hello { version: 1 })
        );
        let mut reader = GuestReader::new();
        let mut out = Vec::new();
        reader.push(&frame(String::from_utf8(payload).unwrap()), &mut out);
        assert_eq!(out, vec![Ok(GuestMsg::Hello { version: 1 })]);
        for https in [false, true] {
            let scheme = if https { "https://" } else { "http://" };
            let url = format!("{scheme}{}", "a".repeat(URL_MAX - scheme.len()));
            assert!(probe_url_ok(https, &url));
            assert!(!probe_url_ok(https, &(url + "a")));
            for tail in ["", "/path", "a b", "a\\b", "a\"b", "é", "a\n", "a\u{7f}"] {
                assert!(!probe_url_ok(https, &format!("{scheme}{tail}")));
            }
            assert!(probe_url_ok(https, ""));
        }
        assert!(encode_host(&HostMsg::NetUp {
            metered: false,
            mtu: 1279
        })
        .is_none());
        assert!(encode_host(&HostMsg::Probe {
            http: "http://x".into(),
            https: "ftp://x".into()
        })
        .is_none());
        assert!(encode_host(&HostMsg::Probe {
            http: format!("http://{}", "a".repeat(505)),
            https: format!("https://{}", "a".repeat(504))
        })
        .is_none());
    }
}
