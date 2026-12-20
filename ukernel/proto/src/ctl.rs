//! The control-channel frame layer from docs/12 §6.2, without socket or fd I/O.
//! `loader/app/test/fixtures/ctl/samples.txt` contains the normative byte samples
//! shared with Ctl.java; it specifies validation order and canonical JSON encoding.

use std::collections::{BTreeMap, HashSet};

pub const FRAME_MAX: usize = 65536;
pub const DEPTH_MAX: usize = 16;
pub const ID_MAX: i64 = (1 << 53) - 1;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Object(fields) => lookup(fields, key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

fn lookup<'a>(fields: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    fields.iter().find(|(name, _)| name == key).map(|(_, v)| v)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    Short,
    Length,
    Newline,
    Utf8,
    Json,
    Object,
    Depth,
    Id,
    Kind,
    Fd,
}

impl ErrorClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Length => "length",
            Self::Newline => "newline",
            Self::Utf8 => "utf8",
            Self::Json => "json",
            Self::Object => "object",
            Self::Depth => "depth",
            Self::Id => "id",
            Self::Kind => "kind",
            Self::Fd => "fd",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Request { op: String },
    Reply { ok: bool },
    Event { name: String },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub id: i64,
    pub kind: Kind,
    pub fd: bool,
    pub fields: Vec<(String, Value)>,
}

impl Header {
    /// Arguments are appended in order; callers supply valid ids and argument keys.
    pub fn request(id: i64, op: &str, args: Vec<(String, Value)>) -> Header {
        let mut fields = vec![
            ("id".into(), Value::Int(id)),
            ("op".into(), Value::Str(op.into())),
        ];
        fields.extend(args);
        let fd = lookup(&fields, "fd")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Header {
            id,
            kind: Kind::Request { op: op.into() },
            fd,
            fields,
        }
    }

    pub fn ok(id: i64) -> Header {
        Header {
            id,
            kind: Kind::Reply { ok: true },
            fd: false,
            fields: vec![
                ("id".into(), Value::Int(id)),
                ("ok".into(), Value::Bool(true)),
            ],
        }
    }

    pub fn ok_fd(id: i64) -> Header {
        let mut header = Self::ok(id);
        header.fd = true;
        header.fields.push(("fd".into(), Value::Bool(true)));
        header
    }

    pub fn err(id: i64, errno: i32) -> Header {
        Header {
            id,
            kind: Kind::Reply { ok: false },
            fd: false,
            fields: vec![
                ("id".into(), Value::Int(id)),
                ("ok".into(), Value::Bool(false)),
                ("errno".into(), Value::Int(i64::from(errno))),
                ("error".into(), Value::Str(errno_name(errno).into())),
            ],
        }
    }

    /// Arguments follow the id and event name, as with `request`.
    pub fn event(name: &str, args: Vec<(String, Value)>) -> Header {
        let mut fields = vec![
            ("id".into(), Value::Int(0)),
            ("event".into(), Value::Str(name.into())),
        ];
        fields.extend(args);
        let fd = lookup(&fields, "fd")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Header {
            id: 0,
            kind: Kind::Event { name: name.into() },
            fd,
            fields,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        lookup(&self.fields, key)
    }

    pub fn to_value(&self) -> Value {
        Value::Object(self.fields.clone())
    }
}

/// Parse strict JSON, allowing only spaces and tabs as token whitespace.
pub fn parse_json(text: &[u8]) -> Result<Value, ErrorClass> {
    let text = std::str::from_utf8(text).map_err(|_| ErrorClass::Utf8)?;
    let mut parser = Parser { text, pos: 0 };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.pos != text.len() {
        return Err(ErrorClass::Json);
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn require(&mut self, byte: u8) -> Result<(), ErrorClass> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(ErrorClass::Json)
        }
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    // depth counts containing arrays/objects, so the first container has depth 1.
    fn value(&mut self, depth: usize) -> Result<Value, ErrorClass> {
        self.whitespace();
        match self.peek() {
            Some(b'{' | b'[') if depth == DEPTH_MAX => Err(ErrorClass::Depth),
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(Value::Str),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            _ => Err(ErrorClass::Json),
        }
    }

    fn literal(&mut self, token: &str, value: Value) -> Result<Value, ErrorClass> {
        if !self.text[self.pos..].starts_with(token) {
            return Err(ErrorClass::Json);
        }
        self.pos += token.len();
        Ok(value)
    }

    fn object(&mut self, depth: usize) -> Result<Value, ErrorClass> {
        self.pos += 1;
        let mut fields = Vec::new();
        let mut keys = HashSet::new();
        self.whitespace();
        if self.eat(b'}') {
            return Ok(Value::Object(fields));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            if !keys.insert(key.clone()) {
                return Err(ErrorClass::Json);
            }
            self.whitespace();
            self.require(b':')?;
            fields.push((key, self.value(depth)?));
            self.whitespace();
            if self.eat(b'}') {
                return Ok(Value::Object(fields));
            }
            self.require(b',')?;
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ErrorClass> {
        self.pos += 1;
        let mut values = Vec::new();
        self.whitespace();
        if self.eat(b']') {
            return Ok(Value::Array(values));
        }
        loop {
            values.push(self.value(depth)?);
            self.whitespace();
            if self.eat(b']') {
                return Ok(Value::Array(values));
            }
            self.require(b',')?;
        }
    }

    fn string(&mut self) -> Result<String, ErrorClass> {
        self.require(b'"')?;
        let mut value = String::new();
        loop {
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(value);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let escaped = self.peek().ok_or(ErrorClass::Json)?;
                    self.pos += 1;
                    value.push(match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{08}',
                        b'f' => '\u{0c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let first = self.hex_quad()?;
                            let code = match first {
                                0xd800..=0xdbff => {
                                    self.require(b'\\')?;
                                    self.require(b'u')?;
                                    let second = self.hex_quad()?;
                                    if !(0xdc00..=0xdfff).contains(&second) {
                                        return Err(ErrorClass::Json);
                                    }
                                    0x10000 + ((first - 0xd800) << 10) + second - 0xdc00
                                }
                                0xdc00..=0xdfff => return Err(ErrorClass::Json),
                                _ => first,
                            };
                            char::from_u32(code).ok_or(ErrorClass::Json)?
                        }
                        _ => return Err(ErrorClass::Json),
                    });
                }
                None | Some(0..=0x1f) => return Err(ErrorClass::Json),
                Some(_) => {
                    // UTF-8 was checked up front; pos always points to a char boundary.
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or(ErrorClass::Json)?;
                    self.pos += ch.len_utf8();
                    value.push(ch);
                }
            }
        }
    }

    fn hex_quad(&mut self) -> Result<u32, ErrorClass> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(byte @ b'0'..=b'9') => byte - b'0',
                Some(byte @ b'a'..=b'f') => byte - b'a' + 10,
                Some(byte @ b'A'..=b'F') => byte - b'A' + 10,
                _ => return Err(ErrorClass::Json),
            };
            self.pos += 1;
            value = (value << 4) | u32::from(digit);
        }
        Ok(value)
    }

    fn digits(&mut self) -> Result<(), ErrorClass> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == start {
            Err(ErrorClass::Json)
        } else {
            Ok(())
        }
    }

    fn number(&mut self) -> Result<Value, ErrorClass> {
        let start = self.pos;
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        let mut integer = true;
        if self.eat(b'.') {
            integer = false;
            self.digits()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            integer = false;
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
        }
        let text = &self.text[start..self.pos];
        if integer {
            if let Ok(value) = text.parse::<i64>() {
                return Ok(Value::Int(value));
            }
        }
        let value = text.parse::<f64>().map_err(|_| ErrorClass::Json)?;
        if !value.is_finite() {
            return Err(ErrorClass::Json);
        }
        Ok(Value::Float(value))
    }
}

/// Encode in field order; non-finite floats are represented by JSON null.
pub fn encode_json(v: &Value) -> Vec<u8> {
    let mut text = String::new();
    write_value(v, &mut text);
    text.into_bytes()
}

fn write_string(value: &str, text: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    text.push('"');
    for ch in value.chars() {
        match ch {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\u{08}' => text.push_str("\\b"),
            '\u{0c}' => text.push_str("\\f"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            '\t' => text.push_str("\\t"),
            '\0'..='\u{1f}' => {
                let byte = ch as usize;
                text.push_str("\\u00");
                text.push(HEX[byte >> 4] as char);
                text.push(HEX[byte & 15] as char);
            }
            _ => text.push(ch),
        }
    }
    text.push('"');
}

fn write_value(value: &Value, text: &mut String) {
    match value {
        Value::Null => text.push_str("null"),
        Value::Bool(value) => text.push_str(if *value { "true" } else { "false" }),
        Value::Int(value) => text.push_str(&value.to_string()),
        Value::Float(value) if !value.is_finite() => text.push_str("null"),
        Value::Float(value) => {
            let number = value.to_string();
            text.push_str(&number);
            if !number.contains(['.', 'e', 'E']) {
                text.push_str(".0");
            }
        }
        Value::Str(value) => write_string(value, text),
        Value::Array(values) => {
            text.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    text.push(',');
                }
                write_value(value, text);
            }
            text.push(']');
        }
        Value::Object(fields) => {
            text.push('{');
            for (index, (key, value)) in fields.iter().enumerate() {
                if index != 0 {
                    text.push(',');
                }
                write_string(key, text);
                text.push(':');
                write_value(value, text);
            }
            text.push('}');
        }
    }
}

pub fn classify(v: Value) -> Result<Header, ErrorClass> {
    let fields = match v {
        Value::Object(fields) => fields,
        _ => return Err(ErrorClass::Object),
    };
    let id = lookup(&fields, "id")
        .and_then(Value::as_i64)
        .filter(|id| (0..=ID_MAX).contains(id))
        .ok_or(ErrorClass::Id)?;
    let op = lookup(&fields, "op");
    let ok = lookup(&fields, "ok");
    let event = lookup(&fields, "event");
    let kind = match (id, op, ok, event) {
        (1.., Some(Value::Str(op)), None, None) if !op.is_empty() => {
            Kind::Request { op: op.clone() }
        }
        (1.., None, Some(Value::Bool(ok)), None) => Kind::Reply { ok: *ok },
        (0, None, None, Some(Value::Str(name))) if !name.is_empty() => {
            Kind::Event { name: name.clone() }
        }
        _ => return Err(ErrorClass::Kind),
    };
    let fd = match lookup(&fields, "fd") {
        None => false,
        Some(Value::Bool(fd)) => *fd,
        _ => return Err(ErrorClass::Fd),
    };
    Ok(Header {
        id,
        kind,
        fd,
        fields,
    })
}

/// The stored fields are the wire representation, as with `Header::to_value`.
pub fn encode_frame(h: &Header) -> Result<Vec<u8>, ErrorClass> {
    let mut json = encode_json(&h.to_value());
    if json.len() >= FRAME_MAX {
        return Err(ErrorClass::Length);
    }
    json.push(b'\n');
    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&(json.len() as u32).to_le_bytes());
    frame.extend_from_slice(&json);
    Ok(frame)
}

pub fn decode_frame(buf: &[u8]) -> Result<(Header, usize), ErrorClass> {
    let prefix = buf.get(..4).ok_or(ErrorClass::Short)?;
    let length = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
    if !(2..=FRAME_MAX).contains(&length) {
        return Err(ErrorClass::Length);
    }
    let consumed = 4 + length;
    let body = buf.get(4..consumed).ok_or(ErrorClass::Short)?;
    if body[length - 1] != b'\n'
        || body[..length - 1]
            .iter()
            .any(|b| matches!(b, b'\r' | b'\n'))
    {
        return Err(ErrorClass::Newline);
    }
    let value = parse_json(&body[..length - 1])?;
    Ok((classify(value)?, consumed))
}

#[derive(Default)]
pub struct FrameReader {
    buffer: Vec<u8>,
    error: Option<ErrorClass>,
}

impl FrameReader {
    pub fn new() -> FrameReader {
        Self::default()
    }

    /// Once poisoned, further bytes are ignored.
    pub fn push(&mut self, data: &[u8]) {
        if self.error.is_none() {
            self.buffer.extend_from_slice(data);
        }
    }

    // This is an incremental decoder: None means incomplete, rather than end of stream.
    pub fn next(&mut self) -> Option<Result<Header, ErrorClass>> {
        if let Some(error) = self.error {
            return Some(Err(error));
        }
        match decode_frame(&self.buffer) {
            Ok((header, consumed)) => {
                self.buffer.drain(..consumed);
                Some(Ok(header))
            }
            Err(ErrorClass::Short) => None,
            Err(error) => {
                self.error = Some(error);
                Some(Err(error))
            }
        }
    }

    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

pub fn errno_name(errno: i32) -> &'static str {
    match errno {
        1 => "EPERM",
        2 => "ENOENT",
        4 => "EINTR",
        5 => "EIO",
        9 => "EBADF",
        11 => "EAGAIN",
        12 => "ENOMEM",
        13 => "EACCES",
        16 => "EBUSY",
        17 => "EEXIST",
        20 => "ENOTDIR",
        21 => "EISDIR",
        22 => "EINVAL",
        27 => "EFBIG",
        28 => "ENOSPC",
        32 => "EPIPE",
        36 => "ENAMETOOLONG",
        38 => "ENOSYS",
        40 => "ELOOP",
        71 => "EPROTO",
        93 => "EPROTONOSUPPORT",
        95 => "EOPNOTSUPP",
        98 => "EADDRINUSE",
        101 => "ENETUNREACH",
        104 => "ECONNRESET",
        110 => "ETIMEDOUT",
        111 => "ECONNREFUSED",
        113 => "EHOSTUNREACH",
        125 => "ECANCELED",
        _ => "EUNKNOWN",
    }
}

pub struct IdPairs<T> {
    next_id: i64,
    pairs: BTreeMap<i64, T>,
}

impl<T> Default for IdPairs<T> {
    fn default() -> Self {
        Self {
            next_id: 1,
            pairs: BTreeMap::new(),
        }
    }
}

impl<T> IdPairs<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc(&mut self, value: T) -> i64 {
        loop {
            let id = self.next_id;
            self.next_id = if id == ID_MAX { 1 } else { id + 1 };
            if let std::collections::btree_map::Entry::Vacant(entry) = self.pairs.entry(id) {
                entry.insert(value);
                return id;
            }
        }
    }

    pub fn take(&mut self, id: i64) -> Option<T> {
        self.pairs.remove(&id)
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// Return outstanding pairs in ascending id order, retaining the allocation cursor.
    pub fn drain(&mut self) -> Vec<(i64, T)> {
        std::mem::take(&mut self.pairs).into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLES: &str = include_str!("../../../loader/app/test/fixtures/ctl/samples.txt");

    fn samples() -> impl Iterator<Item = [&'static str; 4]> {
        SAMPLES.lines().filter_map(|line| {
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut parts = line.splitn(4, ' ');
            Some([
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
            ])
        })
    }

    fn unhex(hex: &str) -> Vec<u8> {
        if hex == "-" {
            return Vec::new();
        }
        assert_eq!(hex.len() % 2, 0);
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn sample_frame(name: &str) -> Vec<u8> {
        let sample = samples().find(|s| s[0] == "frame" && s[1] == name).unwrap();
        unhex(sample[2])
    }

    fn raw_frame(body: &[u8]) -> Vec<u8> {
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn shared_samples() {
        for [tag, name, hex, expected] in samples() {
            let bytes = unhex(hex);
            let mut reader = FrameReader::new();
            match tag {
                "frame" => {
                    let (header, consumed) = decode_frame(&bytes).expect(name);
                    assert_eq!(consumed, bytes.len(), "{name}");
                    assert_eq!(
                        encode_json(&header.to_value()),
                        expected.as_bytes(),
                        "{name}"
                    );
                    let mut canonical = expected.as_bytes().to_vec();
                    canonical.push(b'\n');
                    if bytes[4..] == canonical {
                        assert_eq!(encode_frame(&header).unwrap(), bytes, "{name}");
                    }
                    for (index, byte) in bytes.iter().enumerate() {
                        reader.push(&[*byte]);
                        assert_eq!(reader.buffered(), index + 1, "{name}");
                        if index + 1 == bytes.len() {
                            assert_eq!(reader.next(), Some(Ok(header.clone())), "{name}");
                        } else {
                            assert_eq!(
                                decode_frame(&bytes[..=index]),
                                Err(ErrorClass::Short),
                                "{name}"
                            );
                            assert_eq!(reader.next(), None, "{name}");
                        }
                    }
                    assert_eq!(reader.buffered(), 0, "{name}");
                    assert_eq!(reader.next(), None, "{name}");
                }
                "bad" => {
                    let error = decode_frame(&bytes).expect_err(name);
                    assert_eq!(error.name(), expected, "{name}");
                    reader.push(&bytes);
                    if expected == "short" {
                        assert_eq!(error, ErrorClass::Short, "{name}");
                        assert_eq!(reader.next(), None, "{name}");
                    } else {
                        assert_eq!(reader.next(), Some(Err(error)), "{name}");
                    }
                }
                _ => panic!("unknown sample tag: {tag}"),
            }
        }
    }

    #[test]
    fn constructors_match_samples() {
        let cases = [
            ("reply-fd", Header::ok_fd(1)),
            ("reply-err", Header::err(7, 111)),
            (
                "hello",
                Header::event(
                    "hello",
                    vec![
                        ("version".into(), Value::Int(1)),
                        ("pid".into(), Value::Int(4242)),
                    ],
                ),
            ),
            (
                "open-local",
                Header::request(
                    1,
                    "open-local",
                    vec![
                        ("proto".into(), Value::Str("tcp".into())),
                        ("port".into(), Value::Int(5555)),
                    ],
                ),
            ),
        ];
        for (name, header) in cases {
            assert_eq!(encode_frame(&header).unwrap(), sample_frame(name), "{name}");
            assert_eq!(classify(header.to_value()), Ok(header), "{name}");
        }
        for header in [
            Header::ok(23),
            Header::event("e", vec![("fd".into(), Value::Bool(true))]),
            Header::request(2, "x", vec![("fd".into(), Value::Bool(false))]),
        ] {
            assert_eq!(
                decode_frame(&encode_frame(&header).unwrap()).unwrap().0,
                header
            );
        }
    }

    #[test]
    fn concatenated_and_partial_frames() {
        let first = sample_frame("hello");
        let second = sample_frame("reply-fd");
        let joined = [first.as_slice(), second.as_slice()].concat();
        let mut reader = FrameReader::new();
        reader.push(&joined);
        assert_eq!(reader.next(), Some(Ok(decode_frame(&first).unwrap().0)));
        assert_eq!(reader.buffered(), second.len());
        assert_eq!(reader.next(), Some(Ok(decode_frame(&second).unwrap().0)));
        assert_eq!(reader.next(), None);
        assert_eq!(reader.buffered(), 0);
        assert_eq!(decode_frame(&joined).unwrap().1, first.len());

        reader.push(&joined[..first.len() + 5]);
        assert!(reader.next().unwrap().is_ok());
        assert_eq!(reader.next(), None);
        assert_eq!(reader.buffered(), 5);
        reader.push(&second[5..]);
        assert_eq!(reader.next(), Some(Ok(decode_frame(&second).unwrap().0)));
    }

    #[test]
    fn frame_length_boundaries() {
        let header = Header::event("e", vec![("text".into(), Value::Str(String::new()))]);
        let overhead = encode_json(&header.to_value()).len() + 1;
        let make =
            |length| Header::event("e", vec![("text".into(), Value::Str("x".repeat(length)))]);
        let header = make(FRAME_MAX - overhead);
        let frame = encode_frame(&header).unwrap();
        assert_eq!(frame.len(), 4 + FRAME_MAX);
        assert_eq!(&frame[..4], &(FRAME_MAX as u32).to_le_bytes());
        assert_eq!(decode_frame(&frame), Ok((header, frame.len())));
        assert_eq!(
            encode_frame(&make(FRAME_MAX - overhead + 1)),
            Err(ErrorClass::Length)
        );
        assert_eq!(encode_frame(&make(FRAME_MAX * 2)), Err(ErrorClass::Length));
        assert_eq!(decode_frame(&[0, 0, 0, 0]), Err(ErrorClass::Length));
        assert_eq!(decode_frame(&[1, 0, 1, 0]), Err(ErrorClass::Length));
        // N = 2 is allowed at the framing layer, before object classification.
        assert_eq!(decode_frame(&raw_frame(b"0\n")), Err(ErrorClass::Object));
    }

    #[test]
    fn reader_remains_poisoned() {
        for error in [ErrorClass::Length, ErrorClass::Json] {
            let bytes = if error == ErrorClass::Length {
                vec![0, 0, 0, 0]
            } else {
                raw_frame(b"?\n")
            };
            let mut reader = FrameReader::new();
            reader.push(&bytes);
            assert_eq!(reader.next(), Some(Err(error)));
            reader.push(&sample_frame("hello"));
            for _ in 0..3 {
                assert_eq!(reader.next(), Some(Err(error)));
            }
        }
    }

    #[test]
    fn json_numbers() {
        for (text, value) in [
            ("0", Value::Int(0)),
            ("-0", Value::Int(0)),
            ("9223372036854775807", Value::Int(i64::MAX)),
            ("-9223372036854775808", Value::Int(i64::MIN)),
            ("9223372036854775808", Value::Float(9223372036854775808.0)),
            ("-9223372036854775809", Value::Float(-9223372036854775809.0)),
            ("1.0", Value::Float(1.0)),
            ("-0.0", Value::Float(-0.0)),
            ("1E+2", Value::Float(100.0)),
            ("-2.5e-2", Value::Float(-0.025)),
            ("1e-9999", Value::Float(0.0)),
        ] {
            assert_eq!(parse_json(text.as_bytes()), Ok(value), "{text}");
        }
        for text in [
            "", "-", "+1", "01", "-01", ".1", "1.", "1e", "1e+", "1e-", "1e+-2", "--1", "1e9999",
            "NaN", "inf", "0x10", "1 2",
        ] {
            assert_eq!(parse_json(text.as_bytes()), Err(ErrorClass::Json), "{text}");
        }
        for number in [
            0.0,
            -0.0,
            1.0,
            -1.5,
            1e100,
            1e-100,
            f64::MAX,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
        ] {
            let encoded = encode_json(&Value::Float(number));
            let parsed = parse_json(&encoded).unwrap();
            assert_eq!(parsed, Value::Float(number));
            if number == 0.0 {
                match parsed {
                    Value::Float(value) => {
                        assert_eq!(value.is_sign_negative(), number.is_sign_negative())
                    }
                    _ => unreachable!(),
                }
            }
        }
        assert_eq!(encode_json(&Value::Float(1.0)), b"1.0");
        for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(encode_json(&Value::Float(number)), b"null");
        }
    }

    #[test]
    fn json_strings_and_unicode() {
        let escaped = br#""\"\\\/\b\f\n\r\t\u0000\u001F\u00e9\uD83D\uDE00""#;
        let value = Value::Str("\"\\/\u{08}\u{0c}\n\r\t\0\u{1f}é😀".into());
        assert_eq!(parse_json(escaped), Ok(value.clone()));
        assert_eq!(
            encode_json(&value),
            "\"\\\"\\\\/\\b\\f\\n\\r\\t\\u0000\\u001fé😀\"".as_bytes()
        );
        let controls: String = (0..=0x1f)
            .map(|code| char::from_u32(code).unwrap())
            .collect();
        let controls = Value::Str(controls);
        assert_eq!(parse_json(&encode_json(&controls)), Ok(controls));
        for text in [
            r#""\uDC00""#,
            r#""\uD800""#,
            r#""\uD800\u0041""#,
            r#""\uD800x""#,
            r#""\uD800\uDBFF""#,
            r#""\uZZZZ""#,
            r#""\u123""#,
            r#""\x01""#,
            "\"unterminated",
            "\"\\",
            "\"a\0b\"",
            "\"a\tb\"",
        ] {
            assert_eq!(
                parse_json(text.as_bytes()),
                Err(ErrorClass::Json),
                "{text:?}"
            );
        }
        assert_eq!(parse_json(b"\"\xff\""), Err(ErrorClass::Utf8));
        let raw = Value::Str("客户机/\u{7f}😀\u{2028}".into());
        assert_eq!(parse_json(&encode_json(&raw)), Ok(raw));
    }

    #[test]
    fn json_structure_and_duplicates() {
        for text in [
            "[1,]",
            "{\"a\":1,}",
            "{a:1}",
            "{\"a\" 1}",
            "[1 2]",
            "truefalse",
            "{}x",
            "{}\n",
            "\r{}",
            "[\n]",
            "\u{feff}{}",
            "[true,\u{a0}false]",
            r#"{"a":1,"a":2}"#,
            r#"{"a":{},"b":{"x":1,"\u0078":2}}"#,
            r#"[{"x":1,"x":2}]"#,
            r#"{"é":1,"\u00e9":2}"#,
        ] {
            assert_eq!(
                parse_json(text.as_bytes()),
                Err(ErrorClass::Json),
                "{text:?}"
            );
        }
        let text = b" \t{\"z\":true,\"a\": [null, false, {}, []]}\t ";
        let parsed = parse_json(text).unwrap();
        assert_eq!(
            encode_json(&parsed),
            br#"{"z":true,"a":[null,false,{},[]]}"#
        );
        assert!(parse_json(br#"{"a":{"x":1},"b":{"x":2}}"#).is_ok());
        for containers in [DEPTH_MAX, DEPTH_MAX + 1] {
            let text = format!("{}0{}", "[".repeat(containers), "]".repeat(containers));
            if containers == DEPTH_MAX {
                assert!(parse_json(text.as_bytes()).is_ok());
            } else {
                assert_eq!(parse_json(text.as_bytes()), Err(ErrorClass::Depth));
            }
            let text = format!(
                "{}null{}",
                "{\"x\":".repeat(containers),
                "}".repeat(containers)
            );
            if containers == DEPTH_MAX {
                assert!(parse_json(text.as_bytes()).is_ok());
            } else {
                assert_eq!(parse_json(text.as_bytes()), Err(ErrorClass::Depth));
            }
        }
    }

    #[test]
    fn classification_and_validation_order() {
        for (json, expected) in [
            ("[]", ErrorClass::Object),
            (r#"{"id":null,"op":"x","fd":1}"#, ErrorClass::Id),
            (r#"{"id":9007199254740992,"ok":true}"#, ErrorClass::Id),
            (r#"{"id":1e0,"ok":true}"#, ErrorClass::Id),
            (r#"{"id":1,"op":false,"fd":1}"#, ErrorClass::Kind),
            (r#"{"id":0,"event":""}"#, ErrorClass::Kind),
            (r#"{"id":0,"event":true}"#, ErrorClass::Kind),
            (r#"{"id":0,"ok":true}"#, ErrorClass::Kind),
            (r#"{"id":1,"op":"x","event":null}"#, ErrorClass::Kind),
            (r#"{"id":1,"ok":false,"op":null}"#, ErrorClass::Kind),
            (r#"{"id":0,"event":"e","ok":null}"#, ErrorClass::Kind),
            (r#"{"id":1,"ok":true,"fd":null}"#, ErrorClass::Fd),
        ] {
            assert_eq!(
                classify(parse_json(json.as_bytes()).unwrap()),
                Err(expected),
                "{json}"
            );
        }
        let mut header = Header::ok(ID_MAX);
        header.fields.push(("fd".into(), Value::Bool(false)));
        assert_eq!(classify(header.to_value()), Ok(header));
        // Earlier framing checks win even if later layers are also invalid.
        assert_eq!(decode_frame(&raw_frame(b"\xffx")), Err(ErrorClass::Newline));
        assert_eq!(
            decode_frame(&raw_frame(b"\xff\n\n")),
            Err(ErrorClass::Newline)
        );
        assert_eq!(decode_frame(&raw_frame(b"?\xff\n")), Err(ErrorClass::Utf8));
        assert_eq!(
            decode_frame(&raw_frame(b"{\"id\":-1,}\n")),
            Err(ErrorClass::Json)
        );
    }

    #[test]
    fn value_accessors() {
        let value = parse_json(br#"{"s":"x","n":3,"b":true}"#).unwrap();
        assert_eq!(value.get("s").and_then(Value::as_str), Some("x"));
        assert_eq!(value.get("n").and_then(Value::as_i64), Some(3));
        assert_eq!(value.get("b").and_then(Value::as_bool), Some(true));
        assert_eq!(value.get("absent"), None);
        assert_eq!(value.as_str(), None);
        assert_eq!(value.as_i64(), None);
        assert_eq!(value.as_bool(), None);
        assert_eq!(Value::Int(1).get("x"), None);
        assert_eq!(Value::Float(1.0).as_i64(), None);
        assert_eq!(
            Header::err(7, 111).get("error").and_then(Value::as_str),
            Some("ECONNREFUSED")
        );
    }

    #[test]
    fn id_pairs_allocate_take_wrap_skip_and_drain() {
        let mut pairs = IdPairs::new();
        assert!(pairs.is_empty());
        assert_eq!(pairs.alloc("one"), 1);
        assert_eq!(pairs.alloc("two"), 2);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs.take(2), Some("two"));
        assert_eq!(pairs.take(2), None);
        assert_eq!(pairs.take(0), None);
        assert_eq!(pairs.take(-1), None);
        assert_eq!(pairs.alloc("three"), 3);
        pairs.next_id = ID_MAX;
        assert_eq!(pairs.alloc("max"), ID_MAX);
        // Wrap past occupied 1, reusing the freed 2.
        assert_eq!(pairs.alloc("two again"), 2);
        pairs.next_id = ID_MAX;
        assert_eq!(pairs.alloc("four"), 4);
        assert_eq!(
            pairs.drain(),
            vec![
                (1, "one"),
                (2, "two again"),
                (3, "three"),
                (4, "four"),
                (ID_MAX, "max")
            ]
        );
        assert!(pairs.is_empty());
        assert_eq!(pairs.len(), 0);
        assert!(pairs.drain().is_empty());
        assert_eq!(pairs.alloc("five"), 5);
    }

    #[test]
    fn linux_errno_names() {
        for (errno, expected) in [
            (1, "EPERM"),
            (2, "ENOENT"),
            (4, "EINTR"),
            (5, "EIO"),
            (9, "EBADF"),
            (11, "EAGAIN"),
            (12, "ENOMEM"),
            (13, "EACCES"),
            (16, "EBUSY"),
            (17, "EEXIST"),
            (20, "ENOTDIR"),
            (21, "EISDIR"),
            (22, "EINVAL"),
            (27, "EFBIG"),
            (28, "ENOSPC"),
            (32, "EPIPE"),
            (36, "ENAMETOOLONG"),
            (38, "ENOSYS"),
            (40, "ELOOP"),
            (71, "EPROTO"),
            (93, "EPROTONOSUPPORT"),
            (95, "EOPNOTSUPP"),
            (98, "EADDRINUSE"),
            (101, "ENETUNREACH"),
            (104, "ECONNRESET"),
            (110, "ETIMEDOUT"),
            (111, "ECONNREFUSED"),
            (113, "EHOSTUNREACH"),
            (125, "ECANCELED"),
            (0, "EUNKNOWN"),
            (-1, "EUNKNOWN"),
            (3, "EUNKNOWN"),
            (i32::MAX, "EUNKNOWN"),
        ] {
            assert_eq!(errno_name(errno), expected);
        }
    }
}
