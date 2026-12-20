//! File-transfer validation and control-channel payloads, without filesystem or fd I/O.
//! Paths are relative to `/data/media/0`; the service opens components separately.
//!
//! ```text
//! import   {"id":N,"op":"import","name":"<one name>","fd":true} + a readable fd (SCM_RIGHTS)
//!          → {"id":N,"ok":true,"name":"<the name written>","size":<bytes>}
//! list-dir {"id":N,"op":"list-dir","path":"<below /data/media/0; \"\" is itself>"}
//!          → {"id":N,"ok":true,"path":"<same>","entries":[{"name":"a","type":"d"},
//!             {"name":"b.jpg","type":"f","size":123,"mtime":1700000000000}],"more":false,"skipped":0}
//! export   {"id":N,"op":"export","path":"<below /data/media/0>"}
//!          → {"id":N,"ok":true,"fd":true,"name":"<last component>","size":<bytes>} + a read-only fd
//! ```

use crate::ctl::{encode_json, Header, Kind as HeaderKind, Value};

pub const NAME_MAX: usize = 255; // Bytes of one component.
pub const PATH_MAX: usize = 4096; // Bytes of a relative path.
pub const FILE_MAX: u64 = 1 << 31; // Bytes one import or export may carry.
pub const SEQ_MAX: u32 = 999; // "x (999).jpg" is the last candidate.
pub const LIST_READ_MAX: usize = 10_000; // Directory entries the service reads at most.
pub const LIST_BUDGET: usize = 60_000; // JSON bytes, less than ctl::FRAME_MAX.
pub const IMPORT_DIR: &str = "Download";
pub const LABEL: &str = "u:object_r:media_rw_data_file:s0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Empty,
    Dot,
    Absolute,
    EmptyComponent,
    Separator,
    Control,
    Hidden,
    NameTooLong,
    PathTooLong,
}

impl Reject {
    pub fn errno(self) -> i32 {
        match self {
            Self::NameTooLong | Self::PathTooLong => 36, // Linux ENAMETOOLONG.
            _ => 22,                                     // Linux EINVAL.
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Dot => "dot",
            Self::Absolute => "absolute",
            Self::EmptyComponent => "empty-component",
            Self::Separator => "separator",
            Self::Control => "control",
            Self::Hidden => "hidden",
            Self::NameTooLong => "name-too-long",
            Self::PathTooLong => "path-too-long",
        }
    }
}

pub fn check_name(name: &str) -> Result<(), Reject> {
    if name.is_empty() {
        return Err(Reject::Empty);
    }
    if name.len() > NAME_MAX {
        return Err(Reject::NameTooLong);
    }
    if name == "." || name == ".." {
        return Err(Reject::Dot);
    }
    if name.contains('/') || name.contains('\\') {
        return Err(Reject::Separator);
    }
    if name
        .chars()
        .any(|ch| matches!(ch, '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}'))
    {
        return Err(Reject::Control);
    }
    Ok(())
}

pub fn check_import_name(name: &str) -> Result<(), Reject> {
    check_name(name)?;
    if name.starts_with('.') {
        return Err(Reject::Hidden);
    }
    Ok(())
}

pub fn split_rel(path: &str) -> Result<Vec<&str>, Reject> {
    if path.is_empty() {
        return Ok(vec![]);
    }
    if path.len() > PATH_MAX {
        return Err(Reject::PathTooLong);
    }
    if path.starts_with('/') {
        return Err(Reject::Absolute);
    }
    path.split('/')
        .map(|part| {
            if part.is_empty() {
                return Err(Reject::EmptyComponent);
            }
            check_name(part)?;
            Ok(part)
        })
        .collect()
}

pub fn seq_name(name: &str, n: u32) -> Option<String> {
    if n == 0 {
        return Some(name.into());
    }
    if n > SEQ_MAX {
        return None;
    }
    let (stem, extension) = match name.rfind('.') {
        Some(at) if at > 0 && at + 1 < name.len() => name.split_at(at),
        _ => (name, ""),
    };
    let candidate = format!("{stem} ({n}){extension}");
    (candidate.len() <= NAME_MAX).then_some(candidate)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Link,
    Other,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Dir => "d",
            Self::File => "f",
            Self::Link => "l",
            Self::Other => "o",
        }
    }

    pub fn from_code(code: &str) -> Option<Kind> {
        match code {
            "d" => Some(Self::Dir),
            "f" => Some(Self::File),
            "l" => Some(Self::Link),
            "o" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ms: i64,
}

pub fn admit(raw: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(raw).ok()?;
    check_name(name).ok()?;
    Some(name.into())
}

pub fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|a, b| {
        (a.kind != Kind::Dir)
            .cmp(&(b.kind != Kind::Dir))
            .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
    });
}

pub fn import_reply(id: i64, name: &str, size: u64) -> Header {
    let mut header = Header::ok(id);
    header.fields.extend([
        ("name".into(), Value::Str(name.into())),
        ("size".into(), Value::Int(size as i64)),
    ]);
    header
}

pub fn export_reply(id: i64, name: &str, size: u64) -> Header {
    let mut header = Header::ok_fd(id);
    header.fields.extend([
        ("name".into(), Value::Str(name.into())),
        ("size".into(), Value::Int(size as i64)),
    ]);
    header
}

fn entry_value(entry: &Entry) -> Value {
    let mut fields = vec![
        ("name".into(), Value::Str(entry.name.clone())),
        ("type".into(), Value::Str(entry.kind.code().into())),
    ];
    if entry.kind == Kind::File {
        fields.extend([
            ("size".into(), Value::Int(entry.size as i64)),
            ("mtime".into(), Value::Int(entry.mtime_ms)),
        ]);
    }
    Value::Object(fields)
}

fn list_header(id: i64, path: &str, entries: Vec<Value>, more: bool, skipped: u64) -> Header {
    let mut header = Header::ok(id);
    header.fields.extend([
        ("path".into(), Value::Str(path.into())),
        ("entries".into(), Value::Array(entries)),
        ("more".into(), Value::Bool(more)),
        ("skipped".into(), Value::Int(skipped as i64)),
    ]);
    header
}

/// Keep the longest prefix that fits. The service supplies a validated path and
/// entries, and a skipped count bounded by LIST_READ_MAX.
pub fn list_reply(id: i64, path: &str, entries: &[Entry], skipped: u64) -> Header {
    // Count the empty envelope once, with the longer spelling, `more:false`.
    let mut length = encode_json(&list_header(id, path, vec![], false, skipped).to_value()).len();
    let mut values = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let value = entry_value(entry);
        let extra = encode_json(&value).len() + usize::from(!values.is_empty());
        let more = index + 1 < entries.len();
        if length + extra - usize::from(more) > LIST_BUDGET {
            break;
        }
        length += extra;
        values.push(value);
    }
    let more = values.len() < entries.len();
    let header = list_header(id, path, values, more, skipped);
    debug_assert!(encode_json(&header.to_value()).len() <= LIST_BUDGET);
    header
}

/// Non-file entries have no size or mtime on the wire; decode those as zero.
pub fn parse_list_reply(h: &Header) -> Option<(Vec<Entry>, bool, u64)> {
    if h.kind != (HeaderKind::Reply { ok: true }) || !h.get("ok")?.as_bool()? {
        return None;
    }
    h.get("id")?.as_i64()?;
    h.get("path")?.as_str()?;
    let more = h.get("more")?.as_bool()?;
    let skipped = u64::try_from(h.get("skipped")?.as_i64()?).ok()?;
    let Value::Array(values) = h.get("entries")? else {
        return None;
    };
    let mut entries = Vec::with_capacity(values.len());
    for value in values {
        let name = value.get("name")?.as_str()?;
        check_name(name).ok()?;
        let kind = Kind::from_code(value.get("type")?.as_str()?)?;
        let (size, mtime_ms) = if kind == Kind::File {
            (
                u64::try_from(value.get("size")?.as_i64()?).ok()?,
                value.get("mtime")?.as_i64()?,
            )
        } else {
            (0, 0)
        };
        entries.push(Entry {
            name: name.into(),
            kind,
            size,
            mtime_ms,
        });
    }
    Some((entries, more, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::{decode_frame, encode_frame, parse_json, FRAME_MAX, ID_MAX};

    fn entry(name: &str, kind: Kind) -> Entry {
        Entry {
            name: name.into(),
            kind,
            size: 0,
            mtime_ms: 0,
        }
    }

    fn set(header: &mut Header, key: &str, value: Value) {
        header.fields.iter_mut().find(|(k, _)| k == key).unwrap().1 = value;
    }

    #[test]
    fn reject_names_and_errnos() {
        for (reject, name, errno) in [
            (Reject::Empty, "empty", 22),
            (Reject::Dot, "dot", 22),
            (Reject::Absolute, "absolute", 22),
            (Reject::EmptyComponent, "empty-component", 22),
            (Reject::Separator, "separator", 22),
            (Reject::Control, "control", 22),
            (Reject::Hidden, "hidden", 22),
            (Reject::NameTooLong, "name-too-long", 36),
            (Reject::PathTooLong, "path-too-long", 36),
        ] {
            assert_eq!(reject.name(), name);
            assert_eq!(reject.errno(), errno);
        }
    }

    #[test]
    fn names_reject_empty_dot_and_separators() {
        for (name, reject) in [
            ("", Reject::Empty),
            (".", Reject::Dot),
            ("..", Reject::Dot),
            ("a/b", Reject::Separator),
            ("a\\b", Reject::Separator),
        ] {
            assert_eq!(check_name(name), Err(reject), "{name:?}");
        }
    }

    #[test]
    fn names_reject_controls() {
        for name in [
            "\0", "\u{1f}", "\u{7f}", "\u{80}", "\u{85}", "\u{9f}", "\t", "a\nb",
        ] {
            assert_eq!(check_name(name), Err(Reject::Control), "{name:?}");
        }
    }

    #[test]
    fn names_allow_unicode_spaces_and_leading_dots() {
        for name in [
            "中文 名.jpg",
            "😀",
            ".nomedia",
            "...",
            " ",
            "\u{a0}",
            "a\"b",
        ] {
            assert_eq!(check_name(name), Ok(()), "{name:?}");
        }
    }

    #[test]
    fn name_length_is_bytes() {
        assert_eq!(check_name(&"a".repeat(255)), Ok(()));
        assert_eq!(check_name(&"a".repeat(256)), Err(Reject::NameTooLong));
        let boundary = format!("{}中", "a".repeat(252));
        assert_eq!(boundary.len(), 255);
        assert_eq!(check_name(&boundary), Ok(()));
        assert_eq!(check_name(&(boundary + "a")), Err(Reject::NameTooLong));
        assert_eq!(check_name(&"😀".repeat(64)), Err(Reject::NameTooLong));
    }

    #[test]
    fn name_validation_order() {
        assert_eq!(
            check_name(&format!("/{}\n", "x".repeat(255))),
            Err(Reject::NameTooLong)
        );
        assert_eq!(check_name("/\n"), Err(Reject::Separator));
    }

    #[test]
    fn import_names_hide_only_after_name_validation() {
        assert_eq!(check_import_name(".hidden"), Err(Reject::Hidden));
        assert_eq!(check_import_name("a.jpg"), Ok(()));
        assert_eq!(check_import_name(".."), Err(Reject::Dot));
        assert_eq!(check_import_name(".a/b"), Err(Reject::Separator));
        assert_eq!(check_import_name(".\n"), Err(Reject::Control));
    }

    #[test]
    fn relative_paths_split() {
        assert_eq!(split_rel(""), Ok(vec![]));
        assert_eq!(split_rel("Download"), Ok(vec!["Download"]));
        assert_eq!(split_rel("Download/a.jpg"), Ok(vec!["Download", "a.jpg"]));
        assert_eq!(split_rel("中文/.nomedia"), Ok(vec!["中文", ".nomedia"]));
    }

    #[test]
    fn relative_paths_reject_unsafe_components() {
        for (path, reject) in [
            ("/data", Reject::Absolute),
            ("../x", Reject::Dot),
            ("Download/../..", Reject::Dot),
            ("a/./b", Reject::Dot),
            ("a//b", Reject::EmptyComponent),
            ("a/", Reject::EmptyComponent),
            ("a\\b", Reject::Separator),
            ("Download/\u{1}", Reject::Control),
        ] {
            assert_eq!(split_rel(path), Err(reject), "{path:?}");
        }
    }

    #[test]
    fn relative_path_length_and_priority() {
        assert_eq!(split_rel(&"a".repeat(4097)), Err(Reject::PathTooLong));
        assert_eq!(
            split_rel(&format!("/{}", "a".repeat(4096))),
            Err(Reject::PathTooLong)
        );
        assert_eq!(
            split_rel(&format!("Download/{}", "a".repeat(256))),
            Err(Reject::NameTooLong)
        );
        let boundary = "a/".repeat(2047) + "aa";
        assert_eq!(boundary.len(), PATH_MAX);
        assert!(split_rel(&boundary).is_ok());
        assert_eq!(split_rel(&(boundary + "a")), Err(Reject::PathTooLong));
    }

    #[test]
    fn sequence_names_split_only_a_real_extension() {
        for (name, n, expected) in [
            ("x.jpg", 1, "x (1).jpg"),
            ("x", 2, "x (2)"),
            ("a.tar.gz", 3, "a.tar (3).gz"),
            (".bashrc", 1, ".bashrc (1)"),
            ("x.", 1, "x. (1)"),
            ("中文.jpg", 1, "中文 (1).jpg"),
            (".a.jpg", 1, ".a (1).jpg"),
            ("x.jpg", 0, "x.jpg"),
            ("x.jpg", 999, "x (999).jpg"),
        ] {
            assert_eq!(seq_name(name, n).as_deref(), Some(expected));
        }
    }

    #[test]
    fn sequence_limits() {
        assert_eq!(seq_name("x", 1000), None);
        assert_eq!(seq_name("x", u32::MAX), None);
        assert_eq!(seq_name(&"a".repeat(252), 1), None);
        assert_eq!(seq_name(&"a".repeat(251), 1).unwrap().len(), 255);
        assert_eq!(seq_name(&format!("{}😀", "a".repeat(248)), 1), None);
        let unchanged = "a".repeat(256);
        assert_eq!(seq_name(&unchanged, 0), Some(unchanged));
    }

    #[test]
    fn admits_only_valid_utf8_names() {
        assert_eq!(admit(b"\xff"), None);
        assert_eq!(admit(b"a\n"), None);
        assert_eq!(admit(b"ok"), Some("ok".into()));
        assert_eq!(admit(b""), None);
        assert_eq!(admit(b".."), None);
        assert_eq!(admit(b"a/b"), None);
        assert_eq!(admit(&[b'a'; 256]), None);
        assert_eq!(admit(".中文😀".as_bytes()), Some(".中文😀".into()));
    }

    #[test]
    fn kind_codes() {
        for (kind, code) in [
            (Kind::Dir, "d"),
            (Kind::File, "f"),
            (Kind::Link, "l"),
            (Kind::Other, "o"),
        ] {
            assert_eq!(kind.code(), code);
            assert_eq!(Kind::from_code(code), Some(kind));
        }
        for code in ["", "D", "dir", "x"] {
            assert_eq!(Kind::from_code(code), None);
        }
    }

    #[test]
    fn sorts_directories_first_then_name_bytes() {
        let mut entries = vec![
            entry("中", Kind::File),
            entry("z", Kind::Dir),
            entry("a", Kind::Other),
            entry("A", Kind::File),
            entry("b", Kind::Link),
            entry("a", Kind::Dir),
        ];
        sort_entries(&mut entries);
        assert_eq!(
            entries,
            vec![
                entry("a", Kind::Dir),
                entry("z", Kind::Dir),
                entry("A", Kind::File),
                entry("a", Kind::Other),
                entry("b", Kind::Link),
                entry("中", Kind::File),
            ]
        );
    }

    #[test]
    fn import_reply_json() {
        let header = import_reply(7, "中文.jpg", 123);
        assert_eq!(
            encode_json(&header.to_value()),
            r#"{"id":7,"ok":true,"name":"中文.jpg","size":123}"#.as_bytes()
        );
        assert!(!header.fd);
    }

    #[test]
    fn export_reply_json_and_fd() {
        let header = export_reply(8, "a.jpg", FILE_MAX);
        assert_eq!(
            encode_json(&header.to_value()),
            br#"{"id":8,"ok":true,"fd":true,"name":"a.jpg","size":2147483648}"#
        );
        assert!(header.fd);
        assert_eq!(header.get("fd"), Some(&Value::Bool(true)));
    }

    #[test]
    fn small_list_round_trip_and_wire_fields() {
        let entries = vec![
            entry("a", Kind::Dir),
            Entry {
                name: "b.jpg".into(),
                kind: Kind::File,
                size: 123,
                mtime_ms: 1700000000000,
            },
            entry("c", Kind::Link),
            entry("d", Kind::Other),
        ];
        let header = list_reply(9, "Download", &entries, 2);
        assert_eq!(encode_json(&header.to_value()), br#"{"id":9,"ok":true,"path":"Download","entries":[{"name":"a","type":"d"},{"name":"b.jpg","type":"f","size":123,"mtime":1700000000000},{"name":"c","type":"l"},{"name":"d","type":"o"}],"more":false,"skipped":2}"#);
        assert_eq!(parse_list_reply(&header), Some((entries.clone(), false, 2)));
        let frame = encode_frame(&header).unwrap();
        let (decoded, used) = decode_frame(&frame).unwrap();
        assert_eq!(used, frame.len());
        assert_eq!(parse_list_reply(&decoded), Some((entries, false, 2)));
    }

    #[test]
    fn empty_list() {
        let header = list_reply(1, "", &[], 0);
        assert_eq!(
            encode_json(&header.to_value()),
            br#"{"id":1,"ok":true,"path":"","entries":[],"more":false,"skipped":0}"#
        );
        assert_eq!(parse_list_reply(&header), Some((vec![], false, 0)));
    }

    #[test]
    fn non_files_omit_and_reset_metadata() {
        for kind in [Kind::Dir, Kind::Link, Kind::Other] {
            let header = list_reply(
                1,
                "",
                &[Entry {
                    name: "a".into(),
                    kind,
                    size: 99,
                    mtime_ms: -9,
                }],
                0,
            );
            let Value::Array(values) = header.get("entries").unwrap() else {
                panic!()
            };
            assert!(values[0].get("size").is_none());
            assert!(values[0].get("mtime").is_none());
            assert_eq!(
                parse_list_reply(&header),
                Some((vec![entry("a", kind)], false, 0))
            );
        }
    }

    #[test]
    fn large_list_keeps_maximum_prefix_and_fits_frame() {
        let entries: Vec<_> = (0..5000)
            .map(|i| Entry {
                name: format!("{i:04}{}", "x".repeat(196)),
                kind: Kind::File,
                size: i as u64,
                mtime_ms: -1,
            })
            .collect();
        let header = list_reply(ID_MAX, "Download", &entries, 17);
        let (included, more, skipped) = parse_list_reply(&header).unwrap();
        assert!(more);
        assert_eq!(skipped, 17);
        assert!(!included.is_empty());
        assert!(included.len() < entries.len());
        assert_eq!(included, entries[..included.len()]);
        assert!(encode_json(&header.to_value()).len() <= LIST_BUDGET);
        assert!(LIST_BUDGET < FRAME_MAX);
        let frame = encode_frame(&header).unwrap();
        assert_eq!(decode_frame(&frame).unwrap().0, header);

        let mut extra = header.clone();
        let next = &entries[included.len()];
        let value = parse_json(
            format!(
                r#"{{"name":"{}","type":"f","size":{},"mtime":-1}}"#,
                next.name, next.size
            )
            .as_bytes(),
        )
        .unwrap();
        let (_, Value::Array(values)) = extra
            .fields
            .iter_mut()
            .find(|(k, _)| k == "entries")
            .unwrap()
        else {
            panic!()
        };
        values.push(value);
        assert!(encode_json(&extra.to_value()).len() > LIST_BUDGET);
    }

    #[test]
    fn list_budget_counts_json_escaping_and_path() {
        let entries: Vec<_> = (0..1000)
            .map(|_| entry(&"\"".repeat(200), Kind::Dir))
            .collect();
        let path = "\"".repeat(NAME_MAX);
        let header = list_reply(1, &path, &entries, 10_000);
        let (included, more, _) = parse_list_reply(&header).unwrap();
        assert!(more);
        let length = encode_json(&header.to_value()).len();
        assert!(length <= LIST_BUDGET);
        assert!(length + br#",{"name":"","type":"d"}"#.len() + 400 > LIST_BUDGET);
        assert_eq!(included, entries[..included.len()]);
    }

    #[test]
    fn list_budget_exact_boundary_and_more_spelling() {
        // Each entry is 200 bytes: 178 name bytes plus {"name":"","type":"d"}.
        let mut entries = vec![entry(&"x".repeat(178), Kind::Dir); 298];
        let header = list_reply(1, "", &entries, 0);
        let length = encode_json(&header.to_value()).len();
        let remaining = LIST_BUDGET - length;
        assert!(remaining > 23 && remaining <= 278);
        entries.push(entry(&"y".repeat(remaining - 23), Kind::Dir));
        let exact = list_reply(1, "", &entries, 0);
        assert_eq!(encode_json(&exact.to_value()).len(), LIST_BUDGET);
        assert_eq!(parse_list_reply(&exact), Some((entries.clone(), false, 0)));
        entries.last_mut().unwrap().name.push('y');
        let truncated = list_reply(1, "", &entries, 0);
        assert_eq!(
            parse_list_reply(&truncated).unwrap().0.len(),
            entries.len() - 1
        );
        // With another entry pending, `more:true` lets that extra byte fit.
        entries.push(entry("z", Kind::Dir));
        let truncated = list_reply(1, "", &entries, 0);
        assert_eq!(encode_json(&truncated.to_value()).len(), LIST_BUDGET);
        assert_eq!(
            parse_list_reply(&truncated),
            Some((entries[..entries.len() - 1].to_vec(), true, 0))
        );
    }

    #[test]
    fn list_parser_requires_envelope_fields_and_types() {
        let valid = list_reply(1, "", &[], 0);
        for key in ["id", "ok", "path", "entries", "more", "skipped"] {
            let mut header = valid.clone();
            header.fields.retain(|(k, _)| k != key);
            assert_eq!(parse_list_reply(&header), None, "missing {key}");
            let mut header = valid.clone();
            set(&mut header, key, Value::Null);
            assert_eq!(parse_list_reply(&header), None, "null {key}");
        }
        for (key, value) in [
            ("more", Value::Int(1)),
            ("skipped", Value::Int(-1)),
            ("skipped", Value::Float(0.0)),
            ("ok", Value::Bool(false)),
        ] {
            let mut header = valid.clone();
            set(&mut header, key, value);
            assert_eq!(parse_list_reply(&header), None);
        }
        let mut header = valid;
        header.kind = HeaderKind::Request {
            op: "list-dir".into(),
        };
        assert_eq!(parse_list_reply(&header), None);
        assert_eq!(parse_list_reply(&Header::err(1, 22)), None);
    }

    #[test]
    fn list_parser_rejects_bad_entries() {
        for json in [
            "null",
            "[]",
            "{}",
            r#"{"name":"a"}"#,
            r#"{"type":"d"}"#,
            r#"{"name":1,"type":"d"}"#,
            r#"{"name":"a","type":1}"#,
            r#"{"name":"a","type":"unknown"}"#,
            r#"{"name":"a/b","type":"d"}"#,
            r#"{"name":"","type":"d"}"#,
            r#"{"name":"..","type":"d"}"#,
            r#"{"name":"a\n","type":"d"}"#,
            r#"{"name":"a","type":"f","mtime":0}"#,
            r#"{"name":"a","type":"f","size":0}"#,
            r#"{"name":"a","type":"f","size":-1,"mtime":0}"#,
            r#"{"name":"a","type":"f","size":1.0,"mtime":0}"#,
            r#"{"name":"a","type":"f","size":0,"mtime":"0"}"#,
        ] {
            let mut header = list_reply(1, "", &[], 0);
            set(
                &mut header,
                "entries",
                Value::Array(vec![parse_json(json.as_bytes()).unwrap()]),
            );
            assert_eq!(parse_list_reply(&header), None, "{json}");
        }
        let mut header = list_reply(1, "", &[], 0);
        let value = Value::Object(vec![
            ("name".into(), Value::Str("a".repeat(256))),
            ("type".into(), Value::Str("d".into())),
        ]);
        set(&mut header, "entries", Value::Array(vec![value]));
        assert_eq!(parse_list_reply(&header), None);
    }

    #[test]
    fn file_metadata_integer_boundaries() {
        let entries = vec![Entry {
            name: ".nomedia".into(),
            kind: Kind::File,
            size: i64::MAX as u64,
            mtime_ms: i64::MIN,
        }];
        assert_eq!(
            parse_list_reply(&list_reply(1, "", &entries, 0)),
            Some((entries, false, 0))
        );
    }
}
