//! The image descriptor, `loader/app/res/raw/images.json` (docs/12 §7.1): which official
//! file, where Google serves it, how to know it, and what unpacking it must produce.
//! The shell App ships it; `appos-unpack extract --descriptor` and the service read it.
//! It is our own file, but it is parsed as strictly as anything from outside: a typo
//! must stop a build, not reach a user.
use crate::store::{hex, Header};
use crate::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// The store indexes whose first line the service checks before it reads a store
/// (`storecheck.rs` in the service): the image's tree, its APEX, its first stage.
pub const INDEXES: [&str; 3] = ["index.jsonl", "apex.jsonl", "ramdisk.jsonl"];
/// M6-01 (store format 2): the kernel's own files, what the image's `kernel-ranchu` holds
/// that the guest reads: its IKCONFIG, served as `/proc/config.gz`.
pub const KERNEL_INDEX: &str = "kernel.jsonl";
/// Every index an unpack writes, in the order `Image::indexes` holds their digests.
pub const DIGESTS: [&str; 4] = ["index.jsonl", "apex.jsonl", "ramdisk.jsonl", KERNEL_INDEX];
/// The zip members unpacking needs, each under `<abi>/`, in the descriptor's order.
pub const MEMBERS: [&str; 4] = ["build.prop", "ramdisk.img", "system.img", "kernel-ranchu"];
/// The only host the image and its manifest may come from (10 D2: official links only).
pub const OFFICIAL: &str = "https://dl.google.com/android/repository/";
/// The largest descriptor file read.
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Verified,
    Adapting,
    Untested,
}

/// One entry of the descriptor array. JSON keys are camelCase (`buildId`, `storeFormat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub id: String,
    pub api: u32,
    pub release: String,
    pub abi: String,
    pub url: String,
    pub size: u64,
    pub sha1: String,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub license: String,
    pub manifest: String,
    pub status: Status,
    /// The zip members unpacking needs, `<abi>/<file>` for each of `MEMBERS`, in order.
    pub members: Vec<String>,
    pub store_format: u32,
    /// The sha256 of each of `DIGESTS`, as the JSON object `"indexes"` keyed by file name.
    pub indexes: Option<[String; 4]>,
    pub verified_on: Option<Vec<String>>,
    pub issue: Option<String>,
}

impl Image {
    /// The header line every index of a store unpacked from this image starts with.
    pub fn header(&self) -> Result<Header> {
        Ok(Header {
            format: self.store_format,
            build: self
                .build_id
                .clone()
                .ok_or_else(|| field_error("buildId"))?,
        })
    }
}

/// The whole descriptor: a JSON array of 1..=64 entries with distinct ids, every entry
/// valid (see the rules on `validate`). Anything else is an error, never a partial list.
pub fn parse(text: &str) -> Result<Vec<Image>> {
    if text.len() > MAX_BYTES {
        return Err(bad("descriptor: exceeds MAX_BYTES"));
    }
    let mut parser = Parser { text, pos: 0 };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.pos != text.len() {
        return Err(bad("descriptor: trailing JSON content"));
    }
    let Json::Array(entries) = value else {
        return Err(bad("descriptor: expected array"));
    };
    if !(1..=64).contains(&entries.len()) {
        return Err(bad("descriptor: expected 1..=64 entries"));
    }
    let mut ids = BTreeSet::new();
    let mut images = Vec::new();
    for entry in entries {
        let image = validate(entry)?;
        if !ids.insert(image.id.clone()) {
            return Err(bad(format!("descriptor: duplicate id {}", image.id)));
        }
        images.push(image);
    }
    Ok(images)
}

/// `parse` of a file, refusing more than `MAX_BYTES`.
pub fn load(path: &Path) -> Result<Vec<Image>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(bad("descriptor: exceeds MAX_BYTES"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("descriptor: non UTF-8"))?;
    parse(text)
}

/// The entry named `id`, or the first when `id` is None. An unknown id is an error.
pub fn select<'a>(images: &'a [Image], id: Option<&str>) -> Result<&'a Image> {
    match id {
        None => images.first().ok_or_else(|| bad("descriptor: no images")),
        Some(id) => images
            .iter()
            .find(|image| image.id == id)
            .ok_or_else(|| bad(format!("descriptor: unknown id {id}"))),
    }
}

/// After an unpack: each of `DIGESTS` under `store` hashes to what `image` says
/// (docs/12 §7.4 step 3). The error names the first file that does not.
pub fn verify_indexes(image: &Image, store: &Path) -> Result<()> {
    let indexes = image
        .indexes
        .as_ref()
        .ok_or_else(|| field_error("indexes"))?;
    let mut buffer = [0; 64 * 1024];
    for (name, expected) in DIGESTS.iter().zip(indexes) {
        let mut file = File::open(store.join(name))?;
        let mut hash = Sha256::new();
        loop {
            let n = match file.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        if hex(&hash.finalize()) != *expected {
            return Err(bad(format!("index digest mismatch: {name}")));
        }
    }
    Ok(())
}

// The grammar deliberately has no signed, fractional or exponent numbers. Literal
// booleans and null are parsed, but no descriptor field accepts them.
#[derive(Debug, PartialEq, Eq)]
enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    String(String),
    Number(u64),
    Literal,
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

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        self.whitespace();
        match self.peek() {
            Some(b'{' | b'[') if depth >= 8 => Err(bad("descriptor: JSON depth exceeds 8")),
            Some(b'{') => {
                self.pos += 1;
                let mut fields = BTreeMap::new();
                self.whitespace();
                if !self.eat(b'}') {
                    loop {
                        self.whitespace();
                        let key = self.string()?;
                        self.whitespace();
                        if !self.eat(b':') {
                            return Err(bad("descriptor: expected JSON colon"));
                        }
                        let value = self.value(depth + 1)?;
                        if fields.insert(key.clone(), value).is_some() {
                            return Err(bad(format!("descriptor: duplicate key {key}")));
                        }
                        self.whitespace();
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(bad("descriptor: expected JSON object comma"));
                        }
                    }
                }
                Ok(Json::Object(fields))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut values = Vec::new();
                self.whitespace();
                if !self.eat(b']') {
                    loop {
                        values.push(self.value(depth + 1)?);
                        self.whitespace();
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(bad("descriptor: expected JSON array comma"));
                        }
                    }
                }
                Ok(Json::Array(values))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'0'..=b'9') => {
                let zero = self.peek() == Some(b'0');
                let mut number = 0u64;
                let mut digits = 0;
                while let Some(byte @ b'0'..=b'9') = self.peek() {
                    if zero && digits != 0 {
                        return Err(bad("descriptor: JSON leading zero"));
                    }
                    number = number
                        .checked_mul(10)
                        .and_then(|n| n.checked_add((byte - b'0') as u64))
                        .ok_or_else(|| bad("descriptor: JSON integer overflow"))?;
                    self.pos += 1;
                    digits += 1;
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    return Err(bad("descriptor: expected JSON unsigned integer"));
                }
                Ok(Json::Number(number))
            }
            Some(b't' | b'f' | b'n') => {
                for literal in ["true", "false", "null"] {
                    if self
                        .text
                        .get(self.pos..)
                        .is_some_and(|s| s.starts_with(literal))
                    {
                        self.pos += literal.len();
                        return Ok(Json::Literal);
                    }
                }
                Err(bad("descriptor: invalid JSON literal"))
            }
            _ => Err(bad("descriptor: expected JSON value")),
        }
    }

    fn hex_quad(&mut self) -> Result<u32> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(b @ b'0'..=b'9') => b - b'0',
                Some(b @ b'a'..=b'f') => b - b'a' + 10,
                Some(b @ b'A'..=b'F') => b - b'A' + 10,
                _ => return Err(bad("descriptor: invalid JSON unicode escape")),
            };
            self.pos += 1;
            code = code * 16 + digit as u32;
        }
        Ok(code)
    }

    fn string(&mut self) -> Result<String> {
        if !self.eat(b'"') {
            return Err(bad("descriptor: expected JSON string"));
        }
        let mut value = String::new();
        loop {
            match self.peek() {
                None => return Err(bad("descriptor: unclosed JSON string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(value);
                }
                Some(0..=0x1f) => return Err(bad("descriptor: JSON string control character")),
                Some(b'\\') => {
                    self.pos += 1;
                    let escaped = self
                        .peek()
                        .ok_or_else(|| bad("descriptor: unclosed JSON escape"))?;
                    self.pos += 1;
                    let ch = match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.hex_quad()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                if !self.eat(b'\\') || !self.eat(b'u') {
                                    return Err(bad("descriptor: missing JSON low surrogate"));
                                }
                                let low = self.hex_quad()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(bad("descriptor: invalid JSON low surrogate"));
                                }
                                code = 0x10000 + (code - 0xd800) * 0x400 + low - 0xdc00;
                            }
                            char::from_u32(code)
                                .ok_or_else(|| bad("descriptor: isolated JSON surrogate"))?
                        }
                        _ => return Err(bad("descriptor: invalid JSON escape")),
                    };
                    value.push(ch);
                }
                Some(_) => {
                    // `get` also checks the UTF-8 boundary, so malformed syntax can
                    // never turn a byte offset into a panicking string slice.
                    let ch = self
                        .text
                        .get(self.pos..)
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| bad("descriptor: invalid JSON string"))?;
                    self.pos += ch.len_utf8();
                    value.push(ch);
                }
            }
        }
    }
}

fn field_error(name: &str) -> std::io::Error {
    bad(format!("descriptor: {name}"))
}

fn string_field(fields: &mut BTreeMap<String, Json>, name: &str) -> Result<String> {
    match fields.remove(name) {
        Some(Json::String(value)) => Ok(value),
        _ => Err(field_error(name)),
    }
}

fn number_field(fields: &mut BTreeMap<String, Json>, name: &str) -> Result<u64> {
    match fields.remove(name) {
        Some(Json::Number(value)) => Ok(value),
        _ => Err(field_error(name)),
    }
}

fn conditional_field<T>(
    fields: &mut BTreeMap<String, Json>,
    name: &str,
    required: bool,
    parse: impl FnOnce(&mut BTreeMap<String, Json>, &str) -> Result<T>,
) -> Result<Option<T>> {
    if required || fields.contains_key(name) {
        parse(fields, name).map(Some)
    } else {
        Ok(None)
    }
}

fn strings_field(fields: &mut BTreeMap<String, Json>, name: &str) -> Result<Vec<String>> {
    let Some(Json::Array(values)) = fields.remove(name) else {
        return Err(field_error(name));
    };
    values
        .into_iter()
        .map(|value| match value {
            Json::String(value) => Ok(value),
            _ => Err(field_error(name)),
        })
        .collect()
}

fn indexes_field(fields: &mut BTreeMap<String, Json>, name: &str) -> Result<[String; 4]> {
    let Some(Json::Object(mut values)) = fields.remove(name) else {
        return Err(field_error(name));
    };
    if values.len() != DIGESTS.len() {
        return Err(field_error(name));
    }
    let mut indexes: [String; 4] = Default::default();
    for (file, digest) in DIGESTS.iter().zip(&mut indexes) {
        *digest = string_field(&mut values, file).map_err(|_| field_error(name))?;
        if !lower_hex(digest, 64) {
            return Err(field_error(name));
        }
    }
    Ok(indexes)
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_id(value: &str) -> bool {
    identifier(value, b".-")
}

fn identifier(value: &str, extra: &[u8]) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(&b))
}

fn official_url(value: &str, suffix: &str) -> bool {
    value.len() <= 512
        && value.ends_with(suffix)
        && value.strip_prefix(OFFICIAL).is_some_and(|path| {
            !path.contains("..")
                && !path.contains("//")
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        })
}

fn validate(value: Json) -> Result<Image> {
    let Json::Object(mut fields) = value else {
        return Err(bad("descriptor: entry must be object"));
    };
    const KEYS: [&str; 17] = [
        "id",
        "api",
        "release",
        "abi",
        "url",
        "size",
        "sha1",
        "sha256",
        "buildId",
        "license",
        "manifest",
        "status",
        "members",
        "storeFormat",
        "indexes",
        "verifiedOn",
        "issue",
    ];
    if let Some(key) = fields.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(field_error(key));
    }
    let id = string_field(&mut fields, "id")?;
    if !identifier(&id, b".-") {
        return Err(field_error("id"));
    }
    let api = number_field(&mut fields, "api")?;
    if !(1..=1000).contains(&api) {
        return Err(field_error("api"));
    }
    let release = string_field(&mut fields, "release")?;
    let abi = string_field(&mut fields, "abi")?;
    if abi != "arm64-v8a" {
        return Err(field_error("abi"));
    }
    let url = string_field(&mut fields, "url")?;
    if !official_url(&url, ".zip") {
        return Err(field_error("url"));
    }
    let size = number_field(&mut fields, "size")?;
    if !(1..=8 * 1024 * 1024 * 1024).contains(&size) {
        return Err(field_error("size"));
    }
    let sha1 = string_field(&mut fields, "sha1")?;
    if !lower_hex(&sha1, 40) {
        return Err(field_error("sha1"));
    }
    let license = string_field(&mut fields, "license")?;
    if !identifier(&license, b"-") {
        return Err(field_error("license"));
    }
    let manifest = string_field(&mut fields, "manifest")?;
    if !official_url(&manifest, ".xml") {
        return Err(field_error("manifest"));
    }
    let status = match string_field(&mut fields, "status")?.as_str() {
        "verified" => Status::Verified,
        "adapting" => Status::Adapting,
        "untested" => Status::Untested,
        _ => return Err(field_error("status")),
    };
    let members: Vec<_> = MEMBERS.iter().map(|file| format!("{abi}/{file}")).collect();
    if conditional_field(&mut fields, "members", false, strings_field)?
        .is_some_and(|listed| listed != members)
    {
        return Err(field_error("members"));
    }
    let store_format = number_field(&mut fields, "storeFormat")?;
    if store_format != crate::STORE_FORMAT as u64 {
        return Err(bad("descriptor: unsupported storeFormat"));
    }
    let verified = status == Status::Verified;
    let sha256 = conditional_field(&mut fields, "sha256", verified, string_field)?;
    if sha256
        .as_deref()
        .is_some_and(|digest| !lower_hex(digest, 64))
    {
        return Err(field_error("sha256"));
    }
    let build_id = conditional_field(&mut fields, "buildId", verified, string_field)?;
    if build_id.as_deref().is_some_and(|build| {
        !(1..=64).contains(&build.len())
            || !build
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }) {
        return Err(field_error("buildId"));
    }
    let indexes = conditional_field(&mut fields, "indexes", verified, indexes_field)?;
    let verified_on = conditional_field(&mut fields, "verifiedOn", verified, strings_field)?;
    let issue = conditional_field(
        &mut fields,
        "issue",
        status == Status::Adapting,
        string_field,
    )?;
    if issue
        .as_deref()
        .is_some_and(|url| !url.starts_with("https://"))
    {
        return Err(field_error("issue"));
    }
    Ok(Image {
        id,
        api: api as u32,
        release,
        abi,
        url,
        size,
        sha1,
        sha256,
        build_id,
        license,
        manifest,
        status,
        members,
        store_format: store_format as u32,
        indexes,
        verified_on,
        issue,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHIPPED: &str = include_str!("../../../loader/app/res/raw/images.json");

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                "../../../loader/app/test/fixtures/catalog/",
                $name,
                ".json"
            ))
        };
    }
    const WITH_MEMBERS: &str = fixture!("valid-members");

    #[test]
    fn descriptor_shipped_file() {
        let images = parse(SHIPPED).unwrap();
        assert_eq!(images.len(), 17);
        let image = select(&images, None).unwrap();
        assert_eq!(image.id, "aosp34-arm64-r04");
        assert_eq!(image.status, Status::Verified);
        assert_eq!((image.api, image.abi.as_str()), (34, "arm64-v8a"));
        assert_eq!(image.size, 705115396);
        assert_eq!(image.sha1, "d9f2011131919abe952814e041f16f317242c3fa");
        assert_eq!(image.build_id.as_deref(), Some("UE1A.230829.036.A1"));
        assert_eq!(image.store_format, STORE_FORMAT);
        assert_eq!(
            image.header().unwrap().line(),
            "{\"format\":3,\"build\":\"UE1A.230829.036.A1\"}"
        );
        assert_eq!(
            image.members,
            [
                "arm64-v8a/build.prop",
                "arm64-v8a/ramdisk.img",
                "arm64-v8a/system.img",
                "arm64-v8a/kernel-ranchu"
            ]
        );
        assert!(image.url.starts_with(OFFICIAL) && image.manifest.starts_with(OFFICIAL));
        assert!(std::ptr::eq(
            select(&images, Some("aosp34-arm64-r04")).unwrap(),
            image
        ));
        assert!(select(&images, Some("aosp34-arm64-r05")).is_err());
    }

    #[test]
    fn descriptor_status_fields_and_shared_fixtures() {
        let valid = parse(fixture!("valid-statuses")).unwrap();
        let adapting = &valid[0];
        assert_eq!(adapting.status, Status::Adapting);
        assert_eq!(
            adapting.issue.as_deref(),
            Some("https://example.org/issues/22")
        );
        assert!(
            adapting.sha256.is_some()
                && adapting.indexes.is_some()
                && adapting.verified_on.is_some()
        );
        assert_eq!(adapting.header().unwrap().build, "UE1A.230829.036.A1");
        let untested = &valid[1];
        assert_eq!(untested.status, Status::Untested);
        assert!(
            untested.sha256.is_none()
                && untested.indexes.is_none()
                && untested.verified_on.is_none()
        );
        assert!(untested.issue.is_none());
        assert!(untested
            .header()
            .unwrap_err()
            .to_string()
            .contains("buildId"));

        for (text, reason) in [
            (fixture!("invalid-missing-verified-on"), "verifiedOn"),
            (fixture!("invalid-missing-issue"), "issue"),
            (fixture!("invalid-missing-release"), "release"),
            (fixture!("invalid-unknown-key"), "surprise"),
            (fixture!("invalid-status"), "status"),
            (fixture!("invalid-issue"), "issue"),
            (fixture!("invalid-members"), "members"),
            (fixture!("invalid-verified-on"), "verifiedOn"),
            (fixture!("invalid-optional-build"), "buildId"),
            (fixture!("invalid-unofficial-url"), "url"),
            (fixture!("invalid-duplicate-id"), "duplicate id"),
            (fixture!("invalid-too-many"), "1..=64"),
        ] {
            rejected(text, reason);
        }

        let (first_64, _) = fixture!("invalid-too-many").rsplit_once(",\n").unwrap();
        assert_eq!(parse(&format!("{first_64}]")).unwrap().len(), 64);
    }

    #[test]
    fn descriptor_rejects_unofficial_url() {
        let text = SHIPPED.replace(
            "https://dl.google.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip",
            "https://example.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip",
        );
        assert_ne!(text, SHIPPED);
        assert!(parse(&text).is_err());
    }

    #[test]
    fn descriptor_rejects_other_store_format() {
        for other in ["1", "2", "4"] {
            let text = SHIPPED.replace("\"storeFormat\": 3", &format!("\"storeFormat\": {other}"));
            assert_ne!(text, SHIPPED);
            assert!(parse(&text).is_err());
        }
    }

    // Keep mutations independent of the parser: each field's original JSON token
    // is a literal from WITH_MEMBERS. Replacing a token must actually change the input.
    const FIELDS: [(&str, &str); 15] = [
        ("id", "\"aosp34-arm64-r04\""),
        ("api", "34"),
        ("release", "\"14\""),
        ("abi", "\"arm64-v8a\""),
        (
            "url",
            "\"https://dl.google.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip\"",
        ),
        ("size", "705115396"),
        ("sha1", "\"d9f2011131919abe952814e041f16f317242c3fa\""),
        (
            "sha256",
            "\"1447958a4c6747c44390ac5f5f4c894be6d1dfce93868a0385a95c5f0ae4c339\"",
        ),
        ("buildId", "\"UE1A.230829.036.A1\""),
        ("license", "\"android-sdk-license\""),
        (
            "manifest",
            "\"https://dl.google.com/android/repository/sys-img/android/sys-img2-5.xml\"",
        ),
        ("status", "\"verified\""),
        ("verifiedOn", "[\"Pixel 5 · Android 14\", \"Pixel 7 · Android 17\"]"),
        (
            "members",
            "[\"arm64-v8a/build.prop\", \"arm64-v8a/ramdisk.img\", \"arm64-v8a/system.img\", \"arm64-v8a/kernel-ranchu\"]",
        ),
        ("storeFormat", "3"),
    ];

    fn replaced(name: &str, value: &str) -> String {
        let (_, original) = FIELDS.iter().find(|(key, _)| *key == name).unwrap();
        let text = WITH_MEMBERS.replace(
            &format!("\"{name}\": {original}"),
            &format!("\"{name}\": {value}"),
        );
        assert_ne!(text, WITH_MEMBERS, "{name}: {value}");
        text
    }

    fn rejected(text: &str, field: &str) {
        let error = parse(text).unwrap_err().to_string();
        assert!(
            error.contains(field),
            "expected {field:?}, got {error:?} for {text}"
        );
    }

    fn quoted(text: &str) -> String {
        format!("\"{text}\"")
    }

    fn with_indexes(entries: &[(&str, String)]) -> String {
        let mut fields: Vec<String> = FIELDS
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        let indexes: Vec<String> = entries
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        fields.push(format!("\"indexes\":{{{}}}", indexes.join(",")));
        format!("[{{{}}}]", fields.join(","))
    }

    #[test]
    fn descriptor_field_types_and_literals() {
        for (name, _) in FIELDS {
            let wrong_type = match name {
                "api" | "size" | "storeFormat" => "\"1\"",
                _ => "1",
            };
            for value in [wrong_type, "true", "false", "null", "{}"] {
                rejected(&replaced(name, value), name);
            }
        }
        for value in ["[]", "1", "true", "false", "null", "\"indexes\""] {
            let text = format!(
                "[{{{},\"indexes\":{value}}}]",
                FIELDS
                    .iter()
                    .map(|(name, value)| format!("\"{name}\":{value}"))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            rejected(&text, "indexes");
        }
        for value in ["null", "true", "false", "{}", "1", "\"text\""] {
            rejected(value, "descriptor");
            rejected(&format!("[{value}]"), "descriptor");
        }
    }

    #[test]
    fn descriptor_exact_keys_and_entry_count() {
        for (name, original) in FIELDS {
            let text = WITH_MEMBERS.replace(&format!("\"{name}\": {original},"), "");
            assert_ne!(text, WITH_MEMBERS);
            if name == "members" {
                assert_eq!(parse(&text).unwrap(), parse(WITH_MEMBERS).unwrap());
            } else {
                rejected(&text, name);
            }
        }
        let no_indexes = format!(
            "[{{{}}}]",
            FIELDS
                .iter()
                .map(|(name, value)| format!("\"{name}\":{value}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        rejected(&no_indexes, "indexes");
        rejected(&SHIPPED.replacen("{", "{\"surprise\": 1,", 1), "surprise");
        rejected(
            &SHIPPED.replacen("{", "{\"id\": \"other\",", 1),
            "duplicate key id",
        );
        rejected(
            &SHIPPED.replacen("{", "{\"\\u0069d\": \"other\",", 1),
            "duplicate key id",
        );
        rejected("[]", "descriptor");
        let entry = WITH_MEMBERS
            .trim()
            .strip_prefix('[')
            .unwrap()
            .strip_suffix(']')
            .unwrap();
        rejected(&format!("[{entry},{entry}]"), "duplicate id");
    }

    #[test]
    fn descriptor_identifiers_and_build_id() {
        for (name, invalid) in [
            ("id", vec!["", ".a", "-a", "A", "a_b", "a/b", "镜像"]),
            ("license", vec!["", "-a", "A", "a.b", "a_b", "a/b", "许可"]),
            ("buildId", vec!["", "a/b", "a b", "a:b", "构建"]),
        ] {
            for value in invalid {
                rejected(&replaced(name, &quoted(value)), name);
            }
            rejected(&replaced(name, &quoted(&"a".repeat(65))), name);
            assert!(parse(&replaced(name, &quoted(&"a".repeat(64)))).is_ok());
            assert!(parse(&replaced(name, "\"0\"")).is_ok());
        }
        assert!(parse(&replaced("id", "\"a0.-\"")).is_ok());
        assert!(parse(&replaced("license", "\"a0-\"")).is_ok());
        assert!(parse(&replaced("buildId", "\"AZaz09._-\"")).is_ok());
        rejected(&replaced("abi", "\"x86_64\""), "abi");
        rejected(&replaced("abi", "\"\""), "abi");
    }

    #[test]
    fn descriptor_numeric_bounds() {
        for (name, invalid) in [
            (
                "api",
                vec!["0", "1001", "4294967296", "18446744073709551615"],
            ),
            ("size", vec!["0", "8589934593", "18446744073709551615"]),
            (
                "storeFormat",
                vec!["0", "1", "2", "4", "4294967297", "18446744073709551615"],
            ),
        ] {
            for value in invalid {
                rejected(&replaced(name, value), name);
            }
        }
        for (name, value) in [
            ("api", "1"),
            ("api", "1000"),
            ("size", "1"),
            ("size", "8589934592"),
        ] {
            assert!(parse(&replaced(name, value)).is_ok());
        }
        rejected(&replaced("storeFormat", "2"), "unsupported storeFormat");
        rejected(&replaced("storeFormat", "4"), "unsupported storeFormat");
    }

    #[test]
    fn descriptor_urls_and_manifests() {
        for (name, suffix) in [("url", ".zip"), ("manifest", ".xml")] {
            for value in [
                format!("https://example.com/a{suffix}"),
                format!("http://dl.google.com/android/repository/a{suffix}"),
                format!("{OFFICIAL}../a{suffix}"),
                format!("{OFFICIAL}a..b{suffix}"),
                format!("{OFFICIAL}a//b{suffix}"),
                format!("{OFFICIAL}a?b{suffix}"),
                format!("{OFFICIAL}a#b{suffix}"),
                format!("{OFFICIAL}a b{suffix}"),
                format!("{OFFICIAL}a%20b{suffix}"),
                format!("{OFFICIAL}é{suffix}"),
                format!("{OFFICIAL}a.ZIP"),
                format!("{OFFICIAL}a{suffix}/"),
                String::new(),
                format!(
                    "{OFFICIAL}{}{suffix}",
                    "a".repeat(513 - OFFICIAL.len() - suffix.len())
                ),
            ] {
                rejected(&replaced(name, &quoted(&value)), name);
            }
            let max = format!(
                "{OFFICIAL}{}{suffix}",
                "a".repeat(512 - OFFICIAL.len() - suffix.len())
            );
            assert!(parse(&replaced(name, &quoted(&max))).is_ok());
            let allowed = format!("{OFFICIAL}AZaz09_-/file.v1{suffix}");
            assert!(parse(&replaced(name, &quoted(&allowed))).is_ok());
            for escape in [r"\t", r"\n", r"\\"] {
                rejected(
                    &replaced(name, &quoted(&format!("{OFFICIAL}a{escape}b{suffix}"))),
                    name,
                );
            }
        }
        rejected(
            &replaced("url", &quoted(&format!("{OFFICIAL}a.xml"))),
            "url",
        );
        rejected(
            &replaced("manifest", &quoted(&format!("{OFFICIAL}a.zip"))),
            "manifest",
        );
    }

    #[test]
    fn descriptor_hashes_and_members() {
        for (name, length) in [("sha1", 40), ("sha256", 64)] {
            for value in [
                String::new(),
                "a".repeat(length - 1),
                "a".repeat(length + 1),
                "A".repeat(length),
                "g".repeat(length),
                "é".repeat(length / 2),
            ] {
                rejected(&replaced(name, &quoted(&value)), name);
            }
            assert!(parse(&replaced(
                name,
                &quoted(&"abcdef0123456789".repeat(4)[..length])
            ))
            .is_ok());
        }
        for value in [
            "[]", "[\"arm64-v8a/build.prop\"]",
            // The store format 1 members: no kernel.
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/system.img\"]",
            "[\"arm64-v8a/ramdisk.img\",\"arm64-v8a/build.prop\",\"arm64-v8a/system.img\",\"arm64-v8a/kernel-ranchu\"]",
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/kernel-ranchu\",\"arm64-v8a/system.img\"]",
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/system.img\",\"arm64-v8a/kernel-ranchu\",\"extra\"]",
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/system.img\",\"../kernel-ranchu\"]",
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/system.img\",\"arm64-v8a/kernel\"]",
            "[\"arm64-v8a/build.prop\",\"arm64-v8a/ramdisk.img\",\"arm64-v8a/system.img\",null]",
            "[\"arm64-v8a/build.prop\",true,\"arm64-v8a/system.img\",\"arm64-v8a/kernel-ranchu\"]",
            "[1,2,3,4]",
        ] {
            rejected(&replaced("members", value), "members");
        }
    }

    #[test]
    fn descriptor_indexes_keys_values_and_order() {
        let entries: Vec<(&str, String)> = DIGESTS
            .iter()
            .zip(['a', 'b', 'c', 'd'])
            .map(|(name, ch)| (*name, quoted(&ch.to_string().repeat(64))))
            .collect();
        let reversed: Vec<_> = entries.iter().cloned().rev().collect();
        let image = parse(&with_indexes(&reversed)).unwrap().remove(0);
        assert_eq!(
            image.indexes.unwrap(),
            [
                "a".repeat(64),
                "b".repeat(64),
                "c".repeat(64),
                "d".repeat(64)
            ]
        );
        // The store format 1 digests, without kernel.jsonl's.
        rejected(&with_indexes(&entries[..3]), "indexes");
        let mut extra = entries.clone();
        extra.push(("extra.jsonl", quoted(&"e".repeat(64))));
        rejected(&with_indexes(&extra), "indexes");
        let mut renamed = entries.clone();
        renamed[0].0 = "other.jsonl";
        rejected(&with_indexes(&renamed), "indexes");
        let mut duplicate = entries.clone();
        duplicate.push(entries[0].clone());
        rejected(&with_indexes(&duplicate), "duplicate key index.jsonl");
        for i in 0..4 {
            for value in [
                quoted(&"A".repeat(64)),
                quoted(&"g".repeat(64)),
                quoted(&"a".repeat(63)),
                quoted(&"a".repeat(65)),
                "1".into(),
                "true".into(),
                "false".into(),
                "null".into(),
                "{}".into(),
            ] {
                let mut invalid = entries.clone();
                invalid[i].1 = value;
                rejected(&with_indexes(&invalid), "indexes");
            }
        }
    }

    #[test]
    fn descriptor_json_syntax_rejections() {
        for text in [
            "",
            " ",
            "[",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{a:1}",
            "{\"a\" 1}",
            "[1 2]",
            "{\"a\":1 \"b\":2}",
            "[00]",
            "[01]",
            "[-1]",
            "[+1]",
            "[1.0]",
            "[1e0]",
            "[1E+0]",
            "[18446744073709551616]",
            "[tru]",
            "[falsex]",
            "[nul]",
            "[\"raw\ncontrol\"]",
            "[\"raw\tcontrol\"]",
            "[\"\u{0}\"]",
            "[\"\u{1f}\"]",
            r#"["\x"]"#,
            r#"["\u12xz"]"#,
            r#"["\u123"]"#,
            r#"["\uD800"]"#,
            r#"["\uDC00"]"#,
            r#"["\uD800\u0041"]"#,
            r#"["\uD800\uD800"]"#,
            r#"["\uD800x"]"#,
            "[\"unclosed]",
            "[\"escape\\",
            "\u{b}[]",
            "[]\u{a0}",
            "[[[[[[[[[]]]]]]]]]",
            "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{}}}}}}}}}",
        ] {
            let mut parser = Parser { text, pos: 0 };
            let result = parser.value(0);
            parser.whitespace();
            assert!(
                result.is_err() || parser.pos != text.len(),
                "invalid syntax accepted: {text:?}"
            );
            rejected(text, "descriptor");
        }
        rejected(&format!("{SHIPPED} garbage"), "trailing");
        rejected(&format!("{SHIPPED}[]"), "trailing");
        rejected(&" ".repeat(MAX_BYTES + 1), "MAX_BYTES");
        // Exercise malformed UTF-8-boundary offsets after a backslash as well.
        rejected("[\"\\é\"]", "descriptor");
    }

    #[test]
    fn descriptor_json_escapes_whitespace_and_depth() {
        let variant = SHIPPED
            .replace("\"id\"", "\"\\u0069d\"")
            .replace("aosp34-arm64-r04", "\\u0061osp34-arm64-r04")
            .replace('/', "\\/")
            .replace('\n', "\r\n\t");
        assert_eq!(
            parse(&format!(" \t\r\n{variant}\r\n")).unwrap(),
            parse(SHIPPED).unwrap()
        );
        let mut padded = SHIPPED.to_string();
        padded.push_str(&" ".repeat(MAX_BYTES - SHIPPED.len()));
        assert!(parse(&padded).is_ok());
        let mut parser = Parser {
            text: r#""\"\\\/\b\f\n\r\t\u0041\u00e9\uD83D\uDE00中""#,
            pos: 0,
        };
        assert_eq!(
            parser.value(0).unwrap(),
            Json::String("\"\\/\u{8}\u{c}\n\r\tAé😀中".into())
        );
        for literal in ["true", "false", "null"] {
            assert_eq!(
                Parser {
                    text: literal,
                    pos: 0
                }
                .value(0)
                .unwrap(),
                Json::Literal
            );
        }
        for text in ["0", "18446744073709551615", "[[[[[[[[0]]]]]]]]"] {
            assert!(Parser { text, pos: 0 }.value(0).is_ok());
        }
        for (text, expected) in [
            (r#""\uD800\uDC00""#, '\u{10000}'),
            (r#""\uDBFF\uDFFF""#, '\u{10ffff}'),
        ] {
            assert_eq!(
                Parser { text, pos: 0 }.value(0).unwrap(),
                Json::String(expected.into())
            );
        }
        // Successfully decoded controls and non-ASCII still fail the schema.
        for escape in [r#""a\n""#, r#""\uD83D\uDE00""#] {
            rejected(&replaced("id", escape), "id");
        }
    }

    #[test]
    fn descriptor_truncated_and_arbitrary_inputs_do_not_panic() {
        let variant = WITH_MEMBERS.replace("aosp34-arm64-r04", r"\uD83D\uDE00é");
        for (end, _) in variant
            .char_indices()
            .chain(std::iter::once((variant.len(), '\0')))
        {
            let _ = parse(&variant[..end]);
        }
        // Repeatable UTF-8 input mixing syntax, controls, and multibyte scalars.
        let alphabet = [
            '[', ']', '{', '}', '"', '\\', ':', ',', '0', '1', '9', '-', '+', '.', 'e', 'u', 't',
            'f', 'n', ' ', '\r', '\n', '\t', '\0', 'é', '中', '😀',
        ];
        let mut state = 0x12345678u32;
        for length in 0..256 {
            let mut input = String::new();
            for _ in 0..length {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                input.push(alphabet[state as usize % alphabet.len()]);
            }
            let _ = parse(&input);
        }
    }

    #[test]
    fn descriptor_select_entries() {
        let first = parse(SHIPPED).unwrap().remove(0);
        let mut second = first.clone();
        second.id = "second".into();
        let images = [first, second];
        assert!(std::ptr::eq(select(&images, None).unwrap(), &images[0]));
        assert!(std::ptr::eq(
            select(&images, Some("second")).unwrap(),
            &images[1]
        ));
        assert!(select(&images, Some("unknown-123"))
            .unwrap_err()
            .to_string()
            .contains("unknown-123"));
        assert!(select(&[], None).is_err());
        assert!(select(&[], Some("empty-id"))
            .unwrap_err()
            .to_string()
            .contains("empty-id"));
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "appos-descriptor-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn descriptor_load_files() {
        let temp = TempDir::new();
        let path = temp.0.join("images.json");
        assert!(load(&path).is_err());
        std::fs::write(&path, SHIPPED).unwrap();
        assert_eq!(load(&path).unwrap(), parse(SHIPPED).unwrap());
        let mut padded = SHIPPED.to_string();
        padded.push_str(&" ".repeat(MAX_BYTES - SHIPPED.len()));
        std::fs::write(&path, &padded).unwrap();
        assert!(load(&path).is_ok());
        padded.push(' ');
        std::fs::write(&path, &padded).unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("MAX_BYTES"));
        File::create(&path)
            .unwrap()
            .set_len((MAX_BYTES as u64) * 100)
            .unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("MAX_BYTES"));
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("UTF-8"));
        std::fs::write(&path, "[]").unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn descriptor_verify_index_files() {
        let temp = TempDir::new();
        let mut image = parse(SHIPPED).unwrap().remove(0);
        // Distinct inputs include an empty file and one spanning several buffers.
        for ((name, digest), size) in
            DIGESTS
                .iter()
                .zip(image.indexes.as_mut().unwrap())
                .zip([0, 17, 3 * 65536 + 7, 41])
        {
            let data: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
            std::fs::write(temp.0.join(name), &data).unwrap();
            *digest = hex(&Sha256::digest(&data));
        }
        assert_eq!(
            image.indexes.as_ref().unwrap()[0],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        verify_indexes(&image, &temp.0).unwrap();
        for i in 0..4 {
            let mut wrong = image.clone();
            wrong.indexes.as_mut().unwrap()[i] = "0".repeat(64);
            assert_eq!(
                verify_indexes(&wrong, &temp.0).unwrap_err().to_string(),
                format!("index digest mismatch: {}", DIGESTS[i])
            );
        }
        let mut all_wrong = image.clone();
        all_wrong.indexes = Some(std::array::from_fn(|_| "0".repeat(64)));
        assert_eq!(
            verify_indexes(&all_wrong, &temp.0).unwrap_err().to_string(),
            "index digest mismatch: index.jsonl"
        );
        for name in DIGESTS {
            let path = temp.0.join(name);
            let data = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            assert!(verify_indexes(&image, &temp.0).is_err());
            std::fs::write(&path, &data).unwrap();
        }
    }
}
