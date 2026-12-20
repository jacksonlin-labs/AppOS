//! The unpacked image as `ukernel/unpack` left it: `apex.jsonl` says which file is which
//! APEX, `index.jsonl` what each payload holds, and `blobs/` the bytes under their
//! hashes. No guest file name reaches the host's disk, so a payload tree exists only
//! here. Formats: `dev/reports/M2-01.md`, `dev/reports/M2-03.md`.
//!
//! The store is the one `guest/store.current` names under the directory the service was
//! started in (`storecheck::locate`; no pointer, no store), which is the App's files
//! directory, or `/` in the x86_64 container.

use appos_proto::{IENTRY_F_PAYLOAD, IENTRY_SIZE, SHM_FNV_OFFSET, SHM_FNV_PRIME};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::ops::Bound;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Link,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    /// Permission bits, without the type.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Unique in the store, and the same every time.
    pub ino: u64,
    /// The blob hash of a file, the target of a link.
    pub target: String,
    /// In an APEX payload, reached only through a mount of it.
    pub payload: bool,
    /// The file's own xattrs, whole.
    pub xattrs: Vec<(String, Vec<u8>)>,
}

impl Entry {
    /// `st_mode`.
    pub fn st_mode(&self) -> u32 {
        self.mode
            | match self.kind {
                Kind::Dir => libc::S_IFDIR,
                Kind::File => libc::S_IFREG,
                Kind::Link => libc::S_IFLNK,
            }
    }

    /// `d_type`.
    pub fn dtype(&self) -> u8 {
        match self.kind {
            Kind::Dir => libc::DT_DIR,
            Kind::File => libc::DT_REG,
            Kind::Link => libc::DT_LNK,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Apex {
    pub id: String,
    pub source: String,
    pub source_h: String,
    pub active: String,
    pub active_h: String,
    pub payload_off: u64,
    pub payload_size: u64,
    /// `/apex/<id>`, the payload's top in `Store`.
    pub root: String,
}

#[derive(Default)]
pub struct Store {
    dir: PathBuf,
    apexes: Vec<Apex>,
    entries: BTreeMap<String, Entry>,
    /// M4-03: content hash -> the first file entry with it, built on first use. A
    /// `/proc/<pid>/maps` line asks this once per mapped file; the scan it replaces
    /// walked the whole index each time.
    by_blob: std::sync::OnceLock<HashMap<String, String>>,
}

/// The top-level fields of one JSON line, as long as they are strings or numbers. Nested
/// values are skipped. This format never escapes a path, so an escape is an error.
fn fields(line: &str) -> Option<Vec<(&str, &str)>> {
    let bytes = line.as_bytes();
    let mut at = 0;
    let mut out = Vec::new();
    let string = |at: &mut usize| -> Option<(usize, usize)> {
        if bytes.get(*at) != Some(&b'"') {
            return None;
        }
        let start = *at + 1;
        let len = line.get(start..)?.find(['"', '\\'])?;
        if bytes[start + len] == b'\\' {
            return None;
        }
        *at = start + len + 1;
        Some((start, start + len))
    };
    if bytes.get(at) != Some(&b'{') {
        return None;
    }
    at += 1;
    loop {
        match bytes.get(at)? {
            b'}' => return Some(out),
            b',' => at += 1,
            _ => {}
        }
        let (key_from, key_to) = string(&mut at)?;
        if bytes.get(at) != Some(&b':') {
            return None;
        }
        at += 1;
        match bytes.get(at)? {
            b'"' => {
                let (from, to) = string(&mut at)?;
                out.push((&line[key_from..key_to], &line[from..to]));
            }
            b'{' => {
                // xattr values are base64, so a brace in one cannot be.
                at += line.get(at..)?.find('}')? + 1;
            }
            _ => {
                let len = line.get(at..)?.find([',', '}'])?;
                out.push((&line[key_from..key_to], &line[at..at + len]));
                at += len;
            }
        }
    }
}

fn get<'a>(fields: &[(&str, &'a str)], key: &str) -> Option<&'a str> {
    fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn parse_apex(line: &str) -> Option<Apex> {
    let row = fields(line)?;
    let text = |key: &str| get(&row, key).map(str::to_owned);
    let number = |key: &str| get(&row, key)?.parse().ok();
    Some(Apex {
        id: text("id")?,
        source: text("source")?,
        source_h: text("source_h")?,
        active: text("active")?,
        active_h: text("active_h")?,
        payload_off: number("payload_off")?,
        payload_size: number("payload_size")?,
        root: text("root")?,
    })
}

/// RFC 4648, as the index writes xattr values.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut have) = (0u32, 0);
    for byte in text.bytes().filter(|&b| b != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Some(out)
}

/// The "x" object of an index line. Neither names nor base64 hold a quote or a brace.
fn parse_xattrs(line: &str) -> Option<Vec<(String, Vec<u8>)>> {
    let from = line.find("\"x\":{")? + 5;
    let body = line.get(from..)?;
    let body = &body[..body.find('}')?];
    let mut out = Vec::new();
    for pair in body.split(',').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once(':')?;
        out.push((name.trim_matches('"').to_owned(), base64(value.trim_matches('"'))?));
    }
    Some(out)
}

fn parse_entry(line: &str, ino: u64) -> Option<(String, Entry)> {
    let row = fields(line)?;
    let (kind, target) = match get(&row, "t")? {
        "d" => (Kind::Dir, String::new()),
        "f" => (Kind::File, get(&row, "h")?.to_owned()),
        "l" => (Kind::Link, get(&row, "l")?.to_owned()),
        _ => return None,
    };
    let entry = Entry {
        kind,
        mode: get(&row, "m")?.parse().ok()?,
        uid: get(&row, "u")?.parse().ok()?,
        gid: get(&row, "g")?.parse().ok()?,
        size: get(&row, "s")?.parse().ok()?,
        ino,
        target,
        payload: get(&row, "o") == Some("apex"),
        xattrs: parse_xattrs(line).unwrap_or_default(),
    };
    Some((get(&row, "p")?.to_owned(), entry))
}

/// M6-01: where the guest finds the image kernel's IKCONFIG, its row in `kernel.jsonl`.
pub const CONFIG_PATH: &str = "/proc/config.gz";
/// The largest `kernel.jsonl` and config blob read (r04's are 0.2 KB and 43 KB).
const KERNEL_INDEX_CAP: u64 = 4096;
const CONFIG_CAP: u64 = 1024 * 1024;

/// M6-01 (store format 2): the bytes `kernel.jsonl` under `dir` names `CONFIG_PATH`, if its
/// header is `header` (the one the other indexes were checked against, `storecheck`) and
/// the blob is all there with its own hash. Anything less is None: the guest then finds
/// no `/proc/config.gz`, as before the store had one. The store is the unpacker's, still
/// nothing in it is taken on trust: sizes are capped, the hash is checked.
pub fn kernel_config(dir: &Path, header: &str) -> Option<Vec<u8>> {
    use io::Read;
    use sha2::{Digest, Sha256};
    let mut text = String::new();
    fs::File::open(dir.join(appos_unpack::descriptor::KERNEL_INDEX))
        .ok()?
        .take(KERNEL_INDEX_CAP + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > KERNEL_INDEX_CAP {
        return None;
    }
    let mut lines = text.lines();
    if lines.next()? != header {
        return None;
    }
    let (_, entry) = lines.find_map(|line| parse_entry(line, 0).filter(|(p, _)| p == CONFIG_PATH))?;
    let hash = entry.target.as_str();
    if entry.kind != Kind::File
        || entry.size > CONFIG_CAP
        || hash.len() != 64
        || !hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(dir.join("blobs").join(&hash[..2]).join(hash))
        .ok()?
        .take(CONFIG_CAP + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    (bytes.len() as u64 == entry.size && digest == hash).then_some(bytes)
}

fn bad_line(what: &str, line: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{what}: line {}", line + 1))
}

impl Store {
    /// Reads the two tables. The whole tree stays in memory: a boot needs it, and
    /// `index_bytes` is what guests read.
    pub fn load(dir: &Path) -> io::Result<Store> {
        let mut apexes = Vec::new();
        for (n, line) in fs::read_to_string(dir.join("apex.jsonl"))?.lines().enumerate().skip(1) {
            apexes.push(parse_apex(line).ok_or_else(|| bad_line("apex.jsonl", n))?);
        }
        let mut entries = BTreeMap::new();
        for (n, line) in fs::read_to_string(dir.join("index.jsonl"))?.lines().enumerate().skip(1) {
            let (path, entry) = parse_entry(line, n as u64 + 2).ok_or_else(|| bad_line("index.jsonl", n))?;
            entries.insert(path, entry);
        }
        Ok(Store { dir: dir.to_owned(), apexes, entries, by_blob: Default::default() })
    }

    /// The first-stage ramdisk (`ramdisk.jsonl`), read when asked: only first stage
    /// needs it, once. Missing or unreadable is empty, as a ramdisk without modules is.
    pub fn ramdisk(&self) -> BTreeMap<String, Entry> {
        let mut entries = BTreeMap::new();
        let Ok(text) = fs::read_to_string(self.dir.join("ramdisk.jsonl")) else { return entries };
        for (n, line) in text.lines().enumerate().skip(1) {
            if let Some((path, entry)) = parse_entry(line, 0x4000_0000 + n as u64) {
                entries.insert(path, entry);
            }
        }
        entries
    }

    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    /// The direct children of a directory, in the index's order. The image's own `/apex`
    /// shares its keys with the payloads, so `payload` says which tree this is.
    pub fn children<'a>(&'a self, dir: &'a str, payload: bool) -> impl Iterator<Item = (&'a str, &'a Entry)> + 'a {
        let prefix = if dir == "/" { dir.to_owned() } else { format!("{dir}/") };
        let from = Bound::Excluded(prefix.clone());
        let skip = prefix.len();
        self.entries
            .range::<String, _>((from, Bound::Unbounded))
            .take_while(move |(path, _)| path.starts_with(&prefix))
            .filter_map(move |(path, entry)| {
                let name = &path[skip..];
                (!name.contains('/') && entry.payload == payload).then_some((name, entry))
            })
    }

    /// The path of the first entry with this content, for a host path that names a blob.
    pub fn path_of_blob(&self, host_path: &str) -> Option<&str> {
        let prefix = format!("{}/blobs/", self.dir.display());
        let tail = host_path.strip_prefix(&prefix)?;
        let hash = tail.split('/').nth(1)?;
        let hash = hash.split(' ').next()?;
        let by_blob = self.by_blob.get_or_init(|| {
            let mut map = HashMap::new();
            for (path, e) in &self.entries {
                if e.kind == Kind::File {
                    map.entry(e.target.clone()).or_insert_with(|| path.clone());
                }
            }
            map
        });
        by_blob.get(hash).map(String::as_str)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The index as guests read it: `loader/shim/proto.h`, `struct appos_index_header`.
    pub fn index_bytes(&self) -> Vec<u8> {
        const HEADER: usize = 32;
        let count = self.entries.len();
        let hash_cap = (count * 2).max(8).next_power_of_two();
        let blob_cap = hash_cap;
        let entries_off = HEADER;
        let hash_off = entries_off + count * IENTRY_SIZE;
        let blob_off = hash_off + hash_cap * 4;
        let text_off = blob_off + blob_cap * 4;
        let mut text: Vec<u8> = vec![0];
        let mut xattrs: HashMap<Vec<u8>, u32> = HashMap::new();
        let mut hashes = vec![0u32; hash_cap];
        let mut blobs = vec![0u32; blob_cap];
        let mut rows = Vec::with_capacity(count * IENTRY_SIZE);
        for (i, (path, entry)) in self.entries.iter().enumerate() {
            let at = |text: &Vec<u8>| (text_off + text.len()) as u32;
            let key_off = at(&text);
            text.extend_from_slice(path.as_bytes());
            text.push(0);
            let (target_off, target_len) = if entry.kind == Kind::Link {
                let off = at(&text);
                text.extend_from_slice(entry.target.as_bytes());
                text.push(0);
                (off, entry.target.len() as u32)
            } else {
                (0, 0)
            };
            let mut packed = Vec::new();
            for (name, value) in &entry.xattrs {
                packed.extend_from_slice(&(name.len() as u16).to_le_bytes());
                packed.extend_from_slice(&(value.len() as u16).to_le_bytes());
                packed.extend_from_slice(name.as_bytes());
                packed.extend_from_slice(value);
            }
            let xattr_len = packed.len() as u32;
            let xattr_off = match xattrs.get(&packed) {
                Some(&off) => off,
                None => {
                    let off = at(&text);
                    text.extend_from_slice(&packed);
                    xattrs.insert(packed, off);
                    off
                }
            };
            let mut blob = [0u8; 32];
            if entry.kind == Kind::File {
                unhex(&entry.target, &mut blob);
            }
            let hash = fnv(path);
            let mut slot = hash as usize & (hash_cap - 1);
            while hashes[slot] != 0 {
                slot = (slot + 1) & (hash_cap - 1);
            }
            hashes[slot] = i as u32 + 1;
            if entry.kind == Kind::File {
                let key = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
                let mut slot = key as usize & (blob_cap - 1);
                let mut seen = false;
                while blobs[slot] != 0 {
                    let other = rows_blob(&rows, blobs[slot] as usize - 1);
                    if other == blob {
                        seen = true;
                        break;
                    }
                    slot = (slot + 1) & (blob_cap - 1);
                }
                if !seen {
                    blobs[slot] = i as u32 + 1;
                }
            }
            let flags = u32::from(entry.payload) * IENTRY_F_PAYLOAD;
            let size = entry.size;
            for word in [hash, key_off, path.len() as u32, entry.st_mode(), entry.uid, entry.gid, flags,
                         xattr_off, xattr_len, target_off, target_len, 0] {
                rows.extend_from_slice(&word.to_le_bytes());
            }
            rows.extend_from_slice(&entry.ino.to_le_bytes());
            rows.extend_from_slice(&size.to_le_bytes());
            rows.extend_from_slice(&blob);
        }
        let mut out = Vec::with_capacity(text_off + text.len());
        for word in [count, hash_cap, blob_cap, 0, entries_off, hash_off, blob_off, text_off] {
            out.extend_from_slice(&(word as u32).to_le_bytes());
        }
        out.extend_from_slice(&rows);
        for value in hashes.iter().chain(&blobs) {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&text);
        out
    }

    /// Which APEX a backing file is, by identity and not by where it lies: a blob is
    /// named for its content. A file apexd made itself, a decompressed one, is known by
    /// the path it must have made it at. Only the file's own host path speaks for it, so
    /// M2-05's translation has to keep that suffix.
    pub fn identify(&self, host_path: &str) -> Option<&Apex> {
        let name = host_path.rsplit('/').next().unwrap_or(host_path);
        self.apexes.iter().find(|apex| {
            name == apex.active_h
                || name == apex.source_h
                || host_path.ends_with(&apex.active)
                || host_path.ends_with(&apex.source)
        })
    }
}

fn rows_blob(rows: &[u8], index: usize) -> [u8; 32] {
    let mut blob = [0; 32];
    blob.copy_from_slice(&rows[index * IENTRY_SIZE + 64..index * IENTRY_SIZE + 96]);
    blob
}

fn unhex(text: &str, out: &mut [u8; 32]) {
    let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
    for (i, pair) in text.as_bytes().chunks(2).take(32).enumerate() {
        out[i] = digit(pair[0]) << 4 | pair.get(1).map_or(0, |&b| digit(b));
    }
}

fn fnv(text: &str) -> u32 {
    text.bytes().fold(SHM_FNV_OFFSET, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(SHM_FNV_PRIME))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::path::Path;

    pub const APEX: &str = concat!(
        "{\"format\":1,\"build\":\"x\"}\n",
        "{\"name\":\"a.b\",\"version\":1,\"id\":\"a.b@1\",\"kind\":\"apex\",",
        "\"source\":\"/system/apex/a.b.apex\",\"source_h\":\"aa\",",
        "\"active\":\"/system/apex/a.b.apex\",\"active_h\":\"aa\",\"payload_off\":4096,",
        "\"payload_size\":8192,\"payload_h\":\"cc\",\"activation\":\"loop\",\"root\":\"/apex/a.b@1\"}\n",
        "{\"name\":\"c.d\",\"version\":7,\"id\":\"c.d@7\",\"kind\":\"capex\",",
        "\"source\":\"/system/apex/c.d.capex\",\"source_h\":\"bb\",",
        "\"active\":\"/data/apex/decompressed/c.d@7.decompressed.apex\",\"active_h\":\"dd\",",
        "\"payload_off\":4096,\"payload_size\":4096,\"payload_h\":\"ee\",\"activation\":\"dm\",",
        "\"root\":\"/apex/c.d@7\"}\n",
    );
    pub const INDEX: &str = concat!(
        "{\"format\":1,\"build\":\"x\"}\n",
        "{\"p\":\"/\",\"t\":\"d\",\"m\":493,\"u\":0,\"g\":0,\"s\":4096,\"x\":{},\"o\":\"system\"}\n",
        "{\"p\":\"/apex/a.b@1\",\"t\":\"d\",\"m\":493,\"u\":1000,\"g\":1000,\"s\":4096,",
        "\"x\":{\"security.selinux\":\"dTo=\"},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/a.b@1/bin\",\"t\":\"d\",\"m\":493,\"u\":0,\"g\":2000,\"s\":4096,\"x\":{},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/a.b@1/bin/ln\",\"t\":\"l\",\"m\":511,\"u\":0,\"g\":2000,\"s\":4,",
        "\"l\":\"tool\",\"x\":{},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/a.b@1/bin/out\",\"t\":\"l\",\"m\":511,\"u\":0,\"g\":2000,\"s\":9,",
        "\"l\":\"/system/x\",\"x\":{},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/a.b@1/bin/tool\",\"t\":\"f\",\"m\":493,\"u\":0,\"g\":2000,\"s\":5,",
        "\"h\":\"1234\",\"x\":{},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/a.b@1/bin2\",\"t\":\"d\",\"m\":493,\"u\":0,\"g\":0,\"s\":4096,\"x\":{},\"o\":\"apex\"}\n",
        "{\"p\":\"/apex/c.d@7\",\"t\":\"d\",\"m\":493,\"u\":0,\"g\":0,\"s\":4096,\"x\":{},\"o\":\"apex\"}\n",
    );

    pub fn fixture(dir: &Path) -> Store {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("apex.jsonl"), APEX).unwrap();
        fs::write(dir.join("index.jsonl"), INDEX).unwrap();
        Store::load(dir).unwrap()
    }

    #[test]
    fn line_fields_and_nesting() {
        let row = fields("{\"a\":\"x\",\"b\":12,\"c\":{\"d\":\"e\"},\"f\":\"g\"}").unwrap();
        assert_eq!(row, vec![("a", "x"), ("b", "12"), ("f", "g")]);
        assert_eq!(fields("{\"a\":\"x\\\"y\"}"), None);
        assert_eq!(fields("{\"a\":\"x\""), None);
        assert_eq!(fields("nope"), None);
    }

    #[test]
    fn tree_and_identity() {
        let dir = std::env::temp_dir().join(format!("appos-store-{}", std::process::id()));
        let store = fixture(&dir);
        let top = store.entry("/apex/a.b@1").unwrap();
        assert_eq!((top.kind, top.mode, top.uid, top.st_mode()), (Kind::Dir, 493, 1000, 0o40755));
        assert_eq!(store.entry("/").map(|e| e.kind), Some(Kind::Dir));
        let tool = store.entry("/apex/a.b@1/bin/tool").unwrap();
        assert_eq!((tool.kind, tool.target.as_str(), tool.size), (Kind::File, "1234", 5));
        assert_eq!(store.entry("/apex/a.b@1/bin/ln").unwrap().target, "tool");
        let names: Vec<_> = store.children("/apex/a.b@1", true).map(|(n, _)| n).collect();
        assert_eq!(names, ["bin", "bin2"]);
        let names: Vec<_> = store.children("/apex/a.b@1/bin", true).map(|(n, _)| n).collect();
        assert_eq!(names, ["ln", "out", "tool"]);
        assert_eq!(store.children("/apex/c.d@7", true).count(), 0);
        assert_eq!(store.children("/", false).count(), 0);
        assert_eq!(store.entry("/apex/a.b@1").unwrap().xattrs, vec![("security.selinux".to_owned(), b"u:".to_vec())]);

        assert_eq!(store.identify("/data/x/blobs/aa/aa").unwrap().id, "a.b@1");
        assert_eq!(store.identify("/data/x/blobs/dd/dd").unwrap().id, "c.d@7");
        let made = "/root/data/apex/decompressed/c.d@7.decompressed.apex";
        assert_eq!(store.identify(made).unwrap().id, "c.d@7");
        assert_eq!(store.identify("/data/x/other.apex"), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn index_finds_keys_and_blobs() {
        let dir = std::env::temp_dir().join(format!("appos-store-index-{}", std::process::id()));
        let store = fixture(&dir);
        let bytes = store.index_bytes();
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let (count, hash_cap) = (word(0) as usize, word(4) as usize);
        let (entries, hash_off) = (word(16) as usize, word(20) as usize);
        assert_eq!(count, store.entries.len());
        assert!(hash_cap.is_power_of_two() && hash_cap >= count * 2);
        let find = |key: &str| {
            let mut i = fnv(key) as usize & (hash_cap - 1);
            loop {
                let v = word(hash_off + i * 4) as usize;
                if v == 0 {
                    return None;
                }
                let e = entries + (v - 1) * IENTRY_SIZE;
                let (off, len) = (word(e + 4) as usize, word(e + 8) as usize);
                if &bytes[off..off + len] == key.as_bytes() {
                    return Some(e);
                }
                i = (i + 1) & (hash_cap - 1);
            }
        };
        let tool = find("/apex/a.b@1/bin/tool").unwrap();
        assert_eq!(word(tool + 12), 0o100755);
        assert_eq!(word(tool + 20), 2000);
        assert_eq!(word(tool + 24), IENTRY_F_PAYLOAD);
        assert_eq!(&bytes[tool + 64..tool + 66], &[0x12, 0x34]);
        let link = find("/apex/a.b@1/bin/ln").unwrap();
        let (off, len) = (word(link + 36) as usize, word(link + 40) as usize);
        assert_eq!(&bytes[off..off + len], b"tool");
        assert_eq!(word(find("/").unwrap() + 24), 0);
        assert!(find("/nope").is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn base64_as_the_index_writes_it() {
        assert_eq!(base64("dTo=").unwrap(), b"u:");
        assert_eq!(base64("dTpvYmplY3Rfcjpyb290ZnM6czAA").unwrap(), b"u:object_r:rootfs:s0\0");
        assert_eq!(base64("!"), None);
    }

    #[test]
    fn a_bad_table_is_an_error() {
        let dir = std::env::temp_dir().join(format!("appos-store-bad-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(Store::load(&dir).is_err());
        fs::write(dir.join("apex.jsonl"), "{}\n{\"id\":3}\n").unwrap();
        fs::write(dir.join("index.jsonl"), "{}\n").unwrap();
        assert!(Store::load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn kernel_config_only_whole_and_checked() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("appos-store-kernel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let header = "{\"format\":2,\"build\":\"x\"}";
        let config = b"\x1f\x8b\x08 made-up config.gz".to_vec();
        let h: String = Sha256::digest(&config).iter().map(|b| format!("{b:02x}")).collect();
        let blob = dir.join("blobs").join(&h[..2]).join(&h);
        fs::create_dir_all(blob.parent().unwrap()).unwrap();
        fs::write(&blob, &config).unwrap();
        let row = |h: &str, size: usize, path: &str| {
            format!("{{\"p\":\"{path}\",\"t\":\"f\",\"m\":292,\"u\":0,\"g\":0,\"s\":{size},\"h\":\"{h}\",\"x\":{{}},\"o\":\"kernel\"}}")
        };
        let index = dir.join("kernel.jsonl");
        // No kernel.jsonl: a store format 1 one, or none at all.
        assert_eq!(kernel_config(&dir, header), None);
        fs::write(&index, format!("{header}\n{}\n", row(&h, config.len(), CONFIG_PATH))).unwrap();
        assert_eq!(kernel_config(&dir, header), Some(config.clone()));
        assert_eq!(kernel_config(&dir, "{\"format\":1,\"build\":\"x\"}"), None);
        let other = format!("{}{}", &h[..63], if h.ends_with('0') { '1' } else { '0' });
        for (text, why) in [
            (format!("{header}\n{}\n", row(&h, config.len() + 1, CONFIG_PATH)), "size"),
            (format!("{header}\n{}\n", row(&other, config.len(), CONFIG_PATH)), "no such blob"),
            (format!("{header}\n{}\n", row("../../../etc/passwd", config.len(), CONFIG_PATH)), "not a hash"),
            (format!("{header}\n{}\n", row(&h, config.len(), "/proc/other")), "path"),
            (format!("{header}\n{}", " ".repeat(5000)), "too long"),
        ] {
            fs::write(&index, text).unwrap();
            assert_eq!(kernel_config(&dir, header), None, "{why}");
        }
        // A blob that does not hash to its name.
        fs::write(&index, format!("{header}\n{}\n", row(&h, config.len(), CONFIG_PATH))).unwrap();
        let mut changed = config.clone();
        changed[4] ^= 1;
        fs::write(&blob, &changed).unwrap();
        assert_eq!(kernel_config(&dir, header), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
