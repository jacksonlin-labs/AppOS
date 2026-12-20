//! M5-07 / M9-04 (docs/12 §7.1, §7.5; docs/iterations/01-镜像库主界面/01-方案.md D4, D12, §3.2):
//! before anything reads the store, verify the guest root (`APPOS_GUEST_DIR`, relative to cwd,
//! default `"guest"`), the `store.current` pointer, `layout.json` (format 1), format-3 index
//! headers, and optional shell-App expectations (`APPOS_EXPECT_BUILD`,
//! `APPOS_EXPECT_KERNEL_SHA256`).
//!
//! No `images.json` is embedded in the service binary anymore:
//! - Without expectation env vars (x86 fixture, `device-run.sh`, unverified images):
//!   requires format 3, valid `layout.json`, and every index header matching
//!   `{"format":3,"build":"<layout.buildId>"}`.
//! - With `APPOS_EXPECT_BUILD` / `APPOS_EXPECT_KERNEL_SHA256` (verified images such as
//!   Android 14 launched by the shell App): additionally requires `layout.buildId` to match
//!   and `kernel.jsonl` to exist with matching header and exact SHA-256 digest.
//!
//! A store that fails verification is never half-used: the service ends with
//! `EXIT_STORE_MISMATCH` (78) and one stderr line starting with `MARKER`.

use appos_proto::EXIT_STORE_MISMATCH;
use appos_unpack::descriptor::{INDEXES, KERNEL_INDEX};
use appos_unpack::facts::{LayoutFacts, LAYOUT_FILE};
use appos_unpack::layout;
use appos_unpack::store::Header;
use appos_unpack::STORE_FORMAT;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// The start of the stderr line; the App matches it (`StoreVersion.MARKER`).
pub const MARKER: &str = "appos-kernel: store version mismatch (exit 78): ";
const _: () = assert!(EXIT_STORE_MISMATCH == 78, "MARKER names the exit status");

/// Relative guest root directory under cwd (default: `"guest"`).
pub const GUEST_DIR_ENV: &str = "APPOS_GUEST_DIR";
/// Optional expected `ro.build.id` passed by the shell App for verified images.
pub const EXPECT_BUILD_ENV: &str = "APPOS_EXPECT_BUILD";
/// Optional expected SHA-256 of `kernel.jsonl` (64 lowercase hex chars) for verified images.
pub const EXPECT_KERNEL_SHA256_ENV: &str = "APPOS_EXPECT_KERNEL_SHA256";

/// The longest header line read; real ones are about 40 bytes.
const HEADER_CAP: usize = 256;
/// Matches `apexstore::KERNEL_INDEX_CAP`.
const KERNEL_INDEX_CAP: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expect {
    pub build_id: Option<String>,
    pub kernel_sha256: Option<String>,
}

impl Expect {
    /// Parses optional expectation env vars. Invalid values are rejected rather than ignored.
    pub fn from_env() -> Result<Self, String> {
        Self::parse(
            std::env::var_os(EXPECT_BUILD_ENV).as_deref(),
            std::env::var_os(EXPECT_KERNEL_SHA256_ENV).as_deref(),
        )
    }

    pub fn parse(build: Option<&OsStr>, kernel_sha256: Option<&OsStr>) -> Result<Self, String> {
        let build_id = match build {
            None => None,
            Some(raw) => {
                let s = raw
                    .to_str()
                    .ok_or_else(|| format!("{EXPECT_BUILD_ENV} invalid"))?;
                if !valid_build_id(s) {
                    return Err(format!("{EXPECT_BUILD_ENV} invalid"));
                }
                Some(s.to_owned())
            }
        };
        let kernel_sha256 = match kernel_sha256 {
            None => None,
            Some(raw) => {
                let s = raw
                    .to_str()
                    .ok_or_else(|| format!("{EXPECT_KERNEL_SHA256_ENV} invalid"))?;
                if !valid_sha256(s) {
                    return Err(format!("{EXPECT_KERNEL_SHA256_ENV} invalid"));
                }
                Some(s.to_owned())
            }
        };
        Ok(Self {
            build_id,
            kernel_sha256,
        })
    }
}

fn valid_build_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStore {
    pub dir: PathBuf,
    pub layout: LayoutFacts,
    pub header: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Store {
    /// None of the index files or `layout.json`: no store yet (wizard, or a test without one).
    Absent,
    /// Validated format 3 store with parsed `layout.json`.
    Current(VerifiedStore),
}

struct Runtime {
    guest_dir: PathBuf,
    store: Option<Arc<VerifiedStore>>,
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Fixes the validated guest root and verified store for the lifetime of this service process.
pub fn init_runtime(guest_dir: PathBuf, store: Option<Arc<VerifiedStore>>) {
    let _ = RUNTIME.set(Runtime { guest_dir, store });
}

/// Resolves and validates `APPOS_GUEST_DIR` (relative to `cwd`, defaulting to `"guest"`).
/// Refuses absolute paths, `..`, `.`, NUL, unexpected characters, and symlink components.
pub fn resolve_guest_dir(cwd: &Path, raw: Option<&OsStr>) -> Result<PathBuf, String> {
    let rel = match raw {
        None => PathBuf::from(layout::DEFAULT_ROOT),
        Some(v) => {
            let s = v
                .to_str()
                .ok_or_else(|| "non-UTF-8 guest directory".to_owned())?;
            layout::validate_root(s).map_err(|_| format!("bad path {}", shown(s.as_bytes())))?
        }
    };
    let mut cur = cwd.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("symlink component in {}", shown(rel.to_string_lossy().as_bytes())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(format!("cannot stat guest dir: {e}")),
        }
    }
    Ok(cwd.join(rel))
}

/// The service's validated guest root (`<cwd>/<APPOS_GUEST_DIR>`, default `<cwd>/guest`).
pub fn guest_dir() -> PathBuf {
    if let Some(rt) = RUNTIME.get() {
        return rt.guest_dir.clone();
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    resolve_guest_dir(&cwd, std::env::var_os(GUEST_DIR_ENV).as_deref())
        .unwrap_or_else(|_| cwd.join(layout::DEFAULT_ROOT))
}

/// The verified store checked at startup, if any.
pub fn current_store() -> Option<Arc<VerifiedStore>> {
    RUNTIME.get().and_then(|rt| rt.store.clone())
}

/// M5-09 (docs/12 §7.4, §13.2): the store this service reads, under `guest`: the one
/// `guest/store.current` names (`appos_unpack::layout`). No pointer means no store;
/// the App shows its wizard. A pointer that is not exactly `store-<n>` and a newline
/// is a mismatch: Err is the reason, for the stderr line.
pub fn locate(guest: &Path) -> Result<Option<PathBuf>, String> {
    match layout::read_pointer(guest) {
        Ok(Some(name)) => Ok(Some(guest.join(name))),
        Ok(None) => Ok(None),
        // read_pointer's errors already start with "store.current: ".
        Err(e) => Err(e.to_string()),
    }
}

/// The validated guest root and its optional store directory.
pub fn current_dir_store() -> (PathBuf, Option<PathBuf>) {
    if let Some(rt) = RUNTIME.get() {
        return (rt.guest_dir.clone(), rt.store.as_ref().map(|s| s.dir.clone()));
    }
    let guest = guest_dir();
    let store = locate(&guest).unwrap_or(None);
    (guest, store)
}

/// Loads `layout.json` and computes its format-3 header line for a store directory
/// (used by tests calling `Storage::with_store` directly).
pub fn load_unverified_layout(dir: &Path) -> Option<(LayoutFacts, String)> {
    let layout = LayoutFacts::load(&dir.join(LAYOUT_FILE)).ok()?;
    let header = Header {
        format: STORE_FORMAT,
        build: layout.build_id.clone(),
    }
    .line();
    Some((layout, header))
}

/// Verifies the store under `dir` against format 3, `layout.json`, and `expect`.
/// Err is the reason, sanitized for the stderr line.
pub fn check(dir: &Path, expect: &Expect) -> Result<Store, String> {
    if let Some(build) = &expect.build_id {
        if !valid_build_id(build) {
            return Err(format!("{EXPECT_BUILD_ENV} invalid"));
        }
    }
    if let Some(sha) = &expect.kernel_sha256 {
        if !valid_sha256(sha) {
            return Err(format!("{EXPECT_KERNEL_SHA256_ENV} invalid"));
        }
    }

    // If none of the indexes, layout.json, or kernel.jsonl exist, there is no store at `dir`.
    let mut any_present = false;
    for name in INDEXES
        .iter()
        .copied()
        .chain([LAYOUT_FILE, KERNEL_INDEX])
    {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => {
                any_present = true;
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                any_present = true;
                break;
            }
        }
    }
    if !any_present {
        return Ok(Store::Absent);
    }

    // Load and validate layout.json (format 1, bounded size, not a symlink).
    let layout_path = dir.join(LAYOUT_FILE);
    match fs::symlink_metadata(&layout_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{LAYOUT_FILE}: symlink not allowed"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(format!("{LAYOUT_FILE} missing"));
        }
        Err(e) => {
            return Err(format!("{LAYOUT_FILE}: {}", sanitize(&e.to_string())));
        }
    }
    let layout = LayoutFacts::load(&layout_path)
        .map_err(|e| format!("{LAYOUT_FILE}: {}", sanitize(&e.to_string())))?;

    if !valid_build_id(&layout.build_id) {
        return Err(format!(
            "{LAYOUT_FILE} invalid buildId {}",
            shown(layout.build_id.as_bytes())
        ));
    }
    if let Some(want_build) = &expect.build_id {
        if layout.build_id != *want_build {
            return Err(format!(
                "{LAYOUT_FILE} buildId {}, expected {}",
                shown(layout.build_id.as_bytes()),
                shown(want_build.as_bytes())
            ));
        }
    }

    let want = Header {
        format: STORE_FORMAT,
        build: layout.build_id.clone(),
    }
    .line();

    // Check all three core indexes against `want`.
    for name in INDEXES {
        match first_line(&dir.join(name)) {
            Ok(None) => return Err(format!("{name} missing")),
            Ok(Some(line)) => {
                if line != want.as_bytes() {
                    return Err(format!(
                        "{name} header {}, expected {want}",
                        shown(&line)
                    ));
                }
            }
            Err(e) => return Err(format!("{name}: {}", sanitize(&e.to_string()))),
        }
    }

    // Check kernel.jsonl: mandatory + SHA-256 verified when APPOS_EXPECT_KERNEL_SHA256 is set;
    // header-checked whenever present otherwise.
    let kernel_path = dir.join(KERNEL_INDEX);
    match &expect.kernel_sha256 {
        Some(want_sha) => {
            let bytes = read_bounded(&kernel_path, KERNEL_INDEX_CAP).map_err(|e| match e {
                BoundedErr::NotFound => format!("{KERNEL_INDEX} missing"),
                BoundedErr::TooLarge => format!("{KERNEL_INDEX} too large"),
                BoundedErr::Io(io) => format!("{KERNEL_INDEX}: {}", sanitize(&io.to_string())),
            })?;
            let head = bytes.split(|&b| b == b'\n').next().unwrap_or(&[]);
            if head != want.as_bytes() {
                return Err(format!(
                    "{KERNEL_INDEX} header {}, expected {want}",
                    shown(head)
                ));
            }
            let got_sha: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if got_sha != *want_sha {
                return Err(format!(
                    "{KERNEL_INDEX} sha256 {got_sha}, expected {want_sha}"
                ));
            }
        }
        None => match first_line(&kernel_path) {
            Ok(None) => {}
            Ok(Some(line)) => {
                if line != want.as_bytes() {
                    return Err(format!(
                        "{KERNEL_INDEX} header {}, expected {want}",
                        shown(&line)
                    ));
                }
            }
            Err(e) => return Err(format!("{KERNEL_INDEX}: {}", sanitize(&e.to_string()))),
        },
    }

    Ok(Store::Current(VerifiedStore {
        dir: dir.to_path_buf(),
        layout,
        header: want,
    }))
}

enum BoundedErr {
    NotFound,
    TooLarge,
    Io(std::io::Error),
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, BoundedErr> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(BoundedErr::NotFound),
        Err(e) => return Err(BoundedErr::Io(e)),
    };
    let mut buf = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(BoundedErr::Io)?;
    if buf.len() > max {
        return Err(BoundedErr::TooLarge);
    }
    Ok(buf)
}

/// Ok(None): no such file. At most `HEADER_CAP + 1` bytes are read, so a longer first
/// line never equals a header.
fn first_line(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut head = Vec::with_capacity(HEADER_CAP + 1);
    file.take(HEADER_CAP as u64 + 1).read_to_end(&mut head)?;
    match head.iter().position(|&b| b == b'\n') {
        Some(end) => {
            head.truncate(end);
            Ok(Some(head))
        }
        None => Ok(Some(head)),
    }
}

/// What was found, safe for a log line: printable ASCII, the rest escaped, 80 at most.
fn shown(line: &[u8]) -> String {
    let mut s: String = line
        .iter()
        .take(80)
        .flat_map(|b| std::ascii::escape_default(*b))
        .map(char::from)
        .collect();
    if line.len() > 80 {
        s.push_str("...");
    }
    format!("\"{s}\"")
}

fn sanitize(s: &str) -> String {
    let mut out: String = s
        .bytes()
        .take(160)
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect();
    if s.len() > 160 {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_unpack::facts::GOLDEN_AOSP34_JSON;
    use std::fs;
    use std::os::unix::fs::symlink;

    const WANT: &str = "{\"format\":3,\"build\":\"UE1A.230829.036.A1\"}";

    fn store(label: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "appos-storecheck-{}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (name, body) in files {
            fs::write(dir.join(name), body).unwrap();
        }
        dir
    }

    fn all_with_layout(header: &str) -> Vec<(&'static str, Vec<u8>)> {
        let mut v: Vec<(&'static str, Vec<u8>)> = INDEXES
            .iter()
            .map(|n| (*n, format!("{header}\n{{\"p\":\"/\"}}\n").into_bytes()))
            .collect();
        v.push((LAYOUT_FILE, GOLDEN_AOSP34_JSON.as_bytes().to_vec()));
        v
    }

    fn run(label: &str, files: Vec<(&'static str, Vec<u8>)>, expect: &Expect) -> Result<Store, String> {
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
        let dir = store(label, &borrowed);
        let r = check(&dir, expect);
        fs::remove_dir_all(dir).unwrap();
        r
    }

    #[test]
    fn marker_names_exit_code() {
        assert!(MARKER.contains(&format!("(exit {EXIT_STORE_MISMATCH})")));
    }

    #[test]
    fn resolve_guest_dir_accepts_relative_and_rejects_escape_and_symlink() {
        let base = std::env::temp_dir().join(format!("appos-gdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("systems/aosp34-arm64-r04")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();

        assert_eq!(resolve_guest_dir(&base, None).unwrap(), base.join("guest"));
        assert_eq!(
            resolve_guest_dir(&base, Some(OsStr::new("systems/aosp34-arm64-r04"))).unwrap(),
            base.join("systems/aosp34-arm64-r04")
        );
        // Non-existent relative path is allowed (first boot before dir exists).
        assert_eq!(
            resolve_guest_dir(&base, Some(OsStr::new("systems/new-ver"))).unwrap(),
            base.join("systems/new-ver")
        );

        for bad in [
            "",
            "/etc",
            "../outside",
            "systems/../outside",
            "./guest",
            "guest/",
            "a/b/c/d/e",
            "bad space",
        ] {
            assert!(
                resolve_guest_dir(&base, Some(OsStr::new(bad))).is_err(),
                "expected reject for {bad:?}"
            );
        }

        symlink(base.join("outside"), base.join("systems/link")).unwrap();
        assert!(resolve_guest_dir(&base, Some(OsStr::new("systems/link"))).is_err());

        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn storecheck_locate_follows_the_pointer() {
        let guest = std::env::temp_dir().join(format!(
            "appos-storecheck-{}-locate",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&guest);
        fs::create_dir_all(&guest).unwrap();
        assert_eq!(locate(&guest), Ok(None));
        fs::write(guest.join("store.current"), "store-12\n").unwrap();
        assert_eq!(locate(&guest), Ok(Some(guest.join("store-12"))));
        for bad in ["store-12", "../store\n", "store\n", "store-0\n"] {
            fs::write(guest.join("store.current"), bad).unwrap();
            let why = locate(&guest).unwrap_err();
            assert!(why.starts_with("store.current: "), "{why}");
        }
        fs::remove_dir_all(guest).unwrap();
    }

    #[test]
    fn storecheck_locate_ignores_legacy_store_without_pointer() {
        let guest = store("legacy", &[]);
        let dir = guest.join("store");
        fs::create_dir_all(&dir).unwrap();
        for (name, body) in all_with_layout(WANT) {
            fs::write(dir.join(name), body).unwrap();
        }
        assert!(matches!(check(&dir, &Expect::default()), Ok(Store::Current(_))));
        assert_eq!(locate(&guest), Ok(None));
        fs::remove_dir_all(guest).unwrap();
    }

    #[test]
    fn storecheck_current_and_absent() {
        let verified = run("current", all_with_layout(WANT), &Expect::default()).unwrap();
        let Store::Current(vs) = verified else {
            panic!("expected Store::Current");
        };
        assert_eq!(vs.header, WANT);
        assert_eq!(vs.layout.build_id, "UE1A.230829.036.A1");
        assert_eq!(run("absent", Vec::new(), &Expect::default()), Ok(Store::Absent));
        assert_eq!(
            run("other", vec![("blobs.txt", b"x".to_vec())], &Expect::default()),
            Ok(Store::Absent)
        );
    }

    #[test]
    fn storecheck_accepts_non_aosp34_build_without_expectations() {
        let mut facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        facts.build_id = "AE3A.240806.019".into();
        facts.api = 35;
        let header = "{\"format\":3,\"build\":\"AE3A.240806.019\"}";
        let mut files: Vec<(&'static str, Vec<u8>)> = INDEXES
            .iter()
            .map(|n| (*n, format!("{header}\n{{\"p\":\"/\"}}\n").into_bytes()))
            .collect();
        files.push((LAYOUT_FILE, facts.to_json().into_bytes()));
        let res = run("api35", files, &Expect::default()).unwrap();
        let Store::Current(vs) = res else {
            panic!("expected Current");
        };
        assert_eq!(vs.layout.build_id, "AE3A.240806.019");
        assert_eq!(vs.header, header);
    }

    #[test]
    fn storecheck_enforces_expect_build_and_kernel_sha256() {
        let kernel_body = format!("{WANT}\n{{\"p\":\"/proc/config.gz\"}}\n").into_bytes();
        let sha: String = Sha256::digest(&kernel_body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut files = all_with_layout(WANT);
        files.push((KERNEL_INDEX, kernel_body.clone()));

        let ok_expect = Expect {
            build_id: Some("UE1A.230829.036.A1".into()),
            kernel_sha256: Some(sha.clone()),
        };
        assert!(matches!(run("exp_ok", files.clone(), &ok_expect), Ok(Store::Current(_))));

        let bad_build = Expect {
            build_id: Some("OTHER.BUILD".into()),
            kernel_sha256: Some(sha.clone()),
        };
        let err = run("exp_bad_build", files.clone(), &bad_build).unwrap_err();
        assert!(err.contains("layout.json buildId"), "{err}");

        let bad_sha = Expect {
            build_id: Some("UE1A.230829.036.A1".into()),
            kernel_sha256: Some("0".repeat(64)),
        };
        let err = run("exp_bad_sha", files, &bad_sha).unwrap_err();
        assert!(err.contains("kernel.jsonl sha256"), "{err}");

        // Missing kernel.jsonl when sha256 is expected.
        let err = run("exp_no_kernel", all_with_layout(WANT), &ok_expect).unwrap_err();
        assert_eq!(err, "kernel.jsonl missing");

        // Invalid expectation values rejected.
        assert!(Expect::parse(Some(OsStr::new("")), None).is_err());
        assert!(Expect::parse(None, Some(OsStr::new("not-hex"))).is_err());
    }

    #[test]
    fn storecheck_mismatches() {
        let exp = Expect::default();
        // Missing layout.json (e.g. old format 2 store).
        let format2: Vec<(&'static str, Vec<u8>)> = INDEXES
            .iter()
            .map(|n| (*n, b"{\"format\":2,\"build\":\"UE1A.230829.036.A1\"}\n".to_vec()))
            .collect();
        assert_eq!(run("no_layout", format2, &exp).unwrap_err(), "layout.json missing");

        // Corrupt layout.json.
        let mut bad_layout = all_with_layout(WANT);
        bad_layout.last_mut().unwrap().1 = b"{not json".to_vec();
        assert!(run("bad_layout", bad_layout, &exp).unwrap_err().starts_with("layout.json:"));

        let other_build = run(
            "build",
            all_with_layout("{\"format\":3,\"build\":\"UE1A.230829.036\"}"),
            &exp,
        )
        .unwrap_err();
        assert!(other_build.starts_with("index.jsonl header"), "{other_build}");

        // Format 1, 2, 4 are mismatches.
        assert!(run("format1", all_with_layout("{\"format\":1,\"build\":\"UE1A.230829.036.A1\"}"), &exp).is_err());
        assert!(run("format2", all_with_layout("{\"format\":2,\"build\":\"UE1A.230829.036.A1\"}"), &exp).is_err());
        assert!(run("format4", all_with_layout("{\"format\":4,\"build\":\"UE1A.230829.036.A1\"}"), &exp).is_err());
        assert!(run("fixture", all_with_layout("{\"format\":1,\"build\":\"fixture\"}"), &exp).is_err());
        assert!(run("spaces", all_with_layout("{\"format\": 3, \"build\": \"UE1A.230829.036.A1\"}"), &exp).is_err());
        assert!(run("crlf", all_with_layout(&format!("{WANT}\r")), &exp).is_err());

        // One index of another build is enough.
        let mut files = all_with_layout(WANT);
        files[2].1 = b"{\"format\":1,\"build\":\"other\"}\n".to_vec();
        assert_eq!(
            run("one", files, &exp).unwrap_err(),
            format!("ramdisk.jsonl header \"{{\\\"format\\\":1,\\\"build\\\":\\\"other\\\"}}\", expected {WANT}")
        );

        // Partial: missing apex.jsonl.
        let mut files = all_with_layout(WANT);
        files.remove(1);
        assert_eq!(run("partial", files, &exp).unwrap_err(), "apex.jsonl missing");

        // No newline is accepted; empty, too long, binary are rejected.
        let mut files = all_with_layout(WANT);
        files[0].1 = WANT.as_bytes().to_vec();
        assert!(matches!(run("nonl", files, &exp), Ok(Store::Current(_))));
        let mut files = all_with_layout(WANT);
        files[0].1 = Vec::new();
        assert!(run("empty", files, &exp).is_err());
        let mut files = all_with_layout(WANT);
        files[0].1 = vec![b'{'; 4096];
        let long = run("long", files, &exp).unwrap_err();
        assert!(long.len() < 400 && long.contains("..."), "{long}");
        let mut files = all_with_layout(WANT);
        files[1].1 = b"\x00\xff\x1b[31m\n".to_vec();
        let binary = run("binary", files, &exp).unwrap_err();
        assert!(binary.is_ascii() && !binary.contains('\x1b'), "{binary}");

        // Present kernel.jsonl with wrong header is rejected even without APPOS_EXPECT_KERNEL_SHA256.
        let mut files = all_with_layout(WANT);
        files.push((KERNEL_INDEX, b"{\"format\":2,\"build\":\"UE1A.230829.036.A1\"}\n".to_vec()));
        assert!(run("bad_kernel_hdr", files, &exp).unwrap_err().starts_with("kernel.jsonl header"));
    }

    #[test]
    fn storecheck_unreadable_index_is_a_mismatch() {
        let dir = store("dir", &[(LAYOUT_FILE, GOLDEN_AOSP34_JSON.as_bytes())]);
        for name in INDEXES {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        assert!(check(&dir, &Expect::default()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
