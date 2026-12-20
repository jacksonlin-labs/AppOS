//! M5-09 (docs/12 §7.4, §13.2): where an installed image lives under the App's `files/`.
//!
//! ```text
//! files/guest/store-<n>/        a store, as `extract` writes it; n is 1..=999999999
//! files/guest/store.current     the one in use: its name and a newline, nothing else
//! files/guest/store.current.tmp the next pointer, before its rename over store.current
//! files/guest/store.lock        the lock's file where it is a flock (install.rs `lock`)
//! files/image/<id>.zip.part     a download in progress (M5-10)
//! files/image/<id>.zip          a downloaded zip, kept or not as the user set
//! files/image/tmp/              the three members of an unpack in progress
//! ```
//!
//! A switch is one `rename` of the pointer, so every point an unpack can stop at leaves
//! either the old store in use or none: what no pointer names is left over, and `clean`
//! removes it. `files/guest/store/` is the layout before M5-09 (the x86_64 fixture, tests
//! that build a store of their own, development devices); with no pointer the service
//! still reads it, and nothing here deletes it.
use crate::*;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// The pointer file, under `guest/`.
pub const POINTER: &str = "store.current";
/// The pointer before it is renamed into place.
pub const POINTER_TMP: &str = "store.current.tmp";
/// The lock file, under `guest/`.
pub const LOCK: &str = "store.lock";
/// The store directories' names: this prefix and a decimal number.
pub const PREFIX: &str = "store-";
/// The largest pointer file read: the name and its newline.
pub const POINTER_MAX: usize = 32;

/// `store-<n>` for n in 1..=999_999_999.
pub fn store_name(n: u64) -> String {
    format!("{PREFIX}{n}")
}

/// The n of a `store-<n>` name: digits only, no leading zero, 1..=999_999_999.
pub fn store_number(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?;
    if digits.is_empty()
        || digits.len() > 9
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// Default relative store root under `files/` (before M9: `files/guest/`).
pub const DEFAULT_ROOT: &str = "guest";

/// Validate a relative root path under `files/` (e.g. `"guest"` or `"systems/aosp34-arm64-r04"`).
/// Refuses absolute paths, `..`, `.`, NUL, symlinks-by-component-syntax, or unusual characters.
pub fn validate_root(root: &str) -> Result<PathBuf> {
    if root.is_empty() || root.contains('\0') || root.starts_with('/') || root.ends_with('/') {
        return Err(bad("invalid --root path"));
    }
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for seg in root.split('/') {
        depth += 1;
        if depth > 4
            || seg.is_empty()
            || seg.len() > 64
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(bad("invalid --root path"));
        }
        out.push(seg);
    }
    Ok(out)
}

/// The paths of one App's `files/` directory for a single store root (`--root`, default `guest`).
#[derive(Clone, Debug)]
pub struct Layout {
    pub files: PathBuf,
    pub root: PathBuf,
}

impl Layout {
    pub fn new(files: &Path) -> Layout {
        Layout {
            files: files.to_path_buf(),
            root: PathBuf::from(DEFAULT_ROOT),
        }
    }
    pub fn with_root(files: &Path, root: &str) -> Result<Layout> {
        Ok(Layout {
            files: files.to_path_buf(),
            root: validate_root(root)?,
        })
    }
    pub fn guest(&self) -> PathBuf {
        self.files.join(&self.root)
    }
    pub fn image(&self) -> PathBuf {
        self.files.join("image")
    }
    pub fn tmp(&self) -> PathBuf {
        self.image().join("tmp")
    }
    pub fn pointer(&self) -> PathBuf {
        self.guest().join(POINTER)
    }
    pub fn pointer_tmp(&self) -> PathBuf {
        self.guest().join(POINTER_TMP)
    }
    pub fn lock(&self) -> PathBuf {
        self.guest().join(LOCK)
    }
    /// Global lock file under `files/image/` for non-Linux/Android hosts (e.g. macOS)
    /// so operations on different `--root`s serialize access to shared `files/image/tmp`.
    pub fn global_lock(&self) -> PathBuf {
        self.image().join(".unpack.lock")
    }
    /// Verify no existing path component between `files/` and the target root or `image/tmp`
    /// is a symlink (prevents escaping `--files` via symlinked root directories).
    pub fn check_no_symlinks(&self) -> Result<()> {
        let mut cur = self.files.clone();
        for comp in self.root.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(bad("layout: symlink component in --root"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
        for path in [self.image(), self.tmp()] {
            match fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(bad("layout: symlink in image/"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn store(&self, name: &str) -> PathBuf {
        self.guest().join(name)
    }
    /// The downloaded zip of descriptor entry `id` (an id is a slug, descriptor.rs).
    pub fn zip(&self, id: &str) -> PathBuf {
        self.image().join(format!("{id}.zip"))
    }
    pub fn part(&self, id: &str) -> PathBuf {
        self.image().join(format!("{id}.zip.part"))
    }

    /// The store the pointer names, None when there is no pointer. A pointer that is not
    /// exactly `store-<n>` and one newline is an error: it was not written by us.
    pub fn current(&self) -> Result<Option<String>> {
        read_pointer(&self.guest())
    }

    /// The `store-<n>` directories under `guest/`, by n. Anything else is not listed.
    pub fn stores(&self) -> Result<Vec<(u64, String)>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(self.guest()) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(out),
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
            let Some(n) = store_number(&name) else { continue };
            if entry.file_type()?.is_dir() {
                out.push((n, name));
            }
        }
        out.sort();
        Ok(out)
    }

    /// What `clean` removes: every `store-<n>` the pointer does not name, the pointer's
    /// temporary file and `image/tmp/`, those that exist. With an invalid pointer nothing
    /// under `guest/` is listed (it cannot be told which store is in use); `image/tmp/` is.
    pub fn leftovers(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        if let Ok(current) = self.current() {
            for (_, name) in self.stores()? {
                if current.as_deref() != Some(name.as_str()) {
                    out.push(self.store(&name));
                }
            }
            if fs::symlink_metadata(self.pointer_tmp()).is_ok() {
                out.push(self.pointer_tmp());
            }
        }
        if fs::symlink_metadata(self.tmp()).is_ok() {
            out.push(self.tmp());
        }
        Ok(out)
    }
}

/// `guest/store.current` read and checked (see `Layout::current`).
pub fn read_pointer(guest: &Path) -> Result<Option<String>> {
    let bytes = match fs::read(guest.join(POINTER)) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    if bytes.len() > POINTER_MAX {
        return Err(bad("store.current: too long"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("store.current: not UTF-8"))?;
    let name = text
        .strip_suffix('\n')
        .ok_or_else(|| bad("store.current: no newline"))?;
    if store_number(name).is_none() {
        return Err(bad("store.current: not store-<n>"));
    }
    Ok(Some(name.to_string()))
}

/// The bytes of the regular files under `path` (itself one, or a tree), symlinks not
/// followed and not counted; 0 for a path that does not exist.
pub fn tree_bytes(path: &Path) -> Result<u64> {
    let meta = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        result => result?,
    };
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut pending = vec![path.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("appos-layout-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("guest")).unwrap();
        p
    }

    #[test]
    fn layout_store_names() {
        assert_eq!(store_name(7), "store-7");
        assert_eq!(store_number("store-7"), Some(7));
        assert_eq!(store_number("store-999999999"), Some(999_999_999));
        for bad in ["store-", "store-0", "store-07", "store-1000000000", "store-1a", "store", "x-1", "store-+1", "store-1/"] {
            assert_eq!(store_number(bad), None, "{bad}");
        }
    }

    #[test]
    fn layout_pointer_is_strict() {
        let files = scratch("pointer");
        let l = Layout::new(&files);
        assert_eq!(l.current().unwrap(), None);
        fs::write(l.pointer(), "store-3\n").unwrap();
        assert_eq!(l.current().unwrap().as_deref(), Some("store-3"));
        for bad in ["store-3", "store-3\n\n", "store-3 \n", "../x\n", "store/\n", "store-03\n", ""] {
            fs::write(l.pointer(), bad).unwrap();
            assert!(l.current().is_err(), "{bad:?}");
        }
        fs::write(l.pointer(), vec![b'a'; 40]).unwrap();
        assert!(l.current().is_err());
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn layout_leftovers() {
        let files = scratch("leftovers");
        let l = Layout::new(&files);
        for d in ["store-1", "store-2", "store-10", "store", "store-x"] {
            fs::create_dir_all(l.store(d)).unwrap();
        }
        fs::write(l.store("store-5"), "a file, not a store").unwrap();
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.pointer(), "store-2\n").unwrap();
        fs::write(l.pointer_tmp(), "store-10\n").unwrap();
        let names: Vec<_> = l.stores().unwrap().into_iter().map(|(_, n)| n).collect();
        assert_eq!(names, ["store-1", "store-2", "store-10"]);
        let mut got = l.leftovers().unwrap();
        got.sort();
        let mut want = vec![l.store("store-1"), l.store("store-10"), l.pointer_tmp(), l.tmp()];
        want.sort();
        assert_eq!(got, want);
        // An invalid pointer: no store can be called unused.
        fs::write(l.pointer(), "nonsense\n").unwrap();
        assert_eq!(l.leftovers().unwrap(), vec![l.tmp()]);
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn layout_tree_bytes() {
        let files = scratch("bytes");
        let d = files.join("guest/store-1/blobs/ab");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("x"), [0u8; 100]).unwrap();
        fs::write(files.join("guest/store-1/index.jsonl"), [0u8; 23]).unwrap();
        assert_eq!(tree_bytes(&files.join("guest/store-1")).unwrap(), 123);
        assert_eq!(tree_bytes(&files.join("guest/store-1/index.jsonl")).unwrap(), 23);
        assert_eq!(tree_bytes(&files.join("absent")).unwrap(), 0);
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn layout_root_validation_and_isolation() {
        for bad_root in [
            "",
            "/",
            "/guest",
            "guest/",
            "..",
            ".",
            "systems/../guest",
            "systems/./a",
            "a//b",
            "a/b/c/d/e",
            "bad space",
            "systems/a\0b",
        ] {
            assert!(validate_root(bad_root).is_err(), "{bad_root:?}");
        }
        let files = scratch("isolation");
        let a = Layout::with_root(&files, "systems/aosp34-arm64-r04").unwrap();
        let b = Layout::with_root(&files, "systems/aosp35-arm64-r02").unwrap();
        for dir in [
            a.store("store-1"),
            a.store("store-2"),
            b.store("store-1"),
            b.store("store-2"),
            files.join("guest/store-9"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(a.pointer(), "store-2\n").unwrap();
        fs::write(b.pointer(), "store-1\n").unwrap();
        assert_eq!(a.leftovers().unwrap(), vec![a.store("store-1")]);
        assert_eq!(b.leftovers().unwrap(), vec![b.store("store-2")]);
        fs::remove_dir_all(files).unwrap();
    }
}
