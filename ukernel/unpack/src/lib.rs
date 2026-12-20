//! Read-only image decoders. Guest names never become host filesystem paths.
#![forbid(unsafe_code)]

pub mod apex;
pub mod budget;
pub mod cpio;
pub mod descriptor;
pub mod erofs;
pub mod ext4;
pub mod facts;
pub mod gpt;
pub mod ikconfig;
pub mod install;
pub mod layout;
pub mod lp;
pub mod ramdisk;
pub mod sha1;
pub mod store;
pub mod zip;

use std::io::{self, Read, Seek, SeekFrom};
pub type Result<T> = io::Result<T>;
/// The store layout this unpacker writes: index headers carry it as `format`, and an
/// image descriptor's `storeFormat` must name it (docs/12 §7.1, §7.5). 3 since M9-03:
/// `layout.json` carries per-image partitions, disks, APEX, vbmeta and kernel facts.
pub const STORE_FORMAT: u32 = 3;
/// Exit status when an otherwise valid official image uses an unsupported layout
/// (mapped to `unpack_unsupported` by the App in M9-05 / M9-07).
pub const EXIT_UNSUPPORTED: i32 = 79;
/// Stderr line prefix accompanying `EXIT_UNSUPPORTED`.
pub const UNSUPPORTED_MARKER: &str = "appos-unpack: unsupported image layout (exit 79): ";
pub fn bad(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.into())
}
pub fn unsupported(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, s.into())
}
pub fn bytes(b: &[u8], o: usize, n: usize) -> Result<&[u8]> {
    b.get(o..o.checked_add(n).ok_or_else(|| bad("offset overflow"))?)
        .ok_or_else(|| bad("truncated field"))
}
pub fn u16le(b: &[u8], o: usize) -> Result<u16> {
    let s = bytes(b, o, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
pub fn u32le(b: &[u8], o: usize) -> Result<u32> {
    let s = bytes(b, o, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn u64le(b: &[u8], o: usize) -> Result<u64> {
    let high = o.checked_add(4).ok_or_else(|| bad("offset overflow"))?;
    Ok(u32le(b, o)? as u64 | ((u32le(b, high)? as u64) << 32))
}
pub fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| bad("non UTF-8 name"))
}
pub fn child(parent: &str, name: &[u8]) -> Result<String> {
    if name.is_empty()
        || name.len() > 255
        || name.contains(&0)
        || name.contains(&b'/')
        || name == b"."
        || name == b".."
    {
        return Err(bad("invalid directory name"));
    }
    let p = format!("{}/{}", parent.trim_end_matches('/'), text(name)?);
    if p.len() > 4096 {
        return Err(bad("path too long"));
    }
    Ok(p)
}
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}
pub fn length(r: &mut dyn ReadSeek) -> Result<u64> {
    r.seek(SeekFrom::End(0))
}
pub fn read_at(r: &mut dyn ReadSeek, off: u64, n: usize) -> Result<Vec<u8>> {
    let end = off
        .checked_add(n as u64)
        .ok_or_else(|| bad("read overflow"))?;
    if n > 64 * 1024 * 1024 || end > length(r)? {
        return Err(bad("read outside image"));
    }
    r.seek(SeekFrom::Start(off))?;
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// A checked logical view over disjoint physical ranges (GPT or LP extents).
pub struct View<'a> {
    r: &'a mut dyn ReadSeek,
    ranges: Vec<(u64, u64)>,
    len: u64,
    pos: u64,
}
impl<'a> View<'a> {
    pub fn new(r: &'a mut dyn ReadSeek, ranges: Vec<(u64, u64)>) -> Result<Self> {
        let physical = length(r)?;
        let mut len = 0u64;
        for &(off, size) in &ranges {
            if off.checked_add(size).filter(|&v| v <= physical).is_none() {
                return Err(bad("view outside image"));
            }
            len = len.checked_add(size).ok_or_else(|| bad("view overflow"))?;
        }
        Ok(Self {
            r,
            ranges,
            len,
            pos: 0,
        })
    }
}
impl Read for View<'_> {
    fn read(&mut self, b: &mut [u8]) -> Result<usize> {
        if self.pos >= self.len || b.is_empty() {
            return Ok(0);
        }
        let mut base = 0;
        for &(off, n) in &self.ranges {
            if self.pos < base + n {
                let delta = self.pos - base;
                let take = (n - delta).min(b.len() as u64) as usize;
                self.r.seek(SeekFrom::Start(off + delta))?;
                let got = self.r.read(&mut b[..take])?;
                self.pos += got as u64;
                return Ok(got);
            }
            base += n;
        }
        Err(bad("invalid view position"))
    }
}
impl Seek for View<'_> {
    fn seek(&mut self, from: SeekFrom) -> Result<u64> {
        let p = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
            SeekFrom::End(n) => self.len as i128 + n as i128,
        };
        if p < 0 || p > self.len as i128 {
            return Err(bad("seek outside view"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

pub fn xname(index: u8, suffix: &[u8]) -> Result<String> {
    let prefix = match index {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        6 => "security.",
        7 => "system.",
        _ => return Err(bad("unsupported xattr namespace")),
    };
    Ok(format!("{prefix}{}", text(suffix)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_view() {
        let mut r = io::Cursor::new(b"abcdef".to_vec());
        let mut v = View::new(&mut r, vec![(3, 2), (0, 2)]).unwrap();
        let mut b = Vec::new();
        v.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"deab");
        assert!(v.seek(SeekFrom::End(1)).is_err());
        assert!(View::new(&mut r, vec![(u64::MAX, 2)]).is_err());
    }
}
