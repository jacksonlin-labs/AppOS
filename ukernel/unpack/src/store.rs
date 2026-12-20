use crate::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct Entry {
    pub p: String,
    pub t: char,
    pub m: u16,
    pub u: u32,
    pub g: u32,
    pub s: u64,
    pub h: Option<String>,
    pub l: Option<String>,
    pub r: Option<u64>,
    pub x: BTreeMap<String, Vec<u8>>,
    pub o: String,
}
impl Entry {
    pub fn new(p: String, mode: u16, u: u32, g: u32, s: u64, o: &str) -> Result<Self> {
        let t = match mode >> 12 {
            8 => 'f',
            4 => 'd',
            10 => 'l',
            2 => 'c',
            6 => 'b',
            1 => 'p',
            12 => 's',
            _ => return Err(bad("inode type")),
        };
        Ok(Self {
            p,
            t,
            m: mode & 0xfff,
            u,
            g,
            s,
            h: None,
            l: None,
            r: None,
            x: BTreeMap::new(),
            o: o.to_string(),
        })
    }
    pub fn json(&self) -> String {
        let mut s = format!(
            "{{\"p\":{},\"t\":\"{}\",\"m\":{},\"u\":{},\"g\":{},\"s\":{}",
            json(&self.p),
            self.t,
            self.m,
            self.u,
            self.g,
            self.s
        );
        if let Some(h) = &self.h {
            s.push_str(&format!(",\"h\":{}", json(h)));
        }
        if let Some(l) = &self.l {
            s.push_str(&format!(",\"l\":{}", json(l)));
        }
        if let Some(r) = self.r {
            s.push_str(&format!(",\"r\":{r}"));
        }
        s.push_str(",\"x\":{");
        for (i, (k, v)) in self.x.iter().enumerate() {
            if i != 0 {
                s.push(',');
            }
            s.push_str(&format!("{}:{}", json(k), json(&base64(v))));
        }
        s.push_str(&format!("}},\"o\":{}}}", json(&self.o)));
        s
    }
}
pub fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
pub fn base64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        for i in 0..4 {
            s.push(if i > c.len() {
                '='
            } else {
                A[((n >> (18 - i * 6)) & 63) as usize] as char
            });
        }
    }
    s
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The first line of every store index: which layout, from which build. The service
/// compares it before it reads anything else of a store (docs/12 §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub format: u32,
    pub build: String,
}
impl Header {
    pub fn line(&self) -> String {
        format!("{{\"format\":{},\"build\":{}}}", self.format, json(&self.build))
    }
}

pub struct Store {
    pub root: PathBuf,
    pub entries: BTreeMap<String, Entry>,
    pub header: Header,
    serial: u64,
}
impl Store {
    pub fn new(root: &Path, header: Header) -> Result<Self> {
        fs::create_dir_all(root.join("blobs"))?;
        Ok(Self {
            root: root.to_owned(),
            entries: BTreeMap::new(),
            header,
            serial: 0,
        })
    }
    pub fn blob_path(&self, h: &str) -> PathBuf {
        self.root.join("blobs").join(&h[..2]).join(h)
    }
    pub fn blob(&mut self, fill: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<String> {
        self.serial += 1;
        let tmp = self
            .root
            .join(format!(".blob-{}-{}", std::process::id(), self.serial));
        let result = (|| {
            let f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let mut w = HashWriter {
                f,
                hash: Sha256::new(),
            };
            fill(&mut w)?;
            w.f.flush()?;
            let h = hex(&w.hash.finalize());
            drop(w.f);
            let dest = self.blob_path(&h);
            fs::create_dir_all(dest.parent().ok_or_else(|| bad("blob parent"))?)?;
            if dest.exists() {
                let mut existing = File::open(&dest)?;
                let mut hash = Sha256::new();
                let mut buf = [0u8; 65536];
                loop {
                    let n = existing.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&buf[..n]);
                }
                if hex(&hash.finalize()) != h {
                    return Err(bad("existing blob hash mismatch"));
                }
                fs::remove_file(&tmp)?;
            } else {
                fs::rename(&tmp, &dest)?;
            }
            Ok(h)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
    pub fn insert(&mut self, e: Entry) -> Result<()> {
        if let Some(old) = self.entries.get(&e.p) {
            // Mount roots replace system-as-root's empty mountpoint directories.
            if old.t != 'd' || e.t != 'd' || old.o != "system" || e.o == "system" {
                return Err(bad(format!("duplicate path {}", e.p)));
            }
        }
        self.entries.insert(e.p.clone(), e);
        Ok(())
    }
    pub fn finish(&self) -> Result<()> {
        self.write_index(Path::new("index.jsonl"), &self.entries)
    }
    pub fn write_index(&self, name: &Path, entries: &BTreeMap<String, Entry>) -> Result<()> {
        let tmp = self.root.join(name).with_extension("tmp");
        let mut f = File::create(&tmp)?;
        writeln!(f, "{}", self.header.line())?;
        for e in entries.values() {
            writeln!(f, "{}", e.json())?;
        }
        f.flush()?;
        drop(f);
        fs::rename(tmp, self.root.join(name))
    }
}
struct HashWriter {
    f: File,
    hash: Sha256,
}
impl Write for HashWriter {
    fn write(&mut self, b: &[u8]) -> Result<usize> {
        let n = self.f.write(b)?;
        self.hash.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> Result<()> {
        self.f.flush()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encoding() {
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(json("a\n\"\\"), "\"a\\u000a\\\"\\\\\"");
    }
    #[test]
    fn idempotent_store() {
        let p = std::env::temp_dir().join(format!("appos-store-{}", std::process::id()));
        let header = Header { format: 1, build: "B.1".into() };
        assert_eq!(header.line(), "{\"format\":1,\"build\":\"B.1\"}");
        let mut s = Store::new(&p, header).unwrap();
        let a = s.blob(|w| w.write_all(b"hello")).unwrap();
        assert_eq!(a, s.blob(|w| { w.write_all(b"hello") }).unwrap());
        s.finish().unwrap();
        let a = fs::read(p.join("index.jsonl")).unwrap();
        s.finish().unwrap();
        assert_eq!(a, fs::read(p.join("index.jsonl")).unwrap());
        fs::remove_dir_all(p).unwrap();
    }
}
