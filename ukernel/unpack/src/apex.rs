use crate::{ext4::Ext4, store::Store, zip::Zip, *};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::Path,
};

#[derive(Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    pub version: u64,
}
fn varint(b: &[u8], p: &mut usize) -> Result<u64> {
    let mut n = 0;
    for i in 0..10 {
        let x = *b.get(*p).ok_or_else(|| bad("protobuf truncated"))?;
        *p += 1;
        if i == 9 && x > 1 {
            return Err(bad("protobuf overflow"));
        }
        n |= ((x & 127) as u64) << (i * 7);
        if x & 128 == 0 {
            return Ok(n);
        }
    }
    Err(bad("protobuf varint"))
}
pub fn manifest(b: &[u8]) -> Result<Manifest> {
    let mut p = 0;
    let mut name = None;
    let mut version = None;
    while p < b.len() {
        let key = varint(b, &mut p)?;
        if key >> 3 == 0 {
            return Err(bad("protobuf field zero"));
        }
        match key & 7 {
            0 => {
                let value = varint(b, &mut p)?;
                if key >> 3 == 2 {
                    if version.replace(value).is_some() {
                        return Err(bad("duplicate manifest version"));
                    }
                } else if key >> 3 == 1 {
                    return Err(bad("manifest name wire type"));
                }
            }
            2 => {
                let len = usize::try_from(varint(b, &mut p)?).map_err(|_| bad("protobuf size"))?;
                let v = bytes(b, p, len)?;
                p += len;
                if key >> 3 == 1 {
                    if name.replace(text(v)?).is_some() {
                        return Err(bad("duplicate manifest name"));
                    }
                } else if key >> 3 == 2 {
                    return Err(bad("manifest version wire type"));
                }
            }
            1 | 5 => {
                if key >> 3 <= 2 {
                    return Err(bad("manifest wire type"));
                }
                let n = if key & 7 == 1 { 8 } else { 4 };
                bytes(b, p, n)?;
                p += n;
            }
            _ => return Err(bad("protobuf wire type")),
        }
    }
    let name = name.ok_or_else(|| bad("manifest missing name"))?;
    let version = version.ok_or_else(|| bad("manifest missing version"))?;
    if name.is_empty()
        || name.len() > 255
        || !name
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
        || version == 0
        || version > i64::MAX as u64
    {
        return Err(bad("manifest identity"));
    }
    Ok(Manifest { name, version })
}
#[derive(Debug)]
pub struct Mapping {
    pub name: String,
    pub version: u64,
    pub id: String,
    pub kind: &'static str,
    pub source: String,
    pub source_h: String,
    pub active: String,
    pub active_h: String,
    pub payload_off: u64,
    pub payload_size: u64,
    pub payload_h: String,
    pub activation: &'static str,
    pub root: String,
}
impl Mapping {
    fn json(&self) -> String {
        use crate::store::json;
        format!(
            "{{\"name\":{},\"version\":{},\"id\":{},\"kind\":{},\"source\":{},\"source_h\":{},\"active\":{},\"active_h\":{},\"payload_off\":{},\"payload_size\":{},\"payload_h\":{},\"activation\":{},\"root\":{}}}",
            json(&self.name), self.version, json(&self.id), json(self.kind),
            json(&self.source), json(&self.source_h), json(&self.active),
            json(&self.active_h), self.payload_off, self.payload_size,
            json(&self.payload_h), json(self.activation), json(&self.root)
        )
    }
}

#[derive(Default)]
struct Mappings {
    names: BTreeMap<String, Mapping>,
    ids: BTreeSet<String>,
    identities: BTreeSet<(String, u64, String)>,
}
impl Mappings {
    fn insert(&mut self, m: Mapping) -> Result<()> {
        let identity = (m.name.clone(), m.version, m.payload_h.clone());
        if self.names.contains_key(&m.name)
            || self.ids.contains(&m.id)
            || self.identities.contains(&identity)
        {
            return Err(bad("duplicate APEX name / id / identity"));
        }
        self.ids.insert(m.id.clone());
        self.identities.insert(identity);
        self.names.insert(m.name.clone(), m);
        Ok(())
    }
    fn write(&self, root: &Path, header: &crate::store::Header) -> Result<()> {
        let tmp = root.join(".apex-map.tmp");
        let result = (|| {
            let mut f = File::create(&tmp)?;
            writeln!(f, "{}", header.line())?;
            for m in self.names.values() {
                writeln!(f, "{}", m.json())?;
            }
            f.flush()?;
            drop(f);
            fs::rename(&tmp, root.join("apex.jsonl"))
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

// Zip::open/extract have validated the directory and the payload's local header.
// Locate its stored bytes here to keep activation offsets in the APEX layer.
fn payload_offset(f: &mut File) -> Result<u64> {
    let len = length(f)?;
    let tail = read_at(f, len.saturating_sub(65557), len.min(65557) as usize)?;
    let end = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            tail[i..i + 4] == [0x50, 0x4b, 5, 6]
                && u16le(&tail, i + 20).is_ok_and(|n| i + 22 + n as usize == tail.len())
        })
        .ok_or_else(|| bad("APEX ZIP end record"))?;
    let mut off = u32le(&tail, end + 16)? as u64;
    for _ in 0..u16le(&tail, end + 10)? {
        let c = read_at(f, off, 46)?;
        let n = u16le(&c, 28)? as usize;
        if read_at(f, off + 46, n)? == b"apex_payload.img" {
            if u16le(&c, 10)? != 0 {
                return Err(bad("APEX payload must be stored for offset mapping"));
            }
            let local = u32le(&c, 42)? as u64;
            let h = read_at(f, local, 30)?;
            return Ok(local + 30 + u16le(&h, 26)? as u64 + u16le(&h, 28)? as u64);
        }
        off += 46 + n as u64 + u16le(&c, 30)? as u64 + u16le(&c, 32)? as u64;
    }
    Err(bad("APEX missing payload"))
}

fn digest(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(crate::store::hex(&hash.finalize()));
        }
        hash.update(&buf[..n]);
    }
}

fn payload(path: &Path, stage: &Path) -> Result<(Manifest, u64, u64, String)> {
    let mut f = File::open(path)?;
    let mut z = Zip::open(&mut f)?;
    let id = manifest(&z.small("apex_manifest.pb", 1024 * 1024)?)?;
    let mut out = File::create(stage)?;
    let n = z.extract("apex_payload.img", &mut out)?;
    drop(out);
    drop(z);
    let off = payload_offset(&mut f)?;
    Ok((id, off, n, digest(stage)?))
}

fn inspect(store: &mut Store, e: &crate::store::Entry, stage: &Path) -> Result<Mapping> {
    let source_h = e.h.as_ref().ok_or_else(|| bad("APEX blob"))?.clone();
    let path = store.blob_path(&source_h);
    let capex = e.p.ends_with(".capex");
    let (active_h, outer) = if capex {
        let mut f = File::open(&path)?;
        let mut z = Zip::open(&mut f)?;
        let outer = manifest(&z.small("apex_manifest.pb", 1024 * 1024)?)?;
        let h = store.blob(|w| z.extract("original_apex", w).map(|_| ()))?;
        (h, Some(outer))
    } else {
        (source_h.clone(), None)
    };
    let (manifest, payload_off, payload_size, payload_h) =
        payload(&store.blob_path(&active_h), stage)?;
    if outer.as_ref().is_some_and(|outer| outer != &manifest) {
        return Err(bad("capex manifest mismatch"));
    }
    let id = format!("{}@{}", manifest.name, manifest.version);
    Ok(Mapping {
        name: manifest.name,
        version: manifest.version,
        root: format!("/apex/{id}"),
        active: if capex {
            format!("/data/apex/decompressed/{id}.decompressed.apex")
        } else {
            e.p.clone()
        },
        id,
        kind: if capex { "capex" } else { "apex" },
        source: e.p.clone(),
        source_h,
        active_h,
        payload_off,
        payload_size,
        payload_h,
        activation: if capex { "dm" } else { "loop" },
    })
}
pub fn extract(store: &mut Store) -> Result<usize> {
    Ok(extract_facts(store)?.len())
}

pub fn extract_facts(store: &mut Store) -> Result<Vec<crate::facts::ApexFact>> {
    let items: Vec<_> = store
        .entries
        .values()
        .filter(|e| {
            e.t == 'f'
                && e.p.starts_with("/system/apex/")
                && (e.p.ends_with(".apex") || e.p.ends_with(".capex"))
        })
        .cloned()
        .collect();
    let mut mappings = Mappings::default();
    let stage = store.root.join(".apex-payload.tmp");
    let result = (|| {
        for e in &items {
            let m = inspect(store, e, &stage)?;
            let root = m.root.clone();
            eprintln!("apex {} {} ({} bytes)", m.name, m.version, m.payload_size);
            mappings.insert(m)?;
            Ext4::open(&mut File::open(&stage)?)?
                .extract(store, &root, "apex")
                .map_err(|e| bad(format!("{root}: {e}")))?;
        }
        mappings.write(&store.root, &store.header)?;
        Ok(mappings
            .names
            .values()
            .map(|m| crate::facts::ApexFact {
                file: m.source.clone(),
                name: m.name.clone(),
                version: m.version,
            })
            .collect())
    })();
    if stage.exists() {
        fs::remove_file(stage)?;
    }
    result
}

/// Record non-system APEX containers (e.g. `/vendor/apex/*`, `/system_ext/apex/*`) in
/// `layout.json` without extracting their payloads (M9-03: not expanded in M9).
pub fn scan_extra(store: &Store) -> Result<Vec<crate::facts::ExtraApexFact>> {
    let mut out = Vec::new();
    for e in store.entries.values() {
        if e.t != 'f' || e.p.starts_with("/system/apex/") {
            continue;
        }
        if !e.p.ends_with(".apex") && !e.p.ends_with(".capex") {
            continue;
        }
        let Some(rest) = e.p.strip_prefix('/') else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 || parts[1] != "apex" || parts[0].is_empty() {
            continue;
        }
        let h = e.h.as_ref().ok_or_else(|| bad("extra APEX blob"))?;
        let mut f = File::open(store.blob_path(h))?;
        let mut z = Zip::open(&mut f)?;
        let id = manifest(&z.small("apex_manifest.pb", 1024 * 1024)?)?;
        out.push(crate::facts::ExtraApexFact {
            partition: parts[0].to_string(),
            file: e.p.clone(),
            name: id.name,
            version: id.version,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(members: &[(&str, &[u8], u16, usize)]) -> Vec<u8> {
        let mut b = Vec::new();
        let mut central = Vec::new();
        for &(name, data, method, extra) in members {
            let local = b.len() as u32;
            let packed = if method == 0 {
                data.to_vec()
            } else {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            };
            let crc = crate::gpt::crc32(data);
            let mut h = vec![0u8; 30];
            h[..4].copy_from_slice(&0x04034b50u32.to_le_bytes());
            h[8..10].copy_from_slice(&method.to_le_bytes());
            h[14..18].copy_from_slice(&crc.to_le_bytes());
            h[18..22].copy_from_slice(&(packed.len() as u32).to_le_bytes());
            h[22..26].copy_from_slice(&(data.len() as u32).to_le_bytes());
            h[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            h[28..30].copy_from_slice(&(extra as u16).to_le_bytes());
            b.extend(h);
            b.extend(name.as_bytes());
            b.resize(b.len() + extra, 0);
            b.extend(&packed);
            let mut c = vec![0u8; 46];
            c[..4].copy_from_slice(&0x02014b50u32.to_le_bytes());
            c[10..12].copy_from_slice(&method.to_le_bytes());
            c[16..20].copy_from_slice(&crc.to_le_bytes());
            c[20..24].copy_from_slice(&(packed.len() as u32).to_le_bytes());
            c[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
            c[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            c[42..46].copy_from_slice(&local.to_le_bytes());
            central.extend(c);
            central.extend(name.as_bytes());
        }
        let mut end = vec![0u8; 22];
        end[..4].copy_from_slice(&0x06054b50u32.to_le_bytes());
        end[8..10].copy_from_slice(&(members.len() as u16).to_le_bytes());
        end[10..12].copy_from_slice(&(members.len() as u16).to_le_bytes());
        end[12..16].copy_from_slice(&(central.len() as u32).to_le_bytes());
        end[16..20].copy_from_slice(&(b.len() as u32).to_le_bytes());
        b.extend(central);
        b.extend(end);
        b
    }

    fn container(method: u16) -> Vec<u8> {
        archive(&[
            ("apex_payload.img", b"synthetic payload", method, 4050),
            ("apex_manifest.pb", b"\x0a\x03a.b\x10\x01", 0, 0),
        ])
    }

    fn fixture(label: &str) -> Store {
        let root = std::env::temp_dir().join(format!("appos-apex-{}-{label}", std::process::id()));
        Store::new(&root, crate::store::Header { format: 1, build: "test".into() }).unwrap()
    }

    fn entry(store: &mut Store, name: &str, data: &[u8]) -> crate::store::Entry {
        let mut e = crate::store::Entry::new(
            format!("/system/apex/{name}"),
            0o100644,
            0,
            0,
            data.len() as u64,
            "system",
        )
        .unwrap();
        e.h = Some(store.blob(|w| w.write_all(data)).unwrap());
        e
    }

    #[test]
    fn apex_stored_mapping() {
        let mut s = fixture("stored");
        let bytes = container(0);
        let e = entry(&mut s, "a.apex", &bytes);
        let stage = s.root.join("payload");
        let m = inspect(&mut s, &e, &stage).unwrap();
        assert_eq!((&*m.name, m.version, &*m.id), ("a.b", 1, "a.b@1"));
        assert_eq!((m.kind, m.activation), ("apex", "loop"));
        assert_eq!(m.active, e.p);
        assert_eq!(m.active_h, m.source_h);
        assert_eq!(m.payload_off, 4096);
        assert_eq!(m.payload_size, 17);
        assert_eq!(
            m.payload_h,
            crate::store::hex(&Sha256::digest(b"synthetic payload"))
        );
        assert_eq!(&bytes[4096..4113], b"synthetic payload");
        assert_eq!(m.root, "/apex/a.b@1");
        let mut maps = Mappings::default();
        maps.insert(m).unwrap();
        maps.write(&s.root, &s.header).unwrap();
        let text = fs::read_to_string(s.root.join("apex.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(
            text.lines().next().unwrap(),
            "{\"format\":1,\"build\":\"test\"}"
        );
        fs::remove_dir_all(s.root).unwrap();
    }

    #[test]
    fn apex_capex_original_blob_and_mapping() {
        let mut s = fixture("capex");
        let original = container(0);
        let bytes = archive(&[
            ("original_apex", &original, 8, 0),
            ("apex_manifest.pb", b"\x0a\x03a.b\x10\x01", 0, 0),
        ]);
        let e = entry(&mut s, "a.capex", &bytes);
        let stage = s.root.join("payload");
        let m = inspect(&mut s, &e, &stage).unwrap();
        assert_eq!((m.kind, m.activation), ("capex", "dm"));
        assert_eq!(m.active, "/data/apex/decompressed/a.b@1.decompressed.apex");
        assert_ne!(m.source_h, m.active_h);
        assert_eq!(fs::read(s.blob_path(&m.active_h)).unwrap(), original);
        assert_eq!(m.active_h, crate::store::hex(&Sha256::digest(&original)));
        assert_eq!((m.payload_off, m.payload_size), (4096, 17));
        fs::remove_dir_all(s.root).unwrap();
    }

    #[test]
    fn apex_deflated_payload_rejected() {
        let mut s = fixture("deflate");
        for capex in [false, true] {
            let original = container(8);
            let bytes = if capex {
                archive(&[
                    ("original_apex", &original, 8, 0),
                    ("apex_manifest.pb", b"\x0a\x03a.b\x10\x01", 0, 0),
                ])
            } else {
                original
            };
            let e = entry(&mut s, if capex { "a.capex" } else { "a.apex" }, &bytes);
            let stage = s.root.join("payload");
            let err = inspect(&mut s, &e, &stage).unwrap_err();
            assert!(err.to_string().contains("must be stored"));
        }
        fs::remove_dir_all(s.root).unwrap();
    }

    #[test]
    fn apex_duplicate_identity_name_and_id_rejected() {
        let mut s = fixture("duplicate");
        let e = entry(&mut s, "a.apex", &container(0));
        let stage = s.root.join("payload");
        let mut maps = Mappings::default();
        maps.insert(inspect(&mut s, &e, &stage).unwrap()).unwrap();
        // Same full identity; same id with changed content; same name with a
        // different version/content must all fail, never replace an entry.
        for (version, hash) in [(1, "same"), (1, "different"), (2, "different")] {
            let mut m = inspect(&mut s, &e, &stage).unwrap();
            m.version = version;
            m.id = format!("{}@{version}", m.name);
            if hash == "different" {
                m.payload_h = "0".repeat(64);
            }
            assert!(maps.insert(m).is_err());
        }
        assert_eq!(maps.names.len(), 1);
        fs::remove_dir_all(s.root).unwrap();
    }

    #[test]
    fn apex_protobuf() {
        assert_eq!(
            manifest(b"\x0a\x03a.b\x10\x81\x01\x1a\x01x").unwrap(),
            Manifest {
                name: "a.b".into(),
                version: 129
            }
        );
        for b in [
            b"\x0a\xff".as_slice(),
            b"\x0a\x03abc\x10\x80",
            b"\x0a\x05ab",
            b"\x0a\x03../\x10\x01",
            b"\x00",
        ] {
            assert!(manifest(b).is_err());
        }
    }
}
