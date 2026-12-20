//! SDK first-stage ramdisk view, separate from the second-stage index.
use crate::{
    cpio,
    store::{Entry, Store},
    *,
};
use std::{collections::BTreeMap, io::Cursor, path::Path};

const MAGIC: u32 = 0x184c2102;
const BLOCK: usize = 8 * 1024 * 1024;
const LIMIT: usize = 128 * 1024 * 1024;
const FSTAB_CAP: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Lz4Legacy,
    Gzip,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Lz4Legacy => "lz4-legacy",
            Format::Gzip => "gzip",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamdiskInfo {
    pub format: Format,
    pub entries: usize,
    pub fstab: Option<String>,
}

fn decode_lz4(r: &mut dyn ReadSeek) -> Result<Vec<u8>> {
    let len = length(r)?;
    let mut pos = 4;
    let mut out = Vec::new();
    let mut block = vec![0; BLOCK];
    while pos < len {
        let n = u32le(&read_at(r, pos, 4)?, 0)?;
        pos += 4;
        if n == MAGIC {
            // The SDK concatenates legacy frames as well as cpio archives.
            // This magic ends the previous frame and starts the next one.
            continue;
        }
        if n == 0 || n as usize > BLOCK + BLOCK / 255 + 16 {
            return Err(bad("LZ4 legacy block length"));
        }
        let compressed = read_at(r, pos, n as usize)?;
        pos += n as u64;
        let size = lz4_flex::block::decompress_into(&compressed, &mut block)
            .map_err(|e| bad(format!("LZ4 legacy block: {e}")))?;
        if out
            .len()
            .checked_add(size)
            .filter(|&n| n <= LIMIT)
            .is_none()
        {
            return Err(bad("ramdisk size limit"));
        }
        out.extend_from_slice(&block[..size]);
    }
    if out.is_empty() {
        return Err(bad("empty LZ4 legacy frame"));
    }
    Ok(out)
}

pub fn decode_with_format(r: &mut dyn ReadSeek) -> Result<(Format, Vec<u8>)> {
    let head = read_at(r, 0, 4)?;
    if u32le(&head, 0)? == MAGIC {
        return Ok((Format::Lz4Legacy, decode_lz4(r)?));
    }
    if head[..2] == [0x1f, 0x8b] {
        r.seek(std::io::SeekFrom::Start(0))?;
        let mut all = Vec::new();
        r.take(LIMIT as u64 + 1).read_to_end(&mut all)?;
        if all.len() > LIMIT {
            return Err(bad("ramdisk compressed size limit"));
        }
        return Ok((Format::Gzip, crate::ikconfig::gunzip_members(&all, LIMIT)?));
    }
    if head == [0x28, 0xb5, 0x2f, 0xfd]
        || head == [0xfd, 0x37, 0x7a, 0x58]
        || head[..3] == [0x42, 0x5a, 0x68]
    {
        return Err(unsupported("unsupported ramdisk compression"));
    }
    Err(bad("LZ4 legacy or gzip ramdisk magic"))
}

pub fn decode(r: &mut dyn ReadSeek) -> Result<Vec<u8>> {
    Ok(decode_with_format(r)?.1)
}

pub fn extract(r: &mut dyn ReadSeek, store: &mut Store) -> Result<usize> {
    Ok(extract_info(r, store)?.entries)
}

pub fn extract_info(r: &mut dyn ReadSeek, store: &mut Store) -> Result<RamdiskInfo> {
    let (format, plain) = decode_with_format(r)?;
    let mut raw = Cursor::new(plain);
    let mut entries = BTreeMap::new();
    let mut first_stage_fstab = None;
    let mut root_fstab = None;
    for member in cpio::parse(&mut raw)? {
        let mut e = member.entry;
        match e.t {
            'f' => {
                if (e.p == "/first_stage_ramdisk/fstab.ranchu" || e.p == "/fstab.ranchu")
                    && e.s <= FSTAB_CAP as u64
                {
                    let bytes = read_at(&mut raw, member.offset, e.s as usize)?;
                    if let Ok(s) = String::from_utf8(bytes) {
                        if e.p == "/first_stage_ramdisk/fstab.ranchu" {
                            first_stage_fstab = Some(s);
                        } else {
                            root_fstab = Some(s);
                        }
                    }
                }
                raw.set_position(member.offset);
                e.h = Some(store.blob(|w| {
                    let copied = std::io::copy(&mut (&mut raw).take(e.s), w)?;
                    if copied != e.s {
                        return Err(bad("cpio short payload"));
                    }
                    Ok(())
                })?);
            }
            'l' => {
                e.l = Some(text(&read_at(
                    &mut raw,
                    member.offset,
                    e.s.try_into().map_err(|_| bad("cpio link size"))?,
                )?)?)
            }
            _ => {}
        }
        entries.insert(e.p.clone(), e);
    }
    entries.insert(
        "/".into(),
        Entry::new("/".into(), 0o40755, 0, 0, 0, "ramdisk")?,
    );
    store.write_index(Path::new("ramdisk.jsonl"), &entries)?;
    Ok(RamdiskInfo {
        format,
        entries: entries.len(),
        fstab: first_stage_fstab.or(root_fstab),
    })
}
