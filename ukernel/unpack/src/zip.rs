use crate::*;
use std::{
    collections::BTreeMap,
    io::{SeekFrom, Write},
};

#[derive(Clone)]
pub struct Member {
    pub name: String,
    pub size: u64,
    compressed: u64,
    method: u16,
    crc: u32,
    local: u64,
    flags: u16,
}
pub struct Zip<'a> {
    r: &'a mut dyn ReadSeek,
    pub members: BTreeMap<String, Member>,
    central: u64,
}
/// Parse ZIP64 Extended Information Extra Field (tag 0x0001, PKWARE APPNOTE §4.5.3).
/// Fields appear in fixed order (uncompressed size, compressed size, local header offset)
/// only when the corresponding 32-bit header field is 0xFFFFFFFF.
fn zip64_extra(
    extra: &[u8],
    size32: u32,
    comp32: u32,
    local32: Option<u32>,
) -> Result<(u64, u64, u64)> {
    let need_size = size32 == u32::MAX;
    let need_comp = comp32 == u32::MAX;
    let need_local = local32 == Some(u32::MAX);
    if !need_size && !need_comp && !need_local {
        return Ok((size32 as u64, comp32 as u64, local32.unwrap_or(0) as u64));
    }
    let mut pos = 0usize;
    while pos < extra.len() {
        let hdr = bytes(extra, pos, 4)?;
        let tag = u16le(hdr, 0)?;
        let len = u16le(hdr, 2)? as usize;
        pos += 4;
        let data = bytes(extra, pos, len)?;
        pos += len;
        if tag != 0x0001 {
            continue;
        }
        let mut cur = 0usize;
        let size = if need_size {
            let v = u64le(data, cur)?;
            cur += 8;
            v
        } else {
            size32 as u64
        };
        let comp = if need_comp {
            let v = u64le(data, cur)?;
            cur += 8;
            v
        } else {
            comp32 as u64
        };
        let local = if need_local {
            let v = u64le(data, cur)?;
            cur += 8;
            v
        } else {
            local32.unwrap_or(0) as u64
        };
        let _ = cur;
        return Ok((size, comp, local));
    }
    Err(bad("ZIP64 extra field missing"))
}

impl<'a> Zip<'a> {
    pub fn open(r: &'a mut dyn ReadSeek) -> Result<Self> {
        let len = length(r)?;
        let tail = read_at(r, len.saturating_sub(65557), len.min(65557) as usize)?;
        let end = (0..tail.len().saturating_sub(21))
            .rev()
            .find(|&i| {
                tail[i..i + 4] == [0x50, 0x4b, 5, 6]
                    && u16le(&tail, i + 20).is_ok_and(|n| i + 22 + n as usize == tail.len())
            })
            .ok_or_else(|| bad("ZIP end record"))?;
        let h = &tail[end..];
        let count = u16le(h, 10)? as usize;
        let size = u32le(h, 12)? as usize;
        let central = u32le(h, 16)? as u64;
        if u16le(h, 4)? != 0
            || u16le(h, 6)? != 0
            || u16le(h, 8)? as usize != count
            || count == 65535
            || central + size as u64 > len - tail.len() as u64 + end as u64
        {
            return Err(bad("ZIP central bounds / multidisk / ZIP64"));
        }
        let b = read_at(r, central, size)?;
        let mut off = 0;
        let mut members = BTreeMap::new();
        for _ in 0..count {
            let h = bytes(&b, off, 46)?;
            if u32le(h, 0)? != 0x02014b50 {
                return Err(bad("ZIP central signature"));
            }
            let flags = u16le(h, 8)?;
            let method = u16le(h, 10)?;
            let n = u16le(h, 28)? as usize;
            let extra = u16le(h, 30)? as usize;
            let comment = u16le(h, 32)? as usize;
            if flags & !(0x800 | 8 | 6) != 0 || ![0, 8].contains(&method) || u16le(h, 34)? != 0 {
                return Err(bad("ZIP flags/method"));
            }
            let name = text(bytes(&b, off + 46, n)?)?;
            let extra_data = bytes(&b, off + 46 + n, extra)?;
            let (member_size, compressed, local) = zip64_extra(
                extra_data,
                u32le(h, 24)?,
                u32le(h, 20)?,
                Some(u32le(h, 42)?),
            )?;
            let m = Member {
                name: name.clone(),
                size: member_size,
                compressed,
                method,
                crc: u32le(h, 16)?,
                local,
                flags,
            };
            if name.contains('\0') || members.insert(name, m).is_some() {
                return Err(bad("ZIP duplicate/invalid name"));
            }
            off = off
                .checked_add(46 + n + extra + comment)
                .ok_or_else(|| bad("ZIP length"))?;
            bytes(&b, off, 0)?;
        }
        if off != b.len() {
            return Err(bad("ZIP central trailing data"));
        }
        Ok(Self {
            r,
            members,
            central,
        })
    }
    pub fn extract(&mut self, name: &str, w: &mut dyn Write) -> Result<u64> {
        let m = self
            .members
            .get(name)
            .ok_or_else(|| bad(format!("ZIP missing {name}")))?
            .clone();
        let h = read_at(self.r, m.local, 30)?;
        if u32le(&h, 0)? != 0x04034b50 || u16le(&h, 6)? != m.flags || u16le(&h, 8)? != m.method {
            return Err(bad("ZIP local header"));
        }
        let nl = u16le(&h, 26)? as usize;
        let extra = u16le(&h, 28)? as usize;
        if read_at(self.r, m.local + 30, nl)? != m.name.as_bytes() {
            return Err(bad("ZIP local name"));
        }
        if m.flags & 8 == 0 {
            let local_comp32 = u32le(&h, 18)?;
            let local_size32 = u32le(&h, 22)?;
            let (local_size, local_comp, _) =
                if local_comp32 == u32::MAX || local_size32 == u32::MAX {
                    let local_extra = read_at(self.r, m.local + 30 + nl as u64, extra)?;
                    zip64_extra(&local_extra, local_size32, local_comp32, None)?
                } else {
                    (local_size32 as u64, local_comp32 as u64, 0)
                };
            if u32le(&h, 14)? != m.crc || local_comp != m.compressed || local_size != m.size {
                return Err(bad("ZIP local/central size or CRC mismatch"));
            }
        }
        let start = m
            .local
            .checked_add(30 + nl as u64 + extra as u64)
            .ok_or_else(|| bad("ZIP member offset overflow"))?;
        if start
            .checked_add(m.compressed)
            .filter(|&v| v <= self.central)
            .is_none()
        {
            return Err(bad("ZIP member bounds"));
        }
        if m.method == 0 {
            if m.size != m.compressed {
                return Err(bad("ZIP stored size"));
            }
            self.r.seek(SeekFrom::Start(start))?;
            let mut remain = m.size;
            let mut buf = [0u8; 65536];
            let mut crc = !0u32;
            while remain > 0 {
                let take = remain.min(buf.len() as u64) as usize;
                self.r.read_exact(&mut buf[..take])?;
                w.write_all(&buf[..take])?;
                crc = update_crc(crc, &buf[..take]);
                remain -= take as u64;
            }
            if !crc != m.crc {
                return Err(bad("ZIP CRC"));
            }
        } else {
            use miniz_oxide::{
                inflate::stream::{inflate, InflateState},
                DataFormat, MZFlush, MZStatus,
            };
            let mut state = InflateState::new_boxed(DataFormat::Raw);
            let mut input = [0u8; 65536];
            let mut output = [0u8; 65536];
            let (mut loaded, mut consumed, mut written) = (0u64, 0u64, 0u64);
            let (mut pos, mut available) = (0usize, 0usize);
            let mut crc = !0u32;
            self.r.seek(SeekFrom::Start(start))?;
            loop {
                if pos == available && loaded < m.compressed {
                    available = (m.compressed - loaded).min(input.len() as u64) as usize;
                    self.r.read_exact(&mut input[..available])?;
                    loaded += available as u64;
                    pos = 0;
                }
                let result = inflate(
                    &mut state,
                    &input[pos..available],
                    &mut output,
                    MZFlush::None,
                );
                let status = result.status.map_err(|_| bad("ZIP deflate stream"))?;
                pos += result.bytes_consumed;
                consumed += result.bytes_consumed as u64;
                written += result.bytes_written as u64;
                if written > m.size {
                    return Err(bad("ZIP inflated size exceeded"));
                }
                w.write_all(&output[..result.bytes_written])?;
                crc = update_crc(crc, &output[..result.bytes_written]);
                if status == MZStatus::StreamEnd {
                    if consumed != m.compressed || written != m.size || !crc != m.crc {
                        return Err(bad("ZIP size/CRC/trailing compressed bytes"));
                    }
                    break;
                }
                if result.bytes_consumed == 0 && result.bytes_written == 0 {
                    return Err(bad("ZIP truncated deflate stream"));
                }
            }
        }
        Ok(m.size)
    }
    pub fn small(&mut self, name: &str, limit: u64) -> Result<Vec<u8>> {
        if self
            .members
            .get(name)
            .ok_or_else(|| bad("ZIP member"))?
            .size
            > limit
        {
            return Err(bad("ZIP metadata limit"));
        }
        let mut b = Vec::new();
        self.extract(name, &mut b)?;
        Ok(b)
    }
}
// M5-09: a table, not a bit loop: the 1.6 GB system.img is checked on the device.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(c & 1));
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};
fn update_crc(mut c: u32, b: &[u8]) -> u32 {
    for &x in b {
        c = (c >> 8) ^ CRC_TABLE[((c ^ x as u32) & 0xff) as usize];
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn archive(method: u16) -> Vec<u8> {
        let data = b"hello hello hello";
        archive_data(method, data)
    }
    fn archive_data(method: u16, data: &[u8]) -> Vec<u8> {
        let compressed = if method == 0 {
            data.to_vec()
        } else {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        };
        let mut b = vec![0; 30];
        b[..4].copy_from_slice(&0x04034b50u32.to_le_bytes());
        b[8..10].copy_from_slice(&method.to_le_bytes());
        b[14..18].copy_from_slice(&crate::gpt::crc32(data).to_le_bytes());
        b[18..22].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
        b[22..26].copy_from_slice(&(data.len() as u32).to_le_bytes());
        b[26] = 1;
        b.push(b'a');
        b.extend(&compressed);
        let start = b.len();
        let mut c = vec![0; 46];
        c[..4].copy_from_slice(&0x02014b50u32.to_le_bytes());
        c[10..12].copy_from_slice(&method.to_le_bytes());
        c[16..20].copy_from_slice(&crate::gpt::crc32(data).to_le_bytes());
        c[20..24].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
        c[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
        c[28] = 1;
        b.extend(c);
        b.push(b'a');
        let mut end = vec![0; 22];
        end[..4].copy_from_slice(&0x06054b50u32.to_le_bytes());
        end[8] = 1;
        end[10] = 1;
        end[12..16].copy_from_slice(&47u32.to_le_bytes());
        end[16..20].copy_from_slice(&(start as u32).to_le_bytes());
        b.extend(end);
        b
    }
    #[test]
    fn zip_stored_deflate_and_bounds() {
        for m in [0, 8] {
            let b = archive(m);
            let mut r = io::Cursor::new(&b);
            let mut z = Zip::open(&mut r).unwrap();
            assert_eq!(z.small("a", 100).unwrap(), b"hello hello hello");
            assert!(Zip::open(&mut io::Cursor::new(&b[..b.len() - 1])).is_err());
        }
        let mut b = archive(0);
        let start = b.len() - 22 - 47;
        b[start + 42..start + 46].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        let mut r = io::Cursor::new(b);
        assert!(Zip::open(&mut r).unwrap().small("a", 100).is_err());
        let mut b = archive(0);
        let start = b.len() - 22 - 47;
        b[start + 42..start + 46].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Zip::open(&mut io::Cursor::new(b)).is_err());
        let mut b = archive(0);
        b[31] ^= 1;
        assert!(Zip::open(&mut io::Cursor::new(b))
            .unwrap()
            .small("a", 100)
            .is_err());
    }

    #[test]
    fn zip64_extra_field_sizes_and_offsets() {
        let data = b"zip64 payload test";
        let compressed = miniz_oxide::deflate::compress_to_vec(data, 6);
        let crc = crate::gpt::crc32(data);
        let mut extra_local = Vec::new();
        extra_local.extend_from_slice(&0x0001u16.to_le_bytes());
        extra_local.extend_from_slice(&16u16.to_le_bytes());
        extra_local.extend_from_slice(&(data.len() as u64).to_le_bytes());
        extra_local.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

        let mut b = vec![0u8; 30];
        b[..4].copy_from_slice(&0x04034b50u32.to_le_bytes());
        b[8..10].copy_from_slice(&8u16.to_le_bytes());
        b[14..18].copy_from_slice(&crc.to_le_bytes());
        b[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        b[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
        b[26..28].copy_from_slice(&1u16.to_le_bytes());
        b[28..30].copy_from_slice(&(extra_local.len() as u16).to_le_bytes());
        b.push(b'a');
        b.extend_from_slice(&extra_local);
        b.extend_from_slice(&compressed);

        let central = b.len();
        let mut extra_cd = Vec::new();
        extra_cd.extend_from_slice(&0x5455u16.to_le_bytes()); // unrelated extra before ZIP64
        extra_cd.extend_from_slice(&2u16.to_le_bytes());
        extra_cd.extend_from_slice(&[0xaa, 0xbb]);
        extra_cd.extend_from_slice(&0x0001u16.to_le_bytes());
        extra_cd.extend_from_slice(&24u16.to_le_bytes());
        extra_cd.extend_from_slice(&(data.len() as u64).to_le_bytes());
        extra_cd.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        extra_cd.extend_from_slice(&0u64.to_le_bytes());

        let mut c = vec![0u8; 46];
        c[..4].copy_from_slice(&0x02014b50u32.to_le_bytes());
        c[10..12].copy_from_slice(&8u16.to_le_bytes());
        c[16..20].copy_from_slice(&crc.to_le_bytes());
        c[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        c[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        c[28..30].copy_from_slice(&1u16.to_le_bytes());
        c[30..32].copy_from_slice(&(extra_cd.len() as u16).to_le_bytes());
        c[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&c);
        b.push(b'a');
        b.extend_from_slice(&extra_cd);

        let csize = b.len() - central;
        let mut end = vec![0u8; 22];
        end[..4].copy_from_slice(&0x06054b50u32.to_le_bytes());
        end[8] = 1;
        end[10] = 1;
        end[12..16].copy_from_slice(&(csize as u32).to_le_bytes());
        end[16..20].copy_from_slice(&(central as u32).to_le_bytes());
        b.extend_from_slice(&end);

        let mut r = io::Cursor::new(&b);
        let mut z = Zip::open(&mut r).unwrap();
        assert_eq!(z.members["a"].size, data.len() as u64);
        assert_eq!(z.small("a", 100).unwrap(), data);

        // Truncated ZIP64 extra field is rejected.
        let mut bad_zip = b.clone();
        bad_zip[central + 46 + 1 + 4 + 2 + 2] = 8; // claim ZIP64 len=8 instead of 24
        bad_zip[central + 30..central + 32].copy_from_slice(&18u16.to_le_bytes());
        assert!(Zip::open(&mut io::Cursor::new(bad_zip)).is_err());
    }
    #[test]
    fn crc_table_matches_bitwise() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(!update_crc(!0, &data), crate::gpt::crc32(&data));
        assert_eq!(!update_crc(!0, b"123456789"), 0xcbf43926);
    }
    #[test]
    fn deflate_stream_crosses_buffers() {
        let mut seed = 42u32;
        let data: Vec<_> = (0..300_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        let b = archive_data(8, &data);
        assert!(b.len() > 65536);
        assert_eq!(
            Zip::open(&mut io::Cursor::new(b))
                .unwrap()
                .small("a", 1_000_000)
                .unwrap(),
            data
        );
        let data = vec![b'x'; 300_000];
        let b = archive_data(8, &data);
        assert_eq!(
            Zip::open(&mut io::Cursor::new(b))
                .unwrap()
                .small("a", 1_000_000)
                .unwrap(),
            data
        );
    }
}
