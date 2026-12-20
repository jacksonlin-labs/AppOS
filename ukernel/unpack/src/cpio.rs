//! Checked newc metadata reader; payloads stay in the seekable input.
use crate::{store::Entry, *};

pub struct Member {
    pub entry: Entry,
    pub offset: u64,
}

fn align(n: u64) -> Result<u64> {
    n.checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| bad("cpio alignment overflow"))
}

fn path(name: &[u8]) -> Result<String> {
    let name = name.strip_prefix(b"./").unwrap_or(name);
    if name == b"." {
        return Ok("/".into());
    }
    let mut p = String::new();
    for component in name.split(|&c| c == b'/') {
        p = child(&p, component)?;
    }
    Ok(p)
}

/// Return every member in archive order, including duplicate paths.
pub fn parse(r: &mut dyn ReadSeek) -> Result<Vec<Member>> {
    let len = length(r)?;
    let (mut pos, mut base) = (0u64, 0u64);
    let mut members = Vec::new();
    let mut trailer = false;
    loop {
        if trailer {
            // Only inter-archive/trailing zero fill is skipped, never payload data.
            while pos < len {
                let b = read_at(r, pos, (len - pos).min(4096) as usize)?;
                let skip = b.iter().position(|&c| c != 0).unwrap_or(b.len());
                pos += skip as u64;
                if skip < b.len() {
                    break;
                }
            }
            if pos == len {
                return Ok(members);
            }
            base = pos;
            trailer = false;
        }
        let h = read_at(r, pos, 110)?;
        if &h[..6] != b"070701" {
            return Err(bad("cpio newc magic"));
        }
        let mut fields = [0u32; 13];
        for (i, value) in fields.iter_mut().enumerate() {
            let field = &h[6 + i * 8..14 + i * 8];
            if !field.iter().all(u8::is_ascii_hexdigit) {
                return Err(bad("cpio hex field"));
            }
            *value = u32::from_str_radix(&text(field)?, 16).map_err(|_| bad("cpio hex field"))?;
        }
        let [_, mode, uid, gid, links, _, size, _, _, major, minor, namesize, check] = fields;
        if !(1..=4096).contains(&namesize) || check != 0 {
            return Err(bad("cpio name/check"));
        }
        let name = read_at(r, pos + 110, namesize as usize)?;
        if name.last() != Some(&0) || name[..name.len() - 1].contains(&0) {
            return Err(bad("cpio name terminator"));
        }
        let name = &name[..name.len() - 1];
        let data = base
            .checked_add(align(pos - base + 110 + namesize as u64)?)
            .ok_or_else(|| bad("cpio offset overflow"))?;
        let end = data
            .checked_add(size as u64)
            .filter(|&v| v <= len)
            .ok_or_else(|| bad("cpio payload bounds"))?;
        if name == b"TRAILER!!!" {
            if size != 0 {
                return Err(bad("cpio trailer payload"));
            }
            trailer = true;
            pos = end;
            continue;
        }
        if mode > u16::MAX as u32 || links == 0 {
            return Err(bad("cpio mode/link count"));
        }
        let entry = Entry::new(path(name)?, mode as u16, uid, gid, size as u64, "ramdisk")?;
        if entry.t == 'f' && links != 1 {
            return Err(bad("cpio regular hardlinks unsupported"));
        }
        if !matches!(entry.t, 'f' | 'l') && size != 0 {
            return Err(bad("cpio special file payload"));
        }
        let mut entry = entry;
        if matches!(entry.t, 'c' | 'b') {
            entry.r = Some(
                (minor as u64 & 255)
                    | ((major as u64 & 0xfff) << 8)
                    | ((minor as u64 & !255) << 12)
                    | ((major as u64 & !0xfff) << 32),
            );
        }
        if members.len() >= 100_000 {
            return Err(bad("cpio member limit"));
        }
        members.push(Member {
            entry,
            offset: data,
        });
        pos = base
            .checked_add(align(end - base)?)
            .filter(|&v| v <= len)
            .ok_or_else(|| bad("cpio padding bounds"))?;
    }
}
