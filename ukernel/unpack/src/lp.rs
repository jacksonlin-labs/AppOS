use crate::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn digest(b: &[u8], off: usize) -> Result<()> {
    let expected = bytes(b, off, 32)?.to_vec();
    let mut data = b.to_vec();
    data[off..off + 32].fill(0);
    if Sha256::digest(&data)[..] != expected {
        return Err(bad("LP checksum"));
    }
    Ok(())
}
fn table<'a>(h: &[u8], b: &'a [u8], off: usize, minimum: usize) -> Result<Vec<&'a [u8]>> {
    let start = u32le(h, off)? as usize;
    let count = u32le(h, off + 4)? as usize;
    let stride = u32le(h, off + 8)? as usize;
    if stride < minimum || count > 65536 {
        return Err(bad("LP table geometry"));
    }
    let data = bytes(
        b,
        start,
        count
            .checked_mul(stride)
            .ok_or_else(|| bad("LP table overflow"))?,
    )?;
    Ok(data.chunks_exact(stride).collect())
}
pub fn partitions(r: &mut dyn ReadSeek) -> Result<BTreeMap<String, Vec<(u64, u64)>>> {
    Ok(partitions_ordered(r)?.into_iter().collect())
}

/// LP partitions in LP metadata table order (= dm creation order).
pub fn partitions_ordered(r: &mut dyn ReadSeek) -> Result<Vec<(String, Vec<(u64, u64)>)>> {
    let size = length(r)?;
    let g = read_at(r, 4096, 52)?;
    if u32le(&g, 0)? != 0x616c4467 || u32le(&g, 4)? != 52 {
        return Err(bad("LP geometry"));
    }
    digest(&g, 8)?;
    let max = u32le(&g, 40)? as usize;
    let slots = u32le(&g, 44)?;
    let block = u32le(&g, 48)?;
    if max < 128
        || max > 4 * 1024 * 1024
        || max % 512 != 0
        || slots == 0
        || slots > 32
        || block < 512
        || !block.is_power_of_two()
        || 12288u64 + max as u64 * slots as u64 * 2 > size
    {
        return Err(bad("LP geometry bounds"));
    }
    let prefix = read_at(r, 12288, 128)?;
    let hs = u32le(&prefix, 8)? as usize;
    let ts = u32le(&prefix, 44)? as usize;
    if u32le(&prefix, 0)? != 0x414c5030
        || u16le(&prefix, 4)? != 10
        || u16le(&prefix, 6)? > 2
        || !(128..=256).contains(&hs)
        || hs + ts > max
    {
        return Err(bad("LP header"));
    }
    let h = read_at(r, 12288, hs)?;
    digest(&h, 12)?;
    let b = read_at(r, 12288 + hs as u64, ts)?;
    if Sha256::digest(&b)[..] != h[48..80] {
        return Err(bad("LP table checksum"));
    }
    let ps = table(&h, &b, 80, 52)?;
    let es = table(&h, &b, 92, 24)?;
    let gs = table(&h, &b, 104, 48)?;
    let ds = table(&h, &b, 116, 64)?;
    if ds.len() != 1 {
        return Err(unsupported("LP multiple block devices"));
    }
    if u64le(ds[0], 16)? > size {
        return Err(bad("LP external device"));
    }
    let first = u64le(ds[0], 0)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for p in ps {
        let raw = &p[..36];
        let end = raw.iter().position(|&x| x == 0).unwrap_or(36);
        let name = text(&raw[..end])?;
        if name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || u32le(p, 48)? as usize >= gs.len()
        {
            return Err(bad("LP partition"));
        }
        let start = u32le(p, 40)? as usize;
        let count = u32le(p, 44)? as usize;
        let entries = es
            .get(
                start
                    ..start
                        .checked_add(count)
                        .ok_or_else(|| bad("LP extent count"))?,
            )
            .ok_or_else(|| bad("LP extent index"))?;
        if entries.is_empty() {
            return Err(bad("LP empty partition"));
        }
        let mut ranges = Vec::new();
        for e in entries {
            let n = u64le(e, 0)?
                .checked_mul(512)
                .ok_or_else(|| bad("LP size"))?;
            let sector = u64le(e, 12)?;
            if u32le(e, 8)? != 0 || u32le(e, 20)? != 0 {
                return Err(unsupported("LP requires linear extents"));
            }
            if sector < first || n == 0 {
                return Err(bad("LP extent bounds"));
            }
            let off = sector.checked_mul(512).ok_or_else(|| bad("LP offset"))?;
            if off
                .checked_add(n)
                .filter(|&v| v <= size && v <= u64le(ds[0], 16).unwrap_or(0))
                .is_none()
            {
                return Err(bad("LP extent outside device"));
            }
            ranges.push((off, n));
        }
        if !seen.insert(name.clone()) {
            return Err(bad("LP duplicate name"));
        }
        out.push((name, ranges));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seal(b: &mut [u8], off: usize) {
        b[off..off + 32].fill(0);
        let h = Sha256::digest(&*b);
        b[off..off + 32].copy_from_slice(&h);
    }
    #[test]
    fn lp_checked() {
        let mut b = vec![0u8; 32768];
        let g = &mut b[4096..4148];
        for (o, v) in [(0, 0x616c4467u32), (4, 52), (40, 512), (44, 1), (48, 4096)] {
            g[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        seal(g, 8);
        let t = &mut b[12416..12652];
        t[0] = b's';
        t[44..48].copy_from_slice(&1u32.to_le_bytes());
        t[52..60].copy_from_slice(&1u64.to_le_bytes());
        t[64..72].copy_from_slice(&40u64.to_le_bytes());
        t[172..180].copy_from_slice(&40u64.to_le_bytes());
        t[188..196].copy_from_slice(&32768u64.to_le_bytes());
        let hash = Sha256::digest(&*t);
        let h = &mut b[12288..12416];
        for (o, v) in [
            (0, 0x414c5030u32),
            (4, 10),
            (8, 128),
            (44, 236),
            (80, 0),
            (84, 1),
            (88, 52),
            (92, 52),
            (96, 1),
            (100, 24),
            (104, 76),
            (108, 2),
            (112, 48),
            (116, 172),
            (120, 1),
            (124, 64),
        ] {
            h[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        h[48..80].copy_from_slice(&hash);
        seal(h, 12);
        assert_eq!(
            partitions(&mut io::Cursor::new(&b)).unwrap()["s"],
            vec![(20480, 512)]
        );
        assert!(partitions(&mut io::Cursor::new(&b[..5000])).is_err());
        let mut h = vec![0; 128];
        h[88..92].copy_from_slice(&52u32.to_le_bytes());
        h[84..88].copy_from_slice(&1u32.to_le_bytes());
        h[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(table(&h, &[], 80, 52).is_err());
    }
}
