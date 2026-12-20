use crate::*;
use std::collections::BTreeMap;

pub fn crc32(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in b {
        c ^= x as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}
pub fn partitions(r: &mut dyn ReadSeek) -> Result<BTreeMap<String, (u64, u64)>> {
    Ok(partitions_ordered(r)?
        .into_iter()
        .map(|(name, start, sectors)| (name, (start * 512, sectors * 512)))
        .collect())
}

/// GPT partitions in table order: `(name, start_sector, sectors)`.
pub fn partitions_ordered(r: &mut dyn ReadSeek) -> Result<Vec<(String, u64, u64)>> {
    let size = length(r)?;
    let mut h = read_at(r, 512, 512)?;
    if bytes(&h, 0, 8)? != b"EFI PART" || u32le(&h, 8)? != 0x10000 {
        return Err(bad("GPT header"));
    }
    let hs = u32le(&h, 12)? as usize;
    if !(92..=512).contains(&hs) {
        return Err(bad("GPT header size"));
    }
    let checksum = u32le(&h, 16)?;
    h[16..20].fill(0);
    if crc32(&h[..hs]) != checksum || u64le(&h, 24)? != 1 {
        return Err(bad("GPT checksum/location"));
    }
    let first = u64le(&h, 40)?;
    let last = u64le(&h, 48)?;
    if first > last || last >= size / 512 {
        return Err(bad("GPT usable range"));
    }
    let count = u32le(&h, 80)? as usize;
    let stride = u32le(&h, 84)? as usize;
    if stride < 128 || stride % 8 != 0 || count > 16384 {
        return Err(bad("GPT entry geometry"));
    }
    let off = u64le(&h, 72)?
        .checked_mul(512)
        .ok_or_else(|| bad("GPT offset"))?;
    let table = read_at(
        r,
        off,
        count
            .checked_mul(stride)
            .ok_or_else(|| bad("GPT table size"))?,
    )?;
    if crc32(&table) != u32le(&h, 88)? {
        return Err(bad("GPT table checksum"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut spans = Vec::new();
    for e in table.chunks_exact(stride) {
        if e[..16].iter().all(|&v| v == 0) {
            continue;
        }
        let start = u64le(e, 32)?;
        let end = u64le(e, 40)?;
        if start < first
            || end > last
            || start > end
            || spans.iter().any(|&(a, b)| start <= b && end >= a)
        {
            return Err(bad("GPT overlapping/out of range partition"));
        }
        let units: Vec<u16> = e[56..128]
            .chunks_exact(2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .take_while(|&x| x != 0)
            .collect();
        let name = String::from_utf16(&units).map_err(|_| bad("GPT name"))?;
        if name.is_empty() || !seen.insert(name.clone()) {
            return Err(bad("GPT duplicate name"));
        }
        out.push((name, start, end - start + 1));
        spans.push((start, end));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpt_checked() {
        let mut b = vec![0u8; 4096];
        b[1024..1040].fill(1);
        b[1056..1064].copy_from_slice(&4u64.to_le_bytes());
        b[1064..1072].copy_from_slice(&5u64.to_le_bytes());
        b[1080] = b's';
        let tc = crc32(&b[1024..1152]);
        let h = &mut b[512..1024];
        h[..8].copy_from_slice(b"EFI PART");
        for (o, v) in [(8, 0x10000u32), (12, 92), (80, 1), (84, 128), (88, tc)] {
            h[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (o, v) in [(24, 1u64), (40, 4), (48, 7), (72, 2)] {
            h[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        assert_eq!(
            partitions(&mut io::Cursor::new(&b)).unwrap()["s"],
            (2048, 1024)
        );
        assert!(partitions(&mut io::Cursor::new(&b[..100])).is_err());
        b[584..592].copy_from_slice(&u64::MAX.to_le_bytes());
        let h = &mut b[512..1024];
        h[16..20].fill(0);
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        assert!(partitions(&mut io::Cursor::new(b)).is_err());
    }
}
