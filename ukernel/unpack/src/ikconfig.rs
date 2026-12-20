//! Extract embedded IKCONFIG from an arm64 kernel Image, optionally gzip compressed.
//! Preserve the gzip bytes because kernel/configs.c serves them verbatim as /proc/config.gz.
//! All input is untrusted, so decoding checks bounds, checksums, and output limits.

use crate::{bad, bytes, gpt::crc32, u16le, u32le, Result};
use miniz_oxide::{
    inflate::stream::{inflate, InflateState},
    DataFormat, MZFlush, MZStatus,
};

pub const KERNEL_CAP: usize = 64 * 1024 * 1024;
pub const CONFIG_GZ_CAP: usize = 1024 * 1024;
pub const CONFIG_CAP: usize = 8 * 1024 * 1024;

/// Decompress one or more concatenated gzip members (API 30-32 ramdisks), allowing
/// trailing NUL padding after the last member. Rejects empty or all-zero input.
pub fn gunzip_members(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    let mut members = 0usize;
    while pos < data.len() && data[pos..].iter().any(|&b| b != 0) {
        let (piece, used) = gunzip_one(&data[pos..], cap - out.len())?;
        out.extend_from_slice(&piece);
        pos += used;
        members += 1;
    }
    if members == 0 {
        return Err(bad("empty gzip stream"));
    }
    Ok(out)
}

pub fn gunzip(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    let (output, end) = gunzip_one(data, cap)?;
    if data[end..].iter().any(|&b| b != 0) {
        return Err(bad("gzip trailing data"));
    }
    Ok(output)
}

fn gunzip_one(data: &[u8], cap: usize) -> Result<(Vec<u8>, usize)> {
    let header = bytes(data, 0, 10)?;
    if header[..3] != [0x1f, 0x8b, 8] || header[3] & 0xe0 != 0 {
        return Err(bad("gzip magic/method/flags"));
    }
    let flags = header[3];
    let mut pos = 10;
    if flags & 4 != 0 {
        let len = u16le(data, pos)? as usize;
        pos += 2;
        bytes(data, pos, len)?;
        pos += len;
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            let len = data[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| bad("gzip unterminated header string"))?;
            pos += len + 1;
        }
    }
    if flags & 2 != 0 {
        if u16le(data, pos)? != crc32(&data[..pos]) as u16 {
            return Err(bad("gzip header CRC"));
        }
        pos += 2;
    }

    let mut state = InflateState::new_boxed(DataFormat::Raw);
    let mut chunk = [0u8; 32768];
    let mut output = Vec::new();
    loop {
        let result = inflate(&mut state, &data[pos..], &mut chunk, MZFlush::None);
        let status = result.status.map_err(|_| bad("gzip deflate stream"))?;
        pos += result.bytes_consumed;
        if result.bytes_written > cap - output.len() {
            return Err(bad("gzip output limit"));
        }
        output.extend_from_slice(&chunk[..result.bytes_written]);
        if status == MZStatus::StreamEnd {
            break;
        }
        if result.bytes_consumed == 0 && result.bytes_written == 0 {
            return Err(bad("gzip truncated deflate stream"));
        }
    }
    let trailer = bytes(data, pos, 8)?;
    if u32le(trailer, 0)? != crc32(&output) || u32le(trailer, 4)? != output.len() as u32 {
        return Err(bad("gzip CRC/ISIZE"));
    }
    Ok((output, pos + 8))
}

pub fn embedded(image: &[u8]) -> Result<&[u8]> {
    let mut starts = image
        .windows(8)
        .enumerate()
        .filter(|(_, b)| *b == b"IKCFG_ST");
    let start = starts.next().ok_or_else(|| bad("no IKCONFIG"))?.0 + 8;
    if starts.next().is_some() {
        return Err(bad("multiple IKCONFIG start markers"));
    }
    let rest = &image[start..];
    let end = rest
        .windows(8)
        .position(|b| b == b"IKCFG_ED")
        .ok_or_else(|| bad("no IKCONFIG end marker"))?;
    let config = &rest[..end];
    if config.len() > CONFIG_GZ_CAP || !config.starts_with(&[0x1f, 0x8b, 8]) {
        return Err(bad("IKCONFIG gzip magic/size"));
    }
    Ok(config)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigId {
    pub arch: String,
    pub release: String,
}

pub fn identify(config_gz: &[u8]) -> Result<ConfigId> {
    let config = gunzip(config_gz, CONFIG_CAP)?;
    if !config.is_ascii() {
        return Err(bad("non-ASCII IKCONFIG text"));
    }
    let text = std::str::from_utf8(&config).map_err(|_| bad("invalid IKCONFIG text"))?;
    for line in text.lines().take(8) {
        let Some(fields) = line
            .strip_prefix("# Linux/")
            .and_then(|s| s.strip_suffix(" Kernel Configuration"))
        else {
            continue;
        };
        let Some((arch, release)) = fields.split_once(' ') else {
            continue;
        };
        let valid =
            |s: &str| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
        if valid(arch) && valid(release) {
            return Ok(ConfigId {
                arch: arch.into(),
                release: release.into(),
            });
        }
    }
    Err(bad("no IKCONFIG identity"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInfo {
    pub config_gz: Vec<u8>,
    pub config_release: String,
    pub release: String,
    pub banner: String,
}

/// Find the first `Linux version <digit>...` banner line in an uncompressed kernel Image,
/// returning `(release, banner)`.
pub fn banner(image: &[u8]) -> Result<(String, String)> {
    const PREFIX: &[u8] = b"Linux version ";
    let mut start = 0;
    while let Some(rel) = image[start..].windows(PREFIX.len()).position(|w| w == PREFIX) {
        let pos = start + rel;
        let after = pos + PREFIX.len();
        if image.get(after).is_some_and(|b| b.is_ascii_digit()) {
            let rest = &image[pos..image.len().min(pos + 512)];
            let end = rest
                .iter()
                .position(|&b| b == b'\n' || b == 0)
                .unwrap_or(rest.len());
            let line = &rest[..end];
            if line.is_empty() || !line.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return Err(bad("kernel banner not printable ASCII"));
            }
            let banner = std::str::from_utf8(line)
                .map_err(|_| bad("kernel banner UTF-8"))?
                .to_string();
            let release_tail = &banner[PREFIX.len()..];
            let release = release_tail
                .split_once(' ')
                .map(|(r, _)| r)
                .unwrap_or(release_tail);
            if !(1..=64).contains(&release.len())
                || !release.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(bad("kernel release invalid"));
            }
            return Ok((release.to_string(), banner));
        }
        start = after;
    }
    Err(bad("no kernel Linux version banner"))
}

pub fn inspect_kernel(kernel: &[u8]) -> Result<KernelInfo> {
    let inflated;
    let image = if kernel.starts_with(&[0x1f, 0x8b]) {
        inflated = gunzip(kernel, KERNEL_CAP)?;
        &inflated[..]
    } else if kernel.starts_with(&[0x02, 0x21, 0x4c, 0x18])
        || kernel.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || kernel.starts_with(&[0xfd, 0x37, 0x7a, 0x58])
    {
        return Err(crate::unsupported("unsupported kernel compression"));
    } else {
        if kernel.len() > KERNEL_CAP {
            return Err(bad("kernel Image size limit"));
        }
        kernel
    };
    if bytes(image, 56, 4)? != b"ARM\x64" {
        return Err(bad("kernel arm64 Image magic"));
    }
    let config = embedded(image)?;
    let id = identify(config)?;
    let (release, banner) = banner(image)?;
    Ok(KernelInfo {
        config_gz: config.to_vec(),
        config_release: id.release,
        release,
        banner,
    })
}

pub fn from_kernel(kernel: &[u8]) -> Result<Vec<u8>> {
    let inflated;
    let image = if kernel.starts_with(&[0x1f, 0x8b]) {
        inflated = gunzip(kernel, KERNEL_CAP)?;
        &inflated[..]
    } else {
        if kernel.len() > KERNEL_CAP {
            return Err(bad("kernel Image size limit"));
        }
        kernel
    };
    if bytes(image, 56, 4)? != b"ARM\x64" {
        return Err(bad("kernel arm64 Image magic"));
    }
    let config = embedded(image)?;
    identify(config)?;
    Ok(config.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &[u8] = b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 6.1.23 Kernel Configuration\n#\nCONFIG_IKCONFIG=y\n";

    fn gz(data: &[u8], flags: u8) -> Vec<u8> {
        let mut b = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 3];
        if flags & 4 != 0 {
            b.extend_from_slice(&3u16.to_le_bytes());
            b.extend_from_slice(&[1, 0, 2]);
        }
        if flags & 8 != 0 {
            b.extend_from_slice(b"config.gz\0");
        }
        if flags & 16 != 0 {
            b.extend_from_slice(b"test fixture\0");
        }
        if flags & 2 != 0 {
            let crc = crc32(&b) as u16;
            b.extend_from_slice(&crc.to_le_bytes());
        }
        b.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
        b.extend_from_slice(&crc32(data).to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b
    }

    fn image(config_gz: &[u8]) -> Vec<u8> {
        let mut b = vec![0; 64];
        b[56..60].copy_from_slice(b"ARM\x64");
        b.extend_from_slice(&[0xaa; 128]);
        b.extend_from_slice(b"IKCFG_ST");
        b.extend_from_slice(config_gz);
        b.extend_from_slice(b"IKCFG_ED");
        b
    }

    fn invalid<T: std::fmt::Debug>(result: Result<T>) {
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn ikconfig_round_trip_preserves_gzip() {
        let config_gz = gz(CONFIG, 2 | 4 | 8 | 16);
        let image = image(&config_gz);
        assert_eq!(embedded(&image).unwrap(), config_gz);
        assert_eq!(from_kernel(&image).unwrap(), config_gz);
        assert_eq!(from_kernel(&gz(&image, 0)).unwrap(), config_gz);
        assert_eq!(
            identify(&config_gz).unwrap(),
            ConfigId {
                arch: "arm64".into(),
                release: "6.1.23".into(),
            }
        );
    }

    #[test]
    fn ikconfig_gunzip_optional_headers_and_truncation() {
        for flags in [0, 1, 2, 4, 8, 16, 2 | 4 | 8 | 16, 31] {
            let b = gz(b"small gzip", flags);
            assert_eq!(gunzip(&b, 10).unwrap(), b"small gzip");
            for end in 0..b.len() {
                invalid(gunzip(&b[..end], 10));
            }
        }
        let mut b = gz(b"", 4);
        b.drain(12..15);
        b[10..12].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(gunzip(&b, 0).unwrap(), b"");
        for flag in [8, 16] {
            let mut b = vec![0x1f, 0x8b, 8, flag, 0, 0, 0, 0, 0, 0];
            b.extend_from_slice(b"unterminated");
            invalid(gunzip(&b, 100));
        }
    }

    #[test]
    fn ikconfig_gunzip_rejects_corruption_and_extra_members() {
        let b = gz(b"payload", 0);
        for (offset, mask) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 0x20),
            (3, 0x40),
            (3, 0x80),
            (b.len() - 8, 1),
            (b.len() - 4, 1),
        ] {
            let mut corrupt = b.clone();
            corrupt[offset] ^= mask;
            invalid(gunzip(&corrupt, 100));
        }
        let mut header_crc = gz(b"payload", 2);
        header_crc[10] ^= 1;
        invalid(gunzip(&header_crc, 100));
        let mut header_crc = gz(b"payload", 2 | 4 | 8 | 16);
        header_crc[4] ^= 1;
        invalid(gunzip(&header_crc, 100));
        let mut deflate = b.clone();
        deflate[10] = 7; // Reserved DEFLATE block type.
        invalid(gunzip(&deflate, 100));
        let mut trailing = b.clone();
        trailing.extend_from_slice(&[0; 20]);
        assert_eq!(gunzip(&trailing, 7).unwrap(), b"payload");
        trailing.push(1);
        invalid(gunzip(&trailing, 100));
        let mut members = b.clone();
        members.extend_from_slice(&b);
        invalid(gunzip(&members, 100));
    }

    #[test]
    fn ikconfig_gunzip_output_limits_and_multiple_chunks() {
        invalid(gunzip(&gz(b"a", 0), 0));
        assert_eq!(gunzip(&gz(b"", 0), 0).unwrap(), b"");
        let data: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let b = gz(&data, 0);
        invalid(gunzip(&b, data.len() - 1));
        assert_eq!(gunzip(&b, data.len()).unwrap(), data);
        assert_eq!(gunzip(&b, usize::MAX).unwrap(), data);
    }

    #[test]
    fn ikconfig_embedded_marker_and_size_checks() {
        assert_eq!(embedded(b"none").unwrap_err().to_string(), "no IKCONFIG");
        for b in [
            &b"IKCFG_STIKCFG_STIKCFG_ED"[..],
            &b"IKCFG_ST"[..],
            &b"IKCFG_EDIKCFG_ST"[..],
            &b"IKCFG_STIKCFG_ED"[..],
            &b"IKCFG_STnot gzipIKCFG_ED"[..],
        ] {
            invalid(embedded(b));
        }
        let mut b = image(&gz(CONFIG, 0));
        b.extend_from_slice(b"IKCFG_ST");
        invalid(embedded(&b));
        let mut config = vec![0; CONFIG_GZ_CAP];
        config[..3].copy_from_slice(&[0x1f, 0x8b, 8]);
        assert_eq!(embedded(&image(&config)).unwrap().len(), CONFIG_GZ_CAP);
        config.push(0);
        invalid(embedded(&image(&config)));
        let mut b = image(&gz(CONFIG, 0));
        b.extend_from_slice(b"ignoredIKCFG_ED");
        assert_eq!(embedded(&b).unwrap(), gz(CONFIG, 0));
    }

    #[test]
    fn ikconfig_identify_ascii_tokens_and_first_eight_lines() {
        let line = "# Linux/x86_64 6.1.23-test+1 Kernel Configuration\n";
        let eighth = format!("{}{line}", "#\n".repeat(7));
        assert_eq!(identify(&gz(eighth.as_bytes(), 0)).unwrap().arch, "x86_64");
        let ninth = format!("{}{line}", "#\n".repeat(8));
        invalid(identify(&gz(ninth.as_bytes(), 0)));
        for (arch, release) in [
            ("", "6.1"),
            ("arm64", ""),
            ("arm 64", "6.1"),
            ("arm64", "6.1 extra"),
            ("arm64\t", "6.1"),
            ("arm64", "6.1\x7f"),
        ] {
            let text = format!("# Linux/{arch} {release} Kernel Configuration\n");
            invalid(identify(&gz(text.as_bytes(), 0)));
        }
        for len in [64, 65] {
            let token = "a".repeat(len);
            for text in [
                format!("# Linux/{token} 6.1 Kernel Configuration\n"),
                format!("# Linux/arm64 {token} Kernel Configuration\n"),
            ] {
                assert_eq!(identify(&gz(text.as_bytes(), 0)).is_ok(), len == 64);
            }
        }
        let mut non_ascii = CONFIG.to_vec();
        non_ascii.push(0xff);
        invalid(identify(&gz(&non_ascii, 0)));
        invalid(identify(&gz(&vec![b'#'; CONFIG_CAP + 1], 0)));
    }

    #[test]
    fn ikconfig_from_kernel_rejects_invalid_images_and_config() {
        let mut b = image(&gz(CONFIG, 0));
        b[56] ^= 1;
        invalid(from_kernel(&b));
        invalid(from_kernel(&gz(&b, 0)));
        for len in 0..60 {
            invalid(from_kernel(&b[..len]));
        }
        invalid(from_kernel(&image(&gz(b"CONFIG_IKCONFIG=y\n", 0))));
        invalid(from_kernel(&vec![0; KERNEL_CAP + 1]));
    }

    #[test]
    fn ikconfig_deterministic_fuzz_does_not_panic() {
        let mut state = 0x7b45_12a9u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let config = gz(CONFIG, 31);
        let image = image(&config);
        let kernel = gz(&image, 0);
        for iteration in 0..512 {
            let mut b = match iteration % 4 {
                0 => vec![0; (next() % 1024) as usize],
                1 => config.clone(),
                2 => image.clone(),
                _ => kernel.clone(),
            };
            if iteration % 4 == 0 {
                for byte in &mut b {
                    *byte = next() as u8;
                }
            } else {
                for _ in 0..1 + next() % 4 {
                    let offset = next() as usize % b.len();
                    b[offset] ^= next() as u8;
                }
                b.truncate(next() as usize % (b.len() + 1));
            }
            let _ = gunzip(&b, 4096);
            let _ = embedded(&b);
            let _ = from_kernel(&b);
        }
    }

    #[test]
    fn gunzip_members_concatenated_and_padding() {
        let mut multi = gz(b"first ", 8);
        multi.extend_from_slice(&gz(b"second", 0));
        multi.extend_from_slice(&[0; 16]);
        assert_eq!(gunzip_members(&multi, 64).unwrap(), b"first second");
        invalid(gunzip_members(&multi, 11));
        invalid(gunzip_members(b"", 64));
        invalid(gunzip_members(&[0; 32], 64));
    }

    #[test]
    fn inspect_kernel_extracts_banner_and_release() {
        let config_gz = gz(CONFIG, 0);
        let mut img = image(&config_gz);
        img.extend_from_slice(b"Linux version %s format string\0");
        img.extend_from_slice(
            b"Linux version 6.1.23-android14-4-ab9964412 (build@host) #1 SMP PREEMPT\n",
        );
        let info = inspect_kernel(&gz(&img, 8)).unwrap();
        assert_eq!(info.config_gz, config_gz);
        assert_eq!(info.config_release, "6.1.23");
        assert_eq!(info.release, "6.1.23-android14-4-ab9964412");
        assert_eq!(
            info.banner,
            "Linux version 6.1.23-android14-4-ab9964412 (build@host) #1 SMP PREEMPT"
        );
        // Missing banner fails.
        invalid(inspect_kernel(&image(&config_gz)));
    }
}
