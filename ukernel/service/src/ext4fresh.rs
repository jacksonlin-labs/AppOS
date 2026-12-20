//! What a freshly made, clean, empty ext4 filesystem shows at the start of its disk
//! (M3-12): `vdc` before vold encrypts it in place, and vold's dm-default-key `userdata`
//! on it after. Only the metadata a reader of the superblock and the group descriptors
//! looks at is there; every other byte reads zero. Nothing reads it as a filesystem
//! beyond that: the mount itself is the instance's data directory (`storage.rs`).
//!
//! Who reads it, and what each needs (sources under `research/src/aosp/`):
//! - fs_mgr `read_ext4_superblock` / `is_ext4_superblock_valid` (`system_core/fs_mgr/
//!   fs_mgr.cpp`): magic, dynamic rev, inodes per group non-zero; state VALID and no
//!   RECOVER, so not an unclean shutdown.
//! - fs_mgr `tune_quota`, `tune_reserved_size`, `tune_encrypt`, `tune_verity`,
//!   `tune_casefold`: each runs tune2fs unless the superblock already has what the
//!   fstab entry of `/data` wants (`quota`, `reservedsize=128M` with resgid 1065,
//!   `fileencryption`, `fsverity`, and casefold since `external_storage.casefold.enabled=1`).
//!   None of them may need to run.
//! - e2fsck `-y` (not forced): a clean filesystem is left alone.
//! - vold `encrypt_inplace` (`system_vold/EncryptInplace.cpp`, ext4_utils `read_ext`):
//!   the group descriptors; groups with `BLOCK_UNINIT` cost only their superblock and
//!   descriptor blocks, which keeps the in-place encryption of a first boot short.

#![allow(dead_code)]

/// The filesystem's block size.
pub const BLOCK: u64 = 4096;

const BLOCKS_PER_GROUP: u64 = 32768;
const INODES_PER_GROUP: u64 = 8192;
const DESC_SIZE: u64 = 32;

/// Fills `out` with the bytes at `pos` of a fresh ext4 filesystem `size` bytes long,
/// with `uuid` as its uuid. Past `size` nothing is written.
pub fn read(size: u64, uuid: &[u8; 16], pos: u64, out: &mut [u8]) {
    if pos >= size || out.is_empty() {
        return;
    }
    // Subtract before adding so even reads near u64::MAX cannot wrap.
    let len = (size - pos).min(out.len() as u64) as usize;
    let out = &mut out[..len];
    out.fill(0);

    let blocks = size / BLOCK;
    let groups = blocks.div_ceil(BLOCKS_PER_GROUP);
    let gdt_blocks = (groups * DESC_SIZE).div_ceil(BLOCK);
    let mut gdt = vec![0; (gdt_blocks * BLOCK) as usize];
    let mut free_blocks = 0;
    let uuid_crc = crc16(0xffff, uuid);
    for group in 0..groups {
        let first = group * BLOCKS_PER_GROUP;
        let group_blocks = (blocks - first).min(BLOCKS_PER_GROUP);
        let off = if has_super(group) { 1 + gdt_blocks } else { 0 };
        // An undersized final group cannot have negative free space.
        let free = group_blocks.saturating_sub(off + 2 + 512);
        free_blocks += free;
        let free_inodes = if group == 0 { 8181 } else { 8192 };
        let start = (group * DESC_SIZE) as usize;
        let desc = &mut gdt[start..start + DESC_SIZE as usize];
        put32(desc, 0x00, (first + off) as u32);
        put32(desc, 0x04, (first + off + 1) as u32);
        put32(desc, 0x08, (first + off + 2) as u32);
        put16(desc, 0x0c, free as u16);
        put16(desc, 0x0e, free_inodes);
        put16(desc, 0x10, if group == 0 { 2 } else { 0 });
        put16(desc, 0x12, if group == 0 { 0 } else { 0x3 });
        put16(desc, 0x1c, free_inodes);
        let crc = crc16(uuid_crc, &(group as u32).to_le_bytes());
        let crc = crc16(crc, &desc[..0x1e]);
        put16(desc, 0x1e, crc);
    }

    let inodes = groups * INODES_PER_GROUP;
    let reserved = 32768.min((blocks as f64 * 0.02) as u64);
    let mut sb = [0; 1024];
    put32(&mut sb, 0x00, inodes as u32);
    put32(&mut sb, 0x04, blocks as u32);
    put32(&mut sb, 0x08, reserved as u32);
    put32(&mut sb, 0x0c, free_blocks as u32);
    put32(&mut sb, 0x10, inodes.saturating_sub(11) as u32);
    put32(&mut sb, 0x18, 2);
    put32(&mut sb, 0x1c, 2);
    put32(&mut sb, 0x20, BLOCKS_PER_GROUP as u32);
    put32(&mut sb, 0x24, BLOCKS_PER_GROUP as u32);
    put32(&mut sb, 0x28, INODES_PER_GROUP as u32);
    put16(&mut sb, 0x36, 0xffff);
    put16(&mut sb, 0x38, 0xef53);
    put16(&mut sb, 0x3a, 1);
    put16(&mut sb, 0x3c, 1);
    put32(&mut sb, 0x4c, 1);
    put16(&mut sb, 0x52, 1065);
    put32(&mut sb, 0x54, 11);
    put16(&mut sb, 0x58, 256);
    put32(&mut sb, 0x5c, 0x8 | 0x20);
    put32(&mut sb, 0x60, 0x2 | 0x40 | 0x10000 | 0x20000);
    put32(
        &mut sb,
        0x64,
        0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x100 | 0x8000,
    );
    sb[0x68..0x78].copy_from_slice(uuid);
    for (seed, byte) in sb[0xec..0xfc].iter_mut().zip(uuid) {
        *seed = byte ^ 0x5a;
    }
    sb[0xfc] = 1;
    put32(&mut sb, 0x150, (blocks >> 32) as u32);
    put32(&mut sb, 0x154, (reserved >> 32) as u32);
    put32(&mut sb, 0x158, (free_blocks >> 32) as u32);
    put16(&mut sb, 0x15c, 32);
    put16(&mut sb, 0x15e, 32);
    put16(&mut sb, 0x27c, 1);

    overlay(pos, out, 1024, &sb);
    overlay(pos, out, BLOCK, &gdt);
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn has_super(mut group: u64) -> bool {
    if group <= 1 {
        return true;
    }
    let original = group;
    for base in [3, 5, 7] {
        group = original;
        while group % base == 0 {
            group /= base;
        }
        if group == 1 {
            return true;
        }
    }
    false
}

fn crc16(mut crc: u16, bytes: &[u8]) -> u16 {
    for &byte in bytes {
        crc ^= byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn overlay(pos: u64, out: &mut [u8], start: u64, bytes: &[u8]) {
    let lo = pos.max(start);
    let hi = (pos + out.len() as u64).min(start + bytes.len() as u64);
    if lo < hi {
        out[(lo - pos) as usize..(hi - pos) as usize]
            .copy_from_slice(&bytes[(lo - start) as usize..(hi - start) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::{crc16, has_super, read};

    const SIZE: u64 = 8 << 30;
    const UUID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn u16_at(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
    }

    fn u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    // Independent table-driven implementation of the reflected CRC-16.
    fn table_crc(mut crc: u16, bytes: &[u8]) -> u16 {
        let mut table = [0u16; 256];
        for (index, entry) in table.iter_mut().enumerate() {
            let mut remainder = index as u16;
            for _ in 0..8 {
                let low = remainder & 1;
                remainder >>= 1;
                if low == 1 {
                    remainder ^= 0xa001;
                }
            }
            *entry = remainder;
        }
        for &byte in bytes {
            crc = (crc >> 8) ^ table[((crc as u8) ^ byte) as usize];
        }
        crc
    }

    #[test]
    fn crc_known_vector() {
        assert_eq!(crc16(0xffff, b"123456789"), 0x4b37);
        assert_eq!(table_crc(0xffff, b"123456789"), 0x4b37);
    }

    #[test]
    fn superblock_8_gib() {
        let mut sb = [0xaa; 1024];
        read(SIZE, &UUID, 1024, &mut sb);
        // All specified fields, with every unspecified byte required to be zero.
        let mut expected = [0u8; 1024];
        for (offset, value) in [
            (0x00, 524288u32),
            (0x04, 2097152),
            (0x08, 32768),
            (0x0c, 2064238),
            (0x10, 524277),
            (0x18, 2),
            (0x1c, 2),
            (0x20, 32768),
            (0x24, 32768),
            (0x28, 8192),
            (0x4c, 1),
            (0x54, 11),
            (0x5c, 0x28),
            (0x60, 0x30042),
            (0x64, 0x817b),
        ] {
            expected[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert_eq!(u32_at(&sb, offset), value, "field {offset:#x}");
        }
        for (offset, value) in [
            (0x36, 0xffffu16),
            (0x38, 0xef53),
            (0x3a, 1),
            (0x3c, 1),
            (0x52, 1065),
            (0x58, 256),
            (0x15c, 32),
            (0x15e, 32),
            (0x27c, 1),
        ] {
            expected[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            assert_eq!(u16_at(&sb, offset), value, "field {offset:#x}");
        }
        expected[0x68..0x78].copy_from_slice(&UUID);
        expected[0xec..0xfc].copy_from_slice(&[
            0x5a, 0x5b, 0x58, 0x59, 0x5e, 0x5f, 0x5c, 0x5d, 0x52, 0x53, 0x50, 0x51, 0x56, 0x57,
            0x54, 0x55,
        ]);
        expected[0xfc] = 1;
        assert_eq!(sb, expected);

        // fs_mgr's validity and clean-filesystem checks.
        assert_eq!(u16_at(&sb, 0x38), 0xef53);
        assert!(matches!(u32_at(&sb, 0x4c), 0 | 1));
        assert_ne!(u32_at(&sb, 0x28), 0);
        assert_eq!(u16_at(&sb, 0x3a) & 1, 1);
        assert_eq!(u32_at(&sb, 0x60) & 0x4, 0);
    }

    #[test]
    fn descriptors_8_gib() {
        let mut gdt = [0xaa; 4096];
        read(SIZE, &UUID, 4096, &mut gdt);
        for (group, off, bitmap, inode_bitmap, table, flags, free_inodes, free_blocks) in [
            (0, 2, 2, 3, 4, 0, 8181, 32252),
            (1, 2, 32770, 32771, 32772, 3, 8192, 32252),
            (2, 0, 65536, 65537, 65538, 3, 8192, 32254),
            (3, 2, 98306, 98307, 98308, 3, 8192, 32252),
            (9, 2, 294914, 294915, 294916, 3, 8192, 32252),
            (25, 2, 819202, 819203, 819204, 3, 8192, 32252),
            (27, 2, 884738, 884739, 884740, 3, 8192, 32252),
            (49, 2, 1605634, 1605635, 1605636, 3, 8192, 32252),
            (50, 0, 1638400, 1638401, 1638402, 3, 8192, 32254),
        ] {
            let desc = &gdt[group * 32..group * 32 + 32];
            assert_eq!(u32_at(desc, 0), bitmap, "group {group}");
            assert_eq!(bitmap as usize - group * 32768, off);
            assert_eq!(u32_at(desc, 4), inode_bitmap);
            assert_eq!(u32_at(desc, 8), table);
            assert_eq!(u16_at(desc, 0x0c), free_blocks);
            assert_eq!(u16_at(desc, 0x0e), free_inodes);
            assert_eq!(u16_at(desc, 0x10), if group == 0 { 2 } else { 0 });
            assert_eq!(u16_at(desc, 0x12), flags);
            assert!(desc[0x14..0x1c].iter().all(|&byte| byte == 0));
            assert_eq!(u16_at(desc, 0x1c), free_inodes);
        }
        let mut free_blocks = 0u32;
        let mut free_inodes = 0u32;
        for group in 0..64 {
            let desc = &gdt[group * 32..group * 32 + 32];
            let crc = table_crc(0xffff, &UUID);
            let crc = table_crc(crc, &(group as u32).to_le_bytes());
            assert_eq!(
                u16_at(desc, 0x1e),
                table_crc(crc, &desc[..0x1e]),
                "group {group}"
            );
            free_blocks += u16_at(desc, 0x0c) as u32;
            free_inodes += u16_at(desc, 0x0e) as u32;
        }
        assert_eq!(free_blocks, 2064238);
        assert_eq!(free_inodes, 524277);
        let mut sb = [0; 1024];
        read(SIZE, &UUID, 1024, &mut sb);
        assert_eq!(free_blocks, u32_at(&sb, 0x0c));
        assert_eq!(free_inodes, u32_at(&sb, 0x10));
        // 64 descriptors occupy 2048 bytes in one 4096-byte GDT block.
        assert!(gdt[2048..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn sparse_super_groups() {
        for group in [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125, 343] {
            assert!(has_super(group), "group {group}");
        }
        for group in [2, 4, 6, 15, 21, 35, 50, 63, 2430] {
            assert!(!has_super(group), "group {group}");
        }
    }

    #[test]
    fn boundary_reads_match_whole_blocks() {
        let mut joined = [0xaa; 8192];
        read(SIZE, &UUID, 0, &mut joined[..4096]);
        read(SIZE, &UUID, 4096, &mut joined[4096..]);
        for (pos, len) in [(1000, 100), (4090, 20), (0, 8192)] {
            let mut out = vec![0xaa; len];
            read(SIZE, &UUID, pos as u64, &mut out);
            assert_eq!(out, joined[pos..pos + len], "pos {pos}");
        }
        assert!(joined[..1024].iter().all(|&byte| byte == 0));
        assert!(joined[2048..4096].iter().all(|&byte| byte == 0));
        assert!(joined[6144..].iter().all(|&byte| byte == 0));
        for pos in [8192, 32768 * 4096, 32768 * 4096 + 4096] {
            let mut out = [0xaa; 4096];
            read(SIZE, &UUID, pos, &mut out);
            assert_eq!(out, [0; 4096]);
        }
    }

    #[test]
    fn disk_end_preserves_caller_bytes() {
        for pos in [SIZE, SIZE + 1, u64::MAX] {
            let mut out = [0xaa; 32];
            read(SIZE, &UUID, pos, &mut out);
            assert_eq!(out, [0xaa; 32]);
        }
        let mut out = [0xaa; 32];
        read(SIZE, &UUID, SIZE - 7, &mut out);
        assert_eq!(&out[..7], &[0; 7]);
        assert_eq!(&out[7..], &[0xaa; 25]);
        read(0, &UUID, 0, &mut out);
        assert_eq!(&out[7..], &[0xaa; 25]);
        read(SIZE, &UUID, 1024, &mut []);
    }

    #[test]
    fn superblock_100_mib_partial_group() {
        let mut sb = [0xaa; 1024];
        let mut gdt = [0xaa; 4096];
        read(104857600, &UUID, 1024, &mut sb);
        read(104857600, &UUID, 4096, &mut gdt);
        assert_eq!(u32_at(&sb, 0x00), 8192);
        assert_eq!(u32_at(&sb, 0x04), 25600);
        assert_eq!(u32_at(&sb, 0x08), 512);
        assert_eq!(u32_at(&sb, 0x0c), 25084);
        assert_eq!(u32_at(&sb, 0x10), 8181);
        assert_eq!(u32_at(&gdt, 0), 2);
        assert_eq!(u32_at(&gdt, 4), 3);
        assert_eq!(u32_at(&gdt, 8), 4);
        assert_eq!(u16_at(&gdt, 0x0c), 25084);
        assert_eq!(u16_at(&gdt, 0x0e), 8181);
        assert_eq!(u16_at(&gdt, 0x12), 0);
        assert!(gdt[32..].iter().all(|&byte| byte == 0));
    }
}
