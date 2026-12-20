//! A tiny installable image: five partitions, 32 distinct APEX, a newc ramdisk, and a
//! gzip'd arm64 kernel carrying a made-up IKCONFIG (M6-01).
//! Built in memory so the fd regression needs neither the official image nor tools.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn put16(b: &mut [u8], off: usize, value: u16) {
    b[off..off + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, value: u32) {
    b[off..off + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, value: u64) {
    b[off..off + 8].copy_from_slice(&value.to_le_bytes());
}
fn seal(b: &mut [u8], off: usize) {
    let digest = Sha256::digest(&*b);
    b[off..off + 32].copy_from_slice(&digest);
}

fn zip(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut b = Vec::new();
    let mut central = Vec::new();
    for (name, data) in members {
        let local = b.len() as u32;
        let crc = gpt::crc32(data);
        let mut h = vec![0; 30];
        put32(&mut h, 0, 0x04034b50);
        put32(&mut h, 14, crc);
        put32(&mut h, 18, data.len() as u32);
        put32(&mut h, 22, data.len() as u32);
        put16(&mut h, 26, name.len() as u16);
        b.extend(h);
        b.extend(name.as_bytes());
        b.extend(data);
        let mut c = vec![0; 46];
        put32(&mut c, 0, 0x02014b50);
        put32(&mut c, 16, crc);
        put32(&mut c, 20, data.len() as u32);
        put32(&mut c, 24, data.len() as u32);
        put16(&mut c, 28, name.len() as u16);
        put32(&mut c, 42, local);
        central.extend(c);
        central.extend(name.as_bytes());
    }
    let mut end = vec![0; 22];
    put32(&mut end, 0, 0x06054b50);
    put16(&mut end, 8, members.len() as u16);
    put16(&mut end, 10, members.len() as u16);
    put32(&mut end, 12, central.len() as u32);
    put32(&mut end, 16, b.len() as u32);
    b.extend(central);
    b.extend(end);
    b
}

/// Direct-block ext4, creating parent directories for the supplied files.
fn ext4(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut nodes = BTreeMap::from([(String::new(), None)]);
    for (path, data) in files {
        let mut parent = path.as_str();
        while let Some((p, _)) = parent.rsplit_once('/') {
            nodes.entry(p.to_owned()).or_insert(None);
            parent = p;
        }
        nodes.insert(path.clone(), Some(data.clone()));
    }
    let ids: BTreeMap<_, _> = nodes
        .keys()
        .enumerate()
        .map(|(i, p)| (p.clone(), i as u32 + 2))
        .collect();
    let inodes = nodes.len() as u32 + 1;
    let mut b = vec![0; 3 * 1024 + (inodes as usize * 128).div_ceil(1024) * 1024];
    for (path, data) in &nodes {
        let directory = data.is_none();
        let data = data.clone().unwrap_or_else(|| {
            let mut entries = Vec::new();
            for (child, id) in &ids {
                if child.is_empty() {
                    continue;
                }
                let (parent, name) = child.rsplit_once('/').unwrap_or(("", child));
                if parent != path {
                    continue;
                }
                let len = (8 + name.len()).next_multiple_of(4);
                let off = entries.len();
                entries.resize(off + len, 0);
                put32(&mut entries, off, *id);
                put16(&mut entries, off + 4, len as u16);
                entries[off + 6] = name.len() as u8;
                entries[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
            }
            entries
        });
        assert!(data.len() <= 12 * 1024);
        let start = b.len() / 1024;
        b.extend(&data);
        b.resize(b.len().next_multiple_of(1024), 0);
        let inode = 3 * 1024 + (ids[path] as usize - 1) * 128;
        put16(&mut b, inode, if directory { 0o40755 } else { 0o100644 });
        put32(&mut b, inode + 4, data.len() as u32);
        for block in 0..data.len().div_ceil(1024) {
            put32(&mut b, inode + 40 + block * 4, (start + block) as u32);
        }
    }
    let blocks = (b.len() / 1024) as u32;
    for (off, value) in [
        (0, inodes),
        (4, blocks),
        (20, 1),
        (32, blocks),
        (40, inodes),
        (96, 2),
    ] {
        put32(&mut b, 1024 + off, value);
    }
    put16(&mut b, 1080, 0xef53);
    put16(&mut b, 1112, 128);
    put32(&mut b, 2056, 3);
    b
}

fn disk_parts(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let n = parts.len();
    let mut super_image = vec![0; 16384];
    let es_off = n * 52;
    let gs_off = es_off + n * 24;
    let ds_off = gs_off + 48;
    let mut table = vec![0; ds_off + 64];
    for (i, (name, data)) in parts.iter().enumerate() {
        table[i * 52..i * 52 + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut table, i * 52 + 40, i as u32);
        put32(&mut table, i * 52 + 44, 1);
        put64(&mut table, es_off + i * 24, (data.len() / 512) as u64);
        put64(
            &mut table,
            es_off + i * 24 + 12,
            (super_image.len() / 512) as u64,
        );
        super_image.extend(data);
    }
    put64(&mut table, ds_off, 32);
    put64(&mut table, ds_off + 16, super_image.len() as u64);
    let g = &mut super_image[4096..4148];
    for (off, value) in [(0, 0x616c4467), (4, 52), (40, 1024), (44, 1), (48, 4096)] {
        put32(g, off, value);
    }
    seal(g, 8);
    let h = &mut super_image[12288..12416];
    for (off, value) in [
        (0, 0x414c5030),
        (4, 10),
        (8, 128),
        (44, table.len() as u32),
        (80, 0),
        (84, n as u32),
        (88, 52),
        (92, es_off as u32),
        (96, n as u32),
        (100, 24),
        (104, gs_off as u32),
        (108, 1),
        (112, 48),
        (116, ds_off as u32),
        (120, 1),
        (124, 64),
    ] {
        put32(h, off, value);
    }
    h[48..80].copy_from_slice(&Sha256::digest(&table));
    seal(h, 12);
    super_image[12416..12416 + table.len()].copy_from_slice(&table);
    let mut b = vec![0; 4096];
    b.extend(super_image);
    let last = (b.len() / 512 - 1) as u64;
    let entry = &mut b[1024..1152];
    entry[..16].fill(1);
    put64(entry, 32, 8);
    put64(entry, 40, last);
    for (i, unit) in "super".encode_utf16().enumerate() {
        put16(entry, 56 + i * 2, unit);
    }
    let crc = gpt::crc32(entry);
    let h = &mut b[512..1024];
    h[..8].copy_from_slice(b"EFI PART");
    for (off, value) in [(8, 0x10000), (12, 92), (80, 1), (84, 128), (88, crc)] {
        put32(h, off, value);
    }
    for (off, value) in [(24, 1), (40, 8), (48, last), (72, 2)] {
        put64(h, off, value);
    }
    let crc = gpt::crc32(&h[..92]);
    put32(h, 16, crc);
    b
}

fn disk(system: Vec<u8>) -> Vec<u8> {
    let mut erofs = vec![0; 4096];
    put32(&mut erofs, 1024, 0xe0f5e1e2);
    erofs[1036] = 12;
    put16(&mut erofs, 1038, 40);
    put32(&mut erofs, 1060, 1);
    put16(&mut erofs, 1284, 0o40755);
    disk_parts(&[
        ("system", system),
        ("product", ext4(&[])),
        ("system_ext", ext4(&[])),
        ("vendor", ext4(&[])),
        ("system_dlkm", erofs),
    ])
}

/// A single-member gzip of `data`, as the kernel build and `gzip -n` write them.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    b.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    b.extend(gpt::crc32(data).to_le_bytes());
    b.extend((data.len() as u32).to_le_bytes());
    b
}

/// The fixture's IKCONFIG text: the header lines a kernel writes, one option.
pub const CONFIG: &[u8] = b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 6.1.23 Kernel Configuration\n#\nCONFIG_ADVISE_SYSCALLS=y\n";

/// `kernel-ranchu` as the SDK ships it, small: gzip of an arm64 Image (magic at 56) with
/// `CONFIG`'s gzip between the IKCONFIG markers and a Linux version banner.
pub fn kernel() -> (Vec<u8>, Vec<u8>) {
    let config = gzip(CONFIG);
    let mut image = vec![0u8; 4096];
    image[56..60].copy_from_slice(b"ARM\x64");
    image.extend(b"Linux version 6.1.23-fixture (test@host) #1 SMP PREEMPT\n\0");
    image.extend(b"IKCFG_ST");
    image.extend(&config);
    image.extend(b"IKCFG_ED");
    image.resize(image.len() + 1000, 0);
    (gzip(&image), config)
}

pub fn image() -> (Image, Vec<u8>) {
    let mut image = descriptor::parse(include_str!("../../../loader/app/res/raw/images.json"))
        .unwrap()
        .remove(0);
    let prop = format!(
        "ro.build.id={}\nro.build.version.sdk={}\n",
        image.build_id.as_deref().unwrap(),
        image.api
    )
    .into_bytes();
    let mut files = vec![("system/build.prop".into(), prop.clone())];
    for n in 0..32 {
        let name = format!("test.apex{n:02}");
        let mut manifest = vec![10, name.len() as u8];
        manifest.extend(name.as_bytes());
        manifest.extend([16, 1]);
        let apex = zip(&[
            ("apex_manifest.pb".into(), manifest),
            ("apex_payload.img".into(), ext4(&[])),
        ]);
        files.push((format!("system/apex/{n:02}.apex"), apex));
    }
    let mut newc = b"070701".to_vec();
    for value in [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0] {
        newc.extend(format!("{value:08x}").as_bytes());
    }
    newc.extend(b"TRAILER!!!\0");
    newc.resize(newc.len().next_multiple_of(4), 0);
    let compressed = lz4_flex::block::compress(&newc);
    let mut ramdisk = 0x184c2102u32.to_le_bytes().to_vec();
    ramdisk.extend((compressed.len() as u32).to_le_bytes());
    ramdisk.extend(compressed);
    // Fixed hashes of this synthetic fixture's complete output indexes (store format 3).
    image.indexes = Some([
        "03dbbc9dd3e9a598abe106524be12d16d0c1dc9066b32274a58c54fda8375755".into(),
        "6b215512e8312bcec6ab1d2ad86f9f5dc487bdc144372c3bb61acfce801d5450".into(),
        "9bffbc5f908134328c0876398e551faf1a89da33a8ba27c5c6111ed398b987b5".into(),
        "727a0215f6c121c1279043dee77904ca766611c74b966efb8c24ad0c915a4f09".into(),
    ]);
    let archive = zip(&[
        (image.members[0].clone(), prop),
        (image.members[1].clone(), ramdisk),
        (image.members[2].clone(), disk(ext4(&files))),
        (image.members[3].clone(), kernel().0),
    ]);
    (image, archive)
}

fn cpio_member(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    out.extend_from_slice(b"070701");
    for n in [1, mode, 0, 0, 1, 0, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0] {
        out.extend_from_slice(format!("{n:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// A synthetic untested API 30-style image: 4 LP partitions (no system_dlkm), 2 /system/apex
/// + 1 /vendor/apex extraApex, two-member gzip ramdisk with fstab, VerifiedBootParams,
/// kernel_cmdline.txt, and real size + sha1.
pub fn untested_image() -> (Image, Vec<u8>) {
    let mut image = descriptor::parse(include_str!("../../../loader/app/res/raw/images.json"))
        .unwrap()
        .into_iter()
        .find(|i| i.id == "aosp30-arm64-r02")
        .unwrap();
    let prop = b"ro.build.id=RSR1.TEST.001\nro.build.version.sdk=30\n".to_vec();
    let mut sys_files = vec![("system/build.prop".into(), prop.clone())];
    for n in 0..2 {
        let name = format!("test.sysapex{n}");
        let mut manifest = vec![10, name.len() as u8];
        manifest.extend(name.as_bytes());
        manifest.extend([16, 7]);
        let apex = zip(&[
            ("apex_manifest.pb".into(), manifest),
            ("apex_payload.img".into(), ext4(&[])),
        ]);
        sys_files.push((format!("system/apex/{n}.apex"), apex));
    }
    let mut vmanifest = vec![10, b"test.vendor.hw".len() as u8];
    vmanifest.extend(b"test.vendor.hw");
    vmanifest.extend([16, 3]);
    let vendor_apex = zip(&[("apex_manifest.pb".into(), vmanifest)]);
    let vendor_files = vec![("apex/test.vendor.hw.apex".into(), vendor_apex)];

    let mut cpio1 = Vec::new();
    cpio_member(&mut cpio1, "init", 0o100755, b"init");
    cpio_member(&mut cpio1, "TRAILER!!!", 0, b"");
    let mut cpio2 = Vec::new();
    let fstab = b"system /system ext4 ro wait,logical,first_stage_mount\n\
                  vendor /vendor ext4 ro wait,logical,first_stage_mount\n\
                  product /product ext4 ro wait,logical,first_stage_mount\n\
                  system_ext /system_ext ext4 ro wait,logical,first_stage_mount\n";
    cpio_member(&mut cpio2, "first_stage_ramdisk", 0o40755, b"");
    cpio_member(&mut cpio2, "first_stage_ramdisk/fstab.ranchu", 0o100644, fstab);
    cpio_member(&mut cpio2, "TRAILER!!!", 0, b"");
    let mut ramdisk = gzip(&cpio1);
    ramdisk.extend(gzip(&cpio2));

    let vbmeta = b"major_version: 2\n\
                   param: \"androidboot.vbmeta.size=6784\"\n\
                   param: \"androidboot.vbmeta.hash_alg=sha256\"\n\
                   param: \"androidboot.vbmeta.digest=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n"
        .to_vec();
    let sys_disk = disk_parts(&[
        ("system", ext4(&sys_files)),
        ("system_ext", ext4(&[])),
        ("product", ext4(&[])),
        ("vendor", ext4(&vendor_files)),
    ]);
    let archive = zip(&[
        ("arm64-v8a/build.prop".into(), prop),
        ("arm64-v8a/ramdisk.img".into(), ramdisk),
        ("arm64-v8a/system.img".into(), sys_disk),
        ("arm64-v8a/kernel-ranchu".into(), kernel().0),
        ("arm64-v8a/VerifiedBootParams.textproto".into(), vbmeta),
        ("arm64-v8a/kernel_cmdline.txt".into(), b"8250.nr_uarts=1\n".to_vec()),
    ]);
    image.size = archive.len() as u64;
    image.sha1 = crate::store::hex(&crate::sha1::digest(&archive));
    (image, archive)
}

/// A synthetic raw-ext4 system.img (no GPT) to test `ErrorKind::Unsupported` / exit 79.
pub fn raw_ext4_system() -> Vec<u8> {
    ext4(&[])
}
