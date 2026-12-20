use appos_unpack::{cpio, ramdisk, store::Store};
use std::{fs, io::Cursor, process::Command};

fn member(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8], major: u32, minor: u32) {
    out.extend_from_slice(b"070701");
    for n in [
        1,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        major,
        minor,
        name.len() as u32 + 1,
        0,
    ] {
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

fn archive() -> Vec<u8> {
    let mut b = Vec::new();
    member(&mut b, "init", 0o100750, b"first", 0, 0);
    member(&mut b, "dev", 0o40755, b"", 0, 0);
    member(&mut b, "dev", 0o40700, b"", 0, 0);
    member(&mut b, "TRAILER!!!", 0, b"", 0, 0);
    b.extend_from_slice(&[0; 512]);
    member(&mut b, "init", 0o100755, b"last", 0, 0);
    member(&mut b, "lib/modules/test.ko", 0o100644, b"module", 0, 0);
    member(&mut b, "dev/null", 0o20666, b"", 1, 3);
    member(&mut b, "link", 0o120777, b"init", 0, 0);
    member(&mut b, "TRAILER!!!", 0, b"", 0, 0);
    b.extend_from_slice(&[0; 128]);
    b
}

fn legacy(data: &[u8]) -> Vec<u8> {
    let mut b = 0x184c2102u32.to_le_bytes().to_vec();
    // Multiple independently compressed blocks exercise the legacy framing.
    for part in data.chunks(333) {
        let block = lz4_flex::block::compress(part);
        b.extend_from_slice(&(block.len() as u32).to_le_bytes());
        b.extend(block);
    }
    b
}

#[test]
fn ramdisk_two_archives_padding_and_duplicate_paths() {
    let b = archive();
    let parsed = cpio::parse(&mut Cursor::new(&b)).unwrap();
    assert_eq!(parsed.len(), 7);
    assert_eq!(parsed.iter().filter(|m| m.entry.p == "/dev").count(), 2);
    let root = std::env::temp_dir().join(format!("appos-ramdisk-{}", std::process::id()));
    let mut store = Store::new(&root, appos_unpack::store::Header { format: 1, build: "test".into() }).unwrap();
    store.finish().unwrap();
    let index = fs::read(root.join("index.jsonl")).unwrap();
    assert_eq!(
        ramdisk::extract(&mut Cursor::new(legacy(&b)), &mut store).unwrap(),
        6
    );
    let output = fs::read_to_string(root.join("ramdisk.jsonl")).unwrap();
    assert!(output.contains("\"p\":\"/\",\"t\":\"d\",\"m\":493,\"u\":0,\"g\":0,\"s\":0"));
    assert!(output.contains("\"p\":\"/dev\",\"t\":\"d\",\"m\":448"));
    assert!(output.contains("\"r\":259"));
    assert!(output.contains("\"l\":\"init\""));
    let init = output
        .lines()
        .find(|l| l.contains("\"p\":\"/init\""))
        .unwrap();
    let hash = init
        .split("\"h\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_eq!(fs::read(store.blob_path(hash)).unwrap(), b"last");
    assert!(store.entries.is_empty());
    ramdisk::extract(&mut Cursor::new(legacy(&b)), &mut store).unwrap();
    assert_eq!(
        output,
        fs::read_to_string(root.join("ramdisk.jsonl")).unwrap()
    );
    assert_eq!(index, fs::read(root.join("index.jsonl")).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn ramdisk_truncated_header_and_payload_bounds() {
    let b = archive();
    for n in 0..110 {
        assert!(cpio::parse(&mut Cursor::new(&b[..n])).is_err());
    }
    let mut bad = b.clone();
    bad[54..62].copy_from_slice(b"ffffffff");
    assert!(cpio::parse(&mut Cursor::new(bad)).is_err());
    // A valid first archive must not hide a truncated second one.
    let second = b
        .windows(6)
        .enumerate()
        .filter(|(_, w)| *w == b"070701")
        .nth(4)
        .unwrap()
        .0;
    assert!(cpio::parse(&mut Cursor::new(&b[..second + 109])).is_err());
    for (offset, bytes) in [(6, b"zzzzzzzz"), (94, b"00000000")] {
        let mut bad = b.clone();
        bad[offset..offset + 8].copy_from_slice(bytes);
        assert!(cpio::parse(&mut Cursor::new(bad)).is_err());
    }
    let mut bad = Vec::new();
    member(&mut bad, "../escape", 0o100644, b"x", 0, 0);
    assert!(cpio::parse(&mut Cursor::new(bad)).is_err());
}

#[test]
fn ramdisk_lz4_bounds_magic_and_corruption() {
    let b = archive();
    let frame = legacy(&b);
    assert_eq!(ramdisk::decode(&mut Cursor::new(&frame)).unwrap(), b);
    let mut next = frame.clone();
    next.extend_from_slice(&0x184c2102u32.to_le_bytes());
    assert_eq!(ramdisk::decode(&mut Cursor::new(next)).unwrap(), b);
    let mut concatenated = frame.clone();
    concatenated.extend(legacy(b"second legacy frame"));
    let mut expected = b.clone();
    expected.extend_from_slice(b"second legacy frame");
    assert_eq!(
        ramdisk::decode(&mut Cursor::new(concatenated)).unwrap(),
        expected
    );
    for n in [0, 3, 4, 5, 7, frame.len() - 1] {
        assert!(ramdisk::decode(&mut Cursor::new(&frame[..n])).is_err());
    }
    for length in [0u32, u32::MAX, 8 * 1024 * 1024] {
        let mut bad = frame[..8].to_vec();
        bad[4..8].copy_from_slice(&length.to_le_bytes());
        assert!(ramdisk::decode(&mut Cursor::new(bad)).is_err());
    }
    let mut bad = frame;
    bad[0] = 0;
    assert!(ramdisk::decode(&mut Cursor::new(bad)).is_err());
    assert!(ramdisk::decode(&mut Cursor::new([2, 33, 76, 24, 1, 0, 0, 0, 255])).is_err());
}

#[test]
fn ramdisk_missing_image_is_an_error() {
    let root = std::env::temp_dir().join(format!("appos-ramdisk-missing-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("build.prop"), "ro.build.id=UE1A.230829.036.A1\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["extract", "--image"])
        .arg(&root)
        .arg("--out")
        .arg(root.join("out"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!root.join("out").exists());
    fs::remove_dir_all(root).unwrap();
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    b.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    b.extend(appos_unpack::gpt::crc32(data).to_le_bytes());
    b.extend((data.len() as u32).to_le_bytes());
    b
}

#[test]
fn ramdisk_multi_member_gzip_and_unsupported_zstd() {
    let mut part1 = Vec::new();
    member(&mut part1, "init", 0o100755, b"hi", 0, 0);
    member(&mut part1, "TRAILER!!!", 0, b"", 0, 0);
    let mut part2 = Vec::new();
    member(&mut part2, "fstab.ranchu", 0o100644, b"vendor /vendor ext4 ro wait,logical,first_stage_mount\n", 0, 0);
    member(&mut part2, "TRAILER!!!", 0, b"", 0, 0);
    let mut gz = gzip_bytes(&part1);
    gz.extend(gzip_bytes(&part2));
    let (fmt, plain) = ramdisk::decode_with_format(&mut Cursor::new(&gz)).unwrap();
    assert_eq!(fmt, ramdisk::Format::Gzip);
    assert_eq!(plain, [part1, part2].concat());

    let root = std::env::temp_dir().join(format!("appos-ramdisk-gz-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let mut store = Store::new(&root, appos_unpack::store::Header { format: 3, build: "test".into() }).unwrap();
    let info = ramdisk::extract_info(&mut Cursor::new(&gz), &mut store).unwrap();
    assert_eq!(info.format, ramdisk::Format::Gzip);
    assert_eq!(info.entries, 3);
    assert!(info.fstab.as_deref().unwrap().contains("vendor /vendor ext4"));
    fs::remove_dir_all(root).unwrap();

    let err = ramdisk::decode_with_format(&mut Cursor::new(b"\x28\xb5\x2f\xfd\x00\x00")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
}
