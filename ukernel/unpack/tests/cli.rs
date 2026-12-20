use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
};

fn shipped() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../loader/app/res/raw/images.json")
}

fn extract(root: &std::path::Path, descriptor: Option<&std::path::Path>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_appos-unpack"));
    command.arg("extract");
    if let Some(d) = descriptor {
        command.arg("--descriptor").arg(d);
    }
    command
        .arg("--image")
        .arg(root)
        .arg("--out")
        .arg(root.join("out"))
        .output()
        .unwrap()
}

fn scratch(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("appos-cli-{}-{label}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn rejects_build_id_before_creating_output() {
    let root = scratch("build");
    fs::write(
        root.join("build.prop"),
        "ro.build.id=wrong\n# UE1A.230829.036.A1\n",
    )
    .unwrap();
    let output = extract(&root, Some(&shipped()));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("ro.build.id"));
    assert!(!root.join("out").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn descriptor_required_before_creating_output() {
    let root = scratch("nodesc");
    fs::write(root.join("build.prop"), "ro.build.id=UE1A.230829.036.A1\n").unwrap();
    let output = extract(&root, None);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--descriptor"));
    assert!(!root.join("out").exists());
    let bad = root.join("images.json");
    fs::write(&bad, "[]").unwrap();
    let output = extract(&root, Some(&bad));
    assert!(!output.status.success());
    assert!(!root.join("out").exists());
    fs::remove_dir_all(root).unwrap();
}

fn install(root: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_appos-unpack"));
    command
        .arg("install")
        .arg("--descriptor")
        .arg(shipped())
        .arg("--files")
        .arg(root.join("files"));
    command
}

#[test]
fn cli_unverified_size_mismatch_does_not_write_store() {
    let root = scratch("unverified");
    let bad_zip = root.join("tiny.zip");
    fs::write(&bad_zip, b"tiny").unwrap();
    let output = install(&root)
        .args(["--id", "aosp21-arm64-r04", "--root", "systems/aosp21-arm64-r04"])
        .arg("--zip")
        .arg(&bad_zip)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("size mismatch"));
    assert!(output.stdout.is_empty());
    assert!(!root.join("files/systems/aosp21-arm64-r04/store.current").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_clean_root_is_isolated() {
    let root = scratch("clean-root");
    let files = root.join("files");
    fs::create_dir_all(files.join("systems/a/store-1")).unwrap();
    fs::create_dir_all(files.join("systems/a/store-2")).unwrap();
    fs::write(files.join("systems/a/store.current"), "store-2\n").unwrap();
    fs::create_dir_all(files.join("systems/b/store-1")).unwrap();
    fs::create_dir_all(files.join("systems/b/store-2")).unwrap();
    fs::write(files.join("systems/b/store.current"), "store-1\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["clean", "--files"])
        .arg(&files)
        .args(["--id", "aosp34-arm64-r04", "--root", "systems/a"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(!files.join("systems/a/store-1").exists());
    assert!(files.join("systems/a/store-2").is_dir());
    // Sibling root's unused store-2 must NOT be removed.
    assert!(files.join("systems/b/store-1").is_dir());
    assert!(files.join("systems/b/store-2").is_dir());
    // Invalid --id is rejected.
    let bad = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["clean", "--files"])
        .arg(&files)
        .args(["--id", "../bad", "--root", "systems/a"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_upgrade_layout_and_exit_79_unsupported() {
    let root = scratch("upgrade-and-79");
    let store = root.join("store-1");
    fs::create_dir_all(store.join("blobs")).unwrap();
    let h2 = "{\"format\":2,\"build\":\"UE1A.230829.036.A1\"}\n";
    for name in ["index.jsonl", "apex.jsonl", "ramdisk.jsonl", "kernel.jsonl"] {
        fs::write(store.join(name), h2).unwrap();
    }
    let out1 = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["upgrade-layout", "--id", "aosp34-arm64-r04", "--store"])
        .arg(&store)
        .output()
        .unwrap();
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
    assert_eq!(String::from_utf8_lossy(&out1.stdout).trim(), "upgraded");
    assert!(store.join("layout.json").is_file());

    let out2 = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["upgrade-layout", "--id", "aosp34-arm64-r04", "--store"])
        .arg(&store)
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "unchanged");

    let rb = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["upgrade-layout", "--id", "aosp34-arm64-r04", "--store"])
        .arg(&store)
        .arg("--rollback")
        .output()
        .unwrap();
    assert!(rb.status.success(), "{}", String::from_utf8_lossy(&rb.stderr));
    assert_eq!(String::from_utf8_lossy(&rb.stdout).trim(), "rolled-back");
    assert!(!store.join("layout.json").exists());
    assert_eq!(fs::read_to_string(store.join("index.jsonl")).unwrap(), h2);

    let rb2 = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["upgrade-layout", "--id", "aosp34-arm64-r04", "--store"])
        .arg(&store)
        .arg("--rollback")
        .output()
        .unwrap();
    assert!(rb2.status.success());
    assert_eq!(String::from_utf8_lossy(&rb2.stdout).trim(), "unchanged");

    let bad_id = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["upgrade-layout", "--id", "aosp35-arm64-r02", "--store"])
        .arg(&store)
        .output()
        .unwrap();
    assert_eq!(bad_id.status.code(), Some(1));

    // Raw ext4 system.img -> exit 79 with recognizable marker.
    let raw_dir = root.join("raw");
    fs::create_dir_all(&raw_dir).unwrap();
    fs::write(
        raw_dir.join("build.prop"),
        "ro.build.id=UE1A.230829.036.A1\nro.build.version.sdk=34\n",
    )
    .unwrap();
    fs::write(raw_dir.join("ramdisk.img"), b"\x1f\x8b\x08\x00").unwrap();
    let mut raw_ext4 = vec![0u8; 4096];
    raw_ext4[1080..1082].copy_from_slice(&0xef53u16.to_le_bytes());
    fs::write(raw_dir.join("system.img"), &raw_ext4).unwrap();
    let unsup = extract(&raw_dir, Some(&shipped()));
    assert_eq!(unsup.status.code(), Some(appos_unpack::EXIT_UNSUPPORTED));
    let stderr = String::from_utf8_lossy(&unsup.stderr);
    assert!(stderr.starts_with(appos_unpack::UNSUPPORTED_MARKER), "{stderr}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_zip_fd_and_zip_conflict() {
    let root = scratch("zip-fd-conflict");
    let output = install(&root)
        .args(["--zip", "missing.zip", "--zip-fd", "0"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("give one of --zip and --zip-fd"));
    assert!(!root.join("files").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_zip_fd_missing() {
    let root = scratch("zip-fd-missing");
    let output = install(&root).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--zip or --zip-fd required"));
    assert!(!root.join("files").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_zip_fd_reads_stdin_file() {
    let root = scratch("zip-fd-stdin");
    let zip = root.join("not-a-zip");
    fs::write(&zip, b"not a zip file").unwrap();
    let output = install(&root)
        .args(["--zip-fd", "0"])
        .stdin(Stdio::from(fs::File::open(zip).unwrap()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ZIP end record"), "{stderr}");
    assert!(!stderr.contains("not a regular file"), "{stderr}");
    assert!(!stderr.contains("usage:"), "{stderr}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_zip_fd_rejects_pipe() {
    let root = scratch("zip-fd-pipe");
    let output = install(&root)
        .args(["--zip-fd", "0"])
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("zip fd 0 is not a regular file"));
    assert!(!root.join("files").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_zip_fd_rejects_invalid_numbers() {
    let root = scratch("zip-fd-number");
    for value in ["-1", "nope", "2147483648"] {
        let output = install(&root).args(["--zip-fd", value]).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("--zip-fd must be a non-negative file descriptor number"));
        assert!(!root.join("files").exists());
    }
    fs::remove_dir_all(root).unwrap();
}
