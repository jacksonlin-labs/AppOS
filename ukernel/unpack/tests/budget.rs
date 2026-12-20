//! M5-09: the contract of `budget` (src/budget.rs), as the App reads it.
use appos_unpack::budget::{self, Kind, Op, Usage, GB};
use std::{fs, path::PathBuf, process::Command};

fn shipped() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../loader/app/res/raw/images.json")
}

#[test]
fn budget_table() {
    let none = Usage::default();
    assert_eq!(budget::required(Op::Download, &none), 6 * GB);
    assert_eq!(budget::required(Op::Import, &none), 4 * GB);
    assert_eq!(budget::required(Op::Reunpack, &none), 5 * GB);
    let kept = Usage { zip: 705_115_396, ..Usage::default() };
    assert_eq!(budget::required(Op::Reunpack, &kept), 4 * GB);
    for (s, op) in [("download", Op::Download), ("import", Op::Import), ("reunpack", Op::Reunpack)] {
        assert_eq!(Op::parse(s).unwrap(), op);
        assert_eq!(op.name(), s);
    }
    assert!(Op::parse("Download").is_err());
}

#[test]
fn budget_shortfall_and_deletable() {
    let usage = Usage { zip: 10, part: 20, store: 30, data: 0, reclaimable: GB };
    let v = budget::check(Op::Import, 2 * GB, &usage);
    assert_eq!((v.required, v.reclaimable, v.credit, v.shortfall), (4 * GB, GB, 0, GB));
    assert!(!v.ok());
    assert_eq!(v.deletable, vec![(Kind::Zip, 10), (Kind::Part, 20), (Kind::Store, 30)]);
    assert_eq!(
        v.json(),
        format!(
            "{{\"op\":\"import\",\"ok\":false,\"required\":{},\"available\":{},\"reclaimable\":{},\"credit\":0,\"shortfall\":{},\"deletable\":[{{\"kind\":\"zip\",\"bytes\":10}},{{\"kind\":\"part\",\"bytes\":20}},{{\"kind\":\"store\",\"bytes\":30}}]}}",
            4 * GB,
            2 * GB,
            GB,
            GB
        )
    );
    // A resumed download needs only the rest.
    let v = budget::check(Op::Download, 5 * GB, &Usage { part: GB, data: 7, ..Usage::default() });
    assert_eq!((v.credit, v.shortfall), (GB, 0));
    assert!(v.ok());
    assert_eq!(v.deletable, vec![(Kind::Data, 7)]);
}

#[test]
fn budget_cli_measures_files() {
    let files = std::env::temp_dir().join(format!("appos-budget-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&files);
    fs::create_dir_all(files.join("guest/store-2/blobs/ab")).unwrap();
    fs::create_dir_all(files.join("guest/store-1")).unwrap();
    fs::create_dir_all(files.join("guest/rw/data")).unwrap();
    fs::create_dir_all(files.join("image/tmp")).unwrap();
    fs::write(files.join("guest/store.current"), "store-2\n").unwrap();
    fs::write(files.join("guest/store-2/blobs/ab/x"), [0u8; 300]).unwrap();
    fs::write(files.join("guest/store-1/index.jsonl"), [0u8; 40]).unwrap();
    fs::write(files.join("guest/rw/data/f"), [0u8; 5]).unwrap();
    fs::write(files.join("image/tmp/system.img"), [0u8; 60]).unwrap();
    fs::write(files.join("image/aosp34-arm64-r04.zip.part"), [0u8; 7]).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["budget", "--descriptor"])
        .arg(shipped())
        .arg("--files")
        .arg(&files)
        .args(["--op", "reunpack", "--available", "1000"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!(
            "{{\"op\":\"reunpack\",\"ok\":false,\"required\":{},\"available\":1000,\"reclaimable\":100,\"credit\":0,\"shortfall\":{},\"deletable\":[{{\"kind\":\"part\",\"bytes\":7}},{{\"kind\":\"store\",\"bytes\":300}},{{\"kind\":\"data\",\"bytes\":5}}]}}\n",
            5 * GB,
            5 * GB - 1100
        )
    );
    let bad = Command::new(env!("CARGO_BIN_EXE_appos-unpack"))
        .args(["budget", "--descriptor"])
        .arg(shipped())
        .arg("--files")
        .arg(&files)
        .args(["--op", "nope", "--available", "1000"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    fs::remove_dir_all(files).unwrap();
}
