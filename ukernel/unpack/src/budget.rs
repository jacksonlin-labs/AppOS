//! M5-09 (docs/12 §7.4): the disk budget of each operation that installs an image, checked
//! before it starts against what is free now. When it does not fit, the verdict says by
//! how much and what the user could delete first. Download (M5-10) and import (M5-11) ask
//! through `appos-unpack budget`, and so does a re-unpack of a kept zip (`--op reunpack`,
//! the App's `UnpackActivity`) before it runs `install`.
//!
//! The table of §7.4, as requirements on what is free (decimal GB, as storage is sold):
//!
//! | op        | peak new occupancy                    | required free  |
//! |-----------|---------------------------------------|----------------|
//! | download  | zip 0.7 + tmp 1.6 + store 1.9 ≈ 4.2   | 6 (the self-check's figure) |
//! | import    | tmp 1.6 + store 1.9 ≈ 3.5             | 4 (as re-unpack with a zip, same peak) |
//! | reunpack, zip kept   | tmp 1.6 + new store 1.9 ≈ 3.5 | 4 |
//! | reunpack, no zip     | + zip 0.7 ≈ 4.2               | 5 |
//!
//! What is counted as free besides the filesystem's own figure:
//! - `reclaimable`: the leftovers `clean` removes before any operation (`Layout::leftovers`);
//! - `credit`: for a download, the bytes of `<id>.zip.part` already on disk (a resumed
//!   download needs only the rest), never more than `required`.
//!
//! `shortfall = required - credit - (available + reclaimable)`, saturating at 0; the
//! operation may start only when it is 0.
//!
//! `deletable`: what the user could delete to make room, each with its bytes, only those
//! present (bytes > 0), in this order: `zip` (a kept zip: download, import), `part` (a
//! partial download: import, reunpack), `store` (the store in use, i.e. "delete the
//! image": every op), `data` (the guest's `rw/`, i.e. "reset guest data": every op).
use crate::descriptor::Image;
use crate::layout::Layout;
use crate::*;
use std::path::Path;

pub const GB: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Download,
    Import,
    Reunpack,
}

impl Op {
    /// `download`, `import` or `reunpack`; anything else is an error.
    pub fn parse(s: &str) -> Result<Op> {
        match s {
            "download" => Ok(Op::Download),
            "import" => Ok(Op::Import),
            "reunpack" => Ok(Op::Reunpack),
            _ => Err(bad("budget: unknown operation")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Op::Download => "download",
            Op::Import => "import",
            Op::Reunpack => "reunpack",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Zip,
    Part,
    Store,
    Data,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::Part => "part",
            Kind::Store => "store",
            Kind::Data => "data",
        }
    }
}

/// What is on disk now, in bytes (`measure`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// `image/<id>.zip`.
    pub zip: u64,
    /// `image/<id>.zip.part`.
    pub part: u64,
    /// The store the pointer names (0 with no pointer or a pointer to nothing).
    pub store: u64,
    /// `guest/rw/`.
    pub data: u64,
    /// `Layout::leftovers`, all of them.
    pub reclaimable: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub op: Op,
    pub required: u64,
    pub available: u64,
    pub reclaimable: u64,
    pub credit: u64,
    pub shortfall: u64,
    pub deletable: Vec<(Kind, u64)>,
}

impl Verdict {
    pub fn ok(&self) -> bool {
        self.shortfall == 0
    }
    /// One line, no spaces, keys in this order:
    /// `{"op":"download","ok":false,"required":6000000000,"available":1,"reclaimable":0,
    /// "credit":0,"shortfall":5999999999,"deletable":[{"kind":"zip","bytes":5}]}`
    pub fn json(&self) -> String {
        let deletable = self
            .deletable
            .iter()
            .map(|(kind, bytes)| format!("{{\"kind\":\"{}\",\"bytes\":{bytes}}}", kind.name()))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"op\":\"{}\",\"ok\":{},\"required\":{},\"available\":{},\"reclaimable\":{},\"credit\":{},\"shortfall\":{},\"deletable\":[{}]}}",
            self.op.name(), self.ok(), self.required, self.available, self.reclaimable,
            self.credit, self.shortfall, deletable
        )
    }
}

/// The required free bytes of `op` given what is on disk (the Android 14 baseline table).
pub fn required(op: Op, usage: &Usage) -> u64 {
    match op {
        Op::Download => 6 * GB,
        Op::Import => 4 * GB,
        Op::Reunpack if usage.zip > 0 => 4 * GB,
        Op::Reunpack => 5 * GB,
    }
}

/// Version-aware required free bytes for `image` (M9-03):
/// Android 14 keeps the exact §7.4 baseline (6 / 4 / 4 / 5 GB). Other APIs account for
/// larger uncompressed `system.img` / store peaks observed in M9-01 (e.g. API 30: 3.23 GB
/// system.img, API 33: 4.31 GB system.img, API 35-37: 1.6-1.9 GB system.img + larger store).
pub fn required_for(op: Op, usage: &Usage, image: &Image) -> u64 {
    let zip_gb = image.size.div_ceil(GB).max(1);
    let (download, import, reunpack_kept, reunpack_no_zip) = match image.api {
        34 if image.size <= 750_000_000 => (6, 4, 4, 5),
        33 => (8, 7, 7, 8),
        30..=32 => (7, 6, 6, 7),
        api if api >= 35 => {
            let unpack = 5u64.max(zip_gb.saturating_mul(5));
            let no_zip = unpack.saturating_add(zip_gb);
            let dl = no_zip.saturating_add(1).max(7);
            (dl, unpack, unpack, no_zip)
        }
        _ if image.size > 750_000_000 => {
            let unpack = 5u64.max(zip_gb.saturating_mul(5));
            let no_zip = unpack.saturating_add(zip_gb);
            let dl = no_zip.saturating_add(1).max(7);
            (dl, unpack, unpack, no_zip)
        }
        _ => (6, 4, 4, 5),
    };
    let gb = match op {
        Op::Download => download,
        Op::Import => import,
        Op::Reunpack if usage.zip > 0 => reunpack_kept,
        Op::Reunpack => reunpack_no_zip,
    };
    gb * GB
}

/// The verdict for `op` with `available` bytes free on the filesystem of `files/`.
pub fn check(op: Op, available: u64, usage: &Usage) -> Verdict {
    check_required(op, available, usage, required(op, usage))
}

/// Version-aware verdict for `image`.
pub fn check_for(op: Op, available: u64, usage: &Usage, image: &Image) -> Verdict {
    check_required(op, available, usage, required_for(op, usage, image))
}

fn check_required(op: Op, available: u64, usage: &Usage, required: u64) -> Verdict {
    let credit = if op == Op::Download {
        usage.part.min(required)
    } else {
        0
    };
    let shortfall = required
        .saturating_sub(credit)
        .saturating_sub(available.saturating_add(usage.reclaimable));
    let mut deletable = Vec::new();
    for (kind, bytes, applies) in [
        (Kind::Zip, usage.zip, op != Op::Reunpack),
        (Kind::Part, usage.part, op != Op::Download),
        (Kind::Store, usage.store, true),
        (Kind::Data, usage.data, true),
    ] {
        if applies && bytes > 0 {
            deletable.push((kind, bytes));
        }
    }
    Verdict {
        op,
        required,
        available,
        reclaimable: usage.reclaimable,
        credit,
        shortfall,
        deletable,
    }
}

/// `Usage` of `layout` for descriptor entry `image`. An invalid pointer counts as no
/// store (and leaves the stores out of `reclaimable`, as `Layout::leftovers` does).
pub fn measure(layout: &Layout, image: &Image) -> Result<Usage> {
    let store = match layout.current() {
        Ok(Some(name)) => layout::tree_bytes(&layout.store(&name))?,
        _ => 0,
    };
    let mut reclaimable = 0u64;
    for path in layout.leftovers()? {
        reclaimable = reclaimable.saturating_add(layout::tree_bytes(&path)?);
    }
    Ok(Usage {
        zip: layout::tree_bytes(&layout.zip(&image.id))?,
        part: layout::tree_bytes(&layout.part(&image.id))?,
        store,
        data: layout::tree_bytes(&layout.guest().join("rw"))?,
        reclaimable,
    })
}

/// `appos-unpack budget --descriptor <json> [--id <id>] --files <dir> [--root <rel>]
/// --op <download|import|reunpack> --available <bytes>`: the verdict's JSON on stdout.
/// Exit 0 whether or not it fits (the line says); errors are the caller's (exit 1).
pub fn cli(args: &[String]) -> Result<String> {
    let (mut desc, mut id, mut files, mut root, mut op, mut available) =
        (None, None, None, None, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let target = match arg.as_str() {
            "--descriptor" => &mut desc,
            "--id" => &mut id,
            "--files" => &mut files,
            "--root" => &mut root,
            "--op" => &mut op,
            "--available" => &mut available,
            _ => return Err(bad("budget: unknown option")),
        };
        let value = args
            .next()
            .ok_or_else(|| bad("budget: missing option value"))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(bad("budget: missing option value"));
        }
        if target.replace(value.as_str()).is_some() {
            return Err(bad("budget: duplicate option"));
        }
    }
    let desc = desc.ok_or_else(|| bad("budget: --descriptor required"))?;
    let files = files.ok_or_else(|| bad("budget: --files required"))?;
    let op = Op::parse(op.ok_or_else(|| bad("budget: --op required"))?)?;
    let available = available.ok_or_else(|| bad("budget: --available required"))?;
    if !available.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("budget: invalid --available"));
    }
    let available = available
        .parse::<u64>()
        .map_err(|_| bad("budget: invalid --available"))?;
    let images = descriptor::load(Path::new(desc))?;
    let image = descriptor::select(&images, id)?;
    let layout = match root {
        Some(r) => Layout::with_root(Path::new(files), r)?,
        None => Layout::new(Path::new(files)),
    };
    let usage = measure(&layout, image)?;
    Ok(check_for(op, available, &usage, image).json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // The container receives test binaries, not the source checkout.
    const SHIPPED: &str = include_str!("../../../loader/app/res/raw/images.json");

    #[test]
    fn deletable_by_operation_in_order() {
        let usage = Usage {
            zip: 1,
            part: 2,
            store: 3,
            data: 4,
            reclaimable: 5,
        };
        for (op, expected) in [
            (
                Op::Download,
                vec![(Kind::Zip, 1), (Kind::Store, 3), (Kind::Data, 4)],
            ),
            (
                Op::Import,
                vec![
                    (Kind::Zip, 1),
                    (Kind::Part, 2),
                    (Kind::Store, 3),
                    (Kind::Data, 4),
                ],
            ),
            (
                Op::Reunpack,
                vec![(Kind::Part, 2), (Kind::Store, 3), (Kind::Data, 4)],
            ),
        ] {
            assert_eq!(check(op, u64::MAX, &usage).deletable, expected);
            assert!(check(op, 0, &Usage::default()).deletable.is_empty());
        }
    }

    #[test]
    fn credit_is_download_only_and_capped() {
        for part in [0, 1, 6 * GB - 1, 6 * GB, u64::MAX] {
            let usage = Usage {
                part,
                ..Usage::default()
            };
            let v = check(Op::Download, 0, &usage);
            assert_eq!(v.credit, part.min(6 * GB));
            assert_eq!(v.shortfall, 6 * GB - v.credit);
            for op in [Op::Import, Op::Reunpack] {
                let v = check(op, 0, &usage);
                assert_eq!(v.credit, 0);
                assert_eq!(v.shortfall, required(op, &usage));
            }
        }
    }

    #[test]
    fn free_space_and_shortfall_saturate() {
        for op in [Op::Download, Op::Import, Op::Reunpack] {
            let usage = Usage {
                reclaimable: 1,
                ..Usage::default()
            };
            let need = required(op, &usage);
            for (available, shortfall) in [
                (0, need - 1),
                (need - 2, 1),
                (need - 1, 0),
                (need, 0),
                (u64::MAX, 0),
            ] {
                let v = check(op, available, &usage);
                assert_eq!(v.shortfall, shortfall);
                assert_eq!(v.ok(), shortfall == 0);
                assert_eq!(v.available, available);
                assert_eq!(v.reclaimable, 1);
            }
            assert!(check(
                op,
                1,
                &Usage {
                    reclaimable: u64::MAX,
                    ..Usage::default()
                }
            )
            .ok());
        }
    }

    #[test]
    fn json_has_exact_keys_and_no_whitespace() {
        assert_eq!(
            check(Op::Download, 1, &Usage { zip: 5, ..Usage::default() }).json(),
            "{\"op\":\"download\",\"ok\":false,\"required\":6000000000,\"available\":1,\"reclaimable\":0,\"credit\":0,\"shortfall\":5999999999,\"deletable\":[{\"kind\":\"zip\",\"bytes\":5}]}"
        );
        assert_eq!(
            check(Op::Import, 4 * GB, &Usage::default()).json(),
            "{\"op\":\"import\",\"ok\":true,\"required\":4000000000,\"available\":4000000000,\"reclaimable\":0,\"credit\":0,\"shortfall\":0,\"deletable\":[]}"
        );
        for invalid in ["", "Download", "download ", " import", "clean"] {
            assert!(Op::parse(invalid).is_err());
        }
    }

    #[test]
    fn measure_follows_pointer_and_leftovers() {
        let files =
            std::env::temp_dir().join(format!("appos-budget-measure-{}", std::process::id()));
        let layout = Layout::new(&files);
        let images = descriptor::parse(SHIPPED).unwrap();
        let image = descriptor::select(&images, None).unwrap();
        assert_eq!(measure(&layout, image).unwrap(), Usage::default());
        for dir in [
            layout.store("store-1"),
            layout.store("store-2"),
            layout.store("store"),
            layout.guest().join("rw"),
            layout.tmp(),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        for (path, bytes) in [
            (layout.store("store-1").join("blob"), 11),
            (layout.store("store-2").join("blob"), 22),
            (layout.store("store").join("legacy"), 99),
            (layout.guest().join("rw/data"), 33),
            (layout.tmp().join("system.img"), 44),
            (layout.zip(&image.id), 55),
            (layout.part(&image.id), 66),
        ] {
            fs::write(path, vec![0; bytes]).unwrap();
        }
        fs::write(layout.pointer_tmp(), "store-2\n").unwrap();
        let mut expected = Usage {
            zip: 55,
            part: 66,
            store: 0,
            data: 33,
            reclaimable: 11 + 22 + 8 + 44,
        };
        assert_eq!(measure(&layout, image).unwrap(), expected);
        fs::write(layout.pointer(), "store-2\n").unwrap();
        expected.store = 22;
        expected.reclaimable = 11 + 8 + 44;
        assert_eq!(measure(&layout, image).unwrap(), expected);
        fs::write(layout.pointer(), "store-3\n").unwrap();
        expected.store = 0;
        expected.reclaimable = 11 + 22 + 8 + 44;
        assert_eq!(measure(&layout, image).unwrap(), expected);
        fs::write(layout.pointer(), "../store-2\n").unwrap();
        expected.reclaimable = 44;
        assert_eq!(measure(&layout, image).unwrap(), expected);
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn cli_rejects_bad_arguments_and_selects_id() {
        let scratch =
            std::env::temp_dir().join(format!("appos-budget-cli-args-{}", std::process::id()));
        let files = scratch.join("files");
        fs::create_dir_all(&files).unwrap();
        let desc = scratch.join("images.json");
        fs::write(&desc, SHIPPED).unwrap();
        let args = vec![
            "--descriptor".to_string(),
            desc.to_str().unwrap().to_string(),
            "--files".to_string(),
            files.to_str().unwrap().to_string(),
            "--op".to_string(),
            "download".to_string(),
            "--available".to_string(),
            "0".to_string(),
        ];
        assert_eq!(
            cli(&args).unwrap(),
            check(Op::Download, 0, &Usage::default()).json()
        );
        let mut with_id = args.clone();
        let images = descriptor::load(&desc).unwrap();
        with_id.extend(["--id".to_string(), images[0].id.clone()]);
        assert_eq!(cli(&with_id).unwrap(), cli(&args).unwrap());
        *with_id.last_mut().unwrap() = "unknown-id".to_string();
        assert!(cli(&with_id).is_err());
        assert!(cli(&[]).is_err());
        for i in (0..args.len()).step_by(2) {
            let mut missing = args.clone();
            missing.drain(i..i + 2);
            assert!(cli(&missing).is_err());
            let mut duplicate = args.clone();
            duplicate.extend_from_slice(&args[i..i + 2]);
            assert!(cli(&duplicate).is_err());
            let mut no_value = args.clone();
            no_value.remove(i + 1);
            assert!(cli(&no_value).is_err());
        }
        let mut duplicate_id = args.clone();
        duplicate_id.extend(["--id", "one", "--id", "two"].map(str::to_string));
        assert!(cli(&duplicate_id).is_err());
        for extra in [vec!["--unknown", "x"], vec!["extra"], vec!["--id"]] {
            let mut invalid = args.clone();
            invalid.extend(extra.into_iter().map(str::to_string));
            assert!(cli(&invalid).is_err());
        }
        for number in [
            "",
            "-1",
            "+1",
            "1.0",
            "1e9",
            " 1",
            "1 ",
            "18446744073709551616",
        ] {
            let mut invalid = args.clone();
            *invalid.last_mut().unwrap() = number.to_string();
            assert!(cli(&invalid).is_err(), "{number:?}");
        }
        let mut max = args.clone();
        *max.last_mut().unwrap() = u64::MAX.to_string();
        assert_eq!(
            cli(&max).unwrap(),
            check(Op::Download, u64::MAX, &Usage::default()).json()
        );
        let mut invalid_op = args;
        invalid_op[5] = "invalid".to_string();
        assert!(cli(&invalid_op).is_err());
        fs::remove_dir_all(scratch).unwrap();
    }

    #[test]
    fn budget_root_only_measures_its_own_root() {
        let scratch = std::env::temp_dir().join(format!("appos-budget-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        let files = scratch.join("files");
        let desc = scratch.join("images.json");
        fs::create_dir_all(&files).unwrap();
        fs::write(&desc, SHIPPED).unwrap();
        let a = Layout::with_root(&files, "systems/aosp34-arm64-r04").unwrap();
        let b = Layout::with_root(&files, "systems/aosp35-arm64-r02").unwrap();
        for dir in [
            a.store("store-1"),
            a.store("store-2"),
            a.guest().join("rw"),
            b.store("store-1"),
            b.store("store-2"),
            b.guest().join("rw"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(a.pointer(), "store-2\n").unwrap();
        fs::write(a.store("store-1").join("x"), [0u8; 10]).unwrap();
        fs::write(a.store("store-2").join("x"), [0u8; 20]).unwrap();
        fs::write(a.guest().join("rw/d"), [0u8; 30]).unwrap();
        fs::write(b.pointer(), "store-1\n").unwrap();
        fs::write(b.store("store-1").join("x"), [0u8; 700]).unwrap();
        fs::write(b.store("store-2").join("x"), [0u8; 800]).unwrap();
        fs::write(b.guest().join("rw/d"), [0u8; 900]).unwrap();

        let args: Vec<String> = [
            "--descriptor",
            desc.to_str().unwrap(),
            "--id",
            "aosp34-arm64-r04",
            "--files",
            files.to_str().unwrap(),
            "--root",
            "systems/aosp34-arm64-r04",
            "--op",
            "download",
            "--available",
            "0",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let got = cli(&args).unwrap();
        let want = check(
            Op::Download,
            0,
            &Usage {
                store: 20,
                data: 30,
                reclaimable: 10,
                ..Usage::default()
            },
        )
        .json();
        assert_eq!(got, want);
        // Invalid --root is rejected.
        let mut bad_root = args;
        bad_root[7] = "../escape".into();
        assert!(cli(&bad_root).is_err());
        fs::remove_dir_all(scratch).unwrap();
    }

    #[test]
    fn required_for_scales_by_api_version() {
        let images = descriptor::parse(SHIPPED).unwrap();
        let none = Usage::default();
        let kept = Usage { zip: 100, ..Usage::default() };
        let cases: [(&str, u64, u64, u64, u64); 6] = [
            ("aosp30-arm64-r02", 7, 6, 6, 7),
            ("aosp33-arm64-r02", 8, 7, 7, 8),
            ("aosp34-arm64-r04", 6, 4, 4, 5),
            ("aosp35-arm64-r02", 7, 5, 5, 6),
            ("aosp36-arm64-r02", 7, 5, 5, 6),
            ("aosp37-arm64-r06", 7, 5, 5, 6),
        ];
        for (id, dl, imp, kept_re, nozip_re) in cases {
            let img = descriptor::select(&images, Some(id)).unwrap();
            assert_eq!(required_for(Op::Download, &none, img), dl * GB, "{id} dl");
            assert_eq!(required_for(Op::Import, &none, img), imp * GB, "{id} import");
            assert_eq!(required_for(Op::Reunpack, &kept, img), kept_re * GB, "{id} reunpack kept");
            assert_eq!(required_for(Op::Reunpack, &none, img), nozip_re * GB, "{id} reunpack");
        }
        // Specific under-budget checks from real peak occupancy:
        let api30 = descriptor::select(&images, Some("aosp30-arm64-r02")).unwrap();
        assert!(!check_for(Op::Import, 4_200_000_000, &none, api30).ok());
        let api33 = descriptor::select(&images, Some("aosp33-arm64-r02")).unwrap();
        assert!(!check_for(Op::Download, 6 * GB, &none, api33).ok());
        let api36 = descriptor::select(&images, Some("aosp36-arm64-r02")).unwrap();
        assert!(!check_for(Op::Import, 4_100_000_000, &none, api36).ok());
        let api37 = descriptor::select(&images, Some("aosp37-arm64-r06")).unwrap();
        assert!(!check_for(Op::Import, 4_100_000_000, &none, api37).ok());
    }
}
