use appos_unpack::{budget, descriptor, facts, install, layout::Layout, *};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{ErrorKind, Write},
    os::fd::{FromRawFd, RawFd},
    path::PathBuf,
};

const USAGE: &str = "usage: appos-unpack extract --descriptor <images.json> [--id <id>] --image <dir> --out <dir> [--dump-partitions <dir>]
       appos-unpack install --descriptor <images.json> [--id <id>] --files <dir> [--root <rel>] (--zip <file> | --zip-fd <n>)
       appos-unpack clean --files <dir> [--id <id>] [--root <rel>]
       appos-unpack budget --descriptor <images.json> [--id <id>] --files <dir> [--root <rel>] --op <download|import|reunpack> --available <bytes>
       appos-unpack upgrade-layout --id <id> --store <store-dir> [--rollback]";

/// `--name value` pairs, each of `allowed` at most once.
fn options(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let value = it.next().ok_or_else(|| bad("missing option value"))?;
        if !allowed.contains(&arg.as_str()) {
            return Err(bad("unknown option"));
        }
        if out.insert(arg.clone(), PathBuf::from(value)).is_some() {
            return Err(bad("duplicate option"));
        }
    }
    Ok(out)
}

fn need(o: &BTreeMap<String, PathBuf>, name: &str) -> Result<PathBuf> {
    o.get(name)
        .cloned()
        .ok_or_else(|| bad(format!("{name} required")))
}

fn layout_from(o: &BTreeMap<String, PathBuf>) -> Result<Layout> {
    let files = need(o, "--files")?;
    match o.get("--root") {
        Some(p) => {
            let s = p.to_str().ok_or_else(|| bad("--root is not UTF-8"))?;
            Layout::with_root(&files, s)
        }
        None => Ok(Layout::new(&files)),
    }
}

/// The descriptor entry the options name, read whole before anything is written (§7.1).
fn image(o: &BTreeMap<String, PathBuf>) -> Result<descriptor::Image> {
    let images = descriptor::load(&need(o, "--descriptor")?)?;
    let id = match o.get("--id") {
        Some(p) => Some(p.to_str().ok_or_else(|| bad("--id is not UTF-8"))?),
        None => None,
    };
    Ok(descriptor::select(&images, id)?.clone())
}

fn run() -> Result<()> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let rest = all.get(1..).unwrap_or(&[]);
    match all.first().map(String::as_str) {
        Some("extract") => {
            let o = options(
                rest,
                &[
                    "--image",
                    "--out",
                    "--dump-partitions",
                    "--descriptor",
                    "--id",
                ],
            )?;
            need(&o, "--descriptor")?;
            let (dir, out) = (need(&o, "--image")?, need(&o, "--out")?);
            let image = image(&o)?;
            let mut quiet = |_: &str, _: u64, _: u64| {};
            let summary = install::extract_with_summary(
                &image,
                &dir,
                &out,
                o.get("--dump-partitions").map(PathBuf::as_path),
                &mut quiet,
            )?;
            println!("extracted {} entries, {} APEX", summary.entries, summary.apex);
            Ok(())
        }
        Some("install") => {
            let o = options(
                rest,
                &["--descriptor", "--id", "--files", "--root", "--zip", "--zip-fd"],
            )?;
            match (o.get("--zip"), o.get("--zip-fd")) {
                (Some(_), Some(_)) => return Err(bad("give one of --zip and --zip-fd")),
                (None, None) => return Err(bad("--zip or --zip-fd required")),
                _ => {}
            }
            let layout = layout_from(&o)?;
            let image = image(&o)?;
            let stdout = std::io::stdout();
            let mut progress = |stage: &str, done: u64, total: u64| {
                let mut out = stdout.lock();
                let _ = writeln!(out, "progress {stage} {done} {total}");
                let _ = out.flush();
            };
            let name = if let Some(value) = o.get("--zip-fd") {
                let fd = value
                    .to_str()
                    .and_then(|s| s.parse::<RawFd>().ok())
                    .filter(|&n| n >= 0)
                    .ok_or_else(|| bad("--zip-fd must be a non-negative file descriptor number"))?;
                // SAFETY: the caller passes an open fd it gave this process, and
                // transfers ownership to us. Never reopen the picker's grant by path.
                let zip = unsafe { File::from_raw_fd(fd) };
                install::install_file(&layout, &image, zip, &mut progress)?
            } else {
                install::install(&layout, &image, &need(&o, "--zip")?, &mut progress)?
            };
            println!("done {name}");
            Ok(())
        }
        Some("clean") => {
            let o = options(rest, &["--files", "--id", "--root"])?;
            if let Some(id_path) = o.get("--id") {
                let id = id_path.to_str().ok_or_else(|| bad("--id is not UTF-8"))?;
                if !descriptor::valid_id(id) {
                    return Err(bad("invalid --id"));
                }
            }
            let done = install::clean(&layout_from(&o)?)?;
            for path in &done.removed {
                println!("removed {}", path.display());
            }
            println!("current {}", done.current.as_deref().unwrap_or("none"));
            Ok(())
        }
        Some("budget") => {
            println!("{}", budget::cli(rest)?);
            Ok(())
        }
        Some("upgrade-layout") => {
            let mut rollback = false;
            let mut filtered = Vec::with_capacity(rest.len());
            for arg in rest {
                if arg == "--rollback" {
                    if rollback {
                        return Err(bad("duplicate option"));
                    }
                    rollback = true;
                } else {
                    filtered.push(arg.clone());
                }
            }
            let o = options(&filtered, &["--id", "--store"])?;
            let id_path = need(&o, "--id")?;
            let id = id_path.to_str().ok_or_else(|| bad("--id is not UTF-8"))?;
            let store = need(&o, "--store")?;
            if rollback {
                match facts::rollback_layout(id, &store)? {
                    facts::UpgradeOutcome::Upgraded => println!("rolled-back"),
                    facts::UpgradeOutcome::Unchanged => println!("unchanged"),
                }
            } else {
                match facts::upgrade_layout(id, &store)? {
                    facts::UpgradeOutcome::Upgraded => println!("upgraded"),
                    facts::UpgradeOutcome::Unchanged => println!("unchanged"),
                }
            }
            Ok(())
        }
        _ => Err(bad(USAGE)),
    }
}

fn main() {
    if let Err(e) = run() {
        if e.kind() == ErrorKind::Unsupported {
            eprintln!("{UNSUPPORTED_MARKER}{e}");
            std::process::exit(EXIT_UNSUPPORTED);
        }
        eprintln!("appos-unpack: {e}");
        std::process::exit(1);
    }
}
