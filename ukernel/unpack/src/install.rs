//! M5-09 (docs/12 §7.4): an image zip becomes the store in use, or nothing changes.
//!
//! `install`: (1) the descriptor's members from the zip into `image/tmp/`;
//! (2) `extract` of those into a new `guest/store-<n>/`; (3) its indexes' digests against
//! the descriptor (inside `extract`); then every file of the new store is synced, the
//! pointer is written to `store.current.tmp`, synced and renamed over `store.current`
//! (the switch), and what no pointer names any more is removed: the old store, `tmp/`.
//! Before (1), the leftovers of an earlier run go the same way. Every step runs under
//! `files/`'s lock (`lock`), and a run that is killed or fails at any point leaves the old store
//! in use (or none, as before): the next run starts from the beginning.
//!
//! The zip comes from outside (a download or the user's file): it is parsed by `zip.rs`
//! and its members by the image decoders, all bounded; nothing in it names a host path.
//! An imported zip is the user's file behind the picker's grant; reopening it by path
//! is refused, so M5-11 (CR M5-11-1) uses the already-open inherited file instead.
//!
//! Progress goes to stdout, one line each, for the App: `progress <stage> <done> <total>`
//! with stage `members` (bytes), `extract` (steps), `sync` (files), then
//! `done <store-n>`. Errors are the caller's (stderr, exit 1).
use crate::descriptor::{self, Image, Status};
use crate::facts::{
    self, DiskFacts, DisksFacts, GptPart, LayoutFacts, PartitionFacts, RamdiskFacts,
};
use crate::ikconfig::{self, KernelInfo};
use crate::layout::{self, Layout};
use crate::sha1::Sha1;
use crate::store::{hex, Entry, Store};
use crate::zip::Zip;
use crate::*;
use crate::{apex, erofs::Erofs, ext4::Ext4, gpt, lp, ramdisk};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::fs::TryLockError;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// The members together may not claim more than this (API 33's system.img alone is 4.3 GB):
/// a zip that says otherwise is not the image, and would only fill the disk.
pub const MEMBERS_CAP: u64 = 6 * 1024 * 1024 * 1024;
/// Optional zip members extracted alongside the 4 required members when present.
pub const OPTIONAL_MEMBERS: [&str; 4] = [
    "VerifiedBootParams.textproto",
    "vendor.img",
    "encryptionkey.img",
    "kernel_cmdline.txt",
];
/// A `members` line at most this often (bytes).
const MEMBERS_STEP: u64 = 16 * 1024 * 1024;
/// `extract` steps for a 5-partition image: 5 partitions + APEX + ramdisk + kernel + layout/digest.
pub const EXTRACT_STEPS: u64 = 9;
/// The largest `kernel-ranchu` read (the r04 one is 12.8 MB, gzip of a 31.5 MB Image).
pub const KERNEL_FILE_CAP: u64 = 64 * 1024 * 1024;
/// Where the guest finds the kernel's IKCONFIG; its row in `kernel.jsonl`.
pub const CONFIG_PATH: &str = "/proc/config.gz";
const SMALL_TEXT_CAP: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractSummary {
    pub entries: usize,
    pub apex: usize,
}

/// The lock every change under `guest/` and `image/tmp/` holds; released when dropped
/// (or when the process ends, however it ends).
///
/// On Linux and Android it is an abstract unix socket bound under a name made from the
/// `files/` directory's absolute path: binding is exclusive and the kernel unbinds it
/// with the process. (`File::try_lock` is not implemented by std for Android.) Elsewhere
/// (the development Mac's unpack-check) it is `guest/store.lock`'s flock.
pub struct Lock {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    _socket: std::os::unix::net::UnixListener,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    _file: File,
}

fn busy() -> io::Error {
    io::Error::new(
        ErrorKind::WouldBlock,
        "busy: another unpack holds the lock of this files/",
    )
}

/// The abstract name of `files/`'s lock: a prefix and 32 hex digits of its path's sha256.
pub fn lock_name(files: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let path = fs::canonicalize(files)?;
    let digest = Sha256::digest(path.as_os_str().as_encoded_bytes());
    Ok(format!(
        "com.jacksonlin.labs.appos.unpack.{}",
        &crate::store::hex(&digest)[..32]
    ))
}

/// Takes `files/`'s lock without waiting: another holder is an error ("busy").
/// Serializes all operations on the same `files/` (including different `--root`s that share
/// `files/image/tmp`) on both Linux/Android (abstract unix socket) and macOS (flock).
pub fn lock(layout: &Layout) -> Result<Lock> {
    layout.check_no_symlinks()?;
    fs::create_dir_all(layout.guest())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};
        let addr = SocketAddr::from_abstract_name(lock_name(&layout.files)?.as_bytes())?;
        match UnixListener::bind_addr(&addr) {
            Ok(socket) => Ok(Lock { _socket: socket }),
            Err(error) if error.kind() == ErrorKind::AddrInUse => Err(busy()),
            Err(error) => Err(error),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        fs::create_dir_all(layout.image())?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(layout.global_lock())?;
        match file.try_lock() {
            Ok(()) => Ok(Lock { _file: file }),
            Err(TryLockError::WouldBlock) => Err(busy()),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }
}

/// What `clean` did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub removed: Vec<PathBuf>,
    /// The store in use after it, if any.
    pub current: Option<String>,
}

/// Removes the leftovers (`Layout::leftovers`), and a pointer that names no directory.
/// The caller holds the lock. An invalid pointer is an error after `tmp/` is gone: the
/// stores are kept, since which one is in use cannot be told.
pub fn clean_locked(layout: &Layout) -> Result<Cleaned> {
    let mut done = Cleaned::default();
    for path in layout.leftovers()? {
        remove(&path)?;
        done.removed.push(path);
    }
    done.current = layout.current()?;
    if let Some(name) = &done.current {
        if !fs::symlink_metadata(layout.store(name)).is_ok_and(|m| m.is_dir()) {
            fs::remove_file(layout.pointer())?;
            sync_dir(&layout.guest())?;
            done.removed.push(layout.pointer());
            done.current = None;
        }
    }
    Ok(done)
}

/// `clean_locked` under the lock.
pub fn clean(layout: &Layout) -> Result<Cleaned> {
    let _lock = lock(layout)?;
    clean_locked(layout)
}

fn remove(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    // remove_dir_all does not follow symlinks; a link itself is just unlinked.
    if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()
}

/// The name the store after `current` and every `store-<n>` present gets.
fn next_name(layout: &Layout, current: Option<&str>) -> Result<String> {
    let mut n = current.and_then(layout::store_number).unwrap_or(0);
    for (k, _) in layout.stores()? {
        n = n.max(k);
    }
    let next = n
        .checked_add(1)
        .filter(|&v| v <= 999_999_999)
        .ok_or_else(|| bad("store numbers exhausted"))?;
    Ok(layout::store_name(next))
}

/// Counts bytes into a `members` line every MEMBERS_STEP.
struct Counting<'a> {
    w: &'a mut dyn Write,
    done: u64,
    total: u64,
    last: u64,
    progress: &'a mut dyn FnMut(&str, u64, u64),
}
impl Write for Counting<'_> {
    fn write(&mut self, b: &[u8]) -> Result<usize> {
        let n = self.w.write(b)?;
        self.done += n as u64;
        if self.done - self.last >= MEMBERS_STEP {
            self.last = self.done;
            (self.progress)("members", self.done, self.total);
        }
        Ok(n)
    }
    fn flush(&mut self) -> Result<()> {
        self.w.flush()
    }
}

/// Step (1): required and present optional members of `zip` into `tmp` under their last
/// path component, each synced.
pub fn members(
    image: &Image,
    zip: &mut dyn ReadSeek,
    tmp: &Path,
    progress: &mut dyn FnMut(&str, u64, u64),
) -> Result<()> {
    let mut archive = Zip::open(zip)?;
    let mut wanted: Vec<String> = Vec::with_capacity(image.members.len() + OPTIONAL_MEMBERS.len());
    let mut total = 0u64;
    for name in &image.members {
        let m = archive
            .members
            .get(name)
            .ok_or_else(|| unsupported(format!("zip missing required member {name}")))?;
        total = total
            .checked_add(m.size)
            .ok_or_else(|| bad("member sizes overflow"))?;
        wanted.push(name.clone());
    }
    for opt in OPTIONAL_MEMBERS {
        let name = format!("{}/{opt}", image.abi);
        if let Some(m) = archive.members.get(&name) {
            total = total
                .checked_add(m.size)
                .ok_or_else(|| bad("member sizes overflow"))?;
            wanted.push(name);
        }
    }
    if total > MEMBERS_CAP {
        return Err(bad("zip members exceed MEMBERS_CAP"));
    }
    fs::create_dir_all(tmp)?;
    let mut done = 0u64;
    progress("members", 0, total);
    for name in &wanted {
        let base = name.rsplit('/').next().ok_or_else(|| bad("member name"))?;
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .open(tmp.join(base))?;
        let mut counting = Counting {
            w: &mut out,
            done,
            total,
            last: done,
            progress,
        };
        archive.extract(name, &mut counting)?;
        done = counting.done;
        out.sync_all()?;
    }
    progress("members", done, total);
    sync_dir(tmp)
}

fn read_small_text(path: &Path, cap: u64) -> Result<String> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(bad(format!("{} exceeds size cap", path.display())));
    }
    String::from_utf8(buf).map_err(|_| bad(format!("{} is not UTF-8", path.display())))
}

fn disk_facts(path: &Path) -> Result<DiskFacts> {
    let mut file = File::open(path)?;
    let size = length(&mut file)?;
    if size == 0 || size % 512 != 0 {
        return Err(bad("disk image size is not a positive multiple of 512"));
    }
    let gpt = gpt::partitions_ordered(&mut file)?
        .into_iter()
        .map(|(name, start, sectors)| GptPart {
            name,
            start,
            sectors,
        })
        .collect();
    Ok(DiskFacts {
        sectors: size / 512,
        gpt,
    })
}

fn detect_fstype(r: &mut dyn ReadSeek) -> Result<Option<&'static str>> {
    if length(r)? < 1024 + 58 {
        return Ok(None);
    }
    let sb = read_at(r, 1024, 58)?;
    if u16le(&sb, 56)? == 0xef53 {
        Ok(Some("ext4"))
    } else if u32le(&sb, 0)? == 0xe0f5e1e2 {
        Ok(Some("erofs"))
    } else {
        Ok(None)
    }
}

/// Step (2) and (3): the store of `image` from its member files in `dir` into `out`, which
/// must not exist. `dump` keeps the logical partitions (unpack-check's oracle input).
pub fn extract(
    image: &Image,
    dir: &Path,
    out: &Path,
    dump: Option<&Path>,
    progress: &mut dyn FnMut(&str, u64, u64),
) -> Result<usize> {
    Ok(extract_with_summary(image, dir, out, dump, progress)?.entries)
}

pub fn extract_with_summary(
    image: &Image,
    dir: &Path,
    out: &Path,
    dump: Option<&Path>,
    progress: &mut dyn FnMut(&str, u64, u64),
) -> Result<ExtractSummary> {
    if image.status == Status::Verified && image.indexes.is_none() {
        return Err(bad("descriptor: indexes required for verified extract"));
    }
    let prop = read_small_text(&dir.join("build.prop"), SMALL_TEXT_CAP)?;
    let build_id = facts::parse_build_prop_single(&prop, "ro.build.id")?;
    if !facts::valid_build_id(&build_id) {
        return Err(bad("invalid ro.build.id"));
    }
    if let Some(expected) = image.build_id.as_deref() {
        if build_id != expected {
            return Err(bad("unexpected ro.build.id"));
        }
    }
    let api_text = facts::parse_build_prop_single(&prop, "ro.build.version.sdk")?;
    let api = api_text
        .parse::<u32>()
        .ok()
        .filter(|&v| (1..=1000).contains(&v))
        .ok_or_else(|| bad("invalid ro.build.version.sdk"))?;
    if api != image.api {
        return Err(bad(format!(
            "ro.build.version.sdk {api} does not match descriptor api {}",
            image.api
        )));
    }
    let header = crate::store::Header {
        format: image.store_format,
        build: build_id.clone(),
    };

    let mut ramdisk_image = File::open(dir.join("ramdisk.img"))?;
    let mut disk = File::open(dir.join("system.img"))?;
    let system_size = length(&mut disk)?;
    if system_size == 0 || system_size % 512 != 0 {
        return Err(bad("system.img size is not a positive multiple of 512"));
    }
    let system_gpt_ordered = match gpt::partitions_ordered(&mut disk) {
        Ok(parts) => parts,
        Err(err) => {
            if detect_fstype(&mut disk)?.is_some() {
                return Err(unsupported("system.img has no GPT (raw filesystem image)"));
            }
            return Err(err);
        }
    };
    let system_disk = DiskFacts {
        sectors: system_size / 512,
        gpt: system_gpt_ordered
            .iter()
            .map(|(name, start, sectors)| GptPart {
                name: name.clone(),
                start: *start,
                sectors: *sectors,
            })
            .collect(),
    };
    let &(_, super_start, super_sectors) = system_gpt_ordered
        .iter()
        .find(|(name, _, _)| name == "super")
        .ok_or_else(|| unsupported("GPT missing super partition"))?;
    let mut super_image = View::new(&mut disk, vec![(super_start * 512, super_sectors * 512)])?;
    let lp_parts = lp::partitions_ordered(&mut super_image)?;
    if !lp_parts.iter().any(|(name, _)| name == "system") {
        return Err(unsupported("LP missing system partition"));
    }

    let mut partition_facts = Vec::with_capacity(lp_parts.len());
    let mut part_ranges: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    for (name, ranges) in &lp_parts {
        if ranges.len() != 1 || ranges[0].0 % 512 != 0 || ranges[0].1 % 512 != 0 {
            return Err(unsupported(format!(
                "LP partition {name} requires a single sector-aligned linear extent"
            )));
        }
        let mut view = View::new(&mut super_image, ranges.clone())?;
        let fstype = detect_fstype(&mut view)?.ok_or_else(|| {
            unsupported(format!("LP partition {name}: unsupported filesystem"))
        })?;
        partition_facts.push(PartitionFacts {
            name: name.clone(),
            start: ranges[0].0 / 512,
            sectors: ranges[0].1 / 512,
            fstype: fstype.to_string(),
        });
        part_ranges.insert(name.clone(), ranges.clone());
    }

    let total_steps = partition_facts.len() as u64 + 4;
    let mut store = Store::new(out, header)?;
    let mut step = 0u64;
    progress("extract", step, total_steps);

    // Extract `system` first so mountpoint directories exist before other partitions overlay them.
    let mut extract_order: Vec<&PartitionFacts> = Vec::with_capacity(partition_facts.len());
    if let Some(sys) = partition_facts.iter().find(|p| p.name == "system") {
        extract_order.push(sys);
    }
    for p in &partition_facts {
        if p.name != "system" {
            extract_order.push(p);
        }
    }

    for part_fact in extract_order {
        let name = part_fact.name.as_str();
        let mut part = View::new(&mut super_image, part_ranges[name].clone())?;
        if let Some(d) = dump {
            fs::create_dir_all(d)?;
            io::copy(&mut part, &mut File::create(d.join(format!("{name}.img")))?)?;
            part.seek(SeekFrom::Start(0))?;
        }
        let root = if name == "system" {
            "/".to_string()
        } else {
            format!("/{name}")
        };
        match part_fact.fstype.as_str() {
            "erofs" => Erofs::open(&mut part)?.extract(&mut store, &root, name)?,
            "ext4" => Ext4::open(&mut part)?.extract(&mut store, &root, name)?,
            other => {
                return Err(unsupported(format!(
                    "LP partition {name}: unsupported filesystem {other}"
                )));
            }
        }
        eprintln!("partition {name} ({})", part_fact.fstype);
        step += 1;
        progress("extract", step, total_steps);
    }

    let prop_entry = store
        .entries
        .get("/system/build.prop")
        .ok_or_else(|| bad("image missing /system/build.prop"))?;
    let actual = fs::read_to_string(
        store.blob_path(prop_entry.h.as_ref().ok_or_else(|| bad("build.prop type"))?),
    )?;
    if facts::parse_build_prop_single(&actual, "ro.build.id")? != build_id {
        return Err(bad("system build id mismatch"));
    }

    let apex_facts = apex::extract_facts(&mut store)?;
    if apex_facts.is_empty() {
        return Err(unsupported("image has no /system/apex entries"));
    }
    let extra_apex = apex::scan_extra(&store)?;
    store.finish()?;
    step += 1;
    progress("extract", step, total_steps);

    let ramdisk_info = ramdisk::extract_info(&mut ramdisk_image, &mut store)?;
    eprintln!(
        "ramdisk {} entries ({})",
        ramdisk_info.entries,
        ramdisk_info.format.as_str()
    );
    let mounts = match ramdisk_info.fstab.as_deref() {
        Some(fstab) => facts::parse_fstab_mounts(fstab, &partition_facts),
        None => Vec::new(),
    };
    step += 1;
    progress("extract", step, total_steps);

    let (config, kinfo) = kernel_with_info(&dir.join("kernel-ranchu"), &mut store)?;
    eprintln!("kernel config {} bytes ({})", config.s, kinfo.release);
    step += 1;
    progress("extract", step, total_steps);

    let vendor_disk = if dir.join("vendor.img").is_file() {
        Some(disk_facts(&dir.join("vendor.img"))?)
    } else {
        None
    };
    let metadata_disk = if dir.join("encryptionkey.img").is_file() {
        Some(disk_facts(&dir.join("encryptionkey.img"))?)
    } else {
        None
    };
    let vbmeta = if dir.join("VerifiedBootParams.textproto").is_file() {
        let text = read_small_text(&dir.join("VerifiedBootParams.textproto"), SMALL_TEXT_CAP)?;
        Some(facts::parse_verified_boot_params(&text)?)
    } else {
        None
    };
    let kernel_cmdline = if dir.join("kernel_cmdline.txt").is_file() {
        let text = read_small_text(&dir.join("kernel_cmdline.txt"), 4096)?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    } else {
        None
    };

    let layout_facts = LayoutFacts {
        format: facts::LAYOUT_FORMAT,
        build_id,
        api,
        disks: DisksFacts {
            system: system_disk,
            vendor: vendor_disk,
            metadata: metadata_disk,
        },
        partitions: partition_facts,
        mounts,
        apex: apex_facts.clone(),
        extra_apex,
        vbmeta,
        kernel_release: kinfo.release,
        kernel_banner: kinfo.banner,
        kernel_config_release: kinfo.config_release,
        kernel_cmdline,
        ramdisk: RamdiskFacts {
            format: ramdisk_info.format.as_str().to_string(),
            entries: ramdisk_info.entries as u64,
        },
    };
    // Self-check round-trip validation before writing layout.json.
    LayoutFacts::parse(&layout_facts.to_json())?;
    layout_facts.write(out)?;

    if image.status == Status::Verified || image.indexes.is_some() {
        descriptor::verify_indexes(image, out)?;
    }
    step += 1;
    progress("extract", step, total_steps);
    Ok(ExtractSummary {
        entries: store.entries.len(),
        apex: apex_facts.len(),
    })
}

/// M6-01 (store format 2) / M9-03 (store format 3): the IKCONFIG `kernel` (the image's
/// `kernel-ranchu`) carries, as a blob, and `kernel.jsonl` naming it `CONFIG_PATH`;
/// the row written.
pub fn kernel(kernel: &Path, store: &mut Store) -> Result<Entry> {
    Ok(kernel_with_info(kernel, store)?.0)
}

pub fn kernel_with_info(kernel: &Path, store: &mut Store) -> Result<(Entry, KernelInfo)> {
    let file = File::open(kernel)?;
    if file.metadata()?.len() > KERNEL_FILE_CAP {
        return Err(bad("kernel-ranchu exceeds KERNEL_FILE_CAP"));
    }
    let mut data = Vec::new();
    file.take(KERNEL_FILE_CAP + 1).read_to_end(&mut data)?;
    if data.len() as u64 > KERNEL_FILE_CAP {
        return Err(bad("kernel-ranchu exceeds KERNEL_FILE_CAP"));
    }
    let info = ikconfig::inspect_kernel(&data)?;
    let h = store.blob(|w| w.write_all(&info.config_gz))?;
    let mut row = Entry::new(
        CONFIG_PATH.into(),
        0o100444,
        0,
        0,
        info.config_gz.len() as u64,
        "kernel",
    )?;
    row.h = Some(h);
    let rows = BTreeMap::from([(row.p.clone(), row.clone())]);
    store.write_index(Path::new(descriptor::KERNEL_INDEX), &rows)?;
    Ok((row, info))
}

/// Every regular file and directory under `root` to disk, so that a pointer renamed after
/// this never names a store a power cut has half lost.
pub fn sync_tree(root: &Path, progress: &mut dyn FnMut(&str, u64, u64)) -> Result<u64> {
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    let mut i = 0;
    while i < dirs.len() {
        for entry in fs::read_dir(&dirs[i])? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
        i += 1;
    }
    let total = files.len() as u64;
    progress("sync", 0, total);
    for (k, f) in files.iter().enumerate() {
        File::open(f)?.sync_all()?;
        if (k + 1) % 256 == 0 {
            progress("sync", k as u64 + 1, total);
        }
    }
    for d in dirs.iter().rev() {
        sync_dir(d)?;
    }
    progress("sync", total, total);
    Ok(total)
}

/// The switch: `name` becomes the store in use with one rename.
pub fn switch(layout: &Layout, name: &str) -> Result<()> {
    if layout::store_number(name).is_none() {
        return Err(bad("switch: not store-<n>"));
    }
    let tmp = layout.pointer_tmp();
    let _ = fs::remove_file(&tmp);
    let mut f = File::options().write(true).create_new(true).open(&tmp)?;
    f.write_all(format!("{name}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, layout.pointer())?;
    sync_dir(&layout.guest())
}

/// Verify zip size + sha1 (and optional sha256) for non-verified descriptors (D3).
fn verify_zip_hashes(image: &Image, zip: &mut File) -> Result<()> {
    use sha2::{Digest, Sha256};
    let len = zip.metadata()?.len();
    if len != image.size {
        return Err(bad(format!(
            "zip size mismatch: got {len}, expected {}",
            image.size
        )));
    }
    zip.seek(SeekFrom::Start(0))?;
    let mut sha1 = Sha1::new();
    let mut sha256 = image.sha256.as_ref().map(|_| Sha256::new());
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = match zip.read(&mut buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => r?,
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        sha1.update(&buf[..n]);
        if let Some(h) = sha256.as_mut() {
            h.update(&buf[..n]);
        }
    }
    if total != image.size {
        return Err(bad(format!(
            "zip size mismatch: read {total}, expected {}",
            image.size
        )));
    }
    let got_sha1 = hex(&sha1.finalize());
    if got_sha1 != image.sha1 {
        return Err(bad(format!(
            "zip sha1 mismatch: got {got_sha1}, expected {}",
            image.sha1
        )));
    }
    if let (Some(expected), Some(h)) = (image.sha256.as_deref(), sha256) {
        let got_sha256 = hex(&h.finalize());
        if got_sha256 != expected {
            return Err(bad(format!(
                "zip sha256 mismatch: got {got_sha256}, expected {expected}"
            )));
        }
    }
    zip.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// The whole of §7.4 for `zip` under `layout`; the new store's name.
pub fn install(
    layout: &Layout,
    image: &Image,
    zip: &Path,
    progress: &mut dyn FnMut(&str, u64, u64),
) -> Result<String> {
    install_file(layout, image, File::open(zip)?, progress)
}

/// Installs an already-open zip, without reopening its path. Seeks share the caller's
/// file offset. Reject non-regular files before taking the lock or changing `files/`.
pub fn install_file(
    layout: &Layout,
    image: &Image,
    mut zip: File,
    progress: &mut dyn FnMut(&str, u64, u64),
) -> Result<String> {
    if !zip.metadata()?.is_file() {
        return Err(bad(format!(
            "zip fd {} is not a regular file",
            zip.as_raw_fd()
        )));
    }
    let _lock = lock(layout)?;
    if image.status != Status::Verified {
        verify_zip_hashes(image, &mut zip)?;
    }
    // A store that is not the current one, or an old tmp/, is a run that did not finish.
    for path in layout.leftovers()? {
        remove(&path)?;
    }
    let current = layout.current().ok().flatten();
    let name = next_name(layout, current.as_deref())?;
    let out = layout.store(&name);
    let tmp = layout.tmp();
    let result = (|| {
        members(image, &mut zip, &tmp, progress)?;
        drop(zip);
        extract(image, &tmp, &out, None, progress)?;
        sync_tree(&out, progress)?;
        switch(layout, &name)
    })();
    if let Err(error) = result {
        // Best effort: what is left is a leftover either way, and the next clean takes it.
        let _ = remove(&out);
        let _ = remove(&tmp);
        return Err(error);
    }
    // After the switch, the old store and tmp/ are leftovers. An invalid old pointer is
    // gone now, so every other store is one too.
    for path in layout.leftovers()? {
        remove(&path)?;
    }
    sync_dir(&layout.guest())?;
    Ok(name)
}

#[cfg(test)]
#[path = "install_test_fixture.rs"]
mod test_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("appos-install-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("guest")).unwrap();
        p
    }

    #[test]
    fn install_kernel_config_row() {
        let files = scratch("kernel");
        let header = crate::store::Header { format: STORE_FORMAT, build: "B.1".into() };
        let mut store = Store::new(&files.join("store"), header.clone()).unwrap();
        let (kernel_file, config) = test_fixture::kernel();
        let path = files.join("kernel-ranchu");
        fs::write(&path, &kernel_file).unwrap();
        let row = kernel(&path, &mut store).unwrap();
        assert_eq!((row.p.as_str(), row.t, row.m, row.s), (CONFIG_PATH, 'f', 0o444, config.len() as u64));
        assert_eq!(fs::read(store.blob_path(row.h.as_ref().unwrap())).unwrap(), config);
        let index = fs::read_to_string(files.join("store").join(descriptor::KERNEL_INDEX)).unwrap();
        assert_eq!(index, format!("{}\n{}\n", header.line(), row.json()));
        // Not the image's kernel: nothing is written, and the store says why not.
        fs::write(&path, b"MZ not an arm64 Image").unwrap();
        let mut other = Store::new(&files.join("other"), header).unwrap();
        assert!(kernel(&path, &mut other).is_err());
        assert!(!files.join("other").join(descriptor::KERNEL_INDEX).exists());
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn install_lock_is_exclusive() {
        let files = scratch("lock");
        let l = Layout::new(&files);
        let other = Layout::with_root(&files, "systems/other").unwrap();
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.tmp().join("system.img"), b"in-use").unwrap();
        let held = lock(&l).unwrap();
        let error = lock(&l).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(clean(&l).is_err());
        // A different --root under the same files/ is also serialized so shared image/tmp stays safe.
        assert_eq!(lock(&other).err().unwrap().kind(), ErrorKind::WouldBlock);
        assert_eq!(clean(&other).err().unwrap().kind(), ErrorKind::WouldBlock);
        assert!(l.tmp().join("system.img").is_file());
        drop(held);
        assert!(lock(&l).is_ok());
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn install_switch_and_clean() {
        let files = scratch("switch");
        let l = Layout::new(&files);
        for d in ["store-1", "store-2", "store-4"] {
            fs::create_dir_all(l.store(d).join("blobs")).unwrap();
        }
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.tmp().join("system.img"), b"x").unwrap();
        assert_eq!(next_name(&l, None).unwrap(), "store-5");
        switch(&l, "store-2").unwrap();
        assert_eq!(fs::read_to_string(l.pointer()).unwrap(), "store-2\n");
        assert!(!l.pointer_tmp().exists());
        assert!(switch(&l, "../x").is_err());
        let done = clean(&l).unwrap();
        assert_eq!(done.current.as_deref(), Some("store-2"));
        assert!(l.store("store-2").is_dir());
        assert!(!l.store("store-1").exists() && !l.store("store-4").exists() && !l.tmp().exists());
        // A pointer to nothing is no store: it goes too.
        fs::remove_dir_all(l.store("store-2")).unwrap();
        let done = clean(&l).unwrap();
        assert_eq!(done.current, None);
        assert!(!l.pointer().exists());
        // An invalid pointer keeps every store, and says so.
        fs::create_dir_all(l.store("store-7")).unwrap();
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.pointer(), "garbage").unwrap();
        assert!(clean(&l).is_err());
        assert!(l.store("store-7").is_dir() && !l.tmp().exists());
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn install_failure_keeps_the_old_store() {
        let files = scratch("fail");
        let l = Layout::new(&files);
        fs::create_dir_all(l.store("store-3").join("blobs")).unwrap();
        fs::write(l.store("store-3").join("index.jsonl"), b"old").unwrap();
        switch(&l, "store-3").unwrap();
        // A leftover from a killed run, and a zip that is not one.
        fs::create_dir_all(l.store("store-9")).unwrap();
        let zip = files.join("bogus.zip");
        fs::write(&zip, vec![0u8; 4096]).unwrap();
        let images =
            descriptor::parse(include_str!("../../../loader/app/res/raw/images.json")).unwrap();
        let mut lines = Vec::new();
        let mut progress = |s: &str, d: u64, t: u64| lines.push(format!("{s} {d} {t}"));
        assert!(install(&l, &images[0], &zip, &mut progress).is_err());
        assert_eq!(l.current().unwrap().as_deref(), Some("store-3"));
        assert_eq!(
            fs::read(l.store("store-3").join("index.jsonl")).unwrap(),
            b"old"
        );
        let names: Vec<_> = l.stores().unwrap().into_iter().map(|(_, n)| n).collect();
        assert_eq!(names, ["store-3"]);
        assert!(!l.tmp().exists());
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn install_from_zip_fd_switches() {
        let files = scratch("zip-fd-switch");
        let l = Layout::new(&files);
        // The same current store, other stores and tmp/ as install_switch_and_clean.
        for d in ["store-1", "store-2", "store-4"] {
            fs::create_dir_all(l.store(d).join("blobs")).unwrap();
        }
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.tmp().join("system.img"), b"x").unwrap();
        switch(&l, "store-2").unwrap();
        let (image, archive) = test_fixture::image();
        let path = files.join("import.zip");
        fs::write(&path, archive).unwrap();
        let mut zip = File::open(&path).unwrap();
        zip.seek(SeekFrom::End(0)).unwrap();
        // The open file remains usable even though there is no path to reopen.
        fs::remove_file(path).unwrap();
        let mut lines = Vec::new();
        let name = install_file(&l, &image, zip, &mut |s, d, t| {
            lines.push((s.to_owned(), d, t))
        })
        .unwrap();
        facts::LayoutFacts::load(&l.store(&name).join(facts::LAYOUT_FILE)).unwrap();
        assert_eq!(name, "store-3");
        assert_eq!(l.current().unwrap().as_deref(), Some("store-3"));
        assert_eq!(l.stores().unwrap(), [(3, "store-3".to_owned())]);
        assert!(!l.tmp().exists() && !l.pointer_tmp().exists());
        descriptor::verify_indexes(&image, &l.store(&name)).unwrap();
        assert!(lines
            .iter()
            .any(|(s, d, t)| s == "members" && d == t && *t > 0));
        assert!(lines
            .iter()
            .any(|(s, d, t)| s == "extract" && *d == EXTRACT_STEPS && d == t));
        assert!(lines
            .iter()
            .any(|(s, d, t)| s == "sync" && d == t && *t > 0));
        fs::remove_dir_all(files).unwrap();
    }

    /// Snapshot every directory and file, including leftovers a lock holder would clean.
    fn zip_fd_tree(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                entries.push((path.clone(), None));
                entries.extend(zip_fd_tree(&path));
            } else {
                entries.push((path.clone(), Some(fs::read(path).unwrap())));
            }
        }
        entries.sort();
        entries
    }

    fn zip_fd_rejected_without_changes(zip: File, label: &str) {
        let files = scratch(label);
        let l = Layout::new(&files);
        for d in ["store-2", "store-4"] {
            fs::create_dir_all(l.store(d)).unwrap();
            fs::write(l.store(d).join("index.jsonl"), b"keep").unwrap();
        }
        fs::create_dir_all(l.tmp()).unwrap();
        fs::write(l.tmp().join("system.img"), b"leftover").unwrap();
        fs::write(l.pointer(), b"store-2\n").unwrap();
        let before = zip_fd_tree(&files);
        let images =
            descriptor::parse(include_str!("../../../loader/app/res/raw/images.json")).unwrap();
        let fd = zip.as_raw_fd();
        let error = install_file(&l, &images[0], zip, &mut |_, _, _| {
            panic!("unexpected progress")
        })
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("zip fd {fd} is not a regular file")
        );
        assert_eq!(zip_fd_tree(&files), before);
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn zip_fd_rejects_pipe() {
        let (pipe, _writer) = std::io::pipe().unwrap();
        let pipe: std::os::fd::OwnedFd = pipe.into();
        zip_fd_rejected_without_changes(File::from(pipe), "zip-fd-pipe");
    }

    #[test]
    fn zip_fd_rejects_directory() {
        let dir = scratch("zip-fd-directory-input");
        zip_fd_rejected_without_changes(File::open(&dir).unwrap(), "zip-fd-directory");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn install_untested_multi_root_isolation_and_layout() {
        let files = scratch("untested-root");
        let a = Layout::with_root(&files, "systems/aosp30-arm64-r02").unwrap();
        let b = Layout::with_root(&files, "systems/other").unwrap();
        fs::create_dir_all(b.store("store-1")).unwrap();
        fs::create_dir_all(b.store("store-2")).unwrap();
        fs::write(b.pointer(), "store-1\n").unwrap();
        fs::write(b.store("store-2").join("keep"), b"other-root-leftover").unwrap();
        fs::create_dir_all(a.store("store-1")).unwrap();
        fs::create_dir_all(a.store("store-9")).unwrap();
        fs::write(a.pointer(), "store-1\n").unwrap();

        let (mut image, archive) = test_fixture::untested_image();
        let zip_path = files.join("api30.zip");
        fs::write(&zip_path, &archive).unwrap();

        // Wrong sha1 is rejected without touching either root.
        let mut wrong = image.clone();
        wrong.sha1 = "0".repeat(40);
        let err = install(&a, &wrong, &zip_path, &mut |_, _, _| {}).unwrap_err();
        assert!(err.to_string().contains("sha1"), "{err}");
        assert!(a.store("store-1").is_dir());
        assert!(b.store("store-2").is_dir());

        // Valid untested zip installs under systems/aosp30-arm64-r02 and writes layout.json.
        let name = install(&a, &image, &zip_path, &mut |_, _, _| {}).unwrap();
        assert_eq!(name, "store-2");
        assert!(!a.store("store-1").exists());
        // Sibling root (including its own leftover store-2) is completely untouched.
        assert_eq!(b.current().unwrap().as_deref(), Some("store-1"));
        assert_eq!(fs::read(b.store("store-2").join("keep")).unwrap(), b"other-root-leftover");

        let store = a.store(&name);
        let idx = fs::read_to_string(store.join("index.jsonl")).unwrap();
        assert_eq!(
            idx.lines().next().unwrap(),
            "{\"format\":3,\"build\":\"RSR1.TEST.001\"}"
        );
        let lf = facts::LayoutFacts::load(&store.join(facts::LAYOUT_FILE)).unwrap();
        assert_eq!(lf.build_id, "RSR1.TEST.001");
        assert_eq!(lf.api, 30);
        assert_eq!(lf.partitions.len(), 4);
        assert_eq!(lf.mounts, vec!["vendor", "product", "system_ext"]);
        assert_eq!(lf.apex.len(), 2);
        assert_eq!(lf.extra_apex.len(), 1);
        assert_eq!(lf.extra_apex[0].partition, "vendor");
        assert_eq!(lf.extra_apex[0].name, "test.vendor.hw");
        assert_eq!(lf.ramdisk.format, "gzip");
        assert_eq!(lf.kernel_cmdline.as_deref(), Some("8250.nr_uarts=1"));
        assert_eq!(lf.vbmeta.as_ref().unwrap().size, 6784);

        // Wrong size is also rejected before modifying anything.
        image.size += 1;
        assert!(install(&a, &image, &zip_path, &mut |_, _, _| {}).is_err());
        assert_eq!(a.current().unwrap().as_deref(), Some("store-2"));
        fs::remove_dir_all(files).unwrap();
    }

    #[test]
    fn extract_raw_ext4_system_img_is_unsupported() {
        let dir = scratch("raw-ext4");
        let (image, _) = test_fixture::untested_image();
        fs::write(
            dir.join("build.prop"),
            "ro.build.id=RSR1.TEST.001\nro.build.version.sdk=30\n",
        )
        .unwrap();
        fs::write(dir.join("ramdisk.img"), b"\x1f\x8b\x08\x00").unwrap();
        fs::write(dir.join("system.img"), test_fixture::raw_ext4_system()).unwrap();
        let err = extract(&image, &dir, &dir.join("out"), None, &mut |_, _, _| {}).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert!(!dir.join("out").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
