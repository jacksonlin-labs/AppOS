//! M9-03 (docs/iterations/01-镜像库主界面/01-方案.md D12, §4.3; research/m9/spike-versions.md):
//! per-image layout facts written into every format 3 store as `layout.json`.
//! The service (M9-04) reads this file instead of hardcoding Android 14 constants.
//! Also implements `upgrade-layout`, which upgrades a verified Android 14 format 2 store
//! in place to format 3 by writing the bundled golden `layout.json` and updating only
//! the four index header lines without touching `blobs/`.
use crate::descriptor::DIGESTS;
use crate::store::{json, Header};
use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::path::Path;

pub const LAYOUT_FILE: &str = "layout.json";
pub const FORMAT2_BACKUP_DIR: &str = ".format2-backup";
pub const LAYOUT_FORMAT: u32 = 1;
pub const MAX_BYTES: usize = 256 * 1024;
pub const GOLDEN_AOSP34_ID: &str = "aosp34-arm64-r04";
pub const GOLDEN_AOSP34_JSON: &str = include_str!("../golden/aosp34-layout.json");
const HEADER_CAP: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPart {
    pub name: String,
    pub start: u64,
    pub sectors: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskFacts {
    pub sectors: u64,
    pub gpt: Vec<GptPart>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisksFacts {
    pub system: DiskFacts,
    pub vendor: Option<DiskFacts>,
    pub metadata: Option<DiskFacts>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionFacts {
    pub name: String,
    pub start: u64,
    pub sectors: u64,
    pub fstype: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApexFact {
    pub file: String,
    pub name: String,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraApexFact {
    pub partition: String,
    pub file: String,
    pub name: String,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbmetaFacts {
    pub digest: String,
    pub size: u64,
    pub hash_alg: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamdiskFacts {
    pub format: String,
    pub entries: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutFacts {
    pub format: u32,
    pub build_id: String,
    pub api: u32,
    pub disks: DisksFacts,
    pub partitions: Vec<PartitionFacts>,
    pub mounts: Vec<String>,
    pub apex: Vec<ApexFact>,
    pub extra_apex: Vec<ExtraApexFact>,
    pub vbmeta: Option<VbmetaFacts>,
    pub kernel_release: String,
    pub kernel_banner: String,
    pub kernel_config_release: String,
    pub kernel_cmdline: Option<String>,
    pub ramdisk: RamdiskFacts,
}

impl LayoutFacts {
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"format\": {},\n", self.format));
        s.push_str(&format!("  \"buildId\": {},\n", json(&self.build_id)));
        s.push_str(&format!("  \"api\": {},\n", self.api));
        s.push_str("  \"disks\": {\n");
        push_disk(&mut s, "system", Some(&self.disks.system), true);
        push_disk(&mut s, "vendor", self.disks.vendor.as_ref(), true);
        push_disk(&mut s, "metadata", self.disks.metadata.as_ref(), false);
        s.push_str("  },\n");
        push_array(&mut s, "partitions", &self.partitions, |p| {
            format!(
                "{{\"name\": {}, \"start\": {}, \"sectors\": {}, \"fstype\": {}}}",
                json(&p.name),
                p.start,
                p.sectors,
                json(&p.fstype)
            )
        });
        push_array(&mut s, "mounts", &self.mounts, |m| json(m));
        push_array(&mut s, "apex", &self.apex, |a| {
            format!(
                "{{\"file\": {}, \"name\": {}, \"version\": {}}}",
                json(&a.file),
                json(&a.name),
                a.version
            )
        });
        push_array(&mut s, "extraApex", &self.extra_apex, |a| {
            format!(
                "{{\"partition\": {}, \"file\": {}, \"name\": {}, \"version\": {}}}",
                json(&a.partition),
                json(&a.file),
                json(&a.name),
                a.version
            )
        });
        match &self.vbmeta {
            Some(v) => {
                s.push_str("  \"vbmeta\": {\n");
                s.push_str(&format!("    \"digest\": {},\n", json(&v.digest)));
                s.push_str(&format!("    \"size\": {},\n", v.size));
                s.push_str(&format!("    \"hashAlg\": {}\n", json(&v.hash_alg)));
                s.push_str("  },\n");
            }
            None => s.push_str("  \"vbmeta\": null,\n"),
        }
        s.push_str(&format!(
            "  \"kernelRelease\": {},\n",
            json(&self.kernel_release)
        ));
        s.push_str(&format!(
            "  \"kernelBanner\": {},\n",
            json(&self.kernel_banner)
        ));
        s.push_str(&format!(
            "  \"kernelConfigRelease\": {},\n",
            json(&self.kernel_config_release)
        ));
        match &self.kernel_cmdline {
            Some(c) => s.push_str(&format!("  \"kernelCmdline\": {},\n", json(c))),
            None => s.push_str("  \"kernelCmdline\": null,\n"),
        }
        s.push_str("  \"ramdisk\": {\n");
        s.push_str(&format!("    \"format\": {},\n", json(&self.ramdisk.format)));
        s.push_str(&format!("    \"entries\": {}\n", self.ramdisk.entries));
        s.push_str("  }\n");
        s.push_str("}\n");
        s
    }

    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_BYTES {
            return Err(bad("layout.json: exceeds MAX_BYTES"));
        }
        let mut p = Parser { text, pos: 0 };
        let value = p.value(0)?;
        p.whitespace();
        if p.pos != text.len() {
            return Err(bad("layout.json: trailing content"));
        }
        validate_root(value)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(bad("layout.json: exceeds MAX_BYTES"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| bad("layout.json: non UTF-8"))?;
        Self::parse(text)
    }

    pub fn write(&self, store: &Path) -> Result<()> {
        write_atomic(store, LAYOUT_FILE, self.to_json().as_bytes())
    }
}

fn push_disk(s: &mut String, key: &str, disk: Option<&DiskFacts>, comma: bool) {
    let tail = if comma { "," } else { "" };
    let Some(disk) = disk else {
        s.push_str(&format!("    \"{key}\": null{tail}\n"));
        return;
    };
    s.push_str(&format!("    \"{key}\": {{\n"));
    s.push_str(&format!("      \"sectors\": {},\n", disk.sectors));
    if disk.gpt.is_empty() {
        s.push_str("      \"gpt\": []\n");
    } else {
        s.push_str("      \"gpt\": [\n");
        for (i, part) in disk.gpt.iter().enumerate() {
            let c = if i + 1 < disk.gpt.len() { "," } else { "" };
            s.push_str(&format!(
                "        {{\"name\": {}, \"start\": {}, \"sectors\": {}}}{c}\n",
                json(&part.name),
                part.start,
                part.sectors
            ));
        }
        s.push_str("      ]\n");
    }
    s.push_str(&format!("    }}{tail}\n"));
}

fn push_array<T>(s: &mut String, key: &str, items: &[T], fmt: impl Fn(&T) -> String) {
    if items.is_empty() {
        s.push_str(&format!("  \"{key}\": [],\n"));
        return;
    }
    s.push_str(&format!("  \"{key}\": [\n"));
    for (i, item) in items.iter().enumerate() {
        let c = if i + 1 < items.len() { "," } else { "" };
        s.push_str(&format!("    {}{c}\n", fmt(item)));
    }
    s.push_str("  ],\n");
}

/// Write `bytes` to `dir/name` via a temporary file in `dir`, syncing file and dir.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut f = File::options().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dir.join(name))?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Built-in canonical `layout.json` for verified ids that support `upgrade-layout`.
pub fn golden_for_id(id: &str) -> Option<&'static str> {
    match id {
        GOLDEN_AOSP34_ID => Some(GOLDEN_AOSP34_JSON),
        _ => None,
    }
}

/// Parse `VerifiedBootParams.textproto` for `androidboot.vbmeta.{digest,size,hash_alg}`.
pub fn parse_verified_boot_params(text: &str) -> Result<VbmetaFacts> {
    let (mut digest, mut size, mut hash_alg) = (None, None, None);
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix("param:") else {
            continue;
        };
        let quoted = rest.trim();
        let Some(inner) = quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            return Err(bad("VerifiedBootParams: malformed param"));
        };
        let Some((key, value)) = inner.split_once('=') else {
            continue;
        };
        match key {
            "androidboot.vbmeta.digest" => {
                if !is_lower_hex(value, 64) && !is_lower_hex(value, 128) {
                    return Err(bad("VerifiedBootParams: invalid vbmeta.digest"));
                }
                if digest.replace(value.to_string()).is_some() {
                    return Err(bad("VerifiedBootParams: duplicate vbmeta.digest"));
                }
            }
            "androidboot.vbmeta.size" => {
                let n = value
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| bad("VerifiedBootParams: invalid vbmeta.size"))?;
                if size.replace(n).is_some() {
                    return Err(bad("VerifiedBootParams: duplicate vbmeta.size"));
                }
            }
            "androidboot.vbmeta.hash_alg" => {
                if value.is_empty()
                    || value.len() > 32
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Err(bad("VerifiedBootParams: invalid vbmeta.hash_alg"));
                }
                if hash_alg.replace(value.to_string()).is_some() {
                    return Err(bad("VerifiedBootParams: duplicate vbmeta.hash_alg"));
                }
            }
            _ => {}
        }
    }
    Ok(VbmetaFacts {
        digest: digest.ok_or_else(|| bad("VerifiedBootParams: missing vbmeta.digest"))?,
        size: size.ok_or_else(|| bad("VerifiedBootParams: missing vbmeta.size"))?,
        hash_alg: hash_alg.ok_or_else(|| bad("VerifiedBootParams: missing vbmeta.hash_alg"))?,
    })
}

/// Extract first-stage logical mount order (excluding `system`) from a ramdisk fstab,
/// matching each entry's `fstype` against the actual superblock filesystem of `partitions`.
pub fn parse_fstab_mounts(fstab: &str, partitions: &[PartitionFacts]) -> Vec<String> {
    let actual: BTreeMap<&str, &str> = partitions
        .iter()
        .map(|p| (p.name.as_str(), p.fstype.as_str()))
        .collect();
    let mut seen = BTreeSet::new();
    let mut mounts = Vec::new();
    for raw in fstab.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let (src, fstype, fs_mgr_flags) = (cols[0], cols[2], cols[4]);
        let mut is_logical = false;
        let mut is_first_stage = false;
        for flag in fs_mgr_flags.split(',') {
            if flag == "logical" {
                is_logical = true;
            } else if flag == "first_stage_mount" {
                is_first_stage = true;
            }
        }
        if !is_logical || !is_first_stage || src == "system" {
            continue;
        }
        if actual.get(src) == Some(&fstype) && seen.insert(src.to_string()) {
            mounts.push(src.to_string());
        }
    }
    mounts
}

/// Read a single non-empty property value from a `build.prop` file.
pub fn parse_build_prop_single(text: &str, key: &str) -> Result<String> {
    let mut values = text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            line.split_once('=')
        })
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| v);
    let first = values
        .next()
        .ok_or_else(|| bad(format!("build.prop missing {key}")))?;
    if values.next().is_some() {
        return Err(bad(format!("build.prop duplicate {key}")));
    }
    if first.is_empty() {
        return Err(bad(format!("build.prop empty {key}")));
    }
    Ok(first.to_string())
}

pub fn valid_build_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeOutcome {
    Upgraded,
    Unchanged,
}

/// M9-03 `upgrade-layout --id <id> --store <store-<n> dir>`:
/// Upgrades a verified format 2 store in place to format 3 using two-phase commit:
/// 1. Validates id, real store directory, `blobs/`, and all four index headers.
/// 2. Preserves the original format 2 indexes in `<store>/.format2-backup/` (via hard link
///    with copy fallback, zero mutation of `blobs/`), enabling deterministic rollback via
///    `upgrade-layout --rollback` for developers reversing a migration.
/// 3. Prepare phase: writes `.layout.json.tmp` and all four `.upgrade.<index>.tmp` files
///    with `sync_all()` before replacing any live file; any failure cleans temps and leaves
///    the live format 2 store untouched.
/// 4. Commit phase: renames `layout.json` and the four indexes in place and syncs the
///    directory; if a rename fails mid-commit, automatically restores live indexes from
///    `.format2-backup/` and removes `layout.json`.
/// Idempotent: re-running on an already-upgraded store returns `Unchanged` with zero writes;
/// re-running after an interrupted commit with `.format2-backup/` finishes cleanly.
pub fn upgrade_layout(id: &str, store: &Path) -> Result<UpgradeOutcome> {
    let (golden_text, golden) = validate_upgrade_target(id, store)?;
    let h2 = Header {
        format: 2,
        build: golden.build_id.clone(),
    }
    .line();
    let h3 = Header {
        format: crate::STORE_FORMAT,
        build: golden.build_id.clone(),
    }
    .line();

    let mut is_format2 = [false; 4];
    for (slot, name) in is_format2.iter_mut().zip(DIGESTS) {
        let path = store.join(name);
        let imeta = fs::symlink_metadata(&path)
            .map_err(|_| bad(format!("upgrade-layout: missing {name}")))?;
        if imeta.file_type().is_symlink() || !imeta.is_file() {
            return Err(bad(format!("upgrade-layout: {name} is not a regular file")));
        }
        let line = read_first_line(&path)?;
        if line == h3.as_bytes() {
            *slot = false;
        } else if line == h2.as_bytes() {
            *slot = true;
        } else {
            return Err(bad(format!(
                "upgrade-layout: {name} has unexpected header (expected format 2 or 3 for {})",
                golden.build_id
            )));
        }
    }

    let layout_path = store.join(LAYOUT_FILE);
    let layout_matches = match fs::symlink_metadata(&layout_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err(bad("upgrade-layout: layout.json is not a regular file"));
        }
        Ok(_) => fs::read(&layout_path)? == golden_text.as_bytes(),
        Err(e) => return Err(e),
    };

    let any_f2 = is_format2.iter().any(|&b| b);
    let all_f2 = is_format2.iter().all(|&b| b);

    if !any_f2 && layout_matches {
        cleanup_upgrade_temps(store);
        return Ok(UpgradeOutcome::Unchanged);
    }
    if !any_f2 && !layout_matches {
        write_atomic(store, LAYOUT_FILE, golden_text.as_bytes())?;
        cleanup_upgrade_temps(store);
        return Ok(UpgradeOutcome::Upgraded);
    }

    // Either all four indexes are format 2 (fresh upgrade), or a previous commit was
    // interrupted mid-rename (mixed 2/3 with an intact `.format2-backup/`).
    let backup_dir = store.join(FORMAT2_BACKUP_DIR);
    if all_f2 {
        ensure_format2_backup(store, &backup_dir, &h2)?;
    } else {
        verify_format2_backup(&backup_dir, &h2)?;
    }

    // Phase 1 (Prepare): write every format 3 artifact to temp files and fsync before
    // touching any live file.
    let layout_tmp = store.join(".layout.json.upgrade.tmp");
    let prepare_res = (|| -> Result<()> {
        let _ = fs::remove_file(&layout_tmp);
        {
            let mut f = File::options()
                .write(true)
                .create_new(true)
                .open(&layout_tmp)?;
            f.write_all(golden_text.as_bytes())?;
            f.sync_all()?;
        }
        for name in DIGESTS {
            prepare_upgraded_index(&backup_dir.join(name), &upgrade_tmp(store, name), &h2, &h3)?;
        }
        Ok(())
    })();
    if let Err(err) = prepare_res {
        cleanup_upgrade_temps(store);
        return Err(err);
    }

    // Phase 2 (Commit): rename the prepared set into place. On any error, restore from
    // `.format2-backup/` so the live store stays clean format 2.
    let commit_res = (|| -> Result<()> {
        fs::rename(&layout_tmp, &layout_path)?;
        for name in DIGESTS {
            fs::rename(upgrade_tmp(store, name), store.join(name))?;
        }
        File::open(store)?.sync_all()
    })();
    if let Err(err) = commit_res {
        cleanup_upgrade_temps(store);
        let _ = restore_from_backup(store, &backup_dir, &h2);
        return Err(err);
    }
    Ok(UpgradeOutcome::Upgraded)
}

/// Reverse `upgrade_layout` using `<store>/.format2-backup/` so a developer rolling back
/// to the previous format 2 App can boot without re-unpacking. Never touches `blobs/`.
pub fn rollback_layout(id: &str, store: &Path) -> Result<UpgradeOutcome> {
    let (_, golden) = validate_upgrade_target(id, store)?;
    let h2 = Header {
        format: 2,
        build: golden.build_id.clone(),
    }
    .line();
    let backup_dir = store.join(FORMAT2_BACKUP_DIR);
    let layout_path = store.join(LAYOUT_FILE);

    let all_f2 = DIGESTS.iter().all(|name| {
        let path = store.join(name);
        fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            && read_first_line(&path).is_ok_and(|l| l == h2.as_bytes())
    });
    if all_f2 && fs::symlink_metadata(&layout_path).is_err() {
        cleanup_upgrade_temps(store);
        let _ = fs::remove_dir_all(&backup_dir);
        return Ok(UpgradeOutcome::Unchanged);
    }

    verify_format2_backup(&backup_dir, &h2)?;
    restore_from_backup(store, &backup_dir, &h2)?;
    cleanup_upgrade_temps(store);
    fs::remove_dir_all(&backup_dir)?;
    File::open(store)?.sync_all()?;
    Ok(UpgradeOutcome::Upgraded)
}

fn validate_upgrade_target(id: &str, store: &Path) -> Result<(&'static str, LayoutFacts)> {
    let golden_text = golden_for_id(id)
        .ok_or_else(|| bad(format!("upgrade-layout: unsupported id {id}")))?;
    let golden = LayoutFacts::parse(golden_text)?;
    let meta = fs::symlink_metadata(store)
        .map_err(|_| bad("upgrade-layout: store directory not found"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(bad("upgrade-layout: --store must be a real directory"));
    }
    let blobs_meta = fs::symlink_metadata(store.join("blobs"))
        .map_err(|_| bad("upgrade-layout: not a store (missing blobs/)"))?;
    if blobs_meta.file_type().is_symlink() || !blobs_meta.is_dir() {
        return Err(bad("upgrade-layout: blobs/ is not a directory"));
    }
    Ok((golden_text, golden))
}

fn upgrade_tmp(store: &Path, name: &str) -> std::path::PathBuf {
    store.join(format!(".{name}.upgrade.tmp"))
}

fn cleanup_upgrade_temps(store: &Path) {
    let _ = fs::remove_file(store.join(".layout.json.upgrade.tmp"));
    for name in DIGESTS {
        let _ = fs::remove_file(upgrade_tmp(store, name));
        let _ = fs::remove_file(store.join(format!(".{name}.rollback.tmp")));
    }
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    let _ = fs::remove_file(dst);
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let tmp = dst.with_extension("copy.tmp");
    let _ = fs::remove_file(&tmp);
    let res = (|| -> Result<()> {
        let mut r = File::open(src)?;
        let mut w = File::options().write(true).create_new(true).open(&tmp)?;
        io::copy(&mut r, &mut w)?;
        w.sync_all()?;
        drop(w);
        fs::rename(&tmp, dst)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn ensure_format2_backup(store: &Path, backup_dir: &Path, h2: &str) -> Result<()> {
    if let Ok(m) = fs::symlink_metadata(backup_dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(bad("upgrade-layout: .format2-backup is not a directory"));
        }
    } else {
        fs::create_dir(backup_dir)?;
    }
    for name in DIGESTS {
        let dst = backup_dir.join(name);
        if fs::symlink_metadata(&dst).is_ok() {
            let m = fs::symlink_metadata(&dst)?;
            if m.file_type().is_symlink() || !m.is_file() {
                return Err(bad("upgrade-layout: invalid backup entry"));
            }
            if read_first_line(&dst)? == h2.as_bytes() {
                continue;
            }
        }
        link_or_copy(&store.join(name), &dst)?;
    }
    File::open(backup_dir)?.sync_all()?;
    verify_format2_backup(backup_dir, h2)
}

fn verify_format2_backup(backup_dir: &Path, h2: &str) -> Result<()> {
    let meta = fs::symlink_metadata(backup_dir)
        .map_err(|_| bad("upgrade-layout: missing .format2-backup for recovery/rollback"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(bad("upgrade-layout: .format2-backup is not a directory"));
    }
    for name in DIGESTS {
        let path = backup_dir.join(name);
        let m = fs::symlink_metadata(&path)
            .map_err(|_| bad(format!("upgrade-layout: backup missing {name}")))?;
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(bad(format!("upgrade-layout: backup {name} is not a regular file")));
        }
        if read_first_line(&path)? != h2.as_bytes() {
            return Err(bad(format!(
                "upgrade-layout: backup {name} is not format 2"
            )));
        }
    }
    Ok(())
}

fn restore_from_backup(store: &Path, backup_dir: &Path, h2: &str) -> Result<()> {
    verify_format2_backup(backup_dir, h2)?;
    // Prepare rollback temps first, then rename all four into place.
    for name in DIGESTS {
        let tmp = store.join(format!(".{name}.rollback.tmp"));
        link_or_copy(&backup_dir.join(name), &tmp)?;
    }
    for name in DIGESTS {
        let tmp = store.join(format!(".{name}.rollback.tmp"));
        fs::rename(&tmp, store.join(name))?;
    }
    match fs::remove_file(store.join(LAYOUT_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    File::open(store)?.sync_all()
}

fn read_first_line(path: &Path) -> Result<Vec<u8>> {
    let mut head = Vec::with_capacity(HEADER_CAP + 1);
    File::open(path)?
        .take((HEADER_CAP + 1) as u64)
        .read_to_end(&mut head)?;
    let end = head
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| bad("index header missing newline"))?;
    head.truncate(end);
    Ok(head)
}

fn prepare_upgraded_index(
    src_path: &Path,
    tmp_path: &Path,
    expected_old: &str,
    new_header: &str,
) -> Result<()> {
    let _ = fs::remove_file(tmp_path);
    let result = (|| {
        let mut reader = BufReader::new(File::open(src_path)?);
        let mut first = Vec::new();
        let n = reader
            .by_ref()
            .take((HEADER_CAP + 2) as u64)
            .read_until(b'\n', &mut first)?;
        if n == 0 || first.last() != Some(&b'\n') {
            return Err(bad("upgrade-layout: index header missing newline"));
        }
        if &first[..first.len() - 1] != expected_old.as_bytes() {
            return Err(bad("upgrade-layout: index header changed"));
        }
        let mut out = File::options()
            .write(true)
            .create_new(true)
            .open(tmp_path)?;
        out.write_all(new_header.as_bytes())?;
        out.write_all(b"\n")?;
        io::copy(&mut reader, &mut out)?;
        out.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp_path);
    }
    result
}

// Strict JSON parser for layout.json (unsigned ints, strings, arrays, objects, null).
#[derive(Debug, PartialEq, Eq)]
enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    String(String),
    Number(u64),
    Null,
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }
    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json> {
        self.whitespace();
        match self.peek() {
            Some(b'{' | b'[') if depth >= 8 => Err(bad("layout.json: JSON depth exceeds 8")),
            Some(b'{') => {
                self.pos += 1;
                let mut fields = BTreeMap::new();
                self.whitespace();
                if !self.eat(b'}') {
                    loop {
                        self.whitespace();
                        let key = self.string()?;
                        self.whitespace();
                        if !self.eat(b':') {
                            return Err(bad("layout.json: expected colon"));
                        }
                        let val = self.value(depth + 1)?;
                        if fields.insert(key.clone(), val).is_some() {
                            return Err(bad(format!("layout.json: duplicate key {key}")));
                        }
                        self.whitespace();
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(bad("layout.json: expected comma"));
                        }
                    }
                }
                Ok(Json::Object(fields))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut values = Vec::new();
                self.whitespace();
                if !self.eat(b']') {
                    loop {
                        values.push(self.value(depth + 1)?);
                        self.whitespace();
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(bad("layout.json: expected array comma"));
                        }
                    }
                }
                Ok(Json::Array(values))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'0'..=b'9') => {
                let zero = self.peek() == Some(b'0');
                let mut number = 0u64;
                let mut digits = 0;
                while let Some(byte @ b'0'..=b'9') = self.peek() {
                    if zero && digits != 0 {
                        return Err(bad("layout.json: leading zero"));
                    }
                    number = number
                        .checked_mul(10)
                        .and_then(|n| n.checked_add((byte - b'0') as u64))
                        .ok_or_else(|| bad("layout.json: integer overflow"))?;
                    self.pos += 1;
                    digits += 1;
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    return Err(bad("layout.json: expected unsigned integer"));
                }
                Ok(Json::Number(number))
            }
            Some(b'n') => {
                if self.text.get(self.pos..).is_some_and(|s| s.starts_with("null")) {
                    self.pos += 4;
                    Ok(Json::Null)
                } else {
                    Err(bad("layout.json: invalid literal"))
                }
            }
            _ => Err(bad("layout.json: expected JSON value")),
        }
    }
    fn hex_quad(&mut self) -> Result<u32> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(b @ b'0'..=b'9') => b - b'0',
                Some(b @ b'a'..=b'f') => b - b'a' + 10,
                Some(b @ b'A'..=b'F') => b - b'A' + 10,
                _ => return Err(bad("layout.json: invalid unicode escape")),
            };
            self.pos += 1;
            code = code * 16 + digit as u32;
        }
        Ok(code)
    }
    fn string(&mut self) -> Result<String> {
        if !self.eat(b'"') {
            return Err(bad("layout.json: expected string"));
        }
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(bad("layout.json: unclosed string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(0..=0x1f) => return Err(bad("layout.json: control character in string")),
                Some(b'\\') => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| bad("layout.json: unclosed escape"))?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.hex_quad()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                if !self.eat(b'\\') || !self.eat(b'u') {
                                    return Err(bad("layout.json: missing low surrogate"));
                                }
                                let low = self.hex_quad()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(bad("layout.json: invalid low surrogate"));
                                }
                                code = 0x10000 + (code - 0xd800) * 0x400 + low - 0xdc00;
                            }
                            char::from_u32(code)
                                .ok_or_else(|| bad("layout.json: isolated surrogate"))?
                        }
                        _ => return Err(bad("layout.json: invalid escape")),
                    };
                    out.push(ch);
                }
                Some(_) => {
                    let ch = self
                        .text
                        .get(self.pos..)
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| bad("layout.json: invalid UTF-8"))?;
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }
}

fn err(name: &str) -> io::Error {
    bad(format!("layout.json: {name}"))
}
fn check_keys(obj: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<()> {
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(err(k));
    }
    Ok(())
}
fn take_obj(obj: &mut BTreeMap<String, Json>, name: &str) -> Result<BTreeMap<String, Json>> {
    match obj.remove(name) {
        Some(Json::Object(m)) => Ok(m),
        _ => Err(err(name)),
    }
}
fn take_arr(obj: &mut BTreeMap<String, Json>, name: &str) -> Result<Vec<Json>> {
    match obj.remove(name) {
        Some(Json::Array(a)) => Ok(a),
        _ => Err(err(name)),
    }
}
fn take_str(obj: &mut BTreeMap<String, Json>, name: &str) -> Result<String> {
    match obj.remove(name) {
        Some(Json::String(s)) => Ok(s),
        _ => Err(err(name)),
    }
}
fn take_num(obj: &mut BTreeMap<String, Json>, name: &str) -> Result<u64> {
    match obj.remove(name) {
        Some(Json::Number(n)) => Ok(n),
        _ => Err(err(name)),
    }
}
fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_part_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_disk(val: Json) -> Result<DiskFacts> {
    let Json::Object(mut o) = val else {
        return Err(err("disk must be object"));
    };
    check_keys(&o, &["sectors", "gpt"])?;
    let sectors = take_num(&mut o, "sectors")?;
    if sectors == 0 {
        return Err(err("disk.sectors"));
    }
    let mut gpt = Vec::new();
    let mut names = BTreeSet::new();
    for item in take_arr(&mut o, "gpt")? {
        let Json::Object(mut p) = item else {
            return Err(err("disk.gpt entry"));
        };
        check_keys(&p, &["name", "start", "sectors"])?;
        let name = take_str(&mut p, "name")?;
        let start = take_num(&mut p, "start")?;
        let psectors = take_num(&mut p, "sectors")?;
        if name.is_empty() || name.len() > 64 || psectors == 0 || !names.insert(name.clone()) {
            return Err(err("disk.gpt entry"));
        }
        if start.checked_add(psectors).filter(|&end| end <= sectors).is_none() {
            return Err(err("disk.gpt bounds"));
        }
        gpt.push(GptPart {
            name,
            start,
            sectors: psectors,
        });
    }
    Ok(DiskFacts { sectors, gpt })
}

fn validate_opt_disk(obj: &mut BTreeMap<String, Json>, name: &str) -> Result<Option<DiskFacts>> {
    match obj.remove(name) {
        Some(Json::Null) => Ok(None),
        Some(v) => validate_disk(v).map(Some),
        None => Err(err(name)),
    }
}

fn validate_root(val: Json) -> Result<LayoutFacts> {
    let Json::Object(mut o) = val else {
        return Err(err("root must be object"));
    };
    check_keys(
        &o,
        &[
            "format",
            "buildId",
            "api",
            "disks",
            "partitions",
            "mounts",
            "apex",
            "extraApex",
            "vbmeta",
            "kernelRelease",
            "kernelBanner",
            "kernelConfigRelease",
            "kernelCmdline",
            "ramdisk",
        ],
    )?;
    let format = take_num(&mut o, "format")?;
    if format != LAYOUT_FORMAT as u64 {
        return Err(bad(format!("layout.json: unsupported format {format}")));
    }
    let build_id = take_str(&mut o, "buildId")?;
    if !valid_build_id(&build_id) {
        return Err(err("buildId"));
    }
    let api = take_num(&mut o, "api")?;
    if !(1..=1000).contains(&api) {
        return Err(err("api"));
    }
    let mut disks_obj = take_obj(&mut o, "disks")?;
    check_keys(&disks_obj, &["system", "vendor", "metadata"])?;
    let system_disk = match disks_obj.remove("system") {
        Some(v) => validate_disk(v)?,
        None => return Err(err("disks.system")),
    };
    let vendor_disk = validate_opt_disk(&mut disks_obj, "vendor")?;
    let metadata_disk = validate_opt_disk(&mut disks_obj, "metadata")?;

    let mut partitions = Vec::new();
    let mut part_names = BTreeSet::new();
    for item in take_arr(&mut o, "partitions")? {
        let Json::Object(mut p) = item else {
            return Err(err("partitions entry"));
        };
        check_keys(&p, &["name", "start", "sectors", "fstype"])?;
        let name = take_str(&mut p, "name")?;
        let start = take_num(&mut p, "start")?;
        let sectors = take_num(&mut p, "sectors")?;
        let fstype = take_str(&mut p, "fstype")?;
        if !valid_part_name(&name)
            || sectors == 0
            || !matches!(fstype.as_str(), "ext4" | "erofs")
            || !part_names.insert(name.clone())
        {
            return Err(err("partitions entry"));
        }
        partitions.push(PartitionFacts {
            name,
            start,
            sectors,
            fstype,
        });
    }
    if partitions.is_empty() || !part_names.contains("system") {
        return Err(err("partitions must include system"));
    }

    let mut mounts = Vec::new();
    let mut mount_names = BTreeSet::new();
    for item in take_arr(&mut o, "mounts")? {
        let Json::String(name) = item else {
            return Err(err("mounts entry"));
        };
        if name == "system" || !part_names.contains(&name) || !mount_names.insert(name.clone()) {
            return Err(err("mounts entry"));
        }
        mounts.push(name);
    }

    let mut apex = Vec::new();
    let mut apex_names = BTreeSet::new();
    for item in take_arr(&mut o, "apex")? {
        let Json::Object(mut a) = item else {
            return Err(err("apex entry"));
        };
        check_keys(&a, &["file", "name", "version"])?;
        let file = take_str(&mut a, "file")?;
        let name = take_str(&mut a, "name")?;
        let version = take_num(&mut a, "version")?;
        if !file.starts_with("/system/apex/")
            || name.is_empty()
            || version == 0
            || !apex_names.insert(name.clone())
        {
            return Err(err("apex entry"));
        }
        apex.push(ApexFact { file, name, version });
    }

    let mut extra_apex = Vec::new();
    let mut extra_files = BTreeSet::new();
    for item in take_arr(&mut o, "extraApex")? {
        let Json::Object(mut a) = item else {
            return Err(err("extraApex entry"));
        };
        check_keys(&a, &["partition", "file", "name", "version"])?;
        let partition = take_str(&mut a, "partition")?;
        let file = take_str(&mut a, "file")?;
        let name = take_str(&mut a, "name")?;
        let version = take_num(&mut a, "version")?;
        if !valid_part_name(&partition)
            || !file.starts_with('/')
            || name.is_empty()
            || version == 0
            || !extra_files.insert(file.clone())
        {
            return Err(err("extraApex entry"));
        }
        extra_apex.push(ExtraApexFact {
            partition,
            file,
            name,
            version,
        });
    }

    let vbmeta = match o.remove("vbmeta") {
        Some(Json::Null) => None,
        Some(Json::Object(mut v)) => {
            check_keys(&v, &["digest", "size", "hashAlg"])?;
            let digest = take_str(&mut v, "digest")?;
            let size = take_num(&mut v, "size")?;
            let hash_alg = take_str(&mut v, "hashAlg")?;
            if (!is_lower_hex(&digest, 64) && !is_lower_hex(&digest, 128))
                || size == 0
                || hash_alg.is_empty()
                || hash_alg.len() > 32
                || !hash_alg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(err("vbmeta"));
            }
            Some(VbmetaFacts {
                digest,
                size,
                hash_alg,
            })
        }
        _ => return Err(err("vbmeta")),
    };

    let kernel_release = take_str(&mut o, "kernelRelease")?;
    if !(1..=64).contains(&kernel_release.len())
        || !kernel_release.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(err("kernelRelease"));
    }
    let kernel_banner = take_str(&mut o, "kernelBanner")?;
    if !(1..=512).contains(&kernel_banner.len())
        || !kernel_banner.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(err("kernelBanner"));
    }
    let kernel_config_release = take_str(&mut o, "kernelConfigRelease")?;
    if !(1..=64).contains(&kernel_config_release.len())
        || !kernel_config_release.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(err("kernelConfigRelease"));
    }
    let kernel_cmdline = match o.remove("kernelCmdline") {
        Some(Json::Null) => None,
        Some(Json::String(s)) => {
            if s.len() > 4096 || !s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(err("kernelCmdline"));
            }
            Some(s)
        }
        _ => return Err(err("kernelCmdline")),
    };

    let mut ramdisk_obj = take_obj(&mut o, "ramdisk")?;
    check_keys(&ramdisk_obj, &["format", "entries"])?;
    let ramdisk_format = take_str(&mut ramdisk_obj, "format")?;
    let ramdisk_entries = take_num(&mut ramdisk_obj, "entries")?;
    if !matches!(ramdisk_format.as_str(), "lz4-legacy" | "gzip") || ramdisk_entries == 0 {
        return Err(err("ramdisk"));
    }

    Ok(LayoutFacts {
        format: format as u32,
        build_id,
        api: api as u32,
        disks: DisksFacts {
            system: system_disk,
            vendor: vendor_disk,
            metadata: metadata_disk,
        },
        partitions,
        mounts,
        apex,
        extra_apex,
        vbmeta,
        kernel_release,
        kernel_banner,
        kernel_config_release,
        kernel_cmdline,
        ramdisk: RamdiskFacts {
            format: ramdisk_format,
            entries: ramdisk_entries,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_aosp34_round_trip_and_matches_service_constants() {
        let facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        // Exact byte-for-byte round-trip with golden/aosp34-layout.json.
        assert_eq!(facts.to_json(), GOLDEN_AOSP34_JSON);
        // Equivalence against Android 14 constants in firststage.rs, bootconfig.rs, sysctl.rs.
        assert_eq!(facts.format, 1);
        assert_eq!(facts.build_id, "UE1A.230829.036.A1");
        assert_eq!(facts.api, 34);
        assert_eq!(facts.disks.system.sectors, 3168256);
        assert_eq!(
            facts.disks.system.gpt,
            vec![
                GptPart { name: "vbmeta".into(), start: 2048, sectors: 2048 },
                GptPart { name: "super".into(), start: 4096, sectors: 3162112 },
            ]
        );
        let vendor = facts.disks.vendor.as_ref().unwrap();
        assert_eq!(vendor.sectors, 188416);
        assert_eq!(
            vendor.gpt,
            vec![GptPart { name: "vendor".into(), start: 2048, sectors: 184320 }]
        );
        let metadata = facts.disks.metadata.as_ref().unwrap();
        assert_eq!(metadata.sectors, 36864);
        assert_eq!(
            metadata.gpt,
            vec![GptPart { name: "metadata".into(), start: 2048, sectors: 32768 }]
        );
        let expected_parts: [(&str, u64, u64, &str); 5] = [
            ("system", 2048, 1667712, "ext4"),
            ("system_dlkm", 1671168, 8536, "erofs"),
            ("system_ext", 1681408, 292056, "ext4"),
            ("product", 1974272, 597592, "ext4"),
            ("vendor", 2572288, 182696, "ext4"),
        ];
        assert_eq!(facts.partitions.len(), expected_parts.len());
        for (got, (name, start, sectors, fstype)) in facts.partitions.iter().zip(expected_parts) {
            assert_eq!(
                (got.name.as_str(), got.start, got.sectors, got.fstype.as_str()),
                (name, start, sectors, fstype)
            );
        }
        assert_eq!(facts.mounts, vec!["vendor", "product", "system_dlkm", "system_ext"]);
        assert_eq!(facts.apex.len(), 32);
        assert!(facts.extra_apex.is_empty());
        let vb = facts.vbmeta.as_ref().unwrap();
        assert_eq!(vb.digest, "253e1a8d74ff31dd7324224f982d55a240cf2b89826fb32d7a43e607345f98e3");
        assert_eq!(vb.size, 6656);
        assert_eq!(vb.hash_alg, "sha256");
        assert_eq!(facts.kernel_release, "6.1.23-android14-4-00257-g7e35917775b8-ab9964412");
        assert_eq!(facts.kernel_config_release, "6.1.23");
        assert_eq!(facts.kernel_cmdline, None);
        assert_eq!(facts.ramdisk, RamdiskFacts { format: "lz4-legacy".into(), entries: 33 });
    }

    #[test]
    fn layout_facts_rejects_bad_format_and_unknown_keys() {
        assert!(LayoutFacts::parse(&GOLDEN_AOSP34_JSON.replace("\"format\": 1", "\"format\": 2")).is_err());
        assert!(LayoutFacts::parse(&GOLDEN_AOSP34_JSON.replace("\"api\": 34,", "\"api\": 34, \"extra\": 1,")).is_err());
        assert!(LayoutFacts::parse(&format!("{GOLDEN_AOSP34_JSON}trailing")).is_err());
    }

    #[test]
    fn parse_verified_boot_params_and_fstab_mounts() {
        let textproto = "\
# comment
major_version: 2
param: \"androidboot.vbmeta.size=6656\"
param: \"androidboot.vbmeta.hash_alg=sha256\"
param: \"androidboot.vbmeta.digest=253e1a8d74ff31dd7324224f982d55a240cf2b89826fb32d7a43e607345f98e3\"
";
        let vb = parse_verified_boot_params(textproto).unwrap();
        assert_eq!(vb.size, 6656);
        assert_eq!(vb.hash_alg, "sha256");
        assert_eq!(vb.digest, "253e1a8d74ff31dd7324224f982d55a240cf2b89826fb32d7a43e607345f98e3");
        assert!(parse_verified_boot_params("major_version: 2\n").is_err());

        // API 35-style dual erofs+ext4 fstab entries: picks only matching actual fstype once.
        let parts = vec![
            PartitionFacts { name: "system".into(), start: 2048, sectors: 100, fstype: "ext4".into() },
            PartitionFacts { name: "system_dlkm".into(), start: 2148, sectors: 10, fstype: "erofs".into() },
            PartitionFacts { name: "system_ext".into(), start: 2158, sectors: 20, fstype: "ext4".into() },
            PartitionFacts { name: "product".into(), start: 2178, sectors: 30, fstype: "ext4".into() },
            PartitionFacts { name: "vendor".into(), start: 2208, sectors: 40, fstype: "ext4".into() },
        ];
        let fstab = "\
system /system erofs ro wait,logical,first_stage_mount
system /system ext4 ro wait,logical,first_stage_mount
vendor /vendor erofs ro wait,logical,first_stage_mount
vendor /vendor ext4 ro wait,logical,first_stage_mount
product /product erofs ro wait,logical,first_stage_mount
product /product ext4 ro wait,logical,first_stage_mount
system_dlkm /system_dlkm erofs ro wait,logical,first_stage_mount
system_dlkm /system_dlkm ext4 ro wait,logical,first_stage_mount
system_ext /system_ext erofs ro wait,logical,first_stage_mount
system_ext /system_ext ext4 ro wait,logical,first_stage_mount
/dev/block/vdc /data ext4 wait,latemount
";
        assert_eq!(
            parse_fstab_mounts(fstab, &parts),
            vec!["vendor", "product", "system_dlkm", "system_ext"]
        );
    }

    #[test]
    fn upgrade_layout_in_place_idempotent_and_crash_resumable() {
        let dir = std::env::temp_dir().join(format!("appos-upgrade-layout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("blobs/ab")).unwrap();
        let blob_path = dir.join("blobs/ab/deadbeef");
        fs::write(&blob_path, b"untouched-blob").unwrap();
        let h2 = "{\"format\":2,\"build\":\"UE1A.230829.036.A1\"}";
        let h3 = "{\"format\":3,\"build\":\"UE1A.230829.036.A1\"}";
        for name in DIGESTS {
            fs::write(dir.join(name), format!("{h2}\n{{\"row\":\"{name}\"}}\n")).unwrap();
        }
        // Unsupported id does nothing.
        assert!(upgrade_layout("aosp35-arm64-r02", &dir).is_err());
        assert!(!dir.join(LAYOUT_FILE).exists());
        // First upgrade succeeds.
        assert_eq!(
            upgrade_layout(GOLDEN_AOSP34_ID, &dir).unwrap(),
            UpgradeOutcome::Upgraded
        );
        assert_eq!(fs::read_to_string(dir.join(LAYOUT_FILE)).unwrap(), GOLDEN_AOSP34_JSON);
        for name in DIGESTS {
            assert_eq!(
                fs::read_to_string(dir.join(name)).unwrap(),
                format!("{h3}\n{{\"row\":\"{name}\"}}\n")
            );
        }
        assert_eq!(fs::read(&blob_path).unwrap(), b"untouched-blob");
        // Backup preserves format 2 indexes intact for developer rollback.
        for name in DIGESTS {
            assert_eq!(
                fs::read_to_string(dir.join(FORMAT2_BACKUP_DIR).join(name)).unwrap(),
                format!("{h2}\n{{\"row\":\"{name}\"}}\n")
            );
        }
        // Second call is a no-op (idempotent).
        assert_eq!(
            upgrade_layout(GOLDEN_AOSP34_ID, &dir).unwrap(),
            UpgradeOutcome::Unchanged
        );
        // Simulate crash mid-commit (backup intact, layout.json + 2 indexes upgraded, 2 still format 2).
        fs::write(dir.join(DIGESTS[2]), format!("{h2}\n{{\"row\":\"ramdisk.jsonl\"}}\n")).unwrap();
        fs::write(dir.join(DIGESTS[3]), format!("{h2}\n{{\"row\":\"kernel.jsonl\"}}\n")).unwrap();
        assert_eq!(
            upgrade_layout(GOLDEN_AOSP34_ID, &dir).unwrap(),
            UpgradeOutcome::Upgraded
        );
        for name in DIGESTS {
            assert_eq!(
                fs::read_to_string(dir.join(name)).unwrap(),
                format!("{h3}\n{{\"row\":\"{name}\"}}\n")
            );
        }
        // Developer rollback restores all four format 2 indexes and removes layout.json & backup.
        assert_eq!(
            rollback_layout(GOLDEN_AOSP34_ID, &dir).unwrap(),
            UpgradeOutcome::Upgraded
        );
        assert!(!dir.join(LAYOUT_FILE).exists());
        assert!(!dir.join(FORMAT2_BACKUP_DIR).exists());
        for name in DIGESTS {
            assert_eq!(
                fs::read_to_string(dir.join(name)).unwrap(),
                format!("{h2}\n{{\"row\":\"{name}\"}}\n")
            );
        }
        assert_eq!(fs::read(&blob_path).unwrap(), b"untouched-blob");
        // Second rollback is idempotent.
        assert_eq!(
            rollback_layout(GOLDEN_AOSP34_ID, &dir).unwrap(),
            UpgradeOutcome::Unchanged
        );
        // Mixed 2/3 without a backup is rejected rather than silently patched.
        fs::write(dir.join(DIGESTS[0]), format!("{h3}\n{{\"row\":\"index.jsonl\"}}\n")).unwrap();
        assert!(upgrade_layout(GOLDEN_AOSP34_ID, &dir).is_err());
        // Wrong build id is rejected without changes.
        fs::write(dir.join(DIGESTS[0]), "{\"format\":2,\"build\":\"OTHER\"}\n").unwrap();
        assert!(upgrade_layout(GOLDEN_AOSP34_ID, &dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
