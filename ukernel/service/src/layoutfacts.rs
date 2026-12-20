//! M9-04 (docs/iterations/01-镜像库主界面/01-方案.md D12, §4.3):
//! pure derivation of runtime layout tables (virtio disks, dm-linear logical
//! partitions, mount rows, `/proc/bootconfig`, `/proc/sys/kernel/osrelease`)
//! from a store's `layout.json` (`appos_unpack::facts::LayoutFacts`).
//!
//! Nothing here hardcodes Android 14 partition offsets, vbmeta digests, or
//! kernel release strings. Equivalence tests verify that feeding Android 14's
//! `layout.json` produces byte-for-byte identical output to the pre-M9-04
//! snapshots in `ukernel/service/golden/`.

use appos_unpack::facts::{DiskFacts, LayoutFacts};
use std::collections::BTreeSet;

/// Fixed virtio cache/misc disk (`vdb`, 66 MiB), independent of guest image.
const VDB_SECTORS: u64 = 135168;
const VIRTIO_MAJOR: u32 = 253;
const VDA_BASE: u32 = 0;
const VDB_MINOR: u32 = 16;
const VDD_BASE: u32 = 48;
const VDE_BASE: u32 = 64;

/// A virtio disk or partition first_stage's ueventd left a node for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    /// `/dev/block/<name>`.
    pub name: String,
    pub dev: (u32, u32),
    /// 512-byte sectors.
    pub sectors: u64,
}

/// One dynamic partition of `super`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logical {
    pub name: String,
    /// First sector in `super`.
    pub start: u64,
    pub sectors: u64,
    pub mount_point: String,
    pub fstype: &'static str,
    /// The options `/proc/mounts` shows after the flags (without `seclabel`).
    pub opts: &'static str,
}

/// Complete first-stage block/dm/mount layout derived from `layout.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstStageLayout {
    pub super_dev: (u32, u32),
    pub metadata_dev: Option<(u32, u32)>,
    pub disks: Vec<Disk>,
    pub links: Vec<(String, String)>,
    pub logical: Vec<Logical>,
    /// Indices into `logical` mounted by first_stage_mount (excluding `/`).
    pub mount_order: Vec<usize>,
}

/// Strict partition / GPT name check for untrusted `layout.json` input.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn fstype_spec(fstype: &str) -> Option<(&'static str, &'static str)> {
    match fstype {
        "ext4" => Some(("ext4", "ro,relatime")),
        "erofs" => Some((
            "erofs",
            "ro,relatime,user_xattr,acl,cache_strategy=readaround",
        )),
        _ => None,
    }
}

fn push_disk(
    disks: &mut Vec<Disk>,
    whole_name: &str,
    base_minor: u32,
    info: &DiskFacts,
) -> Vec<(String, String, u32)> {
    disks.push(Disk {
        name: whole_name.to_owned(),
        dev: (VIRTIO_MAJOR, base_minor),
        sectors: info.sectors,
    });
    let mut named_parts = Vec::new();
    for (idx, part) in info.gpt.iter().enumerate() {
        let part_num = (idx + 1) as u32;
        // Virtio block minors allocate 16 slots per whole disk (0..=15).
        if part_num >= 16 {
            eprintln!(
                "appos-kernel: layout: skipping GPT partition '{}' on {} (index {} >= 16)",
                part.name, whole_name, part_num
            );
            continue;
        }
        let dev_name = format!("{whole_name}{part_num}");
        let minor = base_minor + part_num;
        disks.push(Disk {
            name: dev_name.clone(),
            dev: (VIRTIO_MAJOR, minor),
            sectors: part.sectors,
        });
        if valid_name(&part.name) {
            named_parts.push((part.name.clone(), dev_name, minor));
        } else {
            eprintln!(
                "appos-kernel: layout: skipping invalid GPT partition name {:?} on {}",
                part.name, whole_name
            );
        }
    }
    named_parts
}

impl FirstStageLayout {
    /// Empty fallback when no store is installed.
    pub fn empty() -> Self {
        Self {
            super_dev: (VIRTIO_MAJOR, VDA_BASE + 2),
            metadata_dev: None,
            disks: Vec::new(),
            links: Vec::new(),
            logical: Vec::new(),
            mount_order: Vec::new(),
        }
    }

    pub fn from_facts(facts: &LayoutFacts) -> Self {
        let mut disks = Vec::new();
        let mut links = Vec::new();

        // vda (system.img)
        let sys_parts = push_disk(&mut disks, "vda", VDA_BASE, &facts.disks.system);
        let super_dev = sys_parts
            .iter()
            .find(|(name, _, _)| name == "super")
            .map(|(_, _, minor)| (VIRTIO_MAJOR, *minor))
            .unwrap_or((VIRTIO_MAJOR, VDA_BASE + 2));

        let mut sys_by_name = sys_parts.clone();
        sys_by_name.sort_by(|a, b| a.0.cmp(&b.0));

        // Top-level /dev/block/by-name/* for system disk
        for (part_name, dev_name, _) in &sys_by_name {
            links.push((
                format!("/dev/block/by-name/{part_name}"),
                format!("/dev/block/{dev_name}"),
            ));
        }
        links.push(("/dev/block/by-name/vda".into(), "/dev/block/vda".into()));

        // platform/a003600.virtio_mmio (vda)
        links.push((
            "/dev/block/platform/a003600.virtio_mmio/vda".into(),
            "/dev/block/vda".into(),
        ));
        for (_, dev_name, _) in &sys_parts {
            links.push((
                format!("/dev/block/platform/a003600.virtio_mmio/{dev_name}"),
                format!("/dev/block/{dev_name}"),
            ));
        }
        for (part_name, dev_name, _) in &sys_by_name {
            links.push((
                format!("/dev/block/platform/a003600.virtio_mmio/by-name/{part_name}"),
                format!("/dev/block/{dev_name}"),
            ));
        }

        // vdb (fixed cache/misc) and vdc (userdata, node created by fsfake_io)
        disks.push(Disk {
            name: "vdb".into(),
            dev: (VIRTIO_MAJOR, VDB_MINOR),
            sectors: VDB_SECTORS,
        });
        links.push((
            "/dev/block/platform/a003800.virtio_mmio/vdb".into(),
            "/dev/block/vdb".into(),
        ));
        links.push((
            "/dev/block/platform/a003a00.virtio_mmio/vdc".into(),
            "/dev/block/vdc".into(),
        ));

        // vdd (encryptionkey.img / metadata)
        let mut metadata_dev = None;
        if let Some(meta) = &facts.disks.metadata {
            let meta_parts = push_disk(&mut disks, "vdd", VDD_BASE, meta);
            metadata_dev = meta_parts
                .iter()
                .find(|(name, _, _)| name == "metadata")
                .map(|(_, _, minor)| (VIRTIO_MAJOR, *minor));
            let mut meta_by_name = meta_parts.clone();
            meta_by_name.sort_by(|a, b| a.0.cmp(&b.0));

            links.push((
                "/dev/block/platform/a003c00.virtio_mmio/vdd".into(),
                "/dev/block/vdd".into(),
            ));
            for (_, dev_name, _) in &meta_parts {
                links.push((
                    format!("/dev/block/platform/a003c00.virtio_mmio/{dev_name}"),
                    format!("/dev/block/{dev_name}"),
                ));
            }
            for (part_name, dev_name, _) in &meta_by_name {
                links.push((
                    format!("/dev/block/platform/a003c00.virtio_mmio/by-name/{part_name}"),
                    format!("/dev/block/{dev_name}"),
                ));
            }
        }

        // vde (vendor.img)
        if let Some(vendor) = &facts.disks.vendor {
            let vendor_parts = push_disk(&mut disks, "vde", VDE_BASE, vendor);
            let mut vendor_by_name = vendor_parts.clone();
            vendor_by_name.sort_by(|a, b| a.0.cmp(&b.0));

            links.push((
                "/dev/block/platform/a003e00.virtio_mmio/vde".into(),
                "/dev/block/vde".into(),
            ));
            for (_, dev_name, _) in &vendor_parts {
                links.push((
                    format!("/dev/block/platform/a003e00.virtio_mmio/{dev_name}"),
                    format!("/dev/block/{dev_name}"),
                ));
            }
            for (part_name, dev_name, _) in &vendor_by_name {
                links.push((
                    format!("/dev/block/platform/a003e00.virtio_mmio/by-name/{part_name}"),
                    format!("/dev/block/{dev_name}"),
                ));
            }
        }

        // Logical partitions in LP table order (= dm minor creation order).
        let mut logical = Vec::with_capacity(facts.partitions.len());
        let mut seen_parts = BTreeSet::new();
        for part in &facts.partitions {
            if !valid_name(&part.name) {
                eprintln!(
                    "appos-kernel: layout: skipping invalid partition name {:?}",
                    part.name
                );
                continue;
            }
            if !seen_parts.insert(part.name.clone()) {
                eprintln!(
                    "appos-kernel: layout: skipping duplicate partition '{}'",
                    part.name
                );
                continue;
            }
            let Some((fstype, opts)) = fstype_spec(&part.fstype) else {
                eprintln!(
                    "appos-kernel: layout: skipping partition '{}' with unsupported fstype '{}'",
                    part.name, part.fstype
                );
                continue;
            };
            let mount_point = if part.name == "system" {
                "/".to_owned()
            } else {
                format!("/{}", part.name)
            };
            logical.push(Logical {
                name: part.name.clone(),
                start: part.start,
                sectors: part.sectors,
                mount_point,
                fstype,
                opts,
            });
        }

        // Mount order from `layout.mounts` (excluding system / `/`).
        let mut mount_order = Vec::with_capacity(facts.mounts.len());
        let mut seen_mounts = BTreeSet::new();
        for name in &facts.mounts {
            if name == "system" {
                continue;
            }
            if !valid_name(name) {
                eprintln!("appos-kernel: layout: skipping invalid mount name {:?}", name);
                continue;
            }
            match logical.iter().position(|p| p.name == *name) {
                Some(idx) => {
                    if seen_mounts.insert(idx) {
                        mount_order.push(idx);
                    }
                }
                None => {
                    eprintln!("appos-kernel: layout: skipping unknown mount '{name}'");
                }
            }
        }

        Self {
            super_dev,
            metadata_dev,
            disks,
            links,
            logical,
            mount_order,
        }
    }

    /// Directories needed for `links`, parents first.
    #[cfg(test)]
    pub fn link_dirs(&self) -> Vec<String> {
        let mut dirs = BTreeSet::new();
        for (path, _) in &self.links {
            let mut parent = path.as_str();
            while let Some((dir, _)) = parent.rsplit_once('/') {
                if dir == "/dev/block" {
                    break;
                }
                dirs.insert(dir.to_owned());
                parent = dir;
            }
        }
        dirs.into_iter().collect()
    }

    /// What first_stage_mount mounted besides `/`: `(source, target, fstype, opts)`.
    pub fn mount_rows(&self, minors: &[u32]) -> Vec<(String, String, &'static str, &'static str)> {
        assert_eq!(
            minors.len(),
            self.logical.len(),
            "one minor per logical partition"
        );
        let mut rows = Vec::with_capacity(1 + self.mount_order.len());
        if self.metadata_dev.is_some() {
            rows.push((
                "/dev/block/platform/a003c00.virtio_mmio/by-name/metadata".into(),
                "/metadata".into(),
                "ext4",
                "rw,nosuid,nodev,noatime",
            ));
        }
        for &idx in &self.mount_order {
            let part = &self.logical[idx];
            rows.push((
                format!("/dev/block/dm-{}", minors[idx]),
                part.mount_point.clone(),
                part.fstype,
                part.opts,
            ));
        }
        rows
    }

    /// Root partition index (`/`), if present.
    pub fn root_index(&self) -> Option<usize> {
        self.logical.iter().position(|p| p.mount_point == "/")
    }
}

fn valid_bootconfig_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Renders `/proc/bootconfig` from `layout.json` (or without `vbmeta.*` when no layout is loaded).
pub fn bootconfig_text(facts: Option<&LayoutFacts>, display: bool) -> String {
    let nobootanim = if display { "0" } else { "1" };
    let mut s = String::with_capacity(1100);
    s.push_str("androidboot.boot_devices = \"a003600.virtio_mmio\"\n");
    s.push_str("androidboot.dalvik.vm.heapsize = \"576m\"\n");
    s.push_str("androidboot.debug.hwui.renderer = \"skiagl\"\n");
    s.push_str(&format!(
        "androidboot.debug.sf.nobootanimation = \"{nobootanim}\"\n"
    ));
    s.push_str("androidboot.hardware = \"ranchu\"\n");
    s.push_str("androidboot.hardware.gltransport = \"pipe\"\n");
    s.push_str("androidboot.hardware.vulkan = \"ranchu\"\n");
    s.push_str("androidboot.logcat = \"*:V\"\n");
    s.push_str("androidboot.opengles.version = \"196609\"\n");
    s.push_str("androidboot.qemu = \"1\"\n");
    s.push_str("androidboot.qemu.adb.pubkey = \"\"\n");
    s.push_str("androidboot.qemu.avd_name = \"Pixel_7\"\n");
    s.push_str("androidboot.qemu.camera_hq_edge_processing = \"0\"\n");
    s.push_str("androidboot.qemu.camera_protocol_ver = \"1\"\n");
    s.push_str("androidboot.qemu.cpuvulkan.version = \"4206592\"\n");
    s.push_str("androidboot.qemu.gltransport.drawFlushInterval = \"800\"\n");
    s.push_str("androidboot.qemu.gltransport.name = \"pipe\"\n");
    s.push_str("androidboot.qemu.hwcodec.avcdec = \"2\"\n");
    s.push_str("androidboot.qemu.hwcodec.hevcdec = \"2\"\n");
    s.push_str("androidboot.qemu.hwcodec.vpxdec = \"2\"\n");
    s.push_str("androidboot.qemu.settings.system.screen_off_timeout = \"2147483647\"\n");
    s.push_str("androidboot.qemu.skin = \"pixel_7\"\n");
    s.push_str("androidboot.qemu.vsync = \"60\"\n");
    s.push_str("androidboot.serialno = \"EMULATOR36X6X11X0\"\n");
    if let Some(vb) = facts.and_then(|f| f.vbmeta.as_ref()) {
        if valid_bootconfig_value(&vb.digest) && valid_bootconfig_value(&vb.hash_alg) {
            s.push_str(&format!("androidboot.vbmeta.digest = \"{}\"\n", vb.digest));
            s.push_str(&format!(
                "androidboot.vbmeta.hash_alg = \"{}\"\n",
                vb.hash_alg
            ));
            s.push_str(&format!("androidboot.vbmeta.size = \"{}\"\n", vb.size));
        } else {
            eprintln!("appos-kernel: layout: ignoring invalid vbmeta fields in layout.json");
        }
    }
    s.push_str("androidboot.veritymode = \"enforcing\"\n");
    s
}

/// Extracts `/proc/sys/kernel/osrelease` from `layout.json` (empty string when absent/invalid).
pub fn osrelease_text(facts: Option<&LayoutFacts>) -> String {
    let Some(rel) = facts.map(|f| f.kernel_release.as_str()) else {
        return String::new();
    };
    if !rel.is_empty()
        && rel.len() <= 64
        && rel
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    {
        rel.to_owned()
    } else {
        eprintln!("appos-kernel: layout: ignoring invalid kernelRelease in layout.json");
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockabi::*;
    use crate::dmtable::{DmEvent, DmHost, DmTable};
    use crate::firststage;
    use std::fmt::Write as _;

    const GOLDEN_DM: &str = include_str!("../golden/aosp34-dm.txt");
    const GOLDEN_BOOTCONFIG: &str = include_str!("../golden/aosp34-bootconfig.txt");
    const GOLDEN_OSRELEASE: &str = include_str!("../golden/aosp34-osrelease.txt");

    struct TestHost {
        super_dev: (u32, u32),
    }

    impl DmHost for TestHost {
        fn find_dev(&self, text: &str) -> Option<(u32, u32)> {
            let want = format!("{}:{}", self.super_dev.0, self.super_dev.1);
            (text == want || text == "/dev/block/vda2").then_some(self.super_dev)
        }
        fn hold(&mut self, _dev: (u32, u32)) {}
        fn release(&mut self, _dev: (u32, u32)) {}
        fn openers(&self, _minor: u32) -> i32 {
            0
        }
    }

    fn dm_header(name: &str, flags: u32, size: usize) -> DmIoctl {
        let mut p = DmIoctl::zeroed();
        p.version = [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL];
        p.data_size = size as u32;
        p.data_start = DmIoctl::SIZE as u32;
        p.flags = flags;
        p.set_name(name);
        p
    }

    fn format_dm_snapshot(
        disks: &[(String, (u32, u32), u64)],
        links: &[(String, String)],
        link_dirs: &[String],
        logical: &[(String, u64, u64, String, &str, &str)],
        super_dev: (u32, u32),
        mount_rows: &[(String, String, &str, &str)],
    ) -> String {
        let mut out = String::new();
        out.push_str("[disks]\n");
        for (name, (maj, min), sectors) in disks {
            writeln!(out, "{name} {maj}:{min} {sectors}").unwrap();
        }
        out.push_str("\n[links]\n");
        for (path, target) in links {
            writeln!(out, "{path} -> {target}").unwrap();
        }
        out.push_str("\n[link_dirs]\n");
        for dir in link_dirs {
            writeln!(out, "{dir}").unwrap();
        }
        out.push_str("\n[logical]\n");
        for (idx, (name, start, sectors, mp, fstype, opts)) in logical.iter().enumerate() {
            writeln!(
                out,
                "{idx} {name} {start} {sectors} {mp} {fstype} {opts} {}",
                firststage::uuid(name)
            )
            .unwrap();
        }

        let mut dm = DmTable::new();
        let mut host = TestHost { super_dev };
        let mut events: Vec<DmEvent> = Vec::new();
        for (name, start, sectors, _, _, _) in logical {
            let mut p = dm_header(name, 0, DmIoctl::SIZE);
            p.set_uuid(&firststage::uuid(name));
            dm.ioctl(DM_DEV_CREATE_CMD, &p.encode(), &mut host, &mut events)
                .unwrap();
            let params = format!("{}:{} {}", super_dev.0, super_dev.1, start);
            let size = (DmTargetSpec::SIZE + params.len() + 1 + 7) & !7;
            let mut spec = DmTargetSpec {
                sector_start: 0,
                length: *sectors,
                status: 0,
                next: size as u32,
                target_type: [0; DM_MAX_TYPE_NAME],
            };
            spec.target_type[..6].copy_from_slice(b"linear");
            let mut load = dm_header(name, DM_READONLY_FLAG, DmIoctl::SIZE + size);
            load.target_count = 1;
            let mut req = load.encode().to_vec();
            req.extend_from_slice(&spec.encode());
            req.extend_from_slice(params.as_bytes());
            req.resize(load.data_size as usize, 0);
            dm.ioctl(DM_TABLE_LOAD_CMD, &req, &mut host, &mut events)
                .unwrap();
            dm.ioctl(
                DM_DEV_SUSPEND_CMD,
                &dm_header(name, 0, DmIoctl::SIZE).encode(),
                &mut host,
                &mut events,
            )
            .unwrap();
        }

        out.push_str("\n[dm_tables]\n");
        for (name, _, _, _, _, _) in logical {
            let mut req = dm_header(name, DM_STATUS_TABLE_FLAG, 4096).encode().to_vec();
            req.resize(4096, 0);
            let reply = dm
                .ioctl(DM_TABLE_STATUS_CMD, &req, &mut host, &mut Vec::new())
                .unwrap();
            let p = DmIoctl::decode(&reply).unwrap();
            let (maj, min) = new_decode_dev(p.dev);
            let ro = if p.flags & DM_READONLY_FLAG != 0 {
                "ro"
            } else {
                "rw"
            };
            let act = if p.flags & DM_ACTIVE_PRESENT_FLAG != 0 {
                "active"
            } else {
                "inactive"
            };
            let off = p.data_start as usize;
            let spec = DmTargetSpec::decode(&reply[off..]).unwrap();
            let params = cstr(&reply[off + DmTargetSpec::SIZE..]);
            writeln!(
                out,
                "{name} {maj}:{min} {ro} {act} {} {} {} {params}",
                spec.type_str(),
                spec.sector_start,
                spec.length
            )
            .unwrap();
        }

        out.push_str("\n[mount_rows]\n");
        for (source, target, fstype, opts) in mount_rows {
            writeln!(out, "{source} {target} {fstype} {opts}").unwrap();
        }
        out
    }

    #[test]
    fn aosp34_layout_json_produces_byte_identical_outputs() {
        let facts = LayoutFacts::parse(appos_unpack::facts::GOLDEN_AOSP34_JSON).unwrap();
        let layout = FirstStageLayout::from_facts(&facts);

        let disks: Vec<_> = layout
            .disks
            .iter()
            .map(|d| (d.name.clone(), d.dev, d.sectors))
            .collect();
        let logical: Vec<_> = layout
            .logical
            .iter()
            .map(|l| {
                (
                    l.name.clone(),
                    l.start,
                    l.sectors,
                    l.mount_point.clone(),
                    l.fstype,
                    l.opts,
                )
            })
            .collect();
        let minors: Vec<u32> = (0..layout.logical.len() as u32).collect();
        let mounts = layout.mount_rows(&minors);
        let dm_text = format_dm_snapshot(
            &disks,
            &layout.links,
            &layout.link_dirs(),
            &logical,
            layout.super_dev,
            &mounts,
        );
        assert_eq!(dm_text, GOLDEN_DM);
        assert_eq!(bootconfig_text(Some(&facts), false), GOLDEN_BOOTCONFIG);
        let with_display = bootconfig_text(Some(&facts), true);
        assert_eq!(
            with_display,
            GOLDEN_BOOTCONFIG.replacen(
                "androidboot.debug.sf.nobootanimation = \"1\"\n",
                "androidboot.debug.sf.nobootanimation = \"0\"\n",
                1
            )
        );
        assert_eq!(
            format!("{}\n", osrelease_text(Some(&facts))),
            GOLDEN_OSRELEASE
        );
    }

    #[test]
    fn variable_partition_layouts_and_unknown_entries() {
        let mut facts = LayoutFacts::parse(appos_unpack::facts::GOLDEN_AOSP34_JSON).unwrap();
        // Simulate API 30/33 (4 partitions, no system_dlkm) + an extra unknown partition `odm`
        // + an unsupported fstype partition + an unknown mount entry.
        facts.disks.system.sectors = 3708928;
        facts.disks.system.gpt[1].sectors = 3702784;
        facts.disks.vendor.as_mut().unwrap().sectors = 208896;
        facts.disks.vendor.as_mut().unwrap().gpt[0].sectors = 204800;
        facts.partitions.retain(|p| p.name != "system_dlkm");
        facts.partitions.push(appos_unpack::facts::PartitionFacts {
            name: "odm".into(),
            start: 2800000,
            sectors: 4096,
            fstype: "ext4".into(),
        });
        facts.partitions.push(appos_unpack::facts::PartitionFacts {
            name: "mystery".into(),
            start: 2810000,
            sectors: 4096,
            fstype: "squashfs".into(),
        });
        facts.mounts = vec![
            "vendor".into(),
            "product".into(),
            "odm".into(),
            "system_ext".into(),
            "nonexistent".into(),
        ];

        let layout = FirstStageLayout::from_facts(&facts);
        assert_eq!(layout.disks[0].sectors, 3708928);
        assert_eq!(layout.disks[2].sectors, 3702784);
        assert_eq!(layout.disks.iter().find(|d| d.name == "vde").unwrap().sectors, 208896);
        assert_eq!(layout.disks.iter().find(|d| d.name == "vde1").unwrap().sectors, 204800);
        // `mystery` (unsupported fstype) skipped, `odm` accepted read-only at `/odm`.
        let names: Vec<_> = layout.logical.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["system", "system_ext", "product", "vendor", "odm"]);
        assert_eq!(layout.logical[4].mount_point, "/odm");
        assert_eq!(layout.logical[4].opts, "ro,relatime");
        let minors: Vec<u32> = (0..layout.logical.len() as u32).collect();
        let rows = layout.mount_rows(&minors);
        let targets: Vec<_> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(
            targets,
            vec!["/metadata", "/vendor", "/product", "/odm", "/system_ext"]
        );
    }
}
