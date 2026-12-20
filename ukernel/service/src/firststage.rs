//! What first_stage_init leaves of the disks for second stage (M3-12 / M9-04):
//! the virtio disks as `/dev/block` nodes, the `by-name` and
//! `platform/<dev>.virtio_mmio` links ueventd made, the dynamic partitions of
//! `super` as dm-linear devices (`CreateLogicalPartitions` in
//! `fs_mgr_dm_linear.cpp`, named by the LP metadata, read-only), and the mounts
//! first_stage_mount made of them and of `/metadata`.
//!
//! M9-04: disk sizes, GPT partitions, LP partitions, and mount order are
//! derived from the store's `layout.json` (`crate::layoutfacts::FirstStageLayout`)
//! instead of hardcoding Android 14 constants.

#![allow(dead_code)]

use crate::blockabi::*;
use crate::dmtable::{DmEvent, DmHost, DmTable};
pub use crate::layoutfacts::{FirstStageLayout, Logical};
use sha2::{Digest, Sha256};

/// A stable dm uuid for a logical partition, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn uuid(name: &str) -> String {
    // The capture's random UUIDs are not persistent image metadata. Use the first
    // 128 bits of SHA-256 so a name has a stable identity across service starts.
    let digest = Sha256::digest(name.as_bytes());
    let mut result = String::with_capacity(36);
    use std::fmt::Write;
    for (i, byte) in digest[..16].iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            result.push('-');
        }
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn header(name: &str, flags: u32, size: usize) -> DmIoctl {
    let mut p = DmIoctl::zeroed();
    p.version = [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL];
    p.data_size = size as u32;
    p.data_start = DmIoctl::SIZE as u32;
    p.flags = flags;
    p.set_name(name);
    p
}

fn linear(super_dev: (u32, u32), part: &Logical) -> Vec<u8> {
    let params = format!("{}:{} {}", super_dev.0, super_dev.1, part.start);
    let size = (DmTargetSpec::SIZE + params.len() + 1 + 7) & !7;
    let mut spec = DmTargetSpec {
        sector_start: 0,
        length: part.sectors,
        status: 0,
        next: size as u32,
        target_type: [0; DM_MAX_TYPE_NAME],
    };
    spec.target_type[..6].copy_from_slice(b"linear");
    let mut p = header(&part.name, DM_READONLY_FLAG, DmIoctl::SIZE + size);
    p.target_count = 1;
    let mut request = p.encode().to_vec();
    request.extend_from_slice(&spec.encode());
    request.extend_from_slice(params.as_bytes());
    request.resize(p.data_size as usize, 0);
    request
}

/// Creates every logical partition device in `layout.logical` as first_stage does:
/// create (with `uuid`), load one read-only linear target on `layout.super_dev`,
/// resume. Returns the minors in `layout.logical` order.
pub fn create_logical(
    layout: &FirstStageLayout,
    dm: &mut DmTable,
    host: &mut dyn DmHost,
    events: &mut Vec<DmEvent>,
) -> Result<Vec<u32>, i32> {
    let mut minors = Vec::with_capacity(layout.logical.len());
    for part in &layout.logical {
        let mut p = header(&part.name, 0, DmIoctl::SIZE);
        p.set_uuid(&uuid(&part.name));
        let reply = dm.ioctl(DM_DEV_CREATE_CMD, &p.encode(), host, events)?;
        let dev = DmIoctl::decode(&reply).ok_or(libc::EINVAL)?.dev;
        dm.ioctl(DM_TABLE_LOAD_CMD, &linear(layout.super_dev, part), host, events)?;
        dm.ioctl(
            DM_DEV_SUSPEND_CMD,
            &header(&part.name, 0, DmIoctl::SIZE).encode(),
            host,
            events,
        )?;
        minors.push(new_decode_dev(dev).1);
    }
    Ok(minors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_unpack::facts::{LayoutFacts, GOLDEN_AOSP34_JSON};
    use std::collections::BTreeSet;

    fn aosp34_layout() -> FirstStageLayout {
        let facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        FirstStageLayout::from_facts(&facts)
    }

    struct Host {
        super_dev: (u32, u32),
        super_present: bool,
        refs: usize,
    }

    impl Host {
        fn new(super_dev: (u32, u32)) -> Self {
            Self {
                super_dev,
                super_present: true,
                refs: 0,
            }
        }
    }

    impl DmHost for Host {
        fn find_dev(&self, text: &str) -> Option<(u32, u32)> {
            let num = format!("{}:{}", self.super_dev.0, self.super_dev.1);
            (self.super_present && (text == num || text == "/dev/block/vda2"))
                .then_some(self.super_dev)
        }

        fn hold(&mut self, dev: (u32, u32)) {
            assert_eq!(dev, self.super_dev);
            self.refs += 1;
        }

        fn release(&mut self, dev: (u32, u32)) {
            assert_eq!(dev, self.super_dev);
            assert!(self.refs > 0);
            self.refs -= 1;
        }

        fn openers(&self, _minor: u32) -> i32 {
            0
        }
    }

    fn query(dm: &mut DmTable, host: &mut Host, cmd: u32, name: &str, flags: u32) -> Vec<u8> {
        let mut request = header(name, flags, 4096).encode().to_vec();
        request.resize(4096, 0);
        dm.ioctl(cmd, &request, host, &mut Vec::new()).unwrap()
    }

    fn fixture() -> (FirstStageLayout, DmTable, Host, Vec<DmEvent>) {
        let layout = aosp34_layout();
        let mut dm = DmTable::new();
        let mut host = Host::new(layout.super_dev);
        assert_eq!(host.find_dev("253:2"), Some((253, 2)));
        assert_eq!(host.find_dev("/dev/block/vda2"), Some((253, 2)));
        let mut events = Vec::new();
        assert_eq!(
            create_logical(&layout, &mut dm, &mut host, &mut events),
            Ok(vec![0, 1, 2, 3, 4])
        );
        (layout, dm, host, events)
    }

    #[test]
    fn disks_match_capture() {
        let layout = aosp34_layout();
        assert_eq!(layout.super_dev, (253, 2));
        let actual: Vec<_> = layout
            .disks
            .iter()
            .map(|d| (d.name.as_str(), d.dev, d.sectors))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("vda", (253, 0), 3168256),
                ("vda1", (253, 1), 2048),
                ("vda2", (253, 2), 3162112),
                ("vdb", (253, 16), 135168),
                ("vdd", (253, 48), 36864),
                ("vdd1", (253, 49), 32768),
                ("vde", (253, 64), 188416),
                ("vde1", (253, 65), 184320),
            ]
        );
    }

    #[test]
    fn logical_extents_and_mounts_match_capture() {
        let layout = aosp34_layout();
        let actual: Vec<_> = layout
            .logical
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.start,
                    p.sectors,
                    p.mount_point.as_str(),
                    p.fstype,
                    p.opts,
                )
            })
            .collect();
        assert_eq!(
            actual,
            vec![
                ("system", 2048, 1667712, "/", "ext4", "ro,relatime"),
                (
                    "system_dlkm",
                    1671168,
                    8536,
                    "/system_dlkm",
                    "erofs",
                    "ro,relatime,user_xattr,acl,cache_strategy=readaround"
                ),
                (
                    "system_ext",
                    1681408,
                    292056,
                    "/system_ext",
                    "ext4",
                    "ro,relatime"
                ),
                (
                    "product",
                    1974272,
                    597592,
                    "/product",
                    "ext4",
                    "ro,relatime"
                ),
                ("vendor", 2572288, 182696, "/vendor", "ext4", "ro,relatime"),
            ]
        );
    }

    #[test]
    fn partition_kib_match_capture() {
        let layout = aosp34_layout();
        assert_eq!(
            layout.disks.iter().map(|d| d.sectors / 2).collect::<Vec<_>>(),
            vec![1584128, 1024, 1581056, 67584, 18432, 16384, 94208, 92160]
        );
        assert_eq!(
            layout.logical.iter().map(|p| p.sectors / 2).collect::<Vec<_>>(),
            vec![833856, 4268, 146028, 298796, 91348]
        );
        assert!(layout.disks.iter().all(|d| d.sectors % 2 == 0));
        assert!(layout.logical.iter().all(|p| p.sectors % 2 == 0));
    }

    #[test]
    fn uuids_are_stable_distinct_and_lowercase_hex() {
        let layout = aosp34_layout();
        let mut seen = BTreeSet::new();
        for name in layout
            .logical
            .iter()
            .map(|p| p.name.as_str())
            .chain(["", "System", "vendor_other"])
        {
            let value = uuid(name);
            assert_eq!(value, uuid(name));
            assert_eq!(value.len(), 36);
            for (i, byte) in value.bytes().enumerate() {
                if matches!(i, 8 | 13 | 18 | 23) {
                    assert_eq!(byte, b'-');
                } else {
                    assert!(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
                }
            }
            assert!(seen.insert(value));
        }
    }

    #[test]
    fn links_match_capture_exactly() {
        let layout = aosp34_layout();
        let expected = [
            ("/dev/block/by-name/super", "/dev/block/vda2"),
            ("/dev/block/by-name/vbmeta", "/dev/block/vda1"),
            ("/dev/block/by-name/vda", "/dev/block/vda"),
            ("/dev/block/platform/a003600.virtio_mmio/vda", "/dev/block/vda"),
            ("/dev/block/platform/a003600.virtio_mmio/vda1", "/dev/block/vda1"),
            ("/dev/block/platform/a003600.virtio_mmio/vda2", "/dev/block/vda2"),
            ("/dev/block/platform/a003600.virtio_mmio/by-name/super", "/dev/block/vda2"),
            ("/dev/block/platform/a003600.virtio_mmio/by-name/vbmeta", "/dev/block/vda1"),
            ("/dev/block/platform/a003800.virtio_mmio/vdb", "/dev/block/vdb"),
            ("/dev/block/platform/a003a00.virtio_mmio/vdc", "/dev/block/vdc"),
            ("/dev/block/platform/a003c00.virtio_mmio/vdd", "/dev/block/vdd"),
            ("/dev/block/platform/a003c00.virtio_mmio/vdd1", "/dev/block/vdd1"),
            ("/dev/block/platform/a003c00.virtio_mmio/by-name/metadata", "/dev/block/vdd1"),
            ("/dev/block/platform/a003e00.virtio_mmio/vde", "/dev/block/vde"),
            ("/dev/block/platform/a003e00.virtio_mmio/vde1", "/dev/block/vde1"),
            ("/dev/block/platform/a003e00.virtio_mmio/by-name/vendor", "/dev/block/vde1"),
        ]
        .into_iter()
        .map(|(p, t)| (p.to_owned(), t.to_owned()))
        .collect::<BTreeSet<_>>();
        let actual = layout.links.clone();
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);
    }

    #[test]
    fn link_directories_are_complete_unique_and_parents_first() {
        let layout = aosp34_layout();
        let dirs = layout.link_dirs();
        let expected = [
            "/dev/block/by-name",
            "/dev/block/platform",
            "/dev/block/platform/a003600.virtio_mmio",
            "/dev/block/platform/a003600.virtio_mmio/by-name",
            "/dev/block/platform/a003800.virtio_mmio",
            "/dev/block/platform/a003a00.virtio_mmio",
            "/dev/block/platform/a003c00.virtio_mmio",
            "/dev/block/platform/a003c00.virtio_mmio/by-name",
            "/dev/block/platform/a003e00.virtio_mmio",
            "/dev/block/platform/a003e00.virtio_mmio/by-name",
        ];
        assert_eq!(dirs, expected);
        assert_eq!(dirs.iter().collect::<BTreeSet<_>>().len(), dirs.len());
        for (path, _) in &layout.links {
            assert!(dirs.contains(&path.rsplit_once('/').unwrap().0.to_owned()));
        }
        for (i, dir) in dirs.iter().enumerate() {
            let parent = dir.rsplit_once('/').unwrap().0;
            if parent != "/dev/block" {
                assert!(dirs[..i].iter().any(|d| d == parent));
            }
        }
    }

    #[test]
    fn mount_rows_match_capture_exactly() {
        let layout = aosp34_layout();
        assert_eq!(
            layout.mount_rows(&[0, 1, 2, 3, 4]),
            vec![
                (
                    "/dev/block/platform/a003c00.virtio_mmio/by-name/metadata".into(),
                    "/metadata".into(),
                    "ext4",
                    "rw,nosuid,nodev,noatime"
                ),
                ("/dev/block/dm-4".into(), "/vendor".into(), "ext4", "ro,relatime"),
                ("/dev/block/dm-3".into(), "/product".into(), "ext4", "ro,relatime"),
                (
                    "/dev/block/dm-1".into(),
                    "/system_dlkm".into(),
                    "erofs",
                    "ro,relatime,user_xattr,acl,cache_strategy=readaround"
                ),
                (
                    "/dev/block/dm-2".into(),
                    "/system_ext".into(),
                    "ext4",
                    "ro,relatime"
                ),
            ]
        );
    }

    #[test]
    fn mount_sources_follow_supplied_minors() {
        let layout = aosp34_layout();
        assert_eq!(
            layout.mount_rows(&[5, 6, 7, 8, 9]),
            vec![
                (
                    "/dev/block/platform/a003c00.virtio_mmio/by-name/metadata".into(),
                    "/metadata".into(),
                    "ext4",
                    "rw,nosuid,nodev,noatime"
                ),
                ("/dev/block/dm-9".into(), "/vendor".into(), "ext4", "ro,relatime"),
                ("/dev/block/dm-8".into(), "/product".into(), "ext4", "ro,relatime"),
                (
                    "/dev/block/dm-6".into(),
                    "/system_dlkm".into(),
                    "erofs",
                    "ro,relatime,user_xattr,acl,cache_strategy=readaround"
                ),
                (
                    "/dev/block/dm-7".into(),
                    "/system_ext".into(),
                    "ext4",
                    "ro,relatime"
                ),
            ]
        );
    }

    #[test]
    fn created_devices_are_readonly_active_and_resumed() {
        let (layout, mut dm, mut host, _) = fixture();
        assert_eq!(host.refs, 5);
        for (minor, part) in layout.logical.iter().enumerate() {
            let reply = query(&mut dm, &mut host, DM_DEV_STATUS_CMD, &part.name, 0);
            let p = DmIoctl::decode(&reply).unwrap();
            assert_eq!(new_decode_dev(p.dev), (254, minor as u32));
            assert_eq!(p.name_str(), part.name);
            assert_eq!(p.uuid_str(), uuid(&part.name));
            assert_ne!(p.flags & DM_READONLY_FLAG, 0);
            assert_ne!(p.flags & DM_ACTIVE_PRESENT_FLAG, 0);
            assert_eq!(p.flags & (DM_SUSPEND_FLAG | DM_INACTIVE_PRESENT_FLAG), 0);
            assert_eq!(p.target_count, 1);
        }
    }

    #[test]
    fn active_tables_have_the_captured_linear_extents() {
        let (_layout, mut dm, mut host, _) = fixture();
        for (name, sectors, text) in [
            ("system", 1667712, "253:2 2048"),
            ("system_dlkm", 8536, "253:2 1671168"),
            ("system_ext", 292056, "253:2 1681408"),
            ("product", 597592, "253:2 1974272"),
            ("vendor", 182696, "253:2 2572288"),
        ] {
            let reply = query(
                &mut dm,
                &mut host,
                DM_TABLE_STATUS_CMD,
                name,
                DM_STATUS_TABLE_FLAG,
            );
            let p = DmIoctl::decode(&reply).unwrap();
            assert_eq!(p.target_count, 1);
            assert_eq!(p.flags & DM_BUFFER_FULL_FLAG, 0);
            let offset = p.data_start as usize;
            let spec = DmTargetSpec::decode(&reply[offset..]).unwrap();
            assert_eq!(spec.sector_start, 0);
            assert_eq!(spec.length, sectors);
            assert_eq!(spec.type_str(), "linear");
            assert_eq!(cstr(&reply[offset + DmTargetSpec::SIZE..]), text);
        }
    }

    #[test]
    fn events_record_each_creation_then_activation_with_stable_uuid() {
        let (_, _, _, events) = fixture();
        let expected: Vec<_> = ["system", "system_dlkm", "system_ext", "product", "vendor"]
            .into_iter()
            .enumerate()
            .flat_map(|(minor, name)| {
                [
                    DmEvent::Created {
                        minor: minor as u32,
                        name: name.into(),
                        uuid: uuid(name),
                    },
                    DmEvent::Activated {
                        minor: minor as u32,
                    },
                ]
            })
            .collect();
        assert_eq!(events, expected);
    }

    #[test]
    fn duplicate_creation_returns_ebusy_without_more_events_or_holds() {
        let (layout, mut dm, mut host, mut events) = fixture();
        let before = events.clone();
        assert_eq!(
            create_logical(&layout, &mut dm, &mut host, &mut events),
            Err(libc::EBUSY)
        );
        assert_eq!(events, before);
        assert_eq!(host.refs, 5);
    }

    #[test]
    fn minors_come_from_dm_replies_when_other_devices_exist() {
        let layout = aosp34_layout();
        let mut dm = DmTable::new();
        let mut host = Host::new(layout.super_dev);
        let mut events = Vec::new();
        dm.ioctl(
            DM_DEV_CREATE_CMD,
            &header("existing", 0, DmIoctl::SIZE).encode(),
            &mut host,
            &mut events,
        )
        .unwrap();
        assert_eq!(
            create_logical(&layout, &mut dm, &mut host, &mut events),
            Ok(vec![1, 2, 3, 4, 5])
        );
        for (minor, name) in [
            (1, "system"),
            (2, "system_dlkm"),
            (3, "system_ext"),
            (4, "product"),
            (5, "vendor"),
        ] {
            assert_eq!(dm.minor_by_name(name), Some(minor));
            assert!(!dm.is_suspended(minor));
        }
    }

    #[test]
    fn missing_super_propagates_load_errno_and_stops() {
        let layout = aosp34_layout();
        let mut dm = DmTable::new();
        let mut host = Host {
            super_dev: layout.super_dev,
            super_present: false,
            refs: 0,
        };
        let mut events = Vec::new();
        assert_eq!(
            create_logical(&layout, &mut dm, &mut host, &mut events),
            Err(libc::ENODEV)
        );
        assert_eq!(
            events,
            vec![DmEvent::Created {
                minor: 0,
                name: "system".into(),
                uuid: uuid("system")
            }]
        );
        assert_eq!(host.refs, 0);
        assert_eq!(dm.minor_by_name("system_dlkm"), None);
        assert_eq!(dm.live_targets(0), None);
    }

    #[test]
    fn four_partition_layout_creates_four_dm_devices() {
        let mut facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        facts.partitions.retain(|p| p.name != "system_dlkm");
        facts.mounts.retain(|m| m != "system_dlkm");
        let layout = FirstStageLayout::from_facts(&facts);
        let mut dm = DmTable::new();
        let mut host = Host::new(layout.super_dev);
        let mut events = Vec::new();
        let minors = create_logical(&layout, &mut dm, &mut host, &mut events).unwrap();
        assert_eq!(minors, vec![0, 1, 2, 3]);
        assert_eq!(host.refs, 4);
        assert_eq!(dm.minor_by_name("system_dlkm"), None);
        assert_eq!(dm.minor_by_name("vendor"), Some(3));
    }
}
