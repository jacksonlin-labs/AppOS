//! Explicit wire layouts keep guest ABI alignment independent of the host.

pub const LO_NAME_SIZE: usize = 64;
pub const LO_KEY_SIZE: usize = 32;
pub const LO_FLAGS_READ_ONLY: u32 = 1;
pub const LO_FLAGS_AUTOCLEAR: u32 = 4;
pub const LO_FLAGS_PARTSCAN: u32 = 8;
pub const LO_FLAGS_DIRECT_IO: u32 = 16;
pub const LOOP_SET_STATUS_SETTABLE_FLAGS: u32 = LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN;
pub const LOOP_SET_STATUS_CLEARABLE_FLAGS: u32 = LO_FLAGS_AUTOCLEAR;
pub const LOOP_CONFIGURE_SETTABLE_FLAGS: u32 =
    LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN | LO_FLAGS_DIRECT_IO;
pub const LO_CRYPT_NONE: u32 = 0;
pub const LO_CRYPT_XOR: u32 = 1;
pub const LO_CRYPT_CRYPTOAPI: u32 = 18;

pub const LOOP_SET_FD: u64 = 0x4c00;
pub const LOOP_CLR_FD: u64 = 0x4c01;
pub const LOOP_SET_STATUS64: u64 = 0x4c04;
pub const LOOP_GET_STATUS64: u64 = 0x4c05;
pub const LOOP_CHANGE_FD: u64 = 0x4c06;
pub const LOOP_SET_CAPACITY: u64 = 0x4c07;
pub const LOOP_SET_DIRECT_IO: u64 = 0x4c08;
pub const LOOP_SET_BLOCK_SIZE: u64 = 0x4c09;
pub const LOOP_CONFIGURE: u64 = 0x4c0a;
pub const LOOP_CTL_ADD: u64 = 0x4c80;
pub const LOOP_CTL_REMOVE: u64 = 0x4c81;
pub const LOOP_CTL_GET_FREE: u64 = 0x4c82;
pub const BLKROSET: u64 = 0x125d;
pub const BLKROGET: u64 = 0x125e;
pub const BLKGETSIZE: u64 = 0x1260;
pub const BLKFLSBUF: u64 = 0x1261;
pub const BLKRASET: u64 = 0x1262;
pub const BLKRAGET: u64 = 0x1263;
pub const BLKSSZGET: u64 = 0x1268;
pub const BLKBSZGET: u64 = 0x80081270;
pub const BLKBSZSET: u64 = 0x40081271;
pub const BLKGETSIZE64: u64 = 0x80081272;
pub const BLKIOMIN: u64 = 0x1278;
pub const BLKIOOPT: u64 = 0x1279;
pub const BLKALIGNOFF: u64 = 0x127a;
pub const BLKPBSZGET: u64 = 0x127b;

pub const DM_NAME_LEN: usize = 128;
pub const DM_UUID_LEN: usize = 129;
pub const DM_MAX_TYPE_NAME: usize = 16;
pub const DM_VERSION_MAJOR: u32 = 4;
pub const DM_VERSION_MINOR: u32 = 47;
pub const DM_VERSION_PATCHLEVEL: u32 = 0;
pub const DM_IOCTL_TYPE: u32 = 0xfd;
pub const DM_VERSION_CMD: u32 = 0;
pub const DM_REMOVE_ALL_CMD: u32 = 1;
pub const DM_LIST_DEVICES_CMD: u32 = 2;
pub const DM_DEV_CREATE_CMD: u32 = 3;
pub const DM_DEV_REMOVE_CMD: u32 = 4;
pub const DM_DEV_RENAME_CMD: u32 = 5;
pub const DM_DEV_SUSPEND_CMD: u32 = 6;
pub const DM_DEV_STATUS_CMD: u32 = 7;
pub const DM_DEV_WAIT_CMD: u32 = 8;
pub const DM_TABLE_LOAD_CMD: u32 = 9;
pub const DM_TABLE_CLEAR_CMD: u32 = 10;
pub const DM_TABLE_DEPS_CMD: u32 = 11;
pub const DM_TABLE_STATUS_CMD: u32 = 12;
pub const DM_LIST_VERSIONS_CMD: u32 = 13;
pub const DM_TARGET_MSG_CMD: u32 = 14;
pub const DM_DEV_SET_GEOMETRY_CMD: u32 = 15;
pub const DM_DEV_ARM_POLL_CMD: u32 = 16;
// android14-6.1 ends its enum at 17, without a command numbered 18.
pub const DM_GET_TARGET_VERSION_CMD: u32 = 17;
pub const DM_READONLY_FLAG: u32 = 1;
pub const DM_SUSPEND_FLAG: u32 = 1 << 1;
pub const DM_PERSISTENT_DEV_FLAG: u32 = 1 << 3;
pub const DM_STATUS_TABLE_FLAG: u32 = 1 << 4;
pub const DM_ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
pub const DM_INACTIVE_PRESENT_FLAG: u32 = 1 << 6;
pub const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
pub const DM_SKIP_BDGET_FLAG: u32 = 1 << 9;
pub const DM_SKIP_LOCKFS_FLAG: u32 = 1 << 10;
pub const DM_NOFLUSH_FLAG: u32 = 1 << 11;
pub const DM_QUERY_INACTIVE_TABLE_FLAG: u32 = 1 << 12;
pub const DM_UEVENT_GENERATED_FLAG: u32 = 1 << 13;
pub const DM_UUID_FLAG: u32 = 1 << 14;
pub const DM_SECURE_DATA_FLAG: u32 = 1 << 15;
pub const DM_DATA_OUT_FLAG: u32 = 1 << 16;
pub const DM_DEFERRED_REMOVE: u32 = 1 << 17;
pub const DM_INTERNAL_SUSPEND_FLAG: u32 = 1 << 18;
pub const DM_IMA_MEASUREMENT_FLAG: u32 = 1 << 19;
pub const DM_NAME_LIST_FLAG_HAS_UUID: u32 = 1;
pub const DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID: u32 = 2;

fn array<const N: usize>(b: &[u8], offset: usize) -> [u8; N] {
    b[offset..offset + N].try_into().unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopInfo64 {
    pub device: u64,
    pub inode: u64,
    pub rdevice: u64,
    pub offset: u64,
    pub sizelimit: u64,
    pub number: u32,
    pub encrypt_type: u32,
    pub encrypt_key_size: u32,
    pub flags: u32,
    pub file_name: [u8; 64],
    pub crypt_name: [u8; 64],
    pub encrypt_key: [u8; 32],
    pub init: [u64; 2],
}

impl LoopInfo64 {
    pub const SIZE: usize = 232;

    pub fn zeroed() -> Self {
        Self::decode(&[0; Self::SIZE]).unwrap()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            device: u64::from_le_bytes(array(b, 0)),
            inode: u64::from_le_bytes(array(b, 8)),
            rdevice: u64::from_le_bytes(array(b, 16)),
            offset: u64::from_le_bytes(array(b, 24)),
            sizelimit: u64::from_le_bytes(array(b, 32)),
            number: u32::from_le_bytes(array(b, 40)),
            encrypt_type: u32::from_le_bytes(array(b, 44)),
            encrypt_key_size: u32::from_le_bytes(array(b, 48)),
            flags: u32::from_le_bytes(array(b, 52)),
            file_name: array(b, 56),
            crypt_name: array(b, 120),
            encrypt_key: array(b, 184),
            init: [
                u64::from_le_bytes(array(b, 216)),
                u64::from_le_bytes(array(b, 224)),
            ],
        })
    }

    pub fn encode(&self) -> [u8; 232] {
        let mut b = [0; Self::SIZE];
        for (i, v) in [
            self.device,
            self.inode,
            self.rdevice,
            self.offset,
            self.sizelimit,
        ]
        .iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in [
            self.number,
            self.encrypt_type,
            self.encrypt_key_size,
            self.flags,
        ]
        .iter()
        .enumerate()
        {
            b[40 + i * 4..44 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        b[56..120].copy_from_slice(&self.file_name);
        b[120..184].copy_from_slice(&self.crypt_name);
        b[184..216].copy_from_slice(&self.encrypt_key);
        b[216..224].copy_from_slice(&self.init[0].to_le_bytes());
        b[224..232].copy_from_slice(&self.init[1].to_le_bytes());
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopConfig {
    pub fd: u32,
    pub block_size: u32,
    pub info: LoopInfo64,
}

impl LoopConfig {
    pub const SIZE: usize = 304;

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            fd: u32::from_le_bytes(array(b, 0)),
            block_size: u32::from_le_bytes(array(b, 4)),
            info: LoopInfo64::decode(&b[8..])?,
        })
    }

    pub fn encode(&self) -> [u8; 304] {
        let mut b = [0; Self::SIZE];
        b[..4].copy_from_slice(&self.fd.to_le_bytes());
        b[4..8].copy_from_slice(&self.block_size.to_le_bytes());
        b[8..240].copy_from_slice(&self.info.encode());
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmIoctl {
    pub version: [u32; 3],
    pub data_size: u32,
    pub data_start: u32,
    pub target_count: u32,
    pub open_count: i32,
    pub flags: u32,
    pub event_nr: u32,
    pub padding: u32,
    pub dev: u64,
    pub name: [u8; 128],
    pub uuid: [u8; 129],
    pub data: [u8; 7],
}

impl DmIoctl {
    pub const SIZE: usize = 312;
    pub const DATA_OFFSET: usize = 305;

    pub fn zeroed() -> Self {
        Self::decode(&[0; Self::SIZE]).unwrap()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::DATA_OFFSET {
            return None;
        }
        let mut data = [0; 7];
        let n = (b.len() - Self::DATA_OFFSET).min(7);
        data[..n].copy_from_slice(&b[Self::DATA_OFFSET..Self::DATA_OFFSET + n]);
        Some(Self {
            version: [
                u32::from_le_bytes(array(b, 0)),
                u32::from_le_bytes(array(b, 4)),
                u32::from_le_bytes(array(b, 8)),
            ],
            data_size: u32::from_le_bytes(array(b, 12)),
            data_start: u32::from_le_bytes(array(b, 16)),
            target_count: u32::from_le_bytes(array(b, 20)),
            open_count: i32::from_le_bytes(array(b, 24)),
            flags: u32::from_le_bytes(array(b, 28)),
            event_nr: u32::from_le_bytes(array(b, 32)),
            padding: u32::from_le_bytes(array(b, 36)),
            dev: u64::from_le_bytes(array(b, 40)),
            name: array(b, 48),
            uuid: array(b, 176),
            data,
        })
    }

    pub fn encode(&self) -> [u8; 312] {
        let mut b = [0; Self::SIZE];
        for (i, v) in [
            self.version[0],
            self.version[1],
            self.version[2],
            self.data_size,
            self.data_start,
            self.target_count,
            self.open_count as u32,
            self.flags,
            self.event_nr,
            self.padding,
        ]
        .iter()
        .enumerate()
        {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[40..48].copy_from_slice(&self.dev.to_le_bytes());
        b[48..176].copy_from_slice(&self.name);
        b[176..305].copy_from_slice(&self.uuid);
        b[305..312].copy_from_slice(&self.data);
        b
    }

    pub fn name_str(&self) -> &str {
        cstr(&self.name)
    }
    pub fn uuid_str(&self) -> &str {
        cstr(&self.uuid)
    }
    pub fn set_name(&mut self, s: &str) {
        set_cstr(&mut self.name, s);
    }
    pub fn set_uuid(&mut self, s: &str) {
        set_cstr(&mut self.uuid, s);
    }
}

fn set_cstr(b: &mut [u8], s: &str) {
    b.fill(0);
    let n = s.len().min(b.len() - 1);
    b[..n].copy_from_slice(&s.as_bytes()[..n]);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmTargetSpec {
    pub sector_start: u64,
    pub length: u64,
    pub status: i32,
    pub next: u32,
    pub target_type: [u8; 16],
}

impl DmTargetSpec {
    pub const SIZE: usize = 40;

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            sector_start: u64::from_le_bytes(array(b, 0)),
            length: u64::from_le_bytes(array(b, 8)),
            status: i32::from_le_bytes(array(b, 16)),
            next: u32::from_le_bytes(array(b, 20)),
            target_type: array(b, 24),
        })
    }

    pub fn encode(&self) -> [u8; 40] {
        let mut b = [0; Self::SIZE];
        b[..8].copy_from_slice(&self.sector_start.to_le_bytes());
        b[8..16].copy_from_slice(&self.length.to_le_bytes());
        b[16..20].copy_from_slice(&self.status.to_le_bytes());
        b[20..24].copy_from_slice(&self.next.to_le_bytes());
        b[24..40].copy_from_slice(&self.target_type);
        b
    }

    pub fn type_str(&self) -> &str {
        cstr(&self.target_type)
    }
}

pub const fn dm_ioctl_nr(cmd: u64) -> Option<u32> {
    if (cmd >> 8) & 0xff == DM_IOCTL_TYPE as u64 {
        Some((cmd & 0xff) as u32)
    } else {
        None
    }
}

pub const fn new_encode_dev(major: u32, minor: u32) -> u64 {
    ((minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)) as u64
}

pub const fn new_decode_dev(dev: u64) -> (u32, u32) {
    let dev = dev as u32;
    ((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xfff00))
}

pub fn cstr(b: &[u8]) -> &str {
    std::str::from_utf8(&b[..b.iter().position(|&v| v == 0).unwrap_or(b.len())]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_layout_and_roundtrip() {
        let bytes: Vec<u8> = (0..LoopInfo64::SIZE).map(|i| i as u8).collect();
        let info = LoopInfo64::decode(&bytes).unwrap();
        assert_eq!(info.encode().as_slice(), bytes);
        assert_eq!(info.flags, 0x37363534);
        assert_eq!(info.file_name[0], 56);
        assert_eq!(info.crypt_name[0], 120);
        assert_eq!(info.init[1], 0xe7e6e5e4e3e2e1e0);
        assert!(LoopInfo64::decode(&bytes[..231]).is_none());
        let cfg = LoopConfig {
            fd: 11,
            block_size: 4096,
            info,
        };
        let b = cfg.encode();
        assert_eq!(b.len(), 304);
        assert_eq!(&b[8..240], bytes);
        assert_eq!(&b[240..], &[0; 64]);
        assert_eq!(LoopConfig::decode(&b), Some(cfg));
        assert!(LoopConfig::decode(&b[..303]).is_none());
        assert_eq!(LoopInfo64::zeroed().encode(), [0; 232]);
    }

    #[test]
    fn dm_layout_and_roundtrip() {
        let b: Vec<u8> = (0..312).map(|i| i as u8).collect();
        let dm = DmIoctl::decode(&b).unwrap();
        assert_eq!(dm.encode().as_slice(), b);
        assert_eq!(dm.dev, 0x2f2e2d2c2b2a2928);
        assert_eq!(dm.name[0], 48);
        assert_eq!(dm.uuid[0], 176);
        assert_eq!(dm.data[0], 49);
        assert_eq!(DmIoctl::DATA_OFFSET, 305);
        assert!(DmIoctl::decode(&b[..304]).is_none());
        assert_eq!(DmIoctl::decode(&b[..305]).unwrap().data, [0; 7]);
        assert_eq!(
            DmIoctl::decode(&b[..307]).unwrap().data,
            [49, 50, 0, 0, 0, 0, 0]
        );
        let spec = DmTargetSpec::decode(&b).unwrap();
        assert_eq!(spec.encode().as_slice(), &b[..40]);
        assert_eq!(spec.target_type[0], 24);
        assert!(DmTargetSpec::decode(&b[..39]).is_none());
        assert_eq!(DmIoctl::zeroed().encode(), [0; 312]);
    }

    #[test]
    fn ioctl_numbers_and_devices() {
        let create = (3u64 << 30) | (312 << 16) | (0xfd << 8) | 3;
        assert_eq!(create, 0xc138fd03);
        assert_eq!(dm_ioctl_nr(create), Some(DM_DEV_CREATE_CMD));
        assert_eq!(DM_GET_TARGET_VERSION_CMD, 17);
        assert_eq!(dm_ioctl_nr(LOOP_CONFIGURE), None);
        assert_eq!(LOOP_CONFIGURE, (0x4c << 8) | 10);
        for (cmd, nr) in [
            (BLKROSET, 93),
            (BLKROGET, 94),
            (BLKGETSIZE, 96),
            (BLKFLSBUF, 97),
            (BLKRASET, 98),
            (BLKRAGET, 99),
            (BLKSSZGET, 104),
            (BLKIOMIN, 120),
            (BLKIOOPT, 121),
            (BLKALIGNOFF, 122),
            (BLKPBSZGET, 123),
        ] {
            assert_eq!(cmd, (0x12 << 8) | nr);
        }
        assert_eq!(BLKBSZGET, (2 << 30) | (8 << 16) | (0x12 << 8) | 112);
        assert_eq!(BLKBSZSET, (1 << 30) | (8 << 16) | (0x12 << 8) | 113);
        assert_eq!(BLKGETSIZE64, (2 << 30) | (8 << 16) | (0x12 << 8) | 114);
        assert_eq!(new_encode_dev(7, 96), 0x760);
        assert_eq!(new_encode_dev(254, 0), 0xfe00);
        assert_eq!(new_encode_dev(0xabc, 0xdef12), 0xdefabc12);
        for dev in [(7, 24), (254, 17), (0xabc, 0xdef12), (0xfff, 0xfffff)] {
            assert_eq!(new_decode_dev(new_encode_dev(dev.0, dev.1)), dev);
        }
    }

    #[test]
    fn strings() {
        let mut p = DmIoctl::zeroed();
        p.set_name("apex");
        p.set_uuid("uuid");
        assert_eq!(p.name_str(), "apex");
        assert_eq!(p.uuid_str(), "uuid");
        p.set_name(&"a".repeat(150));
        p.set_uuid(&"b".repeat(150));
        assert_eq!(p.name_str().len(), 127);
        assert_eq!(p.uuid_str().len(), 128);
        p.set_name("x");
        assert_eq!(p.name[2..], [0; 126]);
        assert_eq!(cstr(b"a\0b"), "a");
        assert_eq!(cstr(&[255, 0]), "");
        assert_eq!(cstr(b"no nul"), "no nul");
    }
}
