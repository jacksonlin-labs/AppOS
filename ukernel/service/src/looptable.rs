//! Backings are returned to the caller so last-close teardown needs no I/O here.

use crate::blockabi::*;
use std::collections::BTreeMap;

pub const LOOP_MAJOR: u32 = 7;
pub const PART_SHIFT: u32 = 3;

#[derive(Debug)]
pub struct Backing<B> {
    pub file: B,
    pub dev: u64,
    pub ino: u64,
    pub rdev: u64,
    pub size: u64,
    pub mode: u32,
    pub writable: bool,
    pub direct: bool,
}

#[derive(Debug)]
pub struct Bound<B> {
    pub backing: Backing<B>,
    pub offset: u64,
    pub sizelimit: u64,
    pub flags: u32,
    pub file_name: [u8; 64],
    pub block_size: u32,
}

impl<B> Bound<B> {
    pub fn size(&self) -> u64 {
        let available = self.backing.size.saturating_sub(self.offset);
        let size = if self.sizelimit == 0 {
            available
        } else {
            available.min(self.sizelimit)
        };
        // The kernel publishes capacity in whole 512-byte sectors.
        size & !511
    }

    pub fn read_only(&self) -> bool {
        self.flags & LO_FLAGS_READ_ONLY != 0
    }

    fn update_dio(&mut self, requested: bool) {
        if requested && self.block_size >= 4096 && self.offset % 4096 == 0 {
            self.flags |= LO_FLAGS_DIRECT_IO;
        } else {
            self.flags &= !LO_FLAGS_DIRECT_IO;
        }
    }
}

struct Device<B> {
    openers: u32,
    bound: Option<Bound<B>>,
}

pub struct LoopTable<B> {
    devices: BTreeMap<u32, Device<B>>,
}

fn validate_info(info: &LoopInfo64) -> Result<(), i32> {
    if info.encrypt_key_size > LO_KEY_SIZE as u32 || info.encrypt_type != LO_CRYPT_NONE {
        return Err(libc::EINVAL);
    }
    if info.offset > i64::MAX as u64 || info.sizelimit > i64::MAX as u64 {
        return Err(libc::EOVERFLOW);
    }
    Ok(())
}

fn validate_block_size(size: u64) -> Result<(), i32> {
    if !(512..=4096).contains(&size) || !size.is_power_of_two() {
        Err(libc::EINVAL)
    } else {
        Ok(())
    }
}

impl<B> LoopTable<B> {
    pub fn new(preallocate: u32) -> Self {
        Self {
            devices: (0..preallocate)
                .map(|id| {
                    (
                        id,
                        Device {
                            openers: 0,
                            bound: None,
                        },
                    )
                })
                .collect(),
        }
    }

    pub fn ids(&self) -> Vec<u32> {
        self.devices.keys().copied().collect()
    }
    pub fn exists(&self, id: u32) -> bool {
        self.devices.contains_key(&id)
    }
    pub fn bound(&self, id: u32) -> Option<&Bound<B>> {
        self.devices.get(&id)?.bound.as_ref()
    }
    pub fn openers(&self, id: u32) -> u32 {
        self.devices.get(&id).map_or(0, |d| d.openers)
    }

    fn free_id(&self) -> u32 {
        let mut free = 0;
        for &id in self.devices.keys() {
            if id != free {
                break;
            }
            free += 1;
        }
        free
    }

    pub fn ctl_add(&mut self, id: i64) -> Result<u32, i32> {
        let id = if id < 0 {
            self.free_id()
        } else {
            u32::try_from(id)
                .ok()
                .filter(|&v| v < i32::MAX as u32)
                .ok_or(libc::EINVAL)?
        };
        if self.exists(id) {
            return Err(libc::EEXIST);
        }
        self.devices.insert(
            id,
            Device {
                openers: 0,
                bound: None,
            },
        );
        Ok(id)
    }

    pub fn ctl_remove(&mut self, id: i64) -> Result<u32, i32> {
        if id < 0 {
            return Err(libc::EINVAL);
        }
        let id = u32::try_from(id).map_err(|_| libc::ENODEV)?;
        let d = self.devices.get(&id).ok_or(libc::ENODEV)?;
        if d.bound.is_some() || d.openers != 0 {
            return Err(libc::EBUSY);
        }
        self.devices.remove(&id);
        Ok(id)
    }

    pub fn ctl_get_free(&mut self) -> (u32, bool) {
        if let Some((&id, _)) = self.devices.iter().find(|(_, d)| d.bound.is_none()) {
            return (id, false);
        }
        let id = self.free_id();
        self.devices.insert(
            id,
            Device {
                openers: 0,
                bound: None,
            },
        );
        (id, true)
    }

    pub fn open(&mut self, id: u32) -> Result<(), i32> {
        let d = self.devices.get_mut(&id).ok_or(libc::ENXIO)?;
        d.openers = d.openers.checked_add(1).ok_or(libc::EBUSY)?;
        Ok(())
    }

    pub fn release(&mut self, id: u32) -> Option<Bound<B>> {
        let d = self.devices.get_mut(&id)?;
        if d.openers == 0 {
            return None;
        }
        d.openers -= 1;
        if d.openers == 0
            && d.bound
                .as_ref()
                .is_some_and(|b| b.flags & LO_FLAGS_AUTOCLEAR != 0)
        {
            d.bound.take()
        } else {
            None
        }
    }

    pub fn configure(
        &mut self,
        id: u32,
        backing: Backing<B>,
        cfg: &LoopConfig,
        opened_writable: bool,
    ) -> Result<(), (i32, Backing<B>)> {
        let result = (|| {
            let d = self.devices.get(&id).ok_or(libc::ENXIO)?;
            if d.bound.is_some() {
                return Err(libc::EBUSY);
            }
            if !matches!(backing.mode & 0o170000, 0o100000 | 0o060000) {
                return Err(libc::EINVAL);
            }
            if cfg.info.flags & !LOOP_CONFIGURE_SETTABLE_FLAGS != 0 {
                return Err(libc::EINVAL);
            }
            if cfg.block_size != 0 {
                validate_block_size(cfg.block_size as u64)?;
            }
            validate_info(&cfg.info)
        })();
        if let Err(e) = result {
            return Err((e, backing));
        }
        let block_size = if cfg.block_size != 0 {
            cfg.block_size
        } else if backing.direct {
            4096
        } else {
            512
        };
        let mut flags = cfg.info.flags | LO_FLAGS_PARTSCAN;
        if !backing.writable || !opened_writable {
            flags |= LO_FLAGS_READ_ONLY;
        }
        let dio = backing.direct || flags & LO_FLAGS_DIRECT_IO != 0;
        let mut bound = Bound {
            backing,
            offset: cfg.info.offset,
            sizelimit: cfg.info.sizelimit,
            flags,
            file_name: cfg.info.file_name,
            block_size,
        };
        bound.file_name[LO_NAME_SIZE - 1] = 0;
        bound.update_dio(dio);
        self.devices.get_mut(&id).unwrap().bound = Some(bound);
        Ok(())
    }

    pub fn clr_fd(&mut self, id: u32) -> Result<Option<Bound<B>>, i32> {
        let d = self.devices.get_mut(&id).ok_or(libc::ENXIO)?;
        let b = d.bound.as_mut().ok_or(libc::ENXIO)?;
        if d.openers > 1 {
            b.flags |= LO_FLAGS_AUTOCLEAR;
            Ok(None)
        } else {
            Ok(d.bound.take())
        }
    }

    pub fn set_status(&mut self, id: u32, info: &LoopInfo64) -> Result<(), i32> {
        let b = self
            .devices
            .get_mut(&id)
            .and_then(|d| d.bound.as_mut())
            .ok_or(libc::ENXIO)?;
        validate_info(info)?;
        let previous = b.flags;
        b.offset = info.offset;
        b.sizelimit = info.sizelimit;
        b.file_name = info.file_name;
        b.file_name[LO_NAME_SIZE - 1] = 0;
        b.flags = (info.flags & LOOP_SET_STATUS_SETTABLE_FLAGS)
            | (previous & !LOOP_SET_STATUS_SETTABLE_FLAGS)
            | (previous & !LOOP_SET_STATUS_CLEARABLE_FLAGS);
        b.update_dio(previous & LO_FLAGS_DIRECT_IO != 0);
        Ok(())
    }

    pub fn get_status(&self, id: u32) -> Result<LoopInfo64, i32> {
        let b = self.bound(id).ok_or(libc::ENXIO)?;
        let mut info = LoopInfo64::zeroed();
        info.device = b.backing.dev;
        info.inode = b.backing.ino;
        info.rdevice = b.backing.rdev;
        info.number = id;
        info.offset = b.offset;
        info.sizelimit = b.sizelimit;
        info.flags = b.flags;
        info.file_name = b.file_name;
        // This kernel never stores lo_crypt_name, even though apexd supplies it.
        Ok(info)
    }

    pub fn set_block_size(&mut self, id: u32, size: u64) -> Result<(), i32> {
        let b = self
            .devices
            .get_mut(&id)
            .and_then(|d| d.bound.as_mut())
            .ok_or(libc::ENXIO)?;
        validate_block_size(size)?;
        if b.block_size != size as u32 {
            b.block_size = size as u32;
            b.update_dio(b.backing.direct || b.flags & LO_FLAGS_DIRECT_IO != 0);
        }
        Ok(())
    }

    pub fn set_direct_io(&mut self, id: u32, on: bool) -> Result<(), i32> {
        let b = self
            .devices
            .get_mut(&id)
            .and_then(|d| d.bound.as_mut())
            .ok_or(libc::ENXIO)?;
        b.update_dio(on);
        if (b.flags & LO_FLAGS_DIRECT_IO != 0) == on {
            Ok(())
        } else {
            Err(libc::EINVAL)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backing() -> Backing<&'static str> {
        Backing {
            file: "payload",
            dev: new_encode_dev(8, 1),
            ino: 42,
            rdev: 0,
            size: 32768,
            mode: 0o100644,
            writable: true,
            direct: false,
        }
    }
    fn config() -> LoopConfig {
        LoopConfig {
            fd: 17,
            block_size: 0,
            info: LoopInfo64::zeroed(),
        }
    }

    #[test]
    fn configure_bad_order() {
        let mut t = LoopTable::new(2);
        let cfg = config();
        t.configure(0, backing(), &cfg, true).unwrap();
        let mut directory = backing();
        directory.mode = 0o040755;
        let mut bad = cfg.clone();
        bad.info.flags = !LOOP_CONFIGURE_SETTABLE_FLAGS;
        assert_eq!(
            t.configure(0, directory, &bad, true).unwrap_err().0,
            libc::EBUSY
        );
        let mut directory = backing();
        directory.mode = 0o040755;
        let (e, returned) = t.configure(1, directory, &cfg, true).unwrap_err();
        assert_eq!(e, libc::EINVAL);
        assert_eq!(returned.file, "payload");
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EINVAL
        );
        bad = cfg.clone();
        bad.block_size = 1000;
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EINVAL
        );
        bad = cfg.clone();
        bad.info.encrypt_type = LO_CRYPT_XOR;
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EINVAL
        );
        bad.info.encrypt_type = LO_CRYPT_CRYPTOAPI;
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EINVAL
        );
        bad = cfg.clone();
        bad.info.encrypt_key_size = 33;
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EINVAL
        );
        bad = cfg;
        bad.info.offset = u64::MAX;
        assert_eq!(
            t.configure(1, backing(), &bad, true).unwrap_err().0,
            libc::EOVERFLOW
        );
        assert!(t.bound(1).is_none());
    }

    #[test]
    fn status_reads_back() {
        let mut t = LoopTable::new(2);
        let mut cfg = config();
        cfg.info.offset = 4096;
        cfg.info.sizelimit = 8192;
        cfg.info.flags = LO_FLAGS_AUTOCLEAR;
        cfg.info.file_name[..4].copy_from_slice(b"apex");
        cfg.info.crypt_name.fill(b'x');
        t.configure(0, backing(), &cfg, false).unwrap();
        let info = t.get_status(0).unwrap();
        assert_eq!((info.offset, info.sizelimit), (4096, 8192));
        assert_eq!(info.file_name, cfg.info.file_name);
        assert_eq!(
            info.flags,
            LO_FLAGS_AUTOCLEAR | LO_FLAGS_READ_ONLY | LO_FLAGS_PARTSCAN
        );
        assert_eq!(
            (info.device, info.inode, info.rdevice, info.number),
            (0x801, 42, 0, 0)
        );
        assert_eq!(info.crypt_name, [0; 64]);
        assert_eq!(info.encrypt_key, [0; 32]);
        assert_eq!(t.get_status(1), Err(libc::ENXIO));
        let mut update = LoopInfo64::zeroed();
        update.offset = 512;
        update.file_name.fill(b'a');
        update.flags = LO_FLAGS_DIRECT_IO | 0x80000000;
        t.set_status(0, &update).unwrap();
        let info = t.get_status(0).unwrap();
        assert_eq!(info.flags, LO_FLAGS_READ_ONLY | LO_FLAGS_PARTSCAN);
        assert_eq!(info.offset, 512);
        assert_eq!(info.file_name[63], 0);
        let before = info.clone();
        update.sizelimit = u64::MAX;
        assert_eq!(t.set_status(0, &update), Err(libc::EOVERFLOW));
        assert_eq!(t.get_status(0).unwrap(), before);
        let mut b = backing();
        b.writable = false;
        t.configure(1, b, &config(), true).unwrap();
        assert!(t.bound(1).unwrap().read_only());
    }

    #[test]
    fn autoclear_on_last_release() {
        let mut t = LoopTable::new(1);
        let mut cfg = config();
        cfg.info.flags = LO_FLAGS_AUTOCLEAR;
        t.open(0).unwrap();
        t.open(0).unwrap();
        t.configure(0, backing(), &cfg, true).unwrap();
        assert!(t.release(0).is_none());
        assert_eq!(t.openers(0), 1);
        assert!(t.bound(0).is_some());
        assert_eq!(t.release(0).unwrap().backing.file, "payload");
        assert_eq!(t.openers(0), 0);
        assert!(t.bound(0).is_none());
        assert_eq!(t.ctl_get_free(), (0, false));
        assert!(t.release(0).is_none());
    }

    #[test]
    fn clr_fd_with_other_openers_defers() {
        let mut t = LoopTable::new(1);
        t.open(0).unwrap();
        t.open(0).unwrap();
        t.configure(0, backing(), &config(), true).unwrap();
        assert!(t.clr_fd(0).unwrap().is_none());
        assert_ne!(t.get_status(0).unwrap().flags & LO_FLAGS_AUTOCLEAR, 0);
        assert!(t.release(0).is_none());
        assert!(t.release(0).is_some());
        assert_eq!(t.clr_fd(0).unwrap_err(), libc::ENXIO);
        t.configure(0, backing(), &config(), true).unwrap();
        t.open(0).unwrap();
        assert!(t.clr_fd(0).unwrap().is_some());
        assert_eq!(t.openers(0), 1);
    }

    #[test]
    fn ctl_add_remove_get_free() {
        let mut t = LoopTable::new(2);
        assert_eq!(t.ids(), vec![0, 1]);
        assert!(!t.exists(2));
        assert_eq!(t.ctl_add(0), Err(libc::EEXIST));
        assert_eq!(t.ctl_remove(9), Err(libc::ENODEV));
        assert_eq!(t.ctl_remove(-1), Err(libc::EINVAL));
        assert_eq!(t.open(9), Err(libc::ENXIO));
        t.open(0).unwrap();
        assert_eq!(t.ctl_remove(0), Err(libc::EBUSY));
        assert_eq!(t.ctl_get_free(), (0, false));
        t.release(0);
        t.configure(0, backing(), &config(), true).unwrap();
        assert_eq!(t.ctl_remove(0), Err(libc::EBUSY));
        t.configure(1, backing(), &config(), true).unwrap();
        assert_eq!(t.ctl_get_free(), (2, true));
        assert_eq!(t.ctl_remove(2), Ok(2));
        assert_eq!(t.ctl_add(-1), Ok(2));
        assert_eq!(t.ctl_add(4), Ok(4));
        assert_eq!(t.ctl_add(-9), Ok(3));
    }

    #[test]
    fn sizelimit_and_file_size() {
        let mut t = LoopTable::new(1);
        let mut cfg = config();
        cfg.info.offset = 4096;
        t.configure(0, backing(), &cfg, true).unwrap();
        assert_eq!(t.bound(0).unwrap().size(), 28672);
        for (offset, limit, expected) in [
            (4096, 8192, 8192),
            (4096, 65536, 28672),
            (32769, 0, 0),
            (32768, 512, 0),
            (1, 1000, 512),
        ] {
            cfg.info.offset = offset;
            cfg.info.sizelimit = limit;
            t.set_status(0, &cfg.info).unwrap();
            assert_eq!(t.bound(0).unwrap().size(), expected);
        }
    }

    #[test]
    fn direct_io_rules() {
        let mut t = LoopTable::new(1);
        let mut cfg = config();
        cfg.info.flags = LO_FLAGS_DIRECT_IO;
        t.configure(0, backing(), &cfg, true).unwrap();
        assert_eq!(t.bound(0).unwrap().block_size, 512);
        assert_eq!(t.get_status(0).unwrap().flags & LO_FLAGS_DIRECT_IO, 0);
        assert_eq!(t.set_direct_io(0, true), Err(libc::EINVAL));
        t.set_block_size(0, 4096).unwrap();
        t.set_direct_io(0, true).unwrap();
        assert_ne!(t.get_status(0).unwrap().flags & LO_FLAGS_DIRECT_IO, 0);
        cfg.info.offset = 512;
        t.set_status(0, &cfg.info).unwrap();
        assert_eq!(t.set_direct_io(0, true), Err(libc::EINVAL));
        t.set_direct_io(0, false).unwrap();
        t.clr_fd(0).unwrap();
        cfg.info.offset = 4096;
        cfg.info.flags = 0;
        let mut b = backing();
        b.direct = true;
        t.configure(0, b, &cfg, true).unwrap();
        assert_eq!(t.bound(0).unwrap().block_size, 4096);
        assert_ne!(t.get_status(0).unwrap().flags & LO_FLAGS_DIRECT_IO, 0);
        t.set_direct_io(0, false).unwrap();
        t.set_block_size(0, 512).unwrap();
        t.set_block_size(0, 4096).unwrap();
        assert_ne!(t.get_status(0).unwrap().flags & LO_FLAGS_DIRECT_IO, 0);
        for size in [0, 511, 1000, 8192, 1u64 << 32] {
            assert_eq!(t.set_block_size(0, size), Err(libc::EINVAL));
        }
        t.clr_fd(0).unwrap();
        assert_eq!(t.set_block_size(0, 1000), Err(libc::ENXIO));
        assert_eq!(t.set_direct_io(0, true), Err(libc::ENXIO));
    }
}
