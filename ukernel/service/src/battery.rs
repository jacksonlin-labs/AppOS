//! M7-09 (docs/12 §11.2, §6.2; docs/11 F-DEV-01): the guest's battery is the phone's.
//!
//! The shell App reads the host's sticky `ACTION_BATTERY_CHANGED` and sends it over the
//! control channel as the small message `battery` (`appos_proto::battery`: a fixed field
//! set, each value checked; anything else is dropped and counted here, never a panic, and
//! the connection stays). What the guest sees is `/sys/class/power_supply`, a tree only
//! the service fills (`storage.rs`' OWNED: the host's own supplies never show), there from
//! the boot on: `battery/` and the chargers `ac/`, `usb/`, `wireless/`, each file's text
//! `appos_proto::battery::sysfs_text` of the last reading, read-only.
//!
//! The guest side, from the AOSP sources (research/src/aosp, android14-release):
//! - The health HAL (`android.hardware.health-service.example`, `BatteryMonitor`) lists the
//!   directory once, at its init (system_core/healthd/BatteryMonitor.cpp:745–975): a
//!   `type` of `Battery` names the battery and its files by whether they can be read, a
//!   charger type (`Mains`, `USB`, `Wireless`) one charger each. With no battery found it
//!   turns its periodic chores off (`periodic_chores_interval_fast = -1`, :974–975). Hence
//!   the tree from the boot on, with `boot_default`'s values until the App's first message.
//! - Units: `temp` is taken as it is, in tenths of a degree Celsius
//!   (`batteryTemperatureTenthsCelsius = getIntField(temp)`, :414–416); `voltage_now` is
//!   read in µV and divided by 1000 (`batteryVoltageMillivolts = getIntField(...) / 1000`,
//!   :372). Every file is trimmed before it is parsed (`readFromFile`, :286–292).
//! - When it reads again: on every uevent whose message has `SUBSYSTEM=power_supply`
//!   (hardware/interfaces health/utils/libhealthloop/HealthLoop.cpp:126–151,
//!   `UeventEvent` → `ScheduleBatteryUpdate`), and otherwise only on its timers (60 s while
//!   a charger is online, 600 s on battery; utils.cpp:23–25, HealthLoop.cpp:99–119). So
//!   each new reading sends a `change` for each supply (`uevent_io::Uevents::change`):
//!   the supplies are devices of `/devices/virtual/power_supply` without a node (no
//!   MAJOR / MINOR / DEVNAME, as a real power_supply), which ueventd's cold boot also finds.
//!
//! The host's values go nowhere else: the log says how many messages came and were
//! dropped, never what they said.
use crate::bootconfig::copy_text;
use crate::channel::Call;
use crate::shm::NodeAttrs;
use crate::storage::{dents, DirEnt};
use crate::uevent::Device;
use crate::uevent_io::{Uevents, VIRTUAL};
use crate::vfs::{File, OpenFile, Vfs};
use appos_proto::battery::{self as wire, Reading, Supply, SUPPLIES};
use appos_proto::ctl::Header;
use appos_proto::NODE_F_SYNC;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The class directory healthd lists.
pub const CLASS: &str = "/sys/class/power_supply";
const SYSFS_DEV: u64 = 20;
/// Inodes of this tree: clear of uevent_io's (0x30000 up) and storage's.
const INO_BASE: u64 = 0x3b000;
/// Dropped messages logged one by one; past this only the count.
const LOG_DROPS: u64 = 8;

const fn err(e: i32) -> i64 {
    -(e as i64)
}

/// The supply's devpath, under which its uevents go.
pub fn devpath(supply: Supply) -> String {
    format!("{VIRTUAL}/power_supply/{}", supply.name())
}

/// The instance's battery: the last reading and what it was told.
pub struct Battery {
    me: Weak<Battery>,
    reading: Mutex<Reading>,
    uevents: Weak<Uevents>,
    received: AtomicU64,
    dropped: AtomicU64,
}

impl Battery {
    pub fn new(uevents: &Arc<Uevents>) -> Arc<Battery> {
        Arc::new_cyclic(|me| Battery {
            me: me.clone(),
            reading: Mutex::new(Reading::boot_default()),
            uevents: Arc::downgrade(uevents),
            received: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        })
    }

    pub fn reading(&self) -> Reading {
        self.reading.lock().expect("battery").clone()
    }

    /// `(received, dropped)` messages.
    #[allow(dead_code)] // the tests'
    pub fn counts(&self) -> (u64, u64) {
        (self.received.load(Ordering::Relaxed), self.dropped.load(Ordering::Relaxed))
    }

    /// One `battery` message of the App's. A good one replaces the reading and tells
    /// healthd; any other is dropped and counted.
    pub fn receive(&self, header: &Header) {
        match wire::parse(header) {
            Ok(reading) => {
                let n = self.received.fetch_add(1, Ordering::Relaxed) + 1;
                let changed = {
                    let mut now = self.reading.lock().expect("battery");
                    let changed = *now != reading;
                    *now = reading;
                    changed
                };
                if n == 1 {
                    eprintln!("appos-kernel: battery: the App's first reading");
                }
                if changed {
                    self.changed();
                }
            }
            Err(bad) => {
                let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= LOG_DROPS {
                    eprintln!("appos-kernel: battery: dropped a message ({}), {n} so far", bad.name());
                }
            }
        }
    }

    /// A `change` of each supply: healthd reads them all again.
    fn changed(&self) {
        if let Some(uevents) = self.uevents.upgrade() {
            for supply in SUPPLIES {
                uevents.change(&devpath(supply));
            }
        }
    }

    /// The tree and the devices, at the instance's start.
    pub fn register(&self, vfs: &Vfs, uevents: &Uevents) {
        let mut ino = INO_BASE;
        let mut next = || {
            ino += 1;
            ino
        };
        let class = next();
        let names: Vec<DirEnt> = SUPPLIES.iter().map(|s| DirEnt::new(s.name(), class + 1, libc::DT_DIR)).collect();
        Self::dir(vfs, CLASS.into(), class, names);
        for supply in SUPPLIES {
            let base = format!("{CLASS}/{}", supply.name());
            let dir = next();
            let files: Vec<DirEnt> = supply.attrs().iter().map(|a| DirEnt::new(a, dir + 1, libc::DT_REG)).collect();
            Self::dir(vfs, base.clone(), dir, files);
            for &attr in supply.attrs() {
                let attrs = NodeAttrs {
                    path: format!("{base}/{attr}"),
                    link: None,
                    mode: libc::S_IFREG | 0o444,
                    rdev: 0,
                    uid: 0,
                    gid: 0,
                    flags: NODE_F_SYNC,
                    dev: SYSFS_DEV,
                    ino: next(),
                    size: 4096,
                };
                let me = self.me.clone();
                let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
                    Ok(Arc::new(AttrFile { battery: me.clone(), supply, attr }))
                };
                if let Err(e) = vfs.register(&attrs, Arc::new(open)) {
                    eprintln!("appos-kernel: sysfs {base}/{attr}: {e:?}");
                }
            }
            uevents.add(Device {
                devpath: devpath(supply),
                subsystem: "power_supply".into(),
                major: 0,
                minor: 0,
                devname: String::new(),
                devmode: None,
                devtype: None,
            });
        }
    }

    fn dir(vfs: &Vfs, path: String, ino: u64, mut names: Vec<DirEnt>) {
        let attrs = NodeAttrs {
            path,
            link: None,
            mode: libc::S_IFDIR | 0o755,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: SYSFS_DEV,
            ino,
            size: 0,
        };
        names.splice(0..0, [DirEnt::new(".", ino, libc::DT_DIR), DirEnt::new("..", ino, libc::DT_DIR)]);
        let entries: Arc<[DirEnt]> = names.into();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(Dir(entries.clone()))) };
        if let Err(e) = vfs.register(&attrs, Arc::new(open)) {
            eprintln!("appos-kernel: sysfs {}: {e:?}", attrs.path);
        }
    }
}

/// One file of a supply: the last reading's text, whenever it is read.
struct AttrFile {
    battery: Weak<Battery>,
    supply: Supply,
    attr: &'static str,
}

impl File for AttrFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let battery = self.battery.upgrade().ok_or(err(libc::ENODEV))?;
        let text = wire::sysfs_text(&battery.reading(), self.supply, self.attr).unwrap_or_default();
        Ok(copy_text(text.as_bytes(), pos, out))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EACCES))
    }
    fn size(&self) -> u64 {
        4096
    }
}

struct Dir(Arc<[DirEnt]>);

impl File for Dir {
    fn read(&self, _of: &OpenFile, _call: &Call, _pos: u64, _out: &mut [u8]) -> Result<usize, i64> {
        Err(err(libc::EISDIR))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EBADF))
    }
    fn getdents(&self, _of: &OpenFile, call: &Call, pos: &mut u64, addr: u64, size: u64) -> i64 {
        let was = *pos;
        let bytes = match dents(&self.0, pos, size as usize) {
            Ok(bytes) => bytes,
            Err(errno) => return err(errno),
        };
        match call.write_mem(addr, &bytes) {
            Ok(()) => bytes.len() as i64,
            Err(errno) => {
                *pos = was;
                errno
            }
        }
    }
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_proto::battery::{Health, Plugged, Status};
    use appos_proto::ctl::Value;

    fn battery() -> (Arc<Uevents>, Arc<Battery>) {
        let vfs = Vfs::new(false).expect("vfs");
        let uevents = Uevents::new(vfs.clone());
        let battery = Battery::new(&uevents);
        battery.register(&vfs, &uevents);
        (uevents, battery)
    }

    fn charging() -> Reading {
        Reading {
            level: 77,
            status: Status::Charging,
            health: Health::Good,
            plugged: Plugged::Usb,
            temp: 312,
            voltage: 4100,
            technology: "Li-ion".into(),
        }
    }

    #[test]
    fn starts_with_the_boot_default_and_takes_good_messages() {
        let (_uevents, battery) = battery();
        assert_eq!(battery.reading(), Reading::boot_default());
        battery.receive(&wire::event(&charging()));
        assert_eq!(battery.reading(), charging());
        assert_eq!(battery.counts(), (1, 0));
    }

    #[test]
    fn drops_and_counts_bad_messages() {
        let (_uevents, battery) = battery();
        battery.receive(&wire::event(&charging()));
        let mut bad = wire::event(&charging());
        for (k, v) in bad.fields.iter_mut() {
            if k == "level" {
                *v = Value::Int(101);
            }
        }
        battery.receive(&bad);
        battery.receive(&Header::event("battery", vec![]));
        battery.receive(&Header::event("hello", vec![]));
        assert_eq!(battery.reading(), charging());
        assert_eq!(battery.counts(), (1, 3));
    }

    #[test]
    fn supplies_are_devices_without_a_node() {
        let (uevents, _battery) = battery();
        let _ = uevents;
        let dev = Device {
            devpath: devpath(Supply::Battery),
            subsystem: "power_supply".into(),
            major: 0,
            minor: 0,
            devname: String::new(),
            devmode: None,
            devtype: None,
        };
        assert_eq!(dev.devpath, "/devices/virtual/power_supply/battery");
        assert!(dev.env().is_empty());
        let msg = crate::uevent::encode(crate::uevent::Action::Change, &dev, &[], 7);
        assert_eq!(
            msg,
            b"change@/devices/virtual/power_supply/battery\0ACTION=change\0\
DEVPATH=/devices/virtual/power_supply/battery\0SUBSYSTEM=power_supply\0SEQNUM=7\0"
                .to_vec()
        );
    }
}
