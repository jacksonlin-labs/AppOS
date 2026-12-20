//! virtio-input evdev (M4-01): `/dev/input/eventN` (13:64+N) as the reference AVD's
//! kernel serves them to EventHub, and `/proc/bus/input/devices`.
//!
//! The interface other modules use is fixed here; the device model behind it is the
//! card's delegated part.
//!
//! - Devices: the three of `research/capture/avd-api34-20261105-193305/input-devices.txt`
//!   that display 0 needs, with their AVD minors: event0 `gpio-keys`, event1
//!   `virtio_input_multi_touch_1`, event12 `qwerty2`. multi_touch_2..11 serve the
//!   emulator's secondary displays and are left out.
//! - `Input::register` makes, for each device, a vfs node for `/dev/input/eventN`
//!   (S_IFCHR 0660 root:input, NODE_F_SYNC | NODE_F_POLL_IDLE: reads answer, and the
//!   placeholder is readable only while the client has events) found by rdev, the uevent ueventd turns
//!   into that node, and the text node `/proc/bus/input/devices`.
//! - `Input::inject` is the one way events come in: the App's touches and keys over the
//!   gfx CONTROL wire (`gfxhost.rs`, APPOS_GFX_REC_INPUT, one batch per SYN_REPORT),
//!   and APPOS_TEST_INPUT under `--test-ops`. A batch goes to every open client at
//!   once, stamped with each client's clock (EVIOCSCLOCKID) at the time of the call.

use crate::channel::{Call, Wait};
use crate::shm::NodeAttrs;
use crate::uevent::Device as UeventDevice;
use crate::uevent_io::Uevents;
use crate::vfs::{File, OpenFile, Vfs};
use appos_proto::{NODE_F_POLL_IDLE, NODE_F_SYNC};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub const INPUT_MAJOR: u32 = 13;
pub const EVDEV_MINOR_BASE: u32 = 64;
/// Indices N of `/dev/input/eventN`.
pub const GPIO_KEYS: u32 = 0;
pub const TOUCH: u32 = 1;
pub const KEYBOARD: u32 = 12;
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_ABS: u16 = 3;
pub const EV_SW: u16 = 5;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;
const EV_REP: u16 = 0x14;
const ABS_MT_SLOT: usize = 0x2f;
const ABS_MT_FIRST: usize = 0x30;
const ABS_MT_LAST: usize = 0x3b;
const ABS_MT_TRACKING_ID: usize = 0x39;
const SLOTS: usize = 10;
const QUEUE_CAP: usize = 2048;
const EVENT_SIZE: usize = 24;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// What a guest reads, less the time `inject` stamps on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub ty: u16,
    pub code: u16,
    pub value: i32,
}

struct Description {
    index: u32,
    name: &'static str,
    phys: &'static str,
    uniq: Option<&'static str>,
    sysfs: &'static str,
    handlers: &'static str,
    id: [u16; 4],
    ev: u64,
    key: [u64; 12],
    abs: u64,
    sw: u64,
    led: u64,
}

static DEVICES: [Description; 3] = [
    Description {
        index: GPIO_KEYS,
        name: "gpio-keys",
        phys: "gpio-keys/input0",
        uniq: None,
        sysfs: "/devices/platform/gpio-keys/input/input0",
        handlers: "event0",
        id: [0x19, 1, 1, 0x100],
        ev: 3,
        key: [0, 1 << 52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        abs: 0,
        sw: 0,
        led: 0,
    },
    Description {
        index: TOUCH,
        name: "virtio_input_multi_touch_1",
        phys: "virtio10/input0",
        uniq: Some(""),
        sysfs: "/devices/platform/3f000000.pcie/pci0000:00/0000:00:04.0/virtio10/input/input1",
        handlers: "event1",
        id: [6, 0, 0, 0],
        ev: 0x2b,
        key: [0, 0, 0, 0, 0, 0x802, 0, 0, 0, 0, 0, 0],
        abs: 0x06f3800000000007,
        sw: 1,
        led: 0,
    },
    Description {
        index: KEYBOARD,
        name: "qwerty2",
        phys: "virtio21/input0",
        uniq: Some(""),
        sysfs: "/devices/platform/3f000000.pcie/pci0000:00/0000:00:10.0/virtio21/input/input12",
        handlers: "leds event12",
        id: [6, 0x627, 1, 1],
        ev: 0x120003,
        key: [
            0xfffffffffffffffe,
            0xf3beffff1bcfffff,
            0x3078f900dfff,
            0x10001e702000000,
            0,
            0x10000000000000,
            0x8000,
            0x30,
            0,
            0x7f0,
            0,
            0,
        ],
        abs: 0,
        sw: 0,
        led: 7,
    },
];

fn bitmap_max(ty: u32) -> Result<usize, i64> {
    Ok(match ty {
        0 => 0x1f,
        1 => 0x2ff,
        2 => 0x0f,
        3 => 0x3f,
        4 => 0x07,
        5 => 0x10,
        0x11 => 0x0f,
        0x12 => 0x07,
        0x15 => 0x7f,
        _ => return Err(err(libc::EINVAL)),
    })
}

/// Native 64-bit unsigned-long bitmap lengths, including zero padding.
fn bitmap_len(ty: u32) -> Result<usize, i64> {
    Ok((bitmap_max(ty)? + 64) / 64 * 8)
}

fn words_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|v| v.to_le_bytes()).collect()
}

impl Description {
    fn has(&self, ty: u16) -> bool {
        self.ev & (1 << ty) != 0
    }
    fn bits(&self, ty: u32) -> Result<Vec<u8>, i64> {
        let n = bitmap_len(ty)?;
        let mut bytes = match ty {
            0 => words_bytes(&[self.ev]),
            1 => words_bytes(&self.key),
            3 => words_bytes(&[self.abs]),
            5 => words_bytes(&[self.sw]),
            0x11 => words_bytes(&[self.led]),
            _ => vec![0; n],
        };
        bytes.resize(n, 0);
        Ok(bytes)
    }
}

fn bitmap_text(words: &[u64]) -> String {
    let last = words.iter().rposition(|&v| v != 0).unwrap_or(0);
    words[..=last]
        .iter()
        .rev()
        .map(|v| format!("{v:x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn proc_text() -> String {
    let mut out = String::new();
    for d in &DEVICES {
        let [bus, vendor, product, version] = d.id;
        out.push_str(&format!(
            "I: Bus={bus:04x} Vendor={vendor:04x} Product={product:04x} Version={version:04x}\n\
             N: Name=\"{}\"\nP: Phys={}\nS: Sysfs={}\nU: Uniq={}\nH: Handlers={} \nB: PROP=0\nB: EV={:x}\n",
            d.name, d.phys, d.sysfs, d.uniq.unwrap_or(""), d.handlers, d.ev));
        for (ty, name) in [
            (1, "KEY"),
            (2, "REL"),
            (3, "ABS"),
            (4, "MSC"),
            (0x11, "LED"),
            (0x12, "SND"),
            (0x15, "FF"),
            (5, "SW"),
        ] {
            if d.has(ty) {
                let bytes = d.bits(ty as u32).expect("capability type");
                let words: Vec<u64> = bytes
                    .chunks_exact(8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .collect();
                out.push_str(&format!("B: {name}={}\n", bitmap_text(&words)));
            }
        }
        out.push('\n');
    }
    out
}

struct State {
    key: [u64; 12],
    sw: u64,
    led: u64,
    snd: u64,
    abs: [[i32; 6]; 64],
    slots: [[i32; 12]; SLOTS],
    rep: [u32; 2],
    clients: Vec<Weak<Client>>,
    next_client: u64,
    grab: Option<u64>,
}

fn set_bit(words: &mut [u64], code: u16, on: bool) {
    if let Some(word) = words.get_mut(code as usize / 64) {
        let bit = 1 << (code % 64);
        if on {
            *word |= bit;
        } else {
            *word &= !bit;
        }
    }
}

impl State {
    fn new(d: &Description) -> Self {
        let mut abs = [[0; 6]; 64];
        // 推断：goldfish 模拟器 multi-touch 常量；采集只显示 value=0, min=0。
        if d.has(EV_ABS) {
            for (axis, max) in [
                (0, 32767),
                (1, 32767),
                (2, 32767),
                (0x2f, 9),
                (0x30, 32767),
                (0x31, 32767),
                (0x34, 90),
                (0x35, 32767),
                (0x36, 32767),
                (0x37, 15),
                (0x39, 65535),
                (0x3a, 1024),
            ] {
                abs[axis][2] = max;
            }
        }
        let mut slots = [[0; 12]; SLOTS];
        for slot in &mut slots {
            slot[ABS_MT_TRACKING_ID - ABS_MT_FIRST] = -1;
        }
        Self {
            key: [0; 12],
            sw: 0,
            led: 0,
            snd: 0,
            abs,
            slots,
            rep: [250, 33],
            clients: Vec::new(),
            next_client: 0,
            grab: None,
        }
    }

    fn update(&mut self, e: Event) {
        match e.ty {
            EV_KEY if (0..=2).contains(&e.value) => set_bit(&mut self.key, e.code, e.value != 0),
            EV_SW => set_bit(std::slice::from_mut(&mut self.sw), e.code, e.value != 0),
            EV_LED => set_bit(std::slice::from_mut(&mut self.led), e.code, e.value != 0),
            EV_SND => set_bit(std::slice::from_mut(&mut self.snd), e.code, e.value != 0),
            EV_ABS => {
                let code = e.code as usize;
                if code == ABS_MT_SLOT {
                    if (0..SLOTS as i32).contains(&e.value) {
                        self.abs[code][0] = e.value;
                    }
                } else if (ABS_MT_FIRST..=ABS_MT_LAST).contains(&code) {
                    self.slots[self.abs[ABS_MT_SLOT][0] as usize][code - ABS_MT_FIRST] = e.value;
                } else if code < self.abs.len() {
                    self.abs[code][0] = e.value;
                }
            }
            _ => {}
        }
    }

    fn grab(&mut self, id: u64, take: bool) -> Result<(), i64> {
        if take {
            if self.grab.is_some() {
                return Err(err(libc::EBUSY));
            }
            self.grab = Some(id);
        } else {
            if self.grab != Some(id) {
                return Err(err(libc::EINVAL));
            }
            self.grab = None;
        }
        Ok(())
    }

    fn emit(&mut self, events: &[Event]) {
        for &event in events {
            self.update(event);
        }
        self.clients.retain(|weak| {
            let Some(client) = weak.upgrade() else {
                return false;
            };
            if self.grab.is_none() || self.grab == Some(client.id) {
                client.state.lock().expect("evdev client").enqueue(events);
            }
            true
        });
    }
}

struct Device {
    desc: &'static Description,
    state: Mutex<State>,
}
impl Device {
    fn open(self: &Arc<Self>, flags: u32) -> Arc<Client> {
        let mut state = self.state.lock().expect("evdev device");
        state.next_client += 1;
        let client = Arc::new(Client {
            device: self.clone(),
            id: state.next_client,
            nonblock: flags & libc::O_NONBLOCK as u32 != 0,
            state: Mutex::new(ClientState {
                queue: VecDeque::new(),
                clock: libc::CLOCK_REALTIME,
                revoked: false,
                of: Weak::new(),
                masks: HashMap::new(),
            }),
            pending: Mutex::new(Vec::new()),
        });
        state.clients.push(Arc::downgrade(&client));
        client
    }
}

#[derive(Clone, Copy, Debug)]
struct Stamped {
    sec: i64,
    usec: i64,
    event: Event,
}
impl Stamped {
    fn encode(self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.usec.to_le_bytes());
        out[16..18].copy_from_slice(&self.event.ty.to_le_bytes());
        out[18..20].copy_from_slice(&self.event.code.to_le_bytes());
        out[20..24].copy_from_slice(&self.event.value.to_le_bytes());
    }
}

struct ClientState {
    queue: VecDeque<Stamped>,
    clock: libc::clockid_t,
    revoked: bool,
    of: Weak<OpenFile>,
    masks: HashMap<u32, Vec<u8>>,
}
fn bit(bytes: &[u8], code: u16) -> bool {
    bytes
        .get(code as usize / 8)
        .is_some_and(|b| b & (1 << (code % 8)) != 0)
}
impl ClientState {
    fn enqueue(&mut self, events: &[Event]) {
        if self.revoked {
            return;
        }
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::clock_gettime(self.clock, &mut ts);
        }
        for &event in events {
            if self.masks.get(&0).is_some_and(|m| !bit(m, event.ty))
                || (event.ty != 0
                    && self
                        .masks
                        .get(&(event.ty as u32))
                        .is_some_and(|m| !bit(m, event.code)))
            {
                continue;
            }
            let stamped = Stamped {
                sec: ts.tv_sec,
                usec: ts.tv_nsec / 1000,
                event,
            };
            if self.queue.len() == QUEUE_CAP {
                self.queue.clear();
                self.queue.push_back(Stamped {
                    event: Event {
                        ty: EV_SYN,
                        code: SYN_DROPPED,
                        value: 0,
                    },
                    ..stamped
                });
            }
            self.queue.push_back(stamped);
        }
        if !self.queue.is_empty() {
            if let Some(of) = self.of.upgrade() {
                of.raise();
            }
        }
    }
}

pub struct Input {
    devices: Vec<Arc<Device>>,
}
impl Input {
    pub fn new() -> Arc<Input> {
        Arc::new(Input {
            devices: DEVICES
                .iter()
                .map(|d| {
                    Arc::new(Device {
                        desc: d,
                        state: Mutex::new(State::new(d)),
                    })
                })
                .collect(),
        })
    }

    /// The nodes, their uevents and `/proc/bus/input/devices`. Called once, from
    /// `Storage::new`.
    pub fn register(self: &Arc<Self>, vfs: &Arc<Vfs>, uevents: &Uevents) {
        for device in &self.devices {
            let d = device.desc;
            let minor = EVDEV_MINOR_BASE + d.index;
            // Found by rdev only: a node at the guest path would shadow it, ueventd's mknod
            // would meet EEXIST and /dev/input would list nothing for EventHub's scan. The
            // link is what /proc/self/fd says.
            let attrs = NodeAttrs {
                path: format!("dev:input/event{}", d.index),
                link: Some(format!("/dev/input/event{}", d.index)),
                mode: libc::S_IFCHR | 0o660,
                rdev: (INPUT_MAJOR << 8) | minor,
                uid: 0,
                gid: 1004,
                flags: NODE_F_SYNC | NODE_F_POLL_IDLE,
                dev: crate::storage::DEVTMPFS_DEV,
                ino: 0x20e00 + d.index as u64,
                size: 0,
            };
            let device = device.clone();
            let open = move |flags| -> Result<Arc<dyn File>, i64> { Ok(device.open(flags)) };
            vfs.register(&attrs, Arc::new(open)).expect("evdev node");
            // Under /devices/virtual, where `Uevents` builds the sysfs directories ueventd's
            // coldboot walks; the AVD's PCI path stays in /proc/bus/input/devices only.
            let input = d.sysfs.rsplit('/').next().expect("input name");
            uevents.add(UeventDevice {
                devpath: format!("{}/input/{input}/event{}", crate::uevent_io::VIRTUAL, d.index),
                subsystem: "input".into(),
                major: INPUT_MAJOR,
                minor,
                devname: format!("input/event{}", d.index),
                devmode: None,
                devtype: None,
            });
        }
        let attrs = NodeAttrs {
            path: "/proc/bus/input/devices".into(),
            link: None,
            mode: libc::S_IFREG | 0o444,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 5,
            ino: 0x20e80,
            size: 0,
        };
        let text: Arc<str> = proc_text().into();
        let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
            if flags & libc::O_ACCMODE as u32 != 0 {
                return Err(err(libc::EACCES));
            }
            Ok(Arc::new(DevicesText(text.clone())))
        };
        vfs.register(&attrs, Arc::new(open))
            .expect("input devices proc node");
    }

    /// One batch for `/dev/input/event{index}`, normally ending in SYN_REPORT. False
    /// when there is no such device.
    pub fn inject(&self, index: u32, events: &[Event]) -> bool {
        let Some(device) = self.devices.iter().find(|d| d.desc.index == index) else {
            return false;
        };
        device.state.lock().expect("evdev device").emit(events);
        true
    }
}

struct DevicesText(Arc<str>);
impl File for DevicesText {
    fn read(&self, _: &OpenFile, _: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        Ok(crate::bootconfig::copy_text(self.0.as_bytes(), pos, out))
    }
    fn write(&self, _: &OpenFile, _: &Call, _: u64, _: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EACCES))
    }
}

/// Memory access is separate so the ioctl ABI is also exercised without a guest.
trait Memory {
    fn load(&self, addr: u64, out: &mut [u8]) -> Result<(), i64>;
    fn store(&self, addr: u64, data: &[u8]) -> Result<(), i64>;
}
impl Memory for Call<'_> {
    fn load(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        self.read_mem(addr, out)
    }
    fn store(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        self.write_mem(addr, data)
    }
}
#[derive(Debug, PartialEq, Eq)]
struct Command {
    dir: u8,
    nr: u8,
    size: usize,
}
impl Command {
    fn decode(cmd: u64) -> Result<Self, i64> {
        if cmd >> 32 != 0 || (cmd >> 8) & 0xff != b'E' as u64 {
            return Err(err(libc::EINVAL));
        }
        Ok(Self {
            dir: (cmd >> 30) as u8,
            nr: cmd as u8,
            size: ((cmd >> 16) & 0x3fff) as usize,
        })
    }
}
fn copy_reply(mem: &impl Memory, arg: u64, bytes: &[u8], size: usize) -> Result<i64, i64> {
    let n = size.min(bytes.len());
    mem.store(arg, &bytes[..n])?;
    Ok(n as i64)
}
fn string_reply(mem: &impl Memory, arg: u64, text: Option<&str>, size: usize) -> Result<i64, i64> {
    let mut bytes = text.ok_or(err(libc::ENOENT))?.as_bytes().to_vec();
    bytes.push(0);
    copy_reply(mem, arg, &bytes, size)
}
fn mask_all(ty: u32) -> Option<Vec<u8>> {
    let bits = match ty {
        0x14 | 0x17 => 2,
        0x16 => 1,
        _ => bitmap_max(ty).ok()? + 1,
    };
    // Unlike EVIOCGBIT, masks copy only valid codes; unknown codes stay cleared.
    let mut bytes = vec![0xff; (bits + 7) / 8];
    if bits % 8 != 0 {
        *bytes.last_mut().unwrap() = (1 << (bits % 8)) - 1;
    }
    Some(bytes)
}

struct Client {
    device: Arc<Device>,
    id: u64,
    nonblock: bool,
    state: Mutex<ClientState>,
    pending: Mutex<Vec<u8>>,
}
impl Client {
    fn control(&self, mem: &impl Memory, cmd: u64, arg: u64) -> Result<i64, i64> {
        // Device -> client is the lock order, also used by inject and close.
        let mut dev = self.device.state.lock().expect("evdev device");
        let mut client = self.state.lock().expect("evdev client");
        if client.revoked {
            return Err(err(libc::ENODEV));
        }
        let c = Command::decode(cmd)?;
        let d = self.device.desc;
        match (c.dir, c.nr, c.size) {
            (2, 0x01, 4) => {
                mem.store(arg, &0x010001i32.to_le_bytes())?;
            }
            (2, 0x02, 8) => {
                let bytes: Vec<u8> = d.id.iter().flat_map(|v| v.to_le_bytes()).collect();
                mem.store(arg, &bytes)?;
            }
            (dir @ (1 | 2), 0x03, 8) => {
                if !d.has(EV_REP) {
                    return Err(err(libc::ENOSYS));
                }
                if dir == 2 {
                    let bytes: Vec<u8> = dev.rep.iter().flat_map(|v| v.to_le_bytes()).collect();
                    mem.store(arg, &bytes)?;
                } else {
                    let mut bytes = [0; 8];
                    mem.load(arg, &mut bytes)?;
                    dev.rep = [
                        u32::from_le_bytes(bytes[..4].try_into().unwrap()),
                        u32::from_le_bytes(bytes[4..].try_into().unwrap()),
                    ];
                }
            }
            (2, 0x06, size) => return string_reply(mem, arg, Some(d.name), size),
            (2, 0x07, size) => return string_reply(mem, arg, Some(d.phys), size),
            (2, 0x08, size) => return string_reply(mem, arg, d.uniq, size),
            (2, 0x09, size) => return copy_reply(mem, arg, &[0; 8], size),
            (2, 0x0a, size) => {
                if !d.has(EV_ABS) || size < 4 {
                    return Err(err(libc::EINVAL));
                }
                let mut code = [0; 4];
                mem.load(arg, &mut code)?;
                let code = u32::from_le_bytes(code) as usize;
                if !(ABS_MT_FIRST..=ABS_MT_LAST).contains(&code) {
                    return Err(err(libc::EINVAL));
                }
                let n = SLOTS.min((size - 4) / 4);
                let bytes: Vec<u8> = dev.slots[..n]
                    .iter()
                    .flat_map(|s| s[code - ABS_MT_FIRST].to_le_bytes())
                    .collect();
                mem.store(arg.checked_add(4).ok_or(err(libc::EFAULT))?, &bytes)?;
            }
            (2, nr @ 0x18..=0x1b, size) => {
                let bytes = match nr {
                    0x18 => words_bytes(&dev.key),
                    0x19 => words_bytes(&[dev.led]),
                    0x1a => words_bytes(&[dev.snd]),
                    _ => words_bytes(&[dev.sw]),
                };
                return copy_reply(mem, arg, &bytes, size);
            }
            (2, nr @ 0x20..=0x3f, size) => {
                return copy_reply(mem, arg, &d.bits((nr - 0x20) as u32)?, size)
            }
            (2, nr @ 0x40..=0x7f, size) => {
                if !d.has(EV_ABS) {
                    return Err(err(libc::EINVAL));
                }
                let bytes: Vec<u8> = dev.abs[(nr - 0x40) as usize]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect();
                copy_reply(mem, arg, &bytes, size)?;
            }
            (1, nr @ 0xc0..=0xff, size) => {
                let axis = (nr - 0xc0) as usize;
                if !d.has(EV_ABS) || axis == ABS_MT_SLOT {
                    return Err(err(libc::EINVAL));
                }
                let mut bytes = [0; 24];
                mem.load(arg, &mut bytes[..size.min(24)])?;
                for (value, b) in dev.abs[axis].iter_mut().zip(bytes.chunks_exact(4)) {
                    *value = i32::from_le_bytes(b.try_into().unwrap());
                }
            }
            (1, 0x80 | 0x81, _) => return Err(err(libc::ENOSYS)), // None of these devices has EV_FF.
            (2, 0x84, 4) => mem.store(arg, &0i32.to_le_bytes())?,
            (1, 0x90, 4) => dev.grab(self.id, arg != 0)?,
            (1, 0x91, 4) => {
                if arg != 0 {
                    return Err(err(libc::EINVAL));
                }
                if dev.grab == Some(self.id) {
                    dev.grab = None;
                }
                client.revoked = true;
                client.queue.clear();
            }
            (dir @ (1 | 2), nr @ (0x92 | 0x93), 16) if (dir == 2) == (nr == 0x92) => {
                let mut header = [0; 16];
                mem.load(arg, &mut header)?;
                let ty = u32::from_le_bytes(header[..4].try_into().unwrap());
                let size = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
                let ptr = u64::from_le_bytes(header[8..].try_into().unwrap());
                // Linux leaves unknown mask types empty and ignores writes to them.
                if dir == 2 {
                    let mut bytes = vec![0; size.min(96)];
                    if let Some(all) = mask_all(ty) {
                        let mask = client.masks.get(&ty).unwrap_or(&all);
                        let n = bytes.len().min(mask.len());
                        bytes[..n].copy_from_slice(&mask[..n]);
                    }
                    mem.store(ptr, &bytes)?;
                    // Zero the caller's tail in bounded chunks, without allocating codes_size.
                    let mut at = bytes.len();
                    while at < size {
                        let n = (size - at).min(4096);
                        mem.store(
                            ptr.checked_add(at as u64).ok_or(err(libc::EFAULT))?,
                            &vec![0; n],
                        )?;
                        at += n;
                    }
                } else if let Some(all) = mask_all(ty) {
                    let mut bytes = vec![0; all.len()];
                    let n = size.min(bytes.len());
                    mem.load(ptr, &mut bytes[..n])?;
                    for (b, valid) in bytes.iter_mut().zip(all) {
                        *b &= valid;
                    }
                    client.masks.insert(ty, bytes);
                }
            }
            (1, 0xa0, 4) => {
                let mut bytes = [0; 4];
                mem.load(arg, &mut bytes)?;
                let clock = i32::from_le_bytes(bytes);
                if ![
                    libc::CLOCK_REALTIME,
                    libc::CLOCK_MONOTONIC,
                    libc::CLOCK_BOOTTIME,
                ]
                .contains(&clock)
                {
                    return Err(err(libc::EINVAL));
                }
                client.clock = clock;
            }
            _ => return Err(err(libc::EINVAL)),
        }
        Ok(0)
    }
}

impl File for Client {
    fn attached(&self, of: Weak<OpenFile>) {
        let mut state = self.state.lock().expect("evdev client");
        state.of = of;
        if !state.queue.is_empty() {
            if let Some(of) = state.of.upgrade() {
                of.raise();
            }
        }
    }
    fn ioctl(&self, of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        let result = self.control(call, cmd, arg).unwrap_or_else(|errno| errno);
        let state = self.state.lock().expect("evdev client");
        if state.queue.is_empty() {
            of.lower(call);
        }
        result
    }
    fn read(&self, of: &OpenFile, call: &Call, _: u64, out: &mut [u8]) -> Result<usize, i64> {
        loop {
            let mut state = self.state.lock().expect("evdev client");
            if state.revoked {
                return Err(err(libc::ENODEV));
            }
            if out.len() < EVENT_SIZE {
                return Err(err(libc::EINVAL));
            }
            if !state.queue.is_empty() {
                let n = state.queue.len().min(out.len() / EVENT_SIZE);
                for bytes in out[..n * EVENT_SIZE].chunks_exact_mut(EVENT_SIZE) {
                    state.queue.pop_front().unwrap().encode(bytes);
                }
                if state.queue.is_empty() {
                    of.lower(call);
                }
                return Ok(n * EVENT_SIZE);
            }
            of.lower(call);
            if self.nonblock {
                return Err(err(libc::EAGAIN));
            }
            drop(state);
            if matches!(
                call.wait(Some(Duration::from_millis(50)), None),
                Wait::Cancelled
            ) {
                return Err(err(libc::EINTR));
            }
        }
    }
    fn write(&self, _: &OpenFile, _: &Call, _: u64, data: &[u8]) -> Result<usize, i64> {
        if self.state.lock().expect("evdev client").revoked {
            return Err(err(libc::ENODEV));
        }
        self.pending
            .lock()
            .expect("evdev write")
            .extend_from_slice(data);
        Ok(data.len())
    }
    fn write_done(&self, _: &OpenFile, _: &Call, result: i64) -> i64 {
        // VFS splits a large write/writev into chunks; inject once for the entire call.
        let bytes = std::mem::take(&mut *self.pending.lock().expect("evdev write"));
        let mut dev = self.device.state.lock().expect("evdev device");
        if self.state.lock().expect("evdev client").revoked {
            return err(libc::ENODEV);
        }
        if result < 0 {
            return result;
        }
        if bytes.len() < EVENT_SIZE {
            return err(libc::EINVAL);
        }
        let events: Vec<Event> = bytes
            .chunks_exact(EVENT_SIZE)
            .filter_map(|b| {
                let ty = u16::from_le_bytes(b[16..18].try_into().unwrap());
                [EV_LED, EV_SND].contains(&ty).then(|| Event {
                    ty,
                    code: u16::from_le_bytes(b[18..20].try_into().unwrap()),
                    value: i32::from_le_bytes(b[20..24].try_into().unwrap()),
                })
            })
            .collect();
        if dev.grab.is_none() || dev.grab == Some(self.id) {
            dev.emit(&events);
        }
        (bytes.len() / EVENT_SIZE * EVENT_SIZE) as i64
    }
    fn write_keeps_offset(&self) -> bool {
        true
    }
    fn on_last_close(&self) {
        let mut dev = self.device.state.lock().expect("evdev device");
        if dev.grab == Some(self.id) {
            dev.grab = None;
        }
        let mut state = self.state.lock().expect("evdev client");
        state.revoked = true;
        state.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Mutex<Vec<u8>>);
    impl Mem {
        fn new() -> Self {
            Self(Mutex::new(vec![0xa5; 512]))
        }
        fn bytes(&self, addr: usize, n: usize) -> Vec<u8> {
            self.0.lock().unwrap()[addr..addr + n].to_vec()
        }
    }
    impl Memory for Mem {
        fn load(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
            let bytes = self.0.lock().unwrap();
            let addr = usize::try_from(addr).map_err(|_| err(libc::EFAULT))?;
            let end = addr.checked_add(out.len()).ok_or(err(libc::EFAULT))?;
            out.copy_from_slice(bytes.get(addr..end).ok_or(err(libc::EFAULT))?);
            Ok(())
        }
        fn store(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
            let mut bytes = self.0.lock().unwrap();
            let addr = usize::try_from(addr).map_err(|_| err(libc::EFAULT))?;
            let end = addr.checked_add(data.len()).ok_or(err(libc::EFAULT))?;
            bytes
                .get_mut(addr..end)
                .ok_or(err(libc::EFAULT))?
                .copy_from_slice(data);
            Ok(())
        }
    }
    fn cmd(dir: u64, nr: u64, size: u64) -> u64 {
        dir << 30 | size << 16 | (b'E' as u64) << 8 | nr
    }
    fn client(input: &Input, index: u32) -> Arc<Client> {
        input
            .devices
            .iter()
            .find(|d| d.desc.index == index)
            .unwrap()
            .open(libc::O_NONBLOCK as u32)
    }
    fn queued(c: &Client) -> Vec<Event> {
        c.state
            .lock()
            .unwrap()
            .queue
            .iter()
            .map(|s| s.event)
            .collect()
    }
    const REPORT: Event = Event {
        ty: EV_SYN,
        code: SYN_REPORT,
        value: 0,
    };

    #[test]
    fn bitmap_print() {
        assert_eq!(bitmap_text(&[0, 0, 0]), "0");
        assert_eq!(bitmap_text(&[0, 0x10000000000000, 0]), "10000000000000 0");
        assert_eq!(bitmap_text(&DEVICES[1].key), "802 0 0 0 0 0");
        assert_eq!(bitmap_text(&DEVICES[2].key), "7f0 0 30 8000 10000000000000 0 10001e702000000 3078f900dfff f3beffff1bcfffff fffffffffffffffe");
    }

    #[test]
    fn captured_proc_text() {
        let expected = concat!(
            "I: Bus=0019 Vendor=0001 Product=0001 Version=0100\n",
            "N: Name=\"gpio-keys\"\n",
            "P: Phys=gpio-keys/input0\n",
            "S: Sysfs=/devices/platform/gpio-keys/input/input0\n",
            "U: Uniq=\n",
            "H: Handlers=event0 \n",
            "B: PROP=0\n",
            "B: EV=3\n",
            "B: KEY=10000000000000 0\n",
            "\n",
            "I: Bus=0006 Vendor=0000 Product=0000 Version=0000\n",
            "N: Name=\"virtio_input_multi_touch_1\"\n",
            "P: Phys=virtio10/input0\n",
            "S: Sysfs=/devices/platform/3f000000.pcie/pci0000:00/0000:00:04.0/virtio10/input/input1\n",
            "U: Uniq=\n",
            "H: Handlers=event1 \n",
            "B: PROP=0\n",
            "B: EV=2b\n",
            "B: KEY=802 0 0 0 0 0\n",
            "B: ABS=6f3800000000007\n",
            "B: SW=1\n",
            "\n",
            "I: Bus=0006 Vendor=0627 Product=0001 Version=0001\n",
            "N: Name=\"qwerty2\"\n",
            "P: Phys=virtio21/input0\n",
            "S: Sysfs=/devices/platform/3f000000.pcie/pci0000:00/0000:00:10.0/virtio21/input/input12\n",
            "U: Uniq=\n",
            "H: Handlers=leds event12 \n",
            "B: PROP=0\n",
            "B: EV=120003\n",
            "B: KEY=7f0 0 30 8000 10000000000000 0 10001e702000000 3078f900dfff f3beffff1bcfffff fffffffffffffffe\n",
            "B: LED=7\n",
            "\n",
        );
        assert_eq!(proc_text(), expected);
    }

    #[test]
    fn ioctl_decoding_lengths_and_faults() {
        let input = Input::new();
        let c = client(&input, TOUCH);
        let mem = Mem::new();
        assert_eq!(
            Command::decode(cmd(2, 0x21, 96)),
            Ok(Command {
                dir: 2,
                nr: 0x21,
                size: 96
            })
        );
        assert_eq!(c.control(&mem, 0x1234, 16), Err(err(libc::EINVAL)));
        for (ty, len) in [
            (0, 8),
            (1, 96),
            (2, 8),
            (3, 8),
            (4, 8),
            (5, 8),
            (0x11, 8),
            (0x12, 8),
            (0x15, 16),
        ] {
            assert_eq!(c.control(&mem, cmd(2, 0x20 + ty, 128), 16), Ok(len));
        }
        assert_eq!(c.control(&mem, cmd(2, 0x34, 8), 16), Err(err(libc::EINVAL))); // EV_REP
        assert_eq!(c.control(&mem, cmd(2, 0x21, 3), 16), Ok(3));
        assert_eq!(c.control(&mem, cmd(2, 6, 4), 16), Ok(4));
        assert_eq!(mem.bytes(16, 4), b"virt");
        assert_eq!(c.control(&mem, cmd(2, 6, 79), 16), Ok(27));
        assert_eq!(mem.bytes(16, 27), b"virtio_input_multi_touch_1\0");
        let gpio = client(&input, GPIO_KEYS);
        assert_eq!(
            gpio.control(&mem, cmd(2, 8, 79), 16),
            Err(err(libc::ENOENT))
        );
        assert_eq!(c.control(&mem, cmd(2, 8, 79), 16), Ok(1));
        mem.store(16, &[0xa5; 32]).unwrap();
        assert_eq!(c.control(&mem, cmd(2, 0x75, 12), 16), Ok(0));
        assert_eq!(
            mem.bytes(16, 16),
            [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0x7f, 0, 0, 0xa5, 0xa5, 0xa5, 0xa5]
        );
        assert_eq!(c.control(&mem, cmd(2, 0x75, 32), 16), Ok(0));
        assert_eq!(mem.bytes(40, 8), [0xa5; 8]);
        assert_eq!(
            gpio.control(&mem, cmd(2, 0x75, 24), 16),
            Err(err(libc::EINVAL))
        );
        assert_eq!(c.control(&mem, cmd(2, 1, 4), 512), Err(err(libc::EFAULT)));
        for clock in [0i32, 1, 7, 5] {
            mem.store(16, &clock.to_le_bytes()).unwrap();
            assert_eq!(
                c.control(&mem, cmd(1, 0xa0, 4), 16),
                if clock == 5 {
                    Err(err(libc::EINVAL))
                } else {
                    Ok(0)
                }
            );
        }
    }

    #[test]
    fn inject_state_clients_and_overflow() {
        let input = Input::new();
        let a = client(&input, TOUCH);
        let b = client(&input, TOUCH);
        let events = [
            Event {
                ty: EV_ABS,
                code: 0x2f,
                value: 2,
            },
            Event {
                ty: EV_ABS,
                code: 0x39,
                value: 7,
            },
            Event {
                ty: EV_ABS,
                code: 0x35,
                value: 1000,
            },
            REPORT,
            REPORT,
        ];
        assert!(!input.inject(2, &events));
        assert!(input.inject(TOUCH, &events));
        assert_eq!(queued(&a), events);
        assert_eq!(queued(&b), events);
        assert!(a.state.lock().unwrap().queue.iter().all(|e| e.sec > 0));
        let dev = a.device.state.lock().unwrap();
        assert_eq!(dev.abs[ABS_MT_SLOT][0], 2);
        assert_eq!(dev.slots[2][9], 7);
        assert_eq!(dev.slots[2][5], 1000);
        assert_eq!(dev.slots[0][9], -1);
        drop(dev);
        a.state.lock().unwrap().queue.clear();
        assert!(input.inject(TOUCH, &vec![REPORT; QUEUE_CAP + 1]));
        assert_eq!(
            queued(&a),
            [
                Event {
                    ty: EV_SYN,
                    code: SYN_DROPPED,
                    value: 0
                },
                REPORT
            ]
        );
        let key = client(&input, KEYBOARD);
        for value in [1, 2, 0] {
            input.inject(
                KEYBOARD,
                &[Event {
                    ty: EV_KEY,
                    code: 158,
                    value,
                }],
            );
            assert_eq!(
                key.device.state.lock().unwrap().key[2] & (1 << 30) != 0,
                value != 0
            );
        }
    }

    #[test]
    fn grab_release_close_and_revoke() {
        let input = Input::new();
        let a = client(&input, TOUCH);
        let b = client(&input, TOUCH);
        let mem = Mem::new();
        let grab = cmd(1, 0x90, 4);
        assert_eq!(a.control(&mem, grab, 0), Err(err(libc::EINVAL)));
        assert_eq!(a.control(&mem, grab, 1), Ok(0));
        assert_eq!(a.control(&mem, grab, 1), Err(err(libc::EBUSY)));
        assert_eq!(b.control(&mem, grab, 1), Err(err(libc::EBUSY)));
        assert_eq!(b.control(&mem, grab, 0), Err(err(libc::EINVAL)));
        input.inject(TOUCH, &[REPORT]);
        assert_eq!(queued(&a), [REPORT]);
        assert!(queued(&b).is_empty());
        assert_eq!(a.control(&mem, grab, 0), Ok(0));
        input.inject(TOUCH, &[REPORT]);
        assert_eq!(queued(&b), [REPORT]);
        assert_eq!(a.control(&mem, grab, 1), Ok(0));
        a.on_last_close();
        assert_eq!(b.control(&mem, grab, 1), Ok(0));
        assert_eq!(b.control(&mem, cmd(1, 0x91, 4), 1), Err(err(libc::EINVAL)));
        assert_eq!(b.control(&mem, cmd(1, 0x91, 4), 0), Ok(0));
        assert_eq!(b.control(&mem, cmd(2, 1, 4), 16), Err(err(libc::ENODEV)));
        input.inject(TOUCH, &[REPORT]);
        assert!(queued(&b).is_empty());
        assert_eq!(b.device.state.lock().unwrap().grab, None);
    }

    #[test]
    fn per_client_masks_and_mt_slots() {
        let input = Input::new();
        let a = client(&input, TOUCH);
        let b = client(&input, TOUCH);
        let mem = Mem::new();
        // Type bitmap permits only SYN and ABS. ABS code mask permits only TRACKING_ID.
        mem.store(64, &[9]).unwrap();
        let header = |ty: u32, n: u32| {
            let mut v = Vec::new();
            v.extend(ty.to_le_bytes());
            v.extend(n.to_le_bytes());
            v.extend(64u64.to_le_bytes());
            v
        };
        mem.store(16, &header(0, 8)).unwrap();
        assert_eq!(a.control(&mem, cmd(2, 0x92, 16), 16), Ok(0));
        assert_eq!(mem.bytes(64, 8), [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
        mem.store(64, &[9]).unwrap();
        mem.store(16, &header(0, 1)).unwrap();
        assert_eq!(a.control(&mem, cmd(1, 0x93, 16), 16), Ok(0));
        let mut codes = [0; 8];
        codes[7] = 2;
        mem.store(64, &codes).unwrap();
        mem.store(16, &header(3, 8)).unwrap();
        assert_eq!(a.control(&mem, cmd(1, 0x93, 16), 16), Ok(0));
        let events = [
            Event {
                ty: EV_KEY,
                code: 116,
                value: 1,
            },
            Event {
                ty: EV_ABS,
                code: 0x35,
                value: 99,
            },
            Event {
                ty: EV_ABS,
                code: 0x39,
                value: 7,
            },
            REPORT,
        ];
        input.inject(TOUCH, &events);
        assert_eq!(queued(&a), events[2..]);
        assert_eq!(queued(&b), events);
        assert_eq!(a.control(&mem, cmd(2, 0x92, 16), 16), Ok(0));
        assert_eq!(mem.bytes(64, 8), codes);
        mem.store(16, &0x39u32.to_le_bytes()).unwrap();
        assert_eq!(a.control(&mem, cmd(2, 0x0a, 44), 16), Ok(0));
        assert_eq!(mem.bytes(20, 4), 7i32.to_le_bytes());
        assert_eq!(mem.bytes(24, 4), (-1i32).to_le_bytes());
        mem.store(16, &0x2fu32.to_le_bytes()).unwrap();
        assert_eq!(
            a.control(&mem, cmd(2, 0x0a, 44), 16),
            Err(err(libc::EINVAL))
        );
    }
}
