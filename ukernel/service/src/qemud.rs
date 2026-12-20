//! Goldfish qemud framing and the `device/generic/goldfish/sensors` HAL commands.
//!
//! Both directions use a four-byte header: ASCII hexadecimal for small payloads,
//! or a big-endian length with bit 31 set for large payloads. The sensors HAL sends
//! `time:` before synchronously reading the decimal mask returned by `list-sensors`;
//! `set:`, `set-delay:`, and later `time:` commands need no reply.
//! Instances without host sensors should use mask 0, honestly advertising an empty
//! list while allowing the ranchu sensor HAL constructor to finish.
//!
//! M8-02 (docs/12 §11.4, §6.2): the accelerometer. Once the App has said it has one (its
//! `sensors` small message, sent right after the hello: docs/12 §11's "initial values before
//! the guest starts these HALs") `list-sensors` answers bit 0 as well
//! (`appos_proto::sensor::MASK_ACCEL`; nothing else). An App that never says so (the device
//! cases that play the App for other cards) gets no `sensor-ctl` and the guest no sensor:
//! the mask is asked once, at the HAL's start, so a `sensors` message after that waits for
//! the next boot (logged). What the ranchu HAL
//! does with it (multihal_sensors.cpp / multihal_sensors_qemu.cpp, read in research/src/aosp):
//! - `set:acceleration:1` once, at `initialize()` — for every bit of the mask, whether or
//!   not any client is using the sensor — and `:0` only when the HAL is destroyed;
//!   `activate()` sends nothing. So "on" here means "the HAL is up", not "someone listens".
//! - `set-delay:<ms>` at each `batch()`: the smallest period of the sensors active then
//!   (1000 ms when none is: the first client's batch comes before its activate).
//! - it keeps the last `acceleration:x:y:z` line and reposts it at the client's own period
//!   (continuous mode), stamped with its own clock plus a bias (−500 ms at start, only ever
//!   moved by `guest-sync:`). `sync:` is parsed and ignored; neither is required, so the
//!   service sends neither: data lines only.
//! The channels' on/off and period go to the App as `sensor-ctl` (only when what the App
//! is told changes); the App's `sensor` samples become `acceleration:` frames to every
//! channel that has the sensor on. Everything from the guest is parsed strictly
//! (`appos_proto::sensor::command`); at most `CHANNELS_MAX` sensors channels at once.
//!
//! `boot-properties` (M4-01), when the instance has a display to describe: qemu-props
//! sends `list`, and gets one `name=value` frame per property, then a frame of a lone
//! NUL (device/generic/goldfish qemu-props.cpp). Without one the channel is refused, as
//! before, and qemu-props gives up after its retries.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use appos_proto::ctl::Header;
use appos_proto::sensor::{self as wire, Command};

use crate::gfxdev::{Endpoint, GuestTx, Service};

/// Sensors channels served at once; more are refused (EBUSY). The HAL opens one.
pub const CHANNELS_MAX: usize = 8;
/// Lines of the service's own about sensor-ctl changes and bad samples, then silence.
const LOG_MAX: u32 = 32;

/// How to tell the App (ctl.rs's connection).
pub type ToApp = Box<dyn Fn(&Header) + Send + Sync>;

/// One sensors channel as the hub sees it.
struct Slot {
    id: u64,
    tx: GuestTx,
    on: bool,
    delay_ms: u32,
}

#[derive(Default)]
struct HubState {
    to_app: Option<Arc<ToApp>>,
    /// The App said it has an accelerometer.
    offered: bool,
    /// A sensors channel asked for the mask before that.
    asked_early: bool,
    slots: Vec<Slot>,
    next: u64,
    /// The last (on, delay) sent to the App.
    told: Option<(bool, u32)>,
    logged: u32,
    forwarded: u64,
}

/// M8-02: the instance's accelerometer bridge between its sensors channels and the App.
#[derive(Default)]
pub struct Sensors {
    state: Mutex<HubState>,
}

static SENSORS: OnceLock<Sensors> = OnceLock::new();

/// The instance's sensors hub.
pub fn sensors() -> &'static Sensors {
    SENSORS.get_or_init(Sensors::default)
}

impl Sensors {
    /// The App is attached (before the guest runs): where to tell it.
    pub fn attach(&self, to_app: ToApp) {
        self.state.lock().expect("sensors").to_app = Some(Arc::new(to_app));
    }

    /// The App's `sensors` small message: whether it has an accelerometer. Only a change from
    /// nothing to one is taken (a guest that already has its list keeps it).
    pub fn announce(&self, header: &Header) {
        let mut st = self.state.lock().expect("sensors");
        match wire::parse_available(header) {
            Ok(true) if !st.offered => {
                st.offered = true;
                eprintln!(
                    "appos-kernel: sensors: the App has an accelerometer{}",
                    if st.asked_early { "; the guest asked before, so from its next boot" } else { "" }
                );
            }
            Ok(_) => {}
            Err(bad) => eprintln!("appos-kernel: sensors: a bad sensors message from the App: {}", bad.name()),
        }
    }

    /// What `list-sensors` adds to a service's own mask.
    pub fn mask(&self) -> u32 {
        let mut st = self.state.lock().expect("sensors");
        if st.offered && st.to_app.is_some() {
            wire::MASK_ACCEL
        } else {
            st.asked_early = true;
            0
        }
    }

    fn register(&self, tx: GuestTx) -> Result<u64, i32> {
        let mut st = self.state.lock().expect("sensors");
        if st.slots.len() >= CHANNELS_MAX {
            return Err(libc::EBUSY);
        }
        st.next += 1;
        let id = st.next;
        st.slots.push(Slot { id, tx, on: false, delay_ms: wire::DELAY_DEFAULT_MS });
        Ok(id)
    }

    fn unregister(&self, id: u64) {
        let mut st = self.state.lock().expect("sensors");
        st.slots.retain(|s| s.id != id);
        self.retell(st);
    }

    /// A channel's `set:acceleration:` / `set-delay:`.
    fn update(&self, id: u64, effect: Effect) {
        let mut st = self.state.lock().expect("sensors");
        let Some(slot) = st.slots.iter_mut().find(|s| s.id == id) else { return };
        match effect {
            Effect::On(on) => slot.on = on,
            Effect::Delay(ms) => slot.delay_ms = ms,
        }
        self.retell(st);
    }

    /// Tell the App the channels' aggregate when it changed: on if any channel is on, at
    /// the smallest period of those that are.
    fn retell(&self, mut st: std::sync::MutexGuard<'_, HubState>) {
        let on: Vec<u32> = st.slots.iter().filter(|s| s.on).map(|s| s.delay_ms).collect();
        let now = match on.iter().min() {
            Some(&ms) => (true, ms),
            None => (false, st.told.map_or(wire::DELAY_DEFAULT_MS, |t| t.1)),
        };
        if st.told == Some(now) || (st.told.is_none() && !now.0) {
            return;
        }
        let Some(to_app) = st.to_app.clone() else { return };
        st.told = Some(now);
        if st.logged < LOG_MAX {
            st.logged += 1;
            eprintln!(
                "appos-kernel: sensors: acceleration {} (every {} ms) told the App",
                if now.0 { "on" } else { "off" },
                now.1
            );
        }
        drop(st);
        to_app(&wire::control_event(now.0, now.1));
    }

    /// The App's `sensor` small message: to every channel that has the sensor on.
    pub fn sample(&self, header: &Header) {
        let mut st = self.state.lock().expect("sensors");
        let sample = match wire::parse_sample(header) {
            Ok(s) => s,
            Err(bad) => {
                if st.logged < LOG_MAX {
                    st.logged += 1;
                    eprintln!("appos-kernel: sensors: a bad sample from the App dropped: {}", bad.name());
                }
                return;
            }
        };
        let Some(frame) = wire::qemud_frame(wire::accel_line(&sample).as_bytes()) else { return };
        let mut sent = false;
        for slot in st.slots.iter().filter(|s| s.on) {
            slot.tx.send(&frame);
            sent = true;
        }
        if sent {
            st.forwarded += 1;
            if st.forwarded == 1 {
                eprintln!("appos-kernel: sensors: the App's first sample to the guest");
            }
        }
    }
}

/// What a sensors channel's command changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    On(bool),
    Delay(u32),
}

pub struct QemudService {
    sensors_mask: u32,
    properties: Option<Vec<(String, String)>>,
}

impl QemudService {
    pub fn new(sensors_mask: u32) -> Self {
        Self { sensors_mask, properties: None }
    }

    pub fn with_properties(sensors_mask: u32, properties: Vec<(String, String)>) -> Self {
        Self { sensors_mask, properties: Some(properties) }
    }

    // Keep channel selection testable without constructing a reactor's GuestTx.
    fn open_channel(&self, args: &str) -> Result<Channel, i32> {
        match (args, &self.properties) {
            ("sensors", _) => Ok(Channel::new(self.sensors_mask | sensors().mask())),
            ("boot-properties", Some(props)) => Ok(Channel::with_properties(props.clone())),
            _ => Err(libc::ENOENT),
        }
    }
}

impl Service for QemudService {
    fn connect(&self, args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        let channel = self.open_channel(args)?;
        // M8-02: a sensors channel is the hub's too, for the App's samples.
        let slot = if channel.properties.is_none() { Some(sensors().register(tx.clone())?) } else { None };
        Ok(Arc::new(QemudEndpoint {
            channel: Mutex::new(channel),
            tx,
            slot,
        }))
    }
}

struct QemudEndpoint {
    channel: Mutex<Channel>,
    tx: GuestTx,
    /// M8-02: this sensors channel's id in `sensors()`.
    slot: Option<u64>,
}

impl Endpoint for QemudEndpoint {
    fn from_guest(&self, data: &[u8]) {
        let mut channel = self.channel.lock().expect("qemud channel");
        if channel.failed() {
            return;
        }
        for reply in channel.feed(data) {
            self.tx.send(&reply);
        }
        let effects = std::mem::take(&mut channel.effects);
        let failed = channel.failed();
        drop(channel);
        if let Some(id) = self.slot {
            for effect in effects {
                sensors().update(id, effect);
            }
        }
        if failed {
            if let Some(id) = self.slot {
                sensors().unregister(id);
            }
            self.tx.hang_up();
        }
    }

    fn closed(&self) {
        if let Some(id) = self.slot {
            sensors().unregister(id);
        }
    }

    #[cfg(feature = "debug-switches")]
    fn recorded(&self) -> Option<Vec<u8>> {
        Some(self.channel.lock().expect("qemud channel").recorded())
    }
}

/// Incremental framing and command handling, independent of the pipe transport.
struct Channel {
    sensors_mask: u32,
    /// A boot-properties channel's answer to `list`.
    properties: Option<Vec<(String, String)>>,
    header: [u8; 4],
    header_len: usize,
    payload_len: Option<usize>,
    payload: Vec<u8>,
    commands: VecDeque<String>,
    /// M8-02: a sensors channel's accelerometer commands since the last `feed`'s caller took them.
    effects: Vec<Effect>,
    failed: bool,
}

impl Channel {
    fn new(sensors_mask: u32) -> Self {
        Self {
            sensors_mask,
            properties: None,
            header: [0; 4],
            header_len: 0,
            payload_len: None,
            payload: Vec::new(),
            commands: VecDeque::new(),
            effects: Vec::new(),
            failed: false,
        }
    }

    fn with_properties(properties: Vec<(String, String)>) -> Self {
        Self { properties: Some(properties), ..Self::new(0) }
    }

    fn failed(&self) -> bool {
        self.failed
    }

    #[cfg(any(test, feature = "debug-switches"))]
    fn recorded(&self) -> Vec<u8> {
        self.commands
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes()
    }

    fn feed(&mut self, mut data: &[u8]) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        if self.failed {
            return replies;
        }
        while !data.is_empty() {
            if self.payload_len.is_none() {
                let take = (4 - self.header_len).min(data.len());
                self.header[self.header_len..self.header_len + take].copy_from_slice(&data[..take]);
                self.header_len += take;
                data = &data[take..];
                if self.header_len < 4 {
                    break;
                }
                let Some(len) = decode_header(self.header) else {
                    self.failed = true;
                    break;
                };
                self.payload_len = Some(len);
            }
            let len = self.payload_len.expect("qemud payload length");
            let take = (len - self.payload.len()).min(data.len());
            // Grow only with bytes actually received, not an untrusted declared size.
            self.payload.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.payload.len() < len {
                break;
            }
            if self.commands.len() == 64 {
                self.commands.pop_front();
            }
            self.commands
                .push_back(String::from_utf8_lossy(&self.payload).into_owned());
            match &self.properties {
                None => match wire::command(&self.payload) {
                    Command::ListSensors => {
                        let mask = self.sensors_mask.to_string();
                        replies.push(format!("{:04x}{mask}", mask.len()).into_bytes());
                    }
                    // Only a sensor this channel was offered; the HAL asks for no other.
                    Command::Set { name, on } if name == wire::ACCEL && self.sensors_mask & wire::MASK_ACCEL != 0 => {
                        self.effects.push(Effect::On(on));
                    }
                    Command::SetDelay(ms) => self.effects.push(Effect::Delay(ms)),
                    _ => {}
                },
                Some(props) if self.payload == b"list" => {
                    for (name, value) in props {
                        let line = format!("{name}={value}");
                        replies.push(format!("{:04x}{line}", line.len()).into_bytes());
                    }
                    replies.push(b"0001\0".to_vec());
                }
                _ => {}
            }
            self.payload.clear();
            self.payload_len = None;
            self.header_len = 0;
        }
        replies
    }
}

fn decode_header(header: [u8; 4]) -> Option<usize> {
    if header[0] & 0x80 != 0 {
        return Some((u32::from_be_bytes(header) & 0x7fff_ffff) as usize);
    }
    let mut len = 0;
    for byte in header {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        len = len * 16 + digit as usize;
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qemud_list_sensors_masks() {
        for (mask, expected) in [
            (0, b"00010".as_slice()),
            (0x5, b"00015".as_slice()),
            (u32::MAX, b"000a4294967295".as_slice()),
        ] {
            let mut channel = Channel::new(mask);
            assert_eq!(channel.feed(b"000clist-sensors"), vec![expected.to_vec()]);
            assert_eq!(channel.recorded(), b"list-sensors");
            assert!(!channel.failed());
        }
    }

    #[test]
    fn qemud_bytewise_frame() {
        let mut channel = Channel::new(0);
        for byte in b"000clist-sensor" {
            assert!(channel.feed(&[*byte]).is_empty());
        }
        assert!(channel.recorded().is_empty());
        assert_eq!(channel.feed(b"s"), vec![b"00010".to_vec()]);
    }

    #[test]
    fn qemud_coalesced_commands() {
        let mut channel = Channel::new(0);
        assert_eq!(
            channel.feed(b"0008time:123000clist-sensors"),
            vec![b"00010".to_vec()]
        );
        assert_eq!(channel.recorded(), b"time:123\nlist-sensors");
    }

    #[test]
    fn qemud_uppercase_header() {
        let mut channel = Channel::new(0);
        assert_eq!(channel.feed(b"000Clist-sensors"), vec![b"00010".to_vec()]);
    }

    #[test]
    fn qemud_binary_large_frame() {
        let mut channel = Channel::new(0);
        let header = (0x8000_0000u32 | 65536).to_be_bytes();
        assert!(channel.feed(&header[..2]).is_empty());
        assert!(channel.feed(&header[2..]).is_empty());
        let payload = vec![b'x'; 65536];
        assert!(channel.feed(&payload[..65535]).is_empty());
        assert!(channel.recorded().is_empty());
        assert_eq!(channel.feed(b"x000clist-sensors"), vec![b"00010".to_vec()]);
        let mut expected = payload;
        expected.extend_from_slice(b"\nlist-sensors");
        assert_eq!(channel.recorded(), expected);
        assert!(!channel.failed());
    }

    #[test]
    fn qemud_invalid_header_is_terminal() {
        let mut channel = Channel::new(0);
        assert!(channel.feed(b"00").is_empty());
        assert!(channel.feed(b"g1000clist-sensors").is_empty());
        assert!(channel.failed());
        assert!(channel.feed(b"000clist-sensors").is_empty());
        assert!(channel.recorded().is_empty());
    }

    #[test]
    fn qemud_only_list_sensors_replies() {
        let mut channel = Channel::new(0);
        let commands = ["time:123", "set:acceleration:1", "set-delay:20", "unknown"];
        for command in commands {
            let frame = format!("{:04x}{command}", command.len());
            assert!(channel.feed(frame.as_bytes()).is_empty());
        }
        assert_eq!(channel.recorded(), commands.join("\n").as_bytes());
    }

    #[test]
    fn qemud_keeps_latest_64_commands() {
        let mut channel = Channel::new(0);
        for i in 0..70 {
            let command = format!("time:{i}");
            assert!(channel
                .feed(format!("{:04x}{command}", command.len()).as_bytes())
                .is_empty());
        }
        let expected = (6..70)
            .map(|i| format!("time:{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(channel.recorded(), expected.as_bytes());
    }

    #[test]
    fn boot_properties_list() {
        let props = vec![("qemu.sf.lcd_density".to_string(), "420".to_string()), ("qemu.hw.mainkeys".into(), "0".into())];
        let service = QemudService::with_properties(0, props);
        let mut channel = service.open_channel("boot-properties").ok().unwrap();
        assert_eq!(
            channel.feed(b"0004list"),
            vec![b"0017qemu.sf.lcd_density=420".to_vec(), b"0012qemu.hw.mainkeys=0".to_vec(), b"0001\0".to_vec()]
        );
        // The sensors channel of the same service is unchanged.
        let mut sensors = service.open_channel("sensors").ok().unwrap();
        assert_eq!(sensors.feed(b"0004list"), Vec::<Vec<u8>>::new());
        assert_eq!(sensors.feed(b"000clist-sensors"), vec![b"00010".to_vec()]);
    }

    #[test]
    fn sensors_effects_only_offered() {
        let mut offered = Channel::new(wire::MASK_ACCEL);
        for command in ["set:acceleration:1", "set-delay:5", "set:gyroscope:1", "set:acceleration:2", "set-delay:x", "set:acceleration:0"] {
            let frame = format!("{:04x}{command}", command.len());
            assert!(offered.feed(frame.as_bytes()).is_empty());
        }
        assert_eq!(
            offered.effects,
            vec![Effect::On(true), Effect::Delay(wire::DELAY_MIN_MS), Effect::On(false)]
        );
        // Not offered (no App): set: is recorded only.
        let mut bare = Channel::new(0);
        assert!(bare.feed(b"0012set:acceleration:1").is_empty());
        assert!(bare.effects.is_empty());
        assert_eq!(bare.feed(b"000clist-sensors"), vec![b"00010".to_vec()]);
    }

    fn hub() -> (Sensors, Arc<Mutex<Vec<String>>>) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let sink = told.clone();
        let hub = Sensors::default();
        assert_eq!(hub.mask(), 0);
        hub.attach(Box::new(move |h: &Header| {
            sink.lock().unwrap().push(String::from_utf8(appos_proto::ctl::encode_json(&h.to_value())).unwrap())
        }));
        // Attached is not enough: the App has to say it has one.
        assert_eq!(hub.mask(), 0);
        hub.announce(&wire::available_event(false));
        assert_eq!(hub.mask(), 0);
        (hub, told)
    }

    #[test]
    fn sensors_hub_tells_changes_only() {
        let (hub, told) = hub();
        hub.announce(&wire::available_event(true));
        assert_eq!(hub.mask(), wire::MASK_ACCEL);
        let a = hub.register(GuestTx::detached()).unwrap();
        let b = hub.register(GuestTx::detached()).unwrap();
        hub.update(a, Effect::Delay(1000));
        assert!(told.lock().unwrap().is_empty(), "off at first: nothing to say");
        hub.update(a, Effect::On(true));
        hub.update(a, Effect::On(true));
        hub.update(b, Effect::Delay(66));
        hub.update(b, Effect::On(true));
        hub.update(b, Effect::On(false));
        hub.unregister(a);
        let want = [
            r#"{"id":0,"event":"sensor-ctl","sensors":["acceleration"],"delay-ms":1000}"#,
            r#"{"id":0,"event":"sensor-ctl","sensors":["acceleration"],"delay-ms":66}"#,
            r#"{"id":0,"event":"sensor-ctl","sensors":["acceleration"],"delay-ms":1000}"#,
            r#"{"id":0,"event":"sensor-ctl","sensors":[],"delay-ms":1000}"#,
        ];
        assert_eq!(*told.lock().unwrap(), want);
    }

    #[test]
    fn sensors_hub_bounded() {
        let (hub, _) = hub();
        hub.announce(&wire::available_event(true));
        let ids: Vec<u64> = (0..CHANNELS_MAX).map(|_| hub.register(GuestTx::detached()).unwrap()).collect();
        assert_eq!(hub.register(GuestTx::detached()).err(), Some(libc::EBUSY));
        hub.unregister(ids[0]);
        assert!(hub.register(GuestTx::detached()).is_ok());
        // A bad sample is dropped, a good one goes nowhere while every channel is off.
        hub.sample(&Header::event(wire::SAMPLE, vec![]));
        hub.sample(&wire::sample_event(&wire::Sample { x: 0, y: 9_806_650, z: 0, t_us: 1 }));
        assert_eq!(hub.state.lock().unwrap().forwarded, 0);
        hub.update(ids[1], Effect::On(true));
        hub.sample(&wire::sample_event(&wire::Sample { x: 0, y: 9_806_650, z: 0, t_us: 2 }));
        assert_eq!(hub.state.lock().unwrap().forwarded, 1);
    }

    #[test]
    fn qemud_connect_args() {
        let service = QemudService::new(5);
        assert!(matches!(
            service.open_channel("boot-properties"),
            Err(libc::ENOENT)
        ));
        assert!(matches!(service.open_channel(""), Err(libc::ENOENT)));
        let mut channel = service.open_channel("sensors").ok().unwrap();
        assert_eq!(channel.feed(b"000clist-sensors"), vec![b"00015".to_vec()]);
    }
}
