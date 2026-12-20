#![allow(dead_code)]
//! Server-side model of kernel uevent netlink messages and device state.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Add,
    Remove,
    Change,
    Move,
    Online,
    Offline,
    Bind,
    Unbind,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Change => "change",
            Self::Move => "move",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Bind => "bind",
            Self::Unbind => "unbind",
        }
    }

    pub fn parse(word: &[u8]) -> Option<Action> {
        match word {
            b"add" => Some(Self::Add),
            b"remove" => Some(Self::Remove),
            b"change" => Some(Self::Change),
            b"move" => Some(Self::Move),
            b"online" => Some(Self::Online),
            b"offline" => Some(Self::Offline),
            b"bind" => Some(Self::Bind),
            b"unbind" => Some(Self::Unbind),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub devpath: String,
    pub subsystem: String,
    pub major: u32,
    pub minor: u32,
    pub devname: String,
    pub devmode: Option<u32>,
    pub devtype: Option<String>,
}

impl Device {
    /// A device with no node (M7-09: a power_supply, as on a real kernel) has an empty
    /// `devname`: its events carry no MAJOR, MINOR or DEVNAME, so ueventd makes no node.
    pub fn env(&self) -> Vec<String> {
        if self.devname.is_empty() {
            return Vec::new();
        }
        let mut env = vec![
            format!("MAJOR={}", self.major),
            format!("MINOR={}", self.minor),
            format!("DEVNAME={}", self.devname),
        ];
        if let Some(mode) = self.devmode {
            // C's %#o uses a single zero for zero itself.
            env.push(if mode == 0 {
                "DEVMODE=0".into()
            } else {
                format!("DEVMODE=0{mode:o}")
            });
        }
        if let Some(devtype) = &self.devtype {
            env.push(format!("DEVTYPE={devtype}"));
        }
        env
    }

    pub fn uevent_file(&self) -> String {
        self.env().into_iter().map(|s| s + "\n").collect()
    }

    pub fn dev_file(&self) -> String {
        format!("{}:{}\n", self.major, self.minor)
    }

    pub fn name(&self) -> &str {
        self.devpath.rsplit('/').next().unwrap_or("")
    }
}

pub fn encode(action: Action, dev: &Device, extra: &[String], seqnum: u64) -> Vec<u8> {
    let action = action.as_str();
    let mut msg = format!(
        "{action}@{}\0ACTION={action}\0DEVPATH={}\0SUBSYSTEM={}\0",
        dev.devpath, dev.devpath, dev.subsystem
    )
    .into_bytes();
    for item in extra.iter().chain(dev.env().iter()) {
        msg.extend_from_slice(item.as_bytes());
        msg.push(0);
    }
    msg.extend_from_slice(format!("SEQNUM={seqnum}\0").as_bytes());
    msg
}

pub fn decode(msg: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(msg).ok()?;
    let mut fields = text.split('\0');
    let header = fields.next()?;
    if !header.contains('@') {
        return None;
    }
    let mut env = Vec::new();
    for item in fields.filter(|s| !s.is_empty()) {
        let (key, value) = item.split_once('=')?;
        env.push((key.to_string(), value.to_string()));
    }
    Some((header.to_string(), env))
}

pub fn parse_synth(data: &[u8]) -> Result<(Action, Vec<String>), i32> {
    let data = match data.last() {
        Some(b'\n' | b'\0') => &data[..data.len() - 1],
        _ => data,
    };
    let mut words = data.split(|&c| c == b' ');
    let action = Action::parse(words.next().unwrap_or_default()).ok_or(libc::EINVAL)?;
    let Some(uuid) = words.next() else {
        return Ok((action, vec!["SYNTH_UUID=0".into()]));
    };
    if uuid.len() != 36
        || !uuid.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    {
        return Err(libc::EINVAL);
    }
    // All bytes are validated as ASCII before conversion.
    let mut env = vec![format!("SYNTH_UUID={}", std::str::from_utf8(uuid).unwrap())];
    for word in words {
        let equal = word.iter().position(|&c| c == b'=').ok_or(libc::EINVAL)?;
        let key = &word[..equal];
        let value = &word[equal + 1..];
        if key.is_empty()
            || value.is_empty()
            || !key.iter().chain(value).all(u8::is_ascii_alphanumeric)
        {
            return Err(libc::EINVAL);
        }
        env.push(format!("SYNTH_ARG_{}", std::str::from_utf8(word).unwrap()));
    }
    Ok((action, env))
}

pub trait Sink: Send {
    fn send(&self, msg: &[u8]) -> io::Result<()>;
}

impl Sink for OwnedFd {
    fn send(&self, msg: &[u8]) -> io::Result<()> {
        // The fd stays owned here, and send only reads this live slice.
        let sent = unsafe {
            libc::send(
                self.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

pub const MAX_SINKS: usize = 256;

pub struct Hub<S: Sink> {
    sinks: Vec<S>,
    seqnum: u64,
    devices: BTreeMap<String, Device>,
    dropped: u64,
}

impl<S: Sink> Hub<S> {
    pub fn new() -> Self {
        Self {
            sinks: Vec::new(),
            seqnum: 0,
            devices: BTreeMap::new(),
            dropped: 0,
        }
    }

    pub fn subscribe(&mut self, sink: S) -> Result<(), i32> {
        if self.sinks.len() >= MAX_SINKS {
            return Err(libc::ENOBUFS);
        }
        self.sinks.push(sink);
        Ok(())
    }

    pub fn sinks(&self) -> usize {
        self.sinks.len()
    }

    pub fn seqnum(&self) -> u64 {
        self.seqnum
    }

    pub fn device(&self, devpath: &str) -> Option<&Device> {
        self.devices.get(devpath)
    }

    pub fn devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.values()
    }

    pub fn add(&mut self, dev: Device) -> u64 {
        self.devices.insert(dev.devpath.clone(), dev.clone());
        self.broadcast(Action::Add, &dev, &[])
    }

    pub fn remove(&mut self, devpath: &str) -> Option<u64> {
        let dev = self.devices.get(devpath)?.clone();
        let seqnum = self.broadcast(Action::Remove, &dev, &[]);
        self.devices.remove(devpath);
        Some(seqnum)
    }

    pub fn emit(&mut self, devpath: &str, action: Action, extra: &[String]) -> Option<u64> {
        let dev = self.devices.get(devpath)?.clone();
        Some(self.broadcast(action, &dev, extra))
    }

    pub fn synth(&mut self, devpath: &str, data: &[u8]) -> Result<usize, i32> {
        if !self.devices.contains_key(devpath) {
            return Err(libc::ENODEV);
        }
        let (action, extra) = parse_synth(data)?;
        self.emit(devpath, action, &extra);
        Ok(data.len())
    }

    pub fn children(&self, dir: &str) -> Vec<String> {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        self.devices
            .keys()
            .filter_map(|path| path.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn broadcast(&mut self, action: Action, dev: &Device, extra: &[String]) -> u64 {
        self.seqnum += 1;
        let msg = encode(action, dev, extra, self.seqnum);
        self.sinks.retain(|sink| match sink.send(&msg) {
            Ok(()) => true,
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS)
                {
                    self.dropped += 1;
                    true
                } else {
                    !matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNREFUSED | libc::EPIPE | libc::ENOTCONN | libc::EBADF)
                    )
                }
            }
        });
        self.seqnum
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct FakeSink {
        messages: Arc<Mutex<Vec<Vec<u8>>>>,
        error: Option<i32>,
    }

    impl Sink for FakeSink {
        fn send(&self, msg: &[u8]) -> io::Result<()> {
            if let Some(error) = self.error {
                return Err(io::Error::from_raw_os_error(error));
            }
            self.messages.lock().unwrap().push(msg.to_vec());
            Ok(())
        }
    }

    fn zero() -> Device {
        Device {
            devpath: "/devices/virtual/mem/zero".into(),
            subsystem: "mem".into(),
            major: 1,
            minor: 5,
            devname: "zero".into(),
            devmode: Some(0o666),
            devtype: None,
        }
    }

    fn loop0() -> Device {
        Device {
            devpath: "/devices/virtual/block/loop0".into(),
            subsystem: "block".into(),
            major: 7,
            minor: 0,
            devname: "loop0".into(),
            devmode: None,
            devtype: Some("disk".into()),
        }
    }

    fn field(msg: &[u8], key: &str) -> String {
        decode(msg)
            .unwrap()
            .1
            .into_iter()
            .find(|(k, _)| k == key)
            .unwrap()
            .1
    }

    #[test]
    fn actions_are_exact() {
        for action in [
            Action::Add,
            Action::Remove,
            Action::Change,
            Action::Move,
            Action::Online,
            Action::Offline,
            Action::Bind,
            Action::Unbind,
        ] {
            assert_eq!(Action::parse(action.as_str().as_bytes()), Some(action));
        }
        for word in [b"Add".as_slice(), b"addx", b"ad", b"", b"add\0"] {
            assert_eq!(Action::parse(word), None);
        }
    }

    #[test]
    fn encoding_matches_kernel_order_and_round_trips() {
        let msg = encode(Action::Add, &zero(), &["SYNTH_UUID=0".into()], 7);
        assert_eq!(msg, b"add@/devices/virtual/mem/zero\0ACTION=add\0DEVPATH=/devices/virtual/mem/zero\0SUBSYSTEM=mem\0SYNTH_UUID=0\0MAJOR=1\0MINOR=5\0DEVNAME=zero\0DEVMODE=0666\0SEQNUM=7\0");
        let (header, env) = decode(&msg).unwrap();
        assert_eq!(header, "add@/devices/virtual/mem/zero");
        let rebuilt = std::iter::once(header)
            .chain(env.into_iter().map(|(k, v)| format!("{k}={v}")))
            .map(|s| s + "\0")
            .collect::<String>()
            .into_bytes();
        assert_eq!(rebuilt, msg);

        let msg = encode(Action::Add, &loop0(), &[], 8);
        assert_eq!(msg, b"add@/devices/virtual/block/loop0\0ACTION=add\0DEVPATH=/devices/virtual/block/loop0\0SUBSYSTEM=block\0MAJOR=7\0MINOR=0\0DEVNAME=loop0\0DEVTYPE=disk\0SEQNUM=8\0");
        assert_eq!(field(&msg, "DEVTYPE"), "disk");
        assert!(!decode(&msg).unwrap().1.iter().any(|(k, _)| k == "DEVMODE"));
    }

    #[test]
    fn decoding_validates_utf8_and_header() {
        for msg in [
            b"".as_slice(),
            b"add\0A=1\0",
            b"add@/x\0A=\xff\0",
            b"\xff@/x\0A=1\0",
            b"add@/x\0broken\0",
        ] {
            assert_eq!(decode(msg), None);
        }
        assert_eq!(
            decode(b"add@/x\0A=x=y\0\0"),
            Some(("add@/x".into(), vec![("A".into(), "x=y".into())]))
        );
    }

    #[test]
    fn sysfs_text_and_device_name() {
        assert_eq!(
            zero().uevent_file(),
            "MAJOR=1\nMINOR=5\nDEVNAME=zero\nDEVMODE=0666\n"
        );
        assert_eq!(zero().dev_file(), "1:5\n");
        assert_eq!(zero().name(), "zero");
        assert_eq!(
            loop0().uevent_file(),
            "MAJOR=7\nMINOR=0\nDEVNAME=loop0\nDEVTYPE=disk\n"
        );
        let mut dev = zero();
        dev.devmode = Some(0o644);
        assert_eq!(dev.env().last().unwrap(), "DEVMODE=0644");
        dev.devmode = Some(0);
        assert_eq!(dev.env().last().unwrap(), "DEVMODE=0");
    }

    #[test]
    fn synthetic_actions_without_arguments() {
        for (data, action) in [
            (b"add\n".as_slice(), Action::Add),
            (b"add", Action::Add),
            (b"add\0", Action::Add),
            (b"change", Action::Change),
            (b"remove", Action::Remove),
        ] {
            assert_eq!(parse_synth(data), Ok((action, vec!["SYNTH_UUID=0".into()])));
        }
        for data in [
            b"bogus".as_slice(),
            b"",
            b"\n",
            b"\0",
            b"addx",
            b"ad",
            b"add\n\n",
            b"add\0\0",
        ] {
            assert_eq!(parse_synth(data), Err(libc::EINVAL), "{data:?}");
        }
    }

    #[test]
    fn synthetic_uuid_and_arguments_are_strict() {
        let uuid = "12345678-1234-1234-1234-123456789abc";
        let expected = vec![
            format!("SYNTH_UUID={uuid}"),
            "SYNTH_ARG_A=1".into(),
            "SYNTH_ARG_B=x2".into(),
        ];
        for ending in ["", "\n", "\0"] {
            assert_eq!(
                parse_synth(format!("add {uuid} A=1 B=x2{ending}").as_bytes()),
                Ok((Action::Add, expected.clone()))
            );
        }
        assert_eq!(
            parse_synth(format!("change {uuid}").as_bytes()),
            Ok((Action::Change, vec![format!("SYNTH_UUID={uuid}")]))
        );
        let upper = uuid.to_uppercase();
        assert_eq!(
            parse_synth(format!("add {upper}").as_bytes()),
            Ok((Action::Add, vec![format!("SYNTH_UUID={upper}")]))
        );
        for args in [
            "".to_string(),
            "bad-uuid".into(),
            uuid.replace('-', "0"),
            uuid.replace('a', "g"),
            format!("{uuid}0"),
            format!("{uuid} A="),
            format!("{uuid} =1"),
            format!("{uuid} A"),
            format!("{uuid} A=1=2"),
            format!("{uuid} A_B=1"),
            format!("{uuid} A=x-2"),
            format!("{uuid} A=é"),
            format!("{uuid}  A=1"),
            format!("{uuid} A=1 "),
            format!("{uuid}\tA=1"),
            format!("{uuid} A=1\0B=2"),
        ] {
            assert_eq!(
                parse_synth(format!("add {args}").as_bytes()),
                Err(libc::EINVAL),
                "{args:?}"
            );
        }
        assert_eq!(
            parse_synth(format!(" add {uuid}").as_bytes()),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn multicast_sequence_and_device_lifecycle() {
        let first = FakeSink::default();
        let second = FakeSink::default();
        let mut hub = Hub::new();
        assert_eq!(hub.seqnum(), 0);
        assert_eq!(hub.dropped(), 0);
        hub.subscribe(first.clone()).unwrap();
        hub.subscribe(second.clone()).unwrap();
        let dev = zero();
        assert_eq!(hub.add(dev.clone()), 1);
        assert_eq!(hub.device(&dev.devpath), Some(&dev));
        assert_eq!(
            hub.emit(&dev.devpath, Action::Change, &["X=1".into()]),
            Some(2)
        );
        assert_eq!(hub.emit(&dev.devpath, Action::Remove, &[]), Some(3));
        assert_eq!(hub.device(&dev.devpath), Some(&dev));
        assert_eq!(hub.remove(&dev.devpath), Some(4));
        assert_eq!(hub.device(&dev.devpath), None);
        assert_eq!(hub.remove(&dev.devpath), None);
        assert_eq!(hub.emit(&dev.devpath, Action::Add, &[]), None);
        assert_eq!(hub.seqnum(), 4);
        let messages = first.messages.lock().unwrap();
        assert_eq!(*messages, *second.messages.lock().unwrap());
        assert_eq!(messages.len(), 4);
        for (i, msg) in messages.iter().enumerate() {
            assert_eq!(field(msg, "SEQNUM"), (i + 1).to_string());
        }
        assert_eq!(messages[0], encode(Action::Add, &dev, &[], 1));
        assert_eq!(field(&messages[1], "X"), "1");
        assert_eq!(field(&messages[3], "ACTION"), "remove");
    }

    #[test]
    fn unsubscribed_events_and_replacement() {
        let mut hub = Hub::<FakeSink>::new();
        let mut dev = zero();
        assert_eq!(hub.add(dev.clone()), 1);
        dev.devmode = Some(0o644);
        assert_eq!(hub.add(dev.clone()), 2);
        assert_eq!(hub.device(&dev.devpath), Some(&dev));
        assert_eq!(hub.devices().count(), 1);
        assert_eq!(hub.emit(&dev.devpath, Action::Online, &[]), Some(3));
        assert_eq!(hub.remove(&dev.devpath), Some(4));
        assert_eq!(hub.seqnum(), 4);
        assert_eq!(hub.sinks(), 0);
    }

    #[test]
    fn synthetic_write_checks_device_and_returns_original_length() {
        let sink = FakeSink::default();
        let mut hub = Hub::new();
        hub.subscribe(sink.clone()).unwrap();
        let dev = zero();
        assert_eq!(hub.synth(&dev.devpath, b"bogus"), Err(libc::ENODEV));
        assert_eq!(hub.seqnum(), 0);
        hub.add(dev.clone());
        assert_eq!(hub.synth(&dev.devpath, b"bogus"), Err(libc::EINVAL));
        assert_eq!(hub.seqnum(), 1);
        assert_eq!(hub.synth(&dev.devpath, b"add\n"), Ok(4));
        assert_eq!(hub.seqnum(), 2);
        let messages = sink.messages.lock().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(field(&messages[1], "SYNTH_UUID"), "0");
        assert_eq!(field(&messages[1], "ACTION"), "add");
    }

    #[test]
    fn send_errors_drop_messages_or_remove_sinks() {
        for error in [
            libc::ECONNREFUSED,
            libc::EPIPE,
            libc::ENOTCONN,
            libc::EBADF,
            libc::EAGAIN,
            libc::ENOBUFS,
            libc::EIO,
        ] {
            let healthy = FakeSink::default();
            let mut hub = Hub::new();
            hub.subscribe(FakeSink {
                error: Some(error),
                ..FakeSink::default()
            })
            .unwrap();
            hub.subscribe(healthy.clone()).unwrap();
            hub.add(zero());
            let dead = matches!(
                error,
                libc::ECONNREFUSED | libc::EPIPE | libc::ENOTCONN | libc::EBADF
            );
            assert_eq!(hub.sinks(), if dead { 1 } else { 2 }, "{error}");
            let dropped = if error == libc::EAGAIN || error == libc::ENOBUFS {
                1
            } else {
                0
            };
            assert_eq!(hub.dropped(), dropped, "{error}");
            hub.add(zero());
            assert_eq!(hub.dropped(), dropped * 2, "{error}");
            assert_eq!(healthy.messages.lock().unwrap().len(), 2);
        }
    }

    #[test]
    fn subscription_limit() {
        let sink = FakeSink::default();
        let mut hub = Hub::new();
        for _ in 0..MAX_SINKS {
            hub.subscribe(sink.clone()).unwrap();
        }
        assert_eq!(hub.sinks(), MAX_SINKS);
        assert_eq!(hub.subscribe(sink), Err(libc::ENOBUFS));
        assert_eq!(hub.sinks(), MAX_SINKS);
    }

    #[test]
    fn device_order_and_directory_children() {
        let mut hub = Hub::<FakeSink>::new();
        hub.add(zero());
        let mut null = zero();
        null.devpath = "/devices/virtual/mem/null".into();
        null.devname = "null".into();
        null.minor = 3;
        hub.add(null);
        hub.add(loop0());
        let mut nested = zero();
        nested.devpath = "/devices/virtual/mem/zero/child".into();
        hub.add(nested);
        assert_eq!(hub.children("/devices/virtual"), ["block", "mem"]);
        assert_eq!(hub.children("/devices/virtual/mem"), ["null", "zero"]);
        assert!(hub.children("/devices/virt").is_empty());
        assert!(hub.children("/devices/virtual/mem/null").is_empty());
        assert!(hub.children("/missing").is_empty());
        let paths: Vec<_> = hub.devices().map(|d| d.devpath.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/devices/virtual/block/loop0",
                "/devices/virtual/mem/null",
                "/devices/virtual/mem/zero",
                "/devices/virtual/mem/zero/child"
            ]
        );
    }

    fn socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        // Successful socketpair returns two new descriptors owned by this test.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn owned_fd_sends_datagram() {
        let (sender, receiver) = socketpair();
        let msg = encode(Action::Add, &zero(), &[], 1);
        Sink::send(&sender, &msg).unwrap();
        let mut buf = [0u8; 512];
        // The receive buffer is writable and MSG_DONTWAIT keeps failure bounded.
        let count = unsafe {
            libc::recv(
                receiver.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(count, msg.len() as isize);
        assert_eq!(&buf[..count as usize], msg);
    }

    #[test]
    fn owned_fd_closed_peer_returns_connection_refused() {
        let (sender, receiver) = socketpair();
        drop(receiver);
        assert_eq!(
            Sink::send(&sender, b"test").unwrap_err().raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
    }

    #[test]
    fn owned_fd_closed_peer_is_removed() {
        let (sender, receiver) = socketpair();
        drop(receiver);
        let mut hub = Hub::new();
        hub.subscribe(sender).unwrap();
        assert_eq!(hub.add(zero()), 1);
        assert_eq!(hub.sinks(), 0);
        assert_eq!(hub.dropped(), 0);
    }
}
