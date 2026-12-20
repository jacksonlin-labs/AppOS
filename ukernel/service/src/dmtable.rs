//! Tables own distinct lower-device references, including while inactive.

use crate::blockabi::*;
use std::collections::BTreeMap;

pub const DM_MAJOR: u32 = 254;

pub trait DmHost {
    fn find_dev(&self, text: &str) -> Option<(u32, u32)>;
    fn hold(&mut self, dev: (u32, u32));
    fn release(&mut self, dev: (u32, u32));
    fn openers(&self, minor: u32) -> i32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmTarget {
    pub start: u64,
    pub len: u64,
    pub kind: String,
    pub table: String,
    pub info: String,
    pub devs: Vec<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DmEvent {
    Created {
        minor: u32,
        name: String,
        uuid: String,
    },
    Activated {
        minor: u32,
    },
    Removed {
        minor: u32,
        name: String,
        uuid: String,
    },
}

struct Table {
    targets: Vec<DmTarget>,
    devices: Vec<(u32, u32)>,
    read_only: bool,
}

impl Table {
    fn destroy(self, host: &mut dyn DmHost) {
        for dev in self.devices {
            host.release(dev);
        }
    }

    fn device(&mut self, text: &str, host: &mut dyn DmHost) -> Result<(u32, u32), i32> {
        // dm_get_device reports ENODEV when a pathname cannot be resolved.
        let dev = host.find_dev(text).ok_or(libc::ENODEV)?;
        if !self.devices.contains(&dev) {
            host.hold(dev);
            // dm-table.c inserts newly acquired devices at the list head.
            self.devices.insert(0, dev);
        }
        Ok(dev)
    }

    fn sectors(&self) -> u64 {
        self.targets.last().map_or(0, |t| t.start + t.len)
    }

    fn verity(
        &mut self,
        spec: &DmTargetSpec,
        a: &[String],
        host: &mut dyn DmHost,
    ) -> Result<DmTarget, i32> {
        if !self.read_only || a.len() < 10 {
            return Err(libc::EINVAL);
        }
        let version = number(&a[0])?;
        if version > 1 {
            return Err(libc::EINVAL);
        }
        let data_dev = self.device(&a[1], host)?;
        let hash_dev = self.device(&a[2], host)?;
        let data_block = number(&a[3])?;
        let hash_block = number(&a[4])?;
        if !(512..=4096).contains(&data_block)
            || !data_block.is_power_of_two()
            || !(512..=i32::MAX as u64).contains(&hash_block)
            || !hash_block.is_power_of_two()
        {
            return Err(libc::EINVAL);
        }
        let blocks = number(&a[5])?;
        let hash_start = number(&a[6])?;
        let sectors = blocks.checked_mul(data_block / 512).ok_or(libc::EINVAL)?;
        hash_start
            .checked_mul(hash_block / 512)
            .ok_or(libc::EINVAL)?;
        if spec.length > sectors || !hex(&a[8]) || (a[9] != "-" && !hex(&a[9])) {
            return Err(libc::EINVAL);
        }
        let mut mode = None;
        let mut zero = false;
        let mut once = false;
        let mut tasklet = false;
        if a.len() > 10 {
            let count = number(&a[10])?;
            if count != (a.len() - 11) as u64 {
                return Err(libc::EINVAL);
            }
            for option in &a[11..] {
                let option = option.to_ascii_lowercase();
                match option.as_str() {
                    "ignore_corruption" | "restart_on_corruption" | "panic_on_corruption" => {
                        if mode.is_some() {
                            return Err(libc::EINVAL);
                        }
                        mode = Some(option);
                    }
                    "ignore_zero_blocks" => zero = true,
                    "check_at_most_once" => once = true,
                    "try_verify_in_tasklet" => tasklet = true,
                    // APEX does not use FEC or root-hash signature options.
                    _ => return Err(libc::EINVAL),
                }
            }
        }
        let mut options = Vec::new();
        if let Some(mode) = mode {
            options.push(mode);
        }
        if zero {
            options.push("ignore_zero_blocks".into());
        }
        if once {
            options.push("check_at_most_once".into());
        }
        if tasklet {
            options.push("try_verify_in_tasklet".into());
        }
        let mut table = format!(
            "{version} {}:{} {}:{} {data_block} {hash_block} {blocks} {hash_start} {} {} {}",
            data_dev.0,
            data_dev.1,
            hash_dev.0,
            hash_dev.1,
            a[7],
            a[8].to_ascii_lowercase(),
            a[9].to_ascii_lowercase()
        );
        if !options.is_empty() {
            table.push_str(&format!(" {} {}", options.len(), options.join(" ")));
        }
        Ok(DmTarget {
            start: spec.sector_start,
            len: spec.length,
            kind: "verity".into(),
            table,
            info: "V".into(),
            devs: vec![data_dev, hash_dev],
        })
    }

    fn populate(&mut self, p: &DmIoctl, input: &[u8], host: &mut dyn DmHost) -> Result<(), i32> {
        if p.target_count == 0 {
            return Err(libc::EINVAL);
        }
        let mut position = 0usize;
        let mut next = p.data_start as usize;
        for _ in 0..p.target_count {
            if next < DmTargetSpec::SIZE {
                return Err(libc::EINVAL);
            }
            position = position.checked_add(next).ok_or(libc::EINVAL)?;
            let mut spec = DmTargetSpec::decode(input.get(position..).ok_or(libc::EINVAL)?)
                .ok_or(libc::EINVAL)?;
            let params = input
                .get(position + DmTargetSpec::SIZE..)
                .ok_or(libc::EINVAL)?;
            let end = params.iter().position(|&v| v == 0).ok_or(libc::EINVAL)?;
            let params = std::str::from_utf8(&params[..end]).map_err(|_| libc::EINVAL)?;
            let end_sector = spec
                .sector_start
                .checked_add(spec.length)
                .ok_or(libc::EINVAL)?;
            if spec.length == 0
                || end_sector > (i64::MAX as u64 >> 9)
                || spec.sector_start != self.sectors()
            {
                return Err(libc::EINVAL);
            }
            spec.target_type[DM_MAX_TYPE_NAME - 1] = 0;
            let kind = spec.type_str();
            if !matches!(kind, "linear" | "verity" | "default-key" | "error") {
                return Err(libc::EINVAL);
            }
            if let Some(first) = self.targets.first() {
                if (first.kind == "verity" || kind == "verity") && first.kind != kind {
                    return Err(libc::EINVAL);
                }
            }
            let args = split_args(params);
            let target = if kind == "error" {
                // dm-target.c io_err_ctr takes no arguments and no device: every I/O fails.
                // libdm's CreatePlaceholderDevice loads one on 5.15+ (vold's userdata).
                if !args.is_empty() {
                    return Err(libc::EINVAL);
                }
                DmTarget {
                    start: spec.sector_start,
                    len: spec.length,
                    kind: kind.into(),
                    table: String::new(),
                    info: String::new(),
                    devs: Vec::new(),
                }
            } else if kind == "linear" || kind == "default-key" {
                let (device, offset) = if kind == "default-key" {
                    // libdm DmTargetDefaultKey v2: cipher key iv_offset device start,
                    // then a counted option list. Never retain key bytes in status.
                    if args.len()<5 || !hex(&args[1]) || number(&args[2])?!=0 {
                        return Err(libc::EINVAL);
                    }
                    if args.len()>5 {
                        let count=number(&args[5])? as usize;
                        if args.len()!=6+count || args[6..].iter().any(|s| !matches!(s.as_str(),"allow_discards"|"sector_size:4096"|"iv_large_sectors"|"wrappedkey_v0")) {
                            return Err(libc::EINVAL);
                        }
                    }
                    (3,4)
                } else { (0,1) };
                if kind == "linear" && args.len() != 2 {
                    return Err(libc::EINVAL);
                }
                let start = number(&args[offset])?;
                let dev = self.device(&args[device], host)?;
                DmTarget {
                    start: spec.sector_start,
                    len: spec.length,
                    kind: kind.into(),
                    table: format!("{}:{} {start}", dev.0, dev.1),
                    info: String::new(),
                    devs: vec![dev],
                }
            } else {
                self.verity(&spec, &args, host)?
            };
            self.targets.push(target);
            next = spec.next as usize;
        }
        Ok(())
    }

    fn load(p: &DmIoctl, input: &[u8], host: &mut dyn DmHost) -> Result<Self, i32> {
        let mut table = Self {
            targets: Vec::new(),
            devices: Vec::new(),
            read_only: p.flags & DM_READONLY_FLAG != 0,
        };
        if let Err(e) = table.populate(p, input, host) {
            table.destroy(host);
            return Err(e);
        }
        Ok(table)
    }
}

fn number(s: &str) -> Result<u64, i32> {
    s.parse().map_err(|_| libc::EINVAL)
}

fn hex(s: &str) -> bool {
    !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn split_args(s: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut word = String::new();
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            word.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c.is_ascii_whitespace() {
            if !word.is_empty() {
                result.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        result.push(word);
    }
    result
}

struct Device {
    name: String,
    uuid: String,
    suspended: bool,
    deferred: bool,
    live: Option<Table>,
    inactive: Option<Table>,
}

impl Device {
    fn selected(&self, p: &DmIoctl) -> Option<&Table> {
        if p.flags & DM_QUERY_INACTIVE_TABLE_FLAG != 0 {
            self.inactive.as_ref()
        } else {
            self.live.as_ref()
        }
    }

    fn status(&self, minor: u32, p: &mut DmIoctl, host: &dyn DmHost) {
        p.flags &= !(DM_SUSPEND_FLAG
            | DM_READONLY_FLAG
            | DM_ACTIVE_PRESENT_FLAG
            | DM_INTERNAL_SUSPEND_FLAG);
        if self.suspended {
            p.flags |= DM_SUSPEND_FLAG;
        }
        if self.deferred {
            p.flags |= DM_DEFERRED_REMOVE;
        }
        if self.live.is_some() {
            p.flags |= DM_ACTIVE_PRESENT_FLAG;
        }
        p.dev = new_encode_dev(DM_MAJOR, minor);
        p.open_count = host.openers(minor);
        // Only asynchronous target events increment event_nr in this kernel.
        p.event_nr = 0;
        p.target_count = 0;
        if let Some(table) = self.selected(p) {
            if table.read_only {
                p.flags |= DM_READONLY_FLAG;
            }
            p.target_count = table.targets.len() as u32;
        }
    }
}

pub struct DmTable {
    devices: BTreeMap<u32, Device>,
}

fn align(n: usize) -> usize {
    (n + 7) & !7
}

impl DmTable {
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }

    pub fn check_version(version: &mut [u32; 3]) -> Result<(), i32> {
        let compatible = version[0] == DM_VERSION_MAJOR && version[1] <= DM_VERSION_MINOR;
        *version = [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL];
        if compatible {
            Ok(())
        } else {
            Err(libc::EINVAL)
        }
    }

    pub fn exists(&self, minor: u32) -> bool {
        self.devices.contains_key(&minor)
    }
    pub fn live_targets(&self, minor: u32) -> Option<&[DmTarget]> {
        Some(&self.devices.get(&minor)?.live.as_ref()?.targets)
    }
    pub fn is_read_only(&self, minor: u32) -> bool {
        self.devices
            .get(&minor)
            .and_then(|d| d.live.as_ref())
            .is_some_and(|t| t.read_only)
    }
    pub fn is_suspended(&self, minor: u32) -> bool {
        self.devices.get(&minor).is_some_and(|d| d.suspended)
    }
    pub fn name(&self, minor: u32) -> Option<&str> {
        Some(&self.devices.get(&minor)?.name)
    }
    pub fn uuid(&self, minor: u32) -> Option<&str> {
        Some(&self.devices.get(&minor)?.uuid)
    }
    pub fn minor_by_name(&self, name: &str) -> Option<u32> {
        self.devices
            .iter()
            .find(|(_, d)| d.name == name)
            .map(|(&m, _)| m)
    }
    pub fn sectors(&self, minor: u32) -> u64 {
        self.devices
            .get(&minor)
            .and_then(|d| d.live.as_ref())
            .map_or(0, Table::sectors)
    }

    fn find(&self, p: &mut DmIoctl) -> Result<u32, i32> {
        let name = p.name_str();
        let uuid = p.uuid_str();
        let minor = if !uuid.is_empty() {
            if !name.is_empty() || p.dev != 0 {
                return Err(libc::ENXIO);
            }
            self.devices
                .iter()
                .find(|(_, d)| d.uuid == uuid)
                .map(|(&m, _)| m)
        } else if !name.is_empty() {
            if p.dev != 0 {
                return Err(libc::ENXIO);
            }
            self.minor_by_name(name)
        } else if p.dev != 0 {
            let (major, minor) = new_decode_dev(p.dev);
            (major == DM_MAJOR && self.exists(minor)).then_some(minor)
        } else {
            None
        }
        .ok_or(libc::ENXIO)?;
        let d = &self.devices[&minor];
        p.set_name(&d.name);
        p.set_uuid(&d.uuid);
        p.flags &= !DM_INACTIVE_PRESENT_FLAG;
        if d.inactive.is_some() {
            p.flags |= DM_INACTIVE_PRESENT_FLAG;
        }
        Ok(minor)
    }

    fn remove(&mut self, minor: u32, host: &mut dyn DmHost, events: &mut Vec<DmEvent>) {
        if let Some(d) = self.devices.remove(&minor) {
            if let Some(t) = d.inactive {
                t.destroy(host);
            }
            if let Some(t) = d.live {
                t.destroy(host);
            }
            events.push(DmEvent::Removed {
                minor,
                name: d.name,
                uuid: d.uuid,
            });
        }
    }

    pub fn last_close(&mut self, minor: u32, host: &mut dyn DmHost, events: &mut Vec<DmEvent>) {
        if host.openers(minor) == 0 && self.devices.get(&minor).is_some_and(|d| d.deferred) {
            self.remove(minor, host, events);
        }
    }

    fn list_devices(&self, p: &mut DmIoctl, output: &mut [u8]) {
        p.data_start = DmIoctl::SIZE as u32;
        let mut devices: Vec<_> = self
            .devices
            .iter()
            .filter(|(_, d)| d.name.starts_with(p.name_str()) && d.uuid.starts_with(p.uuid_str()))
            .collect();
        devices.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        let uuid = p.flags & DM_UUID_FLAG != 0;
        let size = |d: &Device| {
            align(12 + d.name.len() + 1)
                + 8
                + if uuid && !d.uuid.is_empty() {
                    align(d.uuid.len() + 1)
                } else {
                    0
                }
        };
        let needed: usize = devices.iter().map(|(_, d)| size(d)).sum();
        if output.len().saturating_sub(312) < needed.max(8) {
            p.flags |= DM_BUFFER_FULL_FLAG;
            return;
        }
        p.data_size = (312 + needed) as u32;
        let mut pos = 312;
        for (i, (&minor, d)) in devices.iter().enumerate() {
            let len = size(d);
            output[pos..pos + 8].copy_from_slice(&new_encode_dev(DM_MAJOR, minor).to_le_bytes());
            let next = if i + 1 < devices.len() { len as u32 } else { 0 };
            output[pos + 8..pos + 12].copy_from_slice(&next.to_le_bytes());
            write_string(output, pos + 12, &d.name);
            let tail = pos + align(12 + d.name.len() + 1);
            output[tail..tail + 4].copy_from_slice(&0u32.to_le_bytes());
            let flags = if !uuid {
                0
            } else if d.uuid.is_empty() {
                DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID
            } else {
                DM_NAME_LIST_FLAG_HAS_UUID
            };
            output[tail + 4..tail + 8].copy_from_slice(&flags.to_le_bytes());
            if uuid && !d.uuid.is_empty() {
                write_string(output, tail + 8, &d.uuid);
            }
            pos += len;
        }
    }

    fn versions(p: &mut DmIoctl, output: &mut [u8], one: bool) -> Result<(), i32> {
        let versions = [("linear", [1u32, 4, 0]), ("verity", [1u32, 9, 0]), ("default-key",[2u32,0,0]), ("error", [1u32, 6, 0])];
        let versions: Vec<_> = versions
            .into_iter()
            .filter(|(name, _)| !one || *name == p.name_str())
            .collect();
        if versions.is_empty() {
            return Err(libc::EINVAL);
        }
        // The kernel reserves seven alignment bytes per entry, even at the end.
        let needed: usize = versions
            .iter()
            .map(|(name, _)| 16 + name.len() + 1 + 7)
            .sum();
        p.data_start = 312;
        if output.len().saturating_sub(312) < needed {
            p.flags |= DM_BUFFER_FULL_FLAG;
            return Ok(());
        }
        p.data_size = (312 + needed) as u32;
        let mut pos = 312;
        for (i, (name, version)) in versions.iter().enumerate() {
            let len = align(16 + name.len() + 1);
            let next = if i + 1 == versions.len() {
                0
            } else {
                len as u32
            };
            output[pos..pos + 4].copy_from_slice(&next.to_le_bytes());
            for (j, v) in version.iter().enumerate() {
                output[pos + 4 + j * 4..pos + 8 + j * 4].copy_from_slice(&v.to_le_bytes());
            }
            write_string(output, pos + 16, name);
            pos += len;
        }
        Ok(())
    }

    pub fn ioctl(
        &mut self,
        cmd: u32,
        param: &[u8],
        host: &mut dyn DmHost,
        events: &mut Vec<DmEvent>,
    ) -> Result<Vec<u8>, i32> {
        if !matches!(
            cmd,
            DM_REMOVE_ALL_CMD
                | DM_LIST_DEVICES_CMD
                | DM_DEV_CREATE_CMD
                | DM_DEV_REMOVE_CMD
                | DM_DEV_SUSPEND_CMD
                | DM_DEV_STATUS_CMD
                | DM_TABLE_LOAD_CMD
                | DM_TABLE_CLEAR_CMD
                | DM_TABLE_DEPS_CMD
                | DM_TABLE_STATUS_CMD
                | DM_LIST_VERSIONS_CMD
                | DM_GET_TARGET_VERSION_CMD
        ) {
            // The image's libdm does not call rename, wait, messages, geometry or arm-poll.
            return Err(libc::ENOTTY);
        }
        let mut p = DmIoctl::decode(param).ok_or(libc::EINVAL)?;
        let capacity = p.data_size as usize;
        if capacity < DmIoctl::DATA_OFFSET || capacity > param.len() {
            return Err(libc::EINVAL);
        }
        let input = &param[..capacity];
        p.flags &= !(DM_BUFFER_FULL_FLAG
            | DM_UEVENT_GENERATED_FLAG
            | DM_SECURE_DATA_FLAG
            | DM_DATA_OUT_FLAG);
        if !matches!(
            cmd,
            DM_REMOVE_ALL_CMD | DM_LIST_DEVICES_CMD | DM_LIST_VERSIONS_CMD
        ) {
            p.name[DM_NAME_LEN - 1] = 0;
            p.uuid[DM_UUID_LEN - 1] = 0;
            if cmd == DM_DEV_CREATE_CMD && p.name_str().is_empty() {
                return Err(libc::EINVAL);
            }
            if cmd != DM_DEV_CREATE_CMD && !p.name_str().is_empty() && !p.uuid_str().is_empty() {
                return Err(libc::ENXIO);
            }
        }
        p.data_size = DmIoctl::DATA_OFFSET as u32;
        let mut output = input.to_vec();
        match cmd {
            DM_REMOVE_ALL_CMD => {
                // Releasing an upper table may make a previously skipped device removable.
                loop {
                    let mut progress = false;
                    let mut minors: Vec<_> = self.devices.keys().copied().collect();
                    minors.sort_by(|a, b| self.devices[a].name.cmp(&self.devices[b].name));
                    for minor in minors {
                        if host.openers(minor) != 0 {
                            if p.flags & DM_DEFERRED_REMOVE != 0 {
                                self.devices.get_mut(&minor).unwrap().deferred = true;
                            }
                        } else {
                            self.remove(minor, host, events);
                            progress = true;
                        }
                    }
                    if !progress {
                        break;
                    }
                }
                p.data_size = 0;
            }
            DM_LIST_DEVICES_CMD => self.list_devices(&mut p, &mut output),
            DM_LIST_VERSIONS_CMD | DM_GET_TARGET_VERSION_CMD => {
                Self::versions(&mut p, &mut output, cmd == DM_GET_TARGET_VERSION_CMD)?
            }
            DM_DEV_CREATE_CMD => {
                let name = p.name_str().to_owned();
                let uuid = p.uuid_str().to_owned();
                if name.contains('/') {
                    return Err(libc::EINVAL);
                }
                if self.minor_by_name(&name).is_some()
                    || (!uuid.is_empty() && self.devices.values().any(|d| d.uuid == uuid))
                {
                    return Err(libc::EBUSY);
                }
                let minor = if p.flags & DM_PERSISTENT_DEV_FLAG != 0 {
                    new_decode_dev(p.dev).1
                } else {
                    let mut free = 0;
                    for &m in self.devices.keys() {
                        if m != free {
                            break;
                        }
                        free += 1;
                    }
                    free
                };
                if self.exists(minor) {
                    return Err(libc::EBUSY);
                }
                // alloc_dev starts with clear flags; the first table swap suspends it.
                self.devices.insert(
                    minor,
                    Device {
                        name: name.clone(),
                        uuid: uuid.clone(),
                        suspended: false,
                        deferred: false,
                        live: None,
                        inactive: None,
                    },
                );
                p.flags &= !DM_INACTIVE_PRESENT_FLAG;
                self.devices[&minor].status(minor, &mut p, host);
                events.push(DmEvent::Created { minor, name, uuid });
            }
            _ => {
                let minor = self.find(&mut p)?;
                if cmd == DM_DEV_REMOVE_CMD {
                    if host.openers(minor) != 0 {
                        if p.flags & DM_DEFERRED_REMOVE == 0 {
                            return Err(libc::EBUSY);
                        }
                        self.devices.get_mut(&minor).unwrap().deferred = true;
                    } else {
                        self.remove(minor, host, events);
                        p.flags = (p.flags & !DM_DEFERRED_REMOVE) | DM_UEVENT_GENERATED_FLAG;
                    }
                } else {
                    let d = self.devices.get_mut(&minor).unwrap();
                    match cmd {
                        DM_TABLE_LOAD_CMD => {
                            let table = Table::load(&p, input, host)?;
                            if d.live
                                .as_ref()
                                .is_some_and(|t| t.targets[0].kind == "verity")
                                && table.targets[0].kind != "verity"
                            {
                                table.destroy(host);
                                return Err(libc::EINVAL);
                            }
                            if let Some(old) = d.inactive.replace(table) {
                                old.destroy(host);
                            }
                            p.flags |= DM_INACTIVE_PRESENT_FLAG;
                        }
                        DM_TABLE_CLEAR_CMD => {
                            if let Some(old) = d.inactive.take() {
                                old.destroy(host);
                            }
                            p.flags &= !DM_INACTIVE_PRESENT_FLAG;
                        }
                        DM_DEV_SUSPEND_CMD => {
                            if p.flags & DM_SUSPEND_FLAG != 0 {
                                d.suspended = true;
                            } else {
                                if let Some(new) = d.inactive.take() {
                                    d.suspended = true;
                                    if let Some(old) = d.live.replace(new) {
                                        old.destroy(host);
                                    }
                                    p.flags &= !DM_INACTIVE_PRESENT_FLAG;
                                    events.push(DmEvent::Activated { minor });
                                }
                                if d.suspended {
                                    if d.live.is_none() {
                                        return Err(libc::EINVAL);
                                    }
                                    d.suspended = false;
                                    p.flags |= DM_UEVENT_GENERATED_FLAG;
                                }
                            }
                        }
                        _ => {}
                    }
                    d.status(minor, &mut p, host);
                    if let Some(table) = d.selected(&p) {
                        if cmd == DM_TABLE_DEPS_CMD {
                            deps(table, &mut p, &mut output);
                        }
                        if cmd == DM_TABLE_STATUS_CMD {
                            status(table, &mut p, &mut output);
                        }
                    }
                }
            }
        }
        let size = p.data_size as usize;
        let header_len = size.min(DmIoctl::SIZE);
        output[..header_len].copy_from_slice(&p.encode()[..header_len]);
        output.truncate(size);
        Ok(output)
    }
}

fn write_string(output: &mut [u8], pos: usize, s: &str) {
    output[pos..pos + s.len()].copy_from_slice(s.as_bytes());
    output[pos + s.len()] = 0;
}

fn deps(table: &Table, p: &mut DmIoctl, output: &mut [u8]) {
    p.data_start = 312;
    let needed = 8 + table.devices.len() * 8;
    if output.len().saturating_sub(312) < needed {
        p.flags |= DM_BUFFER_FULL_FLAG;
        return;
    }
    output[312..316].copy_from_slice(&(table.devices.len() as u32).to_le_bytes());
    for (i, &(major, minor)) in table.devices.iter().enumerate() {
        output[320 + i * 8..328 + i * 8]
            .copy_from_slice(&new_encode_dev(major, minor).to_le_bytes());
    }
    p.data_size = (312 + needed) as u32;
}

fn status(table: &Table, p: &mut DmIoctl, output: &mut [u8]) {
    p.data_start = 312;
    let mut pos = 312;
    for t in &table.targets {
        if output.len().saturating_sub(pos) <= DmTargetSpec::SIZE {
            p.flags |= DM_BUFFER_FULL_FLAG;
            break;
        }
        let mut spec = DmTargetSpec::decode(&output[pos..]).unwrap();
        spec.sector_start = t.start;
        spec.length = t.len;
        spec.status = 0;
        spec.target_type[..15].fill(0);
        spec.target_type[..t.kind.len()].copy_from_slice(t.kind.as_bytes());
        output[pos..pos + 40].copy_from_slice(&spec.encode());
        let text = if p.flags & DM_STATUS_TABLE_FLAG != 0 {
            &t.table
        } else {
            &t.info
        };
        let remaining = output.len() - pos - 40;
        if text.len() + 1 >= remaining {
            p.flags |= DM_BUFFER_FULL_FLAG;
            break;
        }
        write_string(output, pos + 40, text);
        let used = pos + 40 + text.len() + 1;
        p.data_size = used as u32;
        let next = align(used);
        if next > output.len() {
            p.flags |= DM_BUFFER_FULL_FLAG;
            break;
        }
        spec.next = (next - 312) as u32;
        output[pos..pos + 40].copy_from_slice(&spec.encode());
        pos = next;
    }
    p.target_count = table.targets.len() as u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Host {
        paths: BTreeMap<String, (u32, u32)>,
        refs: BTreeMap<(u32, u32), i32>,
        opens: BTreeMap<u32, i32>,
        holds: Vec<(u32, u32)>,
        releases: Vec<(u32, u32)>,
    }

    impl DmHost for Host {
        fn find_dev(&self, text: &str) -> Option<(u32, u32)> {
            self.paths.get(text).copied().or_else(|| {
                let (major, minor) = text.split_once(':')?;
                let dev = (major.parse().ok()?, minor.parse().ok()?);
                self.paths.values().any(|&v| v == dev).then_some(dev)
            })
        }
        fn hold(&mut self, dev: (u32, u32)) {
            *self.refs.entry(dev).or_default() += 1;
            self.holds.push(dev);
        }
        fn release(&mut self, dev: (u32, u32)) {
            let refs = self.refs.get_mut(&dev).expect("release must follow hold");
            assert!(*refs > 0);
            *refs -= 1;
            self.releases.push(dev);
        }
        fn openers(&self, minor: u32) -> i32 {
            self.opens.get(&minor).copied().unwrap_or(0)
                + self.refs.get(&(DM_MAJOR, minor)).copied().unwrap_or(0)
        }
    }

    struct Fixture {
        dm: DmTable,
        host: Host,
        events: Vec<DmEvent>,
    }

    impl Fixture {
        fn new() -> Self {
            let mut host = Host::default();
            host.paths.insert("/dev/block/loop3".into(), (7, 24));
            host.paths.insert("/dev/block/loop4".into(), (7, 32));
            host.paths.insert("/dev/block/data disk".into(), (7, 40));
            Self {
                dm: DmTable::new(),
                host,
                events: Vec::new(),
            }
        }
        fn call(&mut self, cmd: u32, input: &[u8]) -> Result<Vec<u8>, i32> {
            self.dm.ioctl(cmd, input, &mut self.host, &mut self.events)
        }
        fn query(&mut self, cmd: u32, name: &str, flags: u32, size: usize) -> Vec<u8> {
            self.call(cmd, &request(name, flags, size)).unwrap()
        }
        fn create(&mut self, name: &str, uuid: &str) -> u32 {
            let mut p = header(name, 0, 312);
            p.set_uuid(uuid);
            let out = self.call(DM_DEV_CREATE_CMD, &p.encode()).unwrap();
            assert_eq!(out.len(), 305);
            new_decode_dev(DmIoctl::decode(&out).unwrap().dev).1
        }
        fn linear(&mut self, name: &str, dev: &str) {
            self.call(
                DM_TABLE_LOAD_CMD,
                &load(name, 0, &[(0, 128, "linear", &format!("{dev} 8"))]),
            )
            .unwrap();
        }
        fn resume(&mut self, name: &str) -> DmIoctl {
            DmIoctl::decode(&self.query(DM_DEV_SUSPEND_CMD, name, 0, 312)).unwrap()
        }
        fn balanced(&self) {
            assert!(self.host.refs.values().all(|&n| n == 0));
            let mut holds = self.host.holds.clone();
            let mut releases = self.host.releases.clone();
            holds.sort();
            releases.sort();
            assert_eq!(holds, releases);
        }
    }

    fn header(name: &str, flags: u32, size: usize) -> DmIoctl {
        let mut p = DmIoctl::zeroed();
        p.version = [4, 47, 0];
        p.data_size = size as u32;
        p.data_start = 312;
        p.flags = flags;
        p.set_name(name);
        p
    }

    fn request(name: &str, flags: u32, size: usize) -> Vec<u8> {
        let mut b = header(name, flags, size).encode().to_vec();
        b.resize(size, 0);
        b
    }

    fn load(name: &str, flags: u32, targets: &[(u64, u64, &str, &str)]) -> Vec<u8> {
        let mut b = vec![0; 312];
        for &(start, len, kind, params) in targets {
            let size = align(40 + params.len() + 1);
            let mut spec = DmTargetSpec {
                sector_start: start,
                length: len,
                status: 0,
                next: size as u32,
                target_type: [0; 16],
            };
            spec.target_type[..kind.len()].copy_from_slice(kind.as_bytes());
            let pos = b.len();
            b.resize(pos + size, 0);
            b[pos..pos + 40].copy_from_slice(&spec.encode());
            write_string(&mut b, pos + 40, params);
        }
        let mut p = header(name, flags, b.len());
        p.target_count = targets.len() as u32;
        b[..312].copy_from_slice(&p.encode());
        b
    }

    fn verity_params() -> String {
        format!("1 /dev/block/loop3 /dev/block/loop3 4096 4096 1486 1487 sha256 {} AABBCCDD 2 restart_on_corruption ignore_zero_blocks", "AB".repeat(32))
    }

    fn u32_at(b: &[u8], pos: usize) -> u32 {
        u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap())
    }
    fn u64_at(b: &[u8], pos: usize) -> u64 {
        u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap())
    }

    #[test]
    fn apex_activation_sequence() {
        let mut f = Fixture::new();
        let minor = f.create("com.android.test", "APEX-test");
        assert_eq!(minor, 0);
        assert!(f.dm.exists(0));
        assert_eq!(f.dm.name(0), Some("com.android.test"));
        assert_eq!(f.dm.uuid(0), Some("APEX-test"));
        assert_eq!(f.dm.sectors(0), 0);
        assert_eq!(f.dm.live_targets(0), None);
        assert!(!f.dm.is_suspended(0));
        assert_eq!(
            f.events,
            vec![DmEvent::Created {
                minor: 0,
                name: "com.android.test".into(),
                uuid: "APEX-test".into()
            }]
        );
        let b = load(
            "com.android.test",
            DM_READONLY_FLAG,
            &[(0, 1486 * 8, "verity", &verity_params())],
        );
        let out = f.call(DM_TABLE_LOAD_CMD, &b).unwrap();
        assert_eq!(out.len(), 305);
        let p = DmIoctl::decode(&out).unwrap();
        assert_ne!(p.flags & DM_INACTIVE_PRESENT_FLAG, 0);
        assert_eq!(p.target_count, 0);
        assert_eq!(p.flags & DM_READONLY_FLAG, 0);
        assert_eq!(f.host.holds, vec![(7, 24)]);
        let p = f.resume("com.android.test");
        assert_eq!(
            p.flags & (DM_UEVENT_GENERATED_FLAG | DM_ACTIVE_PRESENT_FLAG | DM_READONLY_FLAG),
            DM_UEVENT_GENERATED_FLAG | DM_ACTIVE_PRESENT_FLAG | DM_READONLY_FLAG
        );
        assert_eq!(p.flags & (DM_SUSPEND_FLAG | DM_INACTIVE_PRESENT_FLAG), 0);
        assert!(f.dm.is_read_only(minor));
        assert!(!f.dm.is_suspended(minor));
        assert_eq!(f.events[1], DmEvent::Activated { minor });
        assert_eq!(f.dm.sectors(minor), 11888);
        assert_eq!(
            f.dm.live_targets(minor).unwrap()[0].devs,
            vec![(7, 24), (7, 24)]
        );
        let b = f.query(DM_DEV_STATUS_CMD, "com.android.test", 0, 312);
        assert_eq!(b.len(), 305);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!((p.target_count, p.open_count, p.event_nr), (1, 0, 0));
        assert_eq!(p.dev, 0xfe00);
        assert_eq!(p.uuid_str(), "APEX-test");
        assert_eq!(p.flags, DM_ACTIVE_PRESENT_FLAG | DM_READONLY_FLAG);
        let b = f.query(
            DM_TABLE_STATUS_CMD,
            "com.android.test",
            DM_STATUS_TABLE_FLAG,
            2048,
        );
        let p = DmIoctl::decode(&b).unwrap();
        let spec = DmTargetSpec::decode(&b[p.data_start as usize..]).unwrap();
        let expected = format!("1 7:24 7:24 4096 4096 1486 1487 sha256 {} aabbccdd 2 restart_on_corruption ignore_zero_blocks", "ab".repeat(32));
        assert_eq!(cstr(&b[352..]), expected);
        assert_eq!(
            (spec.sector_start, spec.length, spec.status, spec.type_str()),
            (0, 11888, 0, "verity")
        );
        assert_eq!(spec.next, align(40 + expected.len() + 1) as u32);
        assert_eq!(b.len(), 352 + expected.len() + 1);
        assert_eq!(p.data_size as usize, b.len());
        let b = f.query(DM_TABLE_STATUS_CMD, "com.android.test", 0, 2048);
        assert_eq!(cstr(&b[352..]), "V");
        assert_eq!(b.len(), 354);
        assert_eq!(DmTargetSpec::decode(&b[312..]).unwrap().next, 48);
        assert_eq!(
            f.resume("com.android.test").flags & DM_UEVENT_GENERATED_FLAG,
            0
        );
        assert_eq!(f.events.len(), 2);
        f.host.opens.insert(minor, 1);
        assert_eq!(
            f.call(DM_DEV_REMOVE_CMD, &request("com.android.test", 0, 312)),
            Err(libc::EBUSY)
        );
        assert!(f.host.releases.is_empty());
        f.host.opens.insert(minor, 0);
        let b = f.query(DM_DEV_REMOVE_CMD, "com.android.test", 0, 312);
        assert_ne!(
            DmIoctl::decode(&b).unwrap().flags & DM_UEVENT_GENERATED_FLAG,
            0
        );
        f.balanced();
        assert_eq!(f.host.releases, vec![(7, 24)]);
        assert!(!f.dm.exists(minor));
        assert_eq!(
            f.events.last(),
            Some(&DmEvent::Removed {
                minor,
                name: "com.android.test".into(),
                uuid: "APEX-test".into()
            })
        );
        assert_eq!(
            f.call(DM_DEV_STATUS_CMD, &request("com.android.test", 0, 312)),
            Err(libc::ENXIO)
        );
    }

    #[test]
    fn buffer_full() {
        let mut f = Fixture::new();
        f.create("a", "u");
        f.linear("a", "7:24");
        f.resume("a");
        for (cmd, flags, size) in [
            (DM_TABLE_STATUS_CMD, DM_STATUS_TABLE_FLAG, 352),
            (DM_TABLE_STATUS_CMD, DM_STATUS_TABLE_FLAG, 358),
            (DM_LIST_DEVICES_CMD, 0, 320),
            (DM_LIST_VERSIONS_CMD, 0, 360),
        ] {
            let b = f.query(
                cmd,
                if cmd == DM_TABLE_STATUS_CMD { "a" } else { "" },
                flags,
                size,
            );
            let p = DmIoctl::decode(&b).unwrap();
            assert_ne!(p.flags & DM_BUFFER_FULL_FLAG, 0);
            assert_eq!(p.data_start, 312);
            assert_eq!(b.len(), 305);
        }
        // A complete first record is returned when the next target does not fit.
        f.call(
            DM_TABLE_LOAD_CMD,
            &load(
                "a",
                0,
                &[(0, 128, "linear", "7:24 8"), (128, 64, "linear", "7:32 16")],
            ),
        )
        .unwrap();
        f.resume("a");
        let b = f.query(DM_TABLE_STATUS_CMD, "a", DM_STATUS_TABLE_FLAG, 400);
        let p = DmIoctl::decode(&b).unwrap();
        assert_ne!(p.flags & DM_BUFFER_FULL_FLAG, 0);
        assert_eq!(p.target_count, 2);
        assert_eq!(b.len(), 359);
        assert_eq!(DmTargetSpec::decode(&b[312..]).unwrap().next, 48);
        let b = f.query(DM_TABLE_STATUS_CMD, "a", DM_STATUS_TABLE_FLAG, 359);
        assert_ne!(DmIoctl::decode(&b).unwrap().flags & DM_BUFFER_FULL_FLAG, 0);
        assert_eq!(b.len(), 305);
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
        f.balanced();
    }

    #[test]
    fn list_devices_format() {
        let mut f = Fixture::new();
        f.create("zeta", "");
        f.create("alpha", "uuid-alpha");
        let b = f.query(DM_LIST_DEVICES_CMD, "", DM_UUID_FLAG, 1024);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!(p.data_start, 312);
        assert_eq!(p.data_size as usize, b.len());
        assert_eq!(u64_at(&b, 312), new_encode_dev(254, 1));
        assert_eq!(cstr(&b[324..]), "alpha");
        let tail = 312 + align(12 + 6);
        assert_eq!(u32_at(&b, tail), 0);
        assert_eq!(u32_at(&b, tail + 4), DM_NAME_LIST_FLAG_HAS_UUID);
        assert_eq!(cstr(&b[tail + 8..]), "uuid-alpha");
        let next = u32_at(&b, 320) as usize;
        assert_eq!(next, align(18) + 8 + align(11));
        let pos = 312 + next;
        assert_eq!(u64_at(&b, pos), new_encode_dev(254, 0));
        assert_eq!(u32_at(&b, pos + 8), 0);
        assert_eq!(cstr(&b[pos + 12..]), "zeta");
        assert_eq!(
            u32_at(&b, pos + align(17) + 4),
            DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID
        );
        assert_eq!(b.len(), pos + align(17) + 8);
        let b = f.query(DM_LIST_DEVICES_CMD, "", 0, 1024);
        assert_eq!(u32_at(&b, 312 + align(18) + 4), 0);
        let mut p = header("al", DM_UUID_FLAG, 1024);
        p.set_uuid("uuid-");
        let mut input = p.encode().to_vec();
        input.resize(1024, 0);
        let b = f.call(DM_LIST_DEVICES_CMD, &input).unwrap();
        assert_eq!(u32_at(&b, 320), 0);
        assert_eq!(cstr(&b[324..]), "alpha");
        p.set_uuid("missing");
        input[..312].copy_from_slice(&p.encode());
        let b = f.call(DM_LIST_DEVICES_CMD, &input).unwrap();
        assert_eq!(b.len(), 312);
        assert_eq!(DmIoctl::decode(&b).unwrap().flags & DM_BUFFER_FULL_FLAG, 0);
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
    }

    #[test]
    fn default_key_v2_roundtrip_hides_key() {
        let mut f=Fixture::new();let minor=f.create("metadata","");
        let params="aes-xts-plain64 0123456789abcdef 0 /dev/block/loop3 8 3 allow_discards sector_size:4096 iv_large_sectors";
        f.call(DM_TABLE_LOAD_CMD,&load("metadata",0,&[(0,128,"default-key",params)])).unwrap();
        f.resume("metadata");
        let t=&f.dm.live_targets(minor).unwrap()[0];
        assert_eq!(t.kind,"default-key");assert_eq!(t.table,"7:24 8");assert_eq!(t.devs,vec![(7,24)]);
        let b=f.query(DM_TABLE_STATUS_CMD,"metadata",DM_STATUS_TABLE_FLAG,1024);
        assert!(!b.windows(16).any(|w|w==b"0123456789abcdef"));
        let b=f.query(DM_GET_TARGET_VERSION_CMD,"default-key",0,1024);
        assert_eq!([u32_at(&b,316),u32_at(&b,320),u32_at(&b,324)],[2,0,0]);
        assert_eq!(f.call(DM_TABLE_LOAD_CMD,&load("metadata",0,&[(0,128,"default-key",&params.replace("3 allow", "4 allow"))])),Err(libc::EINVAL));
    }

    #[test]
    fn error_target_is_libdm_placeholder() {
        let mut f = Fixture::new();
        let minor = f.create("userdata", "");
        f.call(DM_TABLE_LOAD_CMD, &load("userdata", 0, &[(0, 1, "error", "")])).unwrap();
        f.resume("userdata");
        let t = &f.dm.live_targets(minor).unwrap()[0];
        assert_eq!((t.kind.as_str(), t.table.as_str(), t.len), ("error", "", 1));
        assert!(t.devs.is_empty());
        assert_eq!(f.dm.sectors(minor), 1);
        assert_eq!(f.call(DM_TABLE_LOAD_CMD, &load("userdata", 0, &[(0, 1, "error", "x")])), Err(libc::EINVAL));
        // vold then replaces it with its default-key table.
        let params = "aes-xts-plain64 0123456789abcdef 0 /dev/block/loop3 0 1 sector_size:4096";
        f.call(DM_TABLE_LOAD_CMD, &load("userdata", 0, &[(0, 128, "default-key", params)])).unwrap();
        f.resume("userdata");
        assert_eq!(f.dm.live_targets(minor).unwrap()[0].kind, "default-key");
    }

    #[test]
    fn list_versions_format() {
        let mut f = Fixture::new();
        let b = f.query(DM_LIST_VERSIONS_CMD, "", 0, 1024);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!(p.data_start, 312);
        assert_eq!(b.len(), 436);
        assert_eq!(u32_at(&b, 312), 24);
        assert_eq!(cstr(&b[328..]), "linear");
        assert_eq!(
            [u32_at(&b, 316), u32_at(&b, 320), u32_at(&b, 324)],
            [1, 4, 0]
        );
        assert_eq!(u32_at(&b, 336), 24);
        assert_eq!(cstr(&b[352..]), "verity");
        assert_eq!(
            [u32_at(&b, 340), u32_at(&b, 344), u32_at(&b, 348)],
            [1, 9, 0]
        );
        assert_eq!(u32_at(&b,360),32);
        assert_eq!(cstr(&b[376..]),"default-key");
        assert_eq!([u32_at(&b,364),u32_at(&b,368),u32_at(&b,372)],[2,0,0]);
        assert_eq!(u32_at(&b,392),0);
        assert_eq!(cstr(&b[408..]),"error");
        assert_eq!([u32_at(&b,396),u32_at(&b,400),u32_at(&b,404)],[1,6,0]);
        let b = f.query(DM_GET_TARGET_VERSION_CMD, "verity", 0, 1024);
        assert_eq!(b.len(), 342);
        assert_eq!(u32_at(&b, 312), 0);
        assert_eq!(cstr(&b[328..]), "verity");
        assert_eq!(u32_at(&b, 320), 9);
        assert_eq!(
            f.call(DM_GET_TARGET_VERSION_CMD, &request("crypt", 0, 1024)),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn inactive_query() {
        let mut f = Fixture::new();
        f.create("a", "");
        f.linear("a", "7:24");
        let flags = DM_QUERY_INACTIVE_TABLE_FLAG | DM_STATUS_TABLE_FLAG;
        let b = f.query(DM_TABLE_STATUS_CMD, "a", flags, 1024);
        let p = DmIoctl::decode(&b).unwrap();
        assert_ne!(p.flags & DM_INACTIVE_PRESENT_FLAG, 0);
        assert_eq!(p.flags & DM_ACTIVE_PRESENT_FLAG, 0);
        assert_eq!(p.target_count, 1);
        assert_eq!(cstr(&b[352..]), "7:24 8");
        assert_eq!(f.query(DM_TABLE_STATUS_CMD, "a", 0, 1024).len(), 305);
        f.resume("a");
        f.call(
            DM_TABLE_LOAD_CMD,
            &load("a", DM_READONLY_FLAG, &[(0, 64, "linear", "7:32 16")]),
        )
        .unwrap();
        let b = f.query(DM_TABLE_STATUS_CMD, "a", flags, 1024);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!(
            p.flags & (DM_ACTIVE_PRESENT_FLAG | DM_INACTIVE_PRESENT_FLAG | DM_READONLY_FLAG),
            DM_ACTIVE_PRESENT_FLAG | DM_INACTIVE_PRESENT_FLAG | DM_READONLY_FLAG
        );
        assert_eq!(cstr(&b[352..]), "7:32 16");
        assert_eq!(f.dm.sectors(0), 128);
        assert!(!f.dm.is_read_only(0));
        let b = f.query(DM_TABLE_DEPS_CMD, "a", DM_QUERY_INACTIVE_TABLE_FLAG, 1024);
        assert_eq!(u32_at(&b, 312), 1);
        assert_eq!(u64_at(&b, 320), new_encode_dev(7, 32));
        let b = f.query(DM_TABLE_DEPS_CMD, "a", 0, 1024);
        assert_eq!(b.len(), 328);
        assert_eq!(u64_at(&b, 320), new_encode_dev(7, 24));
        let b = f.query(DM_TABLE_DEPS_CMD, "a", 0, 320);
        assert_ne!(DmIoctl::decode(&b).unwrap().flags & DM_BUFFER_FULL_FLAG, 0);
        f.query(DM_TABLE_CLEAR_CMD, "a", 0, 312);
        assert_eq!(f.host.releases, vec![(7, 32)]);
        assert_eq!(f.query(DM_TABLE_STATUS_CMD, "a", flags, 1024).len(), 305);
        let b = f.query(DM_DEV_STATUS_CMD, "a", DM_QUERY_INACTIVE_TABLE_FLAG, 312);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!(p.target_count, 0);
        assert_eq!(p.flags & DM_INACTIVE_PRESENT_FLAG, 0);
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
        f.balanced();
    }

    #[test]
    fn table_load_errors() {
        let mut f = Fixture::new();
        f.create("a", "");
        let params = verity_params();
        for (b, error) in [
            (load("a", 0, &[(0, 8, "unknown", "")]), libc::EINVAL),
            (load("a", 0, &[(0, 8, "verity", &params)]), libc::EINVAL),
            (
                load("a", 0, &[(0, 8, "linear", "/missing 0")]),
                libc::ENODEV,
            ),
            (load("a", 0, &[(1, 8, "linear", "7:24 0")]), libc::EINVAL),
            (
                load(
                    "a",
                    0,
                    &[(0, 8, "linear", "7:24 0"), (9, 8, "linear", "7:32 0")],
                ),
                libc::EINVAL,
            ),
            (load("a", 0, &[]), libc::EINVAL),
            (load("a", 0, &[(0, 0, "linear", "7:24 0")]), libc::EINVAL),
            (
                load("a", 0, &[(0, u64::MAX, "linear", "7:24 0")]),
                libc::EINVAL,
            ),
            (
                load("a", 0, &[(0, 8, "linear", "7:24 nonsense")]),
                libc::EINVAL,
            ),
            (
                load("a", 0, &[(0, 8, "linear", "7:24 0 extra")]),
                libc::EINVAL,
            ),
        ] {
            assert_eq!(f.call(DM_TABLE_LOAD_CMD, &b), Err(error));
            assert!(f.dm.live_targets(0).is_none());
            f.balanced();
        }
        for params in [
            params.replace(
                "/dev/block/loop3 /dev/block/loop3",
                "/dev/block/loop3 /missing",
            ),
            params.replace("4096 4096", "1000 4096"),
            params.replace("4096 4096", "4096 256"),
            params.replacen("1 ", "2 ", 1),
            params.replace("1486", "1"),
            params.replace(&"AB".repeat(32), "abc"),
            params.replace(&"AB".repeat(32), "zz"),
            params.replace("AABBCCDD", "abc"),
            params.replace("1487", "bad"),
            params.replace(
                "2 restart_on_corruption ignore_zero_blocks",
                "1 use_fec_from_device",
            ),
            params.replace(
                "2 restart_on_corruption ignore_zero_blocks",
                "1 root_hash_sig_key_desc",
            ),
            params.replace(
                "2 restart_on_corruption ignore_zero_blocks",
                "2 restart_on_corruption panic_on_corruption",
            ),
            params.replace(
                "2 restart_on_corruption ignore_zero_blocks",
                "3 restart_on_corruption ignore_zero_blocks",
            ),
            params.replace("1486", "18446744073709551615"),
        ] {
            let error = if params.contains("/missing") {
                libc::ENODEV
            } else {
                libc::EINVAL
            };
            assert_eq!(
                f.call(
                    DM_TABLE_LOAD_CMD,
                    &load("a", DM_READONLY_FLAG, &[(0, 11888, "verity", &params)])
                ),
                Err(error)
            );
            f.balanced();
        }
        let mut b = load("a", 0, &[(0, 8, "linear", "7:24 0")]);
        b[352..].fill(b'x');
        assert_eq!(f.call(DM_TABLE_LOAD_CMD, &b), Err(libc::EINVAL));
        let mut b = load(
            "a",
            0,
            &[(0, 8, "linear", "7:24 0"), (8, 8, "linear", "7:32 0")],
        );
        b[332..336].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(f.call(DM_TABLE_LOAD_CMD, &b), Err(libc::EINVAL));
        f.balanced();
        let mut b = load("a", 0, &[(0, 8, "linear", "7:24 0")]);
        b[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(f.call(DM_TABLE_LOAD_CMD, &b), Err(libc::EINVAL));
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
    }

    #[test]
    fn load_replace_releases_old() {
        let mut f = Fixture::new();
        f.create("a", "");
        f.linear("a", "7:24");
        f.linear("a", "7:32");
        assert_eq!(f.host.holds, vec![(7, 24), (7, 32)]);
        assert_eq!(f.host.releases, vec![(7, 24)]);
        f.resume("a");
        f.call(
            DM_TABLE_LOAD_CMD,
            &load(
                "a",
                0,
                &[(0, 8, "linear", "7:24 0"), (8, 8, "linear", "7:24 8")],
            ),
        )
        .unwrap();
        assert_eq!(f.host.holds.len(), 3);
        assert_eq!(f.host.releases.len(), 1);
        f.resume("a");
        assert_eq!(f.host.releases, vec![(7, 24), (7, 32)]);
        let b = f.query(DM_TABLE_STATUS_CMD, "a", DM_STATUS_TABLE_FLAG, 1024);
        let first = DmTargetSpec::decode(&b[312..]).unwrap();
        let second = DmTargetSpec::decode(&b[312 + first.next as usize..]).unwrap();
        assert_eq!((first.next, second.next), (48, 96));
        assert_eq!((second.sector_start, second.length), (8, 8));
        assert_eq!(b.len(), 407);
        f.linear("a", "7:32");
        let b = load(
            "a",
            0,
            &[(0, 8, "linear", "7:24 0"), (8, 8, "linear", "/missing 0")],
        );
        assert_eq!(f.call(DM_TABLE_LOAD_CMD, &b), Err(libc::ENODEV));
        let b = f.query(DM_TABLE_DEPS_CMD, "a", DM_QUERY_INACTIVE_TABLE_FLAG, 1024);
        assert_eq!(u64_at(&b, 320), new_encode_dev(7, 32));
        f.query(DM_DEV_REMOVE_CMD, "a", 0, 312);
        f.balanced();
    }

    #[test]
    fn deferred_remove() {
        let mut f = Fixture::new();
        let minor = f.create("a", "u");
        f.linear("a", "7:24");
        f.resume("a");
        f.linear("a", "7:32");
        f.host.opens.insert(minor, 2);
        let b = f.query(DM_DEV_REMOVE_CMD, "a", DM_DEFERRED_REMOVE, 312);
        let p = DmIoctl::decode(&b).unwrap();
        assert_eq!(p.flags & DM_UEVENT_GENERATED_FLAG, 0);
        assert_ne!(p.flags & DM_DEFERRED_REMOVE, 0);
        let b = f.query(DM_DEV_STATUS_CMD, "a", 0, 312);
        assert_ne!(DmIoctl::decode(&b).unwrap().flags & DM_DEFERRED_REMOVE, 0);
        f.dm.last_close(minor, &mut f.host, &mut f.events);
        assert!(f.dm.exists(minor));
        f.host.opens.insert(minor, 0);
        f.dm.last_close(minor, &mut f.host, &mut f.events);
        assert!(!f.dm.exists(minor));
        f.balanced();
        f.dm.last_close(minor, &mut f.host, &mut f.events);
        assert_eq!(f.events.len(), 3);
        assert_eq!(f.create("b", ""), minor);
        f.host.opens.insert(minor, 1);
        assert!(f
            .query(DM_REMOVE_ALL_CMD, "", DM_DEFERRED_REMOVE, 312)
            .is_empty());
        f.host.opens.insert(minor, 0);
        f.dm.last_close(minor, &mut f.host, &mut f.events);
        assert!(!f.dm.exists(minor));
    }

    #[test]
    fn name_rules() {
        let mut f = Fixture::new();
        assert_eq!(
            f.call(DM_DEV_CREATE_CMD, &request("", 0, 312)),
            Err(libc::EINVAL)
        );
        assert_eq!(
            f.call(DM_DEV_CREATE_CMD, &request("bad/name", 0, 312)),
            Err(libc::EINVAL)
        );
        assert_eq!(f.create("a", "u"), 0);
        assert_eq!(
            f.call(DM_DEV_CREATE_CMD, &request("a", 0, 312)),
            Err(libc::EBUSY)
        );
        let mut p = header("b", 0, 312);
        p.set_uuid("u");
        assert_eq!(f.call(DM_DEV_CREATE_CMD, &p.encode()), Err(libc::EBUSY));
        p.set_uuid("");
        p.flags = DM_PERSISTENT_DEV_FLAG;
        p.dev = new_encode_dev(254, 0);
        assert_eq!(f.call(DM_DEV_CREATE_CMD, &p.encode()), Err(libc::EBUSY));
        p.dev = new_encode_dev(254, 7);
        let b = f.call(DM_DEV_CREATE_CMD, &p.encode()).unwrap();
        assert_eq!(DmIoctl::decode(&b).unwrap().dev, p.dev);
        assert_eq!(f.create("c", ""), 1);
        assert_eq!(f.dm.minor_by_name("b"), Some(7));
        f.query(DM_DEV_REMOVE_CMD, "a", 0, 312);
        assert_eq!(f.create("d", "u"), 0);
        assert_eq!(f.dm.name(99), None);
        assert_eq!(f.dm.uuid(99), None);
        assert_eq!(f.dm.sectors(99), 0);
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
    }

    #[test]
    fn version_check() {
        for (mut version, expected) in [
            ([4, 47, 0], Ok(())),
            ([4, 0, u32::MAX], Ok(())),
            ([4, 48, 0], Err(libc::EINVAL)),
            ([3, 0, 0], Err(libc::EINVAL)),
            ([5, 0, 0], Err(libc::EINVAL)),
        ] {
            assert_eq!(DmTable::check_version(&mut version), expected);
            assert_eq!(version, [4, 47, 0]);
        }
    }

    #[test]
    fn find_rules() {
        let mut f = Fixture::new();
        f.create("a", "u");
        for (name, uuid, dev, expected) in [
            ("a", "", 0, Ok(())),
            ("", "u", 0, Ok(())),
            ("", "", new_encode_dev(254, 0), Ok(())),
            ("a", "u", 0, Err(libc::ENXIO)),
            ("", "u", new_encode_dev(254, 0), Err(libc::ENXIO)),
            ("a", "", new_encode_dev(254, 0), Err(libc::ENXIO)),
            ("", "", 0, Err(libc::ENXIO)),
            ("absent", "", 0, Err(libc::ENXIO)),
            ("", "missing", 0, Err(libc::ENXIO)),
            ("", "", new_encode_dev(7, 0), Err(libc::ENXIO)),
        ] {
            let mut p = header(name, 0, 312);
            p.set_uuid(uuid);
            p.dev = dev;
            let result = f.call(DM_DEV_STATUS_CMD, &p.encode());
            assert_eq!(result.as_ref().map(|_| ()).map_err(|&e| e), expected);
            if let Ok(b) = result {
                let p = DmIoctl::decode(&b).unwrap();
                assert_eq!(p.name_str(), "a");
                assert_eq!(p.uuid_str(), "u");
            }
        }
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
    }

    #[test]
    fn suspension_flags_and_short_headers() {
        let mut f = Fixture::new();
        f.create("a", "");
        assert_eq!(f.resume("a").flags & DM_UEVENT_GENERATED_FLAG, 0);
        f.query(DM_DEV_SUSPEND_CMD, "a", DM_SUSPEND_FLAG, 312);
        assert!(f.dm.is_suspended(0));
        assert_eq!(
            f.call(DM_DEV_SUSPEND_CMD, &request("a", 0, 312)),
            Err(libc::EINVAL)
        );
        f.linear("a", "7:24");
        f.resume("a");
        let flags =
            DM_BUFFER_FULL_FLAG | DM_UEVENT_GENERATED_FLAG | DM_SECURE_DATA_FLAG | DM_DATA_OUT_FLAG;
        let b = f.query(DM_DEV_STATUS_CMD, "a", flags, 305);
        assert_eq!(b.len(), 305);
        assert_eq!(DmIoctl::decode(&b).unwrap().flags & flags, 0);
        let b = f.query(DM_DEV_SUSPEND_CMD, "a", DM_SUSPEND_FLAG, 305);
        assert_eq!(
            DmIoctl::decode(&b).unwrap().flags & DM_UEVENT_GENERATED_FLAG,
            0
        );
        assert!(f.dm.is_suspended(0));
        assert_ne!(f.resume("a").flags & DM_UEVENT_GENERATED_FLAG, 0);
        assert_eq!(
            f.events
                .iter()
                .filter(|e| matches!(e, DmEvent::Activated { .. }))
                .count(),
            1
        );
        assert_eq!(f.call(DM_DEV_STATUS_CMD, &[0; 304]), Err(libc::EINVAL));
        let mut b = request("a", 0, 312);
        b[12..16].copy_from_slice(&1024u32.to_le_bytes());
        assert_eq!(f.call(DM_DEV_STATUS_CMD, &b), Err(libc::EINVAL));
        for cmd in [
            DM_VERSION_CMD,
            DM_DEV_RENAME_CMD,
            DM_DEV_WAIT_CMD,
            DM_TARGET_MSG_CMD,
            DM_DEV_SET_GEOMETRY_CMD,
            DM_DEV_ARM_POLL_CMD,
            18,
            u32::MAX,
        ] {
            assert_eq!(f.call(cmd, &[]), Err(libc::ENOTTY));
        }
        f.query(DM_REMOVE_ALL_CMD, "", 0, 312);
        f.balanced();
    }

    #[test]
    fn verity_options_and_immutable_type() {
        let mut f = Fixture::new();
        f.create("a", "");
        let params = verity_params().replace(
            "2 restart_on_corruption ignore_zero_blocks",
            "4 try_verify_in_tasklet IGNORE_ZERO_BLOCKS ignore_corruption check_at_most_once",
        );
        f.call(
            DM_TABLE_LOAD_CMD,
            &load("a", DM_READONLY_FLAG, &[(0, 8, "verity", &params)]),
        )
        .unwrap();
        f.resume("a");
        assert!(f.dm.live_targets(0).unwrap()[0].table.ends_with(
            "4 ignore_corruption ignore_zero_blocks check_at_most_once try_verify_in_tasklet"
        ));
        assert_eq!(
            f.call(
                DM_TABLE_LOAD_CMD,
                &load("a", 0, &[(0, 8, "linear", "7:32 0")])
            ),
            Err(libc::EINVAL)
        );
        let params = verity_params()
            .replace("2 restart_on_corruption ignore_zero_blocks", "0")
            .replace("AABBCCDD", "-");
        f.call(
            DM_TABLE_LOAD_CMD,
            &load("a", DM_READONLY_FLAG, &[(0, 8, "verity", &params)]),
        )
        .unwrap();
        f.resume("a");
        assert!(f.dm.live_targets(0).unwrap()[0].table.ends_with(" -"));
        f.query(DM_DEV_REMOVE_CMD, "a", 0, 312);
        f.balanced();
    }

    #[test]
    fn remove_all_retries_lower_devices() {
        let mut f = Fixture::new();
        f.create("a-lower", "");
        f.create("z-upper", "");
        f.host.paths.insert("/dev/block/dm-0".into(), (254, 0));
        f.linear("a-lower", "7:24");
        f.resume("a-lower");
        f.linear("z-upper", "/dev/block/dm-0");
        f.resume("z-upper");
        assert_eq!(f.host.openers(0), 1);
        assert!(f.query(DM_REMOVE_ALL_CMD, "", 0, 312).is_empty());
        assert!(!f.dm.exists(0));
        assert!(!f.dm.exists(1));
        f.balanced();
        let removed: Vec<_> = f
            .events
            .iter()
            .filter_map(|e| {
                if let DmEvent::Removed { minor, .. } = e {
                    Some(*minor)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(removed, vec![1, 0]);
    }

    #[test]
    fn linear_escaped_path() {
        let mut f = Fixture::new();
        f.create("a", "");
        f.call(
            DM_TABLE_LOAD_CMD,
            &load("a", 0, &[(0, 8, "linear", "/dev/block/data\\ disk 9")]),
        )
        .unwrap();
        f.resume("a");
        assert_eq!(f.dm.live_targets(0).unwrap()[0].table, "7:40 9");
        f.query(DM_DEV_REMOVE_CMD, "a", 0, 312);
        f.balanced();
    }
}
