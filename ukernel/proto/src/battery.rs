//! Shell App → server `battery` small messages (docs/12 §6.2 / §11.2).
//! `temp` is in tenths of °C, `voltage` in mV, and sysfs `voltage_now` in µV.
//! The sample file `loader/app/test/fixtures/battery/samples.txt` is shared with
//! Java's `Battery.java`. This module performs no I/O.

use crate::ctl::{Header, Kind, Value};

pub const EVENT: &str = "battery";
pub const LEVEL_MAX: i64 = 100;
pub const TEMP_MIN: i64 = -400;
pub const TEMP_MAX: i64 = 1000;
pub const VOLTAGE_MAX: i64 = 20000;
pub const TECH_MAX: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    NotBattery,
    Fields,
    Level,
    Status,
    Health,
    Plugged,
    Temp,
    Voltage,
    Technology,
}

impl Bad {
    pub fn name(self) -> &'static str {
        match self {
            Self::NotBattery => "not-battery",
            Self::Fields => "fields",
            Self::Level => "level",
            Self::Status => "status",
            Self::Health => "health",
            Self::Plugged => "plugged",
            Self::Temp => "temp",
            Self::Voltage => "voltage",
            Self::Technology => "technology",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Charging,
    Discharging,
    NotCharging,
    Full,
}

impl Status {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Charging => "charging",
            Self::Discharging => "discharging",
            Self::NotCharging => "not-charging",
            Self::Full => "full",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "unknown" => Some(Self::Unknown),
            "charging" => Some(Self::Charging),
            "discharging" => Some(Self::Discharging),
            "not-charging" => Some(Self::NotCharging),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn sysfs(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Charging => "Charging",
            Self::Discharging => "Discharging",
            Self::NotCharging => "Not charging",
            Self::Full => "Full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Unknown,
    Good,
    Overheat,
    Dead,
    OverVoltage,
    Failure,
    Cold,
}

impl Health {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Good => "good",
            Self::Overheat => "overheat",
            Self::Dead => "dead",
            Self::OverVoltage => "over-voltage",
            Self::Failure => "failure",
            Self::Cold => "cold",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "unknown" => Some(Self::Unknown),
            "good" => Some(Self::Good),
            "overheat" => Some(Self::Overheat),
            "dead" => Some(Self::Dead),
            "over-voltage" => Some(Self::OverVoltage),
            "failure" => Some(Self::Failure),
            "cold" => Some(Self::Cold),
            _ => None,
        }
    }

    pub fn sysfs(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Good => "Good",
            Self::Overheat => "Overheat",
            Self::Dead => "Dead",
            Self::OverVoltage => "Over voltage",
            Self::Failure => "Unspecified failure",
            Self::Cold => "Cold",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plugged {
    None,
    Ac,
    Usb,
    Wireless,
    Dock,
}

impl Plugged {
    pub fn wire(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ac => "ac",
            Self::Usb => "usb",
            Self::Wireless => "wireless",
            Self::Dock => "dock",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "ac" => Some(Self::Ac),
            "usb" => Some(Self::Usb),
            "wireless" => Some(Self::Wireless),
            "dock" => Some(Self::Dock),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub level: u8,
    pub status: Status,
    pub health: Health,
    pub plugged: Plugged,
    /// Tenths of °C.
    pub temp: i32,
    /// mV.
    pub voltage: u32,
    pub technology: String,
}

impl Reading {
    /// Level 50, Unknown status/health, Ac, 250 tenths of °C, 3800 mV, Li-ion.
    pub fn boot_default() -> Reading {
        Reading {
            level: 50,
            status: Status::Unknown,
            health: Health::Unknown,
            plugged: Plugged::Ac,
            temp: 250,
            voltage: 3800,
            technology: "Li-ion".into(),
        }
    }
}

/// Canonical event: integers stay integers and fields have a fixed wire order.
pub fn event(r: &Reading) -> Header {
    Header::event(
        EVENT,
        vec![
            ("level".into(), Value::Int(i64::from(r.level))),
            ("status".into(), Value::Str(r.status.wire().into())),
            ("health".into(), Value::Str(r.health.wire().into())),
            ("plugged".into(), Value::Str(r.plugged.wire().into())),
            ("temp".into(), Value::Int(i64::from(r.temp))),
            ("voltage".into(), Value::Int(i64::from(r.voltage))),
            ("technology".into(), Value::Str(r.technology.clone())),
        ],
    )
}

/// Reject non-battery events, then structural errors, then invalid field values.
pub fn parse(h: &Header) -> Result<Reading, Bad> {
    if !matches!(&h.kind, Kind::Event { name } if name == EVENT) {
        return Err(Bad::NotBattery);
    }
    const FIELDS: [&str; 9] = [
        "id",
        "event",
        "level",
        "status",
        "health",
        "plugged",
        "temp",
        "voltage",
        "technology",
    ];
    // Count plus presence of every key rejects extra, missing and duplicate keys,
    // even for Headers constructed directly instead of through ctl::classify.
    if h.fields.len() != FIELDS.len()
        || !FIELDS.iter().all(|key| h.get(key).is_some())
        || h.id != 0
        || h.fd
        || h.get("id").and_then(Value::as_i64) != Some(0)
        || h.get("event").and_then(Value::as_str) != Some(EVENT)
    {
        return Err(Bad::Fields);
    }
    let integer = |key, min, max, bad| {
        h.get(key)
            .and_then(Value::as_i64)
            .filter(|n| (min..=max).contains(n))
            .ok_or(bad)
    };
    let string = |key, bad| h.get(key).and_then(Value::as_str).ok_or(bad);
    let level = integer("level", 0, LEVEL_MAX, Bad::Level)? as u8;
    let status = Status::from_wire(string("status", Bad::Status)?).ok_or(Bad::Status)?;
    let health = Health::from_wire(string("health", Bad::Health)?).ok_or(Bad::Health)?;
    let plugged = Plugged::from_wire(string("plugged", Bad::Plugged)?).ok_or(Bad::Plugged)?;
    let temp = integer("temp", TEMP_MIN, TEMP_MAX, Bad::Temp)? as i32;
    let voltage = integer("voltage", 0, VOLTAGE_MAX, Bad::Voltage)? as u32;
    let technology = string("technology", Bad::Technology)?;
    if technology.is_empty()
        || technology.len() > TECH_MAX
        || !technology
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Bad::Technology);
    }
    Ok(Reading {
        level,
        status,
        health,
        plugged,
        temp,
        voltage,
        technology: technology.into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supply {
    Battery,
    Ac,
    Usb,
    Wireless,
}

pub const SUPPLIES: [Supply; 4] = [Supply::Ac, Supply::Battery, Supply::Usb, Supply::Wireless];

impl Supply {
    pub fn name(self) -> &'static str {
        match self {
            Self::Battery => "battery",
            Self::Ac => "ac",
            Self::Usb => "usb",
            Self::Wireless => "wireless",
        }
    }

    pub fn attrs(self) -> &'static [&'static str] {
        match self {
            Self::Battery => &[
                "capacity",
                "health",
                "present",
                "status",
                "technology",
                "temp",
                "type",
                "voltage_now",
            ],
            _ => &["online", "type"],
        }
    }
}

/// Text of one power_supply file, with a single trailing newline.
pub fn sysfs_text(r: &Reading, supply: Supply, attr: &str) -> Option<String> {
    let text = match (supply, attr) {
        (Supply::Battery, "capacity") => r.level.to_string(),
        (Supply::Battery, "health") => r.health.sysfs().into(),
        (Supply::Battery, "present") => "1".into(),
        (Supply::Battery, "status") => r.status.sysfs().into(),
        (Supply::Battery, "technology") => r.technology.clone(),
        (Supply::Battery, "temp") => r.temp.to_string(),
        (Supply::Battery, "type") => "Battery".into(),
        (Supply::Battery, "voltage_now") => (u64::from(r.voltage) * 1000).to_string(),
        (Supply::Ac, "type") => "Mains".into(),
        (Supply::Usb, "type") => "USB".into(),
        (Supply::Wireless, "type") => "Wireless".into(),
        (Supply::Ac, "online") => {
            u8::from(matches!(r.plugged, Plugged::Ac | Plugged::Dock)).to_string()
        }
        (Supply::Usb, "online") => u8::from(r.plugged == Plugged::Usb).to_string(),
        (Supply::Wireless, "online") => u8::from(r.plugged == Plugged::Wireless).to_string(),
        _ => return None,
    };
    Some(format!("{text}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl;

    #[test]
    fn battery_shared_samples() {
        let mut ok = 0;
        let mut errors = std::collections::BTreeSet::new();
        for (line_no, line) in include_str!("../../../loader/app/test/fixtures/battery/samples.txt")
            .lines()
            .enumerate()
        {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (verdict, json) = line.split_once(' ').unwrap();
            let value = ctl::parse_json(json.as_bytes()).expect("sample JSON");
            let header = ctl::classify(value).expect("sample header");
            match parse(&header) {
                Ok(reading) => {
                    ok += 1;
                    assert_eq!(verdict, "ok", "line {}", line_no + 1);
                    assert_eq!(
                        ctl::encode_json(&event(&reading).to_value()),
                        json.as_bytes(),
                        "line {}",
                        line_no + 1
                    );
                }
                Err(bad) => {
                    errors.insert(bad.name());
                    assert_eq!(verdict, bad.name(), "line {}", line_no + 1);
                }
            }
        }
        assert!(ok >= 3);
        assert_eq!(
            errors.into_iter().collect::<Vec<_>>(),
            [
                "fields",
                "health",
                "level",
                "not-battery",
                "plugged",
                "status",
                "technology",
                "temp",
                "voltage"
            ]
        );
    }

    fn replace(h: &mut Header, key: &str, value: Value) {
        h.fields.iter_mut().find(|(k, _)| k == key).unwrap().1 = value;
    }

    #[test]
    fn battery_strict_headers() {
        let h = event(&Reading::boot_default());
        for other in [
            Header::request(1, EVENT, vec![]),
            Header::ok(1),
            Header::event("other", vec![]),
        ] {
            assert_eq!(parse(&other), Err(Bad::NotBattery));
        }
        // Every missing or repeated key, including a replacement at equal length.
        for i in 0..h.fields.len() {
            let mut missing = h.clone();
            missing.fields.remove(i);
            assert_eq!(parse(&missing), Err(Bad::Fields));
            let mut duplicate = h.clone();
            duplicate.fields.push(h.fields[i].clone());
            assert_eq!(parse(&duplicate), Err(Bad::Fields));
            duplicate.fields.remove((i + 1) % h.fields.len());
            assert_eq!(parse(&duplicate), Err(Bad::Fields));
        }
        for value in [Value::Bool(false), Value::Bool(true), Value::Null] {
            let mut extra = h.clone();
            extra.fields.push(("fd".into(), value));
            assert_eq!(parse(&extra), Err(Bad::Fields));
        }
        for key in ["id", "event"] {
            let mut bad = h.clone();
            replace(&mut bad, key, Value::Null);
            assert_eq!(parse(&bad), Err(Bad::Fields));
        }
        let mut bad = h.clone();
        bad.id = 1;
        assert_eq!(parse(&bad), Err(Bad::Fields));
        bad = h.clone();
        bad.fd = true;
        assert_eq!(parse(&bad), Err(Bad::Fields));
        let mut reordered = h;
        reordered.fields.reverse();
        assert_eq!(parse(&reordered), Ok(Reading::boot_default()));
    }

    #[test]
    fn battery_field_types_and_bounds() {
        let h = event(&Reading::boot_default());
        for (key, bad, numeric) in [
            ("level", Bad::Level, true),
            ("status", Bad::Status, false),
            ("health", Bad::Health, false),
            ("plugged", Bad::Plugged, false),
            ("temp", Bad::Temp, true),
            ("voltage", Bad::Voltage, true),
            ("technology", Bad::Technology, false),
        ] {
            for value in [
                Value::Null,
                Value::Bool(true),
                Value::Float(50.0),
                Value::Array(vec![]),
                Value::Object(vec![]),
                if numeric {
                    Value::Str("50".into())
                } else {
                    Value::Int(50)
                },
            ] {
                let mut invalid = h.clone();
                replace(&mut invalid, key, value);
                assert_eq!(parse(&invalid), Err(bad), "{key}");
            }
        }
        for (key, min, max, bad) in [
            ("level", 0, LEVEL_MAX, Bad::Level),
            ("temp", TEMP_MIN, TEMP_MAX, Bad::Temp),
            ("voltage", 0, VOLTAGE_MAX, Bad::Voltage),
        ] {
            for n in [i64::MIN, min - 1, max + 1, i64::MAX] {
                let mut invalid = h.clone();
                replace(&mut invalid, key, Value::Int(n));
                assert_eq!(parse(&invalid), Err(bad));
            }
            for n in [min, max] {
                let mut valid = h.clone();
                replace(&mut valid, key, Value::Int(n));
                assert!(parse(&valid).is_ok(), "{key}={n}");
            }
        }
        for technology in [
            "",
            "12345678901234567",
            "Li ion",
            "锂",
            "Li_ion",
            "Li-ion\n",
        ] {
            let mut invalid = h.clone();
            replace(&mut invalid, "technology", Value::Str(technology.into()));
            assert_eq!(parse(&invalid), Err(Bad::Technology));
        }
        for technology in ["-", "Li-ion", "aZ09-12345678901"] {
            let mut valid = h.clone();
            replace(&mut valid, "technology", Value::Str(technology.into()));
            assert!(parse(&valid).is_ok());
        }
    }

    #[test]
    fn battery_boot_default() {
        let r = Reading::boot_default();
        assert_eq!(
            r,
            Reading {
                level: 50,
                status: Status::Unknown,
                health: Health::Unknown,
                plugged: Plugged::Ac,
                temp: 250,
                voltage: 3800,
                technology: "Li-ion".into()
            }
        );
        assert_eq!(parse(&event(&r)), Ok(r));
    }

    #[test]
    fn battery_supply_text_and_order() {
        assert_eq!(
            SUPPLIES.map(Supply::name),
            ["ac", "battery", "usb", "wireless"]
        );
        let mut r = Reading::boot_default();
        r.temp = -52;
        r.voltage = 4400;
        let battery = [
            ("capacity", "50\n"),
            ("health", "Unknown\n"),
            ("present", "1\n"),
            ("status", "Unknown\n"),
            ("technology", "Li-ion\n"),
            ("temp", "-52\n"),
            ("type", "Battery\n"),
            ("voltage_now", "4400000\n"),
        ];
        for supply in SUPPLIES {
            assert!(supply.attrs().windows(2).all(|w| w[0] < w[1]));
            let expected_attrs: Vec<_> = if supply == Supply::Battery {
                battery.iter().map(|(attr, _)| *attr).collect()
            } else {
                vec!["online", "type"]
            };
            assert_eq!(supply.attrs(), expected_attrs);
            for attr in supply.attrs() {
                let text = sysfs_text(&r, supply, attr).unwrap();
                assert!(text.ends_with('\n'));
                assert_eq!(text.bytes().filter(|b| *b == b'\n').count(), 1);
            }
            for attr in ["", "unknown", "type\n"] {
                assert_eq!(sysfs_text(&r, supply, attr), None);
            }
            if supply != Supply::Battery {
                assert_eq!(sysfs_text(&r, supply, "capacity"), None);
            }
        }
        assert_eq!(sysfs_text(&r, Supply::Battery, "online"), None);
        for (attr, expected) in battery {
            assert_eq!(
                sysfs_text(&r, Supply::Battery, attr).as_deref(),
                Some(expected)
            );
        }
        for (supply, text) in [
            (Supply::Ac, "Mains\n"),
            (Supply::Usb, "USB\n"),
            (Supply::Wireless, "Wireless\n"),
        ] {
            assert_eq!(sysfs_text(&r, supply, "type").as_deref(), Some(text));
        }
        r.voltage = u32::MAX;
        assert_eq!(
            sysfs_text(&r, Supply::Battery, "voltage_now").as_deref(),
            Some("4294967295000\n")
        );
    }

    #[test]
    fn battery_online_truth_table() {
        let mut r = Reading::boot_default();
        for (plugged, wire, expected) in [
            (Plugged::None, "none", ["0\n", "0\n", "0\n"]),
            (Plugged::Ac, "ac", ["1\n", "0\n", "0\n"]),
            (Plugged::Usb, "usb", ["0\n", "1\n", "0\n"]),
            (Plugged::Wireless, "wireless", ["0\n", "0\n", "1\n"]),
            (Plugged::Dock, "dock", ["1\n", "0\n", "0\n"]),
        ] {
            assert_eq!(plugged.wire(), wire);
            assert_eq!(Plugged::from_wire(wire), Some(plugged));
            r.plugged = plugged;
            assert_eq!(parse(&event(&r)), Ok(r.clone()));
            for (supply, text) in [Supply::Ac, Supply::Usb, Supply::Wireless]
                .into_iter()
                .zip(expected)
            {
                assert_eq!(sysfs_text(&r, supply, "online").as_deref(), Some(text));
            }
        }
        assert_eq!(Plugged::from_wire("otg"), None);
    }

    #[test]
    fn battery_status_health_strings() {
        let mut r = Reading::boot_default();
        for (status, wire, sysfs) in [
            (Status::Unknown, "unknown", "Unknown"),
            (Status::Charging, "charging", "Charging"),
            (Status::Discharging, "discharging", "Discharging"),
            (Status::NotCharging, "not-charging", "Not charging"),
            (Status::Full, "full", "Full"),
        ] {
            assert_eq!(status.wire(), wire);
            assert_eq!(Status::from_wire(wire), Some(status));
            assert_eq!(status.sysfs(), sysfs);
            r.status = status;
            assert_eq!(parse(&event(&r)), Ok(r.clone()));
            assert_eq!(
                sysfs_text(&r, Supply::Battery, "status"),
                Some(format!("{sysfs}\n"))
            );
        }
        for (health, wire, sysfs) in [
            (Health::Unknown, "unknown", "Unknown"),
            (Health::Good, "good", "Good"),
            (Health::Overheat, "overheat", "Overheat"),
            (Health::Dead, "dead", "Dead"),
            (Health::OverVoltage, "over-voltage", "Over voltage"),
            (Health::Failure, "failure", "Unspecified failure"),
            (Health::Cold, "cold", "Cold"),
        ] {
            assert_eq!(health.wire(), wire);
            assert_eq!(Health::from_wire(wire), Some(health));
            assert_eq!(health.sysfs(), sysfs);
            r.health = health;
            assert_eq!(parse(&event(&r)), Ok(r.clone()));
            assert_eq!(
                sysfs_text(&r, Supply::Battery, "health"),
                Some(format!("{sysfs}\n"))
            );
        }
        assert_eq!(Status::from_wire("Charging"), None);
        assert_eq!(Health::from_wire("healthy"), None);
    }
}
