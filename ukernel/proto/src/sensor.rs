//! Accelerometer control messages and qemud sensors payloads (docs/12 §6.2 / §11.4).
//! Axes are integer µm/s² and timestamps are µs. Shared samples live in
//! `loader/app/test/fixtures/sensor/samples.txt`. This module performs no I/O.

use crate::ctl::{Header, Kind, Value};

pub const SAMPLE: &str = "sensor";
pub const CONTROL: &str = "sensor-ctl";
/// App → service, right after the hello: which sensors the phone has (docs/12 §11: the
/// initial values before the guest starts its HALs). Only the accelerometer is ever listed.
pub const AVAILABLE: &str = "sensors";
pub const ACCEL: &str = "acceleration";
pub const MASK_ACCEL: u32 = 1;
pub const AXIS_MAX: i64 = 39_300_000;
pub const DELAY_MIN_MS: u32 = 10;
pub const DELAY_MAX_MS: u32 = 1000;
pub const DELAY_DEFAULT_MS: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    NotSample,
    NotControl,
    Fields,
    Type,
    Axis,
    Time,
    Sensors,
    Delay,
    NotAvailable,
}

impl Bad {
    pub fn name(self) -> &'static str {
        match self {
            Self::NotSample => "not-sample",
            Self::NotControl => "not-control",
            Self::Fields => "fields",
            Self::Type => "type",
            Self::Axis => "axis",
            Self::Time => "time",
            Self::Sensors => "sensors",
            Self::Delay => "delay",
            Self::NotAvailable => "not-available",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub t_us: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Time,
    ListSensors,
    Set { name: &'a str, on: bool },
    SetDelay(u32),
    Other,
}

/// Parse untrusted HAL commands without accepting whitespace or trailing bytes.
pub fn command(payload: &[u8]) -> Command<'_> {
    let text = match std::str::from_utf8(payload) {
        Ok(text) => text,
        Err(_) => return Command::Other,
    };
    let digits =
        |s: &str, max| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(ns) = text.strip_prefix("time:") {
        if digits(ns, 20) {
            return Command::Time;
        }
    } else if text == "list-sensors" {
        return Command::ListSensors;
    } else if let Some(set) = text.strip_prefix("set:") {
        if let Some((name, value)) = set.split_once(':') {
            if !name.is_empty()
                && name.len() <= 32
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && matches!(value, "0" | "1")
            {
                return Command::Set {
                    name,
                    on: value == "1",
                };
            }
        }
    } else if let Some(ms) = text.strip_prefix("set-delay:") {
        if digits(ms, 9) {
            // Nine decimal digits always fit u32.
            let ms = ms.parse::<u32>().unwrap();
            if ms != 0 {
                return Command::SetDelay(ms.clamp(DELAY_MIN_MS, DELAY_MAX_MS));
            }
        }
    }
    Command::Other
}

/// Canonical field order and integer wire values.
pub fn sample_event(s: &Sample) -> Header {
    Header::event(
        SAMPLE,
        vec![
            ("type".into(), Value::Str(ACCEL.into())),
            ("x".into(), Value::Int(i64::from(s.x))),
            ("y".into(), Value::Int(i64::from(s.y))),
            ("z".into(), Value::Int(i64::from(s.z))),
            ("t".into(), Value::Int(s.t_us)),
        ],
    )
}

fn fields(h: &Header, name: &str, keys: &[&str]) -> bool {
    // Count + presence rejects extra, missing and duplicate keys even on direct Headers.
    h.fields.len() == keys.len()
        && keys.iter().all(|key| h.get(key).is_some())
        && h.id == 0
        && !h.fd
        && h.get("id").and_then(Value::as_i64) == Some(0)
        && h.get("event").and_then(Value::as_str) == Some(name)
}

pub fn parse_sample(h: &Header) -> Result<Sample, Bad> {
    if !matches!(&h.kind, Kind::Event { name } if name == SAMPLE) {
        return Err(Bad::NotSample);
    }
    if !fields(h, SAMPLE, &["id", "event", "type", "x", "y", "z", "t"]) {
        return Err(Bad::Fields);
    }
    if h.get("type").and_then(Value::as_str) != Some(ACCEL) {
        return Err(Bad::Type);
    }
    let axis = |key| {
        h.get(key)
            .and_then(Value::as_i64)
            .filter(|n| (-AXIS_MAX..=AXIS_MAX).contains(n))
            .map(|n| n as i32)
            .ok_or(Bad::Axis)
    };
    let x = axis("x")?;
    let y = axis("y")?;
    let z = axis("z")?;
    let t_us = h
        .get("t")
        .and_then(Value::as_i64)
        .filter(|n| (0..=i64::MAX / 2).contains(n))
        .ok_or(Bad::Time)?;
    Ok(Sample { x, y, z, t_us })
}

pub fn accel_line(s: &Sample) -> String {
    let axis = |n: i32| {
        let magnitude = i64::from(n).abs();
        format!(
            "{}{}.{:06}",
            if n < 0 { "-" } else { "" },
            magnitude / 1_000_000,
            magnitude % 1_000_000
        )
    };
    format!("{ACCEL}:{}:{}:{}", axis(s.x), axis(s.y), axis(s.z))
}

pub fn qemud_frame(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > 0xffff {
        return None;
    }
    let mut frame = format!("{:04x}", payload.len()).into_bytes();
    frame.extend_from_slice(payload);
    Some(frame)
}

pub fn control_event(on: bool, delay_ms: u32) -> Header {
    Header::event(
        CONTROL,
        vec![
            (
                "sensors".into(),
                Value::Array(if on {
                    vec![Value::Str(ACCEL.into())]
                } else {
                    vec![]
                }),
            ),
            (
                "delay-ms".into(),
                Value::Int(i64::from(delay_ms.clamp(DELAY_MIN_MS, DELAY_MAX_MS))),
            ),
        ],
    )
}

pub fn parse_control(h: &Header) -> Result<(bool, u32), Bad> {
    if !matches!(&h.kind, Kind::Event { name } if name == CONTROL) {
        return Err(Bad::NotControl);
    }
    if !fields(h, CONTROL, &["id", "event", "sensors", "delay-ms"]) {
        return Err(Bad::Fields);
    }
    let on = match h.get("sensors") {
        Some(Value::Array(items)) if items.is_empty() => false,
        Some(Value::Array(items)) if items.len() == 1 && items[0].as_str() == Some(ACCEL) => true,
        _ => return Err(Bad::Sensors),
    };
    let delay = h
        .get("delay-ms")
        .and_then(Value::as_i64)
        .filter(|n| (i64::from(DELAY_MIN_MS)..=i64::from(DELAY_MAX_MS)).contains(n))
        .ok_or(Bad::Delay)?;
    Ok((on, delay as u32))
}

/// `{"id":0,"event":"sensors","available":["acceleration"]}`, or `[]` without one.
pub fn available_event(has_accel: bool) -> Header {
    Header::event(
        AVAILABLE,
        vec![(
            "available".into(),
            Value::Array(if has_accel { vec![Value::Str(ACCEL.into())] } else { vec![] }),
        )],
    )
}

/// Whether the App says it has an accelerometer: NotAvailable, Fields, Sensors.
pub fn parse_available(h: &Header) -> Result<bool, Bad> {
    if !matches!(&h.kind, Kind::Event { name } if name == AVAILABLE) {
        return Err(Bad::NotAvailable);
    }
    if !fields(h, AVAILABLE, &["id", "event", "available"]) {
        return Err(Bad::Fields);
    }
    match h.get("available") {
        Some(Value::Array(items)) if items.is_empty() => Ok(false),
        Some(Value::Array(items)) if items.len() == 1 && items[0].as_str() == Some(ACCEL) => Ok(true),
        _ => Err(Bad::Sensors),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl;

    #[test]
    fn sensor_shared_samples() {
        let mut counts = [0; 4];
        let mut errors = std::collections::BTreeSet::new();
        for (line_no, line) in include_str!("../../../loader/app/test/fixtures/sensor/samples.txt")
            .lines()
            .enumerate()
        {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (section, rest) = line.split_once(' ').unwrap();
            let (expected, payload) = rest.split_once(' ').unwrap();
            if section == "command" {
                counts[3] += 1;
                let got = match command(payload.as_bytes()) {
                    Command::Time => "time".into(),
                    Command::ListSensors => "list-sensors".into(),
                    Command::Set { name, on } => format!("set:{name}:{}", u8::from(on)),
                    Command::SetDelay(ms) => format!("set-delay:{ms}"),
                    Command::Other => "other".into(),
                };
                assert_eq!(got, expected, "line {}", line_no + 1);
                continue;
            }
            let (json, want_line) = if section == "line" {
                (expected, Some(payload))
            } else {
                (payload, None)
            };
            let h = ctl::classify(ctl::parse_json(json.as_bytes()).unwrap()).unwrap();
            let result = match section {
                "sample" => {
                    counts[0] += 1;
                    parse_sample(&h).map(|s| sample_event(&s))
                }
                "control" => {
                    counts[1] += 1;
                    parse_control(&h).map(|(on, ms)| control_event(on, ms))
                }
                "line" => {
                    counts[2] += 1;
                    assert_eq!(accel_line(&parse_sample(&h).unwrap()), want_line.unwrap());
                    continue;
                }
                _ => panic!("unknown section {section}"),
            };
            match result {
                Ok(canonical) => {
                    assert_eq!(expected, "ok", "line {}", line_no + 1);
                    assert_eq!(
                        ctl::encode_json(&canonical.to_value()),
                        json.as_bytes(),
                        "line {}",
                        line_no + 1
                    );
                }
                Err(bad) => {
                    errors.insert(bad.name());
                    assert_eq!(bad.name(), expected, "line {}", line_no + 1);
                }
            }
        }
        assert!(counts.iter().all(|n| *n > 0));
        assert_eq!(
            errors.into_iter().collect::<Vec<_>>(),
            [
                "axis",
                "delay",
                "fields",
                "not-control",
                "not-sample",
                "sensors",
                "time",
                "type"
            ]
        );
    }

    fn replace(h: &mut Header, key: &str, value: Value) {
        h.fields.iter_mut().find(|(k, _)| k == key).unwrap().1 = value;
    }

    #[test]
    fn strict_headers_and_error_order() {
        let s = Sample {
            x: 0,
            y: 0,
            z: 0,
            t_us: 0,
        };
        for (h, sample) in [(sample_event(&s), true), (control_event(true, 200), false)] {
            let parse = |h: &Header| {
                if sample {
                    parse_sample(h).map(|_| ())
                } else {
                    parse_control(h).map(|_| ())
                }
            };
            for i in 0..h.fields.len() {
                let mut bad = h.clone();
                bad.fields.remove(i);
                assert_eq!(parse(&bad), Err(Bad::Fields));
                let mut bad = h.clone();
                bad.fields.push(h.fields[i].clone());
                assert_eq!(parse(&bad), Err(Bad::Fields));
                bad.fields.remove((i + 1) % h.fields.len());
                assert_eq!(parse(&bad), Err(Bad::Fields));
            }
            for value in [Value::Bool(false), Value::Bool(true), Value::Null] {
                let mut bad = h.clone();
                bad.fields.push(("fd".into(), value));
                assert_eq!(parse(&bad), Err(Bad::Fields));
            }
            for key in ["id", "event"] {
                let mut bad = h.clone();
                replace(&mut bad, key, Value::Null);
                assert_eq!(parse(&bad), Err(Bad::Fields));
            }
            let mut bad = h.clone();
            bad.id = 1;
            assert_eq!(parse(&bad), Err(Bad::Fields));
            let mut bad = h.clone();
            bad.fd = true;
            assert_eq!(parse(&bad), Err(Bad::Fields));
            let mut reordered = h.clone();
            reordered.fields.reverse();
            assert_eq!(parse(&reordered), Ok(()));
        }
        for h in [
            Header::request(1, SAMPLE, vec![]),
            Header::ok(1),
            Header::event("other", vec![]),
        ] {
            assert_eq!(parse_sample(&h), Err(Bad::NotSample));
            assert_eq!(parse_control(&h), Err(Bad::NotControl));
        }
        let mut h = sample_event(&s);
        replace(&mut h, "type", Value::Null);
        replace(&mut h, "x", Value::Null);
        replace(&mut h, "t", Value::Null);
        assert_eq!(parse_sample(&h), Err(Bad::Type));
        replace(&mut h, "type", Value::Str(ACCEL.into()));
        assert_eq!(parse_sample(&h), Err(Bad::Axis));
        replace(&mut h, "x", Value::Int(0));
        assert_eq!(parse_sample(&h), Err(Bad::Time));
        let mut h = control_event(true, 200);
        replace(&mut h, "sensors", Value::Null);
        replace(&mut h, "delay-ms", Value::Null);
        assert_eq!(parse_control(&h), Err(Bad::Sensors));
    }

    #[test]
    fn field_types_and_bounds() {
        for (key, bad) in [
            ("x", Bad::Axis),
            ("y", Bad::Axis),
            ("z", Bad::Axis),
            ("t", Bad::Time),
            ("type", Bad::Type),
        ] {
            for value in [
                Value::Null,
                Value::Bool(true),
                Value::Float(0.0),
                Value::Str("0".into()),
                Value::Array(vec![]),
                Value::Object(vec![]),
            ] {
                let mut h = sample_event(&Sample {
                    x: 0,
                    y: 0,
                    z: 0,
                    t_us: 0,
                });
                replace(&mut h, key, value);
                assert_eq!(parse_sample(&h), Err(bad), "{key}");
            }
        }
        for key in ["x", "y", "z", "t"] {
            let (min, max, bad) = if key == "t" {
                (0, i64::MAX / 2, Bad::Time)
            } else {
                (-AXIS_MAX, AXIS_MAX, Bad::Axis)
            };
            for n in [i64::MIN, min - 1, min, max, max + 1, i64::MAX] {
                let mut h = sample_event(&Sample {
                    x: 0,
                    y: 0,
                    z: 0,
                    t_us: 0,
                });
                replace(&mut h, key, Value::Int(n));
                if (min..=max).contains(&n) {
                    assert!(parse_sample(&h).is_ok());
                } else {
                    assert_eq!(parse_sample(&h), Err(bad));
                }
            }
        }
        for value in [
            Value::Null,
            Value::Bool(true),
            Value::Float(200.0),
            Value::Str("200".into()),
            Value::Array(vec![]),
            Value::Object(vec![]),
        ] {
            let mut h = control_event(false, 200);
            replace(&mut h, "delay-ms", value);
            assert_eq!(parse_control(&h), Err(Bad::Delay));
        }
        assert_eq!(
            parse_control(&control_event(false, 0)),
            Ok((false, DELAY_MIN_MS))
        );
        assert_eq!(
            parse_control(&control_event(true, u32::MAX)),
            Ok((true, DELAY_MAX_MS))
        );
    }

    #[test]
    fn command_boundaries() {
        for payload in [
            b"\xff".as_slice(),
            b"time:1\0",
            b"list-sensors\n",
            b"set:a:1:0",
            b"set-delay:1 ",
        ] {
            assert_eq!(command(payload), Command::Other);
        }
        assert_eq!(command(b"time:99999999999999999999"), Command::Time);
        assert_eq!(command(b"time:999999999999999999999"), Command::Other);
        let name = "a".repeat(32);
        assert_eq!(
            command(format!("set:{name}:0").as_bytes()),
            Command::Set {
                name: &name,
                on: false
            }
        );
        assert_eq!(command(format!("set:{name}a:0").as_bytes()), Command::Other);
    }

    #[test]
    fn qemud_frames_and_hal_buffer() {
        assert_eq!(qemud_frame(b""), Some(b"0000".to_vec()));
        assert_eq!(
            qemud_frame(b"list-sensors"),
            Some(b"000clist-sensors".to_vec())
        );
        let payload = vec![0xff; 0xffff];
        let frame = qemud_frame(&payload).unwrap();
        assert_eq!(&frame[..4], b"ffff");
        assert_eq!(&frame[4..], payload);
        assert_eq!(qemud_frame(&vec![0; 0x10000]), None);
        for n in [-AXIS_MAX as i32, AXIS_MAX as i32] {
            let line = accel_line(&Sample {
                x: n,
                y: n,
                z: n,
                t_us: 0,
            });
            let frame = qemud_frame(line.as_bytes()).unwrap();
            assert!(frame.len() < 255);
            assert_eq!(&frame[4..], line.as_bytes());
        }
    }

    #[test]
    fn available_round_trip() {
        use crate::ctl::encode_json;
        for (has, json) in [
            (true, r#"{"id":0,"event":"sensors","available":["acceleration"]}"#),
            (false, r#"{"id":0,"event":"sensors","available":[]}"#),
        ] {
            let h = available_event(has);
            assert_eq!(encode_json(&h.to_value()), json.as_bytes());
            assert_eq!(parse_available(&h), Ok(has));
        }
        let bad = |fields: Vec<(String, Value)>| parse_available(&Header::event(AVAILABLE, fields));
        assert_eq!(bad(vec![]), Err(Bad::Fields));
        assert_eq!(bad(vec![("available".into(), Value::Array(vec![Value::Str("gyroscope".into())]))]), Err(Bad::Sensors));
        assert_eq!(bad(vec![("available".into(), Value::Str(ACCEL.into()))]), Err(Bad::Sensors));
        assert_eq!(
            bad(vec![("available".into(), Value::Array(vec![])), ("x".into(), Value::Int(1))]),
            Err(Bad::Fields)
        );
        assert_eq!(parse_available(&control_event(true, 10)), Err(Bad::NotAvailable));
    }
}
