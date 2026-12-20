//! Read-only decoding of the userspace IServiceManager Parcel wire format.

const INTERFACE: &str = "android.os.IServiceManager";
const MAX_STRING16: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct ManagerEvent {
    pub op: &'static str,
    pub name: String,
    pub pid: i32,
    pub status: i32,
    pub object: bool,
}

fn string16<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = i32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    let len = usize::try_from(len).ok()?;
    if len > MAX_STRING16 {
        return None;
    }
    let bytes = len.checked_mul(2)?;
    let end = 4usize.checked_add(bytes)?.checked_add(2)?;
    let aligned = end.checked_add(3)? & !3;
    let string = data.get(4..4 + bytes)?;
    if data.get(4 + bytes..end)? != [0, 0] {
        return None;
    }
    *data = data.get(aligned..)?;
    Some(string)
}

fn units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

pub(crate) fn parse_request(data: &[u8]) -> Option<String> {
    if data.get(8..12)? != 0x53595354u32.to_le_bytes() {
        return None;
    }
    let mut rest = data.get(12..)?;
    if !units(string16(&mut rest)?).eq(INTERFACE.encode_utf16()) {
        return None;
    }
    let name = string16(&mut rest)?;
    let mut out = String::new();
    for ch in char::decode_utf16(units(name)) {
        out.push(ch.ok()?);
    }
    Some(out)
}

pub(crate) fn parse_reply_status(data: &[u8]) -> Option<i32> {
    Some(i32::from_le_bytes(data.get(..4)?.try_into().ok()?))
}

#[cfg(test)]
pub(crate) fn request(name: &str) -> Vec<u8> {
    let mut data = vec![0; 8];
    data.extend_from_slice(&0x53595354u32.to_le_bytes());
    for text in [INTERFACE, name] {
        data.extend_from_slice(&(text.encode_utf16().count() as i32).to_le_bytes());
        for unit in text.encode_utf16().chain([0]) {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_names_and_alignment() {
        for name in ["netd", "odd", "", "服务😀"] {
            assert_eq!(parse_request(&request(name)), Some(name.to_owned()));
        }
    }

    #[test]
    fn invalid_requests() {
        let good = request("netd");
        for len in 0..good.len() {
            assert_eq!(parse_request(&good[..len]), None, "truncated at {len}");
        }
        // The interface String16 ends with padding before the name's length.
        let name_at = (12 + 4 + (INTERFACE.encode_utf16().count() + 1) * 2 + 3) & !3;
        for at in [12, name_at] {
            for len in [-1i32, -2, i32::MAX, MAX_STRING16 as i32 + 1] {
                let mut bad = good.clone();
                bad[at..at + 4].copy_from_slice(&len.to_le_bytes());
                assert_eq!(parse_request(&bad), None);
            }
        }
        let mut bad = good.clone();
        bad[16] = b'X';
        assert_eq!(parse_request(&bad), None);
        let mut bad = good.clone();
        bad[8] = 0;
        assert_eq!(parse_request(&bad), None);
        let mut bad = good.clone();
        bad[name_at + 4..name_at + 6].copy_from_slice(&0xd800u16.to_le_bytes());
        assert_eq!(parse_request(&bad), None);
        let mut bad = good;
        bad[name_at + 12] = 1;
        assert_eq!(parse_request(&bad), None);
    }

    #[test]
    fn reply_exception_codes() {
        for status in [0i32, -1, -7, 42] {
            assert_eq!(parse_reply_status(&status.to_le_bytes()), Some(status));
        }
        for len in 0..4 {
            assert_eq!(parse_reply_status(&[0; 4][..len]), None);
        }
    }
}
