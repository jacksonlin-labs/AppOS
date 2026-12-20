//! The instance's key retention service (M3-12): `add_key`, `keyctl` and `request_key`
//! as the kernel's `security/keys/` answers them, for the guest's keys only. The host's
//! keyrings are neither the guest's nor reachable from an App (`add_key` there fails
//! with ENOKEY). Pure state; `keys_io.rs` reads the guest's arguments.
//!
//! Who uses it (sources under `research/src/aosp/`):
//! - init `FscryptInstallKeyring` (`system_core/init/fscrypt_init_extensions.cpp`):
//!   `add_key("keyring", "fscrypt", NULL, 0, KEY_SPEC_SESSION_KEYRING)`, -1 is fatal to
//!   the `mkdir … encryption=` and `installkey` builtins.
//! - vold (`system_vold/KeyUtil.cpp`): `keyctl_search(KEY_SPEC_SESSION_KEYRING,
//!   "keyring", "fscrypt", 0)`; `add_key("fscrypt-provisioning", ref, payload, size,
//!   that keyring)`; eviction: `keyctl_search(keyring, "fscrypt-provisioning", ref, 0)`
//!   and `keyctl_unlink(key, keyring)`; the legacy path `add_key("logon", "ext4:…")`.
//! - init second stage `keyctl_get_keyring_ID(KEY_SPEC_SESSION_KEYRING, 1)`.
//!
//! Model: one session keyring for the whole instance (every guest process descends
//! from init and none joins another), a user keyring and a user session keyring per
//! guest uid made on first use; no permission checks (the guest's SELinux is
//! permissive to us, M2-09), no expiry, no quotas.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Special keyring ids (`include/uapi/linux/keyctl.h`).
pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;
pub const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
pub const KEY_SPEC_SESSION_KEYRING: i32 = -3;
pub const KEY_SPEC_USER_KEYRING: i32 = -4;
pub const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

struct Key {
    kind: String,
    desc: String,
    uid: u32,
    gid: u32,
    perm: u32,
    payload: Vec<u8>,
    links: Vec<i32>,
    revoked: bool,
}

pub struct Keys {
    keys: BTreeMap<i32, Key>,
    next_serial: i64,
    session: i32,
    users: BTreeMap<u32, i32>,
    user_sessions: BTreeMap<u32, i32>,
    threads: BTreeMap<u32, i32>,
    processes: BTreeMap<u32, i32>,
}

impl Keys {
    pub fn new() -> Self {
        let mut keys = Self {
            keys: BTreeMap::new(),
            next_serial: 1,
            session: 0,
            users: BTreeMap::new(),
            user_sessions: BTreeMap::new(),
            threads: BTreeMap::new(),
            processes: BTreeMap::new(),
        };
        keys.session = keys.insert("keyring", "_ses", &[], 0, 0x3f3f0000).unwrap();
        keys
    }

    /// `KEYCTL_GET_KEYRING_ID` and how every other call names a keyring or key: a special
    /// id becomes a serial (`create` makes a missing thread or process keyring; the
    /// session, user and user-session keyrings always exist), a serial stays itself if
    /// that key exists. ENOKEY otherwise.
    pub fn resolve(&mut self, id: i32, uid: u32, create: bool) -> Result<i32, i32> {
        let serial = match id {
            KEY_SPEC_SESSION_KEYRING => self.session,
            KEY_SPEC_THREAD_KEYRING | KEY_SPEC_PROCESS_KEYRING if !create => {
                return Err(libc::ENOKEY);
            }
            KEY_SPEC_USER_KEYRING
            | KEY_SPEC_USER_SESSION_KEYRING
            | KEY_SPEC_THREAD_KEYRING
            | KEY_SPEC_PROCESS_KEYRING => {
                let (table, desc) = match id {
                    KEY_SPEC_USER_KEYRING => (&mut self.users, format!("_uid.{uid}")),
                    KEY_SPEC_USER_SESSION_KEYRING => {
                        (&mut self.user_sessions, format!("_uid_ses.{uid}"))
                    }
                    KEY_SPEC_THREAD_KEYRING => (&mut self.threads, "_tid".into()),
                    KEY_SPEC_PROCESS_KEYRING => (&mut self.processes, "_pid".into()),
                    _ => unreachable!(),
                };
                if let Some(&serial) = table.get(&uid) {
                    serial
                } else {
                    let serial = self.insert("keyring", &desc, &[], uid, 0x3f3f0000)?;
                    let table = match id {
                        KEY_SPEC_USER_KEYRING => &mut self.users,
                        KEY_SPEC_USER_SESSION_KEYRING => &mut self.user_sessions,
                        KEY_SPEC_THREAD_KEYRING => &mut self.threads,
                        _ => &mut self.processes,
                    };
                    table.insert(uid, serial);
                    serial
                }
            }
            id if id < 0 => return Err(libc::EINVAL),
            id => id,
        };
        self.get(serial)?;
        Ok(serial)
    }

    /// `add_key`. Types: "keyring" (payload must be empty), "user" and "logon" (payload
    /// 1..=32767 bytes; logon's description needs a "prefix:" with a non-empty prefix),
    /// "fscrypt-provisioning" (payload at least 8 bytes: u32 type, u32 reserved = 0).
    /// Any other type ENODEV; an empty description EINVAL; `ring` not a keyring ENOTDIR.
    /// A key of the same type and description already linked in `ring` is updated in
    /// place and keeps its serial, except keyrings, which are replaced by a new one.
    pub fn add(
        &mut self,
        kind: &str,
        desc: &str,
        payload: &[u8],
        ring: i32,
        uid: u32,
    ) -> Result<i32, i32> {
        let ring = self.resolve(ring, uid, true)?;
        self.ring(ring)?;
        match kind {
            "keyring" | "user" | "logon" | "fscrypt-provisioning" => {}
            _ => return Err(libc::ENODEV),
        }
        if desc.is_empty()
            || (kind == "keyring" && !payload.is_empty())
            || (matches!(kind, "user" | "logon") && !(1..=32767).contains(&payload.len()))
            || (kind == "logon"
                && !desc
                    .split_once(':')
                    .is_some_and(|(prefix, _)| !prefix.is_empty()))
            || (kind == "fscrypt-provisioning" && (payload.len() < 8 || payload[4..8] != [0; 4]))
        {
            return Err(libc::EINVAL);
        }
        if let Some(index) = self.matching_link(ring, kind, desc) {
            let serial = self.keys[&ring].links[index];
            self.get(serial)?;
            if kind != "keyring" {
                self.keys.get_mut(&serial).unwrap().payload = payload.to_vec();
                return Ok(serial);
            }
            let serial = self.insert(kind, desc, payload, uid, 0x3f010000)?;
            self.keys.get_mut(&ring).unwrap().links[index] = serial;
            return Ok(serial);
        }
        let serial = self.insert(kind, desc, payload, uid, 0x3f010000)?;
        self.keys.get_mut(&ring).unwrap().links.push(serial);
        Ok(serial)
    }

    /// `KEYCTL_SEARCH`: depth first through `ring` and the keyrings linked in it, each
    /// once. ENOKEY when nothing matches.
    pub fn search(&mut self, ring: i32, kind: &str, desc: &str, uid: u32) -> Result<i32, i32> {
        let ring = self.resolve(ring, uid, false)?;
        self.ring(ring)?;
        let mut visited = BTreeSet::from([ring]);
        let mut pending: Vec<i32> = self.keys[&ring].links.iter().rev().copied().collect();
        while let Some(serial) = pending.pop() {
            let key = self.get(serial)?;
            if key.kind == kind && key.desc == desc {
                return Ok(serial);
            }
            if key.kind == "keyring" && visited.insert(serial) {
                pending.extend(key.links.iter().rev().copied());
            }
        }
        Err(libc::ENOKEY)
    }

    /// `KEYCTL_LINK`: ELOOP if it would make a cycle.
    pub fn link(&mut self, key: i32, ring: i32, uid: u32) -> Result<(), i32> {
        let key = self.resolve(key, uid, false)?;
        let ring = self.resolve(ring, uid, true)?;
        self.ring(ring)?;
        if self.keys[&key].kind == "keyring" && self.reaches(key, ring) {
            return Err(libc::ELOOP);
        }
        let entry = &self.keys[&key];
        let index = self.matching_link(ring, &entry.kind, &entry.desc);
        let links = &mut self.keys.get_mut(&ring).unwrap().links;
        if let Some(index) = index {
            links[index] = key;
        } else {
            links.push(key);
        }
        Ok(())
    }

    /// `KEYCTL_UNLINK`: ENOENT when `key` is not linked in `ring`.
    pub fn unlink(&mut self, key: i32, ring: i32, uid: u32) -> Result<(), i32> {
        let ring = self.resolve(ring, uid, false)?;
        self.ring(ring)?;
        // Unlink must accept a revoked serial, without resolving that key first.
        let key = if key < 0 {
            self.resolve(key, uid, false)?
        } else {
            key
        };
        let links = &mut self.keys.get_mut(&ring).unwrap().links;
        let index = links
            .iter()
            .position(|&serial| serial == key)
            .ok_or(libc::ENOENT)?;
        links.remove(index);
        Ok(())
    }

    /// `KEYCTL_REVOKE` and `KEYCTL_INVALIDATE`: the key is gone for every later call
    /// (EKEYREVOKED for revoke, ENOKEY for invalidate), and from every keyring.
    pub fn revoke(&mut self, key: i32, uid: u32, invalidate: bool) -> Result<(), i32> {
        let key = self.resolve(key, uid, false)?;
        if invalidate {
            for entry in self.keys.values_mut() {
                entry.links.retain(|&serial| serial != key);
            }
            self.keys.remove(&key);
        } else {
            // Retain links and the serial placeholder so callers can still unlink it.
            self.keys.get_mut(&key).unwrap().revoked = true;
        }
        Ok(())
    }

    /// `KEYCTL_CLEAR`: empties a keyring.
    pub fn clear(&mut self, ring: i32, uid: u32) -> Result<(), i32> {
        let ring = self.resolve(ring, uid, false)?;
        self.ring(ring)?;
        self.keys.get_mut(&ring).unwrap().links.clear();
        Ok(())
    }

    /// `KEYCTL_DESCRIBE`: "type;uid;gid;perm;description" (perm as 8 hex digits), no NUL.
    pub fn describe(&mut self, key: i32, uid: u32) -> Result<String, i32> {
        let key = self.resolve(key, uid, false)?;
        let key = self.get(key)?;
        Ok(format!(
            "{};{};{};{:08x};{}",
            key.kind, key.uid, key.gid, key.perm, key.desc
        ))
    }

    /// `KEYCTL_READ`: a keyring's serials as little-endian i32s; a "user" key's payload;
    /// "logon" and "fscrypt-provisioning" are not readable (EOPNOTSUPP).
    pub fn read(&mut self, key: i32, uid: u32) -> Result<Vec<u8>, i32> {
        let key = self.resolve(key, uid, false)?;
        let key = self.get(key)?;
        match key.kind.as_str() {
            "keyring" => Ok(key
                .links
                .iter()
                .flat_map(|serial| serial.to_le_bytes())
                .collect()),
            "user" => Ok(key.payload.clone()),
            _ => Err(libc::EOPNOTSUPP),
        }
    }

    /// What fscrypt's `get_keyring_key` takes from a key named by serial: the
    /// "fscrypt-provisioning" payload's type and its raw secret. EKEYREJECTED for a key of
    /// another type; the lookup's own errors otherwise.
    pub fn provisioning(&mut self, serial: i32, uid: u32) -> Result<(u32, Vec<u8>), i32> {
        let serial = self.resolve(serial, uid, false)?;
        let key = self.get(serial)?;
        if key.kind != "fscrypt-provisioning" || key.payload.len() < 8 {
            return Err(libc::EKEYREJECTED);
        }
        let kind = u32::from_le_bytes(key.payload[..4].try_into().unwrap());
        Ok((kind, key.payload[8..].to_vec()))
    }

    /// `KEYCTL_SETPERM`: kept, shown by `describe`.
    pub fn setperm(&mut self, key: i32, perm: u32, uid: u32) -> Result<(), i32> {
        let key = self.resolve(key, uid, false)?;
        self.keys.get_mut(&key).unwrap().perm = perm;
        Ok(())
    }

    fn insert(
        &mut self,
        kind: &str,
        desc: &str,
        payload: &[u8],
        uid: u32,
        perm: u32,
    ) -> Result<i32, i32> {
        // An i64 counter lets the final positive i32 serial be used without wrapping.
        let serial = i32::try_from(self.next_serial).map_err(|_| libc::ENOMEM)?;
        self.next_serial += 1;
        self.keys.insert(
            serial,
            Key {
                kind: kind.into(),
                desc: desc.into(),
                uid,
                gid: 0,
                perm,
                payload: payload.to_vec(),
                links: Vec::new(),
                revoked: false,
            },
        );
        Ok(serial)
    }

    fn get(&self, serial: i32) -> Result<&Key, i32> {
        let key = self.keys.get(&serial).ok_or(libc::ENOKEY)?;
        if key.revoked {
            Err(libc::EKEYREVOKED)
        } else {
            Ok(key)
        }
    }

    fn ring(&self, serial: i32) -> Result<&Key, i32> {
        let key = self.get(serial)?;
        if key.kind == "keyring" {
            Ok(key)
        } else {
            Err(libc::ENOTDIR)
        }
    }

    fn matching_link(&self, ring: i32, kind: &str, desc: &str) -> Option<usize> {
        self.keys[&ring].links.iter().position(|serial| {
            let key = &self.keys[serial];
            key.kind == kind && key.desc == desc
        })
    }

    fn reaches(&self, start: i32, target: i32) -> bool {
        let mut pending = vec![start];
        let mut visited = BTreeSet::new();
        while let Some(serial) = pending.pop() {
            if serial == target {
                return true;
            }
            if visited.insert(serial) {
                if let Some(key) = self.keys.get(&serial) {
                    pending.extend(key.links.iter().copied());
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_payload_for_fscrypt() {
        let mut keys = Keys::new();
        let ring = keys.add("keyring", "fscrypt", &[], KEY_SPEC_SESSION_KEYRING, 0).unwrap();
        let mut payload = vec![2, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&[7; 64]);
        let p = keys.add("fscrypt-provisioning", "ref", &payload, ring, 0).unwrap();
        assert_eq!(keys.provisioning(p, 1000), Ok((2, vec![7; 64])));
        let u = keys.add("user", "x", b"abc", ring, 0).unwrap();
        assert_eq!(keys.provisioning(u, 0), Err(libc::EKEYREJECTED));
        assert_eq!(keys.provisioning(0x7fff_0000, 0), Err(libc::ENOKEY));
    }

    const SESSION: i32 = KEY_SPEC_SESSION_KEYRING;

    fn serials(keys: &mut Keys, ring: i32) -> Vec<i32> {
        keys.read(ring, 0)
            .unwrap()
            .chunks_exact(4)
            .map(|bytes| i32::from_le_bytes(bytes.try_into().unwrap()))
            .collect()
    }

    #[test]
    fn init_and_vold_sequence() {
        let mut keys = Keys::new();
        let session = keys.resolve(SESSION, 0, true).unwrap();
        assert!(session > 0 && session < 0x1000_0000);
        assert_eq!(
            keys.describe(SESSION, 1000).unwrap(),
            "keyring;0;0;3f3f0000;_ses"
        );
        let ring = keys.add("keyring", "fscrypt", &[], SESSION, 0).unwrap();
        assert_eq!(keys.search(SESSION, "keyring", "fscrypt", 0), Ok(ring));
        assert_eq!(keys.search(SESSION, "keyring", "fscrypt", 1000), Ok(ring));
        assert_eq!(
            keys.search(ring, "keyring", "fscrypt", 0),
            Err(libc::ENOKEY)
        );
        let provision = keys
            .add(
                "fscrypt-provisioning",
                "ref1",
                &[2, 0, 0, 0, 0, 0, 0, 0, 9, 9],
                ring,
                0,
            )
            .unwrap();
        assert_eq!(
            keys.search(ring, "fscrypt-provisioning", "ref1", 0),
            Ok(provision)
        );
        assert_eq!(
            keys.search(SESSION, "fscrypt-provisioning", "ref1", 0),
            Ok(provision)
        );
        assert_eq!(keys.read(provision, 0), Err(libc::EOPNOTSUPP));
        assert_eq!(keys.unlink(provision, ring, 0), Ok(()));
        assert_eq!(
            keys.search(ring, "fscrypt-provisioning", "ref1", 0),
            Err(libc::ENOKEY)
        );
        assert_eq!(
            keys.search(SESSION, "fscrypt-provisioning", "ref1", 0),
            Err(libc::ENOKEY)
        );
        assert_eq!(keys.unlink(provision, ring, 0), Err(libc::ENOENT));
        assert_eq!(keys.resolve(SESSION, 1000, false), Ok(session));
    }

    #[test]
    fn add_updates_payload_but_replaces_keyrings() {
        let mut keys = Keys::new();
        let user = keys.add("user", "name", b"old", SESSION, 1000).unwrap();
        assert_eq!(keys.add("user", "name", b"new", SESSION, 2000), Ok(user));
        assert_eq!(keys.read(user, 0), Ok(b"new".to_vec()));
        assert_eq!(keys.describe(user, 0).unwrap(), "user;1000;0;3f010000;name");
        let old = keys.add("keyring", "name", &[], SESSION, 1000).unwrap();
        let child = keys.add("user", "child", b"x", old, 0).unwrap();
        let new = keys.add("keyring", "name", &[], SESSION, 2000).unwrap();
        assert!(new > child && child > old && old > user);
        assert_eq!(serials(&mut keys, SESSION), vec![user, new]);
        assert_eq!(keys.search(SESSION, "keyring", "name", 0), Ok(new));
        assert_eq!(keys.search(SESSION, "user", "child", 0), Err(libc::ENOKEY));
        assert_eq!(keys.search(old, "user", "child", 0), Ok(child));
        assert_eq!(keys.read(new, 0), Ok(Vec::new()));
        assert_eq!(
            keys.describe(new, 0).unwrap(),
            "keyring;2000;0;3f010000;name"
        );
    }

    #[test]
    fn validates_types_descriptions_and_payloads() {
        let mut keys = Keys::new();
        assert_eq!(
            keys.add("unknown", "x", b"x", SESSION, 0),
            Err(libc::ENODEV)
        );
        for kind in ["keyring", "user", "logon", "fscrypt-provisioning"] {
            assert_eq!(keys.add(kind, "", b"x", SESSION, 0), Err(libc::EINVAL));
        }
        assert_eq!(
            keys.add("keyring", "x", b"x", SESSION, 0),
            Err(libc::EINVAL)
        );
        for desc in ["missing-colon", ":empty-prefix"] {
            assert_eq!(keys.add("logon", desc, b"x", SESSION, 0), Err(libc::EINVAL));
        }
        for kind in ["user", "logon"] {
            assert_eq!(
                keys.add(kind, "prefix:x", &[], SESSION, 0),
                Err(libc::EINVAL)
            );
            assert_eq!(
                keys.add(kind, "prefix:x", &vec![0; 32768], SESSION, 0),
                Err(libc::EINVAL)
            );
            assert!(keys
                .add(kind, "prefix:x", &vec![0; 32767], SESSION, 0)
                .is_ok());
        }
        let logon = keys.add("logon", "ext4:", b"secret", SESSION, 0).unwrap();
        assert_eq!(keys.read(logon, 0), Err(libc::EOPNOTSUPP));
        assert_eq!(
            keys.add("fscrypt-provisioning", "p", &[0; 7], SESSION, 0),
            Err(libc::EINVAL)
        );
        for index in 4..8 {
            let mut payload = [0; 8];
            payload[index] = 1;
            assert_eq!(
                keys.add("fscrypt-provisioning", "p", &payload, SESSION, 0),
                Err(libc::EINVAL)
            );
        }
        assert!(keys
            .add(
                "fscrypt-provisioning",
                "p",
                &[255, 255, 255, 255, 0, 0, 0, 0],
                SESSION,
                0
            )
            .is_ok());
    }

    #[test]
    fn rejects_invalid_ids_and_non_keyrings() {
        let mut keys = Keys::new();
        for id in [-6, i32::MIN] {
            assert_eq!(keys.resolve(id, 0, true), Err(libc::EINVAL));
        }
        for id in [0, 12345, i32::MAX] {
            assert_eq!(keys.resolve(id, 0, true), Err(libc::ENOKEY));
            assert_eq!(keys.describe(id, 0), Err(libc::ENOKEY));
        }
        let user = keys.add("user", "x", b"x", SESSION, 0).unwrap();
        assert_eq!(keys.add("user", "y", b"y", user, 0), Err(libc::ENOTDIR));
        assert_eq!(keys.search(user, "user", "x", 0), Err(libc::ENOTDIR));
        assert_eq!(keys.link(user, user, 0), Err(libc::ENOTDIR));
        assert_eq!(keys.unlink(user, user, 0), Err(libc::ENOTDIR));
        assert_eq!(keys.clear(user, 0), Err(libc::ENOTDIR));
        assert_eq!(keys.unlink(12345, SESSION, 0), Err(libc::ENOENT));
    }

    #[test]
    fn special_keyrings_are_stable_and_owned_per_uid() {
        let mut keys = Keys::new();
        let mut allocated = BTreeSet::new();
        for uid in [0, 1000, u32::MAX] {
            for (id, desc) in [
                (KEY_SPEC_USER_KEYRING, format!("_uid.{uid}")),
                (KEY_SPEC_USER_SESSION_KEYRING, format!("_uid_ses.{uid}")),
                (KEY_SPEC_THREAD_KEYRING, "_tid".into()),
                (KEY_SPEC_PROCESS_KEYRING, "_pid".into()),
            ] {
                let ephemeral = matches!(id, KEY_SPEC_THREAD_KEYRING | KEY_SPEC_PROCESS_KEYRING);
                if ephemeral {
                    assert_eq!(keys.resolve(id, uid, false), Err(libc::ENOKEY));
                }
                let serial = keys.resolve(id, uid, ephemeral).unwrap();
                assert!(allocated.insert(serial));
                assert_eq!(keys.resolve(id, uid, true), Ok(serial));
                assert_eq!(keys.resolve(serial, 1234, false), Ok(serial));
                assert_eq!(
                    keys.describe(serial, 0).unwrap(),
                    format!("keyring;{uid};0;3f3f0000;{desc}")
                );
                assert_eq!(
                    keys.resolve(id, uid, false),
                    if ephemeral {
                        Err(libc::ENOKEY)
                    } else {
                        Ok(serial)
                    }
                );
            }
        }
        let user = keys
            .add("user", "owned", b"x", KEY_SPEC_USER_KEYRING, 1000)
            .unwrap();
        assert_eq!(
            keys.search(KEY_SPEC_USER_KEYRING, "user", "owned", 1000),
            Ok(user)
        );
        assert_eq!(
            keys.search(KEY_SPEC_USER_KEYRING, "user", "owned", 0),
            Err(libc::ENOKEY)
        );
    }

    #[test]
    fn linking_replaces_in_order_and_rejects_cycles() {
        let mut keys = Keys::new();
        let a = keys.add("keyring", "a", &[], SESSION, 0).unwrap();
        let b = keys.add("keyring", "b", &[], a, 0).unwrap();
        let c = keys.add("keyring", "c", &[], b, 0).unwrap();
        assert_eq!(keys.link(a, a, 0), Err(libc::ELOOP));
        assert_eq!(keys.link(a, c, 0), Err(libc::ELOOP));
        assert_eq!(keys.link(SESSION, c, 0), Err(libc::ELOOP));
        let first = keys.add("user", "same", b"first", a, 0).unwrap();
        let second = keys.add("user", "same", b"second", c, 0).unwrap();
        assert_eq!(keys.link(second, a, 0), Ok(()));
        assert_eq!(keys.link(second, a, 0), Ok(()));
        assert_eq!(serials(&mut keys, a), vec![b, second]);
        assert_eq!(keys.unlink(first, a, 0), Err(libc::ENOENT));
        assert_eq!(keys.read(first, 0), Ok(b"first".to_vec()));
        assert_eq!(keys.link(c, SESSION, 0), Ok(()));
        assert_eq!(keys.clear(a, 0), Ok(()));
        assert_eq!(keys.read(a, 0), Ok(Vec::new()));
        assert_eq!(keys.search(SESSION, "user", "same", 0), Ok(second));
    }

    #[test]
    fn search_is_depth_first_in_link_order_and_visits_rings_once() {
        let mut keys = Keys::new();
        let a = keys.add("keyring", "a", &[], SESSION, 0).unwrap();
        let b = keys.add("keyring", "b", &[], a, 0).unwrap();
        let deep = keys.add("user", "target", b"deep", b, 0).unwrap();
        keys.add("user", "target", b"shallow", a, 0).unwrap();
        keys.add("user", "target", b"root", SESSION, 0).unwrap();
        assert_eq!(keys.link(b, SESSION, 0), Ok(()));
        assert_eq!(keys.search(SESSION, "user", "target", 0), Ok(deep));
        assert_eq!(keys.search(SESSION, "user", "targe", 0), Err(libc::ENOKEY));
        assert_eq!(
            keys.search(SESSION, "logon", "target", 0),
            Err(libc::ENOKEY)
        );
        // Defensive traversal also terminates if state ever contains a cycle.
        keys.keys.get_mut(&b).unwrap().links.push(a);
        assert_eq!(keys.search(SESSION, "user", "absent", 0), Err(libc::ENOKEY));
    }

    #[test]
    fn revoked_keys_fail_operations_but_can_be_unlinked() {
        let mut keys = Keys::new();
        let user = keys.add("user", "x", b"x", SESSION, 0).unwrap();
        assert_eq!(keys.revoke(user, 0, false), Ok(()));
        assert_eq!(keys.resolve(user, 0, false), Err(libc::EKEYREVOKED));
        assert_eq!(keys.search(SESSION, "user", "x", 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.describe(user, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.read(user, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.setperm(user, 0, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.link(user, SESSION, 0), Err(libc::EKEYREVOKED));
        assert_eq!(
            keys.add("user", "x", b"new", SESSION, 0),
            Err(libc::EKEYREVOKED)
        );
        assert_eq!(keys.unlink(user, SESSION, 0), Ok(()));
        assert_eq!(keys.unlink(user, SESSION, 0), Err(libc::ENOENT));
        let ring = keys.add("keyring", "revoked", &[], SESSION, 0).unwrap();
        let live = keys.add("user", "live", b"x", SESSION, 0).unwrap();
        assert_eq!(keys.revoke(ring, 0, false), Ok(()));
        assert_eq!(keys.add("user", "x", b"x", ring, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.search(ring, "user", "x", 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.link(live, ring, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.unlink(live, ring, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.clear(ring, 0), Err(libc::EKEYREVOKED));
        assert_eq!(keys.unlink(ring, SESSION, 0), Ok(()));
    }

    #[test]
    fn invalidation_removes_all_links_and_never_reuses_serials() {
        let mut keys = Keys::new();
        let ring = keys.add("keyring", "ring", &[], SESSION, 0).unwrap();
        let user = keys.add("user", "x", b"x", ring, 0).unwrap();
        keys.link(user, SESSION, 0).unwrap();
        assert_eq!(keys.revoke(user, 0, true), Ok(()));
        assert_eq!(keys.resolve(user, 0, false), Err(libc::ENOKEY));
        assert_eq!(keys.describe(user, 0), Err(libc::ENOKEY));
        assert_eq!(keys.read(user, 0), Err(libc::ENOKEY));
        assert_eq!(keys.search(SESSION, "user", "x", 0), Err(libc::ENOKEY));
        assert_eq!(serials(&mut keys, SESSION), vec![ring]);
        assert!(serials(&mut keys, ring).is_empty());
        let next = keys.add("user", "x", b"new", ring, 0).unwrap();
        assert!(next > user);
        keys.revoke(ring, 0, true).unwrap();
        assert_eq!(keys.add("user", "x", b"x", ring, 0), Err(libc::ENOKEY));
        assert!(serials(&mut keys, SESSION).is_empty());
        assert_eq!(keys.read(next, 0), Ok(b"new".to_vec()));
    }

    #[test]
    fn describes_permissions_and_reads_serials_as_little_endian() {
        let mut keys = Keys::new();
        let first = keys.add("user", "one", b"one", SESSION, 1000).unwrap();
        let second = keys.add("user", "two", b"two", SESSION, 0).unwrap();
        assert_eq!(keys.setperm(first, 0xabc, 2000), Ok(()));
        assert_eq!(
            keys.describe(first, 2000).unwrap(),
            "user;1000;0;00000abc;one"
        );
        let expected = [first.to_le_bytes(), second.to_le_bytes()].concat();
        assert_eq!(keys.read(SESSION, 1000), Ok(expected));
        keys.clear(SESSION, 1000).unwrap();
        assert_eq!(keys.read(SESSION, 0), Ok(Vec::new()));
        assert_eq!(keys.read(first, 0), Ok(b"one".to_vec()));
    }

    #[test]
    fn serial_exhaustion_does_not_wrap_or_modify_links() {
        let mut keys = Keys::new();
        keys.next_serial = i64::from(i32::MAX);
        assert_eq!(keys.add("user", "last", b"x", SESSION, 0), Ok(i32::MAX));
        assert_eq!(
            keys.add("user", "overflow", b"x", SESSION, 0),
            Err(libc::ENOMEM)
        );
        assert_eq!(serials(&mut keys, SESSION), vec![i32::MAX]);
    }
}
