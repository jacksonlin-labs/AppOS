//! Guest credentials and permission transitions, independent of host identity.

use std::sync::Arc;

pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL: u64 = (1 << 41) - 1;
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_MAC_OVERRIDE: u32 = 32;

pub const CAP_FS_SET: u64 = (1 << CAP_CHOWN)
    | (1 << CAP_DAC_OVERRIDE)
    | (1 << CAP_DAC_READ_SEARCH)
    | (1 << CAP_FOWNER)
    | (1 << CAP_FSETID)
    | (1 << CAP_LINUX_IMMUTABLE)
    | (1 << CAP_MAC_OVERRIDE);

pub const SECBIT_NOROOT: u32 = 1 << 0;
pub const SECBIT_NOROOT_LOCKED: u32 = 1 << 1;
pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
pub const SECBIT_NO_SETUID_FIXUP_LOCKED: u32 = 1 << 3;
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
pub const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: u32 = 1 << 7;
pub const SECURE_ALL_BITS: u32 = 0x55;
pub const SECURE_ALL_LOCKS: u32 = 0xaa;

pub const EPERM: i32 = 1;
pub const EACCES: i32 = 13;
pub const EINVAL: i32 = 22;
pub const KEEP: u32 = u32::MAX;

/// What the first guest process runs as: the kernel's initial SID, before any policy.
pub const SEC_KERNEL: &str = "u:r:kernel:s0";

pub const PR_CAP_AMBIENT_IS_SET: u64 = 1;
pub const PR_CAP_AMBIENT_RAISE: u64 = 2;
pub const PR_CAP_AMBIENT_LOWER: u64 = 3;
pub const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cred {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    pub cap_bnd: u64,
    pub cap_amb: u64,
    pub securebits: u32,
    pub no_new_privs: bool,
    pub seccomp_mode: u32,
    pub seccomp_filters: u32,
    pub groups: Vec<u32>,
    /// SELinux, as the kernel keeps it in `cred->security`. M2-07.
    pub sec: SecCtx,
}

/// `struct task_security_struct`: the task's context, the one before its last exec, and
/// what it asked for the next exec and the objects it creates. None is "unset".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecCtx {
    pub current: Arc<str>,
    pub prev: Arc<str>,
    pub exec: Option<Arc<str>>,
    pub fscreate: Option<Arc<str>>,
    pub keycreate: Option<Arc<str>>,
    pub sockcreate: Option<Arc<str>>,
}

impl Default for SecCtx {
    fn default() -> SecCtx {
        SecCtx {
            current: SEC_KERNEL.into(),
            prev: SEC_KERNEL.into(),
            exec: None,
            fscreate: None,
            keycreate: None,
            sockcreate: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileCaps {
    pub inh: u64,
    pub prm: u64,
    pub effective: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecFile {
    pub setuid: Option<u32>,
    pub setgid: Option<u32>,
    pub fcaps: Option<FileCaps>,
    /// The domain the file's label leads to, when there is one: `crate::selinuxfs`.
    pub domain: Option<Arc<str>>,
}

impl Cred {
    pub fn init() -> Cred {
        Cred {
            uid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            cap_inh: 0,
            cap_prm: CAP_FULL,
            cap_eff: CAP_FULL,
            cap_bnd: CAP_FULL,
            cap_amb: 0,
            securebits: 0,
            no_new_privs: false,
            seccomp_mode: 0,
            seccomp_filters: 0,
            groups: Vec::new(),
            sec: SecCtx::default(),
        }
    }

    pub fn capable(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && self.cap_eff & (1u64 << cap) != 0
    }

    fn fixup_uid(&mut self, old: &Cred) {
        if self.securebits & SECBIT_NO_SETUID_FIXUP != 0 {
            return;
        }
        if [old.uid, old.euid, old.suid].contains(&0)
            && ![self.uid, self.euid, self.suid].contains(&0)
        {
            if !self.keepcaps() {
                self.cap_prm = 0;
                self.cap_eff = 0;
            }
            self.cap_amb = 0;
        }
        if old.euid == 0 && self.euid != 0 {
            self.cap_eff = 0;
        } else if old.euid != 0 && self.euid == 0 {
            self.cap_eff = self.cap_prm;
        }
    }

    pub fn setuid(&mut self, uid: u32) -> Result<(), i32> {
        let mut next = self.clone();
        if uid == KEEP {
            return Err(EINVAL);
        }
        if self.capable(CAP_SETUID) {
            next.uid = uid;
            next.suid = uid;
        } else if uid != self.uid && uid != self.suid {
            return Err(EPERM);
        }
        next.euid = uid;
        next.fsuid = uid;
        next.fixup_uid(self);
        *self = next;
        Ok(())
    }

    pub fn setreuid(&mut self, r: u32, e: u32) -> Result<(), i32> {
        let mut next = self.clone();
        let privileged = self.capable(CAP_SETUID);
        if r != KEEP {
            if !privileged && ![self.uid, self.euid].contains(&r) {
                return Err(EPERM);
            }
            next.uid = r;
        }
        if e != KEEP {
            if !privileged && ![self.uid, self.euid, self.suid].contains(&e) {
                return Err(EPERM);
            }
            next.euid = e;
        }
        // Compare against the old real ID, even if this call changes it.
        if r != KEEP || (e != KEEP && e != self.uid) {
            next.suid = next.euid;
        }
        next.fsuid = next.euid;
        next.fixup_uid(self);
        *self = next;
        Ok(())
    }

    pub fn setresuid(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        let mut next = self.clone();
        if !self.capable(CAP_SETUID)
            && [r, e, s]
                .iter()
                .any(|id| *id != KEEP && ![self.uid, self.euid, self.suid].contains(id))
        {
            return Err(EPERM);
        }
        if r != KEEP {
            next.uid = r;
        }
        if e != KEEP {
            next.euid = e;
        }
        if s != KEEP {
            next.suid = s;
        }
        next.fsuid = next.euid;
        next.fixup_uid(self);
        *self = next;
        Ok(())
    }

    pub fn setfsuid(&mut self, fsuid: u32) -> u32 {
        let mut next = self.clone();
        let old = self.fsuid;
        if fsuid != KEEP
            && fsuid != old
            && (self.capable(CAP_SETUID) || [self.uid, self.euid, self.suid, old].contains(&fsuid))
        {
            next.fsuid = fsuid;
            if self.securebits & SECBIT_NO_SETUID_FIXUP == 0 {
                if old == 0 && fsuid != 0 {
                    next.cap_eff &= !CAP_FS_SET;
                } else if old != 0 && fsuid == 0 {
                    next.cap_eff |= self.cap_prm & CAP_FS_SET;
                }
            }
        }
        *self = next;
        old
    }

    pub fn setgid(&mut self, gid: u32) -> Result<(), i32> {
        let mut next = self.clone();
        if gid == KEEP {
            return Err(EINVAL);
        }
        if self.capable(CAP_SETGID) {
            next.gid = gid;
            next.sgid = gid;
        } else if gid != self.gid && gid != self.sgid {
            return Err(EPERM);
        }
        next.egid = gid;
        next.fsgid = gid;
        *self = next;
        Ok(())
    }

    pub fn setregid(&mut self, r: u32, e: u32) -> Result<(), i32> {
        let mut next = self.clone();
        let privileged = self.capable(CAP_SETGID);
        if r != KEEP {
            if !privileged && ![self.gid, self.egid].contains(&r) {
                return Err(EPERM);
            }
            next.gid = r;
        }
        if e != KEEP {
            if !privileged && ![self.gid, self.egid, self.sgid].contains(&e) {
                return Err(EPERM);
            }
            next.egid = e;
        }
        if r != KEEP || (e != KEEP && e != self.gid) {
            next.sgid = next.egid;
        }
        next.fsgid = next.egid;
        *self = next;
        Ok(())
    }

    pub fn setresgid(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        let mut next = self.clone();
        if !self.capable(CAP_SETGID)
            && [r, e, s]
                .iter()
                .any(|id| *id != KEEP && ![self.gid, self.egid, self.sgid].contains(id))
        {
            return Err(EPERM);
        }
        if r != KEEP {
            next.gid = r;
        }
        if e != KEEP {
            next.egid = e;
        }
        if s != KEEP {
            next.sgid = s;
        }
        next.fsgid = next.egid;
        *self = next;
        Ok(())
    }

    pub fn setfsgid(&mut self, fsgid: u32) -> u32 {
        let mut next = self.clone();
        let old = self.fsgid;
        if fsgid != KEEP
            && (self.capable(CAP_SETGID) || [self.gid, self.egid, self.sgid, old].contains(&fsgid))
        {
            next.fsgid = fsgid;
        }
        *self = next;
        old
    }

    pub fn setgroups(&mut self, groups: &[u32]) -> Result<(), i32> {
        let mut next = self.clone();
        if !self.capable(CAP_SETGID) {
            return Err(EPERM);
        }
        if groups.len() > 65536 {
            return Err(EINVAL);
        }
        next.groups = groups.to_vec();
        next.groups.sort_unstable();
        *self = next;
        Ok(())
    }

    pub fn capset(&mut self, eff: u64, prm: u64, inh: u64) -> Result<(), i32> {
        let mut next = self.clone();
        let (eff, prm, inh) = (eff & CAP_FULL, prm & CAP_FULL, inh & CAP_FULL);
        if !self.capable(CAP_SETPCAP) && inh & !(self.cap_inh | self.cap_prm) != 0 {
            return Err(EPERM);
        }
        if inh & !(self.cap_inh | self.cap_bnd) != 0 {
            return Err(EPERM);
        }
        if prm & !self.cap_prm != 0 {
            return Err(EPERM);
        }
        if eff & !prm != 0 {
            return Err(EPERM);
        }
        next.cap_eff = eff;
        next.cap_prm = prm;
        next.cap_inh = inh;
        next.cap_amb &= prm & inh;
        *self = next;
        Ok(())
    }

    pub fn capbset_read(&self, cap: u64) -> Result<bool, i32> {
        if cap > u64::from(CAP_LAST_CAP) {
            return Err(EINVAL);
        }
        Ok(self.cap_bnd & (1u64 << cap) != 0)
    }

    pub fn capbset_drop(&mut self, cap: u64) -> Result<(), i32> {
        let mut next = self.clone();
        if !self.capable(CAP_SETPCAP) {
            return Err(EPERM);
        }
        if cap > u64::from(CAP_LAST_CAP) {
            return Err(EINVAL);
        }
        next.cap_bnd &= !(1u64 << cap);
        *self = next;
        Ok(())
    }

    pub fn set_securebits(&mut self, bits: u64) -> Result<(), i32> {
        let mut next = self.clone();
        let old = u64::from(self.securebits);
        let locks = u64::from(SECURE_ALL_LOCKS);
        if ((old & locks) >> 1) & (old ^ bits) != 0
            || old & locks & !bits != 0
            || bits & !u64::from(SECURE_ALL_BITS | SECURE_ALL_LOCKS) != 0
            || !self.capable(CAP_SETPCAP)
        {
            return Err(EPERM);
        }
        next.securebits = bits as u32;
        *self = next;
        Ok(())
    }

    pub fn keepcaps(&self) -> bool {
        self.securebits & SECBIT_KEEP_CAPS != 0
    }

    pub fn set_keepcaps(&mut self, on: u64) -> Result<(), i32> {
        let mut next = self.clone();
        if on > 1 {
            return Err(EINVAL);
        }
        if self.securebits & SECBIT_KEEP_CAPS_LOCKED != 0 {
            return Err(EPERM);
        }
        if on == 1 {
            next.securebits |= SECBIT_KEEP_CAPS;
        } else {
            next.securebits &= !SECBIT_KEEP_CAPS;
        }
        *self = next;
        Ok(())
    }

    pub fn ambient(&mut self, op: u64, cap: u64, arg4: u64, arg5: u64) -> Result<i64, i32> {
        let mut next = self.clone();
        if op == PR_CAP_AMBIENT_CLEAR_ALL {
            if cap | arg4 | arg5 != 0 {
                return Err(EINVAL);
            }
            next.cap_amb = 0;
        } else {
            if cap > u64::from(CAP_LAST_CAP) || arg4 != 0 || arg5 != 0 {
                return Err(EINVAL);
            }
            let bit = 1u64 << cap;
            match op {
                PR_CAP_AMBIENT_IS_SET => return Ok(i64::from(self.cap_amb & bit != 0)),
                PR_CAP_AMBIENT_RAISE => {
                    if self.cap_prm & bit == 0
                        || self.cap_inh & bit == 0
                        || self.securebits & SECBIT_NO_CAP_AMBIENT_RAISE != 0
                    {
                        return Err(EPERM);
                    }
                    next.cap_amb |= bit;
                }
                PR_CAP_AMBIENT_LOWER => next.cap_amb &= !bit,
                _ => return Err(EINVAL),
            }
        }
        *self = next;
        Ok(0)
    }

    pub fn exec(&mut self, file: &ExecFile) {
        let mut next = self.clone();
        if !self.no_new_privs {
            if let Some(uid) = file.setuid {
                next.euid = uid;
            }
            if let Some(gid) = file.setgid {
                next.egid = gid;
            }
        }
        let is_setid = next.euid != self.uid || next.egid != self.gid;
        let has_fcap = file.fcaps.is_some();
        let mut effective = false;
        next.cap_prm = 0;
        if let Some(caps) = file.fcaps {
            next.cap_prm = (caps.prm & self.cap_bnd) | (caps.inh & self.cap_inh);
            effective = caps.effective;
        }
        if self.securebits & SECBIT_NOROOT == 0 && (next.euid == 0 || self.uid == 0) {
            // File caps take precedence for a non-root caller becoming root.
            if !(has_fcap && next.euid == 0 && self.uid != 0) {
                next.cap_prm = self.cap_bnd | self.cap_inh;
                if next.euid == 0 {
                    effective = true;
                }
            }
        }
        if has_fcap || is_setid {
            next.cap_amb = 0;
        }
        next.cap_prm |= next.cap_amb;
        if self.no_new_privs && (is_setid || next.cap_prm & !self.cap_prm != 0) {
            next.euid = self.uid;
            next.egid = self.gid;
            next.cap_prm &= self.cap_prm;
        }
        next.suid = next.euid;
        next.fsuid = next.euid;
        next.sgid = next.egid;
        next.fsgid = next.egid;
        next.cap_eff = if effective { next.cap_prm } else { next.cap_amb };
        next.securebits &= !SECBIT_KEEP_CAPS;
        next.sec = self.sec.exec_into(file.domain.as_ref());
        *self = next;
    }

    pub fn may_signal(&self, target: &Cred) -> bool {
        self.euid == target.suid
            || self.euid == target.uid
            || self.uid == target.suid
            || self.uid == target.uid
            || self.capable(CAP_KILL)
    }

    pub fn may_prlimit(&self, target: &Cred) -> bool {
        ([target.uid, target.euid, target.suid].iter().all(|id| *id == self.uid)
            && [target.gid, target.egid, target.sgid].iter().all(|id| *id == self.gid))
            || self.capable(CAP_SYS_RESOURCE)
    }

    pub fn access_view(&self) -> Cred {
        let mut next = self.clone();
        next.fsuid = self.uid;
        next.fsgid = self.gid;
        if self.securebits & SECBIT_NO_SETUID_FIXUP == 0 {
            next.cap_eff = if self.uid == 0 { self.cap_prm } else { 0 };
        }
        next
    }

    pub fn dac_allows(&self, file_uid: u32, file_gid: u32, mode: u32, want: u32) -> bool {
        let bits = if self.fsuid == file_uid {
            (mode >> 6) & 7
        } else if self.fsgid == file_gid || self.groups.binary_search(&file_gid).is_ok() {
            (mode >> 3) & 7
        } else {
            mode & 7
        };
        if bits & want == want {
            return true;
        }
        if mode & 0o170000 == 0o040000 {
            self.capable(CAP_DAC_OVERRIDE) || (want & 2 == 0 && self.capable(CAP_DAC_READ_SEARCH))
        } else {
            ((want & 1 == 0 || mode & 0o111 != 0) && self.capable(CAP_DAC_OVERRIDE))
                || (want == 4 && self.capable(CAP_DAC_READ_SEARCH))
        }
    }
}

impl SecCtx {
    /// `selinux_bprm_creds_for_exec`: the old context becomes prev, the create contexts
    /// reset, and the new one is attr/exec if set, else the file's transition, else the
    /// same. No no_new_privs or nosuid bounds: everything is allowed here.
    pub fn exec_into(&self, domain: Option<&Arc<str>>) -> SecCtx {
        let current = match (&self.exec, domain) {
            (Some(exec), _) => exec.clone(),
            (None, Some(domain)) => domain.clone(),
            (None, None) => self.current.clone(),
        };
        SecCtx {
            current,
            prev: self.current.clone(),
            exec: None,
            fscreate: None,
            keycreate: None,
            sockcreate: None,
        }
    }

    /// One of the six by `SEC_ATTR_*` number.
    pub fn get(&self, which: i64) -> Option<&Arc<str>> {
        match which {
            0 => Some(&self.current),
            1 => Some(&self.prev),
            2 => self.exec.as_ref(),
            3 => self.fscreate.as_ref(),
            4 => self.keycreate.as_ref(),
            5 => self.sockcreate.as_ref(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> Cred {
        let mut cred = Cred::init();
        cred.setresgid(1000, 1000, 1000).unwrap();
        cred.setresuid(1000, 1000, 1000).unwrap();
        cred
    }

    fn ids(cred: &Cred) -> [u32; 8] {
        [cred.uid, cred.euid, cred.suid, cred.fsuid, cred.gid, cred.egid, cred.sgid, cred.fsgid]
    }

    #[test]
    fn initial_credentials_and_capability_bounds() {
        let cred = Cred::init();
        assert_eq!(ids(&cred), [0; 8]);
        assert_eq!((cred.cap_prm, cred.cap_eff, cred.cap_bnd), (CAP_FULL, CAP_FULL, CAP_FULL));
        assert_eq!((cred.cap_inh, cred.cap_amb, cred.securebits), (0, 0, 0));
        assert_eq!((cred.no_new_privs, cred.seccomp_mode, cred.seccomp_filters), (false, 0, 0));
        assert!(cred.groups.is_empty());
        for (cap, allowed) in [(0, true), (40, true), (41, false), (64, false), (u32::MAX, false)] {
            assert_eq!(cred.capable(cap), allowed, "cap {cap}");
        }
        assert!(!user().capable(CAP_SETUID));
    }

    #[test]
    fn dropping_root_is_irreversible_without_a_saved_root() {
        let mut cred = Cred::init();
        cred.cap_inh = 1;
        cred.cap_amb = 1;
        cred.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!((cred.cap_prm, cred.cap_eff, cred.cap_amb), (0, 0, 0));
        let old = cred.clone();
        assert_eq!(cred.setuid(0), Err(EPERM));
        assert_eq!(cred, old);

        let mut cred = Cred::init();
        cred.setresuid(1000, 1000, 0).unwrap();
        assert_eq!((cred.cap_prm, cred.cap_eff), (CAP_FULL, 0));
        cred.setresuid(0, 0, 0).unwrap();
        assert_eq!((cred.cap_prm, cred.cap_eff), (CAP_FULL, CAP_FULL));
        assert_eq!(cred.cap_eff, cred.cap_prm);
    }

    #[test]
    fn uid_fixup_securebits() {
        for (bits, prm, eff, amb) in [
            (0, 0, 0, 0),
            (SECBIT_KEEP_CAPS, CAP_FULL, 0, 0),
            (SECBIT_NO_SETUID_FIXUP, CAP_FULL, CAP_FULL, 1),
            (SECBIT_KEEP_CAPS | SECBIT_NO_SETUID_FIXUP, CAP_FULL, CAP_FULL, 1),
        ] {
            let mut cred = Cred::init();
            cred.set_securebits(u64::from(bits & !SECBIT_KEEP_CAPS)).unwrap();
            cred.set_keepcaps(u64::from(bits & SECBIT_KEEP_CAPS != 0)).unwrap();
            cred.cap_inh = 1;
            cred.cap_amb = 1;
            cred.setresuid(1000, 1000, 1000).unwrap();
            assert_eq!((cred.cap_prm, cred.cap_eff, cred.cap_amb), (prm, eff, amb), "bits {bits}");
        }
        // Losing the last real/saved root clears ambient even with a non-root euid.
        let mut cred = Cred::init();
        cred.set_keepcaps(1).unwrap();
        cred.setresuid(1000, 1000, 0).unwrap();
        cred.cap_inh = 1;
        cred.cap_amb = 1;
        cred.setresuid(KEEP, KEEP, 1000).unwrap();
        assert_eq!((cred.cap_prm, cred.cap_eff, cred.cap_amb), (CAP_FULL, 0, 0));
    }

    #[test]
    fn setuid_and_setgid_permissions() {
        for gid in [false, true] {
            let set: fn(&mut Cred, u32) -> Result<(), i32> =
                if gid { Cred::setgid } else { Cred::setuid };
            let mut root = Cred::init();
            assert_eq!(set(&mut root, 42), Ok(()));
            let offset = if gid { 4 } else { 0 };
            assert_eq!(&ids(&root)[offset..offset + 4], &[42; 4]);
            for (value, result) in [
                (10, Ok(())),
                (30, Ok(())),
                (20, Err(EPERM)),
                (99, Err(EPERM)),
                (KEEP, Err(EINVAL)),
            ] {
                let mut cred = user();
                if gid {
                    cred.gid = 10;
                    cred.egid = 20;
                    cred.sgid = 30;
                } else {
                    cred.uid = 10;
                    cred.euid = 20;
                    cred.suid = 30;
                }
                let old = cred.clone();
                assert_eq!(set(&mut cred, value), result, "gid {gid}, value {value}");
                let mut expected = old.clone();
                if result.is_ok() {
                    if gid {
                        expected.egid = value;
                        expected.fsgid = value;
                    } else {
                        expected.euid = value;
                        expected.fsuid = value;
                    }
                }
                assert_eq!(cred, expected);
            }
        }
    }

    #[test]
    fn setreid_uses_old_ids_and_updates_saved_id() {
        for gid in [false, true] {
            let set: fn(&mut Cred, u32, u32) -> Result<(), i32> =
                if gid { Cred::setregid } else { Cred::setreuid };
            for (r, e, result, new) in [
                (KEEP, KEEP, Ok(()), [10, 20, 30, 20]),
                (KEEP, 10, Ok(()), [10, 10, 30, 10]),
                (KEEP, 20, Ok(()), [10, 20, 20, 20]),
                (KEEP, 30, Ok(()), [10, 30, 30, 30]),
                (10, KEEP, Ok(()), [10, 20, 20, 20]),
                (20, 10, Ok(()), [20, 10, 10, 10]),
                (30, KEEP, Err(EPERM), [10, 20, 30, 40]),
                (20, 99, Err(EPERM), [10, 20, 30, 40]),
                (99, 10, Err(EPERM), [10, 20, 30, 40]),
            ] {
                let mut cred = user();
                if gid {
                    cred.gid = 10;
                    cred.egid = 20;
                    cred.sgid = 30;
                    cred.fsgid = 40;
                } else {
                    cred.uid = 10;
                    cred.euid = 20;
                    cred.suid = 30;
                    cred.fsuid = 40;
                }
                let mut expected = cred.clone();
                if gid {
                    [expected.gid, expected.egid, expected.sgid, expected.fsgid] = new;
                } else {
                    [expected.uid, expected.euid, expected.suid, expected.fsuid] = new;
                }
                assert_eq!(set(&mut cred, r, e), result, "gid {gid}, {r}, {e}");
                assert_eq!(cred, expected);
            }
            let mut root = Cred::init();
            assert_eq!(set(&mut root, 77, 88), Ok(()));
            let offset = if gid { 4 } else { 0 };
            assert_eq!(&ids(&root)[offset..offset + 4], &[77, 88, 88, 88]);
        }
    }

    #[test]
    fn setresid_permissions_and_atomicity() {
        for gid in [false, true] {
            let set: fn(&mut Cred, u32, u32, u32) -> Result<(), i32> =
                if gid { Cred::setresgid } else { Cred::setresuid };
            for (r, e, s, result) in [
                (30, 10, 20, Ok(())),
                (KEEP, KEEP, KEEP, Ok(())),
                (99, 10, 20, Err(EPERM)),
                (10, 99, 20, Err(EPERM)),
                (10, 20, 99, Err(EPERM)),
            ] {
                let mut cred = user();
                if gid {
                    cred.gid = 10;
                    cred.egid = 20;
                    cred.sgid = 30;
                    cred.fsgid = 40;
                } else {
                    cred.uid = 10;
                    cred.euid = 20;
                    cred.suid = 30;
                    cred.fsuid = 40;
                }
                let mut expected = cred.clone();
                if result.is_ok() {
                    let new = [
                        if r == KEEP { 10 } else { r },
                        if e == KEEP { 20 } else { e },
                        if s == KEEP { 30 } else { s },
                        if e == KEEP { 20 } else { e },
                    ];
                    if gid {
                        [expected.gid, expected.egid, expected.sgid, expected.fsgid] = new;
                    } else {
                        [expected.uid, expected.euid, expected.suid, expected.fsuid] = new;
                    }
                }
                assert_eq!(set(&mut cred, r, e, s), result);
                assert_eq!(cred, expected);
            }
            let mut root = Cred::init();
            assert_eq!(set(&mut root, 10, 20, 30), Ok(()));
            let offset = if gid { 4 } else { 0 };
            assert_eq!(&ids(&root)[offset..offset + 4], &[10, 20, 30, 20]);
            if gid {
                assert_eq!((root.cap_prm, root.cap_eff, root.cap_amb), (CAP_FULL, CAP_FULL, 0));
            }
        }
    }

    #[test]
    fn filesystem_ids_return_old_value_and_check_permissions() {
        for gid in [false, true] {
            let set: fn(&mut Cred, u32) -> u32 = if gid { Cred::setfsgid } else { Cred::setfsuid };
            for (value, accepted) in
                [(10, true), (20, true), (30, true), (40, true), (99, false), (KEEP, false)]
            {
                let mut cred = user();
                if gid {
                    cred.gid = 10;
                    cred.egid = 20;
                    cred.sgid = 30;
                    cred.fsgid = 40;
                } else {
                    cred.uid = 10;
                    cred.euid = 20;
                    cred.suid = 30;
                    cred.fsuid = 40;
                }
                let mut expected = cred.clone();
                if accepted {
                    if gid {
                        expected.fsgid = value;
                    } else {
                        expected.fsuid = value;
                    }
                }
                assert_eq!(set(&mut cred, value), 40);
                assert_eq!(cred, expected);
            }
            let mut root = Cred::init();
            assert_eq!(set(&mut root, 99), 0);
            assert_eq!(if gid { root.fsgid } else { root.fsuid }, 99);
        }
        for bits in [0, SECBIT_NO_SETUID_FIXUP] {
            let mut cred = Cred::init();
            cred.securebits = bits;
            assert_eq!(cred.setfsuid(1000), 0);
            let eff = if bits == 0 { CAP_FULL & !CAP_FS_SET } else { CAP_FULL };
            assert_eq!(cred.cap_eff, eff);
            assert_eq!(cred.cap_prm, CAP_FULL);
            assert_eq!(cred.setfsuid(1000), 1000);
            assert_eq!(cred.cap_eff, eff);
            // Restoring fsuid only restores filesystem bits still permitted.
            cred.cap_prm &= !(1 << CAP_CHOWN);
            assert_eq!(cred.setfsuid(0), 1000);
            let restored = if bits == 0 { CAP_FULL & !(1 << CAP_CHOWN) } else { CAP_FULL };
            assert_eq!(cred.cap_eff, restored);
        }
    }

    #[test]
    fn supplementary_groups_are_sorted_without_deduplication() {
        let mut cred = Cred::init();
        cred.setgroups(&[9, 2, 9, 1]).unwrap();
        assert_eq!(cred.groups, [1, 2, 9, 9]);
        let old = cred.clone();
        assert_eq!(cred.setgroups(&vec![1; 65537]), Err(EINVAL));
        assert_eq!(cred, old);
        cred.setgroups(&vec![7; 65536]).unwrap();
        assert_eq!(cred.groups, vec![7; 65536]);
        cred.setgroups(&[]).unwrap();
        assert!(cred.groups.is_empty());
        cred.cap_eff = 0;
        let old = cred.clone();
        for groups in [&[1][..], &[][..], &vec![1; 65537][..]] {
            assert_eq!(cred.setgroups(groups), Err(EPERM));
            assert_eq!(cred, old);
        }
    }

    #[test]
    fn capset_checks_all_four_constraints_atomically() {
        for (setpcap, old_prm, old_inh, bnd, eff, prm, inh, result) in [
            (false, 1, 0, CAP_FULL, 1, 1, 2, Err(EPERM)),
            (true, 1, 0, CAP_FULL, 1, 1, 2, Ok(())),
            (true, 1, 0, 0, 1, 1, 2, Err(EPERM)),
            (false, 1, 2, 0, 1, 1, 2, Ok(())),
            (false, 1, 0, CAP_FULL, 0, 3, 0, Err(EPERM)),
            (false, 1, 0, CAP_FULL, 1, 0, 0, Err(EPERM)),
            (false, 1, 0, CAP_FULL, 1 << 63, 1 << 63, 1 << 63, Ok(())),
        ] {
            let mut cred = user();
            let extra = if setpcap { 1 << CAP_SETPCAP } else { 0 };
            cred.cap_prm = old_prm | extra;
            cred.cap_eff = cred.cap_prm;
            cred.cap_inh = old_inh;
            cred.cap_bnd = bnd;
            let mut expected = cred.clone();
            if result.is_ok() {
                expected.cap_eff = eff & CAP_FULL;
                expected.cap_prm = prm & CAP_FULL;
                expected.cap_inh = inh & CAP_FULL;
            }
            assert_eq!(cred.capset(eff, prm, inh), result);
            assert_eq!(cred, expected);
        }
        let mut cred = Cred::init();
        for cap in 0..=u64::from(CAP_LAST_CAP) {
            cred.capbset_drop(cap).unwrap();
        }
        assert_eq!(cred.cap_bnd, 0);
        assert!(cred.capable(CAP_SETPCAP));
        let old = cred.clone();
        assert_eq!(cred.capset(cred.cap_eff, cred.cap_prm, 1), Err(EPERM));
        assert_eq!(cred, old);
        for (prm, inh, amb) in [(3, 1, 1), (1, 3, 1), (0, 3, 0), (3, 0, 0)] {
            let mut cred = Cred::init();
            cred.cap_inh = 3;
            cred.cap_amb = 3;
            cred.capset(0, prm, inh).unwrap();
            assert_eq!(cred.cap_amb, amb);
        }
    }

    #[test]
    fn bounding_set_validation_order_and_limits() {
        for cap in [0, 40, 41, 64, u64::MAX] {
            let mut cred = Cred::init();
            let valid = cap <= 40;
            assert_eq!(cred.capbset_read(cap), if valid { Ok(true) } else { Err(EINVAL) });
            let old = cred.clone();
            assert_eq!(cred.capbset_drop(cap), if valid { Ok(()) } else { Err(EINVAL) });
            if valid {
                assert_eq!(cred.capbset_read(cap), Ok(false));
                assert_eq!(cred.cap_prm, CAP_FULL);
                assert_eq!(cred.cap_eff, CAP_FULL);
                assert_eq!(cred.capbset_drop(cap), Ok(()));
            } else {
                assert_eq!(cred, old);
            }
            cred.cap_eff = 0;
            let old = cred.clone();
            assert_eq!(cred.capbset_drop(cap), Err(EPERM));
            assert_eq!(cred, old);
        }
    }

    #[test]
    fn securebits_locks_and_keepcaps_validation() {
        for bit in
            [SECBIT_NOROOT, SECBIT_NO_SETUID_FIXUP, SECBIT_KEEP_CAPS, SECBIT_NO_CAP_AMBIENT_RAISE]
        {
            let lock = bit << 1;
            for on in [0, bit] {
                let mut cred = Cred::init();
                cred.set_securebits(u64::from(on | lock)).unwrap();
                let old = cred.clone();
                assert_eq!(cred.set_securebits(u64::from(on | lock)), Ok(()));
                assert_eq!(cred.set_securebits(u64::from((on ^ bit) | lock)), Err(EPERM));
                assert_eq!(cred, old);
                assert_eq!(cred.set_securebits(u64::from(on)), Err(EPERM));
                assert_eq!(cred, old);
            }
        }
        for bits in [0x100, 1 << 32, u64::MAX] {
            let mut cred = Cred::init();
            let old = cred.clone();
            assert_eq!(cred.set_securebits(bits), Err(EPERM));
            assert_eq!(cred, old);
        }
        let mut cred = user();
        let old = cred.clone();
        assert_eq!(cred.set_securebits(0), Err(EPERM));
        assert_eq!(cred, old);
        // PR_SET_KEEPCAPS needs no capability, but still obeys its lock.
        assert_eq!(cred.set_keepcaps(1), Ok(()));
        assert!(cred.keepcaps());
        assert_eq!(cred.set_keepcaps(0), Ok(()));
        assert!(!cred.keepcaps());
        for on in [0, SECBIT_KEEP_CAPS] {
            cred.securebits = on | SECBIT_KEEP_CAPS_LOCKED;
            for (value, error) in [(0, EPERM), (1, EPERM), (2, EINVAL), (u64::MAX, EINVAL)] {
                let old = cred.clone();
                assert_eq!(cred.set_keepcaps(value), Err(error));
                assert_eq!(cred, old);
            }
        }
        cred.securebits = SECBIT_NOROOT;
        let old = cred.clone();
        assert_eq!(cred.set_keepcaps(2), Err(EINVAL));
        assert_eq!(cred, old);
    }

    #[test]
    fn ambient_operations_and_argument_validation() {
        for (op, cap, a4, a5, result, amb) in [
            (1, 0, 0, 0, Ok(1), 1),
            (1, 1, 0, 0, Ok(0), 1),
            (2, 1, 0, 0, Ok(0), 3),
            (2, 0, 0, 0, Ok(0), 1),
            (3, 0, 0, 0, Ok(0), 0),
            (3, 1, 0, 0, Ok(0), 1),
            (4, 0, 0, 0, Ok(0), 0),
            (4, 1, 0, 0, Err(EINVAL), 1),
            (4, 0, 1, 0, Err(EINVAL), 1),
            (4, 0, 0, 1, Err(EINVAL), 1),
            (0, 0, 0, 0, Err(EINVAL), 1),
            (5, 0, 0, 0, Err(EINVAL), 1),
            (1, 41, 0, 0, Err(EINVAL), 1),
            (2, u64::MAX, 0, 0, Err(EINVAL), 1),
            (3, 64, 0, 0, Err(EINVAL), 1),
            (1, 0, 1, 0, Err(EINVAL), 1),
            (2, 0, 0, 1, Err(EINVAL), 1),
            (2, 2, 0, 0, Err(EPERM), 1),
        ] {
            let mut cred = user();
            cred.cap_prm = 3;
            cred.cap_inh = 3;
            cred.cap_amb = 1;
            let mut expected = cred.clone();
            expected.cap_amb = amb;
            assert_eq!(cred.ambient(op, cap, a4, a5), result, "{op}, {cap}, {a4}, {a5}");
            assert_eq!(cred, expected);
        }
        for (prm, inh, bits) in [(0, 1, 0), (1, 0, 0), (1, 1, SECBIT_NO_CAP_AMBIENT_RAISE)] {
            let mut cred = user();
            cred.cap_prm = prm;
            cred.cap_inh = inh;
            cred.securebits = bits;
            let old = cred.clone();
            assert_eq!(cred.ambient(2, 0, 0, 0), Err(EPERM));
            assert_eq!(cred, old);
        }
        let mut cred = user();
        cred.cap_prm = 1 << 40;
        cred.cap_inh = 1 << 40;
        assert_eq!(cred.ambient(2, 40, 0, 0), Ok(0));
        cred.securebits = SECBIT_NO_CAP_AMBIENT_RAISE;
        assert_eq!(cred.ambient(1, 40, 0, 0), Ok(1));
        assert_eq!(cred.ambient(3, 40, 0, 0), Ok(0));
        assert_eq!(cred.ambient(4, 0, 0, 0), Ok(0));
    }

    #[test]
    fn exec_capabilities_and_identity_transitions() {
        let plain = ExecFile::default();
        let mut ambient = user();
        ambient.cap_prm = 3;
        ambient.cap_inh = 3;
        ambient.cap_amb = 1;
        let mut caps = ambient.clone();
        caps.cap_bnd = 2;
        let fcap = FileCaps { prm: 6, inh: 5, effective: true };
        let mut nnp = ambient.clone();
        nnp.no_new_privs = true;
        let mut nnp_setid = nnp.clone();
        nnp_setid.euid = 2000;
        nnp_setid.egid = 2000;
        let mut noroot = Cred::init();
        noroot.securebits = SECBIT_NOROOT;
        let mut real_root = Cred::init();
        real_root.euid = 1000;
        real_root.cap_eff = 0;
        real_root.cap_bnd = 2;
        real_root.cap_inh = 1;
        for (name, mut cred, file, euid, egid, prm, eff, amb) in [
            ("root", Cred::init(), plain.clone(), 0, 0, CAP_FULL, CAP_FULL, 0),
            ("user", user(), plain.clone(), 1000, 1000, 0, 0, 0),
            ("ambient", ambient.clone(), plain.clone(), 1000, 1000, 1, 1, 1),
            (
                "setuid",
                ambient.clone(),
                ExecFile { setuid: Some(0), ..plain.clone() },
                0,
                1000,
                CAP_FULL,
                CAP_FULL,
                0,
            ),
            ("setgid", ambient.clone(), ExecFile { setgid: Some(42), ..plain.clone() }, 1000, 42, 0, 0, 0),
            (
                "same id",
                ambient.clone(),
                ExecFile { setuid: Some(1000), ..plain.clone() },
                1000,
                1000,
                1,
                1,
                1,
            ),
            ("fcap", caps.clone(), ExecFile { fcaps: Some(fcap), ..plain.clone() }, 1000, 1000, 3, 3, 0),
            (
                "fcap ineffective",
                caps,
                ExecFile { fcaps: Some(FileCaps { effective: false, ..fcap }), ..plain.clone() },
                1000,
                1000,
                3,
                0,
                0,
            ),
            (
                "empty fcaps",
                ambient.clone(),
                ExecFile { fcaps: Some(FileCaps::default()), ..plain.clone() },
                1000,
                1000,
                0,
                0,
                0,
            ),
            (
                "fcap setuid root",
                ambient.clone(),
                ExecFile { setuid: Some(0), fcaps: Some(fcap), ..plain.clone() },
                0,
                1000,
                7,
                7,
                0,
            ),
            (
                "nnp setid ignored",
                nnp.clone(),
                ExecFile { setuid: Some(0), setgid: Some(0), ..plain.clone() },
                1000,
                1000,
                1,
                1,
                1,
            ),
            (
                "nnp caps bounded",
                nnp.clone(),
                ExecFile { fcaps: Some(fcap), ..plain.clone() },
                1000,
                1000,
                3,
                3,
                0,
            ),
            ("nnp existing setid", nnp_setid, plain.clone(), 1000, 1000, 0, 0, 0),
            ("noroot", noroot.clone(), plain.clone(), 0, 0, 0, 0, 0),
            ("noroot fcaps", noroot, ExecFile { fcaps: Some(fcap), ..plain.clone() }, 0, 0, 6, 6, 0),
            ("real root", real_root, plain.clone(), 1000, 0, 3, 0, 0),
        ] {
            cred.securebits |= SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED;
            cred.seccomp_mode = 2;
            cred.seccomp_filters = 3;
            cred.groups = vec![4, 9];
            let mut expected = cred.clone();
            expected.euid = euid;
            expected.suid = euid;
            expected.fsuid = euid;
            expected.egid = egid;
            expected.sgid = egid;
            expected.fsgid = egid;
            expected.cap_prm = prm;
            expected.cap_eff = eff;
            expected.cap_amb = amb;
            expected.securebits &= !SECBIT_KEEP_CAPS;
            cred.exec(&file);
            assert_eq!(cred, expected, "{name}");
        }
    }

    #[test]
    fn effective_capabilities_authorize_uid_and_gid_changes_independently() {
        for (eff, uid_result, gid_result) in [
            (0, Err(EPERM), Err(EPERM)),
            (1 << CAP_SETUID, Ok(()), Err(EPERM)),
            (1 << CAP_SETGID, Err(EPERM), Ok(())),
            ((1 << CAP_SETUID) | (1 << CAP_SETGID), Ok(()), Ok(())),
        ] {
            let mut cred = user();
            cred.cap_prm = CAP_FULL;
            cred.cap_inh = CAP_FULL;
            cred.cap_amb = CAP_FULL;
            cred.cap_eff = eff;
            let mut uid_cred = cred.clone();
            let mut expected_uid = cred.clone();
            if uid_result.is_ok() {
                expected_uid.uid = 77;
                expected_uid.euid = 77;
                expected_uid.suid = 77;
                expected_uid.fsuid = 77;
            }
            assert_eq!(uid_cred.setuid(77), uid_result);
            assert_eq!(uid_cred, expected_uid);

            let mut expected_gid = cred.clone();
            if gid_result.is_ok() {
                expected_gid.gid = 88;
                expected_gid.egid = 88;
                expected_gid.sgid = 88;
                expected_gid.fsgid = 88;
            }
            assert_eq!(cred.setgid(88), gid_result);
            assert_eq!(cred, expected_gid);
        }
    }

    #[test]
    fn saved_root_allows_fsuid_restoration_without_setuid_capability() {
        let mut cred = user();
        cred.suid = 0;
        cred.fsuid = 0;
        cred.cap_prm = (1 << CAP_CHOWN) | (1 << CAP_KILL);
        cred.cap_eff = cred.cap_prm;
        assert!(!cred.capable(CAP_SETUID));
        let mut expected = cred.clone();
        expected.fsuid = 1000;
        expected.cap_eff = 1 << CAP_KILL;
        assert_eq!(cred.setfsuid(1000), 0);
        assert_eq!(cred, expected);

        let old = cred.clone();
        assert_eq!(cred.setfsuid(2000), 1000);
        assert_eq!(cred, old);

        expected.fsuid = 0;
        expected.cap_eff = expected.cap_prm;
        assert_eq!(cred.setfsuid(0), 1000);
        assert_eq!(cred, expected);
    }

    #[test]
    fn exec_no_new_privs_restores_ids_before_saving_them() {
        for (nnp, euid, egid, caps) in [(false, 0, 42, 3), (true, 1000, 1000, 1)] {
            let mut cred = user();
            cred.euid = 0;
            cred.egid = 42;
            cred.cap_prm = 1;
            cred.cap_inh = 1;
            cred.cap_amb = 1;
            cred.no_new_privs = nnp;
            cred.seccomp_mode = 2;
            cred.seccomp_filters = 4;
            cred.groups = vec![3, 9];
            let mut expected = cred.clone();
            expected.euid = euid;
            expected.suid = euid;
            expected.fsuid = euid;
            expected.egid = egid;
            expected.sgid = egid;
            expected.fsgid = egid;
            expected.cap_prm = caps;
            expected.cap_eff = caps;
            expected.cap_amb = 0;
            cred.exec(&ExecFile {
                fcaps: Some(FileCaps { prm: 3, inh: 0, effective: true }),
                ..ExecFile::default()
            });
            assert_eq!(cred, expected, "no_new_privs {nnp}");
        }
    }

    #[test]
    fn signal_permission_table() {
        let mut target = user();
        target.uid = 10;
        target.euid = 20;
        target.suid = 30;
        for (uid, euid, caps, allowed) in [
            (10, 99, 0, true),
            (30, 99, 0, true),
            (99, 10, 0, true),
            (99, 30, 0, true),
            (20, 20, 0, false),
            (99, 99, 0, false),
            (99, 99, 1 << CAP_KILL, true),
            (99, 99, 1 << CAP_SYS_RESOURCE, false),
        ] {
            let mut cred = user();
            cred.uid = uid;
            cred.euid = euid;
            cred.cap_eff = caps;
            assert_eq!(cred.may_signal(&target), allowed);
        }
    }

    #[test]
    fn prlimit_permission_table() {
        for (uids, gids, caps, allowed) in [
            ([1000; 3], [1000; 3], 0, true),
            ([2000, 1000, 1000], [1000; 3], 0, false),
            ([1000, 2000, 1000], [1000; 3], 0, false),
            ([1000, 1000, 2000], [1000; 3], 0, false),
            ([1000; 3], [2000, 1000, 1000], 0, false),
            ([1000; 3], [1000, 2000, 1000], 0, false),
            ([1000; 3], [1000, 1000, 2000], 0, false),
            ([2000; 3], [2000; 3], 1 << CAP_SYS_RESOURCE, true),
            ([2000; 3], [2000; 3], 1 << CAP_KILL, false),
        ] {
            let mut cred = user();
            cred.cap_eff = caps;
            let mut target = user();
            [target.uid, target.euid, target.suid] = uids;
            [target.gid, target.egid, target.sgid] = gids;
            assert_eq!(cred.may_prlimit(&target), allowed);
        }
    }

    #[test]
    fn access_view_permission_table() {
        for (uid, bits, eff) in [
            (0, 0, 3),
            (1000, 0, 0),
            (0, SECBIT_NO_SETUID_FIXUP, 1),
            (1000, SECBIT_NO_SETUID_FIXUP, 1),
        ] {
            let mut cred = user();
            cred.uid = uid;
            cred.fsuid = 42;
            cred.fsgid = 43;
            cred.cap_prm = 3;
            cred.cap_eff = 1;
            cred.securebits = bits;
            let old = cred.clone();
            let mut expected = old.clone();
            expected.fsuid = uid;
            expected.fsgid = cred.gid;
            expected.cap_eff = eff;
            assert_eq!(cred.access_view(), expected);
            assert_eq!(cred, old);
        }
    }

    #[test]
    fn dac_permission_table() {
        let override_cap = 1 << CAP_DAC_OVERRIDE;
        let search_cap = 1 << CAP_DAC_READ_SEARCH;
        for (file_uid, file_gid, mode, want, caps, allowed) in [
            (1000, 99, 0o100400, 4, 0, true),
            (1000, 1000, 0o100070, 4, 0, false),
            (99, 1000, 0o100040, 4, 0, true),
            (99, 7, 0o100020, 2, 0, true),
            (99, 1000, 0o100007, 4, 0, false),
            (99, 99, 0o100005, 5, 0, true),
            (99, 99, 0o100004, 6, 0, false),
            (99, 99, 0o100000, 0, 0, true),
            (99, 99, 0o040000, 7, override_cap, true),
            (99, 99, 0o100000, 1, override_cap, false),
            (99, 99, 0o100000, 6, override_cap, true),
            (99, 99, 0o100010, 7, override_cap, true),
            (99, 99, 0o040000, 5, search_cap, true),
            (99, 99, 0o040000, 2, search_cap, false),
            (99, 99, 0o100000, 4, search_cap, true),
            (99, 99, 0o100000, 1, search_cap, false),
            (99, 99, 0o100001, 5, search_cap, false),
            (99, 99, 0o100000, 2, search_cap, false),
            (99, 99, 0o040000, 1, 0, false),
            (99, 99, 0o100000, 4, 1 << CAP_FOWNER, false),
        ] {
            let mut cred = user();
            cred.groups = vec![3, 7, 9];
            cred.cap_eff = caps;
            assert_eq!(
                cred.dac_allows(file_uid, file_gid, mode, want),
                allowed,
                "uid {file_uid}, gid {file_gid}, mode {mode:o}, want {want}, caps {caps}"
            );
        }
        let mut root = Cred::init();
        root.fsuid = 1000;
        root.fsgid = 1000;
        root.cap_eff = 0;
        assert!(!root.dac_allows(0, 0, 0o100400, 4));
    }

    #[test]
    fn exec_moves_selinux_contexts_like_bprm_creds_for_exec() {
        let mut cred = Cred::init();
        assert_eq!((&*cred.sec.current, &*cred.sec.prev), (SEC_KERNEL, SEC_KERNEL));
        cred.sec.fscreate = Some("u:object_r:x:s0".into());
        cred.sec.keycreate = Some("u:object_r:k:s0".into());
        cred.sec.sockcreate = Some("u:r:s:s0".into());
        let init: Arc<str> = "u:r:init:s0".into();
        cred.exec(&ExecFile { domain: Some(init.clone()), ..ExecFile::default() });
        assert_eq!(cred.sec.current, init);
        assert_eq!(&*cred.sec.prev, SEC_KERNEL);
        assert_eq!((&cred.sec.fscreate, &cred.sec.keycreate, &cred.sec.sockcreate), (&None, &None, &None));
        // attr/exec wins over the file's transition and is used once.
        cred.sec.exec = Some("u:r:vold:s0".into());
        cred.exec(&ExecFile { domain: Some("u:r:other:s0".into()), ..ExecFile::default() });
        assert_eq!((&*cred.sec.current, &*cred.sec.prev, &cred.sec.exec), ("u:r:vold:s0", "u:r:init:s0", &None));
        // No transition keeps the domain.
        cred.exec(&ExecFile::default());
        assert_eq!((&*cred.sec.current, &*cred.sec.prev), ("u:r:vold:s0", "u:r:vold:s0"));
        assert_eq!(cred.sec.get(0).map(|s| &**s), Some("u:r:vold:s0"));
        assert_eq!(cred.sec.get(2), None);
        assert_eq!(cred.sec.get(9), None);
    }
}
