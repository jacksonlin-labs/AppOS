//! devpts (M3-09). A guest's pty is the host's own: the App may open the host's
//! /dev/ptmx and the slaves it makes on both devices (untrusted_app, enforcing), so the
//! shim opens those and a devpts mount passes through to the host's /dev/pts. What the
//! App may not do is list /dev/pts, and the host's list would be every pty of the
//! device anyway. So the root of a devpts mount lists what this instance made: the
//! numbers the shim reports as a guest opens /dev/ptmx, for as long as the host still
//! has them (a pty goes from devpts when its master closes).

use std::collections::BTreeSet;

/// The ptys guests of this instance made, by host number.
#[derive(Default)]
pub struct Ptys {
    known: BTreeSet<u32>,
}

impl Ptys {
    pub fn note(&mut self, n: u32) {
        self.known.insert(n);
    }

    /// The ones the host still has, in number order. The rest are forgotten: a number
    /// the host gives out again is someone else's until a guest reports it.
    pub fn live(&mut self, host_has: impl Fn(u32) -> bool) -> Vec<u32> {
        self.known.retain(|&n| host_has(n));
        self.known.iter().copied().collect()
    }
}

/// Whether the host's devpts has pty n.
pub fn host_has(n: u32) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(format!("/dev/pts/{n}")).is_ok_and(|m| m.file_type().is_char_device())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_what_was_noted_and_is_still_there() {
        let mut p = Ptys::default();
        p.note(7);
        p.note(2);
        p.note(7);
        assert_eq!(p.live(|_| true), vec![2, 7]);
        assert_eq!(p.live(|n| n != 2), vec![7]);
        // Gone once is gone: the number may be another's now.
        assert_eq!(p.live(|_| true), vec![7]);
        p.note(2);
        assert_eq!(p.live(|_| true), vec![2, 7]);
    }

    #[test]
    fn nothing_noted_lists_nothing() {
        assert!(Ptys::default().live(|_| true).is_empty());
    }
}
