//! Deterministic media debounce queue (docs/12 §8.3), without clocks or I/O.
//! Callers supply millisecond timestamps and handle path validation and scanning.

use std::collections::BTreeMap;

pub const QUIET_MS: u64 = 1000;
pub const MAX_AGE_MS: u64 = 30_000;
pub const CAP: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    Added,
    Merged,
    Overflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    pub path: String,
    pub first_ms: u64,
    pub forced: bool,
}

struct Entry {
    first_ms: u64,
    last_ms: u64,
}

pub struct Debounce {
    quiet_ms: u64,
    max_age_ms: u64,
    cap: usize,
    overflow: bool,
    entries: BTreeMap<String, Entry>,
}

impl Default for Debounce {
    fn default() -> Self {
        Self::new(QUIET_MS, MAX_AGE_MS, CAP)
    }
}

impl Debounce {
    pub fn new(quiet_ms: u64, max_age_ms: u64, cap: usize) -> Self {
        Self {
            quiet_ms,
            max_age_ms,
            cap,
            overflow: false,
            entries: BTreeMap::new(),
        }
    }

    pub fn touch(&mut self, path: &str, now_ms: u64) -> Touch {
        if let Some(entry) = self.entries.get_mut(path) {
            entry.last_ms = now_ms;
            return Touch::Merged;
        }
        self.requeue(path, now_ms, now_ms)
    }

    pub fn requeue(&mut self, path: &str, first_ms: u64, now_ms: u64) -> Touch {
        if let Some(entry) = self.entries.get_mut(path) {
            entry.first_ms = entry.first_ms.min(first_ms);
            entry.last_ms = now_ms;
            return Touch::Merged;
        }
        if self.overflow || self.entries.len() == self.cap {
            self.overflow = true;
            return Touch::Overflow;
        }
        self.entries.insert(
            path.into(),
            Entry {
                first_ms,
                last_ms: now_ms,
            },
        );
        Touch::Added
    }

    pub fn due(&mut self, now_ms: u64) -> Vec<Due> {
        let mut out = Vec::new();
        self.entries.retain(|path, entry| {
            let quiet = settled(entry.last_ms, now_ms, self.quiet_ms);
            let aged = settled(entry.first_ms, now_ms, self.max_age_ms);
            if quiet || aged {
                out.push(Due {
                    path: path.clone(),
                    first_ms: entry.first_ms,
                    // A settled entry needs no forced scan even when it is old.
                    forced: !quiet,
                });
                false
            } else {
                true
            }
        });
        out
    }

    pub fn take_overflow(&mut self) -> bool {
        if !self.overflow {
            return false;
        }
        self.overflow = false;
        self.entries.clear();
        true
    }

    pub fn next_deadline(&self) -> Option<u64> {
        if self.overflow {
            return Some(0);
        }
        self.entries
            .values()
            .map(|entry| {
                entry
                    .last_ms
                    .saturating_add(self.quiet_ms)
                    .min(entry.first_ms.saturating_add(self.max_age_ms))
            })
            .min()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A future mtime is never settled, including with a zero quiet window.
pub fn settled(mtime_ms: u64, now_ms: u64, quiet_ms: u64) -> bool {
    now_ms >= mtime_ms && now_ms.saturating_sub(mtime_ms) >= quiet_ms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_preserves_first_and_quiet_boundary() {
        let mut q = Debounce::default();
        assert_eq!(q.next_deadline(), None);
        assert!(!q.take_overflow());
        assert_eq!(q.touch("0/a", 10), Touch::Added);
        assert_eq!(q.touch("0/a", 20), Touch::Merged);
        assert_eq!(q.len(), 1);
        assert_eq!(q.next_deadline(), Some(1020));
        assert!(q.due(1019).is_empty());
        assert_eq!(
            q.due(1020),
            vec![Due {
                path: "0/a".into(),
                first_ms: 10,
                forced: false
            }]
        );
        assert!(q.is_empty());
        assert_eq!(q.next_deadline(), None);
    }

    #[test]
    fn continuous_touches_force_max_age() {
        let mut q = Debounce::default();
        q.touch("0/a", 0);
        for now in (500..MAX_AGE_MS).step_by(500) {
            assert_eq!(q.touch("0/a", now), Touch::Merged);
            assert!(q.due(now).is_empty());
        }
        assert_eq!(q.next_deadline(), Some(MAX_AGE_MS));
        assert!(q.due(MAX_AGE_MS - 1).is_empty());
        assert_eq!(
            q.due(MAX_AGE_MS),
            vec![Due {
                path: "0/a".into(),
                first_ms: 0,
                forced: true
            }]
        );
    }

    #[test]
    fn capacity_overflow_stays_latched_until_taken() {
        let mut q = Debounce::default();
        for n in 0..CAP {
            assert_eq!(q.touch(&format!("0/{n}"), 0), Touch::Added);
        }
        assert_eq!(q.len(), CAP);
        assert_eq!(q.next_deadline(), Some(QUIET_MS));
        assert_eq!(q.touch("0/extra", 0), Touch::Overflow);
        assert_eq!(q.touch("0/0", 1), Touch::Merged);
        assert_eq!(q.requeue("0/1", 0, 1), Touch::Merged);
        assert_eq!(q.requeue("0/new", 0, 1), Touch::Overflow);
        assert_eq!(q.len(), CAP);
        assert_eq!(q.next_deadline(), Some(0));
        assert_eq!(q.due(QUIET_MS + 1).len(), CAP);
        assert!(q.is_empty());
        assert_eq!(q.touch("0/new", QUIET_MS + 1), Touch::Overflow);
        assert_eq!(q.requeue("0/new", 0, QUIET_MS + 1), Touch::Overflow);
        assert!(q.take_overflow());
        assert_eq!(q.next_deadline(), None);
        assert!(!q.take_overflow());
        assert_eq!(q.touch("0/a", 0), Touch::Added);
        for n in 1..=CAP {
            q.touch(&format!("0/{n}"), 0);
        }
        assert!(q.take_overflow());
        assert!(q.is_empty());
        assert_eq!(q.next_deadline(), None);

        let mut zero = Debounce::new(1, 2, 0);
        assert_eq!(zero.requeue("0/a", 0, 0), Touch::Overflow);
        assert!(zero.is_empty());
        assert_eq!(zero.next_deadline(), Some(0));
        assert!(zero.take_overflow());
    }

    #[test]
    fn requeue_keeps_earliest_first_and_eventually_forces() {
        let mut q = Debounce::new(10, 30, 2);
        q.touch("0/a", 5);
        let due = q.due(15).pop().unwrap();
        assert_eq!(q.requeue(&due.path, due.first_ms, 15), Touch::Added);
        assert_eq!(q.requeue("0/a", 10, 20), Touch::Merged);
        assert_eq!(q.requeue("0/a", 0, 25), Touch::Merged);
        assert_eq!(q.next_deadline(), Some(30));
        assert!(q.due(29).is_empty());
        assert_eq!(
            q.due(30),
            vec![Due {
                path: "0/a".into(),
                first_ms: 0,
                forced: true
            }]
        );
        q.touch("0/b", 0);
        assert!(!q.due(30)[0].forced); // quiet wins when both thresholds are met.
    }

    #[test]
    fn rollback_and_saturating_deadlines() {
        let mut q = Debounce::new(10, 30, 2);
        q.touch("0/a", 100);
        assert!(q.due(90).is_empty());
        assert_eq!(q.touch("0/a", 95), Touch::Merged);
        assert!(q.due(94).is_empty());
        assert!(q.due(104).is_empty());
        assert_eq!(q.due(105)[0].first_ms, 100);
        q.requeue("0/a", u64::MAX - 2, u64::MAX - 1);
        assert_eq!(q.next_deadline(), Some(u64::MAX));
        assert!(q.due(u64::MAX).is_empty());
        let mut zero = Debounce::new(0, 0, 1);
        zero.touch("0/a", 10);
        assert!(zero.due(9).is_empty());
        assert_eq!(zero.due(10).len(), 1);
    }

    #[test]
    fn due_paths_are_sorted_and_undue_entries_remain() {
        let mut q = Debounce::new(10, 30, 4);
        q.touch("0/z", 1);
        q.touch("0/a", 2);
        q.touch("0/m", 3);
        q.touch("0/later", 10);
        let due = q.due(13);
        assert_eq!(
            due.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(),
            vec!["0/a", "0/m", "0/z"]
        );
        assert_eq!(q.len(), 1);
        assert!(!q.take_overflow());
        assert_eq!(q.len(), 1);
        assert_eq!(q.next_deadline(), Some(20));
    }

    #[test]
    fn settled_boundaries() {
        assert!(!settled(100, 109, 10));
        assert!(settled(100, 110, 10));
        assert!(!settled(100, 99, 10));
        assert!(!settled(100, 99, 0));
        assert!(settled(100, 100, 0));
        assert!(settled(0, u64::MAX, u64::MAX));
    }
}
