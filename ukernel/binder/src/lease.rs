//! Receive buffers held for a guest, keyed by their receive area offsets.
//! Only delivered buffers can be redeemed by address.

use std::collections::{hash_map::Entry, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Unmapped,
    Stray,
    Undelivered,
}

pub struct Leases<T> {
    base: Option<u64>,
    entries: HashMap<usize, (T, bool)>,
}

impl<T> Leases<T> {
    pub fn new() -> Leases<T> {
        Leases {
            base: None,
            entries: HashMap::new(),
        }
    }

    pub fn set_base(&mut self, base: u64) {
        self.base = Some(base);
    }

    pub fn base(&self) -> Option<u64> {
        self.base
    }

    pub fn grant(&mut self, off: usize, value: T) {
        match self.entries.entry(off) {
            Entry::Vacant(entry) => {
                entry.insert((value, false));
            }
            Entry::Occupied(_) => panic!("offset is live"),
        }
    }

    pub fn deliver(&mut self, off: usize) -> Option<&mut T> {
        let (value, delivered) = self.entries.get_mut(&off)?;
        *delivered = true;
        Some(value)
    }

    pub fn get(&self, off: usize) -> Option<&T> {
        self.entries.get(&off).map(|(value, _)| value)
    }

    pub fn get_mut(&mut self, off: usize) -> Option<&mut T> {
        self.entries.get_mut(&off).map(|(value, _)| value)
    }

    pub fn delivered(&self, off: usize) -> bool {
        self.entries
            .get(&off)
            .is_some_and(|(_, delivered)| *delivered)
    }

    pub fn redeem(&mut self, addr: u64) -> Result<(usize, T), Refused> {
        let base = self.base.ok_or(Refused::Unmapped)?;
        let off = addr.checked_sub(base).ok_or(Refused::Stray)?;
        let off = usize::try_from(off).map_err(|_| Refused::Stray)?;
        let (_, delivered) = self.entries.get(&off).ok_or(Refused::Stray)?;
        if !delivered {
            return Err(Refused::Undelivered);
        }
        let (value, _) = self.entries.remove(&off).expect("live lease");
        Ok((off, value))
    }

    pub fn revoke(&mut self, off: usize) -> Option<T> {
        self.entries.remove(&off).map(|(value, _)| value)
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.values().map(|(value, _)| value)
    }

    pub fn drain(&mut self) -> Vec<T> {
        self.entries.drain().map(|(_, (value, _))| value).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<T> Default for Leases<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_delivered_exact_addresses_can_be_redeemed() {
        let mut leases = Leases::new();
        leases.grant(8, 42);
        assert_eq!(leases.base(), None);
        assert_eq!(leases.redeem(0x1008), Err(Refused::Unmapped));
        leases.set_base(0x1000);
        assert_eq!(leases.base(), Some(0x1000));
        assert_eq!(leases.redeem(0xfff), Err(Refused::Stray));
        assert_eq!(leases.redeem(0x1009), Err(Refused::Stray));
        assert_eq!(leases.redeem(0x1000), Err(Refused::Stray));
        assert_eq!(leases.redeem(0x1008), Err(Refused::Undelivered));
        assert_eq!(leases.get(8), Some(&42));
        assert!(!leases.delivered(8));
        assert_eq!(leases.deliver(8), Some(&mut 42));
        assert!(leases.delivered(8));
        assert_eq!(leases.redeem(0x1008), Ok((8, 42)));
        assert_eq!(leases.redeem(0x1008), Err(Refused::Stray));
        assert!(!leases.delivered(8));
        leases.grant(8, 43);
        assert_eq!(leases.redeem(0x1008), Err(Refused::Undelivered));
        assert_eq!(leases.get(8), Some(&43));
    }

    #[test]
    fn values_can_be_mutated_and_revoked_in_any_state() {
        let mut leases = Leases::default();
        assert!(leases.is_empty());
        assert_eq!(leases.deliver(8), None);
        assert_eq!(leases.get_mut(8), None);
        assert_eq!(leases.revoke(8), None);
        leases.grant(8, 1);
        *leases.get_mut(8).unwrap() = 2;
        assert!(!leases.delivered(8));
        assert_eq!(leases.revoke(8), Some(2));
        leases.grant(8, 3);
        *leases.deliver(8).unwrap() = 4;
        assert_eq!(leases.deliver(8), Some(&mut 4));
        assert_eq!(leases.revoke(8), Some(4));
        assert!(leases.is_empty());
    }

    #[test]
    fn values_and_drain_include_both_states() {
        let mut leases = Leases::new();
        leases.set_base(0x1000);
        leases.grant(0, 1);
        leases.grant(16, 2);
        leases.deliver(16);
        assert_eq!(leases.len(), 2);
        let mut values: Vec<_> = leases.values().copied().collect();
        values.sort_unstable();
        assert_eq!(values, [1, 2]);
        let mut drained = leases.drain();
        drained.sort_unstable();
        assert_eq!(drained, [1, 2]);
        assert!(leases.is_empty());
        assert_eq!(leases.len(), 0);
        assert_eq!(leases.base(), Some(0x1000));
        assert_eq!(leases.redeem(0x1010), Err(Refused::Stray));
        assert!(leases.drain().is_empty());
    }

    #[test]
    fn duplicate_grant_panics_without_replacing_the_value() {
        let mut leases = Leases::new();
        leases.grant(8, 1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            leases.grant(8, 2);
        }));
        assert!(result.is_err());
        assert_eq!(leases.get(8), Some(&1));
    }
}
