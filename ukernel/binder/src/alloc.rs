//! Receive buffers: where a process's incoming transactions live.
//!
//! The state machine sees two things here and nothing else, so that M2-11 can change
//! what stands behind them. `BufferSpace` is the bytes: the memory the guest has
//! mapped, written by the service. `Allocator` is the layout: which ranges are in use,
//! and how much of the space asynchronous traffic may take.

use std::collections::BTreeMap;

const ALIGN: usize = 8;
/// What each oneway costs the budget beyond its bytes. Calibrated from the `spam` and
/// `spamt` transcripts: 8-byte oneways on a 64 KiB area run out at the 293rd and are
/// reported at the 235th, so each costs 112.
const ONEWAY_OVERHEAD: usize = 104;

pub const fn align8(n: u64) -> u64 {
    (n + 7) & !7
}

/// The receive area of one process.
pub trait BufferSpace: Send {
    fn write(&mut self, off: usize, data: &[u8]);
    fn clear(&mut self, off: usize, len: usize);
}

/// The space a test reads back from.
impl BufferSpace for Vec<u8> {
    fn write(&mut self, off: usize, data: &[u8]) {
        self[off..off + data.len()].copy_from_slice(data);
    }
    fn clear(&mut self, off: usize, len: usize) {
        self[off..off + len].fill(0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub off: usize,
    pub len: usize,
}

/// Best fit over free ranges. Half the area is open to oneway traffic, so a stream of
/// them cannot starve the sync calls that would drain it.
pub struct Allocator {
    size: usize,
    free: BTreeMap<usize, usize>,
    used: BTreeMap<usize, (usize, bool)>,
    free_async: usize,
}

impl Allocator {
    pub fn new(size: usize) -> Allocator {
        let mut free = BTreeMap::new();
        if size != 0 {
            free.insert(0, size);
        }
        Allocator { size, free, used: BTreeMap::new(), free_async: size / 2 }
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn free_async(&self) -> usize {
        self.free_async
    }

    pub fn alloc(&mut self, len: usize, oneway: bool) -> Option<Block> {
        // A zero-sized transaction still needs an address of its own.
        let len = (align8(len as u64) as usize).max(ALIGN);
        let cost = len + ONEWAY_OVERHEAD;
        if oneway && cost > self.free_async {
            return None;
        }
        let (&off, &have) = self
            .free
            .iter()
            .filter(|(_, &have)| have >= len)
            .min_by_key(|(&off, &have)| (have, off))?;
        self.free.remove(&off);
        if have > len {
            self.free.insert(off + len, have - len);
        }
        self.used.insert(off, (len, oneway));
        if oneway {
            self.free_async -= cost;
        }
        Some(Block { off, len })
    }

    pub fn release(&mut self, off: usize) -> bool {
        let Some((len, oneway)) = self.used.remove(&off) else { return false };
        if oneway {
            self.free_async += len + ONEWAY_OVERHEAD;
        }
        let (mut start, mut end) = (off, off + len);
        if let Some(have) = self.free.remove(&end) {
            end += have;
        }
        if let Some((&prev, &have)) = self.free.range(..off).next_back() {
            if prev + have == off {
                self.free.remove(&prev);
                start = prev;
            }
        }
        self.free.insert(start, end - start);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_buffer_has_its_own_address() {
        let mut a = Allocator::new(4096);
        assert_ne!(a.alloc(0, false).unwrap().off, a.alloc(0, false).unwrap().off);
    }

    #[test]
    fn best_fit_and_coalescing() {
        let mut a = Allocator::new(4096);
        let x = a.alloc(100, false).unwrap();
        let y = a.alloc(400, false).unwrap();
        let z = a.alloc(100, false).unwrap();
        assert!(a.release(y.off));
        // Fits the hole left by y, not the large tail.
        assert_eq!(a.alloc(300, false).unwrap().off, y.off);
        assert!(a.release(y.off));
        assert!(a.release(x.off));
        assert!(a.release(z.off));
        assert_eq!(a.alloc(4096, false).unwrap(), Block { off: 0, len: 4096 });
    }

    #[test]
    fn oneway_stops_at_half() {
        let mut a = Allocator::new(4096);
        let first = a.alloc(2048 - ONEWAY_OVERHEAD, true).unwrap();
        assert!(a.alloc(8, true).is_none());
        assert!(a.alloc(8, false).is_some());
        a.release(first.off);
        assert_eq!(a.free_async(), 2048);
    }

    #[test]
    fn exhaustion_and_stray_free() {
        let mut a = Allocator::new(16);
        assert!(a.alloc(24, false).is_none());
        assert!(!a.release(8));
    }

    #[test]
    fn nothing_mapped_yields_nothing() {
        assert!(Allocator::new(0).alloc(0, false).is_none());
    }
}
