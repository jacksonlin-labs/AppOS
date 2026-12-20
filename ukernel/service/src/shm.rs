//! The region shared read-only with every guest, as laid out in
//! `loader/shim/proto.h`. `loader/shim/vfd.c` is the other reader of this layout.

use appos_proto::{
    NODE_EMPTY, NODE_LIVE, NODE_TOMB, NS_HASH, NS_HASH_OFFSET, NS_ROWS, NS_ROWS_OFFSET,
    NS_ROW_SIZE, NS_TEXT_OFFSET, NS_TEXT_SIZE, SHM_FNV_OFFSET, SHM_FNV_PRIME, SHM_INDEX_OFFSET,
    SHM_INDEX_SIZE, SHM_MAGIC, SHM_NODE_CAP, SHM_NODE_OFFSET, SHM_NODE_PATH, SHM_NODE_SIZE,
    SHM_NS_CAP, SHM_NS_OFFSET, SHM_NS_SIZE, SHM_SIZE, SHM_SLOT_CAP, SHM_SLOT_MUL,
    SHM_SLOT_OFFSET, SHM_SLOT_SIZE, SHM_STORE_PATH, SHM_VERSION,
};
use std::hint::spin_loop;
use std::sync::atomic::{fence, AtomicU64, Ordering};

const NODE_SEQ: usize = 1;
const SLOT_SEQ: usize = 2;
const COUNTS: usize = 3;
const FLAGS: usize = 4;
const STORE: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VSlot {
    pub dev: u64,
    pub ino: u64,
    pub id: u32,
    pub gen: u32,
    pub node: u32,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeAttrs {
    pub path: String,
    pub link: Option<String>,
    pub mode: u32,
    pub rdev: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShmError {
    Full,
    TooLong,
    Exists,
    Missing,
}

/// All writers, including writers to different tables, must share one external
/// mutex because the two counts occupy the same wire word.
pub struct Shm<'a> {
    words: &'a [AtomicU64],
}

/// One row of a namespace as a walk sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsRow {
    pub target: String,
    pub back: String,
    pub id: u32,
    pub kind: u32,
    pub flags: u32,
    pub dev: u32,
}

/// The region past the tables: namespace slots, then the index. Nothing here is
/// zeroed, so what was never written costs nothing in any process.
pub struct Views<'a> {
    words: &'a [AtomicU64],
}

impl<'a> Views<'a> {
    pub const WORDS: usize = (SHM_SIZE - SHM_NS_OFFSET) / 8;

    pub fn new(words: &'a [AtomicU64]) -> Views<'a> {
        assert_eq!(words.len(), Self::WORDS);
        Views { words }
    }

    fn put(&self, at: usize, bytes: &[u8]) {
        debug_assert_eq!(at % 8, 0);
        for (i, chunk) in bytes.chunks(8).enumerate() {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.words[at / 8 + i].store(u64::from_le_bytes(word).to_le(), Ordering::Relaxed);
        }
    }

    /// Whole, under the slot's seqlock. A walk that raced this starts its probe over.
    pub fn publish(&self, slot: usize, inode: u64, rows: &[NsRow]) -> Result<(), ShmError> {
        if slot >= SHM_NS_CAP || rows.len() > NS_ROWS {
            return Err(ShmError::Full);
        }
        let mut hash = vec![0u16; NS_HASH];
        let mut packed = Vec::with_capacity(rows.len() * NS_ROW_SIZE);
        let mut text = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let (target_off, back_off) = (text.len(), text.len() + row.target.len());
            text.extend_from_slice(row.target.as_bytes());
            text.extend_from_slice(row.back.as_bytes());
            if text.len() > NS_TEXT_SIZE {
                return Err(ShmError::Full);
            }
            let value = path_hash(&row.target);
            let mut at = value as usize & (NS_HASH - 1);
            while hash[at] != 0 {
                at = (at + 1) & (NS_HASH - 1);
            }
            hash[at] = i as u16 + 1;
            packed.extend_from_slice(&value.to_le_bytes());
            packed.extend_from_slice(&row.id.to_le_bytes());
            packed.extend_from_slice(&(target_off as u16).to_le_bytes());
            packed.extend_from_slice(&(row.target.len() as u16).to_le_bytes());
            packed.extend_from_slice(&(back_off as u16).to_le_bytes());
            packed.extend_from_slice(&(row.back.len() as u16).to_le_bytes());
            packed.extend_from_slice(&row.kind.to_le_bytes());
            packed.extend_from_slice(&row.flags.to_le_bytes());
            packed.extend_from_slice(&row.dev.to_le_bytes());
            packed.extend_from_slice(&0u32.to_le_bytes());
        }
        let base = slot * SHM_NS_SIZE;
        let seq = &self.words[base / 8];
        let s = u64::from_le(seq.load(Ordering::Relaxed));
        seq.store(s.wrapping_add(1).to_le(), Ordering::Relaxed);
        fence(Ordering::Release);
        self.put(base + 8, &inode.to_le_bytes());
        let mut count = [0u8; 8];
        count[..4].copy_from_slice(&(rows.len() as u32).to_le_bytes());
        self.put(base + 16, &count);
        let bytes: Vec<u8> = hash.iter().flat_map(|v| v.to_le_bytes()).collect();
        self.put(base + NS_HASH_OFFSET, &bytes);
        self.put(base + NS_ROWS_OFFSET, &packed);
        self.put(base + NS_TEXT_OFFSET, &text);
        seq.store(s.wrapping_add(2).to_le(), Ordering::Release);
        Ok(())
    }

    /// Once, before `Shm::set_store` lets anyone read it.
    pub fn write_index(&self, bytes: &[u8]) -> Result<(), ShmError> {
        if bytes.len() > SHM_INDEX_SIZE {
            return Err(ShmError::Full);
        }
        self.put(SHM_INDEX_OFFSET - SHM_NS_OFFSET, bytes);
        Ok(())
    }
}

impl<'a> Shm<'a> {
    pub const WORDS: usize = SHM_NS_OFFSET / 8;

    /// Initialize before publishing the region to any reader.
    pub fn new(words: &'a [AtomicU64]) -> Shm<'a> {
        assert_eq!(words.len(), Self::WORDS);
        for word in words {
            word.store(0, Ordering::Relaxed);
        }
        let shm = Self { words };
        shm.store(0, pair(SHM_MAGIC, SHM_VERSION));
        shm
    }

    fn load(&self, word: usize) -> u64 {
        u64::from_le(self.words[word].load(Ordering::Relaxed))
    }

    fn store(&self, word: usize, value: u64) {
        self.words[word].store(value.to_le(), Ordering::Relaxed);
    }

    fn write(&self, seq: usize, update: impl FnOnce()) {
        let s = self.load(seq);
        self.store(seq, s.wrapping_add(1));
        fence(Ordering::Release);
        update();
        self.words[seq].store(s.wrapping_add(2).to_le(), Ordering::Release);
    }

    fn read<T>(&self, seq: usize, mut probe: impl FnMut() -> T) -> T {
        loop {
            let s = u64::from_le(self.words[seq].load(Ordering::Acquire));
            if s & 1 != 0 {
                spin_loop();
                continue;
            }
            let result = probe();
            fence(Ordering::Acquire);
            if self.load(seq) == s {
                return result;
            }
        }
    }

    fn slot_at(&self, index: usize) -> VSlot {
        let base = slot_word(index);
        let identity = self.load(base + 2);
        let node_flags = self.load(base + 3);
        VSlot {
            dev: self.load(base),
            ino: self.load(base + 1),
            id: identity as u32,
            gen: (identity >> 32) as u32,
            node: node_flags as u32,
            flags: (node_flags >> 32) as u32,
        }
    }

    fn put_slot(&self, index: usize, slot: VSlot) {
        let base = slot_word(index);
        self.store(base, slot.dev);
        self.store(base + 1, slot.ino);
        self.store(base + 2, pair(slot.id, slot.gen));
        self.store(base + 3, pair(slot.node, slot.flags));
    }

    fn slot_probe(&self, dev: u64, ino: u64) -> usize {
        let mut index = slot_start(dev, ino);
        // The reserved empty slot terminates even unsuccessful probes.
        while self.load(slot_word(index) + 1) != 0 {
            if self.load(slot_word(index)) == dev && self.load(slot_word(index) + 1) == ino {
                break;
            }
            index = (index + 1) & (SHM_SLOT_CAP - 1);
        }
        index
    }

    pub fn slot_insert(&self, slot: VSlot) -> Result<(), ShmError> {
        assert_ne!(slot.ino, 0);
        let index = self.slot_probe(slot.dev, slot.ino);
        let empty = self.load(slot_word(index) + 1) == 0;
        let counts = self.load(COUNTS);
        let count = (counts >> 32) as u32;
        if empty && count as usize == SHM_SLOT_CAP - 1 {
            return Err(ShmError::Full);
        }
        self.write(SLOT_SEQ, || {
            self.put_slot(index, slot);
            if empty {
                self.store(COUNTS, pair(counts as u32, count + 1));
            }
        });
        Ok(())
    }

    pub fn slot_remove(&self, dev: u64, ino: u64, id: u32, gen: u32) -> bool {
        let index = self.slot_probe(dev, ino);
        let slot = self.slot_at(index);
        if slot.ino == 0 || slot.id != id || slot.gen != gen {
            return false;
        }
        self.write(SLOT_SEQ, || {
            let mut hole = index;
            let mut next = (hole + 1) & (SHM_SLOT_CAP - 1);
            loop {
                let entry = self.slot_at(next);
                if entry.ino == 0 {
                    break;
                }
                let start = slot_start(entry.dev, entry.ino);
                // Circular distances also cover a cluster crossing the table end.
                if distance(start, hole) < distance(start, next) {
                    self.put_slot(hole, entry);
                    hole = next;
                }
                next = (next + 1) & (SHM_SLOT_CAP - 1);
            }
            for word in 0..SHM_SLOT_SIZE / 8 {
                self.store(slot_word(hole) + word, 0);
            }
            let counts = self.load(COUNTS);
            self.store(COUNTS, pair(counts as u32, (counts >> 32) as u32 - 1));
        });
        true
    }

    #[cfg(test)]
    pub fn slot_find(&self, dev: u64, ino: u64) -> Option<VSlot> {
        self.read(SLOT_SEQ, || {
            let slot = self.slot_at(self.slot_probe(dev, ino));
            (slot.ino != 0).then_some(slot)
        })
    }

    fn node_matches(&self, index: usize, hash: u32, path: &str) -> bool {
        let base = node_word(index);
        if self.load(base) != pair(NODE_LIVE, hash)
            || (self.load(base + 3) >> 32) as usize != path.len()
            || path.len() >= SHM_NODE_PATH
        {
            return false;
        }
        path.bytes().enumerate().all(|(i, byte)| self.node_byte(index, i) == byte)
    }

    fn node_byte(&self, index: usize, byte: usize) -> u8 {
        (self.load(node_word(index) + 8 + byte / 8) >> (8 * (byte % 8))) as u8
    }

    pub fn node_insert(&self, attrs: &NodeAttrs) -> Result<u32, ShmError> {
        let link_len = attrs.link.as_ref().map_or(0, String::len);
        if attrs.path.len() > SHM_NODE_PATH - 2 || link_len > SHM_NODE_PATH - 2 - attrs.path.len() {
            return Err(ShmError::TooLong);
        }
        let hash = path_hash(&attrs.path);
        let mut index = hash as usize & (SHM_NODE_CAP - 1);
        let mut tomb = None;
        loop {
            match self.load(node_word(index)) as u32 {
                NODE_EMPTY => break,
                NODE_TOMB => {
                    if tomb.is_none() {
                        tomb = Some(index);
                    }
                }
                _ if self.node_matches(index, hash, &attrs.path) => return Err(ShmError::Exists),
                _ => {}
            }
            index = (index + 1) & (SHM_NODE_CAP - 1);
        }
        if let Some(reuse) = tomb {
            index = reuse;
        } else {
            // Live count alone cannot reveal whether the final EMPTY is at risk:
            // tombstones elsewhere still occupy their original probe chains.
            let occupied =
                (0..SHM_NODE_CAP).filter(|&i| self.load(node_word(i)) as u32 != NODE_EMPTY).count();
            if occupied == SHM_NODE_CAP - 1 {
                return Err(ShmError::Full);
            }
        }
        let mut text = [0u8; SHM_NODE_PATH];
        text[..attrs.path.len()].copy_from_slice(attrs.path.as_bytes());
        let link_off = if let Some(link) = &attrs.link {
            let offset = attrs.path.len() + 1;
            text[offset..offset + link.len()].copy_from_slice(link.as_bytes());
            offset as u32
        } else {
            0
        };
        self.write(NODE_SEQ, || {
            let base = node_word(index);
            self.store(base, pair(NODE_LIVE, hash));
            self.store(base + 1, pair(attrs.mode, attrs.rdev));
            self.store(base + 2, pair(attrs.uid, attrs.gid));
            self.store(base + 3, pair(attrs.flags, attrs.path.len() as u32));
            self.store(base + 4, u64::from(link_off));
            self.store(base + 5, attrs.dev);
            self.store(base + 6, attrs.ino);
            self.store(base + 7, attrs.size);
            for (i, bytes) in text.chunks_exact(8).enumerate() {
                let mut word = [0; 8];
                word.copy_from_slice(bytes);
                self.store(base + 8 + i, u64::from_le_bytes(word));
            }
            let counts = self.load(COUNTS);
            self.store(COUNTS, pair(counts as u32 + 1, (counts >> 32) as u32));
        });
        Ok(index as u32)
    }

    /// For nodes that come and go, such as dm devices.
    pub fn node_remove(&self, id: u32) -> Result<(), ShmError> {
        if id as usize >= SHM_NODE_CAP || self.load(node_word(id as usize)) as u32 != NODE_LIVE {
            return Err(ShmError::Missing);
        }
        self.write(NODE_SEQ, || {
            let base = node_word(id as usize);
            self.store(base, pair(NODE_TOMB, (self.load(base) >> 32) as u32));
            let counts = self.load(COUNTS);
            self.store(COUNTS, pair(counts as u32 - 1, (counts >> 32) as u32));
        });
        Ok(())
    }

    /// The root is the image from here on.
    pub fn set_image(&self) {
        let flags = self.load(FLAGS);
        self.words[FLAGS].store((flags | 1).to_le(), Ordering::Release);
    }

    /// The index is in place, and this is where its blobs are.
    pub fn set_store(&self, path: &str) -> Result<(), ShmError> {
        if path.len() >= SHM_STORE_PATH {
            return Err(ShmError::TooLong);
        }
        for (i, chunk) in path.as_bytes().chunks(8).enumerate() {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.store(STORE + i, u64::from_le_bytes(word));
        }
        let flags = self.load(FLAGS);
        self.words[FLAGS].store((flags | 1 << 32).to_le(), Ordering::Release);
        Ok(())
    }

    /// The node of a device, by its number.
    pub fn node_by_rdev(&self, rdev: u32) -> Option<u32> {
        (0..SHM_NODE_CAP as u32).find(|&id| {
            let base = node_word(id as usize);
            let type_bits = (self.load(base + 1) as u32) & libc::S_IFMT;
            self.load(base) as u32 == NODE_LIVE
                && (self.load(base + 1) >> 32) as u32 == rdev
                && (type_bits == libc::S_IFCHR || type_bits == libc::S_IFBLK)
        })
    }

    pub fn node_set_size(&self, id: u32, size: u64) -> Result<(), ShmError> {
        if id as usize >= SHM_NODE_CAP || self.load(node_word(id as usize)) as u32 != NODE_LIVE {
            return Err(ShmError::Missing);
        }
        self.write(NODE_SEQ, || self.store(node_word(id as usize) + 7, size));
        Ok(())
    }

    pub fn node_find(&self, path: &str) -> Option<u32> {
        let hash = path_hash(path);
        self.read(NODE_SEQ, || {
            let mut index = hash as usize & (SHM_NODE_CAP - 1);
            while self.load(node_word(index)) as u32 != NODE_EMPTY {
                if self.node_matches(index, hash, path) {
                    return Some(index as u32);
                }
                index = (index + 1) & (SHM_NODE_CAP - 1);
            }
            None
        })
    }

    pub fn node_get(&self, id: u32) -> Option<NodeAttrs> {
        if id as usize >= SHM_NODE_CAP {
            return None;
        }
        self.read(NODE_SEQ, || {
            let base = node_word(id as usize);
            if self.load(base) as u32 != NODE_LIVE {
                return None;
            }
            let mode_rdev = self.load(base + 1);
            let uid_gid = self.load(base + 2);
            let flags_len = self.load(base + 3);
            let path_len = (flags_len >> 32) as usize;
            let link_off = self.load(base + 4) as u32 as usize;
            // A concurrent reuse can mix lengths and text before the sequence
            // check; keep that speculative read bounded and fallible.
            if path_len >= SHM_NODE_PATH || link_off >= SHM_NODE_PATH {
                return None;
            }
            let mut text = [0u8; SHM_NODE_PATH];
            for (i, bytes) in text.chunks_exact_mut(8).enumerate() {
                bytes.copy_from_slice(&self.load(base + 8 + i).to_le_bytes());
            }
            let path = String::from_utf8(text[..path_len].to_vec()).ok()?;
            let link = if link_off == 0 {
                None
            } else {
                let tail = &text[link_off..];
                let end = tail.iter().position(|&byte| byte == 0)?;
                Some(String::from_utf8(tail[..end].to_vec()).ok()?)
            };
            Some(NodeAttrs {
                path,
                link,
                mode: mode_rdev as u32,
                rdev: (mode_rdev >> 32) as u32,
                uid: uid_gid as u32,
                gid: (uid_gid >> 32) as u32,
                flags: flags_len as u32,
                dev: self.load(base + 5),
                ino: self.load(base + 6),
                size: self.load(base + 7),
            })
        })
    }

    #[cfg(test)]
    pub fn slot_count(&self) -> u32 {
        self.read(SLOT_SEQ, || (self.load(COUNTS) >> 32) as u32)
    }

    #[cfg(test)]
    pub fn node_count(&self) -> u32 {
        self.read(NODE_SEQ, || self.load(COUNTS) as u32)
    }
}

fn pair(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

fn slot_word(index: usize) -> usize {
    (SHM_SLOT_OFFSET + index * SHM_SLOT_SIZE) / 8
}

fn node_word(index: usize) -> usize {
    (SHM_NODE_OFFSET + index * SHM_NODE_SIZE) / 8
}

fn slot_start(dev: u64, ino: u64) -> usize {
    (SHM_SLOT_MUL.wrapping_mul(ino ^ dev.rotate_left(32)) >> (64 - 16)) as usize
}

fn distance(start: usize, end: usize) -> usize {
    end.wrapping_sub(start) & (SHM_SLOT_CAP - 1)
}

fn path_hash(path: &str) -> u32 {
    path.bytes()
        .fold(SHM_FNV_OFFSET, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(SHM_FNV_PRIME))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;
    use std::thread;
    use std::time::{Duration, Instant};

    fn memory() -> Vec<AtomicU64> {
        (0..Shm::WORDS).map(|_| AtomicU64::new(u64::MAX)).collect()
    }

    fn slot(ino: u64) -> VSlot {
        VSlot { dev: 17, ino, id: ino as u32, gen: 3, node: 19, flags: 21 }
    }

    fn attrs(path: &str) -> NodeAttrs {
        NodeAttrs {
            path: path.into(),
            link: None,
            mode: 0o100644,
            rdev: 2,
            uid: 3,
            gid: 4,
            flags: 5,
            dev: 6,
            ino: 7,
            size: 8,
        }
    }

    fn colliding_slots(start: usize, count: usize) -> Vec<VSlot> {
        (1..).map(slot).filter(|s| slot_start(s.dev, s.ino) == start).take(count).collect()
    }

    fn colliding_paths(start: usize, count: usize) -> Vec<String> {
        (0..)
            .map(|i| format!("/node/{i}"))
            .filter(|path| path_hash(path) as usize & (SHM_NODE_CAP - 1) == start)
            .take(count)
            .collect()
    }

    fn snapshot(shm: &Shm<'_>) -> Vec<u64> {
        (0..Shm::WORDS).map(|i| shm.load(i)).collect()
    }

    #[test]
    fn header_and_initial_empty_region() {
        let words = memory();
        let shm = Shm::new(&words);
        assert_eq!(Shm::WORDS, 0x301000 / 8);
        assert_eq!(shm.load(0), 0x0000_0003_4d50_4141);
        assert!(words[1..].iter().all(|word| word.load(Ordering::Relaxed) == 0));
        assert_eq!(shm.slot_count(), 0);
        assert_eq!(shm.node_count(), 0);
    }

    #[test]
    #[should_panic]
    fn rejects_wrong_memory_length() {
        Shm::new(&[AtomicU64::new(0)]);
    }

    #[test]
    #[should_panic]
    fn rejects_zero_inode() {
        let words = memory();
        Shm::new(&words).slot_insert(slot(0)).unwrap();
    }

    #[test]
    fn slot_lifecycle_and_generation_replacement() {
        let words = memory();
        let shm = Shm::new(&words);
        let a = slot(42);
        assert_eq!(shm.slot_find(a.dev, a.ino), None);
        assert_eq!(shm.slot_find(0, 0), None);
        shm.slot_insert(a).unwrap();
        assert_eq!(shm.slot_find(a.dev, a.ino), Some(a));
        assert_eq!(shm.slot_count(), 1);
        let b = VSlot { id: 99, gen: 4, node: 31, flags: 32, ..a };
        shm.slot_insert(b).unwrap();
        assert_eq!(shm.slot_count(), 1);
        assert_eq!(shm.slot_find(a.dev, a.ino), Some(b));
        assert!(!shm.slot_remove(a.dev, a.ino, a.id, b.gen));
        assert!(!shm.slot_remove(a.dev, a.ino, b.id, a.gen));
        assert_eq!(shm.slot_find(a.dev, a.ino), Some(b));
        assert!(shm.slot_remove(b.dev, b.ino, b.id, b.gen));
        assert!(!shm.slot_remove(b.dev, b.ino, b.id, b.gen));
        assert_eq!(shm.slot_find(b.dev, b.ino), None);
        assert_eq!(shm.slot_count(), 0);
    }

    #[test]
    fn collision_chains_shift_across_the_end_without_holes() {
        for start in [123, SHM_SLOT_CAP - 2] {
            let words = memory();
            let shm = Shm::new(&words);
            let keys = colliding_slots(start, 5);
            for key in &keys {
                shm.slot_insert(*key).unwrap();
            }
            let middle = keys[1];
            assert!(shm.slot_remove(middle.dev, middle.ino, middle.id, middle.gen));
            let remaining = [keys[0], keys[2], keys[3], keys[4]];
            for (offset, key) in remaining.into_iter().enumerate() {
                assert_eq!(shm.slot_find(key.dev, key.ino), Some(key));
                assert_eq!(shm.slot_at((start + offset) & (SHM_SLOT_CAP - 1)), key);
            }
            assert_eq!(shm.slot_at((start + 4) & (SHM_SLOT_CAP - 1)).ino, 0);
            assert_eq!(shm.slot_find(middle.dev, middle.ino), None);
        }
    }

    #[test]
    fn shift_skips_entries_that_cannot_reach_the_hole() {
        let words = memory();
        let shm = Shm::new(&words);
        let a = colliding_slots(SHM_SLOT_CAP - 1, 2);
        let b = colliding_slots(0, 1)[0];
        for key in [a[0], b, a[1]] {
            shm.slot_insert(key).unwrap();
        }
        assert!(shm.slot_remove(a[0].dev, a[0].ino, a[0].id, a[0].gen));
        assert_eq!(shm.slot_at(SHM_SLOT_CAP - 1), a[1]);
        assert_eq!(shm.slot_at(0), b);
        assert_eq!(shm.slot_at(1).ino, 0);
        for key in [a[1], b] {
            assert_eq!(shm.slot_find(key.dev, key.ino), Some(key));
        }
    }

    #[test]
    fn million_insert_remove_cycles_leave_short_misses() {
        let words = memory();
        let shm = Shm::new(&words);
        for ino in 1..=1_000_000 {
            let key = slot(ino);
            shm.slot_insert(key).unwrap();
            assert!(shm.slot_remove(key.dev, key.ino, key.id, key.gen));
        }
        assert_eq!(shm.slot_count(), 0);
        assert!((SHM_SLOT_OFFSET / 8..Shm::WORDS).all(|word| shm.load(word) == 0));
        for ino in 1..=100 {
            let key = slot(ino);
            assert_eq!(shm.slot_probe(key.dev, key.ino), slot_start(key.dev, key.ino));
            assert_eq!(shm.slot_find(key.dev, key.ino), None);
        }
    }

    #[test]
    fn slot_full_reserves_empty_and_allows_overwrite() {
        let words = memory();
        let shm = Shm::new(&words);
        for ino in 1..SHM_SLOT_CAP as u64 {
            shm.slot_insert(slot(ino)).unwrap();
        }
        assert_eq!(shm.slot_count() as usize, SHM_SLOT_CAP - 1);
        assert_eq!((0..SHM_SLOT_CAP).filter(|&i| shm.slot_at(i).ino == 0).count(), 1);
        let before = snapshot(&shm);
        assert_eq!(shm.slot_insert(slot(SHM_SLOT_CAP as u64)), Err(ShmError::Full));
        assert_eq!(snapshot(&shm), before);
        let replacement = VSlot { gen: 11, ..slot(1) };
        shm.slot_insert(replacement).unwrap();
        assert_eq!(shm.slot_find(replacement.dev, 1), Some(replacement));
        assert_eq!(shm.slot_count() as usize, SHM_SLOT_CAP - 1);
    }

    #[test]
    fn node_lifecycle_tombstones_and_stable_indices() {
        let words = memory();
        let shm = Shm::new(&words);
        let paths = colliding_paths(SHM_NODE_CAP - 1, 4);
        let ids: Vec<_> = paths[..3].iter().map(|p| shm.node_insert(&attrs(p)).unwrap()).collect();
        assert_eq!(ids, [(SHM_NODE_CAP - 1) as u32, 0, 1]);
        assert_eq!(shm.node_count(), 3);
        assert_eq!(shm.node_insert(&attrs(&paths[1])), Err(ShmError::Exists));
        shm.node_remove(ids[0]).unwrap();
        assert_eq!(shm.load(node_word(ids[0] as usize)) as u32, NODE_TOMB);
        assert_eq!(shm.node_find(&paths[0]), None);
        assert_eq!(shm.node_get(ids[0]), None);
        assert_eq!(shm.node_remove(ids[0]), Err(ShmError::Missing));
        assert_eq!(shm.node_set_size(ids[0], 123), Err(ShmError::Missing));
        // Duplicate detection must continue past the tombstone before reusing it.
        assert_eq!(shm.node_insert(&attrs(&paths[2])), Err(ShmError::Exists));
        let reused = shm.node_insert(&attrs(&paths[3])).unwrap();
        assert_eq!(reused, ids[0]);
        for i in 1..3 {
            assert_eq!(shm.node_find(&paths[i]), Some(ids[i]));
            assert_eq!(shm.node_get(ids[i]), Some(attrs(&paths[i])));
        }
        shm.node_set_size(ids[1], u64::MAX).unwrap();
        assert_eq!(shm.node_get(ids[1]), Some(NodeAttrs { size: u64::MAX, ..attrs(&paths[1]) }));
        assert_eq!(shm.node_count(), 3);
        assert_eq!(shm.node_remove(u32::MAX), Err(ShmError::Missing));
        assert_eq!(shm.node_set_size(SHM_NODE_CAP as u32, 0), Err(ShmError::Missing));
        assert_eq!(shm.node_get(SHM_NODE_CAP as u32), None);
        assert_eq!(shm.node_remove(100), Err(ShmError::Missing));
    }

    #[test]
    fn node_text_limits_links_and_exact_path_bytes() {
        let words = memory();
        let shm = Shm::new(&words);
        for node in [
            attrs("/a"),
            attrs("/ab"),
            attrs("/设备"),
            NodeAttrs { link: Some("/目标".into()), ..attrs("/link") },
            NodeAttrs { link: Some(String::new()), ..attrs("/empty-link") },
            attrs(&"x".repeat(SHM_NODE_PATH - 2)),
            NodeAttrs { link: Some("z".repeat(SHM_NODE_PATH - 3)), ..attrs("y") },
        ] {
            let id = shm.node_insert(&node).unwrap();
            assert_eq!(shm.node_find(&node.path), Some(id));
            assert_eq!(shm.node_get(id), Some(node.clone()));
            let link_off = shm.load(node_word(id as usize) + 4);
            assert_eq!(link_off, node.link.as_ref().map_or(0, |_| node.path.len() as u64 + 1));
            assert_eq!(shm.node_byte(id as usize, node.path.len()), 0);
        }
        assert_eq!(shm.node_find("/abc"), None);
        let before = snapshot(&shm);
        assert_eq!(shm.node_insert(&attrs(&"x".repeat(SHM_NODE_PATH - 1))), Err(ShmError::TooLong));
        let long_link = NodeAttrs { link: Some("z".repeat(SHM_NODE_PATH - 2)), ..attrs("y") };
        assert_eq!(shm.node_insert(&long_link), Err(ShmError::TooLong));
        assert_eq!(snapshot(&shm), before);
    }

    #[test]
    fn node_full_preserves_empty_even_with_tombstones_elsewhere() {
        let words = memory();
        let shm = Shm::new(&words);
        let nodes: Vec<_> = (0..SHM_NODE_CAP - 1).map(|i| attrs(&format!("/full/{i}"))).collect();
        let ids: Vec<_> = nodes.iter().map(|node| shm.node_insert(node).unwrap()).collect();
        let empty =
            (0..SHM_NODE_CAP).find(|&i| shm.load(node_word(i)) as u32 == NODE_EMPTY).unwrap();
        let new_path = colliding_paths(empty, 1).remove(0);
        let before = snapshot(&shm);
        assert_eq!(shm.node_insert(&attrs(&new_path)), Err(ShmError::Full));
        assert_eq!(snapshot(&shm), before);
        shm.node_remove(ids[0]).unwrap();
        let before = snapshot(&shm);
        assert_eq!(shm.node_insert(&attrs(&new_path)), Err(ShmError::Full));
        assert_eq!(snapshot(&shm), before);
        assert_eq!(shm.node_insert(&nodes[0]), Ok(ids[0]));
        assert_eq!(shm.node_insert(&nodes[1]), Err(ShmError::Exists));
        assert_eq!(shm.node_count() as usize, SHM_NODE_CAP - 1);
        assert_eq!(
            (0..SHM_NODE_CAP).filter(|&i| shm.load(node_word(i)) as u32 == NODE_EMPTY).count(),
            1
        );
        assert_eq!(shm.node_find(&new_path), None);
    }

    #[test]
    fn hash_collisions_require_exact_path_comparison() {
        let words = memory();
        let shm = Shm::new(&words);
        // These distinct, equal-length paths have the same full FNV-1a hash.
        let mut hashes = std::collections::HashMap::new();
        let (a, b) = (0..1_000_000)
            .find_map(|i| {
                let path = format!("/collision/{i:08x}");
                hashes.insert(path_hash(&path), path.clone()).map(|old| (old, path))
            })
            .expect("birthday collision in deterministic sample");
        assert_ne!(a, b);
        assert_eq!(path_hash(&a), path_hash(&b));
        let aid = shm.node_insert(&attrs(&a)).unwrap();
        assert_eq!(shm.node_find(&b), None);
        let bid = shm.node_insert(&attrs(&b)).unwrap();
        assert_ne!(aid, bid);
        assert_eq!(shm.node_find(&a), Some(aid));
        assert_eq!(shm.node_find(&b), Some(bid));
    }

    #[test]
    fn little_endian_layout_matches_each_wire_word_and_byte() {
        let words = memory();
        let shm = Shm::new(&words);
        let s = VSlot {
            dev: 0x0807_0605_0403_0201,
            ino: 0x1817_1615_1413_1211,
            id: 0x2423_2221,
            gen: 0x2827_2625,
            node: 0x3433_3231,
            flags: 0x3837_3635,
        };
        shm.slot_insert(s).unwrap();
        let base = slot_word(slot_start(s.dev, s.ino));
        let expected_slot = [
            0x0807_0605_0403_0201,
            0x1817_1615_1413_1211,
            0x2827_2625_2423_2221,
            0x3837_3635_3433_3231,
        ];
        assert_eq!((0..4).map(|i| shm.load(base + i)).collect::<Vec<_>>(), expected_slot);
        let slot_bytes: Vec<_> = words[base..base + 4]
            .iter()
            .flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes())
            .collect();
        assert_eq!(
            slot_bytes,
            (1..=8).chain(17..=24).chain(33..=40).chain(49..=56).collect::<Vec<u8>>()
        );

        let node = NodeAttrs {
            path: "hello".into(),
            link: Some("world!".into()),
            mode: 0x0403_0201,
            rdev: 0x0807_0605,
            uid: 0x1413_1211,
            gid: 0x1817_1615,
            flags: 0x2423_2221,
            dev: 0x3837_3635_3433_3231,
            ino: 0x4847_4645_4443_4241,
            size: 0x5857_5655_5453_5251,
        };
        let id = shm.node_insert(&node).unwrap();
        assert_eq!(id, 0xcab);
        let base = 0x1000 / 8 + 0xcab * 32;
        let mut expected_node = vec![
            0x4f9f_2cab_0000_0001,
            0x0807_0605_0403_0201,
            0x1817_1615_1413_1211,
            0x0000_0005_2423_2221,
            0x0000_0000_0000_0006,
            0x3837_3635_3433_3231,
            0x4847_4645_4443_4241,
            0x5857_5655_5453_5251,
            0x6f77_006f_6c6c_6568,
            0x0000_0000_2164_6c72,
        ];
        expected_node.resize(32, 0);
        assert_eq!((0..32).map(|i| shm.load(base + i)).collect::<Vec<_>>(), expected_node);
        let node_bytes: Vec<_> = words[base..base + 32]
            .iter()
            .flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes())
            .collect();
        let expected_prefix = [
            1, 0, 0, 0, 0xab, 0x2c, 0x9f, 0x4f, 1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23,
            24, 33, 34, 35, 36, 5, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 49, 50, 51, 52, 53, 54, 55, 56,
            65, 66, 67, 68, 69, 70, 71, 72, 81, 82, 83, 84, 85, 86, 87, 88,
        ];
        assert_eq!(&node_bytes[..64], &expected_prefix);
        assert_eq!(&node_bytes[64..77], b"hello\0world!\0");
        assert!(node_bytes[77..].iter().all(|&byte| byte == 0));
        assert_eq!(shm.load(COUNTS), 0x0000_0001_0000_0001);
        assert_eq!(shm.load(NODE_SEQ), 2);
        assert_eq!(shm.load(SLOT_SEQ), 2);
        assert_eq!(shm.node_get(id), Some(node));
    }

    #[test]
    fn concurrent_readers_always_see_complete_resident_entries() {
        let words = memory();
        let shm = Shm::new(&words);
        let keys = colliding_slots(SHM_SLOT_CAP - 2, 10);
        // The first deletion must relocate a resident while readers are active.
        shm.slot_insert(keys[0]).unwrap();
        let resident = keys[1];
        shm.slot_insert(resident).unwrap();
        let alternate =
            VSlot { id: u32::MAX, gen: u32::MAX, node: u32::MAX, flags: u32::MAX, ..resident };
        let node_paths = colliding_paths(SHM_NODE_CAP - 1, 10);
        let resident_node = attrs(&node_paths[0]);
        let resident_id = shm.node_insert(&resident_node).unwrap();
        let barrier = Barrier::new(3);
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let readers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        let mut reads = 0;
                        while !stop.load(Ordering::Acquire) {
                            let found = shm.slot_find(resident.dev, resident.ino);
                            assert!(found == Some(resident) || found == Some(alternate));
                            assert_eq!(shm.slot_find(keys[9].dev, keys[9].ino), None);
                            assert_eq!(shm.node_find(&resident_node.path), Some(resident_id));
                            assert_eq!(shm.node_get(resident_id), Some(resident_node.clone()));
                            assert_eq!(shm.node_find(&node_paths[9]), None);
                            reads += 1;
                        }
                        reads
                    })
                })
                .collect();
            barrier.wait();
            let start = Instant::now();
            assert!(shm.slot_remove(keys[0].dev, keys[0].ino, keys[0].id, keys[0].gen));
            let mut rounds = 0;
            while start.elapsed() < Duration::from_millis(550) {
                // Distinct complete versions expose torn reads of packed fields.
                shm.slot_insert(if rounds & 1 == 0 { alternate } else { resident }).unwrap();
                let mut ids = Vec::new();
                for i in 2..9 {
                    let key = VSlot { gen: rounds + 1, ..keys[i] };
                    shm.slot_insert(key).unwrap();
                    ids.push(shm.node_insert(&attrs(&node_paths[i])).unwrap());
                }
                shm.node_set_size(resident_id, resident_node.size).unwrap();
                for i in 2..9 {
                    assert!(shm.slot_remove(keys[i].dev, keys[i].ino, keys[i].id, rounds + 1));
                    shm.node_remove(ids[i - 2]).unwrap();
                }
                rounds += 1;
            }
            stop.store(true, Ordering::Release);
            for reader in readers {
                assert!(reader.join().unwrap() > 0);
            }
            assert!(rounds > 0);
            assert!(start.elapsed() >= Duration::from_millis(500));
        });
        assert_eq!(shm.slot_count(), 1);
        assert_eq!(shm.node_count(), 1);
    }

}
