//! Open-file objects by id and by backing key. An id comes back into use with a
//! new generation, so a ref held across its object's death never reaches the next
//! one. `Anon` backings stay out of the key table: their inode is shared (M0-09).

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjId {
    pub id: u32,
    pub gen: u32,
}

impl ObjId {
    pub fn to_ref(self) -> i64 {
        ((u64::from(self.id) << 32) | u64::from(self.gen)) as i64
    }

    pub fn from_ref(value: i64) -> ObjId {
        ObjId { id: ((value as u64) >> 32) as u32, gen: value as u32 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backing {
    Inode { dev: u64, ino: u64 },
    /// For an object whose fd really is an anon_inode, which only its creator
    /// can name. Placeholders are sockets, so nothing uses this yet.
    #[cfg_attr(not(test), allow(dead_code))]
    Anon { family: u32 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Full;

struct Object<T> {
    #[cfg_attr(not(test), allow(dead_code))]
    kind: u32,
    backing: Backing,
    value: T,
}

struct Entry<T> {
    gen: u32,
    object: Option<Object<T>>,
}

pub struct ObjTable<T> {
    cap: usize,
    entries: Vec<Entry<T>>,
    free: Vec<u32>,
    keys: HashMap<(u64, u64), ObjId>,
    len: usize,
}

impl<T> ObjTable<T> {
    pub fn new(cap: usize) -> Self {
        assert!((cap as u128) <= u128::from(u32::MAX) + 1);
        Self { cap, entries: Vec::new(), free: Vec::new(), keys: HashMap::new(), len: 0 }
    }

    /// Inode reuse evicts the object whose last-close notification is still pending.
    pub fn insert(
        &mut self,
        kind: u32,
        backing: Backing,
        value: T,
    ) -> Result<(ObjId, Option<(ObjId, T)>), Full> {
        let old = match backing {
            Backing::Inode { dev, ino } => self.lookup(dev, ino),
            Backing::Anon { .. } => None,
        };
        // Retirement can exhaust IDs even when replacing a live object. Preflight
        // before eviction so a failed insertion cannot discard the old value.
        let reusable_old = old.is_some_and(|id| id.gen < u32::MAX);
        if !reusable_old && self.free.is_empty() && self.entries.len() == self.cap {
            return Err(Full);
        }
        let evicted = old.and_then(|id| self.remove(id).map(|value| (id, value)));
        let id = if let Some(id) = self.free.pop() {
            self.entries[id as usize].gen += 1;
            id
        } else {
            let id = self.entries.len() as u32;
            self.entries.push(Entry { gen: 1, object: None });
            id
        };
        let entry = &mut self.entries[id as usize];
        let id = ObjId { id, gen: entry.gen };
        entry.object = Some(Object { kind, backing, value });
        if let Backing::Inode { dev, ino } = backing {
            self.keys.insert((dev, ino), id);
        }
        self.len += 1;
        Ok((id, evicted))
    }

    fn object(&self, id: ObjId) -> Option<&Object<T>> {
        let entry = self.entries.get(id.id as usize)?;
        if entry.gen != id.gen {
            return None;
        }
        entry.object.as_ref()
    }

    pub fn get(&self, id: ObjId) -> Option<&T> {
        self.object(id).map(|object| &object.value)
    }

    #[cfg(test)]
    pub fn kind(&self, id: ObjId) -> Option<u32> {
        self.object(id).map(|object| object.kind)
    }

    #[cfg(test)]
    pub fn backing(&self, id: ObjId) -> Option<Backing> {
        self.object(id).map(|object| object.backing)
    }

    pub fn remove(&mut self, id: ObjId) -> Option<T> {
        let entry = self.entries.get_mut(id.id as usize)?;
        if entry.gen != id.gen {
            return None;
        }
        let object = entry.object.take()?;
        if let Backing::Inode { dev, ino } = object.backing {
            if self.keys.get(&(dev, ino)) == Some(&id) {
                self.keys.remove(&(dev, ino));
            }
        }
        if entry.gen < u32::MAX {
            self.free.push(id.id);
        }
        self.len -= 1;
        Some(object.value)
    }

    pub fn lookup(&self, dev: u64, ino: u64) -> Option<ObjId> {
        self.keys.get(&(dev, ino)).copied()
    }

    #[cfg(any(test, feature = "debug-switches"))]
    pub fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = (ObjId, &T)> {
        self.entries.iter().enumerate().filter_map(|(id, entry)| {
            entry
                .object
                .as_ref()
                .map(|object| (ObjId { id: id as u32, gen: entry.gen }, &object.value))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANON: Backing = Backing::Anon { family: 7 };
    const INODE: Backing = Backing::Inode { dev: 12, ino: 34 };

    #[test]
    fn lifo_generations_reject_stale_ids() {
        let mut table = ObjTable::new(2);
        let (a, _) = table.insert(1, ANON, "a").unwrap();
        let (b, _) = table.insert(2, ANON, "b").unwrap();
        assert_eq!(a, ObjId { id: 0, gen: 1 });
        assert_eq!(b, ObjId { id: 1, gen: 1 });
        assert_eq!(table.remove(a), Some("a"));
        assert_eq!(table.remove(b), Some("b"));
        let (c, _) = table.insert(3, INODE, "c").unwrap();
        assert_eq!(c, ObjId { id: b.id, gen: 2 });
        assert_eq!(table.get(b), None);
        assert_eq!(table.remove(b), None);
        assert_eq!(table.kind(b), None);
        assert_eq!(table.backing(b), None);
        assert_eq!(table.get(c), Some(&"c"));
        assert_eq!(table.kind(c), Some(3));
        assert_eq!(table.backing(c), Some(INODE));
        let (d, _) = table.insert(4, ANON, "d").unwrap();
        assert_eq!(d, ObjId { id: a.id, gen: 2 });
        assert!(table.iter().all(|(id, _)| id.gen != 0));
        assert_eq!(table.len(), 2);
        assert_eq!(table.iter().count(), 2);
    }

    #[test]
    fn inode_eviction_transfers_key_even_when_full() {
        let mut table = ObjTable::new(1);
        let (old, _) = table.insert(1, INODE, "old").unwrap();
        assert_eq!(table.lookup(12, 34), Some(old));
        let (new, evicted) = table.insert(2, INODE, "new").unwrap();
        assert_eq!(evicted, Some((old, "old")));
        assert_eq!(new, ObjId { id: old.id, gen: 2 });
        assert_eq!(table.lookup(12, 34), Some(new));
        assert_eq!(table.remove(old), None);
        assert_eq!(table.lookup(12, 34), Some(new));
        assert_eq!(table.len(), 1);
        assert_eq!(table.remove(new), Some("new"));
        assert_eq!(table.lookup(12, 34), None);
    }

    #[test]
    fn anonymous_objects_are_independent_and_full_is_atomic() {
        let mut table = ObjTable::new(2);
        let (a, _) = table.insert(1, ANON, 10).unwrap();
        let (b, _) = table.insert(2, ANON, 20).unwrap();
        assert!(table.keys.is_empty());
        assert_eq!(table.lookup(0, 7), None);
        assert_eq!(table.insert(3, INODE, 30), Err(Full));
        assert_eq!(table.iter().map(|(id, v)| (id, *v)).collect::<Vec<_>>(), [(a, 10), (b, 20)]);
        assert_eq!(table.len(), 2);
        assert!(table.free.is_empty());
        assert!(table.keys.is_empty());
        assert_eq!(table.remove(a), Some(10));
        assert_eq!(table.get(b), Some(&20));
        assert_eq!(ObjTable::<()>::new(0).insert(0, ANON, ()), Err(Full));
    }

    #[test]
    fn exhausted_generations_retire_without_wrapping() {
        let mut table = ObjTable::new(2);
        let (a, _) = table.insert(1, INODE, 10).unwrap();
        table.entries[a.id as usize].gen = u32::MAX - 1;
        let almost = ObjId { gen: u32::MAX - 1, ..a };
        table.keys.insert((12, 34), almost);
        assert_eq!(table.remove(almost), Some(10));
        let (last, _) = table.insert(1, INODE, 20).unwrap();
        assert_eq!(last.gen, u32::MAX);
        let (next, evicted) = table.insert(1, INODE, 30).unwrap();
        assert_eq!(next, ObjId { id: 1, gen: 1 });
        assert_eq!(evicted, Some((last, 20)));
        assert!(!table.free.contains(&last.id));
        assert_eq!(table.insert(1, ANON, 40), Err(Full));
        assert_eq!(table.remove(next), Some(30));
        let (reused, _) = table.insert(1, ANON, 40).unwrap();
        assert_eq!(reused.id, next.id);
        assert_eq!(reused.gen, 2);
    }

    #[test]
    fn exhausted_replacement_preserves_everything_on_full() {
        let mut table = ObjTable::new(1);
        let (id, _) = table.insert(1, INODE, 10).unwrap();
        let last = ObjId { gen: u32::MAX, ..id };
        table.entries[0].gen = last.gen;
        table.keys.insert((12, 34), last);
        assert_eq!(table.insert(2, INODE, 20), Err(Full));
        assert_eq!(table.get(last), Some(&10));
        assert_eq!(table.lookup(12, 34), Some(last));
        assert_eq!(table.kind(last), Some(1));
        assert_eq!(table.len(), 1);
        assert!(table.free.is_empty());
        assert_eq!(table.remove(last), Some(10));
        assert_eq!(table.insert(2, ANON, 20), Err(Full));
    }

    #[test]
    fn references_preserve_all_bits() {
        for id in [0, 1, 0x8000_0000, u32::MAX] {
            for gen in [1, 0x8000_0000, u32::MAX] {
                let object = ObjId { id, gen };
                assert_eq!(ObjId::from_ref(object.to_ref()), object);
                assert_ne!(object.to_ref(), 0);
            }
        }
        assert_eq!(
            ObjId { id: 0x89ab_cdef, gen: 0x1234_5678 }.to_ref() as u64,
            0x89ab_cdef_1234_5678
        );
    }
}
