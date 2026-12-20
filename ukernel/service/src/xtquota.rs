//! Named quota2 counters and their /proc files. Reference accounting is independent
//! of VFS; packet matching (and thus changing quota on traffic) is not modelled.
use crate::channel::Call;
use crate::shm::NodeAttrs;
use crate::vfs::{File, OpenFile, Vfs};
use appos_proto::NODE_F_SYNC;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct Spec {
    pub name: Vec<u8>,
    pub quota: u64,
}

pub struct Counter(AtomicU64);

impl Counter {
    fn new(quota: u64) -> Self {
        Self(AtomicU64::new(quota))
    }

    fn text(&self) -> String {
        format!("{}\n", self.0.load(Ordering::Relaxed))
    }

    fn write(&self, data: &[u8]) -> usize {
        let size = data.len().min(21);
        // xt_quota2 always terminates buf[20], even when it accepted 21 bytes.
        let mut bytes = &data[..size.min(20)];
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        let base = if bytes.first() == Some(&b'0') {
            if bytes.len() > 2 && matches!(bytes[1], b'x' | b'X') && digit(bytes[2]).is_some() {
                bytes = &bytes[2..];
                16
            } else {
                8
            }
        } else {
            10
        };
        let mut quota = 0u64;
        for &b in bytes {
            let Some(d) = digit(b).filter(|&d| d < base) else {
                break;
            };
            // simple_strtoull discards the overflow indication.
            quota = quota
                .wrapping_mul(u64::from(base))
                .wrapping_add(u64::from(d));
        }
        self.0.store(quota, Ordering::Relaxed);
        size
    }
}

pub trait Nodes {
    fn create(&self, name: &[u8], counter: Arc<Counter>) -> Result<u32, i32>;
    fn remove(&self, id: u32);
}

impl Nodes for () {
    fn create(&self, _name: &[u8], _counter: Arc<Counter>) -> Result<u32, i32> {
        Ok(0)
    }
    fn remove(&self, _id: u32) {}
}

struct Named {
    counter: Arc<Counter>,
    refs: usize,
    node: u32,
}

impl Clone for Named {
    fn clone(&self) -> Self {
        Self {
            counter: self.counter.clone(),
            refs: self.refs,
            node: self.node,
        }
    }
}

#[derive(Default)]
pub struct Counters {
    named: HashMap<Vec<u8>, Named>,
}

impl Counters {
    #[cfg(test)]
    pub fn text(&self, name: &[u8]) -> Option<String> {
        self.named.get(name).map(|n| n.counter.text())
    }

    pub fn replace(&mut self, old: &[Spec], new: &[Spec], nodes: &dyn Nodes) -> Result<(), i32> {
        let mut next = self.named.clone();
        let mut created = Vec::new();
        for spec in new.iter().filter(|s| !s.name.is_empty()) {
            if let Some(named) = next.get_mut(&spec.name) {
                named.refs += 1;
            } else {
                let counter = Arc::new(Counter::new(spec.quota));
                let node = match nodes.create(&spec.name, counter.clone()) {
                    Ok(node) => node,
                    Err(e) => {
                        for node in created {
                            nodes.remove(node);
                        }
                        return Err(e);
                    }
                };
                created.push(node);
                next.insert(
                    spec.name.clone(),
                    Named {
                        counter,
                        refs: 1,
                        node,
                    },
                );
            }
        }
        for spec in old.iter().filter(|s| !s.name.is_empty()) {
            let named = next
                .get_mut(&spec.name)
                .expect("installed quota2 reference");
            named.refs -= 1;
            if named.refs == 0 {
                nodes.remove(named.node);
                next.remove(&spec.name);
            }
        }
        self.named = next;
        Ok(())
    }
}

pub struct ProcNodes<'a>(pub &'a Vfs);

impl Nodes for ProcNodes<'_> {
    fn create(&self, name: &[u8], counter: Arc<Counter>) -> Result<u32, i32> {
        static INO: AtomicU64 = AtomicU64::new(0x28000);
        let name = std::str::from_utf8(name).map_err(|_| libc::EINVAL)?;
        let attrs = NodeAttrs {
            path: format!("/proc/net/xt_quota/{name}"),
            link: None,
            mode: libc::S_IFREG | 0o644,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: 3,
            ino: INO.fetch_add(1, Ordering::Relaxed),
            size: 0,
        };
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(QuotaFile {
                counter: counter.clone(),
                text: Mutex::new(None),
                pending: Mutex::new(Vec::new()),
            }))
        };
        self.0
            .register(&attrs, Arc::new(open))
            .map_err(|_| libc::ENOMEM)
    }

    fn remove(&self, id: u32) {
        self.0.unregister(id);
    }
}

struct QuotaFile {
    counter: Arc<Counter>,
    text: Mutex<Option<String>>,
    pending: Mutex<Vec<u8>>,
}

impl File for QuotaFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let mut text = self.text.lock().expect("quota2 seq file");
        if pos == 0 || text.is_none() {
            *text = Some(self.counter.text());
        }
        Ok(crate::bootconfig::copy_text(
            text.as_ref().expect("quota text").as_bytes(),
            pos,
            out,
        ))
    }

    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        let mut pending = self.pending.lock().expect("quota2 write");
        let size = data.len().min(21 - pending.len());
        pending.extend_from_slice(&data[..size]);
        Ok(size)
    }

    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("quota2 write"));
        if result >= 0 {
            self.counter.write(&data);
        }
        result
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct FakeNodes {
        live: RefCell<HashMap<u32, (Vec<u8>, Arc<Counter>)>>,
        next: Cell<u32>,
        fail: Cell<bool>,
    }

    impl Nodes for FakeNodes {
        fn create(&self, name: &[u8], counter: Arc<Counter>) -> Result<u32, i32> {
            if self.fail.get() && name == b"fail" {
                return Err(libc::ENOMEM);
            }
            let id = self.next.get() + 1;
            self.next.set(id);
            self.live.borrow_mut().insert(id, (name.to_vec(), counter));
            Ok(id)
        }
        fn remove(&self, id: u32) {
            assert!(self.live.borrow_mut().remove(&id).is_some());
        }
    }

    fn spec(name: &[u8], quota: u64) -> Spec {
        Spec {
            name: name.to_vec(),
            quota,
        }
    }

    #[test]
    fn named_lifetime_shared_quota_and_replace_order() {
        let mut counters = Counters::default();
        let nodes = FakeNodes::default();
        let first = [
            spec(b"appos_q", 12345),
            spec(b"appos_q", 999),
            spec(b"", 42),
        ];
        counters.replace(&[], &first, &nodes).unwrap();
        assert_eq!(counters.named.len(), 1); // Anonymous matches have no node.
        assert_eq!(nodes.live.borrow().len(), 1);
        let named = &counters.named[b"appos_q".as_slice()];
        assert_eq!(named.refs, 2);
        assert_eq!(named.counter.text(), "12345\n");
        let counter = named.counter.clone();
        let id = named.node;
        counter.write(b"777\n");
        let second = [spec(b"appos_q", 999)];
        counters.replace(&first, &second, &nodes).unwrap();
        let named = &counters.named[b"appos_q".as_slice()];
        assert_eq!(named.refs, 1);
        assert_eq!(named.node, id);
        assert!(Arc::ptr_eq(&counter, &named.counter));
        assert_eq!(named.counter.text(), "777\n");
        counters.replace(&second, &[], &nodes).unwrap();
        assert!(counters.named.is_empty());
        assert!(nodes.live.borrow().is_empty());
        // An already-open file retains its counter after unlink.
        assert_eq!(counter.text(), "777\n");
        counters.replace(&[], &second, &nodes).unwrap();
        assert_eq!(
            counters.named[b"appos_q".as_slice()].counter.text(),
            "999\n"
        );
    }

    #[test]
    fn node_creation_failure_rolls_back_new_references_and_nodes() {
        let mut counters = Counters::default();
        let nodes = FakeNodes::default();
        let old = [spec(b"kept", 123)];
        counters.replace(&[], &old, &nodes).unwrap();
        let id = counters.named[b"kept".as_slice()].node;
        nodes.fail.set(true);
        let new = [spec(b"kept", 999), spec(b"new", 8), spec(b"fail", 9)];
        assert_eq!(counters.replace(&old, &new, &nodes), Err(libc::ENOMEM));
        assert_eq!(counters.named.len(), 1);
        assert_eq!(counters.named[b"kept".as_slice()].refs, 1);
        assert_eq!(counters.named[b"kept".as_slice()].counter.text(), "123\n");
        assert_eq!(nodes.live.borrow().len(), 1);
        assert!(nodes.live.borrow().contains_key(&id));
    }

    #[test]
    fn kernel_write_parsing_and_read_format() {
        let counter = Counter::new(u64::MAX);
        assert_eq!(counter.text(), "18446744073709551615\n");
        for (input, size, text) in [
            (b"777\n".as_slice(), 4, "777\n"),
            (b"0x10".as_slice(), 4, "16\n"),
            (b"010".as_slice(), 3, "8\n"),
            (
                b"1111111111111111111199999".as_slice(),
                21,
                "11111111111111111111\n",
            ),
            (b"abc".as_slice(), 3, "0\n"),
            (b"12stop".as_slice(), 6, "12\n"),
            (b"09".as_slice(), 2, "0\n"),
            (b"-1".as_slice(), 2, "0\n"),
            (b" 7".as_slice(), 2, "0\n"),
            (b"42\0bad".as_slice(), 6, "42\n"),
            (b"18446744073709551616".as_slice(), 20, "0\n"),
            (b"".as_slice(), 0, "0\n"),
        ] {
            assert_eq!(counter.write(input), size);
            assert_eq!(counter.text(), text);
        }
    }
}
