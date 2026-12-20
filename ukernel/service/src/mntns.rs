//! Mount namespaces are references to rows in one global table. Parent links retain
//! covered trees; creation order determines reachability without deleting old rows.
//! Peer groups and master group ids carry propagation across namespace boundaries.
//! Backings and paths are lexical data only: this module performs no I/O.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

pub type NsId = u32;
pub type MountId = u32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    Tree { key: String, payload: bool },
    Host { dir: String },
    Pass { prefix: String },
    Nodes,
}

impl Backing {
    pub fn sub(&self, rel: &str) -> Backing {
        let append = |base: &str| {
            if rel.is_empty() {
                base.to_owned()
            } else {
                format!("{}{rel}", base.trim_end_matches('/'))
            }
        };
        match self {
            Self::Tree { key, payload } => Self::Tree {
                key: append(key),
                payload: *payload,
            },
            Self::Host { dir } => Self::Host { dir: append(dir) },
            Self::Pass { prefix } => Self::Pass {
                prefix: append(prefix),
            },
            Self::Nodes => Self::Nodes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    pub dev: (u32, u32),
    pub source: String,
    pub fstype: String,
    pub flags: u64,
    pub backing: Backing,
    pub hidden: bool,
    /// Filesystem options `/proc/mounts` shows after the generic ones, each with its
    /// leading comma: a cgroup hierarchy's controllers.
    pub opts: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: MountId,
    pub parent: MountId,
    pub ns: NsId,
    pub dev: (u32, u32),
    pub source: String,
    pub target: String,
    pub root: String,
    pub fstype: String,
    pub flags: u64,
    pub backing: Backing,
    pub hidden: bool,
    pub opts: String,
    pub shared: u32,
    pub master: u32,
    pub unbindable: bool,
    pub order: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub added: Vec<MountId>,
    pub removed: Vec<Mount>,
    pub touched: Vec<NsId>,
    /// Mount table events exclude propagation-only changes and namespace bookkeeping.
    pub events: Vec<NsId>,
}

pub enum Propagation {
    Shared,
    Private,
    Slave,
    Unbindable,
}

struct Namespace {
    refs: u64,
    inode: u64,
}

pub struct MountTable {
    mounts: BTreeMap<MountId, Mount>,
    namespaces: BTreeMap<NsId, Namespace>,
    next_mount: MountId,
    next_ns: NsId,
    next_group: u32,
    next_order: u64,
}

const KEPT_FLAGS: u64 = MS_RDONLY
    | MS_NOSUID
    | MS_NODEV
    | MS_NOEXEC
    | MS_SYNCHRONOUS
    | MS_MANDLOCK
    | MS_DIRSYNC
    | MS_NOATIME
    | MS_NODIRATIME
    | MS_RELATIME;

fn join(base: &str, rel: &str) -> String {
    clean(&format!("{}{rel}", base.trim_end_matches('/')))
}

fn relative<'a>(path: &'a str, base: &str) -> &'a str {
    if base == "/" {
        if path == "/" {
            ""
        } else {
            path
        }
    } else {
        &path[base.len()..]
    }
}

impl MountTable {
    pub fn new(seed: MountSpec) -> (MountTable, NsId) {
        let root = Mount {
            id: 1,
            parent: 0,
            ns: 1,
            dev: seed.dev,
            source: seed.source,
            target: "/".into(),
            root: "/".into(),
            fstype: seed.fstype,
            flags: seed.flags & KEPT_FLAGS,
            backing: seed.backing,
            hidden: seed.hidden,
            opts: seed.opts,
            shared: 0,
            master: 0,
            unbindable: false,
            order: 1,
        };
        (
            Self {
                mounts: BTreeMap::from([(1, root)]),
                namespaces: BTreeMap::from([(
                    1,
                    Namespace {
                        refs: 1,
                        inode: 4026531840,
                    },
                )]),
                next_mount: 2,
                next_ns: 2,
                next_group: 1,
                next_order: 2,
            },
            1,
        )
    }

    fn group(&mut self) -> u32 {
        let group = self.next_group;
        self.next_group += 1;
        group
    }

    fn insert(&mut self, mut row: Mount) -> MountId {
        row.id = self.next_mount;
        self.next_mount += 1;
        row.order = self.next_order;
        self.next_order += 1;
        let id = row.id;
        self.mounts.insert(id, row);
        id
    }

    // Comparing rows includes master handoffs in namespaces outside the operation.
    fn change(&self, before: BTreeMap<MountId, Mount>) -> Change {
        let mut change = Change::default();
        let mut touched = BTreeSet::new();
        let mut events = BTreeSet::new();
        for row in self.mounts.values() {
            if before.get(&row.id) != Some(row) {
                touched.insert(row.ns);
                // Propagation flags change mountinfo, but do not bump ns->event.
                let without_propagation = |row: &Mount| {
                    let mut row = row.clone();
                    row.shared = 0;
                    row.master = 0;
                    row.unbindable = false;
                    row
                };
                if before.get(&row.id).map(without_propagation)
                    != Some(without_propagation(row))
                {
                    events.insert(row.ns);
                }
            }
            if !before.contains_key(&row.id) {
                change.added.push(row.id);
            }
        }
        for row in before.into_values() {
            if !self.mounts.contains_key(&row.id) {
                touched.insert(row.ns);
                events.insert(row.ns);
                change.removed.push(row);
            }
        }
        change.added.sort_by_key(|id| self.mounts[id].order);
        change.removed.sort_by_key(|m| m.order);
        change.touched = touched.into_iter().collect();
        change.events = events.into_iter().collect();
        change
    }

    pub fn clone_ns(&mut self, from: NsId) -> Result<(NsId, Change), i32> {
        if !self.exists(from) {
            return Err(libc::EINVAL);
        }
        let before = self.mounts.clone();
        let ns = self.next_ns;
        self.next_ns += 1;
        self.namespaces.insert(
            ns,
            Namespace {
                refs: 1,
                inode: 4026531839 + u64::from(ns),
            },
        );
        let rows: Vec<_> = self.rows(from).into_iter().cloned().collect();
        let mut ids = BTreeMap::from([(0, 0)]);
        for mut row in rows.clone() {
            let old = row.id;
            row.ns = ns;
            ids.insert(old, self.insert(row));
        }
        // A move can make the parent younger than its child, so remap after copying.
        for row in rows {
            if let Some(copy) = self.mounts.get_mut(&ids[&row.id]) {
                copy.parent = ids[&row.parent];
            }
        }
        let mut change = self.change(before);
        // Copying a namespace does not touch_mnt_namespace.
        change.events.clear();
        Ok((ns, change))
    }

    pub fn ns_ref(&mut self, ns: NsId) {
        if let Some(state) = self.namespaces.get_mut(&ns) {
            state.refs += 1;
        }
    }

    pub fn ns_unref(&mut self, ns: NsId) -> Change {
        let Some(state) = self.namespaces.get_mut(&ns) else {
            return Change::default();
        };
        state.refs -= 1;
        if state.refs != 0 {
            return Change::default();
        }
        self.namespaces.remove(&ns);
        let before = self.mounts.clone();
        let ids: Vec<_> = self.rows(ns).iter().map(|m| m.id).collect();
        for id in ids {
            self.remove(id);
        }
        let mut change = self.change(before);
        // Dropping rows and handing off masters is namespace bookkeeping only.
        change.events.clear();
        change
    }

    pub fn exists(&self, ns: NsId) -> bool {
        self.namespaces.contains_key(&ns)
    }
    pub fn inode(&self, ns: NsId) -> u64 {
        self.namespaces.get(&ns).map_or(0, |n| n.inode)
    }
    pub fn get(&self, id: MountId) -> Option<&Mount> {
        self.mounts.get(&id)
    }

    pub fn rows(&self, ns: NsId) -> Vec<&Mount> {
        let mut rows: Vec<_> = self.mounts.values().filter(|m| m.ns == ns).collect();
        rows.sort_by_key(|m| m.order);
        rows
    }

    pub fn visible(&self, ns: NsId) -> Vec<&Mount> {
        let rows = self.rows(ns);
        rows.iter()
            .copied()
            .filter(|r| {
                !rows
                    .iter()
                    .any(|s| s.order > r.order && is_under(&r.target, &s.target))
            })
            .collect()
    }

    pub fn find(&self, ns: NsId, path: &str) -> Option<&Mount> {
        Self::find_in(&self.visible(ns), path)
    }

    pub fn at(&self, ns: NsId, target: &str) -> Option<&Mount> {
        Self::at_in(&self.visible(ns), target)
    }

    /// `find` and `at` over a `visible` already taken: one walk serves many paths (M4-03).
    pub fn find_in<'a>(visible: &[&'a Mount], path: &str) -> Option<&'a Mount> {
        visible.iter().copied().filter(|m| is_under(path, &m.target)).max_by_key(|m| m.target.len())
    }

    pub fn at_in<'a>(visible: &[&'a Mount], target: &str) -> Option<&'a Mount> {
        visible.iter().copied().find(|m| m.target == target)
    }

    pub fn has_children(&self, id: MountId) -> bool {
        self.mounts.values().any(|m| m.parent == id)
    }

    fn subtree(&self, id: MountId) -> Vec<Mount> {
        let mut rows = Vec::new();
        let mut pending = vec![id];
        while let Some(id) = pending.pop() {
            let Some(row) = self.get(id) else { continue };
            rows.push(row.clone());
            let mut children: Vec<_> = self.mounts.values().filter(|m| m.parent == id).collect();
            children.sort_by_key(|m| m.order);
            pending.extend(children.into_iter().rev().map(|m| m.id));
        }
        rows
    }

    fn leave_group(&mut self, id: MountId) {
        let Some(old) = self.get(id).cloned() else {
            return;
        };
        if let Some(row) = self.mounts.get_mut(&id) {
            row.shared = 0;
        }
        if old.shared != 0 && !self.mounts.values().any(|m| m.shared == old.shared) {
            for row in self.mounts.values_mut() {
                if row.master == old.shared {
                    row.master = old.master;
                }
            }
        }
    }

    fn remove(&mut self, id: MountId) {
        self.leave_group(id);
        self.mounts.remove(&id);
    }

    // Snapshot destinations before insertion so a propagation never visits its own copies.
    fn destinations(&self, parent: &Mount) -> Vec<(Mount, u32)> {
        if parent.shared == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for m in self
            .mounts
            .values()
            .filter(|m| m.shared == parent.shared && m.id != parent.id)
        {
            out.push((m.clone(), 0));
        }
        let mut seen = BTreeSet::from([parent.shared]);
        let mut groups = VecDeque::from([parent.shared]);
        while let Some(group) = groups.pop_front() {
            for row in self.mounts.values().filter(|m| m.master == group) {
                out.push((row.clone(), group));
                if row.shared != 0 && seen.insert(row.shared) {
                    groups.push_back(row.shared);
                }
            }
        }
        out
    }

    fn translated(parent: &Mount, target: &str, dest: &Mount) -> Option<String> {
        let inner = join(&parent.root, relative(target, &parent.target));
        is_under(&inner, &dest.root).then(|| join(&dest.target, relative(&inner, &dest.root)))
    }

    fn attach(&mut self, parent: &Mount, mut tree: Vec<Mount>, moving: bool) {
        let destinations = self.destinations(parent);
        if parent.shared != 0 {
            for row in &mut tree {
                if row.shared == 0 {
                    row.shared = self.group();
                }
                row.unbindable = false;
            }
        }
        let target = tree[0].target.clone();
        let mut ids = BTreeMap::new();
        for (i, row) in tree.iter().enumerate() {
            let mut copy = row.clone();
            copy.parent = if i == 0 { parent.id } else { ids[&row.parent] };
            let id = if moving {
                self.mounts.insert(copy.id, copy);
                row.id
            } else {
                self.insert(copy)
            };
            ids.insert(row.id, id);
        }
        let mut templates = BTreeMap::from([(parent.shared, tree.clone())]);
        for (dest, upstream) in destinations {
            let Some(new_target) = Self::translated(parent, &target, &dest) else {
                continue;
            };
            let mut copies = if upstream == 0 {
                tree.clone()
            } else if dest.shared != 0 && templates.contains_key(&dest.shared) {
                templates[&dest.shared].clone()
            } else {
                // A narrower intermediate root can skip the event while its slaves
                // still receive it from the closest ancestor that did receive it.
                let mut group = upstream;
                while group != 0 && !templates.contains_key(&group) {
                    group = self
                        .mounts
                        .values()
                        .find(|m| m.shared == group)
                        .map_or(0, |m| m.master);
                }
                let source = templates.get(&group).unwrap_or(&tree);
                let mut copies = source.clone();
                for (copy, src) in copies.iter_mut().zip(source) {
                    copy.master = src.shared;
                    copy.shared = if dest.shared != 0 { self.group() } else { 0 };
                }
                copies
            };
            if dest.shared != 0 {
                templates.insert(dest.shared, copies.clone());
            }
            let mut ids = BTreeMap::new();
            for (i, copy) in copies.iter_mut().enumerate() {
                let old_id = copy.id;
                copy.ns = dest.ns;
                copy.target = join(&new_target, relative(&copy.target, &target));
                copy.parent = if i == 0 { dest.id } else { ids[&copy.parent] };
                let id = self.insert(copy.clone());
                ids.insert(old_id, id);
            }
        }
    }

    pub fn mount(&mut self, ns: NsId, target: &str, spec: MountSpec) -> Result<Change, i32> {
        let target = clean(target);
        let parent = self.find(ns, &target).cloned().ok_or(libc::EINVAL)?;
        let before = self.mounts.clone();
        let row = Mount {
            id: 0,
            parent: 0,
            ns,
            target,
            root: "/".into(),
            dev: spec.dev,
            source: spec.source,
            fstype: spec.fstype,
            flags: spec.flags & KEPT_FLAGS,
            backing: spec.backing,
            hidden: spec.hidden,
            opts: spec.opts,
            shared: 0,
            master: 0,
            unbindable: false,
            order: 0,
        };
        self.attach(&parent, vec![row], false);
        Ok(self.change(before))
    }

    pub fn bind(
        &mut self,
        ns: NsId,
        source: &str,
        target: &str,
        recursive: bool,
    ) -> Result<Change, i32> {
        let src = self.find(ns, source).cloned().ok_or(libc::EINVAL)?;
        if src.unbindable {
            return Err(libc::EINVAL);
        }
        let parent = self.find(ns, target).cloned().ok_or(libc::EINVAL)?;
        let mut root = src.clone();
        let rel = relative(source, &src.target);
        root.backing = src.backing.sub(rel);
        root.root = join(&src.root, rel);
        root.target = target.to_owned();
        let mut tree = vec![root];
        if recursive {
            let mut included = BTreeSet::from([src.id]);
            for mut row in self.subtree(src.id).into_iter().filter(|m| m.id != src.id) {
                if row.unbindable
                    || !included.contains(&row.parent)
                    || !is_under(&row.target, source)
                {
                    continue;
                }
                included.insert(row.id);
                row.target = join(target, relative(&row.target, source));
                tree.push(row);
            }
        }
        let before = self.mounts.clone();
        self.attach(&parent, tree, false);
        Ok(self.change(before))
    }

    pub fn umount(&mut self, ns: NsId, target: &str, detach: bool) -> Result<Change, i32> {
        let row = self.at(ns, target).cloned().ok_or(libc::EINVAL)?;
        if row.parent == 0 {
            return Err(libc::EBUSY);
        }
        if !detach && self.has_children(row.id) {
            return Err(libc::EBUSY);
        }
        let before = self.mounts.clone();
        let mut removed: BTreeSet<_> = self.subtree(row.id).iter().map(|m| m.id).collect();
        // Leaves first allow a propagated subtree to become eligible as its children go.
        loop {
            let count = removed.len();
            let candidates: Vec<_> = removed
                .iter()
                .filter_map(|id| self.get(*id).cloned())
                .collect();
            for row in candidates.into_iter().rev() {
                let Some(parent) = self.get(row.parent) else {
                    continue;
                };
                for (dest, _) in self.destinations(parent) {
                    let Some(target) = Self::translated(parent, &row.target, &dest) else {
                        continue;
                    };
                    let children: Vec<_> = self
                        .mounts
                        .values()
                        .filter(|m| m.parent == dest.id && m.target == target)
                        .collect();
                    if children.len() == 1 {
                        let child = children[0];
                        if !self
                            .mounts
                            .values()
                            .any(|m| m.parent == child.id && !removed.contains(&m.id))
                        {
                            removed.insert(child.id);
                        }
                    }
                }
            }
            if removed.len() == count {
                break;
            }
        }
        for id in removed {
            self.remove(id);
        }
        Ok(self.change(before))
    }

    pub fn set_propagation(
        &mut self,
        ns: NsId,
        target: &str,
        kind: Propagation,
        recursive: bool,
    ) -> Result<Change, i32> {
        let root = self.at(ns, target).cloned().ok_or(libc::EINVAL)?;
        let rows = if recursive {
            self.subtree(root.id)
        } else {
            vec![root]
        };
        let before = self.mounts.clone();
        for old in rows {
            let Some(current) = self.get(old.id).cloned() else {
                continue;
            };
            let (shared, master, unbindable) = match kind {
                Propagation::Shared => (
                    if current.shared == 0 {
                        self.group()
                    } else {
                        current.shared
                    },
                    current.master,
                    false,
                ),
                Propagation::Slave => {
                    let peer = current.shared != 0
                        && self
                            .mounts
                            .values()
                            .any(|m| m.id != current.id && m.shared == current.shared);
                    self.leave_group(current.id);
                    (
                        0,
                        if peer { current.shared } else { current.master },
                        current.unbindable,
                    )
                }
                Propagation::Private | Propagation::Unbindable => {
                    self.leave_group(current.id);
                    (0, 0, matches!(kind, Propagation::Unbindable))
                }
            };
            if let Some(row) = self.mounts.get_mut(&current.id) {
                row.shared = shared;
                row.master = master;
                row.unbindable = unbindable;
            }
        }
        Ok(self.change(before))
    }

    pub fn remount(
        &mut self,
        ns: NsId,
        target: &str,
        flags: u64,
        bind_only: bool,
    ) -> Result<Change, i32> {
        let row = self.at(ns, target).cloned().ok_or(libc::EINVAL)?;
        let before = self.mounts.clone();
        for m in self.mounts.values_mut() {
            if if bind_only {
                m.id == row.id
            } else {
                m.dev == row.dev
            } {
                m.flags = flags & KEPT_FLAGS;
            }
        }
        Ok(self.change(before))
    }

    pub fn move_mount(&mut self, ns: NsId, source: &str, target: &str) -> Result<Change, i32> {
        let row = self.at(ns, source).cloned().ok_or(libc::EINVAL)?;
        if row.parent == 0 || self.get(row.parent).is_some_and(|m| m.shared != 0) {
            return Err(libc::EINVAL);
        }
        let parent = self.find(ns, target).cloned().ok_or(libc::EINVAL)?;
        let tree = self.subtree(row.id);
        if tree.iter().any(|m| m.id == parent.id) {
            return Err(libc::ELOOP);
        }
        if parent.shared != 0 && tree.iter().any(|m| m.unbindable) {
            return Err(libc::EINVAL);
        }
        let before = self.mounts.clone();
        let mut moved = tree;
        for m in &mut moved {
            m.target = join(target, relative(&m.target, source));
        }
        self.attach(&parent, moved, true);
        Ok(self.change(before))
    }
}
pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_SYNCHRONOUS: u64 = 16;
pub const MS_REMOUNT: u64 = 32;
pub const MS_MANDLOCK: u64 = 64;
pub const MS_DIRSYNC: u64 = 128;
pub const MS_NOATIME: u64 = 1024;
pub const MS_NODIRATIME: u64 = 2048;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
pub const MS_RELATIME: u64 = 1 << 21;
pub const MS_MGC_MASK: u64 = 0xffff_0000;
pub const MS_MGC_VAL: u64 = 0xc0ed_0000;
/// Propagation changes: `MS_UNBINDABLE|MS_PRIVATE|MS_SLAVE|MS_SHARED`.
pub const MS_PROPAGATION: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);

pub const MS_REC: u64 = 1 << 14;
pub const MS_UNBINDABLE: u64 = 1 << 17;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MS_SLAVE: u64 = 1 << 19;
pub const MS_SHARED: u64 = 1 << 20;
/// `path` with `.`, `..` and repeated slashes gone, lexically. `path` is absolute.
pub fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        return "/".into();
    }
    let mut out = String::with_capacity(path.len());
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    out
}

fn is_under(path: &str, target: &str) -> bool {
    target == "/"
        || path == target
        || (path.starts_with(target) && path.as_bytes().get(target.len()) == Some(&b'/'))
}

/// `seq_path`'s escapes.
fn mangle(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            ' ' | '\t' | '\n' | '\\' => {
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            _ => out.push(c),
        }
    }
}

/// AVD truth: research/capture/avd-api34-20261105-193305/{mountinfo-init,mounts}.txt.
/// For types absent there, follow SELinux's selinux_is_sblabel_mnt rules: xattr
/// filesystems, transition filesystems, and the special genfs label-supporting types.
/// Other genfs mounts (including proc, cgroup, and fuse) do not advertise seclabel.
fn has_seclabel(fstype: &str) -> bool {
    matches!(
        fstype,
        "ext4" | "erofs" | "f2fs" | "overlay"
            | "tmpfs" | "devpts" | "ramfs" | "mqueue"
            | "sysfs" | "pstore" | "debugfs" | "tracefs" | "rootfs"
    )
}

/// `sb_opts`, then `mnt_opts`, each with its leading comma. Two different orders of the
/// same words is why `mountinfo` and `mounts` read differently: see fs/proc_namespace.c.
fn sb_opts(out: &mut String, fstype: &str, flags: u64) {
    if flags & MS_SYNCHRONOUS != 0 {
        out.push_str(",sync");
    }
    if flags & MS_DIRSYNC != 0 {
        out.push_str(",dirsync");
    }
    if flags & MS_MANDLOCK != 0 {
        out.push_str(",mand");
    }
    if has_seclabel(fstype) {
        out.push_str(",seclabel");
    }
}

fn mnt_opts(out: &mut String, flags: u64) {
    for (bit, name) in [
        (MS_NOSUID, ",nosuid"),
        (MS_NODEV, ",nodev"),
        (MS_NOEXEC, ",noexec"),
        (MS_NOATIME, ",noatime"),
        (MS_NODIRATIME, ",nodiratime"),
        (MS_RELATIME, ",relatime"),
    ] {
        if flags & bit != 0 {
            out.push_str(name);
        }
    }
}

fn ro_rw(flags: u64) -> &'static str {
    if flags & MS_RDONLY != 0 {
        "ro"
    } else {
        "rw"
    }
}

impl MountTable {
    /// `/proc/mounts`: fs/proc_namespace.c, `show_vfsmnt`.
    /// The namespace starts over from `seed`, as its root row, with nothing mounted on it.
    /// The instance's root is only known once its first guest says what it runs on.
    pub fn reseed(&mut self, ns: NsId, seed: MountSpec) -> Change {
        let mut change = Change::default();
        let ids: Vec<MountId> = self.rows(ns).iter().filter(|m| m.parent != 0).map(|m| m.id).collect();
        for id in ids {
            if let Some(row) = self.mounts.remove(&id) {
                change.removed.push(row);
            }
        }
        if let Some(root) = self.mounts.values_mut().find(|m| m.ns == ns && m.parent == 0) {
            root.dev = seed.dev;
            root.source = seed.source;
            root.fstype = seed.fstype;
            root.flags = seed.flags;
            root.backing = seed.backing;
            root.hidden = seed.hidden;
            root.opts = seed.opts;
        }
        change.touched.push(ns);
        change.events = vec![ns];
        change
    }

    pub fn render_mounts(&self, ns: NsId) -> String {
        let mut out = String::new();
        for m in self.rows(ns).into_iter().filter(|m| !m.hidden) {
            mangle(&mut out, &m.source);
            out.push(' ');
            mangle(&mut out, &m.target);
            out.push(' ');
            mangle(&mut out, &m.fstype);
            out.push(' ');
            out.push_str(ro_rw(m.flags));
            sb_opts(&mut out, &m.fstype, m.flags);
            mnt_opts(&mut out, m.flags);
            // show_vfsmnt: the filesystem's own options come after the mount's.
            out.push_str(&m.opts);
            out.push_str(" 0 0\n");
        }
        out
    }

    /// `/proc/self/mountinfo`: fs/proc_namespace.c, `show_mountinfo`.
    pub fn render_mountinfo(&self, ns: NsId) -> String {
        let mut out = String::new();
        for m in self.rows(ns).into_iter().filter(|m| !m.hidden) {
            let _ = write!(out, "{} {} {}:{} ", m.id, m.parent, m.dev.0, m.dev.1);
            mangle(&mut out, &m.root);
            out.push(' ');
            mangle(&mut out, &m.target);
            out.push(' ');
            out.push_str(ro_rw(m.flags));
            mnt_opts(&mut out, m.flags);
            if m.shared != 0 {
                let _ = write!(out, " shared:{}", m.shared);
            }
            if m.master != 0 {
                let _ = write!(out, " master:{}", m.master);
            }
            if m.unbindable {
                out.push_str(" unbindable");
            }
            out.push_str(" - ");
            mangle(&mut out, &m.fstype);
            out.push(' ');
            mangle(&mut out, &m.source);
            out.push(' ');
            out.push_str(ro_rw(m.flags));
            sb_opts(&mut out, &m.fstype, m.flags);
            out.push_str(&m.opts);
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APEX_FLAGS: u64 = MS_NOATIME | MS_NODEV | MS_DIRSYNC | MS_RDONLY;

    fn spec() -> MountSpec {
        MountSpec {
            dev: (7, 72),
            source: "/dev/block/loop9".into(),
            fstype: "ext4".into(),
            flags: APEX_FLAGS,
            backing: Backing::Tree {
                key: "/apex/a.b@1".into(),
                payload: true,
            },
            hidden: false,
            opts: String::new(),
        }
    }

    fn table() -> (MountTable, NsId) {
        let mut root = spec();
        root.dev = (0, 1);
        root.source = "/dev/root".into();
        root.backing = Backing::Pass {
            prefix: String::new(),
        };
        MountTable::new(root)
    }

    fn shared() -> (MountTable, NsId) {
        let (mut t, ns) = table();
        t.set_propagation(ns, "/", Propagation::Shared, true)
            .unwrap();
        (t, ns)
    }

    fn present(t: &MountTable, ns: NsId, path: &str) -> MountId {
        t.at(ns, path)
            .unwrap_or_else(|| panic!("missing {ns}:{path}\n{}", t.render_mountinfo(ns)))
            .id
    }

    #[test]
    fn mount_table_events() {
        let (mut t, a) = table();
        assert_eq!(t.mount(a, "/a", spec()).unwrap().events, vec![a]);
        assert_eq!(
            t.remount(a, "/a", MS_NOEXEC, true).unwrap().events,
            vec![a]
        );
        assert_eq!(t.move_mount(a, "/a", "/b").unwrap().events, vec![a]);
        assert_eq!(t.umount(a, "/b", false).unwrap().events, vec![a]);
        assert_eq!(t.reseed(a, spec()).events, vec![a]);
    }

    #[test]
    fn propagation_changes_have_no_events() {
        let (mut t, a) = table();
        t.mount(a, "/a", spec()).unwrap();
        for kind in [
            Propagation::Shared,
            Propagation::Private,
            Propagation::Shared,
            Propagation::Slave,
            Propagation::Unbindable,
        ] {
            let change = t.set_propagation(a, "/a", kind, false).unwrap();
            assert_eq!(change.touched, vec![a]);
            assert!(change.events.is_empty());
        }
    }

    #[test]
    fn init_setup_mount_namespaces() {
        let (mut t, bootstrap) = table();
        t.mount(bootstrap, "/apex", spec()).unwrap();
        t.mount(bootstrap, "/linkerconfig", spec()).unwrap();
        t.set_propagation(bootstrap, "/", Propagation::Shared, true)
            .unwrap();
        t.set_propagation(bootstrap, "/apex", Propagation::Private, false)
            .unwrap();
        t.set_propagation(bootstrap, "/linkerconfig", Propagation::Private, false)
            .unwrap();
        t.bind(bootstrap, "/mnt/user", "/mnt/installer", true)
            .unwrap();
        t.bind(bootstrap, "/mnt/user", "/mnt/androidwritable", true)
            .unwrap();
        for path in ["/mnt/installer", "/mnt/androidwritable"] {
            t.set_propagation(bootstrap, path, Propagation::Slave, false)
                .unwrap();
        }
        for path in ["/mnt/installer", "/mnt/androidwritable"] {
            t.set_propagation(bootstrap, path, Propagation::Shared, false)
                .unwrap();
        }
        let (default, change) = t.clone_ns(bootstrap).unwrap();
        assert_eq!(change.touched, vec![default]);
        assert!(change.events.is_empty());
        let change = t.mount(bootstrap, "/mnt/user/0", spec()).unwrap();
        assert_eq!(change.added.len(), 6);
        assert_eq!(change.touched, vec![bootstrap, default]);
        for ns in [bootstrap, default] {
            for path in ["/mnt/user/0", "/mnt/installer/0", "/mnt/androidwritable/0"] {
                present(&t, ns, path);
            }
            let installer = t.at(ns, "/mnt/installer/0").unwrap();
            assert_ne!(installer.master, 0);
            assert_ne!(installer.shared, 0);
        }
        t.mount(bootstrap, "/mnt/installer/extra", spec()).unwrap();
        for ns in [bootstrap, default] {
            present(&t, ns, "/mnt/installer/extra");
            assert!(t.at(ns, "/mnt/user/extra").is_none());
            assert!(t.at(ns, "/mnt/androidwritable/extra").is_none());
        }
        assert_eq!(
            t.mount(bootstrap, "/apex/runtime", spec()).unwrap().touched,
            vec![bootstrap]
        );
        assert!(t.at(default, "/apex/runtime").is_none());
        t.mount(default, "/linkerconfig/default", spec()).unwrap();
        assert!(t.at(bootstrap, "/linkerconfig/default").is_none());
        for ns in [bootstrap, default] {
            let text = t.render_mountinfo(ns);
            assert!(text.contains(" shared:"));
            assert!(text.contains(" master:"));
        }
    }

    #[test]
    fn unshare_slave_direction() {
        let (mut t, parent) = shared();
        t.mount(parent, "/existing", spec()).unwrap();
        let (child, _) = t.clone_ns(parent).unwrap();
        t.set_propagation(child, "/", Propagation::Slave, true)
            .unwrap();
        t.mount(parent, "/down", spec()).unwrap();
        present(&t, child, "/down");
        t.mount(child, "/local", spec()).unwrap();
        assert!(t.at(parent, "/local").is_none());
        assert_eq!(
            t.umount(child, "/down", false).unwrap().touched,
            vec![child]
        );
        present(&t, parent, "/down");
        t.umount(parent, "/existing", false).unwrap();
        assert!(t.at(child, "/existing").is_none());
    }

    #[test]
    fn private_stops_propagation() {
        let (mut t, a) = shared();
        let (b, _) = t.clone_ns(a).unwrap();
        t.set_propagation(b, "/", Propagation::Private, true)
            .unwrap();
        t.mount(a, "/one", spec()).unwrap();
        assert_eq!(t.mount(b, "/two", spec()).unwrap().events, vec![b]);
        assert!(t.at(b, "/one").is_none());
        assert!(t.at(a, "/two").is_none());
    }

    #[test]
    fn peers_propagate_both_ways() {
        let (mut t, a) = shared();
        let (b, _) = t.clone_ns(a).unwrap();
        let (c, _) = t.clone_ns(b).unwrap();
        for (ns, path) in [(a, "/one"), (b, "/two"), (c, "/three")] {
            let change = t.mount(ns, path, spec()).unwrap();
            assert_eq!(change.touched, vec![a, b, c]);
            assert_eq!(change.events, vec![a, b, c]);
            let group = t.at(ns, path).unwrap().shared;
            for peer in [a, b, c] {
                assert_eq!(t.at(peer, path).unwrap().shared, group);
            }
        }
        assert_eq!(t.umount(b, "/one", false).unwrap().removed.len(), 3);
        for ns in [a, b, c] {
            assert!(t.at(ns, "/one").is_none());
        }
    }

    #[test]
    fn slave_of_vanished_group_inherits_master() {
        let (mut t, a) = shared();
        t.bind(a, "/", "/middle", false).unwrap();
        t.set_propagation(a, "/middle", Propagation::Slave, false)
            .unwrap();
        t.set_propagation(a, "/middle", Propagation::Shared, false)
            .unwrap();
        let middle = present(&t, a, "/middle");
        let group = t.get(middle).unwrap().shared;
        let master = t.get(middle).unwrap().master;
        t.bind(a, "/middle", "/leaf", false).unwrap();
        t.set_propagation(a, "/leaf", Propagation::Slave, false)
            .unwrap();
        assert_eq!(t.at(a, "/leaf").unwrap().master, group);
        t.set_propagation(a, "/middle", Propagation::Private, false)
            .unwrap();
        assert_eq!(t.at(a, "/leaf").unwrap().master, master);
        t.set_propagation(a, "/", Propagation::Private, false)
            .unwrap();
        assert_eq!(t.at(a, "/leaf").unwrap().master, 0);
    }

    #[test]
    fn shared_and_slave() {
        let (mut t, a) = shared();
        let (b, _) = t.clone_ns(a).unwrap();
        t.set_propagation(b, "/", Propagation::Slave, true).unwrap();
        t.set_propagation(b, "/", Propagation::Shared, true)
            .unwrap();
        let (c, _) = t.clone_ns(b).unwrap();
        let (d, _) = t.clone_ns(c).unwrap();
        t.set_propagation(d, "/", Propagation::Slave, true).unwrap();
        t.set_propagation(d, "/", Propagation::Shared, true)
            .unwrap();
        t.mount(a, "/down", spec()).unwrap();
        let upstream = t.at(a, "/down").unwrap().shared;
        let middle = t.at(b, "/down").unwrap().shared;
        assert_eq!(t.at(c, "/down").unwrap().shared, middle);
        assert_eq!(t.at(b, "/down").unwrap().master, upstream);
        assert_eq!(t.at(d, "/down").unwrap().master, middle);
        assert_ne!(t.at(d, "/down").unwrap().shared, middle);
        t.mount(b, "/side", spec()).unwrap();
        present(&t, c, "/side");
        present(&t, d, "/side");
        assert!(t.at(a, "/side").is_none());
        t.umount(c, "/down", false).unwrap();
        present(&t, a, "/down");
        for ns in [b, c, d] {
            assert!(t.at(ns, "/down").is_none());
        }
    }

    #[test]
    fn covered_row_comes_back() {
        let (mut t, ns) = table();
        let first = t.mount(ns, "/a/b", spec()).unwrap().added[0];
        let cover = t.mount(ns, "/a", spec()).unwrap().added[0];
        assert!(t.at(ns, "/a/b").is_none());
        assert_eq!(t.find(ns, "/a/b/file").unwrap().id, cover);
        assert!(t.rows(ns).iter().any(|m| m.id == first));
        assert!(t.render_mountinfo(ns).contains(" /a/b "));
        t.umount(ns, "/a", false).unwrap();
        assert_eq!(present(&t, ns, "/a/b"), first);
        t.umount(ns, "/a/b", false).unwrap();
        let a = t.mount(ns, "/a", spec()).unwrap().added[0];
        let b = t.mount(ns, "/a/b", spec()).unwrap().added[0];
        assert_eq!(present(&t, ns, "/a"), a);
        assert_eq!(present(&t, ns, "/a/b"), b);
        let top = t.mount(ns, "/a/b", spec()).unwrap().added[0];
        assert_eq!(present(&t, ns, "/a/b"), top);
        t.umount(ns, "/a/b", false).unwrap();
        assert_eq!(present(&t, ns, "/a/b"), b);
    }

    #[test]
    fn bind_subdir_propagation_skips_outside_root() {
        let (mut t, ns) = shared();
        t.mount(ns, "/src", spec()).unwrap();
        t.bind(ns, "/src/inside", "/view", false).unwrap();
        let view = t.at(ns, "/view").unwrap();
        assert_eq!(view.root, "/inside");
        assert_eq!(
            view.backing,
            Backing::Tree {
                key: "/apex/a.b@1/inside".into(),
                payload: true
            }
        );
        t.mount(ns, "/src/outside/new", spec()).unwrap();
        assert!(t.at(ns, "/view/new").is_none());
        t.mount(ns, "/src/inside/new", spec()).unwrap();
        present(&t, ns, "/view/new");
        t.mount(ns, "/view/back", spec()).unwrap();
        present(&t, ns, "/src/inside/back");
        t.umount(ns, "/view/back", false).unwrap();
        assert!(t.at(ns, "/src/inside/back").is_none());
    }

    #[test]
    fn recursive_bind_copies_children_and_skips_unbindable() {
        let (mut t, ns) = table();
        t.mount(ns, "/src", spec()).unwrap();
        t.mount(ns, "/src/sub", spec()).unwrap();
        t.mount(ns, "/src/skip", spec()).unwrap();
        t.mount(ns, "/src/skip/deep", spec()).unwrap();
        t.set_propagation(ns, "/src/skip", Propagation::Unbindable, false)
            .unwrap();
        let change = t.bind(ns, "/src", "/dst", true).unwrap();
        assert_eq!(change.added.len(), 2);
        present(&t, ns, "/dst/sub");
        assert!(t.at(ns, "/dst/skip").is_none());
        assert!(t.at(ns, "/dst/skip/deep").is_none());
        t.bind(ns, "/src", "/single", false).unwrap();
        assert!(t.at(ns, "/single/sub").is_none());
        t.bind(ns, "/src/sub/no-file-check", "/part", true).unwrap();
        assert_eq!(t.at(ns, "/part").unwrap().root, "/no-file-check");
        t.set_propagation(ns, "/", Propagation::Shared, false)
            .unwrap();
        let (other, _) = t.clone_ns(ns).unwrap();
        let change = t.bind(ns, "/src", "/propagated", true).unwrap();
        assert_eq!(change.added.len(), 4);
        for n in [ns, other] {
            present(&t, n, "/propagated/sub");
            assert!(t.at(n, "/propagated/skip").is_none());
        }
        assert_eq!(
            t.at(ns, "/propagated/sub").unwrap().shared,
            t.at(other, "/propagated/sub").unwrap().shared
        );
    }

    #[test]
    fn unbindable_source_is_einval() {
        let (mut t, ns) = table();
        t.mount(ns, "/src", spec()).unwrap();
        t.set_propagation(ns, "/src", Propagation::Unbindable, false)
            .unwrap();
        for recursive in [false, true] {
            assert_eq!(t.bind(ns, "/src/sub", "/dst", recursive), Err(libc::EINVAL));
        }
        let (other, _) = t.clone_ns(ns).unwrap();
        assert!(t.at(other, "/src").unwrap().unbindable);
        assert!(t.render_mountinfo(other).contains(" unbindable - "));
        t.set_propagation(ns, "/src", Propagation::Shared, false)
            .unwrap();
        assert!(!t.at(ns, "/src").unwrap().unbindable);
    }

    #[test]
    fn umount_errors() {
        let (mut t, ns) = table();
        assert_eq!(t.umount(ns, "/missing", false), Err(libc::EINVAL));
        assert_eq!(t.umount(ns, "/", true), Err(libc::EBUSY));
        t.mount(ns, "/a", spec()).unwrap();
        t.mount(ns, "/a/b", spec()).unwrap();
        t.mount(ns, "/a/b/c", spec()).unwrap();
        assert_eq!(t.umount(ns, "/a", false), Err(libc::EBUSY));
        let change = t.umount(ns, "/a", true).unwrap();
        assert_eq!(change.removed.len(), 3);
        assert_eq!(change.touched, vec![ns]);
        assert_eq!(t.rows(ns).len(), 1);
    }

    #[test]
    fn propagated_umount_preserves_busy_peer() {
        let (mut t, a) = shared();
        t.mount(a, "/a", spec()).unwrap();
        let (b, _) = t.clone_ns(a).unwrap();
        t.set_propagation(b, "/a", Propagation::Private, false)
            .unwrap();
        t.mount(b, "/a/child", spec()).unwrap();
        assert_eq!(t.umount(a, "/a", false).unwrap().removed.len(), 1);
        present(&t, b, "/a");
        present(&t, b, "/a/child");
    }

    #[test]
    fn ns_lifetime() {
        let (mut t, a) = shared();
        let mut hidden = spec();
        hidden.hidden = true;
        t.mount(a, "/hidden", hidden).unwrap();
        let (b, _) = t.clone_ns(a).unwrap();
        assert_eq!(t.inode(a), 4026531840);
        assert_eq!(t.inode(b), 4026531841);
        assert!(t.at(b, "/hidden").unwrap().hidden);
        assert!(!t.render_mounts(b).contains("hidden"));
        t.ns_ref(b);
        assert_eq!(t.ns_unref(b), Change::default());
        assert!(t.exists(b));
        let change = t.ns_unref(b);
        assert_eq!(change.removed.len(), 2);
        assert_eq!(change.touched, vec![b]);
        assert!(change.events.is_empty());
        assert!(!t.exists(b));
        let (c, _) = t.clone_ns(a).unwrap();
        assert_eq!(t.inode(c), 4026531842);
        t.set_propagation(c, "/", Propagation::Slave, false)
            .unwrap();
        let group = t.at(a, "/").unwrap().shared;
        assert_eq!(t.at(c, "/").unwrap().master, group);
        let change = t.ns_unref(a);
        assert_eq!(change.touched, vec![a, c]);
        assert!(change.events.is_empty());
        assert_eq!(t.at(c, "/").unwrap().master, 0);
        assert_eq!(t.ns_unref(a), Change::default());
        assert_eq!(t.clone_ns(a).err(), Some(libc::EINVAL));
        assert_eq!(t.mount(a, "/bad", spec()), Err(libc::EINVAL));
    }

    #[test]
    fn remount_sb_and_bind() {
        let (mut t, a) = table();
        t.mount(a, "/src", spec()).unwrap();
        t.bind(a, "/src", "/alias", false).unwrap();
        let (b, _) = t.clone_ns(a).unwrap();
        let change = t
            .remount(b, "/alias", MS_NOEXEC | MS_BIND | MS_REMOUNT, true)
            .unwrap();
        assert_eq!(change.touched, vec![b]);
        assert_eq!(t.at(b, "/alias").unwrap().flags, MS_NOEXEC);
        assert_eq!(t.at(a, "/alias").unwrap().flags, APEX_FLAGS);
        let change = t
            .remount(a, "/src", MS_RDONLY | MS_NOSUID | MS_REC, false)
            .unwrap();
        assert_eq!(change.touched, vec![a, b]);
        for ns in [a, b] {
            for path in ["/src", "/alias"] {
                assert_eq!(t.at(ns, path).unwrap().flags, MS_RDONLY | MS_NOSUID);
            }
            assert_eq!(t.at(ns, "/").unwrap().flags, APEX_FLAGS);
        }
        assert_eq!(t.remount(a, "/no", 0, false), Err(libc::EINVAL));
    }

    #[test]
    fn move_subtree() {
        let (mut t, ns) = table();
        let a = t.mount(ns, "/a", spec()).unwrap().added[0];
        let b = t.mount(ns, "/a/b", spec()).unwrap().added[0];
        assert_eq!(t.move_mount(ns, "/", "/x"), Err(libc::EINVAL));
        assert_eq!(t.move_mount(ns, "/absent", "/x"), Err(libc::EINVAL));
        assert_eq!(t.move_mount(ns, "/a", "/a/b/loop"), Err(libc::ELOOP));
        let change = t.move_mount(ns, "/a", "/x").unwrap();
        assert_eq!(change.touched, vec![ns]);
        assert!(change.added.is_empty() && change.removed.is_empty());
        assert_eq!(present(&t, ns, "/x"), a);
        assert_eq!(present(&t, ns, "/x/b"), b);
        assert_eq!(t.get(b).unwrap().parent, a);
        assert!(t.at(ns, "/a").is_none());
        t.set_propagation(ns, "/", Propagation::Shared, false)
            .unwrap();
        assert_eq!(t.move_mount(ns, "/x", "/bad"), Err(libc::EINVAL));
    }

    #[test]
    fn moved_child_can_precede_its_parent_in_creation_order() {
        let (mut t, ns) = table();
        let child = t.mount(ns, "/old", spec()).unwrap().added[0];
        let dest = t.mount(ns, "/dest", spec()).unwrap().added[0];
        let order = t.get(child).unwrap().order;
        t.move_mount(ns, "/old", "/dest/child").unwrap();
        assert_eq!(t.get(child).unwrap().parent, dest);
        assert_eq!(t.get(child).unwrap().order, order);
        let (copy, change) = t.clone_ns(ns).unwrap();
        assert_eq!(change.added.len(), 3);
        let rows = t.rows(copy);
        assert_eq!(
            rows.iter().map(|m| m.target.as_str()).collect::<Vec<_>>(),
            vec!["/", "/dest/child", "/dest"]
        );
        assert_eq!(rows[1].parent, rows[2].id);
        assert!(rows.windows(2).all(|pair| pair[0].order < pair[1].order));
        t.bind(ns, "/dest", "/bound", true).unwrap();
        let bound = present(&t, ns, "/bound");
        assert_eq!(t.at(ns, "/bound/child").unwrap().parent, bound);
    }

    #[test]
    fn move_into_shared_destination_propagates() {
        let (mut t, a) = table();
        t.mount(a, "/dest", spec()).unwrap();
        t.set_propagation(a, "/dest", Propagation::Shared, false)
            .unwrap();
        let (b, _) = t.clone_ns(a).unwrap();
        let moved = t.mount(a, "/src", spec()).unwrap().added[0];
        t.mount(a, "/src/sub", spec()).unwrap();
        let change = t.move_mount(a, "/src", "/dest/moved").unwrap();
        assert_eq!(change.touched, vec![a, b]);
        assert_eq!(change.added.len(), 2);
        assert!(change.removed.is_empty());
        assert_eq!(present(&t, a, "/dest/moved"), moved);
        for ns in [a, b] {
            present(&t, ns, "/dest/moved/sub");
        }
        assert_eq!(
            t.at(a, "/dest/moved").unwrap().shared,
            t.at(b, "/dest/moved").unwrap().shared
        );
        assert_ne!(t.get(moved).unwrap().shared, 0);
        assert!(t.at(a, "/src").is_none());
    }

    #[test]
    fn detached_subtree_unmount_propagates_leaves_first() {
        let (mut t, a) = shared();
        t.mount(a, "/a", spec()).unwrap();
        t.mount(a, "/a/b", spec()).unwrap();
        let (b, _) = t.clone_ns(a).unwrap();
        let change = t.umount(a, "/a", true).unwrap();
        assert_eq!(change.removed.len(), 4);
        assert_eq!(change.touched, vec![a, b]);
        for ns in [a, b] {
            assert_eq!(t.rows(ns).len(), 1);
        }
    }

    #[test]
    fn renders_what_the_capture_shows() {
        let (mut mounts, ns) = table();
        mounts
            .mount(ns, "/apex/com.android.runtime@1", spec())
            .unwrap();
        let text = mounts.render_mounts(ns);
        assert!(text.contains(
            "/dev/block/loop9 /apex/com.android.runtime@1 ext4 ro,dirsync,seclabel,nodev,noatime 0 0\n"
        ));
        let text = mounts.render_mountinfo(ns);
        assert!(text.contains(
            "2 1 7:72 / /apex/com.android.runtime@1 ro,nodev,noatime - ext4 /dev/block/loop9 ro,dirsync,seclabel\n"
        ));
    }

    #[test]
    fn seclabel_matches_avd_filesystem_types() {
        for (fstype, expected) in [
            ("ext4", true), ("erofs", true), ("tmpfs", true),
            ("devpts", true), ("sysfs", true), ("pstore", true),
            ("tracefs", true), ("proc", false), ("cgroup", false),
            ("cgroup2", false), ("bpf", false), ("binder", false),
            ("configfs", false), ("fuse", false), ("fusectl", false),
            ("selinuxfs", false),
        ] {
            assert_eq!(has_seclabel(fstype), expected, "{fstype}");
        }
    }

    #[test]
    fn seclabel_fallback_follows_selinux_mount_labeling() {
        for fstype in ["f2fs", "overlay", "ramfs", "mqueue", "debugfs", "rootfs"] {
            assert!(has_seclabel(fstype), "{fstype}");
        }
        for fstype in ["functionfs", "vfat", "fuseblk", "unknown"] {
            assert!(!has_seclabel(fstype), "{fstype}");
        }
    }

    #[test]
    fn unlabeled_mounts_preserve_mount_and_superblock_options() {
        // Options supplied by the backing filesystem stay intact; mount flags
        // stay before the separator in mountinfo. Storage's missing lazytime
        // flag and other unretained options are tracked in the M7-11 report.
        for (fstype, source, target, flags, opts, mount_opts, super_opts) in [
            ("proc", "proc", "/proc", MS_RELATIME,
                ",gid=3009,hidepid=invisible", "rw,relatime",
                "rw,gid=3009,hidepid=invisible"),
            ("cgroup2", "none", "/sys/fs/cgroup",
                MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME,
                ",memory_recursiveprot", "rw,nosuid,nodev,noexec,relatime",
                "rw,memory_recursiveprot"),
            ("fuse", "/dev/fuse", "/storage/emulated",
                MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME,
                ",user_id=0,group_id=0,allow_other",
                "rw,nosuid,nodev,noexec,noatime",
                "rw,user_id=0,group_id=0,allow_other"),
        ] {
            let mut seed = spec();
            seed.fstype = fstype.into();
            seed.source = source.into();
            seed.flags = flags;
            seed.opts = opts.into();
            let (mut mounts, ns) = MountTable::new(seed.clone());
            mounts.mount(ns, target, seed).unwrap();
            let text = mounts.render_mounts(ns);
            assert!(!text.contains("seclabel"), "{text}");
            assert!(text.contains(&format!("{source} {target} {fstype} {mount_opts}{opts} 0 0\n")));
            let text = mounts.render_mountinfo(ns);
            assert!(!text.contains("seclabel"), "{text}");
            assert!(text.contains(&format!(" / {target} {mount_opts} - {fstype} {source} {super_opts}\n")));
        }
    }

    #[test]
    fn labeled_mounts_preserve_filesystem_options() {
        for (fstype, opts) in [
            ("tmpfs", ",size=1024k,mode=755,gid=1000"),
            ("devpts", ",mode=600,ptmxmode=000"),
        ] {
            let mut seed = spec();
            seed.fstype = fstype.into();
            seed.flags = MS_RELATIME;
            seed.opts = opts.into();
            let (mounts, ns) = MountTable::new(seed);
            assert!(mounts.render_mounts(ns).contains(&format!(
                " {fstype} rw,seclabel,relatime{opts} 0 0\n"
            )));
            assert!(mounts.render_mountinfo(ns).contains(&format!(
                " rw,relatime - {fstype} /dev/block/loop9 rw,seclabel{opts}\n"
            )));
        }
    }

    #[test]
    fn noexec_and_mangling() {
        let (mut mounts, ns) = table();
        let mut one = spec();
        one.flags |= MS_NOEXEC;
        mounts.mount(ns, "/apex/a b", one).unwrap();
        assert!(mounts
            .render_mounts(ns)
            .contains("/apex/a\\040b ext4 ro,dirsync,seclabel,nodev,noexec,noatime"));
        let mut escaped = spec();
        escaped.source = "a\tb\nc\\d".into();
        mounts.mount(ns, "/esc", escaped).unwrap();
        assert!(mounts.render_mounts(ns).contains("a\\011b\\012c\\134d"));
    }

    #[test]
    fn backing_subpaths() {
        assert_eq!(
            Backing::Host {
                dir: "/host/".into()
            }
            .sub("/a"),
            Backing::Host {
                dir: "/host/a".into()
            }
        );
        assert_eq!(
            Backing::Pass { prefix: "".into() }.sub("/a"),
            Backing::Pass {
                prefix: "/a".into()
            }
        );
        assert_eq!(
            Backing::Pass { prefix: "".into() }.sub(""),
            Backing::Pass { prefix: "".into() }
        );
        assert_eq!(Backing::Nodes.sub("/a"), Backing::Nodes);
        assert_eq!(clean("/a//b/./c/../d/"), "/a/b/d");
        assert_eq!(clean("/.."), "/");
    }
}
