//! cgroup hierarchies as data (M3-08): what a guest sees of cgroup v1 (blkio, cpu,
//! cpuset, memory) and the v2 hierarchy, with no I/O and no resource control.
//! `crate::cgroupfs` gives this a filesystem: host directories, opens, mounts, /proc.
//!
//! - A control file keeps what was written, validated in the kernel's format, and reads
//!   it back as the kernel prints it. Nothing is enforced: a cpuset does not pin, a
//!   memory limit does not limit, `cgroup.freeze` does not stop anyone (`cgroup.events`
//!   says `frozen 1` all the same).
//! - Members are guest ids. A process is where it was put (`cgroup.procs`, or `tasks`
//!   while it has one thread), else where its parent was at fork (`Cgroups::fork`), else
//!   where its nearest recorded ancestor is, else the root. A `tasks` write for one
//!   thread of a process with more is that thread's own record. A record names the
//!   process by start time too (`Procs::token`), so a reused pid is a new process; dead
//!   processes are simply not members, which is what lets `rmdir` succeed after an exit.
//! - Errors are positive errno values, as `libc::E*`.
//!
//! Not modelled (said so in `dev/reports/M3-08.md`): a new thread inherits its process's
//! record, not its creator thread's; v2 threaded mode, controller delegation through
//! `cgroup.subtree_control`, and the no-internal-process rule; cgroup namespaces.

use std::collections::{BTreeMap, BTreeSet};

/// `PAGE_COUNTER_MAX * PAGE_SIZE` of a 64-bit kernel with 4 KiB pages: an unlimited
/// memory limit as v1 prints it.
pub const MEMORY_UNLIMITED: u64 = 9_223_372_036_854_771_712;
/// The release agent the kernel's `cpuset` filesystem type mounts with.
pub const CPUSET_RELEASE_AGENT: &str = "/sbin/cpuset_release_agent";
/// The root of every hierarchy.
pub const ROOT: CgId = 0;

/// A cgroup of one hierarchy: an index that stays valid until its `rmdir`.
pub type CgId = usize;

/// The v1 controllers this kernel has, in the kernel's subsystem order, which is the
/// order `/proc/cgroups`, `/proc/<pid>/cgroup` and the mount options list them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Controller {
    Cpuset,
    Cpu,
    Blkio,
    Memory,
}

impl Controller {
    pub const ALL: [Controller; 4] = [Controller::Cpuset, Controller::Cpu, Controller::Blkio, Controller::Memory];

    /// The legacy name: `cpuset`, `cpu`, `blkio`, `memory`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cpuset => "cpuset",
            Self::Cpu => "cpu",
            Self::Blkio => "blkio",
            Self::Memory => "memory",
        }
    }

    pub fn from_name(name: &str) -> Option<Controller> {
        Self::ALL.into_iter().find(|controller| controller.name() == name)
    }
}

/// What a mount asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountOpts {
    pub v2: bool,
    /// v1: sorted by `Controller` order, no duplicates. Always empty for v2.
    pub controllers: Vec<Controller>,
    pub noprefix: bool,
    pub clone_children: bool,
    pub release_agent: Option<String>,
    pub name: Option<String>,
    /// v2 options as given and accepted, in the kernel's show order: `nsdelegate`,
    /// `favordynmods`, `memory_localevents`, `memory_recursiveprot`.
    pub v2_options: Vec<&'static str>,
}

/// `fstype` is `cgroup`, `cgroup2` or `cpuset`; `data` the mount's option string.
pub fn parse_mount(fstype: &str, data: Option<&str>) -> Result<MountOpts, i32> {
    let mut opts = MountOpts::default();
    let items: Vec<_> = data.unwrap_or("").split(',').filter(|s| !s.is_empty()).collect();
    match fstype {
        "cpuset" => {
            opts.controllers.push(Controller::Cpuset);
            opts.noprefix = true;
            opts.release_agent = Some(CPUSET_RELEASE_AGENT.to_owned());
        }
        "cgroup2" => {
            const OPTIONS: [&str; 4] = [
                "nsdelegate", "favordynmods", "memory_localevents", "memory_recursiveprot",
            ];
            if items.iter().any(|item| !OPTIONS.contains(item)) {
                return Err(libc::EINVAL);
            }
            opts.v2 = true;
            opts.v2_options = OPTIONS.into_iter().filter(|item| items.contains(item)).collect();
        }
        "cgroup" => {
            for item in items {
                match item {
                    "none" | "xattr" => (),
                    "noprefix" => opts.noprefix = true,
                    "clone_children" => opts.clone_children = true,
                    _ => {
                        if let Some(value) = item.strip_prefix("release_agent=") {
                            opts.release_agent = Some(value.to_owned());
                        } else if let Some(value) = item.strip_prefix("name=") {
                            if value.is_empty() || value.len() > 64 || !value.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                            }) {
                                return Err(libc::EINVAL);
                            }
                            opts.name = Some(value.to_owned());
                        } else if item.contains('=') {
                            return Err(libc::EINVAL);
                        } else {
                            opts.controllers.push(Controller::from_name(item).ok_or(libc::ENOENT)?);
                        }
                    }
                }
            }
            opts.controllers.sort();
            opts.controllers.dedup();
            if opts.controllers.is_empty() && opts.name.is_none() {
                return Err(libc::EINVAL);
            }
        }
        _ => return Err(libc::ENODEV),
    }
    Ok(opts)
}

/// What a guest process looks like to the tree. The integration answers from the
/// instance's process table and the host's /proc; tests answer from a table.
pub trait Procs {
    /// The writer of the current call: (its process, its thread). `0` in a pid write.
    fn caller(&self) -> (u32, u32);
    /// The process of a live guest thread id, None if there is no such live task.
    fn tgid(&self, tid: u32) -> Option<u32>;
    /// The live threads of a live guest process, itself among them, ascending.
    fn threads(&self, tgid: u32) -> Vec<u32>;
    /// Every live guest process, ascending.
    fn processes(&self) -> Vec<u32>;
    /// What tells this process from a later one with its pid (its start time). None
    /// if it is not alive (a zombie is not).
    fn token(&self, tgid: u32) -> Option<u64>;
    /// Its parent, if that is a guest.
    fn parent(&self, tgid: u32) -> Option<u32>;
    /// May the caller move this process? Err(errno) if not. `v2` says which hierarchy.
    fn may_move(&self, tgid: u32, v2: bool) -> Result<(), i32>;
    /// `cgroup.kill`: SIGKILL to this process.
    fn kill(&self, tgid: u32);
}

/// One hierarchy: its cgroups, their control-file values, and its members.
pub struct Hierarchy {
    id: u32,
    opts: MountOpts,
    host_cpus: BTreeSet<u32>,
    // Tombstones keep removed directory ids from ever naming a new directory.
    nodes: Vec<Option<Cgroup>>,
    processes: BTreeMap<u32, (u64, CgId)>,
    threads: BTreeMap<u32, (u32, u64, CgId)>,
    /// Records after the last prune. Each liveness check reads the host's /proc, so a
    /// prune runs when the records have doubled since, not on every call: a dead record
    /// is ignored wherever it is read anyway.
    pruned_at: usize,
}

#[derive(Default)]
struct Cgroup {
    parent: Option<CgId>,
    name: String,
    clone_children: bool,
    notify_on_release: bool,
    cpus: BTreeSet<u32>,
    mems: BTreeSet<u32>,
    values: BTreeMap<&'static str, u64>,
    relax_domain_level: i64,
    devices: BTreeMap<&'static str, BTreeMap<(u32, u32), u64>>,
    max_descendants: Option<u32>,
    max_depth: Option<u32>,
}

const ROOT_ONLY: u8 = 1;
const NOT_ON_ROOT: u8 = 2;
const NO_PREFIX: u8 = 4;

struct FileSpec {
    name: &'static str,
    mode: u32,
    flags: u8,
}

const fn file(name: &'static str, mode: u32, flags: u8) -> FileSpec {
    FileSpec { name, mode, flags }
}

const V1_FILES: &[FileSpec] = &[
    file("cgroup.procs", 0o644, 0),
    file("cgroup.clone_children", 0o644, 0),
    file("cgroup.sane_behavior", 0o444, ROOT_ONLY),
    file("tasks", 0o644, 0),
    file("notify_on_release", 0o644, 0),
    file("release_agent", 0o644, ROOT_ONLY),
];
const CPUSET_FILES: &[FileSpec] = &[
    file("cpus", 0o644, 0), file("mems", 0o644, 0),
    file("effective_cpus", 0o444, 0), file("effective_mems", 0o444, 0),
    file("cpu_exclusive", 0o644, 0), file("mem_exclusive", 0o644, 0),
    file("mem_hardwall", 0o644, 0), file("sched_load_balance", 0o644, 0),
    file("sched_relax_domain_level", 0o644, 0), file("memory_migrate", 0o644, 0),
    file("memory_pressure", 0o444, 0), file("memory_spread_page", 0o644, 0),
    file("memory_spread_slab", 0o644, 0), file("memory_pressure_enabled", 0o644, ROOT_ONLY),
];
const CPU_FILES: &[FileSpec] = &[file("shares", 0o644, 0), file("idle", 0o644, 0)];
const BLKIO_FILES: &[FileSpec] = &[
    file("bfq.io_service_bytes", 0o444, 0),
    file("bfq.io_service_bytes_recursive", 0o444, 0),
    file("bfq.io_serviced", 0o444, 0), file("bfq.io_serviced_recursive", 0o444, 0),
    file("reset_stats", 0o200, 0),
    file("throttle.io_service_bytes", 0o444, 0),
    file("throttle.io_service_bytes_recursive", 0o444, 0),
    file("throttle.io_serviced", 0o444, 0),
    file("throttle.io_serviced_recursive", 0o444, 0),
    file("throttle.read_bps_device", 0o644, 0),
    file("throttle.read_iops_device", 0o644, 0),
    file("throttle.write_bps_device", 0o644, 0),
    file("throttle.write_iops_device", 0o644, 0),
];
const MEMORY_FILES: &[FileSpec] = &[
    file("cgroup.event_control", 0o222, NO_PREFIX),
    file("failcnt", 0o644, 0), file("force_empty", 0o200, 0),
    file("kmem.failcnt", 0o644, 0), file("kmem.limit_in_bytes", 0o644, 0),
    file("kmem.max_usage_in_bytes", 0o644, 0), file("kmem.slabinfo", 0o444, 0),
    file("kmem.tcp.failcnt", 0o644, 0), file("kmem.tcp.limit_in_bytes", 0o644, 0),
    file("kmem.tcp.max_usage_in_bytes", 0o644, 0), file("kmem.tcp.usage_in_bytes", 0o444, 0),
    file("kmem.usage_in_bytes", 0o444, 0), file("limit_in_bytes", 0o644, 0),
    file("max_usage_in_bytes", 0o644, 0), file("memsw.failcnt", 0o644, 0),
    file("memsw.limit_in_bytes", 0o644, 0), file("memsw.max_usage_in_bytes", 0o644, 0),
    file("memsw.usage_in_bytes", 0o444, 0), file("move_charge_at_immigrate", 0o644, 0),
    file("oom_control", 0o644, 0), file("pressure_level", 0o000, 0),
    file("soft_limit_in_bytes", 0o644, 0), file("stat", 0o444, 0),
    file("swappiness", 0o644, 0), file("usage_in_bytes", 0o444, 0),
    file("use_hierarchy", 0o644, 0),
];
const V2_FILES: &[FileSpec] = &[
    file("cgroup.type", 0o644, NOT_ON_ROOT), file("cgroup.procs", 0o644, 0),
    file("cgroup.threads", 0o644, 0), file("cgroup.controllers", 0o444, 0),
    file("cgroup.subtree_control", 0o644, 0), file("cgroup.events", 0o444, NOT_ON_ROOT),
    file("cgroup.max.descendants", 0o644, 0), file("cgroup.max.depth", 0o644, 0),
    file("cgroup.stat", 0o444, 0), file("cgroup.freeze", 0o644, NOT_ON_ROOT),
    file("cgroup.kill", 0o200, NOT_ON_ROOT), file("cpu.stat", 0o444, 0),
];

const MEMORY_COUNTERS: &[&str] = &[
    "cache", "rss", "rss_huge", "shmem", "mapped_file", "dirty", "writeback", "swap",
    "pgpgin", "pgpgout", "pgfault", "pgmajfault", "inactive_anon", "active_anon",
    "inactive_file", "active_file", "unevictable",
];

impl Cgroup {
    fn value(&self, name: &str) -> u64 {
        self.values.get(name).copied().unwrap_or_else(|| match name {
            "shares" => 1024,
            "swappiness" => 60,
            "use_hierarchy" | "sched_load_balance" => 1,
            name if name.ends_with("limit_in_bytes") => MEMORY_UNLIMITED,
            _ => 0,
        })
    }
}

impl Hierarchy {
    /// A new hierarchy from parsed options. `id` is 0 for v2, else the v1 hierarchy id.
    /// `host_cpus` is the host's online CPUs in list format (`0-7`): the cpuset root's
    /// `cpus` and `effective_cpus`; its `mems` are `0`.
    pub fn new(id: u32, opts: &MountOpts, host_cpus: &str) -> Hierarchy {
        let host_cpus = parse_list(host_cpus, u32::MAX).unwrap_or_else(|_| BTreeSet::from([0]));
        let mut root = Cgroup {
            clone_children: opts.clone_children,
            relax_domain_level: -1,
            ..Cgroup::default()
        };
        if !opts.v2 && opts.controllers.contains(&Controller::Cpuset) {
            root.cpus = host_cpus.clone();
            root.mems.insert(0);
        }
        Hierarchy {
            id, opts: opts.clone(), host_cpus, nodes: vec![Some(root)],
            processes: BTreeMap::new(), threads: BTreeMap::new(), pruned_at: 0,
        }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn v2(&self) -> bool {
        self.opts.v2
    }

    pub fn controllers(&self) -> &[Controller] {
        &self.opts.controllers
    }

    /// What `/proc/mounts` shows after `rw`, each with its leading comma:
    /// `,cpuset,noprefix,release_agent=/sbin/cpuset_release_agent`, `,blkio`,
    /// `,memory_recursiveprot`, or empty.
    pub fn super_options(&self) -> String {
        let mut options = String::new();
        if self.v2() {
            for option in &self.opts.v2_options {
                options.push(',');
                options.push_str(option);
            }
        } else {
            for controller in self.controllers() {
                options.push(',');
                options.push_str(controller.name());
            }
            if self.opts.noprefix { options.push_str(",noprefix"); }
            if let Some(agent) = &self.opts.release_agent {
                options.push_str(",release_agent=");
                options.push_str(agent);
            }
            if self.opts.clone_children { options.push_str(",clone_children"); }
            if let Some(name) = &self.opts.name {
                options.push_str(",name=");
                options.push_str(name);
            }
        }
        options
    }

    /// Live cgroups, the root among them.
    pub fn count(&self) -> usize {
        self.nodes.iter().filter(|node| node.is_some()).count()
    }

    /// `rel` is relative to the root, no leading or trailing `/`: `""` is the root,
    /// `"uid_0/pid_1"` a grandchild.
    pub fn lookup(&self, rel: &str) -> Option<CgId> {
        let mut cg = ROOT;
        if !rel.is_empty() {
            for name in rel.split('/') {
                cg = self.children(cg).into_iter().find(|child| self.name(*child) == name)?;
            }
        }
        Some(cg)
    }

    /// `/` for the root, else `/a/b`: as `/proc/<pid>/cgroup` prints it.
    pub fn path(&self, cg: CgId) -> String {
        let mut parts = Vec::new();
        let mut current = cg;
        while let Some(node) = self.node(current) {
            if let Some(parent) = node.parent {
                parts.push(node.name.as_str());
                current = parent;
            } else {
                break;
            }
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    pub fn children(&self, cg: CgId) -> Vec<CgId> {
        self.nodes.iter().enumerate().filter_map(|(id, node)| {
            node.as_ref().filter(|node| node.parent == Some(cg)).map(|_| id)
        }).collect()
    }

    pub fn name(&self, cg: CgId) -> String {
        self.node(cg).map(|node| node.name.clone()).unwrap_or_default()
    }

    pub fn mkdir(&mut self, parent: CgId, name: &str) -> Result<CgId, i32> {
        let parent_node = self.node(parent).ok_or(libc::ENOENT)?;
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\n']) {
            return Err(libc::EINVAL);
        }
        if name.len() > 255 { return Err(libc::ENAMETOOLONG); }
        if self.children(parent).iter().any(|id| self.name(*id) == name)
            || self.files(parent).iter().any(|(file, _)| file == name)
        {
            return Err(libc::EEXIST);
        }
        if self.v2() {
            let mut ancestor = Some(parent);
            let mut depth = 1;
            while let Some(id) = ancestor {
                let node = self.node(id).ok_or(libc::ENOENT)?;
                if node.max_depth.is_some_and(|max| depth > max)
                    || node.max_descendants.is_some_and(|max| self.descendants(id) >= max as usize)
                {
                    return Err(libc::EAGAIN);
                }
                depth += 1;
                ancestor = node.parent;
            }
        }
        let mut child = Cgroup {
            parent: Some(parent), name: name.to_owned(),
            clone_children: parent_node.clone_children,
            notify_on_release: parent_node.notify_on_release,
            relax_domain_level: -1,
            ..Cgroup::default()
        };
        if parent_node.clone_children {
            child.cpus = parent_node.cpus.clone();
            child.mems = parent_node.mems.clone();
        }
        let id = self.nodes.len();
        self.nodes.push(Some(child));
        Ok(id)
    }

    pub fn rmdir(&mut self, cg: CgId, procs: &dyn Procs) -> Result<(), i32> {
        if cg == ROOT { return Err(libc::EBUSY); }
        self.node(cg).ok_or(libc::ENOENT)?;
        self.prune(procs);
        if !self.children(cg).is_empty() || self.has_tasks(cg, procs) {
            return Err(libc::EBUSY);
        }
        self.nodes[cg] = None;
        self.processes.retain(|_, (_, id)| *id != cg);
        self.threads.retain(|_, (_, _, id)| *id != cg);
        Ok(())
    }

    /// The control files of this directory as the guest lists them: name and mode
    /// (permission bits only, `0o644` and so on).
    pub fn files(&self, cg: CgId) -> Vec<(String, u32)> {
        self.file_entries(cg).into_iter().map(|(name, _, spec)| (name, spec.mode)).collect()
    }

    /// The whole text a read from offset 0 returns.
    pub fn read(&self, cg: CgId, file: &str, procs: &dyn Procs) -> Result<String, i32> {
        let (controller, spec) = self.find_file(cg, file).ok_or(libc::ENOENT)?;
        if spec.mode & 0o444 == 0 { return Err(libc::EINVAL); }
        let node = self.node(cg).ok_or(libc::ENOENT)?;
        let name = spec.name;
        if matches!(name, "cgroup.procs" | "tasks" | "cgroup.threads") {
            let mut ids = BTreeSet::new();
            for tgid in procs.processes() {
                if procs.token(tgid).is_none() { continue; }
                let threads = procs.threads(tgid);
                if name == "cgroup.procs" {
                    let member = if self.v2() {
                        self.task_cgroup(tgid, tgid, procs) == cg
                    } else {
                        threads.iter().any(|tid| self.task_cgroup(tgid, *tid, procs) == cg)
                    };
                    if member { ids.insert(tgid); }
                } else {
                    ids.extend(threads.into_iter().filter(|tid| self.task_cgroup(tgid, *tid, procs) == cg));
                }
            }
            return Ok(ids.into_iter().map(|id| format!("{id}\n")).collect());
        }
        let text = match controller {
            None if self.v2() => match name {
                "cgroup.type" => "domain".to_owned(),
                "cgroup.controllers" | "cgroup.subtree_control" => String::new(),
                "cgroup.events" => {
                    let populated = procs.processes().into_iter().any(|tgid| {
                        procs.token(tgid).is_some()
                            && self.within(self.task_cgroup(tgid, tgid, procs), cg)
                    });
                    return Ok(format!("populated {}\nfrozen {}\n", u8::from(populated), u8::from(self.frozen(cg))));
                }
                "cgroup.max.descendants" => limit_text(node.max_descendants),
                "cgroup.max.depth" => limit_text(node.max_depth),
                "cgroup.stat" => return Ok(format!("nr_descendants {}\nnr_dying_descendants 0\n", self.descendants(cg))),
                "cgroup.freeze" => node.value(name).to_string(),
                "cpu.stat" => return Ok("usage_usec 0\nuser_usec 0\nsystem_usec 0\n".to_owned()),
                _ => return Err(libc::EINVAL),
            },
            None => match name {
                "cgroup.clone_children" => u8::from(node.clone_children).to_string(),
                "notify_on_release" => u8::from(node.notify_on_release).to_string(),
                "cgroup.sane_behavior" => "0".to_owned(),
                "release_agent" => self.opts.release_agent.clone().unwrap_or_default(),
                _ => return Err(libc::EINVAL),
            },
            Some(Controller::Cpuset) => match name {
                "cpus" | "effective_cpus" => format_list(&node.cpus),
                "mems" | "effective_mems" => format_list(&node.mems),
                "sched_relax_domain_level" => node.relax_domain_level.to_string(),
                _ => node.value(name).to_string(),
            },
            Some(Controller::Cpu) => node.value(name).to_string(),
            Some(Controller::Blkio) => {
                if name.ends_with("_device") {
                    return Ok(node.devices.get(name).into_iter().flat_map(|devices| devices.iter())
                        .map(|((maj, min), value)| format!("{maj}:{min} {value}\n")).collect());
                }
                "Total 0".to_owned()
            }
            Some(Controller::Memory) => match name {
                "oom_control" => return Ok(format!("oom_kill_disable {}\nunder_oom 0\noom_kill 0\n", node.value(name))),
                "stat" => {
                    let mut text: String = MEMORY_COUNTERS.iter().map(|key| format!("{key} 0\n")).collect();
                    text.push_str(&format!("hierarchical_memory_limit {}\nhierarchical_memsw_limit {}\n",
                        node.value("limit_in_bytes"), node.value("memsw.limit_in_bytes")));
                    for key in MEMORY_COUNTERS { text.push_str(&format!("total_{key} 0\n")); }
                    return Ok(text);
                }
                "kmem.slabinfo" => "slabinfo - version: 2.1".to_owned(),
                _ => node.value(name).to_string(),
            },
        };
        Ok(text + "\n")
    }

    /// One write(2) of `data`.
    pub fn write(&mut self, cg: CgId, file: &str, data: &[u8], procs: &dyn Procs) -> Result<(), i32> {
        let (controller, spec) = self.find_file(cg, file).ok_or(libc::ENOENT)?;
        if spec.mode & 0o222 == 0 { return Err(libc::EINVAL); }
        let name = spec.name;
        if self.v2() && name == "cgroup.threads" { return Err(libc::EOPNOTSUPP); }
        // Reset operations consume arbitrary bytes, even non-UTF-8.
        if controller == Some(Controller::Blkio) && name == "reset_stats" { return Ok(()); }
        if controller == Some(Controller::Memory) {
            if name.ends_with("failcnt") || name.ends_with("max_usage_in_bytes") { return Ok(()); }
            if name == "force_empty" { return if cg == ROOT { Err(libc::EINVAL) } else { Ok(()) }; }
            if name == "kmem.limit_in_bytes" { return Err(libc::EOPNOTSUPP); }
        }
        let text = std::str::from_utf8(data.trim_ascii()).map_err(|_| libc::EINVAL)?;
        if matches!(name, "cgroup.procs" | "tasks") {
            self.prune_some(procs);
            let pid = parse_i32(text)?;
            if pid < 0 { return Err(libc::EINVAL); }
            let tid = if pid == 0 {
                let (tgid, tid) = procs.caller();
                if name == "cgroup.procs" { tgid } else { tid }
            } else { pid as u32 };
            let tgid = procs.tgid(tid).ok_or(libc::ESRCH)?;
            let token = procs.token(tgid).ok_or(libc::ESRCH)?;
            procs.may_move(tgid, self.v2())?;
            let node = self.node(cg).ok_or(libc::ENOENT)?;
            if !self.v2() && self.controllers().contains(&Controller::Cpuset)
                && (node.cpus.is_empty() || node.mems.is_empty())
            { return Err(libc::ENOSPC); }
            if self.v2() || name == "cgroup.procs" || procs.threads(tgid).len() <= 1 {
                self.keep_children(tgid, cg, procs);
                self.processes.insert(tgid, (token, cg));
                self.threads.retain(|_, (process, _, _)| *process != tgid);
            } else {
                self.threads.insert(tid, (tgid, token, cg));
            }
            return Ok(());
        }
        if controller.is_none() && self.v2() {
            return self.write_v2(cg, name, text, procs);
        }
        if controller.is_none() {
            match name {
                "cgroup.clone_children" => self.nodes[cg].as_mut().unwrap().clone_children = parse_u64(text)? != 0,
                "notify_on_release" => self.nodes[cg].as_mut().unwrap().notify_on_release = parse_u64(text)? != 0,
                "release_agent" => self.opts.release_agent = Some(text.to_owned()),
                _ => return Err(libc::EINVAL),
            }
            return Ok(());
        }
        match controller.unwrap() {
            Controller::Cpuset => {
                if name == "cpus" || name == "mems" {
                    let max = if name == "cpus" { self.host_cpus.last().copied().unwrap_or(0) + 1 } else { 1 };
                    let set = parse_list(text, max)?;
                    if cg == ROOT { return Err(libc::EACCES); }
                    let node = self.node(cg).unwrap();
                    let parent = self.node(node.parent.unwrap()).unwrap();
                    let parent_set = if name == "cpus" { &parent.cpus } else { &parent.mems };
                    if !set.is_subset(parent_set) { return Err(libc::EINVAL); }
                    if self.children(cg).iter().any(|child| {
                        let child = self.node(*child).unwrap();
                        !(if name == "cpus" { &child.cpus } else { &child.mems }).is_subset(&set)
                    }) { return Err(libc::EBUSY); }
                    if set.is_empty() && self.has_tasks(cg, procs) { return Err(libc::ENOSPC); }
                    let node = self.nodes[cg].as_mut().unwrap();
                    if name == "cpus" { node.cpus = set; } else { node.mems = set; }
                } else if name == "sched_relax_domain_level" {
                    let value = parse_i64(text)?;
                    if !(-1..=5).contains(&value) { return Err(libc::EINVAL); }
                    self.nodes[cg].as_mut().unwrap().relax_domain_level = value;
                } else {
                    let value = u64::from(parse_u64(text)? != 0);
                    self.nodes[cg].as_mut().unwrap().values.insert(name, value);
                }
            }
            Controller::Cpu => {
                let value = match name {
                    "shares" => parse_u64(text)?.clamp(2, 262144),
                    "idle" => {
                        let value = parse_i64(text)?;
                        if cg == ROOT || !(0..=1).contains(&value) { return Err(libc::EINVAL); }
                        value as u64
                    }
                    _ => return Err(libc::EINVAL),
                };
                self.nodes[cg].as_mut().unwrap().values.insert(name, value);
            }
            Controller::Blkio => {
                let (device, value) = parse_device(text)?;
                let devices = self.nodes[cg].as_mut().unwrap().devices.entry(name).or_default();
                if value == 0 { devices.remove(&device); } else { devices.insert(device, value); }
            }
            Controller::Memory => self.write_memory(cg, name, text)?,
        }
        Ok(())
    }

    /// The cgroup a guest thread is in. `tid == tgid` for the process itself.
    pub fn task_cgroup(&self, tgid: u32, tid: u32, procs: &dyn Procs) -> CgId {
        if let Some(&(process, token, cg)) = self.threads.get(&tid) {
            if process == tgid && procs.token(tgid) == Some(token)
                && procs.threads(tgid).contains(&tid) && self.node(cg).is_some()
            { return cg; }
        }
        if let Some(cg) = self.process_cgroup(tgid, procs) { return cg; }
        let mut ancestor = tgid;
        for _ in 0..64 {
            let Some(parent) = procs.parent(ancestor) else { break; };
            if let Some(cg) = self.process_cgroup(parent, procs) { return cg; }
            ancestor = parent;
        }
        ROOT
    }

    /// A process registered as `parent`'s child: it starts in `parent`'s cgroup unless
    /// a live record already puts it somewhere.
    pub fn fork(&mut self, parent: u32, child: u32, procs: &dyn Procs) {
        if self.process_cgroup(child, procs).is_none() {
            if let Some(token) = procs.token(child) {
                let cg = self.task_cgroup(parent, parent, procs);
                self.processes.insert(child, (token, cg));
            }
        }
    }

    fn node(&self, cg: CgId) -> Option<&Cgroup> {
        self.nodes.get(cg).and_then(Option::as_ref)
    }

    fn file_entries(&self, cg: CgId) -> Vec<(String, Option<Controller>, &'static FileSpec)> {
        if self.node(cg).is_none() { return Vec::new(); }
        let mut entries = Vec::new();
        let mut add = |controller: Option<Controller>, table: &'static [FileSpec]| {
            for spec in table {
                if (spec.flags & ROOT_ONLY != 0 && cg != ROOT)
                    || (spec.flags & NOT_ON_ROOT != 0 && cg == ROOT) { continue; }
                let name = match controller {
                    Some(controller) if !self.opts.noprefix && spec.flags & NO_PREFIX == 0 => {
                        format!("{}.{}", controller.name(), spec.name)
                    }
                    _ => spec.name.to_owned(),
                };
                entries.push((name, controller, spec));
            }
        };
        add(None, if self.v2() { V2_FILES } else { V1_FILES });
        if !self.v2() {
            for controller in self.controllers() {
                add(Some(*controller), match controller {
                    Controller::Cpuset => CPUSET_FILES, Controller::Cpu => CPU_FILES,
                    Controller::Blkio => BLKIO_FILES, Controller::Memory => MEMORY_FILES,
                });
            }
        }
        entries
    }

    fn find_file(&self, cg: CgId, file: &str) -> Option<(Option<Controller>, &'static FileSpec)> {
        self.file_entries(cg).into_iter().find(|(name, _, _)| name == file)
            .map(|(_, controller, spec)| (controller, spec))
    }

    fn process_cgroup(&self, tgid: u32, procs: &dyn Procs) -> Option<CgId> {
        self.processes.get(&tgid).and_then(|&(token, cg)| {
            (procs.token(tgid) == Some(token) && self.node(cg).is_some()).then_some(cg)
        })
    }

    fn prune_some(&mut self, procs: &dyn Procs) {
        let records = self.processes.len() + self.threads.len();
        if records > 2 * self.pruned_at + 64 {
            self.prune(procs);
            self.pruned_at = self.processes.len() + self.threads.len();
        }
    }

    /// A process moving itself leaves its children where they started. One forked just
    /// before may not have registered yet (`Cgroups::fork` runs at registration), so it
    /// is pinned here to where the fork put it. Only self-moves race with a fork.
    fn keep_children(&mut self, tgid: u32, to: CgId, procs: &dyn Procs) {
        if procs.caller().0 != tgid {
            return;
        }
        let from = self.task_cgroup(tgid, tgid, procs);
        if from == to {
            return;
        }
        for child in procs.processes() {
            if child == tgid || procs.parent(child) != Some(tgid) || self.process_cgroup(child, procs).is_some() {
                continue;
            }
            if let Some(token) = procs.token(child) {
                self.processes.insert(child, (token, from));
            }
        }
    }

    fn prune(&mut self, procs: &dyn Procs) {
        let nodes = &self.nodes;
        self.processes.retain(|tgid, (token, cg)| {
            procs.token(*tgid) == Some(*token) && nodes.get(*cg).is_some_and(Option::is_some)
        });
        self.threads.retain(|tid, (tgid, token, cg)| {
            procs.token(*tgid) == Some(*token) && procs.threads(*tgid).contains(tid)
                && nodes.get(*cg).is_some_and(Option::is_some)
        });
    }

    fn has_tasks(&self, cg: CgId, procs: &dyn Procs) -> bool {
        procs.processes().into_iter().any(|tgid| {
            procs.token(tgid).is_some() && (self.task_cgroup(tgid, tgid, procs) == cg
                || procs.threads(tgid).into_iter().any(|tid| self.task_cgroup(tgid, tid, procs) == cg))
        })
    }

    fn within(&self, mut cg: CgId, ancestor: CgId) -> bool {
        while let Some(node) = self.node(cg) {
            if cg == ancestor { return true; }
            let Some(parent) = node.parent else { break; };
            cg = parent;
        }
        false
    }

    fn descendants(&self, cg: CgId) -> usize {
        self.nodes.iter().enumerate().filter(|(id, node)| {
            *id != cg && node.is_some() && self.within(*id, cg)
        }).count()
    }

    fn frozen(&self, mut cg: CgId) -> bool {
        while let Some(node) = self.node(cg) {
            if node.value("cgroup.freeze") != 0 { return true; }
            let Some(parent) = node.parent else { break; };
            cg = parent;
        }
        false
    }

    fn write_memory(&mut self, cg: CgId, name: &'static str, text: &str) -> Result<(), i32> {
        let node = self.nodes[cg].as_mut().unwrap();
        let value = match name {
            name if name.ends_with("limit_in_bytes") => {
                let value = memparse(text)?;
                if (matches!(name, "limit_in_bytes" | "memsw.limit_in_bytes") && cg == ROOT)
                    || (name == "limit_in_bytes" && value > node.value("memsw.limit_in_bytes"))
                    || (name == "memsw.limit_in_bytes" && value < node.value("limit_in_bytes"))
                { return Err(libc::EINVAL); }
                value
            }
            "swappiness" => {
                let value = parse_u64(text)?;
                if value > 200 { return Err(libc::EINVAL); }
                value
            }
            "move_charge_at_immigrate" => {
                let value = parse_u64(text)?;
                if value & !3 != 0 { return Err(libc::EINVAL); }
                value
            }
            "oom_control" => {
                let value = parse_u64(text)?;
                if cg == ROOT || value > 1 { return Err(libc::EINVAL); }
                value
            }
            "use_hierarchy" => return if text == "1" { Ok(()) } else { Err(libc::EINVAL) },
            "cgroup.event_control" => {
                let mut words = text.split_ascii_whitespace();
                let eventfd = words.next().ok_or(libc::EINVAL)?;
                let controlfd = words.next().ok_or(libc::EINVAL)?;
                parse_u32(eventfd)?;
                parse_u32(controlfd)?;
                if words.next().is_none() { return Err(libc::EINVAL); }
                // No eventfd registration: this model only validates the request.
                return Ok(());
            }
            _ => return Err(libc::EINVAL),
        };
        node.values.insert(name, value);
        Ok(())
    }

    fn write_v2(&mut self, cg: CgId, name: &'static str, text: &str, procs: &dyn Procs) -> Result<(), i32> {
        match name {
            "cgroup.threads" => return Err(libc::EOPNOTSUPP),
            "cgroup.type" => return match text {
                "domain" => Ok(()), "threaded" => Err(libc::EOPNOTSUPP), _ => Err(libc::EINVAL),
            },
            "cgroup.subtree_control" => return if text.is_empty() { Ok(()) } else { Err(libc::EINVAL) },
            "cgroup.max.descendants" | "cgroup.max.depth" => {
                let limit = if text == "max" { None } else {
                    let value = parse_i32(text)?;
                    if value < 0 { return Err(libc::ERANGE); }
                    Some(value as u32)
                };
                let node = self.nodes[cg].as_mut().unwrap();
                if name == "cgroup.max.depth" { node.max_depth = limit; }
                else { node.max_descendants = limit; }
            }
            "cgroup.freeze" => {
                let value = parse_i32(text)?;
                if !(0..=1).contains(&value) { return Err(libc::ERANGE); }
                self.nodes[cg].as_mut().unwrap().values.insert(name, value as u64);
            }
            "cgroup.kill" => {
                if parse_i32(text)? != 1 { return Err(libc::ERANGE); }
                for tgid in procs.processes() {
                    if procs.token(tgid).is_some() && self.within(self.task_cgroup(tgid, tgid, procs), cg) {
                        procs.kill(tgid);
                    }
                }
            }
            _ => return Err(libc::EINVAL),
        }
        Ok(())
    }
}

/// Every hierarchy of an instance.
pub struct Cgroups {
    host_cpus: String,
    hierarchies: Vec<Hierarchy>,
}

impl Cgroups {
    pub fn new(host_cpus: &str) -> Cgroups {
        Cgroups { host_cpus: host_cpus.to_owned(), hierarchies: Vec::new() }
    }

    /// A mount of `fstype` with `data`: the index of the hierarchy it shows, made on its
    /// first mount and the same one for every later mount that names it.
    pub fn mount(&mut self, fstype: &str, data: Option<&str>) -> Result<usize, i32> {
        let opts = parse_mount(fstype, data)?;
        for (index, hierarchy) in self.hierarchies.iter().enumerate() {
            if opts.v2 {
                if hierarchy.v2() { return Ok(index); }
            } else if !hierarchy.v2() {
                if hierarchy.controllers() == opts.controllers && hierarchy.opts.name == opts.name {
                    return if hierarchy.opts.noprefix == opts.noprefix { Ok(index) } else { Err(libc::EBUSY) };
                }
                if opts.controllers.iter().any(|controller| hierarchy.controllers().contains(controller))
                    || (opts.name.is_some() && opts.name == hierarchy.opts.name)
                { return Err(libc::EBUSY); }
            }
        }
        let id = if opts.v2 { 0 } else {
            1 + self.hierarchies.iter().filter(|hierarchy| !hierarchy.v2()).count() as u32
        };
        let index = self.hierarchies.len();
        self.hierarchies.push(Hierarchy::new(id, &opts, &self.host_cpus));
        Ok(index)
    }

    pub fn get(&self, index: usize) -> &Hierarchy {
        &self.hierarchies[index]
    }

    pub fn get_mut(&mut self, index: usize) -> &mut Hierarchy {
        &mut self.hierarchies[index]
    }

    pub fn len(&self) -> usize {
        self.hierarchies.len()
    }

    /// `Hierarchy::fork` on every hierarchy.
    pub fn fork(&mut self, parent: u32, child: u32, procs: &dyn Procs) {
        for hierarchy in &mut self.hierarchies { hierarchy.fork(parent, child, procs); }
    }

    /// `/proc/<pid>/cgroup` (`tid == tgid`) or `/proc/<pid>/task/<tid>/cgroup`.
    pub fn proc_text(&self, tgid: u32, tid: u32, procs: &dyn Procs) -> String {
        let mut v1: Vec<_> = self.hierarchies.iter().filter(|hierarchy| !hierarchy.v2()).collect();
        v1.sort_by_key(|hierarchy| std::cmp::Reverse(hierarchy.id()));
        let mut text = String::new();
        for hierarchy in v1 {
            let mut names: Vec<_> = hierarchy.controllers().iter().map(|controller| controller.name().to_owned()).collect();
            if let Some(name) = &hierarchy.opts.name { names.push(format!("name={name}")); }
            text.push_str(&format!("{}:{}:{}\n", hierarchy.id(), names.join(","),
                hierarchy.path(hierarchy.task_cgroup(tgid, tid, procs))));
        }
        let path = self.hierarchies.iter().find(|hierarchy| hierarchy.v2())
            .map(|hierarchy| hierarchy.path(hierarchy.task_cgroup(tgid, tid, procs)))
            .unwrap_or_else(|| "/".to_owned());
        text.push_str(&format!("0::{path}\n"));
        text
    }

    /// `/proc/cgroups`.
    pub fn cgroups_text(&self) -> String {
        let mut text = "#subsys_name\thierarchy\tnum_cgroups\tenabled\n".to_owned();
        let unmounted_count = self.hierarchies.iter().find(|hierarchy| hierarchy.v2())
            .map(Hierarchy::count).unwrap_or(1);
        for controller in Controller::ALL {
            let mounted = self.hierarchies.iter().find(|hierarchy| {
                !hierarchy.v2() && hierarchy.controllers().contains(&controller)
            });
            let (id, count) = mounted.map(|hierarchy| (hierarchy.id(), hierarchy.count()))
                .unwrap_or((0, unmounted_count));
            text.push_str(&format!("{}\t{id}\t{count}\t1\n", controller.name()));
        }
        text
    }
}

/// A kernel cpu or node list (`0-3,5`) as a set; `max` is one past the largest id
/// allowed. Surrounding whitespace is ignored; an empty list is the empty set.
pub fn parse_list(text: &str, max: u32) -> Result<BTreeSet<u32>, i32> {
    let text = text.trim_matches(|ch: char| ch.is_ascii_whitespace());
    let mut set = BTreeSet::new();
    if text.is_empty() { return Ok(set); }
    let id = |text: &str| -> Result<u32, i32> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) { return Err(libc::EINVAL); }
        let id: u32 = text.parse().map_err(|_| libc::EINVAL)?;
        if id >= max { return Err(libc::EINVAL); }
        Ok(id)
    };
    for entry in text.split(',') {
        if let Some((start, end)) = entry.split_once('-') {
            let (start, end) = (id(start)?, id(end)?);
            if start > end { return Err(libc::EINVAL); }
            set.extend(start..=end);
        } else {
            set.insert(id(entry)?);
        }
    }
    Ok(set)
}

/// As the kernel prints a list: ascending ranges, `0-3,5`, empty for none.
pub fn format_list(set: &BTreeSet<u32>) -> String {
    let mut iter = set.iter().copied().peekable();
    let mut parts = Vec::new();
    while let Some(start) = iter.next() {
        let mut end = start;
        while end.checked_add(1).is_some_and(|next| iter.peek() == Some(&next)) {
            end = iter.next().unwrap();
        }
        parts.push(if start == end { start.to_string() } else { format!("{start}-{end}") });
    }
    parts.join(",")
}

fn limit_text(limit: Option<u32>) -> String {
    limit.map(|limit| limit.to_string()).unwrap_or_else(|| "max".to_owned())
}

// kstrto* base 0: signs precede the radix prefix, a leading zero means octal.
fn parse_u64(text: &str) -> Result<u64, i32> {
    let text = text.strip_prefix('+').unwrap_or(text);
    let (digits, radix) = if let Some(digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        (digits, 16)
    } else if text.starts_with('0') { (text, 8) } else { (text, 10) };
    if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) { return Err(libc::EINVAL); }
    u64::from_str_radix(digits, radix).map_err(|_| libc::EINVAL)
}

fn parse_u32(text: &str) -> Result<u32, i32> {
    u32::try_from(parse_u64(text)?).map_err(|_| libc::EINVAL)
}

fn parse_i64(text: &str) -> Result<i64, i32> {
    let value = if let Some(digits) = text.strip_prefix('-') {
        // A second sign is never part of a kernel integer.
        if digits.starts_with('+') { return Err(libc::EINVAL); }
        -(parse_u64(digits)? as i128)
    } else { parse_u64(text)? as i128 };
    i64::try_from(value).map_err(|_| libc::EINVAL)
}

fn parse_i32(text: &str) -> Result<i32, i32> {
    i32::try_from(parse_i64(text)?).map_err(|_| libc::EINVAL)
}

fn memparse(text: &str) -> Result<u64, i32> {
    if text == "-1" { return Ok(MEMORY_UNLIMITED); }
    let (digits, power) = match text.as_bytes().last() {
        Some(b'k' | b'K') => (&text[..text.len() - 1], 1),
        Some(b'm' | b'M') => (&text[..text.len() - 1], 2),
        Some(b'g' | b'G') => (&text[..text.len() - 1], 3),
        Some(b't' | b'T') => (&text[..text.len() - 1], 4),
        Some(b'p' | b'P') => (&text[..text.len() - 1], 5),
        Some(b'e' | b'E') => (&text[..text.len() - 1], 6),
        _ => (text, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) { return Err(libc::EINVAL); }
    let value: u64 = digits.parse().map_err(|_| libc::EINVAL)?;
    let value = (u128::from(value) << (10 * power)) & !4095;
    Ok(value.min(u128::from(MEMORY_UNLIMITED)) as u64)
}

fn parse_device(text: &str) -> Result<((u32, u32), u64), i32> {
    let mut words = text.split_ascii_whitespace();
    let (maj, min) = words.next().and_then(|word| word.split_once(':')).ok_or(libc::EINVAL)?;
    let device = (parse_u32(maj)?, parse_u32(min)?);
    let value = words.next().ok_or(libc::EINVAL)?;
    let value = if value == "max" { 0 } else { parse_u64(value)? };
    if words.next().is_some() { return Err(libc::EINVAL); }
    Ok((device, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Process {
        token: Option<u64>,
        parent: Option<u32>,
        threads: Vec<u32>,
    }

    #[derive(Default)]
    struct FakeProcs {
        caller: (u32, u32),
        table: BTreeMap<u32, Process>,
        denied: BTreeMap<(u32, bool), i32>,
        moves: RefCell<Vec<(u32, bool)>>,
        killed: RefCell<Vec<u32>>,
    }

    impl FakeProcs {
        fn add(&mut self, tgid: u32, token: u64, parent: Option<u32>, threads: &[u32]) {
            let mut threads = threads.to_vec();
            threads.sort();
            self.table.insert(tgid, Process { token: Some(token), parent, threads });
        }

        fn sample() -> Self {
            let mut procs = Self { caller: (10, 11), ..Self::default() };
            procs.add(10, 100, None, &[10, 11, 12]);
            procs.add(20, 200, None, &[20]);
            procs
        }
    }

    impl Procs for FakeProcs {
        fn caller(&self) -> (u32, u32) { self.caller }
        fn tgid(&self, tid: u32) -> Option<u32> {
            self.table.iter().find(|(_, process)| process.token.is_some() && process.threads.contains(&tid))
                .map(|(tgid, _)| *tgid)
        }
        fn threads(&self, tgid: u32) -> Vec<u32> {
            self.table.get(&tgid).filter(|process| process.token.is_some())
                .map(|process| process.threads.clone()).unwrap_or_default()
        }
        fn processes(&self) -> Vec<u32> {
            self.table.iter().filter(|(_, process)| process.token.is_some()).map(|(tgid, _)| *tgid).collect()
        }
        fn token(&self, tgid: u32) -> Option<u64> { self.table.get(&tgid).and_then(|process| process.token) }
        fn parent(&self, tgid: u32) -> Option<u32> { self.table.get(&tgid).and_then(|process| process.parent) }
        fn may_move(&self, tgid: u32, v2: bool) -> Result<(), i32> {
            self.moves.borrow_mut().push((tgid, v2));
            self.denied.get(&(tgid, v2)).map_or(Ok(()), |errno| Err(*errno))
        }
        fn kill(&self, tgid: u32) { self.killed.borrow_mut().push(tgid); }
    }

    fn tree(fstype: &str, options: &str) -> Hierarchy {
        let opts = parse_mount(fstype, Some(options)).unwrap();
        Hierarchy::new(if opts.v2 { 0 } else { 1 }, &opts, "0-3,6")
    }

    fn read(tree: &Hierarchy, cg: CgId, file: &str, procs: &FakeProcs) -> String {
        tree.read(cg, file, procs).unwrap()
    }

    fn write(tree: &mut Hierarchy, cg: CgId, file: &str, text: &str, procs: &FakeProcs) {
        assert_eq!(tree.write(cg, file, text.as_bytes(), procs), Ok(()), "{file} <- {text:?}");
    }

    fn bad(tree: &mut Hierarchy, cg: CgId, file: &str, text: &str, errno: i32, procs: &FakeProcs) {
        assert_eq!(tree.write(cg, file, text.as_bytes(), procs), Err(errno), "{file} <- {text:?}");
    }

    fn file_set(tree: &Hierarchy, cg: CgId) -> BTreeMap<String, u32> {
        let files = tree.files(cg);
        let set: BTreeMap<_, _> = files.iter().cloned().collect();
        assert_eq!(files.len(), set.len(), "duplicate filename");
        set
    }

    #[test]
    fn mount_parser_and_super_options() {
        for (controller, name) in Controller::ALL.into_iter().zip(["cpuset", "cpu", "blkio", "memory"]) {
            assert_eq!(controller.name(), name);
            assert_eq!(Controller::from_name(name), Some(controller));
        }
        for name in ["CPU", "cpu ", "", "cpuacct"] { assert_eq!(Controller::from_name(name), None); }
        let opts = parse_mount("cgroup", Some(",memory,cpu,cpuset,blkio,cpu,none,xattr,noprefix,clone_children,release_agent=/x,name=A-z_0.1,,")).unwrap();
        assert_eq!(opts.controllers, Controller::ALL);
        assert!(!opts.v2);
        assert!(opts.noprefix && opts.clone_children);
        assert_eq!(opts.name.as_deref(), Some("A-z_0.1"));
        assert_eq!(Hierarchy::new(7, &opts, "0").super_options(),
            ",cpuset,cpu,blkio,memory,noprefix,release_agent=/x,clone_children,name=A-z_0.1");
        assert_eq!(tree("cpuset", "ignored=anything,schedtune").super_options(),
            ",cpuset,noprefix,release_agent=/sbin/cpuset_release_agent");
        assert_eq!(tree("cgroup", "none,name=only").super_options(), ",name=only");
        assert_eq!(tree("cgroup", "cpu,release_agent=").super_options(), ",cpu,release_agent=");
        let v2 = tree("cgroup2", "memory_recursiveprot,nsdelegate,favordynmods,nsdelegate,memory_localevents,,");
        assert!(v2.v2());
        assert!(v2.controllers().is_empty());
        assert_eq!(v2.super_options(), ",nsdelegate,favordynmods,memory_localevents,memory_recursiveprot");
        assert_eq!(parse_mount("cgroup2", None).unwrap(), MountOpts { v2: true, ..MountOpts::default() });
        assert_eq!(parse_mount("ext4", None), Err(libc::ENODEV));
        for options in ["schedtune", "freezer", "cpuacct", "CPU", "cpu,unknown"] {
            assert_eq!(parse_mount("cgroup", Some(options)), Err(libc::ENOENT), "{options}");
        }
        for options in ["", "none,xattr", "name=", "name=a/b", "name=a b", "name=é", "cpu,other=1"] {
            assert_eq!(parse_mount("cgroup", Some(options)), Err(libc::EINVAL), "{options}");
        }
        assert!(parse_mount("cgroup", Some(&format!("name={}", "a".repeat(64)))).is_ok());
        assert_eq!(parse_mount("cgroup", Some(&format!("name={}", "a".repeat(65)))), Err(libc::EINVAL));
        for options in ["bad", "cpu", "none", "nsdelegate=1", " nsdelegate"] {
            assert_eq!(parse_mount("cgroup2", Some(options)), Err(libc::EINVAL));
        }
    }

    #[test]
    fn mount_reuse_conflicts_and_ids() {
        let mut groups = Cgroups::new("0-1");
        assert_eq!(groups.len(), 0);
        let v2 = groups.mount("cgroup2", None).unwrap();
        assert_eq!(groups.get(v2).id(), 0);
        let cpu = groups.mount("cgroup", Some("cpu,name=compute")).unwrap();
        assert_eq!(groups.get(cpu).id(), 1);
        assert_eq!(groups.mount("cgroup2", Some("nsdelegate")), Ok(v2));
        assert_eq!(groups.mount("cgroup", Some("name=compute,cpu,cpu,clone_children")), Ok(cpu));
        for options in ["cpu", "cpu,name=other", "cpu,memory", "memory,name=compute", "none,name=compute", "cpu,name=compute,noprefix"] {
            assert_eq!(groups.mount("cgroup", Some(options)), Err(libc::EBUSY), "{options}");
        }
        let cpuset = groups.mount("cpuset", Some("ignored")).unwrap();
        assert_eq!(groups.get(cpuset).id(), 2);
        assert_eq!(groups.mount("cgroup", Some("cpuset,noprefix")), Ok(cpuset));
        assert_eq!(groups.mount("cgroup", Some("cpuset")), Err(libc::EBUSY));
        let named = groups.mount("cgroup", Some("name=empty")).unwrap();
        assert_eq!(groups.get(named).id(), 3);
        assert_eq!(groups.mount("cgroup", Some("none,name=empty")), Ok(named));
        let memory = groups.mount("cgroup", Some("memory")).unwrap();
        assert_eq!(groups.get(memory).id(), 4);
        assert_eq!(groups.len(), 5);
        assert_eq!(groups.mount("cgroup2", Some("bad")), Err(libc::EINVAL));
    }

    #[test]
    fn exact_file_names_and_modes() {
        let mut v2 = tree("cgroup2", "");
        let child = v2.mkdir(ROOT, "child").unwrap();
        let expected: BTreeMap<_, _> = [
            ("cgroup.type", 0o644), ("cgroup.procs", 0o644), ("cgroup.threads", 0o644),
            ("cgroup.controllers", 0o444), ("cgroup.subtree_control", 0o644),
            ("cgroup.events", 0o444), ("cgroup.max.descendants", 0o644),
            ("cgroup.max.depth", 0o644), ("cgroup.stat", 0o444),
            ("cgroup.freeze", 0o644), ("cgroup.kill", 0o200), ("cpu.stat", 0o444),
        ].into_iter().map(|(name, mode)| (name.to_owned(), mode)).collect();
        assert_eq!(file_set(&v2, child), expected);
        let mut root_expected = expected;
        for name in ["cgroup.type", "cgroup.events", "cgroup.freeze", "cgroup.kill"] { root_expected.remove(name); }
        assert_eq!(file_set(&v2, ROOT), root_expected);
        assert_eq!(v2.files(child).len(), 12);
        assert_eq!(v2.files(ROOT).len(), 8);

        let mut memory = tree("cgroup", "memory");
        let child = memory.mkdir(ROOT, "apps").unwrap();
        let mut expected: BTreeMap<_, _> = [
            ("cgroup.procs", 0o644), ("cgroup.clone_children", 0o644),
            ("cgroup.sane_behavior", 0o444), ("tasks", 0o644),
            ("notify_on_release", 0o644), ("release_agent", 0o644),
            ("cgroup.event_control", 0o222), ("memory.failcnt", 0o644),
            ("memory.force_empty", 0o200), ("memory.kmem.failcnt", 0o644),
            ("memory.kmem.limit_in_bytes", 0o644), ("memory.kmem.max_usage_in_bytes", 0o644),
            ("memory.kmem.slabinfo", 0o444), ("memory.kmem.tcp.failcnt", 0o644),
            ("memory.kmem.tcp.limit_in_bytes", 0o644), ("memory.kmem.tcp.max_usage_in_bytes", 0o644),
            ("memory.kmem.tcp.usage_in_bytes", 0o444), ("memory.kmem.usage_in_bytes", 0o444),
            ("memory.limit_in_bytes", 0o644), ("memory.max_usage_in_bytes", 0o644),
            ("memory.memsw.failcnt", 0o644), ("memory.memsw.limit_in_bytes", 0o644),
            ("memory.memsw.max_usage_in_bytes", 0o644), ("memory.memsw.usage_in_bytes", 0o444),
            ("memory.move_charge_at_immigrate", 0o644), ("memory.oom_control", 0o644),
            ("memory.pressure_level", 0o000), ("memory.soft_limit_in_bytes", 0o644),
            ("memory.stat", 0o444), ("memory.swappiness", 0o644),
            ("memory.usage_in_bytes", 0o444), ("memory.use_hierarchy", 0o644),
        ].into_iter().map(|(name, mode)| (name.to_owned(), mode)).collect();
        assert_eq!(file_set(&memory, ROOT), expected);
        assert_eq!(expected.len(), 32);
        expected.remove("release_agent");
        expected.remove("cgroup.sane_behavior");
        assert_eq!(file_set(&memory, child), expected);

        let plain = tree("cpuset", "");
        let prefixed = tree("cgroup", "cpuset");
        let expected: BTreeMap<_, _> = [
            ("cpus", 0o644), ("mems", 0o644), ("effective_cpus", 0o444), ("effective_mems", 0o444),
            ("cpu_exclusive", 0o644), ("mem_exclusive", 0o644), ("mem_hardwall", 0o644),
            ("sched_load_balance", 0o644), ("sched_relax_domain_level", 0o644),
            ("memory_migrate", 0o644), ("memory_pressure", 0o444), ("memory_spread_page", 0o644),
            ("memory_spread_slab", 0o644), ("memory_pressure_enabled", 0o644),
        ].into_iter().map(|(name, mode)| (name.to_owned(), mode)).collect();
        let core: BTreeSet<_> = ["cgroup.procs", "cgroup.clone_children", "cgroup.sane_behavior", "tasks", "notify_on_release", "release_agent"]
            .into_iter().collect();
        let plain_files = file_set(&plain, ROOT);
        let prefix_files = file_set(&prefixed, ROOT);
        assert_eq!(plain_files.iter().filter(|(name, _)| !core.contains(name.as_str()))
            .map(|(name, mode)| (name.clone(), *mode)).collect::<BTreeMap<_, _>>(), expected);
        assert_eq!(prefix_files.iter().filter(|(name, _)| !core.contains(name.as_str()))
            .map(|(name, mode)| (name.strip_prefix("cpuset.").unwrap().to_owned(), *mode)).collect::<BTreeMap<_, _>>(), expected);
        let memory_plain = tree("cgroup", "memory,noprefix");
        assert_eq!(file_set(&memory_plain, ROOT).get("cgroup.event_control"), Some(&0o222));
        assert!(!file_set(&memory_plain, ROOT).contains_key("memory.cgroup.event_control"));
    }

    #[test]
    fn directory_operations_and_v2_limits() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup2", "");
        assert_eq!(tree.lookup(""), Some(ROOT));
        assert_eq!(tree.name(ROOT), "");
        assert_eq!(tree.path(ROOT), "/");
        assert_eq!(tree.mkdir(99, "a"), Err(libc::ENOENT));
        for name in ["", ".", "..", "a/b", "a\nb"] { assert_eq!(tree.mkdir(ROOT, name), Err(libc::EINVAL)); }
        assert_eq!(tree.mkdir(ROOT, &"x".repeat(256)), Err(libc::ENAMETOOLONG));
        assert_eq!(tree.mkdir(ROOT, "cgroup.procs"), Err(libc::EEXIST));
        let long = tree.mkdir(ROOT, &"x".repeat(255)).unwrap();
        tree.rmdir(long, &procs).unwrap();
        let a = tree.mkdir(ROOT, "a").unwrap();
        assert!(a > long);
        assert_eq!(tree.mkdir(ROOT, "a"), Err(libc::EEXIST));
        let b = tree.mkdir(a, "b").unwrap();
        assert_eq!(tree.lookup("a/b"), Some(b));
        for path in ["/a", "a/", "a//b", "a/.", "missing"] { assert_eq!(tree.lookup(path), None); }
        assert_eq!(tree.path(b), "/a/b");
        assert_eq!(tree.name(b), "b");
        assert_eq!(tree.children(ROOT), vec![a]);
        assert_eq!(tree.children(a), vec![b]);
        assert_eq!(tree.count(), 3);
        assert_eq!(tree.rmdir(ROOT, &procs), Err(libc::EBUSY));
        assert_eq!(tree.rmdir(999, &procs), Err(libc::ENOENT));
        assert_eq!(tree.rmdir(a, &procs), Err(libc::EBUSY));
        write(&mut tree, ROOT, "cgroup.max.depth", "2", &procs);
        assert_eq!(tree.mkdir(b, "too-deep"), Err(libc::EAGAIN));
        write(&mut tree, ROOT, "cgroup.max.depth", "max", &procs);
        write(&mut tree, a, "cgroup.max.depth", "1", &procs);
        assert_eq!(tree.mkdir(b, "too-deep"), Err(libc::EAGAIN));
        write(&mut tree, a, "cgroup.max.depth", "max", &procs);
        write(&mut tree, ROOT, "cgroup.max.descendants", "2", &procs);
        assert_eq!(tree.mkdir(ROOT, "full"), Err(libc::EAGAIN));
        assert_eq!(tree.mkdir(b, "full"), Err(libc::EAGAIN));
        write(&mut tree, ROOT, "cgroup.max.descendants", "max", &procs);
        write(&mut tree, a, "cgroup.max.descendants", "1", &procs);
        assert_eq!(tree.mkdir(b, "full"), Err(libc::EAGAIN));
        assert_eq!(read(&tree, a, "cgroup.stat", &procs), "nr_descendants 1\nnr_dying_descendants 0\n");
        tree.rmdir(b, &procs).unwrap();
        assert!(tree.files(b).is_empty());
        assert_eq!(tree.lookup("a/b"), None);
        assert_eq!(tree.read(b, "cgroup.procs", &procs), Err(libc::ENOENT));
        bad(&mut tree, b, "cgroup.procs", "1", libc::ENOENT, &procs);
        let c = tree.mkdir(a, "c").unwrap();
        assert!(c > b);
        tree.rmdir(c, &procs).unwrap();
        write(&mut tree, a, "cgroup.max.depth", "0", &procs);
        assert_eq!(tree.mkdir(a, "blocked"), Err(libc::EAGAIN));
        write(&mut tree, a, "cgroup.max.depth", "max", &procs);
        write(&mut tree, a, "cgroup.max.descendants", "0", &procs);
        assert_eq!(tree.mkdir(a, "blocked"), Err(libc::EAGAIN));
        tree.rmdir(a, &procs).unwrap();
        assert_eq!(tree.count(), 1);
    }

    #[test]
    fn membership_moves_and_permissions() {
        let mut procs = FakeProcs::sample();
        let mut tree = tree("cgroup", "cpu");
        let a = tree.mkdir(ROOT, "a").unwrap();
        let b = tree.mkdir(ROOT, "b").unwrap();
        assert_eq!(read(&tree, ROOT, "cgroup.procs", &procs), "10\n20\n");
        assert_eq!(read(&tree, ROOT, "tasks", &procs), "10\n11\n12\n20\n");
        assert_eq!(read(&tree, a, "tasks", &procs), "");
        write(&mut tree, a, "tasks", " 0 \n", &procs); // caller thread 11 only
        assert_eq!(tree.task_cgroup(10, 10, &procs), ROOT);
        assert_eq!(tree.task_cgroup(10, 11, &procs), a);
        assert_eq!(read(&tree, a, "tasks", &procs), "11\n");
        assert_eq!(read(&tree, a, "cgroup.procs", &procs), "10\n");
        assert_eq!(read(&tree, ROOT, "cgroup.procs", &procs), "10\n20\n");
        write(&mut tree, b, "cgroup.procs", "0x0c", &procs); // a non-leader moves all threads
        for tid in [10, 11, 12] { assert_eq!(tree.task_cgroup(10, tid, &procs), b); }
        assert_eq!(read(&tree, a, "cgroup.procs", &procs), "");
        assert!(tree.threads.is_empty());
        write(&mut tree, a, "tasks", "024", &procs); // single-thread process 20
        procs.table.get_mut(&20).unwrap().threads.push(21);
        assert_eq!(tree.task_cgroup(20, 21, &procs), a);
        assert_eq!(read(&tree, a, "tasks", &procs), "20\n21\n");
        write(&mut tree, a, "cgroup.procs", "0", &procs);
        assert_eq!(read(&tree, a, "cgroup.procs", &procs), "10\n20\n");
        for text in ["-1", "08", "1junk", "2147483648", "", "1 2", "--1"] {
            bad(&mut tree, a, "tasks", text, libc::EINVAL, &procs);
        }
        for text in ["99", "2147483647"] { bad(&mut tree, a, "cgroup.procs", text, libc::ESRCH, &procs); }
        procs.table.get_mut(&20).unwrap().token = None;
        bad(&mut tree, a, "tasks", "20", libc::ESRCH, &procs);
        procs.denied.insert((10, false), libc::EPERM);
        bad(&mut tree, b, "tasks", "11", libc::EPERM, &procs);
        assert_eq!(tree.task_cgroup(10, 11, &procs), a);
        assert_eq!(procs.moves.borrow().last(), Some(&(10, false)));

        let mut v2 = super::tests::tree("cgroup2", "");
        let child = v2.mkdir(ROOT, "child").unwrap();
        write(&mut v2, child, "cgroup.procs", "11", &procs);
        assert_eq!(read(&v2, child, "cgroup.procs", &procs), "10\n");
        assert_eq!(read(&v2, child, "cgroup.threads", &procs), "10\n11\n12\n");
        assert_eq!(procs.moves.borrow().last(), Some(&(10, true)));
        bad(&mut v2, child, "cgroup.threads", "10", libc::EOPNOTSUPP, &procs);
        procs.denied.insert((10, true), libc::EACCES);
        bad(&mut v2, ROOT, "cgroup.procs", "0", libc::EACCES, &procs);
    }

    #[test]
    fn self_move_leaves_existing_children() {
        // 10 forked 30 and 30 has not registered yet; 10 moves itself: 30 stays.
        let mut procs = FakeProcs::sample();
        procs.add(30, 300, Some(10), &[30]);
        let mut tree = tree("cgroup", "cpu");
        let a = tree.mkdir(ROOT, "a").unwrap();
        write(&mut tree, a, "cgroup.procs", "0", &procs);
        assert_eq!(tree.task_cgroup(10, 10, &procs), a);
        assert_eq!(tree.task_cgroup(30, 30, &procs), ROOT);
        tree.fork(10, 30, &procs); // registration later changes nothing
        assert_eq!(tree.task_cgroup(30, 30, &procs), ROOT);
        // A child forked after the move starts in a.
        procs.add(50, 500, Some(10), &[50]);
        tree.fork(10, 50, &procs);
        write(&mut tree, ROOT, "cgroup.procs", "0", &procs);
        assert_eq!(tree.task_cgroup(50, 50, &procs), a);
        assert_eq!(tree.task_cgroup(10, 10, &procs), ROOT);
    }

    #[test]
    fn membership_liveness_fork_and_pid_reuse() {
        let mut procs = FakeProcs::sample();
        procs.caller = (99, 99); // init moving others: no self-move pinning
        procs.add(30, 300, Some(10), &[30]);
        procs.add(40, 400, Some(30), &[40]);
        let mut tree = tree("cgroup", "cpu");
        let a = tree.mkdir(ROOT, "a").unwrap();
        let b = tree.mkdir(ROOT, "b").unwrap();
        write(&mut tree, a, "cgroup.procs", "10", &procs);
        assert_eq!(tree.task_cgroup(40, 40, &procs), a); // nearest recorded ancestor
        tree.fork(10, 30, &procs);
        write(&mut tree, b, "cgroup.procs", "10", &procs);
        assert_eq!(tree.task_cgroup(30, 30, &procs), a); // fork snapshot
        assert_eq!(tree.task_cgroup(40, 40, &procs), a);
        tree.fork(10, 30, &procs);
        assert_eq!(tree.task_cgroup(30, 30, &procs), a); // do not override explicit record
        tree.fork(10, 999, &procs);
        assert!(!tree.processes.contains_key(&999));
        assert_eq!(tree.rmdir(a, &procs), Err(libc::EBUSY));
        procs.table.get_mut(&30).unwrap().token = None;
        procs.table.get_mut(&40).unwrap().token = None;
        tree.rmdir(a, &procs).unwrap();
        assert_eq!(tree.rmdir(b, &procs), Err(libc::EBUSY));
        procs.table.get_mut(&10).unwrap().token = Some(101); // pid reused; no old membership
        assert_eq!(tree.task_cgroup(10, 10, &procs), ROOT);
        assert_eq!(read(&tree, b, "tasks", &procs), "");
        tree.rmdir(b, &procs).unwrap();
        assert!(tree.processes.is_empty());

        let a = tree.mkdir(ROOT, "a").unwrap();
        write(&mut tree, a, "tasks", "11", &procs);
        assert_eq!(tree.rmdir(a, &procs), Err(libc::EBUSY));
        procs.table.get_mut(&10).unwrap().threads.retain(|tid| *tid != 11);
        assert_eq!(tree.task_cgroup(10, 11, &procs), ROOT); // dead thread record ignored
        tree.rmdir(a, &procs).unwrap();
        assert!(tree.threads.is_empty());
        let b = tree.mkdir(ROOT, "b").unwrap();
        write(&mut tree, b, "tasks", "12", &procs);
        procs.table.get_mut(&10).unwrap().token = Some(102);
        assert_eq!(tree.task_cgroup(10, 12, &procs), ROOT);
        tree.rmdir(b, &procs).unwrap();
    }

    #[test]
    fn parent_walk_is_bounded_and_nearest_record_wins() {
        let mut procs = FakeProcs::default();
        for pid in 1..=67 { procs.add(pid, pid as u64, Some(pid + 1), &[pid]); }
        let mut tree = tree("cgroup", "cpu");
        let a = tree.mkdir(ROOT, "a").unwrap();
        write(&mut tree, a, "cgroup.procs", "65", &procs);
        assert_eq!(tree.task_cgroup(1, 1, &procs), a); // exactly 64 ancestors
        write(&mut tree, ROOT, "cgroup.procs", "65", &procs);
        let b = tree.mkdir(ROOT, "b").unwrap();
        write(&mut tree, b, "cgroup.procs", "66", &procs);
        assert_eq!(tree.task_cgroup(1, 1, &procs), ROOT);
        assert_eq!(tree.task_cgroup(2, 2, &procs), ROOT); // nearer explicit root record
        procs.table.get_mut(&65).unwrap().token = Some(650);
        assert_eq!(tree.task_cgroup(2, 2, &procs), b);
        procs.table.get_mut(&66).unwrap().parent = Some(1); // parent cycle terminates
        assert_eq!(tree.task_cgroup(1, 1, &procs), ROOT);
    }

    #[test]
    fn core_flags_release_agent_and_file_permissions() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup", "cpuset,cpu,blkio,memory");
        assert_eq!(read(&tree, ROOT, "cgroup.clone_children", &procs), "0\n");
        assert_eq!(read(&tree, ROOT, "notify_on_release", &procs), "0\n");
        assert_eq!(read(&tree, ROOT, "cgroup.sane_behavior", &procs), "0\n");
        assert_eq!(read(&tree, ROOT, "release_agent", &procs), "\n");
        for file in ["cgroup.clone_children", "notify_on_release"] {
            write(&mut tree, ROOT, file, " 0x10\r\n", &procs);
            assert_eq!(read(&tree, ROOT, file, &procs), "1\n");
            for text in ["-1", "junk", "18446744073709551616"] {
                bad(&mut tree, ROOT, file, text, libc::EINVAL, &procs);
            }
        }
        write(&mut tree, ROOT, "release_agent", " \t/sbin/agent arg\r\n", &procs);
        assert_eq!(read(&tree, ROOT, "release_agent", &procs), "/sbin/agent arg\n");
        write(&mut tree, ROOT, "release_agent", " \n", &procs);
        assert_eq!(read(&tree, ROOT, "release_agent", &procs), "\n");
        let child = tree.mkdir(ROOT, "child").unwrap();
        for file in ["cgroup.clone_children", "notify_on_release"] {
            assert_eq!(read(&tree, child, file, &procs), "1\n");
            write(&mut tree, ROOT, file, "0", &procs);
            assert_eq!(read(&tree, child, file, &procs), "1\n");
            write(&mut tree, child, file, "0", &procs);
            assert_eq!(read(&tree, child, file, &procs), "0\n");
        }
        for file in ["release_agent", "cgroup.sane_behavior", "cpuset.memory_pressure_enabled"] {
            assert_eq!(tree.read(child, file, &procs), Err(libc::ENOENT));
            bad(&mut tree, child, file, "0", libc::ENOENT, &procs);
        }
        assert_eq!(tree.read(ROOT, "missing", &procs), Err(libc::ENOENT));
        bad(&mut tree, ROOT, "missing", "0", libc::ENOENT, &procs);
        for cg in [ROOT, child] {
            for (name, mode) in tree.files(cg) {
                if mode & 0o222 == 0 { bad(&mut tree, cg, &name, "0", libc::EINVAL, &procs); }
                if mode & 0o444 == 0 { assert_eq!(tree.read(cg, &name, &procs), Err(libc::EINVAL), "{name}"); }
            }
        }
        assert_eq!(tree.write(child, "cpu.shares", &[0xff], &procs), Err(libc::EINVAL));
        bad(&mut tree, child, "cpu.shares", "\u{a0}2", libc::EINVAL, &procs); // strstrip is ASCII
    }

    #[test]
    fn cpuset_lists_inheritance_and_validation() {
        let procs = FakeProcs::sample();
        let mut tree = tree("cpuset", "");
        for file in ["cpus", "effective_cpus"] { assert_eq!(read(&tree, ROOT, file, &procs), "0-3,6\n"); }
        for file in ["mems", "effective_mems"] { assert_eq!(read(&tree, ROOT, file, &procs), "0\n"); }
        assert_eq!(read(&tree, ROOT, "release_agent", &procs), "/sbin/cpuset_release_agent\n");
        let a = tree.mkdir(ROOT, "a").unwrap();
        assert_eq!(read(&tree, a, "cpus", &procs), "\n");
        assert_eq!(read(&tree, a, "mems", &procs), "\n");
        bad(&mut tree, a, "tasks", "10", libc::ENOSPC, &procs);
        write(&mut tree, a, "cpus", " 6,1-3,0,2\n", &procs);
        assert_eq!(read(&tree, a, "cpus", &procs), "0-3,6\n");
        bad(&mut tree, a, "cgroup.procs", "10", libc::ENOSPC, &procs);
        write(&mut tree, a, "mems", "0", &procs);
        for (file, value) in [("cpus", "0"), ("mems", "0")] {
            bad(&mut tree, ROOT, file, value, libc::EACCES, &procs);
        }
        for text in ["4", "7", "0-7", "-1", "0x1", "3-1", "1,,2", "1 2", "0-"] {
            bad(&mut tree, a, "cpus", text, libc::EINVAL, &procs);
        }
        bad(&mut tree, a, "mems", "1", libc::EINVAL, &procs);
        write(&mut tree, a, "cgroup.clone_children", "1", &procs);
        let b = tree.mkdir(a, "b").unwrap();
        assert_eq!(read(&tree, b, "cpus", &procs), "0-3,6\n");
        assert_eq!(read(&tree, b, "mems", &procs), "0\n");
        bad(&mut tree, a, "cpus", "0", libc::EBUSY, &procs);
        bad(&mut tree, a, "mems", "", libc::EBUSY, &procs);
        write(&mut tree, b, "cpus", "0-1", &procs);
        write(&mut tree, a, "cpus", "0-1", &procs);
        assert_eq!(read(&tree, b, "effective_cpus", &procs), "0-1\n");
        write(&mut tree, b, "cgroup.procs", "10", &procs);
        bad(&mut tree, b, "cpus", "", libc::ENOSPC, &procs);
        bad(&mut tree, b, "mems", "", libc::ENOSPC, &procs);
        write(&mut tree, ROOT, "cgroup.procs", "10", &procs);
        write(&mut tree, b, "cpus", "", &procs);
        write(&mut tree, b, "mems", " \n", &procs);
        assert_eq!(read(&tree, b, "effective_cpus", &procs), "\n");
        assert_eq!(read(&tree, b, "effective_mems", &procs), "\n");
        for (file, initial) in [
            ("cpu_exclusive", "0\n"), ("mem_exclusive", "0\n"), ("mem_hardwall", "0\n"),
            ("sched_load_balance", "1\n"), ("memory_migrate", "0\n"),
            ("memory_spread_page", "0\n"), ("memory_spread_slab", "0\n"),
        ] {
            assert_eq!(read(&tree, a, file, &procs), initial);
            write(&mut tree, a, file, "010", &procs);
            assert_eq!(read(&tree, a, file, &procs), "1\n");
            write(&mut tree, a, file, "0", &procs);
            assert_eq!(read(&tree, a, file, &procs), "0\n");
            bad(&mut tree, a, file, "-1", libc::EINVAL, &procs);
            bad(&mut tree, a, file, "1junk", libc::EINVAL, &procs);
        }
        write(&mut tree, ROOT, "memory_pressure_enabled", "2", &procs);
        assert_eq!(read(&tree, ROOT, "memory_pressure_enabled", &procs), "1\n");
        bad(&mut tree, ROOT, "memory_pressure_enabled", "-1", libc::EINVAL, &procs);
        write(&mut tree, ROOT, "memory_pressure_enabled", "0", &procs);
        assert_eq!(read(&tree, ROOT, "memory_pressure_enabled", &procs), "0\n");
        assert_eq!(read(&tree, a, "sched_relax_domain_level", &procs), "-1\n");
        for text in ["-1", "0", "5", "+0x3"] {
            write(&mut tree, a, "sched_relax_domain_level", text, &procs);
        }
        assert_eq!(read(&tree, a, "sched_relax_domain_level", &procs), "3\n");
        for text in ["-2", "6", "bad", "9223372036854775808"] {
            bad(&mut tree, a, "sched_relax_domain_level", text, libc::EINVAL, &procs);
        }
        assert_eq!(read(&tree, a, "memory_pressure", &procs), "0\n");
        for file in ["memory_pressure", "effective_cpus", "effective_mems"] {
            bad(&mut tree, a, file, "0", libc::EINVAL, &procs);
        }
        let opts = parse_mount("cpuset", None).unwrap();
        let fallback = Hierarchy::new(1, &opts, "not a list");
        assert_eq!(read(&fallback, ROOT, "cpus", &procs), "0\n");
        let opts = parse_mount("cgroup", Some("cpuset,clone_children")).unwrap();
        let mut prefixed = Hierarchy::new(1, &opts, "0-1");
        let child = prefixed.mkdir(ROOT, "child").unwrap();
        assert_eq!(read(&prefixed, child, "cpuset.cpus", &procs), "0-1\n");
        write(&mut prefixed, child, "cpuset.cpus", "1", &procs);
        assert_eq!(read(&prefixed, child, "cpuset.effective_cpus", &procs), "1\n");
    }

    #[test]
    fn cpu_values_and_kernel_integer_syntax() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup", "cpu");
        let child = tree.mkdir(ROOT, "child").unwrap();
        assert_eq!(read(&tree, child, "cpu.shares", &procs), "1024\n");
        assert_eq!(read(&tree, child, "cpu.idle", &procs), "0\n");
        for (input, expected) in [("0", "2\n"), ("1", "2\n"), ("+0X10", "16\n"),
            ("010", "8\n"), ("262144", "262144\n"), ("18446744073709551615", "262144\n")]
        {
            write(&mut tree, child, "cpu.shares", input, &procs);
            assert_eq!(read(&tree, child, "cpu.shares", &procs), expected);
        }
        for input in ["", "-1", "-0", "0x", "09", "1.5", "2 3", "++1", "1\0", "18446744073709551616"] {
            bad(&mut tree, child, "cpu.shares", input, libc::EINVAL, &procs);
        }
        for input in ["+1", "00", "0x1"] { write(&mut tree, child, "cpu.idle", input, &procs); }
        assert_eq!(read(&tree, child, "cpu.idle", &procs), "1\n");
        write(&mut tree, child, "cpu.idle", "-0", &procs);
        assert_eq!(read(&tree, child, "cpu.idle", &procs), "0\n");
        for input in ["-1", "2", "garbage", "9223372036854775808"] {
            bad(&mut tree, child, "cpu.idle", input, libc::EINVAL, &procs);
        }
        bad(&mut tree, ROOT, "cpu.idle", "0", libc::EINVAL, &procs);
        assert_eq!(parse_i64("-0x8000000000000000"), Ok(i64::MIN));
        assert_eq!(parse_i64("-9223372036854775809"), Err(libc::EINVAL));
        assert_eq!(parse_i32("-2147483648"), Ok(i32::MIN));
        assert_eq!(parse_i32("2147483648"), Err(libc::EINVAL));
        assert_eq!(parse_i64("-+1"), Err(libc::EINVAL));
    }

    #[test]
    fn blkio_device_maps_and_statistics() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup", "blkio");
        let child = tree.mkdir(ROOT, "child").unwrap();
        for cg in [ROOT, child] {
            for suffix in ["bfq.io_service_bytes", "bfq.io_service_bytes_recursive", "bfq.io_serviced",
                "bfq.io_serviced_recursive", "throttle.io_service_bytes", "throttle.io_service_bytes_recursive",
                "throttle.io_serviced", "throttle.io_serviced_recursive"]
            {
                let file = format!("blkio.{suffix}");
                assert_eq!(read(&tree, cg, &file, &procs), "Total 0\n");
                bad(&mut tree, cg, &file, "0", libc::EINVAL, &procs);
            }
            write(&mut tree, cg, "blkio.reset_stats", "anything", &procs);
            assert_eq!(tree.write(cg, "blkio.reset_stats", &[0xff], &procs), Ok(()));
            assert_eq!(tree.read(cg, "blkio.reset_stats", &procs), Err(libc::EINVAL));
        }
        for suffix in ["read_bps_device", "read_iops_device", "write_bps_device", "write_iops_device"] {
            let file = format!("blkio.throttle.{suffix}");
            assert_eq!(read(&tree, child, &file, &procs), "");
            write(&mut tree, child, &file, " 8:10 400 \n", &procs);
            write(&mut tree, child, &file, "1:9 200", &procs);
            write(&mut tree, child, &file, "8:2 100", &procs);
            write(&mut tree, child, &file, "8:2 300", &procs);
            assert_eq!(read(&tree, child, &file, &procs), "1:9 200\n8:2 300\n8:10 400\n");
            assert_eq!(read(&tree, ROOT, &file, &procs), "");
            for text in ["", "8 10", "8:1", "8:1:2 3", "-1:0 2", "0:4294967296 1",
                "4294967296:0 1", "8:1 -1", "8:1 2 extra", "8:1 maximum", "8:1 18446744073709551616"]
            { bad(&mut tree, child, &file, text, libc::EINVAL, &procs); }
            write(&mut tree, child, &file, "8:2 max", &procs);
            write(&mut tree, child, &file, "1:9 0", &procs);
            assert_eq!(read(&tree, child, &file, &procs), "8:10 400\n");
            write(&mut tree, child, &file, "8:10 max", &procs);
            assert_eq!(read(&tree, child, &file, &procs), "");
        }
    }

    #[test]
    fn memory_limits_memparse_and_stat() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup", "memory");
        let child = tree.mkdir(ROOT, "child").unwrap();
        for suffix in ["limit_in_bytes", "memsw.limit_in_bytes", "soft_limit_in_bytes", "kmem.limit_in_bytes", "kmem.tcp.limit_in_bytes"] {
            assert_eq!(read(&tree, child, &format!("memory.{suffix}"), &procs), format!("{MEMORY_UNLIMITED}\n"));
        }
        let file = "memory.soft_limit_in_bytes";
        for (input, expected) in [
            ("-1", MEMORY_UNLIMITED), ("0", 0), ("4095", 0), ("4097", 4096),
            ("8191", 4096), ("9k", 8192), ("4K", 4096), ("1m", 1 << 20),
            ("1M", 1 << 20), ("1g", 1 << 30), ("1G", 1 << 30),
            ("1t", 1 << 40), ("1T", 1 << 40), ("1p", 1 << 50), ("1P", 1 << 50),
            ("1e", 1 << 60), ("1E", 1 << 60), ("8E", MEMORY_UNLIMITED),
            ("18446744073709551615", MEMORY_UNLIMITED),
            ("18446744073709551615E", MEMORY_UNLIMITED),
        ] {
            write(&mut tree, child, file, input, &procs);
            assert_eq!(read(&tree, child, file, &procs), format!("{expected}\n"), "{input}");
        }
        for input in ["", "-2", "+1", "1KB", "1kk", "1.5m", "m", "1 m", "0x1000", "1kgarbage", "18446744073709551616"] {
            bad(&mut tree, child, file, input, libc::EINVAL, &procs);
        }
        for file in ["memory.limit_in_bytes", "memory.memsw.limit_in_bytes"] {
            bad(&mut tree, ROOT, file, "4096", libc::EINVAL, &procs);
        }
        bad(&mut tree, child, "memory.memsw.limit_in_bytes", "8192", libc::EINVAL, &procs);
        write(&mut tree, child, "memory.limit_in_bytes", "4097", &procs);
        write(&mut tree, child, "memory.memsw.limit_in_bytes", "8193", &procs);
        assert_eq!(read(&tree, child, "memory.limit_in_bytes", &procs), "4096\n");
        assert_eq!(read(&tree, child, "memory.memsw.limit_in_bytes", &procs), "8192\n");
        bad(&mut tree, child, "memory.limit_in_bytes", "12k", libc::EINVAL, &procs);
        bad(&mut tree, child, "memory.memsw.limit_in_bytes", "4095", libc::EINVAL, &procs);
        assert_eq!(read(&tree, child, "memory.limit_in_bytes", &procs), "4096\n");
        assert_eq!(read(&tree, child, "memory.memsw.limit_in_bytes", &procs), "8192\n");
        assert_eq!(read(&tree, child, "memory.stat", &procs), concat!(
            "cache 0\nrss 0\nrss_huge 0\nshmem 0\nmapped_file 0\ndirty 0\nwriteback 0\nswap 0\n",
            "pgpgin 0\npgpgout 0\npgfault 0\npgmajfault 0\ninactive_anon 0\nactive_anon 0\n",
            "inactive_file 0\nactive_file 0\nunevictable 0\n",
            "hierarchical_memory_limit 4096\nhierarchical_memsw_limit 8192\n",
            "total_cache 0\ntotal_rss 0\ntotal_rss_huge 0\ntotal_shmem 0\ntotal_mapped_file 0\n",
            "total_dirty 0\ntotal_writeback 0\ntotal_swap 0\ntotal_pgpgin 0\ntotal_pgpgout 0\n",
            "total_pgfault 0\ntotal_pgmajfault 0\ntotal_inactive_anon 0\ntotal_active_anon 0\n",
            "total_inactive_file 0\ntotal_active_file 0\ntotal_unevictable 0\n"));
        for cg in [ROOT, child] {
            bad(&mut tree, cg, "memory.kmem.limit_in_bytes", "4096", libc::EOPNOTSUPP, &procs);
            write(&mut tree, cg, "memory.kmem.tcp.limit_in_bytes", "16K", &procs);
            assert_eq!(read(&tree, cg, "memory.kmem.tcp.limit_in_bytes", &procs), "16384\n");
            write(&mut tree, cg, "memory.soft_limit_in_bytes", "0", &procs);
            assert_eq!(read(&tree, cg, "memory.soft_limit_in_bytes", &procs), "0\n");
        }
        write(&mut tree, child, "memory.memsw.limit_in_bytes", "-1", &procs);
        write(&mut tree, child, "memory.limit_in_bytes", "-1", &procs);
        assert_eq!(read(&tree, child, "memory.limit_in_bytes", &procs), format!("{MEMORY_UNLIMITED}\n"));
    }

    #[test]
    fn memory_flags_resets_event_control_and_readonly_files() {
        let procs = FakeProcs::default();
        let mut tree = tree("cgroup", "memory");
        let child = tree.mkdir(ROOT, "child").unwrap();
        assert_eq!(read(&tree, child, "memory.swappiness", &procs), "60\n");
        assert_eq!(read(&tree, child, "memory.use_hierarchy", &procs), "1\n");
        assert_eq!(read(&tree, child, "memory.move_charge_at_immigrate", &procs), "0\n");
        assert_eq!(read(&tree, child, "memory.oom_control", &procs), "oom_kill_disable 0\nunder_oom 0\noom_kill 0\n");
        for cg in [ROOT, child] {
            for value in ["0", "200", "0xc8"] { write(&mut tree, cg, "memory.swappiness", value, &procs); }
            assert_eq!(read(&tree, cg, "memory.swappiness", &procs), "200\n");
            for value in ["201", "-1", "garbage"] { bad(&mut tree, cg, "memory.swappiness", value, libc::EINVAL, &procs); }
            for value in ["1", "2", "3", "0"] { write(&mut tree, cg, "memory.move_charge_at_immigrate", value, &procs); }
            assert_eq!(read(&tree, cg, "memory.move_charge_at_immigrate", &procs), "0\n");
            for value in ["4", "-1", "x"] { bad(&mut tree, cg, "memory.move_charge_at_immigrate", value, libc::EINVAL, &procs); }
            write(&mut tree, cg, "memory.use_hierarchy", " 1\n", &procs);
            for value in ["0", "2", "0x1", "+1", "01", "junk", ""] {
                bad(&mut tree, cg, "memory.use_hierarchy", value, libc::EINVAL, &procs);
            }
            for suffix in ["failcnt", "kmem.failcnt", "kmem.tcp.failcnt", "memsw.failcnt",
                "max_usage_in_bytes", "kmem.max_usage_in_bytes", "kmem.tcp.max_usage_in_bytes", "memsw.max_usage_in_bytes"]
            {
                let file = format!("memory.{suffix}");
                assert_eq!(read(&tree, cg, &file, &procs), "0\n");
                write(&mut tree, cg, &file, "not a number", &procs);
                assert_eq!(tree.write(cg, &file, &[0xff], &procs), Ok(()));
                assert_eq!(read(&tree, cg, &file, &procs), "0\n");
            }
            for suffix in ["usage_in_bytes", "kmem.usage_in_bytes", "kmem.tcp.usage_in_bytes", "memsw.usage_in_bytes"] {
                let file = format!("memory.{suffix}");
                assert_eq!(read(&tree, cg, &file, &procs), "0\n");
                bad(&mut tree, cg, &file, "0", libc::EINVAL, &procs);
            }
            assert_eq!(read(&tree, cg, "memory.kmem.slabinfo", &procs), "slabinfo - version: 2.1\n");
            for file in ["memory.kmem.slabinfo", "memory.stat", "memory.pressure_level"] {
                bad(&mut tree, cg, file, "0", libc::EINVAL, &procs);
            }
            assert_eq!(tree.read(cg, "memory.pressure_level", &procs), Err(libc::EINVAL));
            assert_eq!(tree.read(cg, "memory.force_empty", &procs), Err(libc::EINVAL));
            for text in ["3 4 100", " 0\t 4294967295\t low high\n"] {
                write(&mut tree, cg, "cgroup.event_control", text, &procs);
            }
            for text in ["", "3", "3 4", "3 4 \n", "-1 4 low", "3 4294967296 low", "a 4 low"] {
                bad(&mut tree, cg, "cgroup.event_control", text, libc::EINVAL, &procs);
            }
            assert_eq!(tree.read(cg, "cgroup.event_control", &procs), Err(libc::EINVAL));
        }
        write(&mut tree, child, "memory.oom_control", "1", &procs);
        assert_eq!(read(&tree, child, "memory.oom_control", &procs), "oom_kill_disable 1\nunder_oom 0\noom_kill 0\n");
        for value in ["2", "-1", "nonsense"] { bad(&mut tree, child, "memory.oom_control", value, libc::EINVAL, &procs); }
        write(&mut tree, child, "memory.oom_control", "0", &procs);
        assert_eq!(read(&tree, child, "memory.oom_control", &procs), "oom_kill_disable 0\nunder_oom 0\noom_kill 0\n");
        bad(&mut tree, ROOT, "memory.oom_control", "0", libc::EINVAL, &procs);
        bad(&mut tree, ROOT, "memory.force_empty", "anything", libc::EINVAL, &procs);
        write(&mut tree, child, "memory.force_empty", "anything", &procs);
        assert_eq!(tree.write(child, "memory.force_empty", &[0xff], &procs), Ok(()));
    }

    #[test]
    fn v2_controls_events_freeze_and_kill() {
        let mut procs = FakeProcs::sample();
        procs.caller = (99, 99);
        procs.add(30, 300, Some(10), &[30, 31]);
        let mut tree = tree("cgroup2", "");
        let a = tree.mkdir(ROOT, "a").unwrap();
        let b = tree.mkdir(a, "b").unwrap();
        let sibling = tree.mkdir(ROOT, "sibling").unwrap();
        assert_eq!(read(&tree, a, "cgroup.type", &procs), "domain\n");
        assert_eq!(read(&tree, a, "cgroup.controllers", &procs), "\n");
        assert_eq!(read(&tree, a, "cgroup.subtree_control", &procs), "\n");
        assert_eq!(read(&tree, a, "cpu.stat", &procs), "usage_usec 0\nuser_usec 0\nsystem_usec 0\n");
        assert_eq!(read(&tree, a, "cgroup.events", &procs), "populated 0\nfrozen 0\n");
        write(&mut tree, a, "cgroup.type", "domain", &procs);
        bad(&mut tree, a, "cgroup.type", "threaded", libc::EOPNOTSUPP, &procs);
        for value in ["domain threaded", "invalid", ""] { bad(&mut tree, a, "cgroup.type", value, libc::EINVAL, &procs); }
        write(&mut tree, a, "cgroup.subtree_control", " \t\n", &procs);
        for value in ["+cpu", "-memory", "cpu", "0"] { bad(&mut tree, a, "cgroup.subtree_control", value, libc::EINVAL, &procs); }
        for cg in [ROOT, a] {
            for file in ["cgroup.max.descendants", "cgroup.max.depth"] {
                assert_eq!(read(&tree, cg, file, &procs), "max\n");
                for value in ["0", "0x7fffffff", "010"] { write(&mut tree, cg, file, value, &procs); }
                assert_eq!(read(&tree, cg, file, &procs), "8\n");
                bad(&mut tree, cg, file, "-1", libc::ERANGE, &procs);
                for value in ["garbage", "2147483648", "", "08", "max extra"] {
                    bad(&mut tree, cg, file, value, libc::EINVAL, &procs);
                }
                assert_eq!(read(&tree, cg, file, &procs), "8\n");
                write(&mut tree, cg, file, "max", &procs);
                assert_eq!(read(&tree, cg, file, &procs), "max\n");
            }
        }
        assert_eq!(read(&tree, a, "cgroup.freeze", &procs), "0\n");
        for value in ["-1", "2", "2147483647"] { bad(&mut tree, a, "cgroup.freeze", value, libc::ERANGE, &procs); }
        for value in ["garbage", "2147483648", "1x", ""] { bad(&mut tree, a, "cgroup.freeze", value, libc::EINVAL, &procs); }
        write(&mut tree, a, "cgroup.freeze", "+0x1", &procs);
        assert_eq!(read(&tree, a, "cgroup.freeze", &procs), "1\n");
        assert_eq!(read(&tree, b, "cgroup.freeze", &procs), "0\n");
        assert_eq!(read(&tree, b, "cgroup.events", &procs), "populated 0\nfrozen 1\n");
        assert_eq!(read(&tree, sibling, "cgroup.events", &procs), "populated 0\nfrozen 0\n");
        write(&mut tree, b, "cgroup.procs", "11", &procs);
        assert_eq!(read(&tree, a, "cgroup.events", &procs), "populated 1\nfrozen 1\n");
        assert_eq!(read(&tree, b, "cgroup.events", &procs), "populated 1\nfrozen 1\n");
        assert_eq!(read(&tree, b, "cgroup.procs", &procs), "10\n30\n"); // unrecorded child inherits
        write(&mut tree, a, "cgroup.freeze", "0", &procs);
        assert_eq!(read(&tree, b, "cgroup.events", &procs), "populated 1\nfrozen 0\n");
        write(&mut tree, b, "cgroup.freeze", "1", &procs);
        assert_eq!(read(&tree, a, "cgroup.events", &procs), "populated 1\nfrozen 0\n");
        for value in ["-1", "0", "2"] { bad(&mut tree, a, "cgroup.kill", value, libc::ERANGE, &procs); }
        for value in ["junk", "", "2147483648"] { bad(&mut tree, a, "cgroup.kill", value, libc::EINVAL, &procs); }
        assert!(procs.killed.borrow().is_empty());
        write(&mut tree, a, "cgroup.kill", "1", &procs);
        assert_eq!(*procs.killed.borrow(), vec![10, 30]);
        procs.killed.borrow_mut().clear();
        procs.table.get_mut(&30).unwrap().token = None;
        write(&mut tree, b, "cgroup.kill", "1", &procs);
        assert_eq!(*procs.killed.borrow(), vec![10]);
        procs.table.get_mut(&10).unwrap().token = None;
        assert_eq!(read(&tree, a, "cgroup.events", &procs), "populated 0\nfrozen 0\n");
        assert_eq!(read(&tree, b, "cgroup.events", &procs), "populated 0\nfrozen 1\n");
        assert_eq!(read(&tree, ROOT, "cgroup.stat", &procs), "nr_descendants 3\nnr_dying_descendants 0\n");
        tree.rmdir(b, &procs).unwrap();
        assert_eq!(read(&tree, a, "cgroup.stat", &procs), "nr_descendants 0\nnr_dying_descendants 0\n");
        for cg in [ROOT, a] {
            for (file, mode) in tree.files(cg) {
                if mode & 0o222 == 0 { bad(&mut tree, cg, &file, "1", libc::EINVAL, &procs); }
                if mode & 0o444 == 0 { assert_eq!(tree.read(cg, &file, &procs), Err(libc::EINVAL)); }
            }
        }
        for file in ["cgroup.type", "cgroup.events", "cgroup.freeze", "cgroup.kill"] {
            assert_eq!(tree.read(ROOT, file, &procs), Err(libc::ENOENT));
            bad(&mut tree, ROOT, file, "1", libc::ENOENT, &procs);
        }
    }

    #[test]
    fn proc_reports_and_fork_across_hierarchies() {
        let mut procs = FakeProcs::sample();
        procs.caller = (99, 99);
        procs.add(30, 300, Some(10), &[30]);
        let mut groups = Cgroups::new("0-3");
        assert_eq!(groups.proc_text(10, 10, &procs), "0::/\n");
        assert_eq!(groups.cgroups_text(), "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t0\t1\t1\ncpu\t0\t1\t1\nblkio\t0\t1\t1\nmemory\t0\t1\t1\n");
        let blkio = groups.mount("cgroup", Some("blkio")).unwrap();
        let v2 = groups.mount("cgroup2", Some("memory_recursiveprot")).unwrap();
        let cpu = groups.mount("cgroup", Some("cpu")).unwrap();
        let cpuset = groups.mount("cpuset", None).unwrap();
        let memory = groups.mount("cgroup", Some("memory")).unwrap();
        assert_eq!(groups.proc_text(10, 10, &procs), "4:memory:/\n3:cpuset:/\n2:cpu:/\n1:blkio:/\n0::/\n");
        let a = groups.get_mut(cpu).mkdir(ROOT, "a").unwrap();
        let b = groups.get_mut(cpu).mkdir(a, "b").unwrap();
        write(groups.get_mut(cpu), b, "tasks", "11", &procs);
        assert_eq!(groups.proc_text(10, 11, &procs), "4:memory:/\n3:cpuset:/\n2:cpu:/a/b\n1:blkio:/\n0::/\n");
        let unified = groups.get_mut(v2).mkdir(ROOT, "unified").unwrap();
        write(groups.get_mut(v2), unified, "cgroup.procs", "10", &procs);
        write(groups.get_mut(blkio), ROOT, "cgroup.procs", "10", &procs);
        let _ = groups.get_mut(cpuset).mkdir(ROOT, "empty").unwrap();
        let _ = groups.get_mut(memory).mkdir(ROOT, "apps").unwrap();
        groups.fork(10, 30, &procs);
        write(groups.get_mut(v2), ROOT, "cgroup.procs", "10", &procs);
        assert_eq!(groups.proc_text(30, 30, &procs), "4:memory:/\n3:cpuset:/\n2:cpu:/\n1:blkio:/\n0::/unified\n");
        assert_eq!(groups.cgroups_text(), "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t3\t2\t1\ncpu\t2\t3\t1\nblkio\t1\t1\t1\nmemory\t4\t2\t1\n");
        let named = groups.mount("cgroup", Some("name=tracking")).unwrap();
        let tracker = groups.get_mut(named).mkdir(ROOT, "track").unwrap();
        write(groups.get_mut(named), tracker, "cgroup.procs", "10", &procs);
        assert_eq!(groups.proc_text(10, 10, &procs), "5:name=tracking:/track\n4:memory:/\n3:cpuset:/\n2:cpu:/\n1:blkio:/\n0::/\n");
        let mut combined = Cgroups::new("0");
        combined.mount("cgroup", Some("memory,cpu,name=combo")).unwrap();
        assert_eq!(combined.proc_text(10, 10, &procs), "1:cpu,memory,name=combo:/\n0::/\n");
        let unified = combined.mount("cgroup2", None).unwrap();
        combined.get_mut(unified).mkdir(ROOT, "a").unwrap();
        assert_eq!(combined.cgroups_text(), "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t0\t2\t1\ncpu\t1\t1\t1\nblkio\t0\t2\t1\nmemory\t1\t1\t1\n");
    }

    #[test]
    fn list_parser_formatter_and_round_trips() {
        for (text, expected) in [("", ""), (" \t\n", ""), ("3,1-2,2,0,6,8-9", "0-3,6,8-9"),
            ("0-0", "0"), (" 1,2,3,5 \n", "1-3,5"), ("0001,03", "1,3")]
        {
            let set = parse_list(text, 10).unwrap();
            assert_eq!(format_list(&set), expected);
            assert_eq!(parse_list(&format_list(&set), 10), Ok(set));
        }
        for text in [",", "0,", ",0", "1,,2", "1 -2", "1, 2", "2-1", "-1", "1-", "1-2-3",
            "0x1", "+1", "10", "0-10", "4294967296", "a", "1\n2"]
        { assert_eq!(parse_list(text, 10), Err(libc::EINVAL), "{text:?}"); }
        assert_eq!(parse_list("", 0), Ok(BTreeSet::new()));
        assert_eq!(parse_list("0", 0), Err(libc::EINVAL));
        assert_eq!(parse_list("4294967295", u32::MAX), Err(libc::EINVAL));
        assert_eq!(format_list(&BTreeSet::from([u32::MAX - 1, u32::MAX])), "4294967294-4294967295");
        for mask in 0..256 {
            let set: BTreeSet<_> = (0..8).filter(|id| mask & (1 << id) != 0).collect();
            assert_eq!(parse_list(&format_list(&set), 8), Ok(set));
        }
    }
}
