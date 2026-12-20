//! Per-instance Linux 6.1 GKI sysctls. Captured values are post-init; the three
//! security-search knobs deliberately retain their kernel boot defaults.
use crate::{
    channel::Call,
    identity,
    shm::NodeAttrs,
    vfs::{File, OpenFile, Vfs},
};
use appos_proto::{NODE_F_SYNC, NODE_F_SYSCTL};
use std::sync::{Arc, Mutex};
const CAP_SYS_ADMIN: u32 = 21;
const fn err(e: i32) -> i64 {
    -(e as i64)
}

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Int {
        min: i64,
        max: i64,
    },
    IntVec {
        n: usize,
        min: i64,
        max: i64,
    },
    Str {
        maxlen: usize,
    },
    /// proc_doulongvec_minmax (64-bit arm64), not a signed int handler.
    ULong {
        min: u64,
        max: u64,
    },
    Dir,
}
#[derive(Debug)]
pub struct Sysctl {
    pub path: String,
    pub mode: u32,
    pub kind: Kind,
    pub sysadmin: bool,
    value: Mutex<String>,
}
impl Sysctl {
    fn new(path: &str, mode: u32, kind: Kind, sysadmin: bool, value: &str) -> Self {
        Self {
            path: path.into(),
            mode,
            kind,
            sysadmin,
            value: Mutex::new(value.into()),
        }
    }
    fn get(&self) -> String {
        self.value.lock().expect("sysctl").clone()
    }
    fn set(&self, data: &[u8]) -> Result<(), i64> {
        let next = parse_kind(self.kind, data)?;
        let mut old = self.value.lock().expect("sysctl");
        if self.path.ends_with("/ping_group_range") {
            let v: Vec<i64> = next
                .split_whitespace()
                .map(|s| s.parse().unwrap())
                .collect();
            if v[0] > v[1] {
                return Err(err(libc::EINVAL));
            }
        }
        if self.path.ends_with("/unprivileged_bpf_disabled") && *old == "1" && next != "1" {
            return Err(err(libc::EPERM));
        }
        *old = next;
        Ok(())
    }
}
#[cfg(test)]
pub fn parse(data: &[u8]) -> Result<i64, i64> {
    let text = std::str::from_utf8(data).map_err(|_| err(libc::EINVAL))?;
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
    text.parse::<i32>()
        .map(i64::from)
        .map_err(|_| err(libc::EINVAL))
}
fn parse_kind(kind: Kind, data: &[u8]) -> Result<String, i64> {
    let invalid = || err(libc::EINVAL);
    let text = std::str::from_utf8(data).map_err(|_| invalid())?;
    match kind {
        Kind::Str { maxlen } => {
            let text = text.split('\0').next().unwrap_or("");
            let text = text.strip_suffix('\n').unwrap_or(text);
            Ok(text
                .chars()
                .scan(0, |n, c| {
                    *n += c.len_utf8();
                    (*n < maxlen).then_some(c)
                })
                .collect())
        }
        Kind::ULong { min, max } => {
            let value = text
                .trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0')
                .parse::<u64>()
                .map_err(|_| invalid())?;
            if value < min || value > max {
                return Err(invalid());
            }
            Ok(value.to_string())
        }
        Kind::Dir => Err(err(libc::EISDIR)),
        _ => {
            let (n, min, max) = match kind {
                Kind::Int { min, max } => (1, min, max),
                Kind::IntVec { n, min, max } => (n, min, max),
                _ => unreachable!(),
            };
            let values: Result<Vec<i64>, _> = text
                .trim_matches('\0')
                .split_ascii_whitespace()
                .map(|s| s.parse::<i64>().map_err(|_| invalid()))
                .collect();
            let values = values?;
            if values.len() != n || values.iter().any(|&v| v < min || v > max) {
                return Err(invalid());
            }
            Ok(values
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\t"))
        }
    }
}
/// proc_sys_permission/test_perm does not grant CAP_DAC_OVERRIDE a bypass.
pub fn allows(call: &Call, mode: u32, want: u32) -> bool {
    permitted(&identity::caller(call), mode, want)
}
fn permitted(me: &crate::cred::Cred, mode: u32, want: u32) -> bool {
    let shift = if me.euid == 0 {
        6
    } else if me.egid == 0 || me.groups.contains(&0) {
        3
    } else {
        0
    };
    ((mode >> shift) & want) == want
}

#[rustfmt::skip]
fn table(osrelease: &str) -> Vec<Sysctl> {
    use Kind::*;
    const I: i64 = i32::MAX as i64;
    const L: i64 = i64::MAX;
    let e = Sysctl::new;
    let mut t = vec![
        e("/proc/sys/kernel/arch", 0o444, Str { maxlen: 65 }, false, "aarch64"),
        e("/proc/sys/kernel/bpf_stats_enabled", 0o644, Int { min: 0, max: 1 }, true, "0"),
        e("/proc/sys/kernel/cad_pid", 0o600, Int { min: i32::MIN as i64, max: I }, false, "1"),
        e("/proc/sys/kernel/cap_last_cap", 0o444, Int { min: i32::MIN as i64, max: I }, false, "40"),
        e("/proc/sys/kernel/core_pattern", 0o644, Str { maxlen: 128 }, false, "core"),
        e("/proc/sys/kernel/core_pipe_limit", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/core_uses_pid", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/ctrl-alt-del", 0o644, Int { min: i32::MIN as i64, max: I }, false, "1"),
        e("/proc/sys/kernel/dmesg_restrict", 0o644, Int { min: 0, max: 1 }, true, "0"),
        e("/proc/sys/kernel/domainname", 0o644, Str { maxlen: 65 }, false, "localdomain"),
        e("/proc/sys/kernel/firmware_config", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/ftrace_dump_on_oops", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/hostname", 0o644, Str { maxlen: 65 }, false, "localhost"),
        e("/proc/sys/kernel/hung_task_all_cpu_backtrace", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/hung_task_check_count", 0o644, ULong { min: 0, max: u64::MAX }, false, "65535"),
        e("/proc/sys/kernel/hung_task_check_interval_secs", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/kernel/hung_task_panic", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/hung_task_timeout_secs", 0o644, ULong { min: 0, max: u64::MAX }, false, "720"),
        e("/proc/sys/kernel/hung_task_warnings", 0o644, Int { min: -1, max: I }, false, "65535"),
        e("/proc/sys/kernel/keys", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/kptr_restrict", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/kernel/max_lock_depth", 0o644, Int { min: i32::MIN as i64, max: I }, false, "1024"),
        e("/proc/sys/kernel/max_rcu_stall_to_panic", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/modprobe", 0o644, Str { maxlen: 256 }, false, ""),
        e("/proc/sys/kernel/modules_disabled", 0o644, Int { min: 0, max: 1 }, true, "0"),
        e("/proc/sys/kernel/ngroups_max", 0o444, Int { min: i32::MIN as i64, max: I }, false, "65536"),
        e("/proc/sys/kernel/nmi_watchdog", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/oops_all_cpu_backtrace", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/oops_limit", 0o644, ULong { min: 0, max: u64::MAX }, false, "10000"),
        e("/proc/sys/kernel/osrelease", 0o444, Str { maxlen: 65 }, false, osrelease),
        e("/proc/sys/kernel/ostype", 0o444, Str { maxlen: 65 }, false, "Linux"),
        e("/proc/sys/kernel/overflowgid", 0o644, Int { min: 0, max: 65535 }, false, "65534"),
        e("/proc/sys/kernel/overflowuid", 0o644, Int { min: 0, max: 65535 }, false, "65534"),
        e("/proc/sys/kernel/panic", 0o644, Int { min: i32::MIN as i64, max: I }, false, "-1"),
        e("/proc/sys/kernel/panic_on_oops", 0o644, Int { min: i32::MIN as i64, max: I }, false, "1"),
        e("/proc/sys/kernel/panic_on_rcu_stall", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/panic_on_warn", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/panic_print", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/kernel/perf_cpu_time_max_percent", 0o644, Int { min: 0, max: 100 }, true, "25"),
        e("/proc/sys/kernel/perf_event_max_contexts_per_stack", 0o644, Int { min: 0, max: 65535 }, true, "8"),
        e("/proc/sys/kernel/perf_event_max_sample_rate", 0o644, Int { min: 1, max: I }, true, "100000"),
        e("/proc/sys/kernel/perf_event_max_stack", 0o644, Int { min: 0, max: 65535 }, true, "127"),
        e("/proc/sys/kernel/perf_event_mlock_kb", 0o644, Int { min: 0, max: I }, true, "516"),
        e("/proc/sys/kernel/perf_event_paranoid", 0o644, Int { min: i32::MIN as i64, max: I }, true, "-1"),
        e("/proc/sys/kernel/pid_max", 0o644, Int { min: 301, max: 4194304 }, false, "32768"),
        e("/proc/sys/kernel/poweroff_cmd", 0o644, Str { maxlen: 256 }, false, "/sbin/poweroff"),
        e("/proc/sys/kernel/print-fatal-signals", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/printk", 0o644, IntVec { n: 4, min: i32::MIN as i64, max: I }, false, "7\t4\t1\t7"),
        e("/proc/sys/kernel/printk_delay", 0o644, Int { min: 0, max: 10000 }, false, "0"),
        e("/proc/sys/kernel/printk_devkmsg", 0o644, Str { maxlen: 10 }, false, "on"),
        e("/proc/sys/kernel/printk_ratelimit", 0o644, Int { min: i32::MIN as i64, max: I }, false, "5"),
        e("/proc/sys/kernel/printk_ratelimit_burst", 0o644, Int { min: i32::MIN as i64, max: I }, false, "10"),
        e("/proc/sys/kernel/pty", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/random", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/randomize_va_space", 0o644, Int { min: 0, max: 2 }, false, "2"),
        e("/proc/sys/kernel/real-root-dev", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/sched_child_runs_first", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/sched_deadline_period_max_us", 0o644, Int { min: 1, max: I }, false, "4194304"),
        e("/proc/sys/kernel/sched_deadline_period_min_us", 0o644, Int { min: 1, max: I }, false, "100"),
        e("/proc/sys/kernel/sched_energy_aware", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/kernel/sched_pelt_multiplier", 0o644, Int { min: 1, max: 4 }, false, "1"),
        e("/proc/sys/kernel/sched_rr_timeslice_ms", 0o644, Int { min: i32::MIN as i64, max: I }, false, "100"),
        e("/proc/sys/kernel/sched_rt_period_us", 0o644, Int { min: 1, max: I }, false, "1000000"),
        e("/proc/sys/kernel/sched_rt_runtime_us", 0o644, Int { min: -1, max: I }, false, "950000"),
        e("/proc/sys/kernel/sched_schedstats", 0o644, Int { min: 0, max: 1 }, true, "1"),
        e("/proc/sys/kernel/sched_util_clamp_max", 0o644, Int { min: 0, max: 1024 }, false, "1024"),
        e("/proc/sys/kernel/sched_util_clamp_min", 0o644, Int { min: 0, max: 1024 }, false, "1024"),
        e("/proc/sys/kernel/sched_util_clamp_min_rt_default", 0o644, Int { min: 0, max: 1024 }, false, "1024"),
        e("/proc/sys/kernel/seccomp", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/soft_watchdog", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/kernel/softlockup_all_cpu_backtrace", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/softlockup_panic", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/sysctl_writes_strict", 0o644, Int { min: -1, max: 1 }, false, "1"),
        e("/proc/sys/kernel/sysrq", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/kernel/tainted", 0o644, ULong { min: 0, max: u64::MAX }, true, "12288"),
        e("/proc/sys/kernel/threads-max", 0o644, Int { min: 20, max: 1073741823 }, false, "19675"),
        e("/proc/sys/kernel/timer_migration", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/kernel/traceoff_on_warning", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/tracepoint_printk", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/kernel/unprivileged_bpf_disabled", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/kernel/usermodehelper", 0o555, Dir, false, ""),
        e("/proc/sys/kernel/version", 0o444, Str { maxlen: 256 }, false, "#1 SMP PREEMPT Mon Apr 17 20:50:58 UTC 2023"),
        e("/proc/sys/kernel/warn_limit", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/kernel/watchdog", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/kernel/watchdog_cpumask", 0o644, Str { maxlen: 256 }, false, "0-3"),
        e("/proc/sys/kernel/watchdog_thresh", 0o644, Int { min: 0, max: 60 }, false, "10"),
        e("/proc/sys/vm/admin_reserve_kbytes", 0o644, ULong { min: 0, max: u64::MAX }, false, "8192"),
        e("/proc/sys/vm/compact_memory", 0o200, Int { min: 1, max: 1 }, false, "0"),
        e("/proc/sys/vm/compact_unevictable_allowed", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/vm/compaction_proactiveness", 0o644, Int { min: 0, max: 100 }, false, "20"),
        e("/proc/sys/vm/dirty_background_bytes", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/vm/dirty_background_ratio", 0o644, Int { min: 0, max: 100 }, false, "10"),
        e("/proc/sys/vm/dirty_bytes", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/vm/dirty_expire_centisecs", 0o644, Int { min: 0, max: I }, false, "3000"),
        e("/proc/sys/vm/dirty_ratio", 0o644, Int { min: 0, max: 100 }, false, "20"),
        e("/proc/sys/vm/dirty_writeback_centisecs", 0o644, Int { min: 0, max: I }, false, "500"),
        e("/proc/sys/vm/dirtytime_expire_seconds", 0o644, Int { min: 0, max: I }, false, "43200"),
        e("/proc/sys/vm/drop_caches", 0o200, Int { min: 1, max: 4 }, false, "0"),
        e("/proc/sys/vm/extfrag_threshold", 0o644, Int { min: 0, max: 1000 }, false, "500"),
        e("/proc/sys/vm/laptop_mode", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/vm/legacy_va_layout", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/vm/lowmem_reserve_ratio", 0o644, IntVec { n: 4, min: 0, max: I }, false, "256\t32\t0\t0"),
        e("/proc/sys/vm/max_map_count", 0o644, Int { min: i32::MIN as i64, max: I }, false, "65530"),
        e("/proc/sys/vm/min_free_kbytes", 0o644, Int { min: 0, max: I }, false, "45056"),
        e("/proc/sys/vm/mmap_min_addr", 0o644, ULong { min: 0, max: u64::MAX }, false, "32768"),
        e("/proc/sys/vm/mmap_rnd_bits", 0o600, Int { min: 18, max: 24 }, false, "18"),
        e("/proc/sys/vm/mmap_rnd_compat_bits", 0o600, Int { min: 11, max: 16 }, false, "11"),
        e("/proc/sys/vm/oom_dump_tasks", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/vm/oom_kill_allocating_task", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/vm/overcommit_kbytes", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/vm/overcommit_memory", 0o644, Int { min: 0, max: 2 }, false, "1"),
        e("/proc/sys/vm/overcommit_ratio", 0o644, Int { min: 0, max: I }, false, "50"),
        e("/proc/sys/vm/page-cluster", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/vm/page_lock_unfairness", 0o644, Int { min: 1, max: I }, false, "5"),
        e("/proc/sys/vm/panic_on_oom", 0o644, Int { min: 0, max: 2 }, false, "0"),
        e("/proc/sys/vm/percpu_pagelist_high_fraction", 0o644, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/vm/stat_interval", 0o644, Int { min: 1, max: I }, false, "1"),
        e("/proc/sys/vm/stat_refresh", 0o600, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/vm/swappiness", 0o644, Int { min: 0, max: 200 }, false, "60"),
        e("/proc/sys/vm/unprivileged_userfaultfd", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/vm/user_reserve_kbytes", 0o644, ULong { min: 0, max: u64::MAX }, false, "78991"),
        e("/proc/sys/vm/vfs_cache_pressure", 0o644, ULong { min: 0, max: u64::MAX }, false, "100"),
        e("/proc/sys/vm/watermark_boost_factor", 0o644, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/vm/watermark_scale_factor", 0o644, Int { min: 1, max: 3000 }, false, "164"),
        e("/proc/sys/net/core/bpf_jit_enable", 0o644, Int { min: 0, max: 2 }, true, "1"),
        e("/proc/sys/net/core/bpf_jit_harden", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/net/core/bpf_jit_kallsyms", 0o644, Int { min: 0, max: 1 }, true, "1"),
        e("/proc/sys/net/core/bpf_jit_limit", 0o600, ULong { min: 0, max: u64::MAX }, true, "132942659584"),
        e("/proc/sys/net/core/busy_poll", 0o644, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/net/core/busy_read", 0o644, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/net/core/default_qdisc", 0o644, Str { maxlen: 16 }, false, "pfifo_fast"),
        e("/proc/sys/net/core/dev_weight", 0o644, Int { min: 1, max: I }, false, "64"),
        e("/proc/sys/net/core/dev_weight_rx_bias", 0o644, Int { min: 1, max: I }, false, "1"),
        e("/proc/sys/net/core/dev_weight_tx_bias", 0o644, Int { min: 1, max: I }, false, "1"),
        e("/proc/sys/net/core/devconf_inherit_init_net", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/net/core/fb_tunnels_only_for_init_net", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/net/core/flow_limit_cpu_bitmap", 0o644, Str { maxlen: 256 }, false, "0"),
        e("/proc/sys/net/core/flow_limit_table_len", 0o644, Int { min: i32::MIN as i64, max: I }, false, "4096"),
        e("/proc/sys/net/core/gro_normal_batch", 0o644, Int { min: 1, max: I }, false, "8"),
        e("/proc/sys/net/core/high_order_alloc_disable", 0o644, Int { min: 0, max: 1 }, false, "0"),
        e("/proc/sys/net/core/max_skb_frags", 0o644, Int { min: 1, max: 17 }, false, "17"),
        e("/proc/sys/net/core/message_burst", 0o644, Int { min: i32::MIN as i64, max: I }, false, "10"),
        e("/proc/sys/net/core/message_cost", 0o644, Int { min: i32::MIN as i64, max: I }, false, "5"),
        e("/proc/sys/net/core/netdev_budget", 0o644, Int { min: 0, max: I }, false, "300"),
        e("/proc/sys/net/core/netdev_budget_usecs", 0o644, Int { min: 0, max: I }, false, "8000"),
        e("/proc/sys/net/core/netdev_max_backlog", 0o644, Int { min: 0, max: I }, false, "1000"),
        e("/proc/sys/net/core/netdev_rss_key", 0o444, Str { maxlen: 256 }, false, "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00"),
        e("/proc/sys/net/core/netdev_tstamp_prequeue", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/net/core/netdev_unregister_timeout_secs", 0o644, Int { min: 0, max: I }, false, "10"),
        e("/proc/sys/net/core/optmem_max", 0o644, Int { min: 0, max: I }, false, "20480"),
        e("/proc/sys/net/core/rmem_default", 0o644, Int { min: 0, max: I }, false, "212992"),
        e("/proc/sys/net/core/rmem_max", 0o644, Int { min: 0, max: I }, false, "262144"),
        e("/proc/sys/net/core/rps_sock_flow_entries", 0o644, Int { min: 0, max: I }, false, "0"),
        e("/proc/sys/net/core/skb_defer_max", 0o644, Int { min: 0, max: I }, false, "64"),
        e("/proc/sys/net/core/somaxconn", 0o644, Int { min: 0, max: I }, false, "4096"),
        e("/proc/sys/net/core/tstamp_allow_data", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/net/core/txrehash", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/net/core/warnings", 0o644, Int { min: i32::MIN as i64, max: I }, false, "0"),
        e("/proc/sys/net/core/wmem_default", 0o644, Int { min: 0, max: I }, false, "212992"),
        e("/proc/sys/net/core/wmem_max", 0o644, Int { min: 0, max: I }, false, "262144"),
        e("/proc/sys/net/core/xfrm_acq_expires", 0o644, Int { min: i32::MIN as i64, max: I }, false, "3600"),
        e("/proc/sys/net/core/xfrm_aevent_etime", 0o644, Int { min: i32::MIN as i64, max: I }, false, "10"),
        e("/proc/sys/net/core/xfrm_aevent_rseqth", 0o644, Int { min: i32::MIN as i64, max: I }, false, "2"),
        e("/proc/sys/net/core/xfrm_larval_drop", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/fs/aio-max-nr", 0o644, ULong { min: 0, max: u64::MAX }, false, "65536"),
        e("/proc/sys/fs/aio-nr", 0o444, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/fs/binfmt_misc", 0o555, Dir, false, ""),
        e("/proc/sys/fs/dentry-state", 0o444, IntVec { n: 6, min: 0, max: L }, false, "48700\t8437\t45\t0\t216\t0"),
        e("/proc/sys/fs/epoll", 0o555, Dir, false, ""),
        e("/proc/sys/fs/file-max", 0o644, ULong { min: 0, max: u64::MAX }, false, "251688"),
        e("/proc/sys/fs/file-nr", 0o444, IntVec { n: 3, min: 0, max: L }, false, "11776\t0\t251688"),
        e("/proc/sys/fs/inode-nr", 0o444, IntVec { n: 2, min: 0, max: L }, false, "48234\t275"),
        e("/proc/sys/fs/inode-state", 0o444, IntVec { n: 7, min: 0, max: L }, false, "48234\t275\t0\t0\t0\t0\t0"),
        e("/proc/sys/fs/inotify", 0o555, Dir, false, ""),
        e("/proc/sys/fs/lease-break-time", 0o644, Int { min: i32::MIN as i64, max: I }, false, "45"),
        e("/proc/sys/fs/leases-enable", 0o644, Int { min: 0, max: 1 }, false, "1"),
        e("/proc/sys/fs/mount-max", 0o644, Int { min: 1, max: I }, false, "100000"),
        e("/proc/sys/fs/nr_open", 0o644, Int { min: 64, max: 2147483584 }, false, "1048576"),
        e("/proc/sys/fs/pipe-max-size", 0o644, ULong { min: 0, max: u64::MAX }, false, "1048576"),
        e("/proc/sys/fs/pipe-user-pages-hard", 0o644, ULong { min: 0, max: u64::MAX }, false, "0"),
        e("/proc/sys/fs/pipe-user-pages-soft", 0o644, ULong { min: 0, max: u64::MAX }, false, "16384"),
        e("/proc/sys/fs/protected_fifos", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/fs/protected_hardlinks", 0o644, Int { min: 0, max: 1 }, true, "0"),
        e("/proc/sys/fs/protected_regular", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/fs/protected_symlinks", 0o644, Int { min: 0, max: 1 }, true, "0"),
        e("/proc/sys/fs/quota", 0o555, Dir, false, ""),
        e("/proc/sys/fs/suid_dumpable", 0o644, Int { min: 0, max: 2 }, true, "0"),
        e("/proc/sys/fs/verity", 0o555, Dir, false, ""),
    ];
    t.extend([
        // These random leaves are not sampled by the shallow capture. No host IDs leak.
        e("/proc/sys/kernel/random/boot_id", 0o444, Str { maxlen: 37 }, false, "00000000-0000-4000-8000-000000000001"),
        e("/proc/sys/kernel/random/uuid", 0o444, Str { maxlen: 37 }, false, "00000000-0000-4000-8000-000000000002"),
        e("/proc/sys/kernel/random/entropy_avail", 0o444, Int { min: 0, max: I }, false, "256"),
        e("/proc/sys/kernel/random/poolsize", 0o444, Int { min: 0, max: I }, false, "256"),
        e("/proc/sys/net/ipv4/ping_group_range", 0o644, IntVec { n: 2, min: 0, max: I }, false, "1\t0"),
        e("/proc/sys/net/unix/max_dgram_qlen", 0o644, Int { min: 0, max: I }, false, "10"),
        e("/proc/sys/net/ipv4/tcp_rmem", 0o644, IntVec { n: 3, min: 0, max: I }, false, "4096\t131072\t6291456"),
        e("/proc/sys/net/ipv4/tcp_wmem", 0o644, IntVec { n: 3, min: 0, max: I }, false, "4096\t16384\t4194304"),
    ]);
    for path in ["net/ipv4/fwmark_reflect", "net/ipv6/fwmark_reflect", "net/ipv4/tcp_fwmark_accept",
                 "net/ipv4/ip_forward", "net/netfilter/nf_conntrack_tcp_be_liberal"] {
        t.push(e(&format!("/proc/sys/{path}"), 0o644, Int { min: 0, max: 1 }, false, "0"));
    }
    // netd enumerates the host network interfaces; their controls still hold guest values.
    for family in ["ipv4", "ipv6"] {
        let mut interfaces = vec!["all".to_owned(), "default".to_owned(), "lo".to_owned()];
        if let Ok(entries) = std::fs::read_dir(format!("/proc/sys/net/{family}/conf")) {
            interfaces.extend(entries.flatten().filter_map(|e| e.file_name().into_string().ok()));
        }
        interfaces.sort(); interfaces.dedup();
        for iface in interfaces {
            let params: &[(&str, i64, i64, &str)] = if family == "ipv4" {
                &[("accept_redirects", 0, 1, "1"), ("forwarding", 0, 1, "0")]
            } else {
                &[("accept_redirects", 0, 1, "1"), ("forwarding", 0, 1, "0"),
                  ("disable_ipv6", 0, 1, "0"), ("accept_ra", 0, 2, "1"),
                  ("accept_dad", -1, 2, "1"), ("dad_transmits", 0, I, "1"),
                  ("use_tempaddr", -1, I, "0"), ("use_oif_addrs_only", 0, 1, "0"),
                  ("optimistic_dad", 0, 1, "0"), ("use_optimistic", 0, 1, "0"),
                  ("accept_ra_rt_info_min_plen", 0, 128, "0"), ("accept_ra_rt_info_max_plen", 0, 128, "0"),
                  ("addr_gen_mode", 0, 3, "0"), ("accept_ra_rt_table", i32::MIN as i64, I, "0")]
            };
            for &(name, min, max, value) in params {
                t.push(e(&format!("/proc/sys/net/{family}/conf/{iface}/{name}"), 0o644, Int { min, max }, false, value));
            }
            if iface != "all" {
                t.push(e(&format!("/proc/sys/net/{family}/neigh/{iface}/base_reachable_time_ms"), 0o644,
                         Int { min: 0, max: I }, false, "30000"));
            }
            if family == "ipv6" {
                t.push(e(&format!("/proc/sys/net/ipv6/conf/{iface}/stable_secret"), 0o600,
                         Str { maxlen: 64 }, false, "::"));
            }
        }
    }
    t
}
struct Open {
    ctl: Arc<Sysctl>,
    pending: Mutex<Vec<u8>>,
}
impl File for Open {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let text = format!("{}\n", self.ctl.get());
        Ok(crate::bootconfig::copy_text(text.as_bytes(), pos, out))
    }
    fn write(&self, _of: &OpenFile, call: &Call, pos: u64, data: &[u8]) -> Result<usize, i64> {
        if self.ctl.sysadmin && !identity::capable(call, CAP_SYS_ADMIN) {
            return Err(err(libc::EPERM));
        }
        // sysctl_writes_strict: a write past the start is ignored.
        if pos == 0 || !self.pending.lock().expect("sysctl").is_empty() {
            self.pending.lock().expect("sysctl").extend_from_slice(data);
        }
        Ok(data.len())
    }
    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("sysctl"));
        if result < 0 || data.is_empty() {
            return result;
        }
        self.ctl.set(&data).map_or_else(|e| e, |()| result)
    }
}
pub fn register(
    vfs: &Arc<Vfs>,
    layout: Option<&appos_unpack::facts::LayoutFacts>,
    store: Option<(&std::path::Path, &str)>,
) {
    // M6-01 / M9-04: the kernel's config beside its osrelease, from the same layout/store.
    crate::procfs::register_config(vfs, store);
    let osrelease = crate::layoutfacts::osrelease_text(layout);
    for (i, ctl) in table(&osrelease).into_iter().enumerate() {
        let dir = matches!(ctl.kind, Kind::Dir);
        let attrs = NodeAttrs {
            path: ctl.path.clone(),
            link: None,
            mode: (if dir { libc::S_IFDIR } else { libc::S_IFREG }) | ctl.mode,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC | NODE_F_SYSCTL,
            dev: 3,
            ino: 0x20a00 + i as u64,
            size: 0,
        };
        let ctl = Arc::new(ctl);
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            if dir {
                return Err(err(libc::EISDIR));
            }
            Ok(Arc::new(Open {
                ctl: ctl.clone(),
                pending: Mutex::new(Vec::new()),
            }))
        };
        vfs.register(&attrs, Arc::new(open)).expect("sysctl node");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use appos_unpack::facts::{LayoutFacts, GOLDEN_AOSP34_JSON};

    const GOLDEN_OSRELEASE: &str = include_str!("../golden/aosp34-osrelease.txt");

    fn test_table() -> Vec<Sysctl> {
        let facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        table(&crate::layoutfacts::osrelease_text(Some(&facts)))
    }

    #[test]
    fn osrelease_comes_from_layout_facts() {
        let facts = LayoutFacts::parse(GOLDEN_AOSP34_JSON).unwrap();
        let t = table(&crate::layoutfacts::osrelease_text(Some(&facts)));
        let rel = t
            .iter()
            .find(|c| c.path == "/proc/sys/kernel/osrelease")
            .unwrap()
            .get();
        assert_eq!(format!("{rel}\n"), GOLDEN_OSRELEASE);

        let mut f35 = facts.clone();
        f35.kernel_release = "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k".into();
        let t35 = table(&crate::layoutfacts::osrelease_text(Some(&f35)));
        let rel35 = t35
            .iter()
            .find(|c| c.path == "/proc/sys/kernel/osrelease")
            .unwrap()
            .get();
        assert_eq!(rel35, "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k");
    }
    #[test]
    fn proc_sys_permission_uses_effective_ids_without_dac_override() {
        let mut c = crate::cred::Cred::init();
        assert!(permitted(&c, 0o644, 2));
        assert!(!permitted(&c, 0o444, 2));
        assert!(!permitted(&c, 0o200, 4));
        c.euid = 1000;
        c.egid = 1000;
        c.groups.clear();
        assert!(!permitted(&c, 0o644, 2));
        assert!(permitted(&c, 0o644, 4));
        c.egid = 0;
        assert!(permitted(&c, 0o660, 2));
        c.egid = 1000;
        c.groups.push(0);
        assert!(permitted(&c, 0o660, 2));
    }
    #[test]
    fn parse_like_dointvec() {
        assert_eq!(parse(b"2\n"), Ok(2));
        assert_eq!(parse(b"  -1 \n"), Ok(-1));
        for s in [b"x".as_slice(), b"", b"1 2", b"2147483648"] {
            assert_eq!(parse(s), Err(-22));
        }
    }
    #[test]
    fn all_scalar_bounds() {
        for ctl in test_table() {
            if let Kind::Int { min, max } = ctl.kind {
                if ctl.path.ends_with("unprivileged_bpf_disabled") {
                    continue;
                }
                assert_eq!(ctl.set(min.to_string().as_bytes()), Ok(()), "{}", ctl.path);
                assert_eq!(ctl.get(), min.to_string());
                assert_eq!(ctl.set(max.to_string().as_bytes()), Ok(()), "{}", ctl.path);
                assert_eq!(ctl.get(), max.to_string());
                if let Some(next) = max.checked_add(1) {
                    assert_eq!(ctl.set(next.to_string().as_bytes()), Err(-22));
                }
                assert_eq!(ctl.get(), max.to_string());
            }
        }
    }
    #[test]
    fn instance_tables_do_not_share_values() {
        let first = test_table();
        let second = test_table();
        let host = |t: &Vec<Sysctl>| {
            t.iter()
                .position(|c| c.path.ends_with("/hostname"))
                .unwrap()
        };
        first[host(&first)].set(b"changed").unwrap();
        assert_eq!(second[host(&second)].get(), "localhost");
    }
    #[test]
    fn unsigned_long_range() {
        let kind = Kind::ULong {
            min: 0,
            max: u64::MAX,
        };
        assert_eq!(
            parse_kind(kind, b"18446744073709551615"),
            Ok("18446744073709551615".into())
        );
        for bad in ["-1", "18446744073709551616", "1 2"] {
            assert_eq!(parse_kind(kind, bad.as_bytes()), Err(-22));
        }
    }
    #[test]
    fn vectors_strings_and_bpf_lock() {
        let t = test_table();
        let ping = t
            .iter()
            .find(|c| c.path.ends_with("ping_group_range"))
            .unwrap();
        assert_eq!(ping.set(b"0 2147483647"), Ok(()));
        assert_eq!(ping.get(), "0\t2147483647");
        for b in ["5 1", "0", "0 1 2", "-1 2", "0 x", "0 2147483648"] {
            assert_eq!(ping.set(b.as_bytes()), Err(-22));
        }
        assert_eq!(ping.get(), "0\t2147483647");
        assert_eq!(
            parse_kind(Kind::Str { maxlen: 5 }, b"host\n"),
            Ok("host".into())
        );
        assert_eq!(
            parse_kind(Kind::Str { maxlen: 5 }, b"longer"),
            Ok("long".into())
        );
        assert_eq!(parse_kind(Kind::Dir, b"1"), Err(-21));
        assert_eq!(parse_kind(Kind::Int { min: 0, max: 1 }, b"\xff"), Err(-22));
        let bpf = t
            .iter()
            .find(|c| c.path.ends_with("unprivileged_bpf_disabled"))
            .unwrap();
        assert_eq!(bpf.set(b"2"), Ok(()));
        assert_eq!(bpf.set(b"0"), Ok(()));
        assert_eq!(bpf.set(b"1"), Ok(()));
        assert_eq!(bpf.set(b"0"), Err(-1));
        assert_eq!(bpf.set(b"1"), Ok(()));
    }
    #[test]
    fn init_search_lands_on_the_max() {
        for ctl in test_table().into_iter().filter(|c| {
            ["kptr_restrict", "mmap_rnd_bits", "mmap_rnd_compat_bits"]
                .iter()
                .any(|p| c.path.ends_with(p))
        }) {
            let Kind::Int { max, .. } = ctl.kind else {
                panic!()
            };
            let mut start = if ctl.path.ends_with("kptr_restrict") {
                4
            } else {
                33
            };
            while ctl.set(start.to_string().as_bytes()).is_err() {
                start -= 1;
            }
            assert_eq!(ctl.get(), max.to_string(), "{}", ctl.path);
        }
    }
}
