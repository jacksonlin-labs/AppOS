/* M3-11: per-instance sysctl and quiet PSI monitors, under the production filter. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#include <linux/capability.h>
#pragma clang diagnostic ignored "-Wunused-parameter"
extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (1U<<21)
#define BOOT_NS 120000000000ULL
#define SMALL_NS 15000000000ULL
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static void seen(const char *check,const char *what,long v) {
    char line[256],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");o=cat(o,what);
    o=cat(o,"\":");o=num(o,v);o=cat(o,"}}\n");
    writeall(1,line,(size_t)(o-line));
}

static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static long gopen(const char *p,long flags,long mode) { return gc(openat,AT_FDCWD_,p,flags,mode); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st,long flags) { return gc(newfstatat,AT_FDCWD_,p,st,flags); }

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY|O_CLOEXEC,0);if(f<0) return f;
    size_t done=0;
    while(done<size-1) {
        long n=gc(read,f,out+done,size-1-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    out[done]=0;
    gclose(f);return (long)done;
}
static long put(const char *path,const char *s) {
    long fd=gopen(path,O_WRONLY|O_CLOEXEC,0);if(fd<0) return fd;
    long n=gc(write,fd,s,slen(s),0);gclose(fd);return n;
}
static int file_is(const char *path,const char *want) {
    char b[1024];long n=text(path,b,sizeof(b));return n==(long)slen(want) && same(b,want,(size_t)n);
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;do w=gc(wait4,pid,&status,0,0);while(w==-EINTR);
    return w==pid && !(status&127)?(status>>8)&255:255;
}
static long drop(int cap) {
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2];
    long r=gc(capget,&h,d,0,0);if(r) return r;
    d[cap/32].effective&=~(1U<<(cap%32));return gc(capset,&h,d,0,0);
}
struct bound { const char *path; long min,max; };
/* Snapshot of the public signed-int controls: integration tests exercise open,
 * IPC, validation, persistence and readback independently of Rust unit tests. */
static const struct bound bounds[]={
    {"/proc/sys/kernel/bpf_stats_enabled",0L,1L},
    {"/proc/sys/kernel/cad_pid",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/core_pipe_limit",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/core_uses_pid",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/ctrl-alt-del",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/dmesg_restrict",0L,1L},
    {"/proc/sys/kernel/ftrace_dump_on_oops",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/hung_task_all_cpu_backtrace",0L,1L},
    {"/proc/sys/kernel/hung_task_panic",0L,1L},
    {"/proc/sys/kernel/hung_task_warnings",-1L,2147483647L},
    {"/proc/sys/kernel/kptr_restrict",0L,2L},
    {"/proc/sys/kernel/max_lock_depth",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/max_rcu_stall_to_panic",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/modules_disabled",0L,1L},
    {"/proc/sys/kernel/nmi_watchdog",0L,1L},
    {"/proc/sys/kernel/oops_all_cpu_backtrace",0L,1L},
    {"/proc/sys/kernel/overflowgid",0L,65535L},
    {"/proc/sys/kernel/overflowuid",0L,65535L},
    {"/proc/sys/kernel/panic",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/panic_on_oops",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/panic_on_rcu_stall",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/panic_on_warn",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/perf_cpu_time_max_percent",0L,100L},
    {"/proc/sys/kernel/perf_event_max_contexts_per_stack",0L,65535L},
    {"/proc/sys/kernel/perf_event_max_sample_rate",1L,2147483647L},
    {"/proc/sys/kernel/perf_event_max_stack",0L,65535L},
    {"/proc/sys/kernel/perf_event_mlock_kb",0L,2147483647L},
    {"/proc/sys/kernel/perf_event_paranoid",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/pid_max",301L,4194304L},
    {"/proc/sys/kernel/print-fatal-signals",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/printk_delay",0L,10000L},
    {"/proc/sys/kernel/printk_ratelimit",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/printk_ratelimit_burst",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/randomize_va_space",0L,2L},
    {"/proc/sys/kernel/real-root-dev",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/sched_child_runs_first",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/sched_deadline_period_max_us",1L,2147483647L},
    {"/proc/sys/kernel/sched_deadline_period_min_us",1L,2147483647L},
    {"/proc/sys/kernel/sched_energy_aware",0L,1L},
    {"/proc/sys/kernel/sched_pelt_multiplier",1L,4L},
    {"/proc/sys/kernel/sched_rr_timeslice_ms",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/sched_rt_period_us",1L,2147483647L},
    {"/proc/sys/kernel/sched_rt_runtime_us",-1L,2147483647L},
    {"/proc/sys/kernel/sched_schedstats",0L,1L},
    {"/proc/sys/kernel/sched_util_clamp_max",0L,1024L},
    {"/proc/sys/kernel/sched_util_clamp_min",0L,1024L},
    {"/proc/sys/kernel/sched_util_clamp_min_rt_default",0L,1024L},
    {"/proc/sys/kernel/soft_watchdog",0L,1L},
    {"/proc/sys/kernel/softlockup_all_cpu_backtrace",0L,1L},
    {"/proc/sys/kernel/softlockup_panic",0L,1L},
    {"/proc/sys/kernel/sysctl_writes_strict",-1L,1L},
    {"/proc/sys/kernel/sysrq",(-2147483647L-1),2147483647L},
    {"/proc/sys/kernel/threads-max",20L,1073741823L},
    {"/proc/sys/kernel/timer_migration",0L,1L},
    {"/proc/sys/kernel/traceoff_on_warning",0L,1L},
    {"/proc/sys/kernel/tracepoint_printk",0L,1L},
    {"/proc/sys/kernel/unprivileged_bpf_disabled",0L,2L},
    {"/proc/sys/kernel/watchdog",0L,1L},
    {"/proc/sys/kernel/watchdog_thresh",0L,60L},
    {"/proc/sys/vm/compact_unevictable_allowed",0L,1L},
    {"/proc/sys/vm/compaction_proactiveness",0L,100L},
    {"/proc/sys/vm/dirty_background_ratio",0L,100L},
    {"/proc/sys/vm/dirty_expire_centisecs",0L,2147483647L},
    {"/proc/sys/vm/dirty_ratio",0L,100L},
    {"/proc/sys/vm/dirty_writeback_centisecs",0L,2147483647L},
    {"/proc/sys/vm/dirtytime_expire_seconds",0L,2147483647L},
    {"/proc/sys/vm/extfrag_threshold",0L,1000L},
    {"/proc/sys/vm/legacy_va_layout",0L,1L},
    {"/proc/sys/vm/max_map_count",(-2147483647L-1),2147483647L},
    {"/proc/sys/vm/min_free_kbytes",0L,2147483647L},
    {"/proc/sys/vm/mmap_rnd_bits",18L,24L},
    {"/proc/sys/vm/mmap_rnd_compat_bits",11L,16L},
    {"/proc/sys/vm/oom_dump_tasks",0L,1L},
    {"/proc/sys/vm/oom_kill_allocating_task",0L,1L},
    {"/proc/sys/vm/overcommit_memory",0L,2L},
    {"/proc/sys/vm/overcommit_ratio",0L,2147483647L},
    {"/proc/sys/vm/page-cluster",(-2147483647L-1),2147483647L},
    {"/proc/sys/vm/page_lock_unfairness",1L,2147483647L},
    {"/proc/sys/vm/panic_on_oom",0L,2L},
    {"/proc/sys/vm/percpu_pagelist_high_fraction",0L,2147483647L},
    {"/proc/sys/vm/stat_interval",1L,2147483647L},
    {"/proc/sys/vm/stat_refresh",0L,2147483647L},
    {"/proc/sys/vm/swappiness",0L,200L},
    {"/proc/sys/vm/unprivileged_userfaultfd",0L,1L},
    {"/proc/sys/vm/watermark_boost_factor",0L,2147483647L},
    {"/proc/sys/vm/watermark_scale_factor",1L,3000L},
    {"/proc/sys/net/core/bpf_jit_enable",0L,2L},
    {"/proc/sys/net/core/bpf_jit_harden",0L,2L},
    {"/proc/sys/net/core/bpf_jit_kallsyms",0L,1L},
    {"/proc/sys/net/core/busy_poll",0L,2147483647L},
    {"/proc/sys/net/core/busy_read",0L,2147483647L},
    {"/proc/sys/net/core/dev_weight",1L,2147483647L},
    {"/proc/sys/net/core/dev_weight_rx_bias",1L,2147483647L},
    {"/proc/sys/net/core/dev_weight_tx_bias",1L,2147483647L},
    {"/proc/sys/net/core/devconf_inherit_init_net",0L,1L},
    {"/proc/sys/net/core/fb_tunnels_only_for_init_net",0L,1L},
    {"/proc/sys/net/core/flow_limit_table_len",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/gro_normal_batch",1L,2147483647L},
    {"/proc/sys/net/core/high_order_alloc_disable",0L,1L},
    {"/proc/sys/net/core/max_skb_frags",1L,17L},
    {"/proc/sys/net/core/message_burst",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/message_cost",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/netdev_budget",0L,2147483647L},
    {"/proc/sys/net/core/netdev_budget_usecs",0L,2147483647L},
    {"/proc/sys/net/core/netdev_max_backlog",0L,2147483647L},
    {"/proc/sys/net/core/netdev_tstamp_prequeue",0L,1L},
    {"/proc/sys/net/core/netdev_unregister_timeout_secs",0L,2147483647L},
    {"/proc/sys/net/core/optmem_max",0L,2147483647L},
    {"/proc/sys/net/core/rmem_default",0L,2147483647L},
    {"/proc/sys/net/core/rmem_max",0L,2147483647L},
    {"/proc/sys/net/core/rps_sock_flow_entries",0L,2147483647L},
    {"/proc/sys/net/core/skb_defer_max",0L,2147483647L},
    {"/proc/sys/net/core/somaxconn",0L,2147483647L},
    {"/proc/sys/net/core/tstamp_allow_data",0L,1L},
    {"/proc/sys/net/core/txrehash",0L,1L},
    {"/proc/sys/net/core/warnings",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/wmem_default",0L,2147483647L},
    {"/proc/sys/net/core/wmem_max",0L,2147483647L},
    {"/proc/sys/net/core/xfrm_acq_expires",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/xfrm_aevent_etime",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/xfrm_aevent_rseqth",(-2147483647L-1),2147483647L},
    {"/proc/sys/net/core/xfrm_larval_drop",0L,1L},
    {"/proc/sys/fs/lease-break-time",(-2147483647L-1),2147483647L},
    {"/proc/sys/fs/leases-enable",0L,1L},
    {"/proc/sys/fs/mount-max",1L,2147483647L},
    {"/proc/sys/fs/nr_open",64L,2147483584L},
    {"/proc/sys/fs/protected_fifos",0L,2L},
    {"/proc/sys/fs/protected_hardlinks",0L,1L},
    {"/proc/sys/fs/protected_regular",0L,2L},
    {"/proc/sys/fs/protected_symlinks",0L,1L},
    {"/proc/sys/fs/suid_dumpable",0L,2L},
    {"/proc/sys/net/unix/max_dgram_qlen",0L,2147483647L},
};
static int exercise(const struct bound *b) {
    char value[32],want[40];
    num(value,b->min);cat(cat(want,value),"\n");
    if(put(b->path,value)!=(long)slen(value) || !file_is(b->path,want)) return 1;
    num(value,b->max);cat(cat(want,value),"\n");
    if(put(b->path,value)!=(long)slen(value) || !file_is(b->path,want)) return 2;
    num(value,b->max+1);
    if(put(b->path,value)!=-EINVAL || !file_is(b->path,want)) return 3;
    return 0;
}
/* The netd rows are expanded for all/default/lo and interfaces present at boot.
 * Test that expansion too; raw host enumeration uses the same interface inventory. */
static int netd_interface(const char *family,const char *iface) {
    static const struct { const char *name; long min,max; } v6[]={
        {"accept_redirects",0,1},{"forwarding",0,1},{"disable_ipv6",0,1},{"accept_ra",0,2},
        {"accept_dad",-1,2},{"dad_transmits",0,2147483647L},{"use_tempaddr",-1,2147483647L},
        {"use_oif_addrs_only",0,1},{"optimistic_dad",0,1},{"use_optimistic",0,1},
        {"accept_ra_rt_info_min_plen",0,128},{"accept_ra_rt_info_max_plen",0,128},{"addr_gen_mode",0,3},{"accept_ra_rt_table",(-2147483647L-1),2147483647L}
    };
    char path[256];int ipv6=same(family,"ipv6",5);
    for(unsigned i=0;i<(ipv6?sizeof(v6)/sizeof(v6[0]):2);i++) {
        char *e=cat(path,"/proc/sys/net/");e=cat(e,family);e=cat(e,"/conf/");e=cat(e,iface);*e++='/';cat(e,v6[i].name);
        struct bound b={path,v6[i].min,v6[i].max};int r=exercise(&b);if(r) return r;
    }
    if(same(iface,"all",4)) return 0;
    char *e=cat(path,"/proc/sys/net/");e=cat(e,family);e=cat(e,"/neigh/");e=cat(e,iface);cat(e,"/base_reachable_time_ms");
    struct bound b={path,0,2147483647L};return exercise(&b);
}
static int netd_bounds(void) {
    const char *families[]={"ipv4","ipv6"},*base[]={"all","default","lo"};
    static char entries[32768];
    for(unsigned f=0;f<2;f++) {
        for(unsigned i=0;i<3;i++) if(netd_interface(families[f],base[i])) return 1;
        char path[128];cat(cat(cat(path,"/proc/sys/net/"),families[f]),"/conf");
        long fd=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
        if(fd<0) continue;
        for(;;) {
            long n=s3(getdents64,fd,entries,sizeof(entries));if(n<=0) break;
            for(long at=0;at<n;) {
                unsigned short len=*(unsigned short *)(entries+at+16);const char *name=entries+at+19;
                if(!len) { s1(close,fd);return 2; }at+=len;
                if(name[0]=='.' || same(name,"all",4) || same(name,"default",8) || same(name,"lo",3)) continue;
                if(netd_interface(families[f],name)) { s1(close,fd);return 3; }
            }
        }
        s1(close,fd);
    }
    const char *extra[]={"net/ipv4/fwmark_reflect","net/ipv6/fwmark_reflect","net/ipv4/tcp_fwmark_accept",
                         "net/ipv4/ip_forward","net/netfilter/nf_conntrack_tcp_be_liberal"};
    for(unsigned i=0;i<5;i++) {
        char path[128];cat(cat(path,"/proc/sys/"),extra[i]);struct bound b={path,0,1};if(exercise(&b)) return 4;
    }
    return 0;
}
CASE(m3_11_sysctl) {
    /* Outside the table and readable by untrusted_app on both phones (fs/epoll and the net tree are SELinux-denied), so it shows the host passthrough with its value. */
    char host[64]={0};
    long hf=s4(openat,AT_FDCWD_,"/proc/sys/kernel/random/write_wakeup_threshold",O_RDONLY,0);
    CHECK(1,hf>=0);long hn=s3(read,hf,host,sizeof(host)-1);s1(close,hf);CHECK(2,hn>0);
    int r=setup();if(r) return r;
    CHECK(3,file_is("/proc/sys/kernel/random/write_wakeup_threshold",host));
    for(unsigned i=0;i<sizeof(bounds)/sizeof(bounds[0]);i++) {
        int e=exercise(&bounds[i]);
        if(e) { seen("m3_11_sysctl","row",i);seen("m3_11_sysctl","stage",e);return 10; }
    }
    CHECK(19,!netd_bounds());
    CHECK(20,put("/proc/sys/net/ipv4/ping_group_range","0 2147483647")==12);
    CHECK(21,file_is("/proc/sys/net/ipv4/ping_group_range","0\t2147483647\n"));
    CHECK(22,put("/proc/sys/net/ipv4/ping_group_range","5 1")==-EINVAL);
    CHECK(23,file_is("/proc/sys/net/ipv4/ping_group_range","0\t2147483647\n"));
    CHECK(24,put("/proc/sys/kernel/printk","6 4 1 7")==7 && file_is("/proc/sys/kernel/printk","6\t4\t1\t7\n"));
    CHECK(25,put("/proc/sys/kernel/hostname","appos\n")==6 && file_is("/proc/sys/kernel/hostname","appos\n"));
    const char *ro[]={"arch","osrelease","ostype","version","cap_last_cap","ngroups_max"};
    for(unsigned i=0;i<sizeof(ro)/sizeof(ro[0]);i++) {
        char path[128];cat(cat(path,"/proc/sys/kernel/"),ro[i]);
        CHECK(26,put(path,"1")==-EACCES);
    }
    CHECK(27,gopen("/proc/sys/vm/drop_caches",O_RDONLY,0)==-EACCES);
    CHECK(28,put("/proc/sys/vm/drop_caches","1")==1 && put("/proc/sys/vm/drop_caches","4")==1 &&
          put("/proc/sys/vm/drop_caches","5")==-EINVAL && put("/proc/sys/vm/drop_caches","3")==1);
    CHECK(37,put("/proc/sys/vm/compact_memory","1")==1 && put("/proc/sys/vm/compact_memory","2")==-EINVAL);
    const char *absent[]={"kernel/sched_latency_ns","kernel/sched_wakeup_granularity_ns","kernel/sched_tunable_scaling",
        "vm/min_free_order_shift","net/ipv4/tcp_default_init_rwnd","abi/swp"};
    for(unsigned i=0;i<6;i++) {
        char path[128];cat(cat(path,"/proc/sys/"),absent[i]);
        CHECK(29,gopen(path,O_RDONLY,0)==-ENOENT && gopen(path,O_WRONLY,0)==-ENOENT &&
                 gopen(path,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600)==-ENOENT); /* init WriteFile */
    }
    long pid=gfork();CHECK(30,pid>=0);
    if(!pid) { if(drop(CAP_SYS_ADMIN)) die(1);die(put("/proc/sys/kernel/kptr_restrict","1")==-EPERM?0:2); }
    CHECK(31,!child_code(pid) && file_is("/proc/sys/kernel/kptr_restrict","2\n"));
    pid=gfork();CHECK(32,pid>=0);
    if(!pid) {
        if(gc(setgroups,0,0,0,0) || gc(setresgid,1000,1000,1000,0) || gc(setresuid,1000,1000,1000,0)) die(1);
        die(put("/proc/sys/kernel/hostname","x")==-EACCES?0:2);
    }
    CHECK(33,!child_code(pid));
    /* Fresh instance in setup, so an earlier test/run never locks this control. */
    CHECK(34,put("/proc/sys/kernel/unprivileged_bpf_disabled","0")==1 && file_is("/proc/sys/kernel/unprivileged_bpf_disabled","0\n"));
    CHECK(35,put("/proc/sys/kernel/unprivileged_bpf_disabled","1")==1);
    CHECK(36,put("/proc/sys/kernel/unprivileged_bpf_disabled","0")==-EPERM && file_is("/proc/sys/kernel/unprivileged_bpf_disabled","1\n"));
    return 0;
}
#define PSI "/proc/pressure/memory"
#define PSI_TEXT "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
CASE(m3_11_psi) {
    int r=setup();if(r) return r;
    CHECK(1,file_is(PSI,PSI_TEXT) && file_is("/proc/pressure/cpu",PSI_TEXT) && file_is("/proc/pressure/io",PSI_TEXT));
    long fd=gopen(PSI,O_WRONLY|O_CLOEXEC,0);CHECK(2,fd>=0);
    const char *trigger="some 70000 1000000";
    char scratch[16];CHECK(26,gc(read,fd,scratch,sizeof(scratch),0)==-EBADF);
    CHECK(3,gc(write,fd,trigger,slen(trigger),0)==(long)slen(trigger));
    CHECK(4,gc(write,fd,trigger,slen(trigger),0)==-EBUSY);
    const char *bad[]={"bogus 1 2","some 1 100","some 2000000 1000000","some 0 1000000","", "some 1 1000000                    "};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++) CHECK(5,put(PSI,bad[i])==-EINVAL);
    long rd=gopen(PSI,O_RDONLY,0);CHECK(6,rd>=0);
    CHECK(7,gc(write,rd,trigger,slen(trigger),0)==-EBADF);gclose(rd);
    long ep=gc(epoll_create1,O_CLOEXEC,0,0,0);CHECK(8,ep>=0);
    struct epoll_event ev={2,{0}},got;ev.data.fd=(int)fd;
    CHECK(9,gc(epoll_ctl,ep,1,fd,&ev)==0);
    CHECK(10,guest_call(__NR_epoll_pwait,ep,(long)&got,1,100,0,8)==0);
    struct pollfd poller={(int)fd,POLLPRI,0};struct timespec timeout={0,100000000};
    CHECK(11,gc(ppoll,&poller,1,&timeout,0)==0 && !poller.revents);
    gclose(ep);
    /* Dup shares a trigger; a new open does not. libpsi includes its final NUL. */
    long dup=gc(fcntl,fd,F_DUPFD_CLOEXEC,0,0);CHECK(12,dup>=0);
    CHECK(13,gc(write,dup,trigger,slen(trigger),0)==-EBUSY);gclose(dup);gclose(fd);
    fd=gopen(PSI,O_WRONLY,0);CHECK(14,fd>=0);
    CHECK(15,gc(write,fd,"full 1000 500000",17,0)==17);gclose(fd);
    struct stat st;
    CHECK(16,!gstat(PSI,&st,0) && (st.st_mode&0777)==0666 && st.st_uid==0 && st.st_gid==0);
    CHECK(17,gc(fchownat,AT_FDCWD_,PSI,1000,1000)==0);
    CHECK(18,gc(fchmodat,AT_FDCWD_,PSI,0664,0)==0);
    CHECK(19,!gstat(PSI,&st,0) && (st.st_mode&0777)==0664 && st.st_uid==1000 && st.st_gid==1000);
    fd=gopen(PSI,O_RDONLY,0);CHECK(20,fd>=0);
    CHECK(21,!gc(fstat,fd,&st,0,0) && (st.st_mode&0777)==0664 && st.st_uid==1000 && st.st_gid==1000);
    CHECK(22,!gc(fchmod,fd,0640,0,0));
    CHECK(23,!gstat(PSI,&st,0) && (st.st_mode&0777)==0640);gclose(fd);
    long pid=gfork();CHECK(24,pid>=0);
    if(!pid) {
        if(gc(setgroups,0,0,0,0) || gc(setresgid,1001,1001,1001,0) || gc(setresuid,1001,1001,1001,0)) die(1);
        die(gopen(PSI,O_WRONLY,0)==-EACCES?0:2);
    }
    CHECK(25,!child_code(pid));
    return 0;
}
static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
struct run { size_t got; int status, killed, eof; uint64_t took_ns; };
static long run_boot(char *const *args,char *const *envp,const char *until,uint64_t limit,struct run *out) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    unsigned n=0;argv[n++]="/init";argv[n++]="@boot";
    while(*args && n<15) argv[n++]=*args++;
    argv[n]=0;
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *e2[32];unsigned en=0;if(envp) while(envp[en] && en<30) { e2[en]=envp[en];en++; } e2[en++]="APPOS_GUEST_DIR=systems/aosp34-arm64-r04";e2[en]=0;die((int)-s3(execve,loader,argv,e2));
    }
    s1(close,p[1]);
    out->got=0;out->killed=0;out->eof=0;
    uint64_t start=now(), deadline=start+limit;
    for(;;) {
        if(now()>=deadline) break;
        if(until && !out->killed && has(boot_out,out->got,until)) {
            s2(kill,pid,SIGKILL);out->killed=1;
            deadline=now()+SMALL_NS;
        }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],boot_out+out->got,BOOT_CAP-1-out->got);
        if(k==-EINTR) continue;
        if(k<=0) { out->eof=1;break; }
        out->got+=(size_t)k;
        if(out->got==BOOT_CAP-1) break;
    }
    out->took_ns=now()-start;
    boot_out[out->got]=0;
    s1(close,p[0]);
    if(!out->eof) s2(kill,pid,SIGKILL);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    out->status=status;
    return w==pid?0:w;
}
static const char *find(const char *t) {
    size_t len=slen(t);const char *end=boot_out+slen(boot_out);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,x->status);
    p=cat(p,",\"ms\":");p=num(p,(long)(x->took_ns/1000000));
    p=cat(p,",\"file\":\"");p=cat(p,extra);
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1840;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    return w==pid && status==0?0:-EIO;
}
static int line_before(const char *prefix,const char *part,const char *end) {
    size_t n=slen(prefix);
    for(const char *p=boot_out;p+n<=end;p++) {
        if(!same(p,prefix,n)) continue;
        const char *e=p;while(e<end && *e!='\n') e++;
        if(has(p,(size_t)(e-p),part)) return 1;
    }
    return 0;
}
static int boot_checks(void) {
    CHECK(1,!fresh_data());struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,"init: processing action (load_bpf_programs)",BOOT_NS,&x));
    const char *bpf=find("init: processing action (load_bpf_programs)");
    note("m3_11_boot",&x,0,"");CHECK(3,bpf!=0);
    /* The first note only shows the start of the console; show where a failing check looks. */
    const char *bad=find("Unable to write to file '/proc/sys/");
    if(bad && bad<bpf) note("m3_11_boot_sysctl_write",&x,bad>boot_out+120?bad-120:boot_out,"");
    const char *trig=find("appos-kernel: psi trigger ");
    note("m3_11_boot_psi",&x,trig?trig:find("lmkd"),"");
    CHECK(4,before("init: init second stage started!",bpf));
    CHECK(5,before("servicemanager: Starting sm instance on /dev/binder",bpf));
    CHECK(6,before("init: processing action (post-fs-data)",bpf));
    CHECK(7,before("apexd: Activated 32 packages.",bpf));
    CHECK(8,!before("Unable to write to file '/proc/sys/",bpf));
    for(const char *p=boot_out;p<bpf;) {
        const char *e=p;while(e<bpf && *e!='\n') e++;
        size_t len=(size_t)(e-p);
        if(has(p,len,"/proc/pressure") && (has(p,len,"chown") || has(p,len,"chmod")))
            CHECK(9,!has(p,len,"failed") && !has(p,len,"Unable"));
        p=e<bpf?e+1:e;
    }
    CHECK(11,line_before("appos-kernel: psi trigger memory ","comm=lmkd",bpf));
    CHECK(12,!line_before("Service 'lmkd' (pid ","exited",bpf));
    CHECK(13,!before("InitFatalReboot",bpf) && !before("FATAL",bpf) && !before("reboot,",bpf));
    CHECK(14,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
CASE(m3_11_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}
