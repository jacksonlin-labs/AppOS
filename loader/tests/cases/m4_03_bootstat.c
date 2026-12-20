/* M4-03: where a cold boot spends its system calls, measured before anything is made faster.
 *
 *   m4_03_stats     the counters themselves, in this process and a fork child (x86_64 too)
 *   m4_03_unshare   m2_05_many_namespaces' loop (fork, unshare, mount, stat, exit) with the
 *                   counters on: what each of its calls costs (CR M4-01-1's drift)
 *   m4_03_bootstat  a cold boot to sys.boot_completed=1 with the counters on (device only):
 *                   traps, service requests and their time by syscall number and by image,
 *                   snapshotted at load_bpf_programs and at boot_completed
 *
 * The counters are shim.h's: a memfd at SHIM_FD_STATS that the loader inherits. Nothing else
 * is switched on: no APPOS_TRACE, no APPOS_HOST_ROOT, so the boot is the App's own but for
 * the counting. Everything is printed as JSON lines for research/m4/bootstat.py. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define EINTR_ 4
#define BOOT_CAP (16U<<20)
#define CASE_S 300
#define BOOT_NS 270000000000ULL
#define BPF_LINE "init: processing action (load_bpf_programs)"
#define COMPLETED "init: processing action (sys.boot_completed=1)"
#define HOSTS "/system/etc/hosts"

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static char *cat(char *p,const char *s) { while(*s) *p++=*s++; return p; }

/* -- the counters ---------------------------------------------------------------------- */

static struct shim_stats_map *live;
/* ticks per second: the counter's own on arm64, measured against CLOCK_MONOTONIC on x86_64 */
static uint64_t tick_freq(void) {
#if defined(__aarch64__)
    uint64_t f; __asm__ volatile("mrs %0, cntfrq_el0":"=r"(f)); return f;
#else
    uint64_t n0=now(), t0=shim_ticks();
    pause_ns(50000000ULL);
    uint64_t n1=now(), t1=shim_ticks();
    return (t1-t0)*1000000000ULL/(n1-n0);
#endif
}
/* A memfd with the header filled in, mapped here too. CLOEXEC: only the copy at
 * SHIM_FD_STATS may reach a guest (zygote aborts on any fd it does not know). */
static long stats_make_flags(uint64_t flags) {
    long fd=s2(memfd_create,"appos-stats",MFD_CLOEXEC);
    if(fd<0) return fd;
    long r=s2(ftruncate,fd,SHIM_STATS_SIZE);
    if(r) { s1(close,fd); return r; }
    struct shim_stats_map *m=(void *)s6(mmap,0,SHIM_STATS_SIZE,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(bad((long)m)) { s1(close,fd); return (long)m; }
    m->freq=tick_freq();
    m->flags=flags;
    m->version=SHIM_STATS_VERSION;
    __atomic_store_n(&m->magic,SHIM_STATS_MAGIC,__ATOMIC_RELEASE);
    live=m;
    return fd;
}
static long stats_make(void) { return stats_make_flags(0); }
static uint64_t us_of(uint64_t ticks,const struct shim_stats_map *m) {
    return m->freq?ticks*1000000ULL/m->freq:0;
}

/* -- JSON out ---------------------------------------------------------------------------- */

static char line[65536];
static char *lp;
static void put_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *lp++=d[--n];
}
static void put_snum(long v) { if(v<0) { *lp++='-';v=-v; } put_num((unsigned long)v); }
static void put_kv(const char *k,long v) {
    *lp++=',';*lp++='"';lp=cat(lp,k);*lp++='"';*lp++=':';put_snum(v);
}
static void put_name(const volatile char *s,size_t cap) {
    *lp++='"';
    for(size_t i=0;i<cap && s[i];i++) {
        char c=s[i];
        *lp++=c=='"' || c=='\\' || c<32 || c>126?'?':c;
    }
    *lp++='"';
}
static void begin(const char *check) {
    lp=cat(cat(cat(line,"{\"check\":\""),check),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"at\":\"");
}
static void end(void) { lp=cat(lp,"}}\n");writeall(1,line,(size_t)(lp-line)); }

/* Per syscall number over every row; per row over every number; and for each row the
 * numbers it spent most in. A row is [traps, trap_us, svc, svc_us, direct, direct_us]. */
static void cell_out(const struct shim_stat_cell *c,const struct shim_stats_map *m) {
    *lp++='[';put_num(c->traps);*lp++=',';put_num(us_of(c->ticks,m));*lp++=',';
    put_num(c->svc);*lp++=',';put_num(us_of(c->svc_ticks,m));*lp++=',';
    put_num(c->direct);*lp++=',';put_num(us_of(c->direct_ticks,m));*lp++=']';
}
static void cell_add(struct shim_stat_cell *to,const struct shim_stat_cell *c) {
    to->traps+=c->traps;to->ticks+=c->ticks;to->svc+=c->svc;to->svc_ticks+=c->svc_ticks;
    to->direct+=c->direct;to->direct_ticks+=c->direct_ticks;
}
static int cell_any(const struct shim_stat_cell *c) { return c->traps || c->svc || c->direct; }
#define TOP_PER_ROW 12
static void stats_out(const char *check,const char *at,long ms,const struct shim_stats_map *m) {
    static struct shim_stat_cell by_nr[SHIM_NR_LIMIT];
    struct shim_stat_cell all={0};
    for(unsigned n=0;n<SHIM_NR_LIMIT;n++) {
        by_nr[n]=(struct shim_stat_cell){0};
        for(unsigned r=0;r<SHIM_STATS_PROCS;r++) cell_add(&by_nr[n],&m->cell[r][n]);
        cell_add(&all,&by_nr[n]);
    }
    begin(check);lp=cat(cat(lp,at),"\"");
    put_kv("ms",ms);put_kv("freq",(long)m->freq);put_kv("overflow",(long)m->overflow);
    put_kv("prop_opens",(long)m->prop_opens);
    { uint64_t images=0;for(unsigned r=0;r<SHIM_STATS_PROCS;r++) images+=m->proc[r].images;put_kv("images",(long)images); }
    put_kv("traps",(long)all.traps);put_kv("trap_us",(long)us_of(all.ticks,m));
    put_kv("svc",(long)all.svc);put_kv("svc_us",(long)us_of(all.svc_ticks,m));
    put_kv("direct",(long)all.direct);put_kv("direct_us",(long)us_of(all.direct_ticks,m));
    lp=cat(lp,",\"nr\":{");
    int first=1;
    for(unsigned n=0;n<SHIM_NR_LIMIT;n++) {
        if(!cell_any(&by_nr[n])) continue;
        if(!first) *lp++=',';
        first=0;*lp++='"';put_num(n);lp=cat(lp,"\":");cell_out(&by_nr[n],m);
    }
    lp=cat(lp,"},\"req\":{");
    first=1;
    for(unsigned i=0;i<SHIM_STATS_REQS;i++) {
        if(!m->req[i].count) continue;
        if(!first) *lp++=',';
        first=0;*lp++='"';
        if(i>=SHIM_NR_LIMIT) { lp=cat(lp,"p");put_num(i-SHIM_NR_LIMIT); } else put_num(i);
        lp=cat(lp,"\":[");put_num(m->req[i].count);*lp++=',';put_num(us_of(m->req[i].ticks,m));*lp++=']';
    }
    lp=cat(lp,"}");
    end();
    /* Rows: a line each, with its total and its top numbers by time. */
    for(unsigned r=0;r<SHIM_STATS_PROCS;r++) {
        const struct shim_stat_proc *p=&m->proc[r];
        struct shim_stat_cell sum={0};
        for(unsigned n=0;n<SHIM_NR_LIMIT;n++) cell_add(&sum,&m->cell[r][n]);
        if(!cell_any(&sum)) continue;
        begin(check);lp=cat(cat(lp,at),"_proc\"");
        lp=cat(lp,",\"name\":");
        if(p->state==2) put_name(p->name,sizeof(p->name)); else lp=cat(lp,"\"(overflow)\"");
        put_kv("images",(long)p->images);lp=cat(lp,",\"total\":");cell_out(&sum,m);
        lp=cat(lp,",\"top\":{");
        unsigned char used[SHIM_NR_LIMIT]={0};
        for(unsigned k=0;k<TOP_PER_ROW;k++) {
            unsigned best=SHIM_NR_LIMIT;uint64_t bt=0;
            for(unsigned n=0;n<SHIM_NR_LIMIT;n++) {
                const struct shim_stat_cell *c=&m->cell[r][n];
                uint64_t t=c->ticks+c->direct_ticks+(c->traps?0:c->svc_ticks);
                if(!used[n] && cell_any(c) && (best==SHIM_NR_LIMIT || t>bt)) { best=n;bt=t; }
            }
            if(best==SHIM_NR_LIMIT) break;
            used[best]=1;
            if(k) *lp++=',';
            *lp++='"';put_num(best);lp=cat(lp,"\":");cell_out(&m->cell[r][best],m);
        }
        lp=cat(lp,"}");
        end();
    }
}

/* -- m4_03_stats: the counting itself ------------------------------------------------------ */

extern const char stub_start[], stub_call6[], stub_end[];
static long (*gcall)(long,long,long,long,long,long,long);
#define gc(nr,a,b,c,d) gcall(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    gcall=(void *)((unsigned long)page+(unsigned long)(stub_call6-stub_start));
    return 0;
}
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config test_config;
/* m2_05's instance: the image as root, a test service. */
static int setup(const char *row) {
    long fd=stats_make();
    if(fd<0) return 89;
    if(shim_stats_attach(fd)) return 88;
    shim_stats_image(row);
    unsigned n=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,n*sizeof(test_nrs[0]));
    test_nrs[n++]=(unsigned)APPOS_NR_TEST;
    test_config.trap_nrs=test_nrs;
    test_config.trap_count=n;
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&test_config)) return 92;
    if(shim_service_attach_image()) return 93;
    if(!shim_view_on()) return 94;
    return 0;
}
static int child_code(long pid) {
    int status=0;
    long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR_);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
static long row_of(const char *name) {
    for(unsigned r=0;r<SHIM_STATS_PROCS-1;r++)
        if(live->proc[r].state==2 && equal(live->proc[r].name,name)) return r;
    return -1;
}

#define LOOPS 40
CASE(m4_03_stats) {
    int r=setup("m4_03_stats");if(r) return r;
    long row=row_of("m4_03_stats");
    CHECK(1,row>=0);
    const struct shim_stat_cell *st=&live->cell[row][__NR_newfstatat];
    const struct shim_stat_cell *um=&live->cell[row][__NR_umask];
    const struct shim_stat_cell *ch=&live->cell[row][__NR_chroot];
    uint64_t st0=st->traps, um0=um->traps, ch0=ch->traps, chs0=ch->svc;
    struct stat sb;
    for(unsigned i=0;i<LOOPS;i++) {
        CHECK(2,!gc(newfstatat,AT_FDCWD_,HOSTS,&sb,0));
        gc(umask,022,0,0,0);
        gc(chroot,"/",0,0,0);
    }
    /* Each trap once, under its own number; chroot reaches the service, umask does not. */
    CHECK(3,st->traps-st0==LOOPS && um->traps-um0==LOOPS && ch->traps-ch0==LOOPS);
    CHECK(4,ch->svc-chs0>=LOOPS && um->svc==0);
    CHECK(5,st->ticks>0 && ch->svc_ticks>0 && ch->ticks>=ch->svc_ticks);
    /* A fork child counts into the same memory. */
    long pid=gc(clone,SIGCHLD,0,0,0);
    CHECK(6,pid>=0);
    if(!pid) {
        for(unsigned i=0;i<LOOPS;i++) gc(umask,022,0,0,0);
        die(0);
    }
    CHECK(7,child_code(pid)==0);
    CHECK(8,um->traps-um0==2*LOOPS);
    stats_out("m4_03_stats","end",0,live);
    return 0;
}

/* -- m4_03_unshare: m2_05_many_namespaces' loop, counted ----------------------------------- */

#define UNSHARE_LOOPS 1400
static long tmpfs_at(const char *target) { return gc(mount,"tmpfs",target,"tmpfs",0); }
CASE_TIMEOUT(m4_03_unshare,90) {
    int r=setup("m4_03_unshare");if(r) return r;
    CHECK(1,!tmpfs_at("/mnt"));
    struct stat st;
    uint64_t t0=now();
    uint64_t fork_ns=0, wait_ns=0;
    for(unsigned i=0;i<UNSHARE_LOOPS;i++) {
        uint64_t a=now();
        long pid=gc(clone,SIGCHLD,0,0,0);
        CHECK(2,pid>=0);
        if(!pid) {
            if(gc(unshare,CLONE_NEWNS,0,0,0)) die(1);
            if(tmpfs_at("/mnt")) die(2);
            if(gc(newfstatat,AT_FDCWD_,HOSTS,&st,0)) die(3);
            die(0);
        }
        uint64_t b=now();
        r=child_code(pid);
        CHECK(10+r,!r);
        fork_ns+=b-a;wait_ns+=now()-b;
    }
    long ms=(long)((now()-t0)/1000000);
    stats_out("m4_03_unshare","end",ms,live);
    begin("m4_03_unshare");lp=cat(lp,"wall\"");
    put_kv("ms",ms);put_kv("loops",UNSHARE_LOOPS);
    put_kv("fork_us_each",(long)(fork_ns/1000/UNSHARE_LOOPS));put_kv("child_us_each",(long)(wait_ns/1000/UNSHARE_LOOPS));
    end();
    return 0;
}

/* -- m4_03_bootstat: a cold boot, counted ------------------------------------------------- */

static char boot_out[BOOT_CAP];
static size_t got;
static unsigned long dropped;
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-EIO;
}
static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}

static struct shim_stats_map *at_bpf, *at_done;
struct boot { long pid, console, bpf_ms, done_ms, end_ms; int status; uint64_t start; };
static void snapshot(struct shim_stats_map **to) {
    if(!*to) *to=anon(SHIM_STATS_SIZE);
    if(!bad((long)*to)) memcpy(*to,live,SHIM_STATS_SIZE);
}
static int drain(struct boot *b,uint64_t until) {
    static char spill[65536];
    while(now()<until) {
        struct pollfd ready={(int)b->console,POLLIN,0};
        struct timespec tick={0,50000000};
        long n=s5(ppoll,&ready,1,&tick,0,0);
        if(n<=0) continue;
        int full=got>=BOOT_CAP-1;
        long k=full?s3(read,b->console,spill,sizeof(spill)):s3(read,b->console,boot_out+got,BOOT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) return 1;
        if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
    }
    boot_out[got]=0;
    return 0;
}
static long run_boot(const char *host,long stats,struct boot *b) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        if(s3(dup3,stats,SHIM_FD_STATS,0)<0) die(126);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    b->pid=pid;b->console=p[0];b->bpf_ms=b->done_ms=-1;
    b->start=now();
    uint64_t deadline=b->start+BOOT_NS;
    size_t scanned=0;
    while(now()<deadline) {
        int eof=drain(b,now()+100000000ULL);
        size_t from=scanned>80?scanned-80:0;
        if(b->bpf_ms<0 && find_in(boot_out+from,got-from,BPF_LINE)) {
            b->bpf_ms=(long)((now()-b->start)/1000000);snapshot(&at_bpf);
        }
        if(find_in(boot_out+from,got-from,COMPLETED)) {
            b->done_ms=(long)((now()-b->start)/1000000);snapshot(&at_done);
            break;
        }
        scanned=got;
        if(eof) break;
    }
    b->end_ms=(long)((now()-b->start)/1000000);
    s2(kill,pid,SIGKILL);
    drain(b,now()+1000000000ULL);
    s1(close,b->console);
    long w;
    do w=waitfor(pid,&b->status,0); while(w==-EINTR_);
    return 0;
}

/* init's lines that say how the boot went, in parts, then the console's tail. */
static size_t line_end(size_t i) { while(i<got && boot_out[i]!='\n') i++; return i; }
static void put_text(const char *s,size_t n) {
    for(size_t i=0;i<n && lp<line+sizeof(line)-64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *lp++='\\';*lp++=(char)c; }
        else if(c=='\n') { *lp++='\\';*lp++='n'; }
        else *lp++=c<32 || c>126?' ':(char)c;
    }
}
static void console_notes(void) {
    static const char *const keys[]={"init: Service '","init: starting service '","init: processing action (",
        "FATAL","Abort","InitFatalReboot","reboot,","appos-kernel"};
    unsigned part=0;
    begin("m4_03_bootstat_console");lp=cat(lp,"lines\",\"output\":\"");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        int keep=0;
        for(unsigned k=0;k<sizeof(keys)/sizeof(keys[0]) && !keep;k++) keep=find_in(boot_out+i,e-i,keys[k])!=0;
        if(keep) {
            if(lp>line+sizeof(line)-600) {
                lp=cat(lp,"\"");end();part++;
                begin("m4_03_bootstat_console");lp=cat(lp,"lines\",\"part\":");put_num(part);lp=cat(lp,",\"output\":\"");
            }
            size_t len=e-i;if(len>300) len=300;
            put_text(boot_out+i,len);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    lp=cat(lp,"\"");end();
    begin("m4_03_bootstat_console");lp=cat(lp,"tail\",\"output\":\"");
    size_t from=got>6000?got-6000:0;
    put_text(boot_out+from,got-from);
    lp=cat(lp,"\"");end();
}

static int bootstat(const struct boot_info *boot,const char *check,uint64_t flags) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    CHECK(1,!fresh_data());
    long fd=stats_make_flags(flags);
    CHECK(2,fd>=0);
    struct boot b={0};
    CHECK(3,!run_boot(host,fd,&b));
    begin(check);lp=cat(lp,"summary\"");
    put_kv("bpf_ms",b.bpf_ms);put_kv("boot_completed_ms",b.done_ms);put_kv("end_ms",b.end_ms);
    put_kv("status",b.status);put_kv("console_bytes",(long)got);put_kv("console_dropped",(long)dropped);
    put_kv("rewrite",!(flags&SHIM_STATS_F_NO_REWRITE));
    end();
    if(at_bpf && !bad((long)at_bpf)) stats_out(check,"bpf",b.bpf_ms,at_bpf);
    if(at_done && !bad((long)at_done)) stats_out(check,"boot_completed",b.done_ms,at_done);
    if(b.done_ms<0) console_notes();
    long clean=fresh_data();
    CHECK(4,b.bpf_ms>=0 && b.done_ms>=0);
    CHECK(5,at_done && !bad((long)at_done) && at_done->magic==SHIM_STATS_MAGIC);
    /* Every image counted somewhere, and the service saw requests. */
    uint64_t traps=0, svc=0, direct=0;
    for(unsigned r=0;r<SHIM_STATS_PROCS;r++) for(unsigned n=0;n<SHIM_NR_LIMIT;n++) {
        traps+=at_done->cell[r][n].traps;svc+=at_done->cell[r][n].svc;direct+=at_done->cell[r][n].direct;
    }
    CHECK(6,traps>0 && svc>0);
    /* With rewriting on, the image's libc took it; off, nothing came that way. */
    CHECK(7,(flags&SHIM_STATS_F_NO_REWRITE)?direct==0:direct>0);
    return clean?41:0;
}
/* The "before" is the same boot with nothing rewritten: device-run leaves the file
 * m4_03_base in the App's directory when APPOS_M4_03_BASE=1. */
CASE_TIMEOUT(m4_03_bootstat,CASE_S) {
    int base=s3(faccessat,AT_FDCWD_,"m4_03_base",0)==0;
    return bootstat(boot,"m4_03_bootstat",base?SHIM_STATS_F_NO_REWRITE:0);
}
