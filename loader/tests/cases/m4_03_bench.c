/* M4-03: what each kind of fast path costs a real guest, on the device (01 §11, M0-05).
 *
 * One file, two programs. Built into the loader's test binary it is the case m4_03_bench;
 * built by tools/device-run.sh with the NDK and -DAPPOS_M4_03_PROBE it is the guest probe
 * /metadata/appos/m4_03_probe (a copy in systems/aosp34-arm64-r04/probes/, as m3_16 keeps m2_12_probe).
 *
 * The case boots `/init @boot /metadata/appos/m4_03_probe bench` (m3_16_rtt's way: console
 * and probe on one pipe, RUN_NS, the probe restored from guest/probes first) and turns the
 * probe's lines into JSON. On x86_64 it returns 0: no image, no NDK probe.
 *
 * The probe is an ordinary dynamically linked guest (bootstrap linker64, the image's libc),
 * so the libc it calls is the one direct.c rewrites. It reads its own shim's counters at
 * APPOS_SHIM_STATS, the address of shim_stats in libapposloader.so (fixed image), as
 * m2_12_probe does: traps at +0, service_calls at +128, direct at +136 (pinned below).
 * Each call is timed alone with clock_gettime(CLOCK_MONOTONIC) (vDSO, no trap), after 200
 * untimed ones; median, p99 and min over N. One line per class on stdout:
 *   m403 bench class=<c> n=<N> median_ns=<> p99_ns=<> min_ns=<> traps=<d> direct=<d> svc=<d>
 * then `m403 bench done`. traps/direct/svc are the counter deltas over the N timed calls.
 *
 *   class          call, made N times                                       N      budget
 *   trap_local     umask(022) by inline svc from the probe's own text       20000  10 µs (asserted)
 *   direct_local   umask(022) through libc (a rewritten stub)               20000  10 µs (asserted)
 *   trap_stat      newfstatat(AT_FDCWD,"/system/etc/hosts",&st,0) by svc     5000  recorded
 *   direct_stat    fstatat(AT_FDCWD,"/system/etc/hosts",&st,0) through libc  5000  recorded
 *   trap_forward   getrlimit(RLIMIT_NOFILE,&rl) by inline svc (nr 163),      5000  240 µs (asserted),
 *                  which the shim forwards to the service every time               80 µs reported
 *
 * JSON, one row per class:
 *   {"check":"m4_03_bench","case":"observed","result":"info","detail":{"class":"<c>","n":N,
 *    "median_ns":..,"p99_ns":..,"min_ns":..,"traps":..,"direct":..,"svc":..,
 *    "budget_ns":<10000|240000|0>,"within_budget":0|1,"le_80us":0|1 (trap_forward only)}}
 * and one {"check":"m4_03_bench_console",...,"detail":{"output":"..."}} with the probe's and
 * any FATAL lines, as m3_16 notes them.
 *
 * Asserted (exit codes are the case's): every class present; trap_local and direct_local
 * median ≤ 10 µs; trap_forward median ≤ 240 µs; the trap_* classes traps ≥ N; trap_forward
 * svc ≥ N (a round trip each); direct_local and direct_stat direct ≥ N and traps < N/100 (the
 * rewritten stub, not a trap). Repeatable: nothing outside guest/rw is left behind.
 */
#ifndef APPOS_M4_03_PROBE
#include "shim/shim.h"
_Static_assert(offsetof(struct shim_stats,traps)==0 && offsetof(struct shim_stats,service_calls)==128 &&
               offsetof(struct shim_stats,direct)==136, "m4_03_probe reads these offsets");
#endif

#ifdef APPOS_M4_03_PROBE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>

#define HOSTS "/system/etc/hosts"
#define WARMUPS 200
static unsigned long samples[20000];

/* These svc instructions belong to the probe, never to a rewritten libc stub. */
static __attribute__((always_inline)) inline long probe_sc(long nr,long a,long b,long c,
                                                          long d,long e,long f) {
    register long x8 __asm__("x8")=nr;
    register long x0 __asm__("x0")=a;
    register long x1 __asm__("x1")=b;
    register long x2 __asm__("x2")=c;
    register long x3 __asm__("x3")=d;
    register long x4 __asm__("x4")=e;
    register long x5 __asm__("x5")=f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),
                     "r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
static long trap_local(void) { return probe_sc(__NR_umask,022,0,0,0,0,0); }
static long direct_local(void) { return (long)umask(022); }
static long trap_stat(void) {
    struct stat st;
    return probe_sc(__NR_newfstatat,AT_FDCWD,(long)HOSTS,(long)&st,0,0,0);
}
static long direct_stat(void) { struct stat st;return fstatat(AT_FDCWD,HOSTS,&st,0); }
static long trap_forward(void) {
    struct rlimit rl;
    return probe_sc(163,RLIMIT_NOFILE,(long)&rl,0,0,0,0);
}

struct counters { unsigned long traps,svc,direct; };
static struct counters counters_now(void) {
    struct counters c={0,0,0};
#ifdef APPOS_SHIM_STATS
    const volatile unsigned long *s=(const volatile unsigned long *)APPOS_SHIM_STATS;
    c.traps=s[0];c.svc=s[128/sizeof(*s)];c.direct=s[136/sizeof(*s)];
#endif
    return c;
}
static int mono_ns(unsigned long *ns) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)) return -1;
    *ns=(unsigned long)ts.tv_sec*1000000000UL+(unsigned long)ts.tv_nsec;
    return 0;
}
static int by_value(const void *a,const void *b) {
    unsigned long x=*(const unsigned long *)a,y=*(const unsigned long *)b;
    return x<y?-1:x>y;
}
static int error(const char *what) {
    printf("m403 bench error %s\n",what);fflush(stdout);return 1;
}
static int measure(const char *name,unsigned n,long (*call)(void)) {
    for(unsigned i=0;i<WARMUPS;i++) if(call()<0) return error(name);
    struct counters before=counters_now();
    for(unsigned i=0;i<n;i++) {
        unsigned long start,end;
        if(mono_ns(&start)) return error("clock_gettime");
        long r=call();
        if(mono_ns(&end)) return error("clock_gettime");
        if(r<0) return error(name);
        samples[i]=end-start;
    }
    struct counters after=counters_now();
    qsort(samples,n,sizeof(samples[0]),by_value);
    if(printf("m403 bench class=%s n=%u median_ns=%lu p99_ns=%lu min_ns=%lu traps=%lu direct=%lu svc=%lu\n",
              name,n,samples[n/2],samples[n*99/100],samples[0],after.traps-before.traps,
              after.direct-before.direct,after.svc-before.svc)<0 || fflush(stdout)) return error("stdout");
    return 0;
}
int main(int argc,char **argv) {
    if(argc<2 || strcmp(argv[1],"bench")) return error("usage: bench");
    if(measure("trap_local",20000,trap_local) || measure("direct_local",20000,direct_local) ||
       measure("trap_stat",5000,trap_stat) || measure("direct_stat",5000,direct_stat) ||
       measure("trap_forward",5000,trap_forward)) return 1;
    if(printf("m403 bench done\n")<0 || fflush(stdout)) return error("stdout");
    return 0;
}

#else
#include "tests/runner.h"
#include <linux/poll.h>

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define OUT_CAP (1U<<20)
#define RUN_NS 55000000000ULL       /* leave time to kill and reap inside the 60 s case */
#define PROBE "/metadata/appos/m4_03_probe"
#define EINTR_ 4

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static char out[OUT_CAP];
static size_t got;
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;
    for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;
    return 1;
}
static const char *find(const char *t) {
    size_t n=slen(t);
    for(size_t i=0;i+n<=got;i++) if(same(out+i,t,n)) return out+i;
    return 0;
}
static long loader_path(char *dst,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",dst,cap-32);
    if(n<0) return n;
    while(n && dst[n-1]!='/') n--;
    memcpy(dst+n,"libapposloader.so",18);
    return 0;
}
static long boot(int *status) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    char *argv[]={"/init","@boot",PROBE,"bench",0};
    char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();
    if(pid<0) { s1(close,p[0]);s1(close,p[1]);return pid; }
    if(!pid) {
        if(s3(dup3,p[1],1,0)<0 || s3(dup3,p[1],2,0)<0) die(126);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    got=0;
    uint64_t deadline=now()+RUN_NS;
    while(now()<deadline && got<OUT_CAP-1) {
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        long k=s5(ppoll,&ready,1,&tick,0,0);
        if(k==-EINTR_ || !k) continue;
        if(k<0) break;
        k=s3(read,p[0],out+got,OUT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        got+=(size_t)k;out[got]=0;
        if(find("m403 bench done\n")) break;
    }
    out[got]=0;
    /* @boot can leave the instance alive after its probe has finished. */
    s2(kill,pid,SIGKILL);
    s1(close,p[0]);
    long w;
    do w=waitfor(pid,status,0); while(w==-EINTR_);
    return w==pid?0:w;
}
static long restore_probe(void) {
    char *argv[]={"sh","-c","test -x systems/aosp34-arm64-r04/rw/metadata/appos/m4_03_probe ||"
                  " { mkdir -p systems/aosp34-arm64-r04/rw/metadata/appos && cp systems/aosp34-arm64-r04/probes/m4_03_probe systems/aosp34-arm64-r04/rw/metadata/appos/ &&"
                  " chmod 755 systems/aosp34-arm64-r04/rw/metadata/appos/m4_03_probe; }",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-EIO;
}

static char *cat(char *p,const char *s) { while(*s) *p++=*s++;return p; }
static char *put_num(char *p,unsigned long v) {
    char d[24];unsigned n=0;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    return p;
}
static char *kv(char *p,const char *key,unsigned long v) {
    p=cat(cat(p,",\""),key);p=cat(p,"\":");return put_num(p,v);
}
static int keep(const char *s,size_t n) {
    static const char *const marks[]={"m403 ","FATAL","CANNOT","abort"};
    for(unsigned i=0;i<sizeof(marks)/sizeof(marks[0]);i++) {
        size_t k=slen(marks[i]);
        for(size_t j=0;j+k<=n;j++) if(same(s+j,marks[i],k)) return 1;
    }
    return 0;
}
static void note(int status) {
    static char line[12000];
    char *p=cat(line,"{\"check\":\"m4_03_bench_console\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=put_num(p,(unsigned)status);p=cat(p,",\"output\":\"");
    char *end=line+sizeof(line)-64;
    for(const char *s=out;*s && p<end;) {
        size_t len=0;while(s[len] && s[len]!='\n') len++;
        if(keep(s,len)) {
            for(size_t i=0;i<len && p<end;i++) {
                unsigned char c=(unsigned char)s[i];
                if(c=='"' || c=='\\') { *p++='\\';*p++=(char)c; }
                else *p++=c<32 || c>126?'.':(char)c;
            }
            if(p<end) { *p++='\\';*p++='n'; }
        }
        s+=len;if(*s) s++;
    }
    p=cat(p,"\"}}\n");writeall(1,line,(size_t)(p-line));
}

struct result { unsigned long n,median,p99,min,traps,direct,svc;int present; };
static const char *const classes[]={"trap_local","direct_local","trap_stat","direct_stat","trap_forward"};
static const unsigned long counts[]={20000,20000,5000,5000,5000};
static const unsigned long budgets[]={10000,10000,0,0,240000};
/* Only whole key=value tokens on this line count; reject overflow and trailing junk. */
static int num(const char *line,const char *end,const char *key,unsigned long *v) {
    size_t k=slen(key);
    for(const char *s=line;s<end;) {
        const char *e=s;while(e<end && *e!=' ') e++;
        if((size_t)(e-s)>k && same(s,key,k)) {
            unsigned long n=0;
            for(s+=k;s<e;s++) {
                if(*s<'0' || *s>'9') return 0;
                unsigned digit=(unsigned)(*s-'0');
                if(n>(~0UL-digit)/10) return 0;
                n=n*10+digit;
            }
            *v=n;return 1;
        }
        s=e<end?e+1:end;
    }
    return 0;
}
static void parse(struct result results[5]) {
    static const char prefix[]="m403 bench class=";
    for(const char *s=out;s<out+got;) {
        const char *end=s;while(end<out+got && *end!='\n') end++;
        if(end==out+got) break; /* a partial line is never a measurement */
        if((size_t)(end-s)>sizeof(prefix)-1 && same(s,prefix,sizeof(prefix)-1)) {
            const char *name=s+sizeof(prefix)-1;
            for(unsigned i=0;i<5;i++) {
                size_t k=slen(classes[i]);
                if((size_t)(end-name)<=k || !same(name,classes[i],k) || name[k]!=' ') continue;
                struct result *r=&results[i];
                int valid=num(name+k+1,end,"n=",&r->n) && num(name+k+1,end,"median_ns=",&r->median) &&
                    num(name+k+1,end,"p99_ns=",&r->p99) && num(name+k+1,end,"min_ns=",&r->min) &&
                    num(name+k+1,end,"traps=",&r->traps) && num(name+k+1,end,"direct=",&r->direct) &&
                    num(name+k+1,end,"svc=",&r->svc);
                r->present=valid && !r->present?1:-1;
            }
        }
        s=end+1;
    }
}
static void report(unsigned i,const struct result *r) {
    char line[1024];
    char *p=cat(line,"{\"check\":\"m4_03_bench\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"class\":\"");
    p=cat(cat(p,classes[i]),"\"");
    p=kv(p,"n",r->n);p=kv(p,"median_ns",r->median);p=kv(p,"p99_ns",r->p99);p=kv(p,"min_ns",r->min);
    p=kv(p,"traps",r->traps);p=kv(p,"direct",r->direct);p=kv(p,"svc",r->svc);
    p=kv(p,"budget_ns",budgets[i]);p=kv(p,"within_budget",!budgets[i] || r->median<=budgets[i]);
    if(i==4) p=kv(p,"le_80us",r->median<=80000);
    p=cat(p,"}}\n");writeall(1,line,(size_t)(p-line));
}
static int run(void) {
    int status=0;
    CHECK(88,!restore_probe());
    long r=boot(&status);
    struct result results[5]={0};parse(results);
    for(unsigned i=0;i<5;i++) if(results[i].present==1) report(i,&results[i]);
    note(status);
    CHECK(89,!r);
    CHECK(90,find("m403 bench done\n"));
    CHECK(91,!find("FATAL") && !find("CANNOT LINK") && !find("m403 bench error "));
    for(unsigned i=0;i<5;i++) {
        const struct result *v=&results[i];
        CHECK(10+i,v->present==1 && v->n==counts[i] && v->min<=v->median && v->median<=v->p99);
        CHECK(20+i,!budgets[i] || v->median<=budgets[i]);
        if(i==0 || i==2 || i==4) CHECK(30+i,v->traps>=v->n);
        if(i==4) CHECK(40,v->svc>=v->n);
        if(i==1 || i==3) {
            CHECK(30+i,v->traps<v->n/100);
            CHECK(50+i,v->direct>=v->n);
        }
    }
    return 0;
}
CASE_TIMEOUT(m4_03_bench,60) {
    (void)boot;
    if(on_x86()) return 0;
    return run();
}
#endif
