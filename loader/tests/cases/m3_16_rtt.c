/* M3-16: what one synchronous Binder call costs end to end, through the image's
 * libbinder_ndk on the clean-room driver, with the channel's merged memory access.
 * The instance and the probe are M2-12's (loader/app/guest/m2_12_probe.c); its client
 * times LOOPS echo calls and LOOPS fd calls one by one and prints the median and the
 * 90th percentile. The figure is recorded for the report, not judged: the check is
 * only that every call succeeded and was measured. The image and the NDK probe are
 * only on the device; x86_64 has neither. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define OUT_CAP (1U<<20)
#define RUN_NS 26000000000ULL   /* the runner kills a case at 30 s */
#define PROBE "/metadata/appos/m2_12_probe"
#define EINTR_ 4

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static char out[OUT_CAP];
static size_t got;

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find(const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=got;i++) if(same(out+i,t,len)) return out+i;
    return 0;
}
/* The number after `key` on the line that starts with `line`. */
static int num(const char *line,const char *key,long *v) {
    const char *s=find(line);if(!s) return 0;
    size_t k=slen(key);
    for(;*s && *s!='\n';s++) {
        if(!same(s,key,k)) continue;
        s+=k;
        int neg=*s=='-';if(neg) s++;
        if(*s<'0' || *s>'9') return 0;
        long n=0;while(*s>='0' && *s<='9') n=n*10+(*s++-'0');
        *v=neg?-n:n;return 1;
    }
    return 0;
}

static long loader_path(char *dst,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",dst,cap-32);
    if(n<0) return n;
    while(n && dst[n-1]!='/') n--;
    memcpy(dst+n,"libapposloader.so",18);
    return 0;
}

/* /init @boot /metadata/appos/m2_12_probe boot, console and probe on one pipe, until the
 * instance ends (its first process exits and takes the rest along). */
static long boot(int *status) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    char *argv[]={"/init","@boot",PROBE,"boot",0};
    char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    got=0;
    uint64_t deadline=now()+RUN_NS;
    for(;;) {
        if(now()>=deadline) { s2(kill,pid,SIGKILL);break; }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],out+got,OUT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        got+=(size_t)k;
        if(got==OUT_CAP-1) break;
    }
    out[got]=0;
    s1(close,p[0]);
    long w;
    do w=waitfor(pid,status,0); while(w==-EINTR_);
    return w==pid?0:w;
}

/* The lines that say something: the probe's, servicemanager's, the service tool's. */
static int keep(const char *s,size_t n) {
    static const char *const marks[]={"m212 ","servicemanager","Service ","Found ","Result:","0x0000","\t","FATAL","CANNOT","abort"};
    for(unsigned i=0;i<sizeof(marks)/sizeof(marks[0]);i++) {
        size_t k=slen(marks[i]);
        for(size_t j=0;j+k<=n;j++) if(same(s+j,marks[i],k)) return 1;
    }
    return 0;
}
static void note(const char *check,int status) {
    static char line[12000];
    char *p=line,*end=line+sizeof(line)-64;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *p++=*t++;
    char d[24];unsigned n=0;unsigned long v=(unsigned)status;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    for(const char *t=",\"output\":\"";*t;) *p++=*t++;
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
    for(const char *t="\"}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}

/* The boot cases before this one (m3_12, m3_13, m3_15) start from a fresh rw/metadata,
 * which takes the probe with it. device-run keeps a copy in guest/probes. Host side,
 * before any shim: the App's own sh. */
static long restore_probe(void) {
    char *argv[]={"sh","-c","test -x systems/aosp34-arm64-r04/rw/metadata/appos/m2_12_probe ||"
                  " { mkdir -p systems/aosp34-arm64-r04/rw/metadata/appos && cp systems/aosp34-arm64-r04/probes/m2_12_probe systems/aosp34-arm64-r04/rw/metadata/appos/ &&"
                  " chmod 755 systems/aosp34-arm64-r04/rw/metadata/appos/m2_12_probe; }",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-EIO;
}

static int run(const char *check) {
    int status=0;
    if(restore_probe()) return 89;
    if(boot(&status)) return 90;
    note(check,status);
    /* The probe ran to its end, and nothing on the way was fatal. */
    if(!find("m212 probe done\n")) return 91;
    if(find("FATAL") || find("CANNOT LINK")) return 92;
    return 0;
}

CASE(m3_16_latency) {
    if(on_x86()) return 0;
    int r=run("m3_16_latency");if(r) return r;
    const char *l="m212 client latency ";
    long loops=0, bad=-1, em=0, ep=0, fm=0, fp=0;
    CHECK(1,num(l,"loops=",&loops) && num(l,"bad=",&bad) && loops>0 && !bad);
    CHECK(2,num(l,"echo_median_ns=",&em) && num(l,"echo_p90_ns=",&ep) && em>0 && ep>=em);
    CHECK(3,num(l,"fd_median_ns=",&fm) && num(l,"fd_p90_ns=",&fp) && fm>0 && fp>=fm);
    return 0;
}
