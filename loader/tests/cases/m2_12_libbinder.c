/* M2-12: the official servicemanager and libbinder over the clean-room Binder, on an
 * instance booted with @boot (first_stage's preparation). No init: the probe
 * (loader/app/guest/m2_12_probe.c) is the first process, does what selinux_setup leaves
 * (policy loaded, enforcing), starts /system/bin/servicemanager itself, then a server
 * and a client that go through the image's libbinder_ndk, and the image's
 * /system/bin/service. M2-09 showed init getting as far as servicemanager; this card
 * does not repeat the chain.
 *
 * Each case boots its own instance and reads the parts it is about. Every success is
 * read back from the other side: a registration by a query and by `service list`, a
 * call by its answer, an identity by the peer that saw it, a death by the refusal that
 * follows. The image and the NDK probe are only on the device; x86_64 has neither. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

/* The probe reads these counters from its own loader image by field number. */
_Static_assert(__builtin_offsetof(struct shim_stats,service_mem)==13*sizeof(unsigned long),"m2_12_probe STATS_MEM");
_Static_assert(__builtin_offsetof(struct shim_stats,service_fd)==15*sizeof(unsigned long),"m2_12_probe STATS_FD");
_Static_assert(__builtin_offsetof(struct shim_stats,service_calls)==16*sizeof(unsigned long),"m2_12_probe STATS_CALLS");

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

static int run(const char *check) {
    int status=0;
    if(boot(&status)) return 90;
    note(check,status);
    /* The probe ran to its end, and nothing on the way was fatal. */
    if(!find("m212 probe done\n")) return 91;
    if(find("FATAL") || find("CANNOT LINK")) return 92;
    return 0;
}

/* servicemanager comes up as it does under init: the policy loaded and enforcing,
 * binderfs's features probed, the context object answering a ping. */
CASE(m2_12_servicemanager) {
    if(on_x86()) return 0;
    int r=run("m2_12_servicemanager");if(r) return r;
    CHECK(1,find("m212 selinux load=0 from=") && find("m212 selinux enforce=0\n"));
    CHECK(2,find("servicemanager: Starting sm instance on /dev/binder"));
    /* libbinder reads the two features the kernel has, and only those. */
    CHECK(3,find("m212 feature oneway_spam_detection=1\n") && find("m212 feature extended_error=1\n"));
    CHECK(4,find("m212 feature freeze_notification errno=2\n") && find("m212 feature transaction_report errno=2\n"));
    /* The stand-ins for init's parts: binderfs mounted, the property service up, and
     * servicemanager announcing itself through it once it is the context manager. */
    CHECK(8,find("m212 binderfs mkdir=0 mount=0 ") && find("m212 properties ready\n"));
    CHECK(9,find("m212 setprop servicemanager.ready=true result=0\n"));
    CHECK(10,!find("Failed to set servicemanager ready property"));
    CHECK(5,find("m212 client manager=found\n"));
    CHECK(6,find("m212 client manager ping=0 remote=1\n"));
    /* No complaint about becoming the context manager or self-registering. */
    CHECK(7,!find("Could not become context manager") && !find("Could not self register"));
    return 0;
}

/* Register through libbinder_ndk, find it through libbinder_ndk and /system/bin/service. */
CASE(m2_12_register) {
    if(on_x86()) return 0;
    int r=run("m2_12_register");if(r) return r;
    CHECK(1,find("m212 serve add=0 uid=0 "));
    CHECK(2,find("m212 client check appos.m212=found\n"));
    CHECK(3,find("m212 client check absent=null\n"));
    CHECK(4,find("\tmanager: [android.os.IServiceManager]\n"));
    CHECK(5,find("\tappos.m212: [appos.m212.IEcho]\n"));
    CHECK(6,find("Found 2 services:\n") && find("m212 service list exit=0\n"));
    CHECK(7,find("Service appos.m212: found\n") && find("m212 service check exit=0\n"));
    CHECK(8,find("Service appos.m212.absent: not found\n"));
    return 0;
}

/* Calls by handle: the client's proxy and the service tool's reach the server's code
 * and bring its answer back, a file descriptor included. */
CASE(m2_12_call) {
    if(on_x86()) return 0;
    int r=run("m2_12_call");if(r) return r;
    CHECK(1,find("m212 client service ping=0 remote=1\n"));
    CHECK(2,find("m212 client associate=1\n"));          /* INTERFACE_TRANSACTION */
    CHECK(3,find("m212 client echo=0 value=42 "));
    CHECK(4,find("m212 client fd=0 size_match=1 elf=1\n"));
    /* service call: 41+1, then the caller's uid 0. */
    CHECK(5,find("Result: Parcel(") && find("0000002a 00000000 "));
    CHECK(6,find("m212 service call exit=0\n"));
    long bad=-1;
    CHECK(7,num("m212 client trips ","bad=",&bad) && !bad);
    return 0;
}

/* B4 on a real bionic: who called is the guest's answer on both paths, Binder's
 * calling uid and pid and SO_PEERCRED, in both directions. */
CASE(m2_12_identity) {
    if(on_x86()) return 0;
    int r=run("m2_12_identity");if(r) return r;
    long boot_pid=-1, boot_uid=-1, pid=-1, euid=-1, v;
    CHECK(1,num("m212 boot pid=","pid=",&boot_pid) && num("m212 boot pid=","uid=",&boot_uid));
    CHECK(2,num("m212 client self ","pid=",&pid) && num("m212 client self ","euid=",&euid));
    CHECK(3,euid==2000 && boot_uid==0 && pid>0);
    /* Binder: what the server's thread was told about the caller. */
    CHECK(4,num("m212 client echo=","calling_uid=",&v) && v==2000);
    CHECK(5,num("m212 client echo=","calling_pid=",&v) && v==pid);
    /* SO_PEERCRED, the listener's view of the client and the client's of the listener. */
    CHECK(6,find("m212 boot peercred=0 "));
    CHECK(7,num("m212 boot peercred=","pid=",&v) && v==pid);
    CHECK(8,num("m212 boot peercred=","uid=",&v) && v==2000);
    CHECK(9,find("m212 client peercred=0 "));
    CHECK(10,num("m212 client peercred=","pid=",&v) && v==boot_pid);
    CHECK(11,num("m212 client peercred=","uid=",&v) && v==0);
    /* servicemanager refuses App uids; the server is uid 0 in the guest. */
    CHECK(12,find("m212 serve add=0 uid=0 "));
    return 0;
}

/* B8 on a real bionic: servicemanager killed, the handle the client held to it is
 * refused and its death notice comes; the server's handle still works until the server
 * is killed in turn. */
CASE(m2_12_death) {
    if(on_x86()) return 0;
    int r=run("m2_12_death");if(r) return r;
    CHECK(1,find("m212 client link manager=0 service=0\n"));
    CHECK(2,find("m212 boot kill servicemanager=0\n") && find("m212 boot servicemanager reaped=137\n"));
    const char *sm=find("m212 client died=m\n");
    CHECK(3,sm!=0);
    CHECK(4,find("m212 client after-sm manager ping=-32 alive=0\n"));
    CHECK(5,find("m212 client after-sm service ping=0 alive=1\n"));
    CHECK(6,find("m212 client after-sm echo=0 value=8\n"));
    const char *srv=find("m212 client died=s\n");
    CHECK(7,srv!=0 && srv>sm);
    CHECK(8,find("m212 client after-server service ping=-32 alive=0\n"));
    CHECK(9,find("m212 boot client exit=0\n"));
    return 0;
}

/* Channel round trips of one synchronous call through libbinder, each end, averaged
 * over the probe's loops: the figure M2-10 estimated, 20 for both ends until M3-16
 * merged the driver's memory access (preloaded write buffer, one scatter read, one
 * store back). Now at most 12 for both ends, and an fd object at most 3 more. The
 * server's count also holds one STATS call's tail and head, hence its slack. */
CASE(m2_12_round_trips) {
    if(on_x86()) return 0;
    int r=run("m2_12_round_trips");if(r) return r;
    long loops=0, bad=-1, ec=-1, es=-1, fc=-1, fs=-1;
    const char *l="m212 client trips ";
    CHECK(1,num(l,"loops=",&loops) && num(l,"bad=",&bad) && loops>0 && !bad);
    CHECK(2,num(l,"echo_client=",&ec) && num(l,"echo_server=",&es));
    CHECK(3,num(l,"fd_client=",&fc) && num(l,"fd_server=",&fs));
    /* Every call crossed the channel at both ends. */
    CHECK(4,ec>=loops && es>=loops && fc>=loops && fs>=loops);
    /* A bounded cost: within 64 per end per call. */
    CHECK(5,ec<=64*loops && es<=64*(loops+1) && fc<=64*loops && fs<=64*(loops+1));
    /* An fd costs more than nothing at the ends that move it. */
    CHECK(6,fc>ec && fs>es);
    /* M3-16: both ends together, per call. */
    CHECK(7,ec+es<=12*loops+12);
    CHECK(8,(fc+fs)-(ec+es)<=3*loops);
    return 0;
}
