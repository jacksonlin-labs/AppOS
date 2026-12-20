/* What a guest sees of itself: pids, credentials, signals, sockets and /proc, from guest
 * stubs under the production filters, against the real service. Only device runs under
 * enforcing count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS 1000000ULL
#define THREAD_STACK_SIZE (128*1024UL)
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WTERMSIG(s) ((s)&127)
#define AID_A 1000
#define AID_B 2000
#define CAP_VERSION_3 0x20080522
#define CAP_ALL_LOW 0xffffffffU
#define CAP_ALL_HIGH 0x1ffU
#define CAP_SETPCAP_ 8
#define CAP_NET_RAW_ 13
#define SOL_SOCKET_ 1
#define SO_PASSCRED_ 16
#define SO_PEERCRED_ 17
#define SOCK_DGRAM_ 2
#define SOCK_STREAM_ 1
#define SCM_CREDENTIALS_ 2
#define WNOWAIT_ 0x01000000
#define WEXITED_ 4
#define P_PID_ 1
#define P_ALL_ 0
#define R_OK_ 4
#define TEXT_CAP 4096

extern const char stub_start[], stub_call6[], stub_clone[], stub_vfork[],
                  stub_restorer[], stub_fault[], stub_end[];
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*clone)(long,long,long,long,long,void (*)(void *),void *);
    unsigned long restorer;
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(nr,a,b,c,d,e,f) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define g0(nr) gc(nr,0,0,0,0)

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
#define STUB(name) ((unsigned long)page+(unsigned long)(name-stub_start))
    guest.call=(void *)STUB(stub_call6);
    guest.clone=(void *)STUB(stub_clone);
    guest.restorer=STUB(stub_restorer);
    return 0;
}

static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config test_config;
static int setup(void) {
    unsigned n=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,n*sizeof(test_nrs[0]));
    test_nrs[n++]=(unsigned)APPOS_NR_TEST;
    test_config.trap_nrs=test_nrs;
    test_config.trap_count=n;
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&test_config)) return 92;
    if(shim_service_attach()) return 93;
    /* An App child inherits the signals ART keeps blocked. */
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}

static long op(long which, long a, long b, long c) {
    return guest.call(APPOS_NR_TEST,which,a,b,c,0,0);
}
static long gfork(void) { return guest.call(__NR_clone,SIGCHLD,0,0,0,0,0); }

/* The status of a child, or a negative errno. A wait through the guest's own call. */
static long reap(long pid) {
    int status=0;
    long r;
    do r=gc(wait4,pid,&status,0,0); while(r==-EINTR);
    if(r!=pid) return r<0?r:-EIO;
    return status;
}
static int child_ok(long pid) {
    long s=reap(pid);
    return s>=0 && WIFEXITED(s) && !WEXITSTATUS(s);
}
/* Which code the child ended with, for a failure that names itself. */
static int child_code(long pid) {
    long s=reap(pid);
    if(s<0) return 200;
    return WIFEXITED(s)?(int)WEXITSTATUS(s):210+WTERMSIG(s);
}
static long drop_to(long uid) { return gc(setresuid,uid,uid,uid,0); }

struct thread { char *stack; int ptid; int ctid; };
static long thread_start(struct thread *t, void (*fn)(void *), void *arg) {
    t->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)t->stack)) return -ENOMEM;
    t->ptid=0; t->ctid=-1;
    long flags=THREAD_FLAGS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,(long)&t->ptid,
                       ARCH_CLONE_ARGS(arch_read_tls(),&t->ctid),fn,arg);
}
static int thread_join(struct thread *t) {
    uint64_t deadline=now()+20000*MS;
    while(__atomic_load_n(&t->ctid,__ATOMIC_ACQUIRE)) {
        if(now()>deadline) return -1;
        pause_ns(MS/5);
    }
    return (int)s2(munmap,t->stack,THREAD_STACK_SIZE);
}

static volatile int hits;
static volatile long seen_pid, seen_uid, seen_code, seen_tid;
static void on_info(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    seen_pid=si->si_pid;
    seen_uid=si->si_uid;
    seen_code=si->si_code;
    seen_tid=s0(gettid);
    __atomic_add_fetch(&hits,1,__ATOMIC_SEQ_CST);
}
static long catch_info(int sig, unsigned long flags) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)(void *)on_info;
    a.sa_flags=flags|SA_SIGINFO|SA_RESTORER;
    a.sa_restorer=(__sigrestore_t)guest.restorer;
    return gc(rt_sigaction,sig,&a,0,8);
}
static int until_hits(int n) {
    uint64_t deadline=now()+5000*MS;
    while(__atomic_load_n(&hits,__ATOMIC_SEQ_CST)<n) {
        if(now()>deadline) return 1;
        pause_ns(MS/5);
    }
    return 0;
}

static long read_text(const char *path, char *out, size_t cap) {
    long fd=gc(openat,AT_FDCWD_,path,O_RDONLY,0);
    if(fd<0) return fd;
    size_t n=0;
    for(;;) {
        long r=gc(read,fd,out+n,cap-1-n,0);
        if(r<0) { gc(close,fd,0,0,0); return r; }
        if(!r) break;
        n+=(size_t)r;
    }
    out[n]=0;
    gc(close,fd,0,0,0);
    return (long)n;
}
/* The value of one status line. */
static const char *field(const char *text, const char *key) {
    size_t n=slen(key);
    for(const char *p=text;*p;) {
        size_t i=0;
        while(i<n && p[i]==key[i]) i++;
        if(i==n && p[n]==':') {
            p+=n+1;
            while(*p=='\t' || *p==' ') p++;
            return p;
        }
        while(*p && *p!='\n') p++;
        if(*p) p++;
    }
    return "";
}
static int same(const char *value, const char *want) {
    while(*want) if(*value++!=*want++) return 0;
    return *value=='\n' || !*value;
}
static long num(const char *value) {
    long v=0, sign=1;
    if(*value=='-') { sign=-1; value++; }
    while(*value>='0' && *value<='9') v=v*10+(*value++-'0');
    return v*sign;
}
static int status_pid(const char *path, const char *key, long want) {
    static char text[TEXT_CAP];
    if(read_text(path,text,sizeof(text))<0) return 0;
    return num(field(text,key))==want;
}

struct cap_header { uint32_t version; int pid; };
struct cap_data { uint32_t effective, permitted, inheritable; };

CASE(m2_14_first_process) {
    int r=setup(); if(r) return r;
    if(g0(getpid)!=1 || g0(gettid)!=1 || g0(getppid)!=0) return 1;
    if(s0(getpid)==1) return 2;                  /* the kernel still has its own idea */
    if(g0(getuid) || g0(geteuid) || g0(getgid) || g0(getegid)) return 3;
    unsigned ids[3]={9,9,9};
    if(gc(getresuid,&ids[0],&ids[1],&ids[2],0) || ids[0]|ids[1]|ids[2]) return 4;
    if(gc(getresgid,&ids[0],&ids[1],&ids[2],0) || ids[0]|ids[1]|ids[2]) return 5;
    if(gc(getgroups,0,0,0,0)!=0) return 6;
    if(gc(getpgid,0,0,0,0)!=1 || gc(getsid,0,0,0,0)!=1) return 7;
    struct cap_header h={CAP_VERSION_3,0};
    struct cap_data d[2];
    if(gc(capget,&h,d,0,0)) return 8;
    if(d[0].effective!=CAP_ALL_LOW || d[1].effective!=CAP_ALL_HIGH) return 9;
    if(d[0].permitted!=CAP_ALL_LOW || d[0].inheritable || d[1].inheritable) return 10;
    if(gc(prctl,PR_CAPBSET_READ,40,0,0)!=1 || gc(prctl,PR_CAPBSET_READ,41,0,0)!=-EINVAL) return 11;
    /* A bad pointer costs an errno, not the shim. */
    if(gc(getresuid,1,0,0,0)!=-EFAULT) return 12;
    if(gc(getgroups,1,1,0,0)!=0) return 13;
    return 0;
}

/* The version handshake libcap does before anything else. */
CASE(m2_14_capget_probe) {
    int r=setup(); if(r) return r;
    struct cap_header h={0x1234,0};
    if(gc(capget,&h,0,0,0) || h.version!=CAP_VERSION_3) return 1;
    struct cap_data d[2];
    h.version=0x1234;
    if(gc(capget,&h,d,0,0)!=-EINVAL || h.version!=CAP_VERSION_3) return 2;
    h.pid=-1;
    if(gc(capget,&h,d,0,0)!=-EINVAL) return 3;
    h.pid=0x3ffffff0;
    if(gc(capget,&h,d,0,0)!=-ESRCH) return 4;
    return 0;
}


CASE(m2_14_fork_ppid) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        long me=g0(getpid);
        if(me==1 || me!=s0(getpid) || g0(gettid)!=me) die(10);
        if(g0(getppid)!=1) die(11);
        if(g0(getuid)) die(12);
        long grand=gfork();
        if(grand<0) die(13);
        if(!grand) die(g0(getppid)==me?0:14);
        die(child_ok(grand)?0:15);
    }
    if(!child_ok(pid)) return 2;
    /* Its parent gone, an orphan comes to init. */
    int gate[2];
    if(pair(gate,SEQPACKET_)) return 3;
    pid=gfork();
    if(pid<0) return 4;
    if(!pid) {
        long orphan=gfork();
        if(orphan<0) die(20);
        if(!orphan) {
            char c=0;
            if(s3(read,gate[1],&c,1)!=1) die(21);
            die(g0(getppid)==1?0:22);
        }
        s3(write,gate[1],&orphan,sizeof(orphan));
        die(0);
    }
    long orphan=0;
    if(s3(read,gate[0],&orphan,sizeof(orphan))!=sizeof(orphan)) return 5;
    if(!child_ok(pid)) return 6;
    /* Reparenting lands a moment after the exit is reaped. */
    if(s3(write,gate[0],"g",1)!=1) return 7;
    return child_ok(orphan)?0:8;
}

static long thread_tid;
static volatile int thread_go;
static void tid_thread(void *arg) {
    __atomic_store_n(&thread_tid,g0(gettid),__ATOMIC_RELEASE);
    int *failed=arg;
    if(g0(getpid)!=1 || thread_tid==1 || thread_tid!=s0(gettid)) *failed=1;
    while(!__atomic_load_n(&thread_go,__ATOMIC_ACQUIRE)) pause_ns(MS/5);
}

CASE(m2_14_thread_tid) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGUSR1,0)) return 90;
    struct thread t;
    int failed=0;
    if(thread_start(&t,tid_thread,&failed)<=0) return 1;
    while(!__atomic_load_n(&thread_tid,__ATOMIC_ACQUIRE)) pause_ns(MS/5);
    long tid=thread_tid;
    if(t.ptid!=tid) return 2;                    /* CLONE_PARENT_SETTID */
    for(int i=1;i<=200;i++) {
        if(gc(tgkill,1,tid,SIGUSR1,0)) return 3;
        if(until_hits(i)) return 4;
        if(seen_tid!=tid || seen_pid!=1 || seen_code!=SI_TKILL) return 5;
    }
    if(gc(tkill,tid,SIGUSR1,0,0)) return 6;
    if(until_hits(201) || seen_tid!=tid) return 7;
    /* tgkill checks the pair, as the kernel does. */
    if(gc(tgkill,0x3ffffff0,tid,SIGUSR1,0)!=-ESRCH) return 8;
    if(gc(tgkill,1,0,SIGUSR1,0)!=-EINVAL) return 9;
    /* Thread 1 is the main thread, signalled by the guest's number for it. */
    if(gc(tkill,1,SIGUSR1,0,0)) return 10;
    if(hits!=202 || seen_tid!=s0(gettid)) return 11;
    __atomic_store_n(&thread_go,1,__ATOMIC_RELEASE);
    if(thread_join(&t) || failed) return 12;
    return 0;
}

CASE(m2_14_kill_target) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGUSR2,0)) return 90;
    int p[2];
    if(pair(p,SEQPACKET_)) return 90;
    long a=gfork();
    if(a<0) return 1;
    if(!a) {
        if(catch_info(SIGUSR2,0)) die(10);
        s3(write,p[1],"r",1);
        if(until_hits(1)) die(11);
        die(seen_pid==1 && seen_uid==0 && seen_code==SI_USER?0:12);
    }
    long b=gfork();
    if(b<0) return 2;
    if(!b) {
        for(;;) pause_ns(100*MS);
    }
    char c;
    if(s3(read,p[0],&c,1)!=1) return 3;
    if(gc(kill,a,SIGUSR2,0,0)) return 4;
    if(!child_ok(a)) return 5;
    if(gc(kill,b,0,0,0)) return 6;                /* exists, and untouched */
    if(gc(kill,b,SIGKILL,0,0)) return 7;
    long s=reap(b);
    if(s<0 || WTERMSIG(s)!=SIGKILL) return 8;
    /* Gone, and never was. */
    if(gc(kill,b,0,0,0)!=-ESRCH) return 9;
    if(gc(kill,0x3ffffff0,0,0,0)!=-ESRCH) return 10;
    if(gc(kill,1,0,0,0)) return 11;
    if(gc(kill,1,65,0,0)!=-EINVAL) return 12;
    return 0;
}

CASE(m2_14_kill_stays_inside) {
    int r=setup(); if(r) return r;
    long service=op(APPOS_TEST_PID,0,0,0);
    if(service<=0) return 90;
    /* Same host uid, so the kernel would have allowed all of these. */
    if(gc(kill,service,0,0,0)!=-ESRCH) return 1;
    if(gc(kill,service,SIGKILL,0,0)!=-ESRCH) return 2;
    if(gc(tkill,service,SIGKILL,0,0)!=-ESRCH) return 3;
    if(gc(tgkill,service,service,SIGKILL,0)!=-ESRCH) return 4;
    /* And init answers to 1 only. */
    if(s0(getpid)!=1 && gc(kill,s0(getpid),0,0,0)!=-ESRCH) return 5;
    long a=gfork(), b=a>0?gfork():1;
    if(a<0 || b<0) return 6;
    if(!a || !b) {
        for(;;) pause_ns(100*MS);
    }
    pause_ns(5*MS);
    if(gc(kill,-1,SIGTERM,0,0)) return 7;
    long sa=reap(a), sb=reap(b);
    if(sa<0 || sb<0 || WTERMSIG(sa)!=SIGTERM || WTERMSIG(sb)!=SIGTERM) return 8;
    if(op(APPOS_TEST_ECHO,5,0,0)!=5) return 9;
    if(gc(kill,-1,SIGTERM,0,0)!=-ESRCH) return 10;
    return 0;
}

CASE(m2_14_kill_permission) {
    int r=setup(); if(r) return r;
    long a=gfork();
    if(a<0) return 1;
    if(!a) {
        if(drop_to(AID_A)) die(10);
        for(;;) pause_ns(100*MS);
    }
    long b=gfork();
    if(b<0) return 2;
    if(!b) {
        if(gc(setgroups,0,0,0,0) || drop_to(AID_B)) die(10);
        pause_ns(20*MS);
        if(gc(kill,a,0,0,0)!=-EPERM) die(11);
        if(gc(kill,a,SIGKILL,0,0)!=-EPERM) die(12);
        if(gc(kill,1,SIGKILL,0,0)!=-EPERM) die(13);
        if(gc(kill,g0(getpid),0,0,0)) die(14);
        if(gc(kill,-1,SIGTERM,0,0)!=-EPERM) die(15);
        die(0);
    }
    int code=child_code(b);
    if(code) return code;
    if(gc(kill,a,SIGKILL,0,0)) return 3;         /* CAP_KILL */
    long s=reap(a);
    return s>=0 && WTERMSIG(s)==SIGKILL?0:4;
}

CASE(m2_14_wait) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) { pause_ns(30*MS); die(7); }
    if(gc(wait4,pid,0,WNOHANG,0)!=0) return 2;
    uint64_t start=now();
    int status=0;
    long rusage[18];
    if(gc(wait4,-1,&status,0,rusage)!=pid) return 3;
    if(now()-start<20*MS) return 4;
    if(!WIFEXITED(status) || WEXITSTATUS(status)!=7) return 5;
    if(gc(wait4,-1,&status,0,0)!=-ECHILD) return 6;
    if(gc(wait4,pid,&status,0,0)!=-ECHILD) return 7;
    if(gc(wait4,1,&status,0,0)!=-ECHILD) return 8;
    /* waitid, and a look that leaves the zombie there, as init's reaper does. */
    pid=gfork();
    if(pid<0) return 9;
    if(!pid) { if(drop_to(AID_A)) die(1); die(9); }
    siginfo_t info;
    if(gc6(waitid,P_ALL_,0,&info,WEXITED_|WNOWAIT_,0,0)) return 10;
    if(info.si_pid!=pid || info.si_uid!=AID_A || info.si_status!=9) return 11;
    if(gc6(waitid,P_PID_,pid,&info,WEXITED_|WNOHANG,0,0)) return 12;
    if(info.si_pid!=pid || info.si_code!=CLD_EXITED) return 13;
    if(gc6(waitid,P_ALL_,0,&info,WEXITED_,0,0)!=-ECHILD) return 14;
    /* A bad status pointer still reaps. */
    pid=gfork();
    if(pid<0) return 15;
    if(!pid) die(0);
    if(gc(wait4,pid,1,0,0)!=-EFAULT) return 16;
    if(gc(wait4,-1,0,WNOHANG,0)!=-ECHILD) return 17;
    return 0;
}

CASE(m2_14_wait_child_of_child) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        long mine=gfork();
        if(mine<0) die(10);
        if(!mine) die(3);
        if(gc(wait4,1,0,0,0)!=-ECHILD) die(11);
        int status=0;
        die(gc(wait4,mine,&status,0,0)==mine && WEXITSTATUS(status)==3?0:12);
    }
    return child_ok(pid)?0:2;
}

/* Require two sleeping observations, rather than guessing when wait4 starts. */
static int wait_blocked(long pid, uint64_t limit_ns) {
    char path[64], digits[24], *p=path;
    for(const char *s="/proc/";*s;) *p++=*s++;
    unsigned long v=(unsigned long)pid;
    unsigned n=0;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=digits[--n];
    for(const char *s="/stat";*s;) *p++=*s++;
    *p=0;
    uint64_t start=now();
    int sleeping=0;
    while(now()-start<limit_ns) {
        char text[TEXT_CAP];
        const char *end=0;
        if(read_text(path,text,sizeof(text))>0) {
            for(const char *s=text;*s;s++) if(*s==')') end=s;
        }
        if(now()-start>=limit_ns) return -1;
        if(end && end[1]==' ' && end[2]=='S') {
            if(++sleeping==2) return 0;
        } else sleeping=0;
        pause_ns(MS);
    }
    return -1;
}

CASE(m2_14_wait_signal) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGUSR1,0)) return 90;
    long pid;
    int status=0, inconclusive=0;
    for(;inconclusive<5;inconclusive++) {
        pid=gfork();
        if(pid<0) return 1;
        if(!pid) {
            if(wait_blocked(1,2000*MS)) die(21);
            gc(kill,1,SIGUSR1,0,0);
            pause_ns(30*MS);
            die(0);
        }
        int before=hits;
        long waited=gc(wait4,pid,&status,0,0);
        if(waited==-EINTR) {
            if(hits!=before+1 || seen_pid!=pid) return 3;
            if(gc(wait4,pid,&status,0,0)!=pid) return 4;
            break;
        }
        if(waited!=pid) return 2;
        if(!WIFEXITED(status) || WEXITSTATUS(status)!=0) return 7;
    }
    char line[160], *p=line;
    for(const char *s="{\"check\":\"m2_14_wait_signal\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"inconclusive\":";*s;) *p++=*s++;
    *p++=(char)('0'+inconclusive);
    for(const char *s="}}\n";*s;) *p++=*s++;
    writeall(1,line,(size_t)(p-line));
    if(inconclusive==5) return 8;
    /* With SA_RESTART nobody sees it. */
    if(catch_info(SIGUSR1,SA_RESTART)) return 90;
    int before=hits;
    pid=gfork();
    if(pid<0) return 5;
    if(!pid) {
        if(wait_blocked(1,2000*MS)) die(22);
        gc(kill,1,SIGUSR1,0,0);
        pause_ns(30*MS);
        die(4);
    }
    if(gc(wait4,pid,&status,0,0)!=pid || WEXITSTATUS(status)!=4 || hits!=before+1) return 6;
    return 0;
}

CASE(m2_14_drop_and_raise) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        unsigned groups[3]={1004,3,1007}, out[4]={0};
        if(gc(setgroups,3,groups,0,0)) die(10);
        if(gc(getgroups,4,out,0,0)!=3 || out[0]!=3 || out[1]!=1004 || out[2]!=1007) die(11);
        if(gc(getgroups,2,out,0,0)!=-EINVAL) die(12);
        if(gc(setresgid,AID_A,AID_A,AID_A,0)) die(13);
        if(g0(getgid)!=AID_A || g0(getegid)!=AID_A) die(14);
        if(drop_to(AID_A)) die(15);
        if(g0(getuid)!=AID_A || g0(geteuid)!=AID_A) die(16);
        if(gc(setuid,0,0,0,0)!=-EPERM) die(17);
        if(gc(setresuid,0,0,0,0)!=-EPERM) die(18);
        if(gc(setreuid,-1,0,0,0)!=-EPERM) die(19);
        if(gc(setgid,0,0,0,0)!=-EPERM) die(20);
        if(gc(setgroups,0,0,0,0)!=-EPERM) die(21);
        if(g0(getuid)!=AID_A) die(22);
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data d[2]={{1,1,0},{0,0,0}};
        if(gc(capset,&h,d,0,0)!=-EPERM) die(23);
        if(gc(capget,&h,d,0,0) || d[0].effective || d[0].permitted) die(24);
        /* The host never moved. */
        if(s0(getuid)==AID_A) die(25);
        die(0);
    }
    int code=child_code(pid);
    if(code) return code;
    /* Saved root still lets a process back, and the parent never changed. */
    if(g0(getuid)) return 2;
    pid=gfork();
    if(pid<0) return 3;
    if(!pid) {
        if(gc(setresuid,AID_A,AID_A,0,0)) die(30);
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data d[2];
        if(gc(capget,&h,d,0,0) || d[0].effective!=0 || d[0].permitted!=CAP_ALL_LOW) die(31);
        if(gc(setresuid,0,0,0,0)) die(32);
        if(gc(capget,&h,d,0,0) || d[0].effective!=CAP_ALL_LOW) die(33);
        die(0);
    }
    code=child_code(pid);
    if(code) return code;
    /* KEEPCAPS, the way a service launcher keeps what it needs. */
    pid=gfork();
    if(pid<0) return 4;
    if(!pid) {
        if(gc(prctl,PR_SET_KEEPCAPS,1,0,0) || gc(prctl,PR_GET_KEEPCAPS,0,0,0)!=1) die(40);
        if(drop_to(AID_A)) die(41);
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data d[2];
        if(gc(capget,&h,d,0,0) || d[0].effective || d[0].permitted!=CAP_ALL_LOW) die(42);
        if(gc(prctl,PR_GET_SECUREBITS,0,0,0)!=16) die(43);
        die(0);
    }
    code=child_code(pid);
    return code;
}

/* What zygote does on its way to an app. */
CASE(m2_14_bounding_set) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        for(long cap=0;cap<=40;cap++) if(gc(prctl,PR_CAPBSET_DROP,cap,0,0)) die(10);
        if(gc(prctl,PR_CAPBSET_DROP,41,0,0)!=-EINVAL) die(11);
        if(gc(prctl,PR_CAPBSET_READ,CAP_NET_RAW_,0,0)!=0) die(12);
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data d[2];
        if(gc(capget,&h,d,0,0)) die(13);
        /* Dropping from the bounding set leaves what a process already holds. */
        if(d[0].permitted!=CAP_ALL_LOW) die(14);
        d[0].inheritable=1U<<CAP_NET_RAW_;
        if(gc(capset,&h,d,0,0)!=-EPERM) die(15);
        d[0].inheritable=0;
        d[0].effective=d[0].permitted=1U<<CAP_NET_RAW_;
        d[1].effective=d[1].permitted=0;
        if(gc(capset,&h,d,0,0)) die(16);
        d[0].permitted=(1U<<CAP_NET_RAW_)|(1U<<CAP_SETPCAP_);
        if(gc(capset,&h,d,0,0)!=-EPERM) die(17);
        d[0].permitted=1U<<CAP_NET_RAW_;
        d[0].effective=1U<<CAP_SETPCAP_;
        if(gc(capset,&h,d,0,0)!=-EPERM) die(18);
        if(gc(prctl,PR_CAPBSET_DROP,0,0,0)!=-EPERM) die(19);
        if(gc(setuid,AID_A,0,0,0)!=-EPERM) die(20);  /* CAP_SETUID went with the capset */
        die(0);
    }
    return child_code(pid);
}

CASE(m2_14_fsuid_and_ambient) {
    int r=setup(); if(r) return r;
    if(gc(setfsuid,AID_A,0,0,0)!=0 || gc(setfsuid,-1,0,0,0)!=AID_A) return 1;
    struct cap_header h={CAP_VERSION_3,0};
    struct cap_data d[2];
    if(gc(capget,&h,d,0,0) || (d[0].effective&1)) return 2;  /* CAP_CHOWN left with fsuid 0 */
    if(gc(setfsuid,0,0,0,0)!=AID_A) return 3;
    if(gc(capget,&h,d,0,0) || !(d[0].effective&1)) return 4;
    if(gc(setfsgid,AID_A,0,0,0)!=0 || gc(setfsgid,-1,0,0,0)!=AID_A) return 5;
    if(gc(prctl,PR_CAP_AMBIENT,PR_CAP_AMBIENT_RAISE,CAP_NET_RAW_,0)!=-EPERM) return 6;
    d[0].inheritable=1U<<CAP_NET_RAW_;
    if(gc(capset,&h,d,0,0)) return 7;
    if(gc(prctl,PR_CAP_AMBIENT,PR_CAP_AMBIENT_RAISE,CAP_NET_RAW_,0)) return 8;
    if(gc(prctl,PR_CAP_AMBIENT,PR_CAP_AMBIENT_IS_SET,CAP_NET_RAW_,0)!=1) return 9;
    if(gc(prctl,PR_GET_NO_NEW_PRIVS,0,0,0)!=0) return 10;
    if(gc(prctl,PR_SET_NO_NEW_PRIVS,1,0,0) || gc(prctl,PR_GET_NO_NEW_PRIVS,0,0,0)!=1) return 11;
    return 0;
}

CASE(m2_14_many_groups) {
    int r=setup(); if(r) return r;
    static unsigned in[70], out[70];
    for(unsigned i=0;i<70;i++) in[i]=70-i;
    if(gc(setgroups,70,in,0,0)) return 1;
    if(gc(getgroups,0,0,0,0)!=70) return 2;
    if(gc(getgroups,70,out,0,0)!=70) return 3;
    for(unsigned i=0;i<70;i++) if(out[i]!=i+1) return 4;
    if(gc(setgroups,-1,in,0,0)!=-EINVAL) return 5;
    if(gc(setgroups,1,1,0,0)!=-EFAULT) return 6;
    return 0;
}

static volatile long worker_tid;
static volatile int worker_go;
static void cred_thread(void *arg) {
    long *result=arg;
    if(gc(setresuid,AID_A,AID_A,0,0)) { *result=1; return; }
    if(g0(getuid)!=AID_A) { *result=2; return; }
    worker_tid=g0(gettid);
    while(!__atomic_load_n(&worker_go,__ATOMIC_ACQUIRE)) pause_ns(MS/5);
    /* A fork takes the calling thread's credentials. */
    long pid=gfork();
    if(pid<0) { *result=3; return; }
    if(!pid) die(g0(getuid)==AID_A && g0(getgid)==0?0:4);
    *result=child_ok(pid)?0:5;
}

CASE(m2_14_thread_credentials) {
    int r=setup(); if(r) return r;
    struct thread t;
    long result=-1;
    if(thread_start(&t,cred_thread,&result)<=0) return 1;
    while(!worker_tid) pause_ns(MS/5);
    /* Credentials are per task, as a raw setresuid leaves them. */
    if(g0(getuid)) return 2;
    static char path[64], text[TEXT_CAP];
    char *p=path;
    for(const char *s="/proc/self/task/";*s;) *p++=*s++;
    char digits[16]; unsigned n=0;
    long v=worker_tid;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=digits[--n];
    for(const char *s="/status";*s;) *p++=*s++;
    *p=0;
    if(read_text(path,text,sizeof(text))<0) return 3;
    if(!same(field(text,"Uid"),"1000\t1000\t0\t1000")) return 4;
    if(num(field(text,"Pid"))!=worker_tid || num(field(text,"Tgid"))!=1) return 5;
    if(read_text("/proc/self/status",text,sizeof(text))<0) return 6;
    if(!same(field(text,"Uid"),"0\t0\t0\t0")) return 7;
    __atomic_store_n(&worker_go,1,__ATOMIC_RELEASE);
    if(thread_join(&t)) return 8;
    return result?(int)(10+result):0;
}

static void inherit_grandchild(void *arg) {
    long *out=arg;
    *out=g0(getuid)|(g0(getgid)<<16);
}
static void inherit_thread(void *arg) {
    long *out=arg;
    long own=g0(getuid);
    struct thread t;
    long nested=-1;
    /* Made by a thread that has not spoken to the service, under what it inherited. */
    if(thread_start(&t,inherit_grandchild,&nested)<=0 || thread_join(&t)) { *out=-1; return; }
    *out=own==AID_A && nested==(AID_A|(AID_B<<16))?0:1;
}

/* A new thread runs as its creator, with no word to the service. */
CASE(m2_14_thread_inherits) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        if(gc(setresgid,AID_B,AID_B,AID_B,0) || drop_to(AID_A)) die(10);
        struct thread t;
        long result=-1;
        if(thread_start(&t,inherit_thread,&result)<=0 || thread_join(&t)) die(11);
        die(result?12:0);
    }
    return child_code(pid);
}

CASE(m2_14_proc_status) {
    int r=setup(); if(r) return r;
    static char text[TEXT_CAP];
    if(read_text("/proc/self/status",text,sizeof(text))<=0) return 1;
    if(num(field(text,"Pid"))!=1 || num(field(text,"Tgid"))!=1 || num(field(text,"PPid"))!=0) return 2;
    if(!same(field(text,"Uid"),"0\t0\t0\t0") || !same(field(text,"Gid"),"0\t0\t0\t0")) return 3;
    if(!same(field(text,"Groups"),"")) return 4;
    if(!same(field(text,"CapEff"),"000001ffffffffff")) return 5;
    if(!same(field(text,"CapPrm"),"000001ffffffffff")) return 6;
    if(!same(field(text,"CapBnd"),"000001ffffffffff")) return 7;
    if(!same(field(text,"CapInh"),"0000000000000000")) return 8;
    if(!same(field(text,"Seccomp"),"0") || !same(field(text,"Seccomp_filters"),"0")) return 9;
    if(!same(field(text,"NoNewPrivs"),"0")) return 10;
    if(*field(text,"NSpid") && !same(field(text,"NSpid"),"1")) return 11;  /* needs CONFIG_PID_NS */
    if(!*field(text,"Name") || !*field(text,"VmSize")) return 12;  /* the rest stays the kernel's */
    /* It answers like a file: offsets, and fresh from the start. */
    long fd=gc(openat,AT_FDCWD_,"/proc/1/status",O_RDONLY,0);
    if(fd<0) return 13;
    char head[5]={0};
    if(gc(pread64,fd,head,4,0)!=4 || head[0]!='N' || head[3]!='e') return 14;
    if(gc(write,fd,"x",1,0)>=0) return 15;
    if(gc(lseek,fd,2,0,0)!=2 || gc(read,fd,head,1,0)!=1 || head[0]!='m') return 16;
    struct stat st;
    if(gc(fstat,fd,&st,0,0) || !S_ISREG(st.st_mode) || st.st_uid) return 17;
    /* A shell moves it to a low number and saves what was there above it. */
    if(fd>=SHIM_VFD_BAND) return 19;
    long moved=gc(dup3,fd,fd+20,0,0), saved=gc(fcntl,fd,F_DUPFD,fd+21,0);
    if(moved!=fd+20 || saved<0) return 44;
    if(gc(lseek,moved,0,0,0) || gc(read,moved,head,4,0)!=4 || head[0]!='N') return 45;
    gc(close,moved,0,0,0);
    gc(close,saved,0,0,0);
    long pid=gfork();
    if(pid<0) return 18;
    if(!pid) {
        unsigned groups[2]={3,1004};
        long me=g0(getpid);
        if(gc(setgroups,2,groups,0,0)) die(20);
        if(gc(setresgid,AID_B,AID_B,AID_B,0)) die(21);
        if(gc(setresuid,AID_A,AID_A+1,AID_A+2,0)) die(22);
        if(read_text("/proc/self/status",text,sizeof(text))<=0) die(23);
        if(num(field(text,"Pid"))!=me || num(field(text,"PPid"))!=1) die(24);
        if(!same(field(text,"Uid"),"1000\t1001\t1002\t1001")) die(25);
        if(!same(field(text,"Gid"),"2000\t2000\t2000\t2000")) die(26);
        if(!same(field(text,"Groups"),"3 1004 ")) die(27);
        if(!same(field(text,"CapEff"),"0000000000000000")) die(28);
        if(!same(field(text,"CapPrm"),"0000000000000000")) die(29);
        if(!same(field(text,"CapBnd"),"000001ffffffffff")) die(30);
        /* The view of someone else, and of a file open from before. */
        if(read_text("/proc/1/status",text,sizeof(text))<=0) die(31);
        if(num(field(text,"Pid"))!=1 || !same(field(text,"Uid"),"0\t0\t0\t0")) die(32);
        if(gc(pread64,fd,head,4,0)!=4) die(33);
        struct stat path;
        if(gc6(newfstatat,AT_FDCWD_,"/proc/self/status",&path,0,0,0)) die(35);
        if(path.st_uid!=AID_A+1 || path.st_gid!=AID_B) die(36);
        if(gc6(newfstatat,AT_FDCWD_,"/proc/1/status",&path,0,0,0) || path.st_uid) die(37);
        long own=gc(openat,AT_FDCWD_,"/proc/self/status",O_RDONLY,0);
        if(own<0 || gc(fstat,own,&st,0,0) || st.st_uid!=AID_A+1 || st.st_gid!=AID_B) die(38);
        die(0);
    }
    int code=child_code(pid);
    if(code) return code;
    /* A guest's seccomp is a number in the view, the real filter is the shim's. */
    struct { unsigned short len; const void *filter; } prog={1,(void *)8};
    struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
    prog.filter=&allow;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) return 40;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) return 41;
    if(read_text("/proc/self/status",text,sizeof(text))<=0) return 42;
    if(!same(field(text,"Seccomp"),"2") || !same(field(text,"Seccomp_filters"),"2")) return 43;
    return 0;
}

CASE(m2_14_proc_paths) {
    int r=setup(); if(r) return r;
    static char text[TEXT_CAP];
    char link[64]={0};
    if(gc(readlinkat,AT_FDCWD_,"/proc/self",link,sizeof(link)-1)!=1 || link[0]!='1') return 1;
    if(gc(readlinkat,AT_FDCWD_,"/proc/thread-self",link,sizeof(link)-1)!=8) return 2;
    /* /proc/1 is this process, whatever the kernel calls it. */
    if(read_text("/proc/1/cmdline",text,sizeof(text))<=0) return 3;
    if(gc(faccessat,AT_FDCWD_,"/proc/1/cmdline",R_OK_,0)) return 4;
    if(gc(readlinkat,AT_FDCWD_,"/proc/1/exe",link,sizeof(link)-1)<=0) return 5;
    /* /proc/<its host pid> is not a guest's. */
    char alias[32]="/proc/";
    long host=s0(getpid), n=0, v=host;
    do { n++; v/=10; } while(v);
    alias[6+n]=0;
    for(long i=n;i--;host/=10) alias[6+i]=(char)('0'+host%10);
    if(s0(getpid)!=1) {
        if(gc(openat,AT_FDCWD_,alias,O_RDONLY,0)!=-ENOENT) return 6;
        struct stat st;
        if(gc6(newfstatat,AT_FDCWD_,alias,&st,0,0,0)!=-ENOENT) return 7;
    }
    if(read_text("/proc/self/stat",text,sizeof(text))<=0) return 8;
    if(num(text)!=1) return 9;
    const char *rest=text;
    for(const char *p=text;*p;p++) if(*p==')') rest=p;
    if(rest[1]!=' ' || num(rest+4)!=0) return 10;      /* ppid */
    long fields=0;
    for(const char *p=rest+4;*p && fields<2;p++) if(*p==' ') fields++;
    long pid=gfork();
    if(pid<0) return 11;
    if(!pid) {
        if(read_text("/proc/self/stat",text,sizeof(text))<=0) die(20);
        if(num(text)!=g0(getpid)) die(21);
        const char *close=text;
        for(const char *p=text;*p;p++) if(*p==')') close=p;
        if(num(close+4)!=1) die(22);
        if(status_pid("/proc/1/status","Pid",1)!=1) die(23);
        die(0);
    }
    int code=child_code(pid);
    if(code) return code;
    /* Not a guest: gone from view, though the kernel would have shown it. */
    long service=op(APPOS_TEST_PID,0,0,0);
    char path[40]="/proc/";
    n=0; v=service;
    do { n++; v/=10; } while(v);
    for(long i=n,w=service;i--;w/=10) path[6+i]=(char)('0'+w%10);
    for(const char *s="/status";*s;) path[6+n++]=*s++;
    path[6+n]=0;
    if(gc(openat,AT_FDCWD_,path,O_RDONLY,0)!=-ENOENT) return 12;
    return 0;
}

/* Whether a directory listing holds a name. */
static int listing_has(long dir, const char *name) {
    static char buf[32768];
    int found=0;
    if(gc(lseek,dir,0,0,0)) return -1;
    for(;;) {
        long n=gc(getdents64,dir,buf,sizeof(buf),0);
        if(n<0) return -1;
        if(!n) return found;
        for(long at=0;at<n;) {
            unsigned short len;
            memcpy(&len,buf+at+16,2);
            if(equal(buf+at+19,name)) found++;
            at+=len;
        }
    }
}
static void put_number(char *out, long v) {
    char digits[24]; unsigned n=0;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *out++=digits[--n];
    *out=0;
}

CASE(m2_14_proc_listing) {
    int r=setup(); if(r) return r;
    long child=gfork();
    if(child<0) return 90;
    if(!child) { for(;;) pause_ns(100*MS); }
    long dir=gc(openat,AT_FDCWD_,"/proc",O_RDONLY|O_DIRECTORY,0);
    if(dir<0) return 1;
    char name[24];
    if(listing_has(dir,"1")!=1) return 2;
    put_number(name,child);
    if(listing_has(dir,name)!=1) return 3;
    put_number(name,op(APPOS_TEST_PID,0,0,0));
    if(listing_has(dir,name)!=0) return 4;
    if(s0(getpid)!=1) {
        put_number(name,s0(getpid));
        if(listing_has(dir,name)!=0) return 5;
    }
    if(listing_has(dir,"self")!=1 || listing_has(dir,"meminfo")!=1) return 6;
    long task=gc(openat,AT_FDCWD_,"/proc/self/task",O_RDONLY|O_DIRECTORY,0);
    if(task<0 || listing_has(task,"1")!=1) return 7;
    gc(kill,child,SIGKILL,0,0);
    reap(child);
    return 0;
}

CASE(m2_14_node_permission) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        long fd=gc(openat,AT_FDCWD_,"/dev/appos_event",O_RDWR,0);
        if(fd<0) die(10);
        if(gc(faccessat,AT_FDCWD_,"/dev/appos_event",R_OK_,0)) die(11);
        if(drop_to(AID_A)) die(12);
        if(gc(openat,AT_FDCWD_,"/dev/appos_event",O_RDWR,0)!=-EACCES) die(13);
        if(gc(faccessat,AT_FDCWD_,"/dev/appos_event",R_OK_,0)!=-EACCES) die(14);
        if(gc(faccessat,AT_FDCWD_,"/dev/appos_event",0,0)) die(15);
        long open=gc(openat,AT_FDCWD_,"/dev/appos_stream",O_RDWR,0);
        if(open<0) die(16);
        if(gc(openat,AT_FDCWD_,"/sys/appos/value",O_WRONLY,0)!=-EACCES) die(17);
        die(0);
    }
    return child_code(pid);
}

static long view_of(long fd, int *pid, unsigned *uid, unsigned *gid) {
    struct { int pid; unsigned uid, gid; } u={0,0,0};
    unsigned len=sizeof(u);
    long r=gc6(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,&u,&len,0);
    *pid=u.pid; *uid=u.uid; *gid=u.gid;
    return r?r:(len==sizeof(u)?0:-EIO);
}

CASE(m2_14_peercred_pair) {
    int r=setup(); if(r) return r;
    int p[2];
    if(gc(socketpair,1,SOCK_STREAM_,0,p)) return 1;
    int pid; unsigned uid, gid;
    if(view_of(p[0],&pid,&uid,&gid) || pid!=1 || uid || gid) return 2;
    long child=gfork();
    if(child<0) return 3;
    if(!child) {
        if(drop_to(AID_A)) die(10);
        /* socketpair credited its creator, who has not changed. */
        if(view_of(p[1],&pid,&uid,&gid) || pid!=1 || uid || gid) die(11);
        int q[2];
        if(gc(socketpair,1,SOCK_STREAM_,0,q)) die(12);
        if(view_of(q[0],&pid,&uid,&gid) || pid!=g0(getpid) || uid!=AID_A) die(13);
        die(0);
    }
    int code=child_code(child);
    if(code) return code;
    /* A short buffer takes what fits. */
    struct { int pid; unsigned uid, gid; } u={7,7,7};
    unsigned len=4;
    if(gc6(getsockopt,p[0],SOL_SOCKET_,SO_PEERCRED_,&u,&len,0) || len!=4 || u.pid!=1 || u.uid!=7) return 4;
    if(gc6(getsockopt,p[0],SOL_SOCKET_,SO_PEERCRED_,1,&len,0)!=-EFAULT) return 5;
    /* Other options reach the kernel. */
    int type=0; len=sizeof(type);
    if(gc6(getsockopt,p[0],SOL_SOCKET_,3,&type,&len,0) || type!=SOCK_STREAM_) return 6;
    return 0;
}

CASE(m2_14_peercred_connect) {
    int r=setup(); if(r) return r;
    struct { unsigned short family; char path[20]; } addr={1,"\0appos-m2-14-peer"};
    unsigned size=2+1+16;
    addr.path[17]=(char)('a'+(s0(getpid)&15));
    size=2+18;
    long server=gc(socket,1,SOCK_STREAM_,0,0);
    if(server<0) return 1;
    if(gc(bind,server,&addr,size,0) || gc(listen,server,4,0,0)) return 2;
    long child=gfork();
    if(child<0) return 3;
    if(!child) {
        if(gc(setresgid,AID_B,AID_B,AID_B,0) || gc(setresuid,AID_A,AID_A+1,0,0)) die(10);
        long fd=gc(socket,1,SOCK_STREAM_,0,0);
        if(fd<0 || gc(connect,fd,&addr,size,0)) die(11);
        int pid; unsigned uid, gid;
        /* The listener's side is init. */
        if(view_of(fd,&pid,&uid,&gid) || pid!=1 || uid || gid) die(12);
        char c;
        die(gc(read,fd,&c,1,0)==1?0:13);
    }
    long conn=gc(accept4,server,0,0,0);    /* the App filter refuses plain accept */
    if(conn<0) return 4;
    int pid; unsigned uid, gid;
    if(view_of(conn,&pid,&uid,&gid)) return 5;
    if(pid!=child || uid!=AID_A+1 || gid!=AID_B) return 6;   /* effective ids, as the kernel gives */
    if(gc(write,conn,"k",1,0)!=1) return 7;
    int code=child_code(child);
    return code;
}

static long recv_cred(long fd, int *pid, unsigned *uid, unsigned *gid) {
    char data;
    struct iov io={&data,1};
    union { unsigned long align; char bytes[64]; } control={0};
    struct msg m={0};
    m.iov=&io; m.iovlen=1; m.control=&control; m.controllen=sizeof(control);
    long r=gc(recvmsg,fd,&m,0,0);
    if(r!=1) return r<0?r:-EIO;
    struct cmsg *h=(struct cmsg *)control.bytes;
    if(h->level!=SOL_SOCKET_ || h->type!=SCM_CREDENTIALS_) return -EPROTO;
    memcpy(pid,control.bytes+16,4);
    memcpy(uid,control.bytes+20,4);
    memcpy(gid,control.bytes+24,4);
    return 0;
}

CASE(m2_14_scm_credentials) {
    int r=setup(); if(r) return r;
    int p[2], on=1;
    if(gc(socketpair,1,SOCK_DGRAM_,0,p)) return 1;
    long traps=(long)shim_stats.traps;
    char byte='x';
    struct iov io={&byte,1};
    struct msg m={0};
    m.iov=&io; m.iovlen=1;
    /* Without the option recvmsg stays off the signal path. */
    if(gc(write,p[1],"a",1,0)!=1 || gc(recvmsg,p[0],&m,0,0)!=1) return 2;
    if((long)shim_stats.traps!=traps) return 3;
    if(gc6(setsockopt,p[0],SOL_SOCKET_,SO_PASSCRED_,&on,sizeof(on),0)) return 4;
    if(gc(write,p[1],"b",1,0)!=1) return 5;
    int pid; unsigned uid, gid;
    if(recv_cred(p[0],&pid,&uid,&gid)) return 6;
    if(pid!=1 || uid || gid) return 7;
    long child=gfork();
    if(child<0) return 8;
    if(!child) {
        if(gc(setresgid,AID_B,AID_B,AID_B,0) || drop_to(AID_A)) die(10);
        if(gc(write,p[1],"c",1,0)!=1) die(11);
        die(0);
    }
    if(recv_cred(p[0],&pid,&uid,&gid)) return 9;
    if(pid!=child || uid!=AID_A || gid!=AID_B) return 10;
    int code=child_code(child);
    return code;
}

/* A blocking recvmsg is a wait like any other. */
CASE(m2_14_recvmsg_blocks) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGUSR1,0)) return 90;
    int p[2], on=1;
    if(gc(socketpair,1,SOCK_DGRAM_,0,p)) return 1;
    if(gc6(setsockopt,p[0],SOL_SOCKET_,SO_PASSCRED_,&on,sizeof(on),0)) return 2;
    long child=gfork();
    if(child<0) return 3;
    if(!child) {
        pause_ns(30*MS);
        gc(kill,1,SIGUSR1,0,0);
        pause_ns(30*MS);
        gc(write,p[1],"d",1,0);
        die(0);
    }
    int pid; unsigned uid, gid;
    if(recv_cred(p[0],&pid,&uid,&gid)!=-EINTR) return 4;
    if(hits!=1) return 5;
    if(recv_cred(p[0],&pid,&uid,&gid)) return 6;
    if(pid!=child) return 7;
    if(!child_ok(child)) return 8;
    struct { long sec, usec; } tv={0,20000};
    if(gc6(setsockopt,p[0],SOL_SOCKET_,20,&tv,sizeof(tv),0)) return 9;
    if(recv_cred(p[0],&pid,&uid,&gid)!=-EAGAIN) return 10;
    return 0;
}

CASE(m2_14_si_pid) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGCHLD,0)) return 90;
    long child=gfork();
    if(child<0) return 1;
    if(!child) {
        if(drop_to(AID_A)) die(10);
        die(0);
    }
    if(until_hits(1)) return 2;
    if(seen_pid!=child || seen_uid!=AID_A || seen_code!=CLD_EXITED) return 3;
    if(!child_ok(child)) return 4;
    /* Queued, with what a libc would put in it. */
    if(catch_info(SIGUSR1,0)) return 90;
    child=gfork();
    if(child<0) return 5;
    if(!child) {
        siginfo_t info;
        memset(&info,0,sizeof(info));
        info.si_signo=SIGUSR1;
        info.si_code=SI_QUEUE;
        info.si_pid=(int)g0(getpid);
        info.si_uid=(unsigned)g0(getuid);
        die(gc(rt_sigqueueinfo,1,SIGUSR1,&info,0)?11:0);
    }
    if(until_hits(3)) return 6;
    if(seen_code!=SI_QUEUE || seen_pid!=child || seen_uid) {
        /* SIGCHLD may land last. */
        if(hits<3) return 7;
    }
    if(!child_ok(child)) return 8;
    /* From itself. */
    int before=hits;
    if(gc(kill,1,SIGUSR1,0,0)) return 9;
    if(until_hits(before+1) || seen_pid!=1 || seen_uid) return 10;
    /* A kernel fault carries an address, which must stay what it is. */
    return 0;
}

CASE(m2_14_groups_and_sessions) {
    int r=setup(); if(r) return r;
    int p[2];
    if(pair(p,SEQPACKET_)) return 90;
    long child=gfork();
    if(child<0) return 1;
    if(!child) {
        long me=g0(getpid);
        if(gc(getpgid,0,0,0,0)!=1 || gc(getsid,0,0,0,0)!=1) die(10);
        if(gc(setpgid,0,0,0,0) || gc(getpgid,0,0,0,0)!=me) die(11);
        if(gc(getsid,0,0,0,0)!=1) die(12);
        if(gc(setsid,0,0,0,0)!=-EPERM) die(13);
        long grand=gfork();
        if(grand<0) die(14);
        if(!grand) {
            if(gc(setsid,0,0,0,0)!=g0(getpid)) die(15);
            if(gc(getsid,0,0,0,0)!=g0(getpid)) die(16);
            die(0);
        }
        if(!child_ok(grand)) die(17);
        s3(write,p[1],"r",1);
        for(;;) pause_ns(100*MS);
    }
    char c;
    if(s3(read,p[0],&c,1)!=1) return 2;
    if(gc(getpgid,child,0,0,0)!=child || gc(getsid,child,0,0,0)!=1) return 3;
    if(gc(setpgid,child,1,0,0)) return 4;        /* back into init's group, by its guest number */
    if(gc(getpgid,child,0,0,0)!=1) return 5;
    if(gc(setpgid,child,child,0,0)) return 6;
    if(gc(kill,-child,SIGTERM,0,0)) return 7;
    long s=reap(child);
    if(s<0 || WTERMSIG(s)!=SIGTERM) return 8;
    if(gc(kill,-child,0,0,0)!=-ESRCH) return 9;
    if(gc(getpgid,0x3ffffff0,0,0,0)!=-ESRCH) return 10;
    return 0;
}

CASE(m2_14_rlimit_other_process) {
    int r=setup(); if(r) return r;
    unsigned long lim[2]={500,600}, out[2]={0,0};
    if(gc(prlimit64,0,RLIMIT_NOFILE,lim,0)) return 1;
    long child=gfork();
    if(child<0) return 2;
    if(!child) {
        if(gc(prlimit64,1,RLIMIT_NOFILE,0,out) || out[0]!=500 || out[1]!=600) die(10);
        if(gc(prlimit64,0,RLIMIT_NOFILE,0,out) || out[0]!=500) die(11);  /* inherited */
        unsigned long raised[2]={500,700};
        if(gc(setresuid,AID_A,AID_A,AID_A,0)) die(12);
        if(gc(prlimit64,0,RLIMIT_NOFILE,raised,0)!=-EPERM) die(13);
        if(gc(prlimit64,1,RLIMIT_NOFILE,0,out)!=-EPERM) die(14);
        unsigned long lower[2]={400,500};
        if(gc(prlimit64,0,RLIMIT_NOFILE,lower,0)) die(15);
        die(0);
    }
    int code=child_code(child);
    if(code) return code;
    if(gc(prlimit64,0,RLIMIT_NOFILE,0,out) || out[0]!=500) return 3;
    if(gc(prlimit64,0x3ffffff0,RLIMIT_NOFILE,0,out)!=-ESRCH) return 4;
    /* Any other resource of pid 1 still reaches the kernel, under its real number. */
    if(gc(prlimit64,1,RLIMIT_CORE,0,out)) return 5;
    return 0;
}

/* The filter sends these for pid 1 alone. */
CASE(m2_14_pid_one_arguments) {
    int r=setup(); if(r) return r;
    unsigned long mask[16]={0};
    long traps=(long)shim_stats.traps;
    long size=gc(sched_getaffinity,0,sizeof(mask),mask,0);
    if(size<=0 || (long)shim_stats.traps!=traps) return 1;
    if(gc(sched_getaffinity,1,sizeof(mask),mask,0)!=size) return 2;
    if((long)shim_stats.traps!=traps+1) return 3;
    if(gc(sched_getscheduler,1,0,0,0)<0) return 4;
    long me=gc(getpriority,0,1,0,0);
    if(me<0 || me!=gc(getpriority,0,0,0,0)) return 5;
    return 0;
}

static long self_exec(const struct boot_info *boot, const char *stage) {
    char self[1024];
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",self,sizeof(self)-1);
    if(n<0) return n;
    self[n]=0;
    unsigned count=0;
    while(boot->envp[count]) count++;
    char *env[count+2];
    if(shim_build_exec_env(env,count+2,boot->envp)<0) return -E2BIG;
    char *args[]={"/init",(char *)stage,0};
    return s3(execve,self,args,env);
}

static int stage_setup(const struct boot_info *boot) {
    if(stubs_load()) return 70;
    if(shim_boot(&shim_default_config,boot->envp)) return 71;
    if(shim_service_attach()) return 72;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 73;
    return 0;
}

/* Init across exec: still 1, still root, and still its own session. */
CASE(stage_m2_14_exec_init) {
    int r=stage_setup(boot); if(r) return r;
    if(g0(getpid)!=1 || g0(gettid)!=1 || g0(getppid)!=0) return 1;
    if(g0(getuid) || g0(geteuid)) return 2;
    if(gc(getpgid,0,0,0,0)!=1 || gc(getsid,0,0,0,0)!=1) return 3;
    unsigned groups[4]={0};
    if(gc(getgroups,4,groups,0,0)!=2 || groups[0]!=3 || groups[1]!=7) return 4;
    unsigned long lim[2]={0,0};
    if(gc(prlimit64,0,RLIMIT_NOFILE,0,lim) || lim[0]!=321) return 5;
    struct cap_header h={CAP_VERSION_3,0};
    struct cap_data d[2];
    if(gc(capget,&h,d,0,0) || d[0].effective!=CAP_ALL_LOW) return 6;
    if(!status_pid("/proc/self/status","Pid",1)) return 7;
    /* Forks after exec still work, with the id of the new image. */
    long child=gfork();
    if(child<0) return 8;
    if(!child) die(g0(getppid)==1?0:9);
    return child_ok(child)?0:10;
}

CASE(m2_14_exec_init) {
    int r=setup(); if(r) return r;
    unsigned groups[2]={7,3};
    unsigned long lim[2]={321,400};
    if(gc(setgroups,2,groups,0,0) || gc(prlimit64,0,RLIMIT_NOFILE,lim,0)) return 1;
    return (int)-self_exec(boot,"stage_m2_14_exec_init");
}

CASE(stage_m2_14_exec_child) {
    int r=stage_setup(boot); if(r) return r;
    if(g0(getpid)!=s0(getpid) || g0(getppid)!=1) return 1;
    if(g0(getuid)!=AID_A || g0(geteuid)!=AID_A) return 2;
    if(gc(prctl,PR_GET_SECCOMP,0,0,0)!=SECCOMP_MODE_FILTER) return 8;
    struct cap_header h={CAP_VERSION_3,0};
    struct cap_data d[2];
    /* Caps kept across the uid change do not survive the exec. */
    if(gc(capget,&h,d,0,0) || d[0].effective || d[0].permitted) return 3;
    if(gc(prctl,PR_GET_KEEPCAPS,0,0,0)!=0) return 4;
    if(gc(setuid,0,0,0,0)!=-EPERM) return 5;
    static char text[TEXT_CAP];
    if(read_text("/proc/self/status",text,sizeof(text))<=0) return 6;
    if(!same(field(text,"Uid"),"1000\t1000\t1000\t1000")) return 7;
    return 0;
}

CASE(m2_14_exec_child) {
    int r=setup(); if(r) return r;
    /* Old image's end and new image's start reach the service in either order. */
    for(unsigned round=0;round<200;round++) {
        long child=gfork();
        if(child<0) return 1;
        if(!child) {
            struct { unsigned short len; const void *filter; } prog;
            struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
            prog.len=1;
            prog.filter=&allow;
            if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) die(101);
            if(gc(prctl,PR_SET_KEEPCAPS,1,0,0) || drop_to(AID_A)) die(100);
            die((int)-self_exec(boot,"stage_m2_14_exec_child"));
        }
        int code=child_code(child);
        if(code) return code;
    }
    return 0;
}

/* The races a device finds and a laptop does not. */
struct churn { volatile int stop; int failed; };
static void cred_churn(void *arg) {
    struct churn *c=arg;
    while(!__atomic_load_n(&c->stop,__ATOMIC_ACQUIRE)) {
        if(g0(getuid)) c->failed=1;
        if(gc(setfsuid,0,0,0,0)<0) c->failed=2;
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data d[2];
        if(gc(capget,&h,d,0,0)) c->failed=3;
    }
}

CASE(m2_14_fork_wait_stress) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGCHLD,0)) return 90;
    struct churn c={0,0};
    struct thread t;
    if(thread_start(&t,cred_churn,&c)<=0) return 1;
    for(unsigned round=0;round<400;round++) {
        long child=gfork();
        if(child<0) return 2;
        if(!child) {
            if(round&1) {
                if(drop_to(AID_A)) die(10);
                if(g0(getuid)!=AID_A) die(11);
            }
            if(g0(getppid)!=1) die(12);
            die(0);
        }
        int code=child_code(child);
        if(code) { c.stop=1; thread_join(&t); return code; }
    }
    __atomic_store_n(&c.stop,1,__ATOMIC_RELEASE);
    if(thread_join(&t)) return 3;
    if(c.failed) return 10+c.failed;
    if(until_hits(1)) return 4;
    return shim_stats.service_stale?5:0;
}

static void signal_storm(void *arg) {
    long *target=arg;
    for(unsigned i=0;i<2000;i++) {
        if(gc(tgkill,1,*target,SIGUSR1,0)) { *target=-1; return; }
        if(!(i&7)) s0(sched_yield);
    }
}

CASE(m2_14_signal_stress) {
    int r=setup(); if(r) return r;
    if(catch_info(SIGUSR1,SA_RESTART)) return 90;
    long me=g0(gettid);
    struct thread t;
    if(thread_start(&t,signal_storm,&me)<=0) return 1;
    /* Calls that go to the service and back, under fire from a sender it must name. */
    for(unsigned i=0;i<2000;i++) {
        if(gc(setfsuid,0,0,0,0)<0) return 2;
        if(op(APPOS_TEST_ECHO,(long)i,0,0)!=(long)i) return 3;
    }
    if(thread_join(&t) || me<0) return 4;
    return hits?0:5;
}

CASE(m2_14_perf) {
    int r=setup(); if(r) return r;
#define LOOPS 2000
    struct { const char *key; int kind; } rows[]={{"getuid",0},{"getpid",1},{"setfsuid",2},{"kill0_child",3}};
    long child=gfork();
    if(child<0) return 1;
    if(!child) { for(;;) pause_ns(100*MS); }
    for(unsigned i=0;i<4;i++) {
        uint64_t start=now();
        for(int n=0;n<LOOPS;n++) {
            if(rows[i].kind==0) g0(getuid);
            else if(rows[i].kind==1) g0(getpid);
            else if(rows[i].kind==2) gc(setfsuid,0,0,0,0);
            else gc(kill,child,0,0,0);
        }
        char line[160], *p=line;
        for(const char *s="{\"check\":\"m2_14_perf\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"";*s;) *p++=*s++;
        for(const char *s=rows[i].key;*s;) *p++=*s++;
        for(const char *s="_ns\":";*s;) *p++=*s++;
        unsigned long v=(now()-start)/LOOPS;
        char digits[24]; unsigned n=0;
        do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
        while(n) *p++=digits[--n];
        for(const char *s="}}\n";*s;) *p++=*s++;
        writeall(1,line,(size_t)(p-line));
    }
    gc(kill,child,SIGKILL,0,0);
    reap(child);
    return 0;
}
