/* The transport to appos-kernel, from guest stubs under the production filter
 * plus the test syscall. The service is the real one, started per case with
 * --test-ops. Only device runs under enforcing count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define THREAD_STACK_SIZE (128*1024UL)
#define MS 1000000ULL
#define KERNEL_ADDR 0xffff800000000000L
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)

extern const char stub_start[], stub_call6[], stub_clone[], stub_vfork[],
                  stub_restorer[], stub_fault[], stub_end[];
struct vfork_plan {
    long flags, nr, a0, a1, a2, a3;
    const char *path;
    char *const *argv;
    char *const *envp;
    long result;
};
_Static_assert(offsetof(struct vfork_plan,path)==48 && offsetof(struct vfork_plan,result)==72,
               "stub_vfork reads these offsets");
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*clone)(long,long,long,long,long,void (*)(void *),void *);
    long (*vfork)(struct vfork_plan *);
    unsigned long restorer;
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)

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
    guest.vfork=(void *)STUB(stub_vfork);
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
    /* An App child inherits the signals ART keeps blocked, SIGUSR1 among them. */
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}

static long op(long which, long a, long b, long c) {
    return guest.call(APPOS_NR_TEST,which,a,b,c,0,0);
}
static long stat_of(long which) { return op(APPOS_TEST_STATS,which,0,0); }

static unsigned band_fds(void) {
    unsigned n=0;
    for(unsigned fd=SHIM_FD_DYNAMIC;fd<=SHIM_FD_TOP;fd++) if(s3(fcntl,fd,F_GETFD,0)>=0) n++;
    return n;
}
static long highest_band_fd(void) {
    for(unsigned fd=SHIM_FD_TOP;fd>=SHIM_FD_DYNAMIC;fd--) if(s3(fcntl,fd,F_GETFD,0)>=0) return fd;
    return -1;
}
static uint64_t fnv(const unsigned char *p, size_t n) {
    uint64_t h=0xcbf29ce484222325ULL;
    while(n--) h=(h^*p++)*0x100000001b3ULL;
    return h;
}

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
static volatile long nested_echo;
static void on_signal(int sig) { (void)sig; hits++; }
static void on_signal_forwarding(int sig) { (void)sig; hits++; nested_echo=op(APPOS_TEST_ECHO,77,0,0); }
static long catch_signal(int sig, void (*fn)(int), unsigned long flags) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)fn;
    a.sa_flags=flags|SA_RESTORER;
    a.sa_restorer=(__sigrestore_t)guest.restorer;
    return gc(rt_sigaction,sig,&a,0,8);
}

/* A helper thread that fires one signal at a thread after a delay. It only sleeps
 * and signals from test text, so it never registers a channel. */
static struct { long pid, tid; int sig; uint64_t delay; } shot;
static void shooter(void *arg) {
    (void)arg;
    pause_ns(shot.delay);
    s3(tgkill,shot.pid,shot.tid,shot.sig);
}
static long aim(struct thread *t, int sig, uint64_t delay, long tid) {
    shot.pid=s0(getpid); shot.tid=tid; shot.sig=sig; shot.delay=delay;
    return thread_start(t,shooter,0);
}

static int child_status(long pid, int *status, uint64_t ms) {
    uint64_t deadline=now()+ms*MS;
    for(;;) {
        long r=waitfor(pid,status,WNOHANG);
        if(r==pid) return 0;
        if(r<0 && r!=-EINTR) return 1;
        if(now()>deadline) { s2(kill,pid,SIGKILL); return 2; }
        pause_ns(MS);
    }
}

CASE(m2_16_roundtrip) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,0x123456789abcdefL,0,0)!=0x123456789abcdefL) return 1;
    if(op(APPOS_TEST_ECHO,-1,0,0)!=-1) return 2;
    if(op(APPOS_TEST_ERRNO,EPERM,0,0)!=-EPERM) return 3;
    if(guest.call(APPOS_NR_TEST,APPOS_TEST_SUM,1,2,4,8,16)!=APPOS_NR_TEST+31) return 4;
    long who=op(APPOS_TEST_WHOAMI,0,0,0);
    if((uint32_t)who!=(uint32_t)s0(gettid) || (uint32_t)(who>>32)!=shim_main_proc.gen) return 5;
    /* Default forwarding reaches the service, which has no chroot yet. */
    if(gc(chroot,0,0,0,0)!=-ENOSYS) return 6;
    for(long i=0;i<2000;i++) if(op(APPOS_TEST_ECHO,i,0,0)!=i) return 7;
    if(stat_of(APPOS_STAT_CHANNELS_EVER)!=1) return 8;
    if(shim_stats.service_stale) return 9;
    return 0;
}

CASE(m2_16_bad_pointer) {
    int r=setup(); if(r) return r;
    unsigned char *m=anon(3*PAGE);
    if(bad((long)m)) return 90;
    if(s3(mprotect,m+PAGE,PAGE,PROT_NONE) || s3(mprotect,m+2*PAGE,PAGE,PROT_READ)) return 90;
    for(unsigned i=0;i<PAGE;i++) m[i]=(unsigned char)(i*7);

    if(op(APPOS_TEST_PEEK,(long)m,PAGE,0)!=(long)fnv(m,PAGE)) return 1;
    if(op(APPOS_TEST_PEEK,0,8,0)!=-EFAULT) return 2;
    if(op(APPOS_TEST_PEEK,KERNEL_ADDR,8,0)!=-EFAULT) return 3;
    if(op(APPOS_TEST_PEEK,(long)(m+PAGE),8,0)!=-EFAULT) return 4;
    if(op(APPOS_TEST_PEEK,(long)(m+PAGE-4),8,0)!=-EFAULT) return 5;

    if(op(APPOS_TEST_PEEK_SHORT,(long)(m+PAGE-100),300,0)!=100) return 6;
    if(op(APPOS_TEST_PEEK_SHORT,(long)(m+PAGE),300,0)!=0) return 7;
    if(op(APPOS_TEST_PEEK_SHORT,(long)m,100,0)!=100) return 8;

    if(op(APPOS_TEST_POKE,0,8,1)!=-EFAULT) return 9;
    /* A range failure does not wait for the bytes, so this one races them. */
    for(unsigned i=0;i<2000;i++) {
        if(op(APPOS_TEST_POKE,KERNEL_ADDR,8,1)!=-EFAULT) return 10;
        if(op(APPOS_TEST_ECHO,i,0,0)!=i) return 21;
    }
    if(op(APPOS_TEST_POKE,(long)(m+PAGE),8,1)!=-EFAULT) return 11;
    if(op(APPOS_TEST_POKE,(long)(m+2*PAGE),8,1)!=-EFAULT) return 12;
    /* Each failure left the channel in step. */
    if(op(APPOS_TEST_ECHO,5,0,0)!=5) return 13;

    if(op(APPOS_TEST_POKE,(long)m,16,0x40)) return 14;
    for(unsigned i=0;i<16;i++) if(m[i]!=0x40+i) return 15;

    /* Larger than one MEM chunk, and a bad tail fails the whole transfer. */
    size_t big=3*APPOS_MEM_CHUNK/2;
    unsigned char *large=anon(big+PAGE);
    if(bad((long)large)) return 90;
    if(op(APPOS_TEST_POKE,(long)large,(long)big,3)) return 16;
    for(size_t i=0;i<big;i++) if(large[i]!=(unsigned char)(3+i)) return 17;
    if(op(APPOS_TEST_PEEK,(long)large,(long)big,0)!=(long)fnv(large,big)) return 18;
    if(s2(munmap,large+big-PAGE,2*PAGE)) return 90;
    if(op(APPOS_TEST_PEEK,(long)large,(long)big,0)!=-EFAULT) return 19;
    if(shim_stats.service_stale) return 20;
    return 0;
}

static volatile long blocked_tid, blocked_result=1;
static void blocker(void *arg) {
    blocked_tid=s0(gettid);
    blocked_result=op(APPOS_TEST_BLOCK,60000,-APPOS_ERESTARTSYS,0);
}

CASE(m2_16_two_threads) {
    int r=setup(); if(r) return r;
    if(catch_signal(SIGUSR1,on_signal,0)) return 90;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    struct thread t;
    if(thread_start(&t,blocker,0)<=0) return 90;
    uint64_t deadline=now()+5000*MS;
    while(stat_of(APPOS_STAT_CHANNELS)<2) {
        if(now()>deadline) return 1;
        pause_ns(MS);
    }
    pause_ns(20*MS);
    for(long i=0;i<500;i++) if(op(APPOS_TEST_ECHO,i,0,0)!=i) return 2;
    if(blocked_result!=1) return 3;
    if(s3(tgkill,s0(getpid),blocked_tid,SIGUSR1)) return 4;
    if(thread_join(&t)) return 5;
    if(blocked_result!=-EINTR || hits!=1) return 6;
    if(stat_of(APPOS_STAT_CANCELS)!=1) return 7;
    return 0;
}

/* One blocked call hit by one signal: result, duration, handler count, cancels. */
static int blocked_call(long ms, long on_cancel, int sig, uint64_t delay, long *result, uint64_t *took) {
    struct thread t;
    if(aim(&t,sig,delay,s0(gettid))<=0) return 90;
    uint64_t start=now();
    *result=op(APPOS_TEST_BLOCK,ms,on_cancel,0);
    *took=now()-start;
    return thread_join(&t)?91:0;
}

CASE(m2_16_signal_eintr) {
    int r=setup(); if(r) return r;
    if(catch_signal(SIGUSR1,on_signal,0)) return 90;
    long result; uint64_t took;
    r=blocked_call(60000,-APPOS_ERESTARTSYS,SIGUSR1,30*MS,&result,&took);
    if(r) return r;
    if(result!=-EINTR) return 1;
    if(took>10000*MS) return 2;
    if(hits!=1 || stat_of(APPOS_STAT_CANCELS)!=1) return 3;
    if(shim_stats.service_cancels!=1 || shim_stats.service_restarts) return 4;
    /* A call that cannot restart stays -EINTR under SA_RESTART too. */
    if(catch_signal(SIGUSR1,on_signal,SA_RESTART)) return 90;
    r=blocked_call(60000,-EINTR,SIGUSR1,30*MS,&result,&took);
    if(r) return r;
    if(result!=-EINTR || hits!=2) return 5;
    /* ERESTARTNOHAND means -EINTR whenever a handler ran, SA_RESTART or not. */
    r=blocked_call(60000,-APPOS_ERESTARTNOHAND,SIGUSR1,30*MS,&result,&took);
    if(r) return r;
    if(result!=-EINTR || hits!=3) return 6;
    return 0;
}

CASE(m2_16_signal_restart) {
    int r=setup(); if(r) return r;
    if(catch_signal(SIGUSR1,on_signal,SA_RESTART)) return 90;
    long result; uint64_t took;
    r=blocked_call(300,-APPOS_ERESTARTSYS,SIGUSR1,50*MS,&result,&took);
    if(r) return r;
    if(result!=0) return 1;
    /* The rerun waits its full 300 ms after the 50 ms already spent. */
    if(took<320*MS) return 2;
    if(hits!=1 || stat_of(APPOS_STAT_CANCELS)!=1) return 3;
    if(shim_stats.service_restarts!=1) return 4;
    /* ERESTARTNOINTR reruns even without SA_RESTART. */
    if(catch_signal(SIGUSR1,on_signal,0)) return 90;
    r=blocked_call(200,-APPOS_ERESTARTNOINTR,SIGUSR1,30*MS,&result,&took);
    if(r) return r;
    if(result!=0 || took<200*MS || hits!=2) return 5;
    return 0;
}

CASE(m2_16_signal_nested_forward) {
    int r=setup(); if(r) return r;
    if(catch_signal(SIGUSR1,on_signal_forwarding,SA_RESTART)) return 90;
    long result; uint64_t took;
    r=blocked_call(200,-APPOS_ERESTARTSYS,SIGUSR1,30*MS,&result,&took);
    if(r) return r;
    if(result!=0 || hits!=1 || nested_echo!=77) return 1;
    if(op(APPOS_TEST_ECHO,6,0,0)!=6) return 2;
    if(shim_stats.service_stale) return 3;
    return 0;
}

CASE(m2_16_signal_blocked) {
    int r=setup(); if(r) return r;
    if(catch_signal(SIGUSR1,on_signal,0)) return 90;
    unsigned long set=1UL<<(SIGUSR1-1);
    if(gc(rt_sigprocmask,SIG_BLOCK,&set,0,8)) return 90;
    long result; uint64_t took;
    r=blocked_call(150,-APPOS_ERESTARTSYS,SIGUSR1,20*MS,&result,&took);
    if(r) return r;
    if(result!=0 || took<150*MS || hits) return 1;
    if(stat_of(APPOS_STAT_CANCELS)) return 2;
    if(gc(rt_sigprocmask,SIG_UNBLOCK,&set,0,8)) return 3;
    if(hits!=1) return 4;
    /* A kill(SIGSYS) nobody handles must not cost a blocked call anything. */
    r=blocked_call(100,-APPOS_ERESTARTSYS,SIGSYS,20*MS,&result,&took);
    if(r) return r;
    if(result!=0 || took<100*MS || stat_of(APPOS_STAT_CANCELS)) return 5;
    return 0;
}

CASE(m2_16_thread_churn) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    static volatile int failed;
    static struct thread t[8];
    extern void m2_16_churn_body(void *);
    for(unsigned round=0;round<2;round++) {
        for(unsigned i=0;i<8;i++)
            if(thread_start(&t[i],m2_16_churn_body,(void *)&failed)<=0) return 90;
        for(unsigned i=0;i<8;i++) if(thread_join(&t[i])) return 1;
        if(failed) return 2;
    }
    uint64_t deadline=now()+5000*MS;
    while(stat_of(APPOS_STAT_CHANNELS)!=1) {
        if(now()>deadline) return 3;
        pause_ns(MS);
    }
    if(stat_of(APPOS_STAT_CHANNELS_EVER)!=17) return 4;
    if(band_fds()!=2) return 5;           /* control and this thread's channel */
    return 0;
}
void m2_16_churn_body(void *arg) {
    volatile int *failed=arg;
    uint32_t tid=(uint32_t)s0(gettid);
    for(long i=0;i<50;i++) {
        if(op(APPOS_TEST_ECHO,i*3,0,0)!=i*3) *failed=1;
        if((uint32_t)op(APPOS_TEST_WHOAMI,0,0,0)!=tid) *failed=1;
    }
}

static void idle_blocker(void *arg) {
    (void)arg;
    blocked_tid=s0(gettid);
    op(APPOS_TEST_BLOCK,60000,-EINTR,0);
}

CASE(m2_16_fork_generation) {
    int r=setup(); if(r) return r;
    long who=op(APPOS_TEST_WHOAMI,0,0,0);
    uint32_t parent_gen=(uint32_t)(who>>32);
    if(catch_signal(SIGUSR1,on_signal,0)) return 90;
    /* A second channel the child must not inherit in any usable form. */
    struct thread t;
    if(thread_start(&t,idle_blocker,0)<=0) return 90;
    while(stat_of(APPOS_STAT_CHANNELS)<2) pause_ns(MS);
    if(band_fds()!=3) return 1;

    long pid=guest.call(__NR_clone,SIGCHLD,0,0,0,0,0);
    if(pid<0) return 2;
    if(!pid) {
        /* Registered before it got here: no channel yet, a new control only. */
        if(band_fds()!=1) die(10);
        if(s3(fcntl,SHIM_FD_INSTANCE,F_GETFD,0)<0) die(11);
        if(!shim_main_proc.gen || shim_main_proc.gen==parent_gen) die(12);
        long mine=op(APPOS_TEST_WHOAMI,0,0,0);
        if((uint32_t)(mine>>32)!=shim_main_proc.gen) die(13);
        if((uint32_t)mine!=(uint32_t)s0(gettid)) die(14);
        if(stat_of(APPOS_STAT_PARENT)!=parent_gen) die(15);
        if(stat_of(APPOS_STAT_CHANNELS_EVER)!=1) die(16);
        if(band_fds()!=2) die(17);
        /* Stale replies are refused here too, against the new generation. */
        if(op(APPOS_TEST_STALE,9,0,0)!=9 || shim_stats.service_stale!=4) die(18);
        uint32_t child_gen=shim_main_proc.gen;
        long grandchild=guest.call(__NR_clone,SIGCHLD,0,0,0,0,0);
        if(!grandchild) {
            if(stat_of(APPOS_STAT_PARENT)!=child_gen) die(19);
            die(op(APPOS_TEST_ECHO,1,0,0)==1?0:20);
        }
        int status=0;
        if(child_status(grandchild,&status,10000) || status) die(21);
        die(0);
    }
    int status=0;
    if(child_status(pid,&status,20000)) return 3;
    if(status) return 100+((status>>8)&127);
    /* The parent's generation and channels are untouched. */
    if(op(APPOS_TEST_WHOAMI,0,0,0)!=who) return 4;
    if(band_fds()!=3) return 5;
    if(op(APPOS_TEST_STALE,8,0,0)!=8 || shim_stats.service_stale!=4) return 6;
    if(s3(tgkill,s0(getpid),blocked_tid,SIGUSR1)) return 7;
    if(thread_join(&t)) return 8;
    return 0;
}

CASE(m2_16_vfork) {
    int r=setup(); if(r) return r;
    uint32_t parent_gen=shim_main_proc.gen;
    /* First with a parent that has no channel: nothing to share by accident. */
    struct vfork_plan plan={.flags=CLONE_VM|CLONE_VFORK|SIGCHLD,.nr=APPOS_NR_TEST,
                            .a0=APPOS_TEST_WHOAMI};
    long pid=guest.vfork(&plan);
    int status=0;
    if(pid<=0 || child_status(pid,&status,10000)) return 1;
    if(!WIFEXITED(status) || WEXITSTATUS(status)!=111) return 2;
    if((uint32_t)plan.result!=(uint32_t)pid) return 3;
    uint32_t child_gen=(uint32_t)(plan.result>>32);
    if(!child_gen || child_gen==parent_gen) return 4;

    long who=op(APPOS_TEST_WHOAMI,0,0,0);
    if((uint32_t)(who>>32)!=parent_gen) return 5;
    /* Now with a live parent channel the child inherits a copy of. */
    plan.result=0;
    pid=guest.vfork(&plan);
    if(pid<=0 || child_status(pid,&status,10000)) return 6;
    if(!WIFEXITED(status) || WEXITSTATUS(status)!=111) return 7;
    if((uint32_t)plan.result!=(uint32_t)pid) return 8;
    uint32_t second=(uint32_t)(plan.result>>32);
    if(second==parent_gen || second==child_gen) return 9;
    /* The parent's seq and channel survived it, and the shared memory holds the
     * parent's registration, not the child's. */
    if(shim_main_proc.gen!=parent_gen) return 10;
    if(op(APPOS_TEST_WHOAMI,0,0,0)!=who) return 11;
    if(stat_of(APPOS_STAT_CHANNELS_EVER)!=1) return 12;
    if(shim_stats.service_stale) return 13;
    plan.a0=APPOS_TEST_STATS; plan.a1=APPOS_STAT_VFORK;
    pid=guest.vfork(&plan);
    if(pid<=0 || child_status(pid,&status,10000) || plan.result!=1) return 14;
    plan.a1=APPOS_STAT_PARENT;
    pid=guest.vfork(&plan);
    if(pid<=0 || child_status(pid,&status,10000) || plan.result!=parent_gen) return 15;
    return 0;
}

/* The guest is a child, since someone has to outlive it and read its status. */
enum kill_mode { KILL_BLOCKED, KILL_HOST_SLEEP, KILL_NEXT_CALL, KILL_FORKED };
static int killed_guest(volatile long *service_pid, enum kill_mode mode) {
    int r=setup();
    if(r) die(r);
    long pid=op(APPOS_TEST_PID,0,0,0);
    if(mode==KILL_FORKED) {
        long child=guest.call(__NR_clone,SIGCHLD,0,0,0,0,0);
        if(!child) mode=KILL_HOST_SLEEP;
        else if(child<0) die(80);
    }
    __atomic_store_n(service_pid,pid,__ATOMIC_RELEASE);
    struct timespec long_sleep={60,0};
    switch(mode) {
    case KILL_BLOCKED:
        op(APPOS_TEST_BLOCK,60000,0,0);
        break;
    case KILL_NEXT_CALL:
        for(;;) op(APPOS_TEST_ECHO,1,0,0);
    default:
        gc(nanosleep,&long_sleep,0,0,0);
    }
    return 79;   /* outlived the service: the death never reached this process */
}
static int killed_case(enum kill_mode mode) {
    volatile long *shared=mapmem(PAGE,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1);
    if(bad((long)shared)) return 90;
    long guest_pid=forkproc();
    if(guest_pid<0) return 90;
    if(!guest_pid) die(killed_guest(shared,mode));
    uint64_t deadline=now()+10000*MS;
    long pid;
    while(!(pid=__atomic_load_n(shared,__ATOMIC_ACQUIRE))) {
        int status=0;
        if(waitfor(guest_pid,&status,WNOHANG)==guest_pid) return 1;
        if(now()>deadline) { s2(kill,guest_pid,SIGKILL); return 2; }
        pause_ns(MS);
    }
    pause_ns(30*MS);
    if(s2(kill,pid,SIGKILL)) return 3;
    int status=0;
    if(child_status(guest_pid,&status,10000)) return 4;
    if(!WIFEXITED(status)) return 5;
    return WEXITSTATUS(status)==SHIM_EXIT_SERVICE_LOST?0:100+(WEXITSTATUS(status)&127);
}
CASE(m2_16_killed_while_blocked) { return killed_case(KILL_BLOCKED); }
CASE(m2_16_killed_host_sleep) { return killed_case(KILL_HOST_SLEEP); }
CASE(m2_16_killed_next_call) { return killed_case(KILL_NEXT_CALL); }
CASE(m2_16_killed_with_fork_child) { return killed_case(KILL_FORKED); }

CASE(m2_16_reserved_fds) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    long chan=highest_band_fd();
    if(chan<(long)SHIM_FD_DYNAMIC) return 90;
    unsigned band=band_fds();
    long fd=gc(openat,AT_FDCWD_,"/dev/null",O_RDONLY,0);
    if(fd<0) return 90;

    /* Ordinary use never enters the signal path. */
    unsigned long traps=shim_stats.traps;
    long copy=gc(dup3,fd,fd+100,0,0);
    if(copy!=fd+100) return 1;
    long plain=gc(dup,fd,0,0,0);
    if(plain<0 || gc(close,plain,0,0,0) || gc(close,copy,0,0,0)) return 2;
    if(gc(fcntl,fd,F_GETFD,0,0)<0) return 3;
    if(shim_stats.traps!=traps) return 4;

    if(gc(close,SHIM_FD_INSTANCE,0,0,0)!=-EBADF) return 5;
    if(gc(close,chan,0,0,0)!=-EBADF) return 6;
    if(gc(close,SHIM_FD_TOP,0,0,0)!=-EBADF) return 7;
    if(guest.call(__NR_close,(1L<<32)|chan,0,0,0,0,0)!=-EBADF) return 8;
    if(gc(dup3,fd,chan,0,0)!=-EBADF) return 9;
    if(gc(dup3,chan,fd,0,0)!=-EBADF) return 10;
    if(gc(dup,SHIM_FD_INSTANCE,0,0,0)!=-EBADF) return 11;
    if(gc(fcntl,chan,F_GETFD,0,0)!=-EBADF) return 12;
#ifdef __NR_dup2
    if(gc(dup2,fd,chan,0,0)!=-EBADF) return 13;
    if(gc(dup2,chan,fd,0,0)!=-EBADF) return 14;
#endif
    /* The range the kernel would have walked through ours. */
    if(gc(close_range,SHIM_FD_BASE,SHIM_FD_TOP,0,0)) return 15;
    if(gc(close_range,fd,~0U,0,0)) return 16;
    if(s3(fcntl,fd,F_GETFD,0)!=-EBADF) return 17;
    if(gc(close_range,SHIM_FD_TOP,SHIM_FD_BASE,0,0)!=-EINVAL) return 18;

    if(band_fds()!=band) return 19;
    if(op(APPOS_TEST_ECHO,2,0,0)!=2) return 20;
    if(s3(fcntl,SHIM_FD_INSTANCE,F_GETFD,0)<0) return 21;
    return 0;
}
