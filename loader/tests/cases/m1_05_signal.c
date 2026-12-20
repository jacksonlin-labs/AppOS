/* Guest calls come from anonymous RX stubs under the production filter. Handlers
 * are test C, so their own syscalls are exempt; what they trap goes through the
 * stubs too. Only device runs under enforcing count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define BIT(sig) (1UL<<((sig)-1))
#define SS_ONSTACK_ 1
#define SS_DISABLE_ 2
#define GUEST_STACK_SIZE (64*1024UL)
#define THREAD_STACK_SIZE (128*1024UL)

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
    void (*fault)(unsigned long);
    unsigned long restorer;
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(nr,a,b,c,d,e,f) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static volatile unsigned long seen_sp;
static long record(struct shim_call *c) {
    volatile char marker;
    seen_sp=(unsigned long)&marker;
    return MAGIC+c->args[0];
}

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
    guest.fault=(void *)STUB(stub_fault);
    guest.restorer=STUB(stub_restorer);
    return 0;
}
static int trap_ok(long v) { return gc(chroot,v,0,0,0)==MAGIC+v; }

static unsigned long guest_mask(void) {
    unsigned long m=0;
    if(gc(rt_sigprocmask,SIG_BLOCK,0,&m,8)) die(95);
    return m;
}
static unsigned long real_mask(void) {
    unsigned long m=0;
    if(s4(rt_sigprocmask,SIG_BLOCK,0,&m,8)) die(96);
    return m;
}
static long guest_change_mask(int how, unsigned long m) { return gc(rt_sigprocmask,how,&m,0,8); }
static long guest_action(int sig, void *fn, unsigned long flags, unsigned long mask, unsigned long restorer) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)fn;
    a.sa_flags=flags;
    a.sa_restorer=(__sigrestore_t)restorer;
    SIGSET_WORD(a.sa_mask)=mask;
    return gc(rt_sigaction,sig,&a,0,8);
}
static long raise_guest(int sig) {
    long pid=s0(getpid), tid=s0(gettid);
    return gc(tgkill,pid,tid,sig,0);
}
static void *guest_stack_map(void) {
    void *p=anon(GUEST_STACK_SIZE);
    return bad((long)p)?0:p;
}
static int inside(unsigned long p, const void *base, unsigned long size) {
    return p>=(unsigned long)base && p<(unsigned long)base+size;
}

/* An App process inherits ART's blocked signals; cases start from an empty mask. */
static int setup(void) {
    int r=stubs_load();
    if(r) return r;
    if(shim_install(&shim_default_config)) return 91;
    if(shim_set_fast(__NR_chroot,record)) return 92;
    return guest_change_mask(SIG_SETMASK,0)?93:0;
}

/* What the last guest handler saw. */
static volatile int h_calls, h_sig, h_code, h_depth, h_max, h_raises, h_after, h_bad;
static volatile unsigned long h_sp, h_view, h_frame_mask, h_addr;
static volatile long h_stack_err;
static stack_t h_frame_stack, h_stack_view;

static void on_signal(int sig, siginfo_t *si, void *ctx) {
    volatile char marker;
    struct ucontext *uc=ctx;
    h_calls=h_calls+1;
    h_sig=sig; h_code=si->si_code;
    h_sp=(unsigned long)&marker;
    h_frame_mask=SIGSET_WORD(uc->uc_sigmask);
    h_frame_stack=uc->uc_stack;
    h_view=guest_mask();
    gc(sigaltstack,0,&h_stack_view,0,0);
    stack_t attempt={.ss_sp=(void *)&h_stack_view,.ss_flags=0,.ss_size=8192};
    h_stack_err=gc(sigaltstack,&attempt,0,0,0);
    if(!trap_ok(11)) h_bad=1;
}

/* The guest must see the mask it was started with, SIGUSR1 and all. */
CASE(m1_05_inherited_mask_view) {
    if(stubs_load()) return 90;
    unsigned long inherited=real_mask();
    if(shim_install(&shim_default_config)) return 91;
    if(guest_mask()!=inherited || real_mask()!=inherited) return 1;
    return inherited&BIT(SIGSYS)?2:0;
}

CASE(m1_05_sigaction_view) {
    int r=setup(); if(r) return r;
    struct __kernel_sigaction real, view, shim;
    if(s4(rt_sigaction,SIGSYS,0,&shim,8)) return 1;
    if(gc(rt_sigaction,SIGSYS,0,&view,8) || view.sa_handler!=SIG_DFL) return 2;
    if(guest_action(SIGSYS,on_signal,SA_SIGINFO,BIT(SIGUSR2),0)) return 3;
    if(gc(rt_sigaction,SIGSYS,0,&view,8)) return 4;
    if((void *)view.sa_handler!=(void *)on_signal || view.sa_flags!=SA_SIGINFO || SIGSET_WORD(view.sa_mask)!=BIT(SIGUSR2)) return 5;
    if(s4(rt_sigaction,SIGSYS,0,&real,8) || real.sa_handler!=shim.sa_handler) return 6;
    if(!trap_ok(1)) return 7;
    if(guest_action(SIGSYS,SIG_IGN,0,0,0)) return 8;
    if(s4(rt_sigaction,SIGSYS,0,&real,8) || real.sa_handler!=shim.sa_handler) return 9;
    if(!trap_ok(2)) return 10;

    if(guest_action(SIGUSR1,SIG_IGN,0,0,0)) return 11;
    if(s4(rt_sigaction,SIGUSR1,0,&real,8) || real.sa_handler!=SIG_IGN) return 12;
    if(guest_action(SIGUSR1,SIG_DFL,0,0,0)) return 13;
    if(s4(rt_sigaction,SIGUSR1,0,&real,8) || real.sa_handler!=SIG_DFL) return 14;
    unsigned long mask=~0UL;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO|SA_RESTART,mask,0)) return 15;
    if(s4(rt_sigaction,SIGUSR1,0,&real,8)) return 16;
    if(real.sa_handler==(__sighandler_t)(void *)on_signal || !(real.sa_flags&SA_ONSTACK) || !(real.sa_flags&SA_RESTART)) return 17;
    if(gc(rt_sigaction,SIGUSR1,0,&view,8)) return 18;
    if(SIGSET_WORD(view.sa_mask)!=(mask&~(BIT(SIGKILL)|BIT(SIGSTOP)))) return 19;

    struct __kernel_sigaction any={0};
    if(gc(rt_sigaction,SIGKILL,&any,0,8)!=-EINVAL) return 20;
    if(gc(rt_sigaction,SIGSTOP,&any,0,8)!=-EINVAL) return 21;
    if(gc(rt_sigaction,0,&any,0,8)!=-EINVAL) return 22;
    if(gc(rt_sigaction,65,&any,0,8)!=-EINVAL) return 23;
    if(gc(rt_sigaction,SIGUSR1,&any,0,4)!=-EINVAL) return 24;
    if(gc(rt_sigaction,SIGKILL,0,&view,8)) return 25;
    if(gc(rt_sigaction,SIGUSR2,16,0,8)!=-EFAULT) return 26;
    if(gc(rt_sigaction,SIGUSR2,0,16,8)!=-EFAULT) return 27;
    if(guest_action(SIGUSR2,on_signal,SA_SIGINFO|SA_UNSUPPORTED,0,0)) return 28;
    if(gc(rt_sigaction,SIGUSR2,0,&view,8) || (view.sa_flags&SA_UNSUPPORTED)) return 29;
    return 0;
}

CASE(m1_05_sigprocmask_view) {
    int r=setup(); if(r) return r;
    if(guest_mask()) return 1;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS)|BIT(SIGUSR1))) return 2;
    if(guest_mask()!=(BIT(SIGSYS)|BIT(SIGUSR1))) return 3;
    if(real_mask()!=BIT(SIGUSR1)) return 4;
    if(!trap_ok(1)) return 5;
    if(guest_change_mask(SIG_UNBLOCK,BIT(SIGUSR1))) return 6;
    if(guest_mask()!=BIT(SIGSYS) || real_mask()) return 7;
    if(guest_change_mask(SIG_SETMASK,~0UL)) return 8;
    unsigned long kernel_only=BIT(SIGKILL)|BIT(SIGSTOP);
    if(guest_mask()!=(~0UL&~kernel_only)) return 9;
    if(real_mask()&(BIT(SIGSYS)|kernel_only)) return 10;
    if(!trap_ok(2)) return 11;
    if(guest_change_mask(SIG_SETMASK,0) || guest_mask() || real_mask()) return 12;
    unsigned long m=0;
    if(gc(rt_sigprocmask,7,&m,0,8)!=-EINVAL) return 13;
    if(gc(rt_sigprocmask,SIG_BLOCK,&m,0,4)!=-EINVAL) return 14;
    if(gc(rt_sigprocmask,SIG_BLOCK,16,0,8)!=-EFAULT) return 15;
    if(gc(rt_sigprocmask,SIG_BLOCK,0,16,8)!=-EFAULT) return 16;
    return 0;
}

CASE(m1_05_handler_tramp_and_restorer) {
    int r=setup(); if(r) return r;
    volatile char marker;
    for(int restorer=0;restorer<2;restorer++) {
        h_calls=0;
        if(guest_action(SIGUSR1,on_signal,SA_SIGINFO|(restorer?SA_RESTORER:0),BIT(SIGUSR2),
                        restorer?guest.restorer:0)) return 1;
        if(guest_change_mask(SIG_SETMASK,BIT(SIGTERM))) return 2;
        unsigned long before=shim_stats.guest_sigreturns;
        if(raise_guest(SIGUSR1)) return 3;
        if(h_calls!=1 || h_sig!=SIGUSR1 || h_code!=-6) return 4;   /* SI_TKILL */
        if(h_frame_mask!=BIT(SIGTERM)) return 5;
        if(h_view!=(BIT(SIGTERM)|BIT(SIGUSR2)|BIT(SIGUSR1))) return 6;
        if(guest_mask()!=BIT(SIGTERM)) return 7;
        if(h_sp>=(unsigned long)&marker || (unsigned long)&marker-h_sp>GUEST_STACK_SIZE) return 8;
        if(shim_stats.guest_sigreturns!=before+1 || h_bad) return 9;
        if(h_stack_err) return 10;    /* not on an altstack: changing it is allowed */
        if(gc(sigaltstack,0,&h_stack_view,0,0)) return 11;
        stack_t off={.ss_flags=SS_DISABLE_};
        if(gc(sigaltstack,&off,0,0,0)) return 12;
    }
    return 0;
}

CASE(m1_05_sigaltstack_view) {
    int r=setup(); if(r) return r;
    stack_t real, view;
    if(s2(sigaltstack,0,&real)) return 1;
    if(gc(sigaltstack,0,&view,0,0) || view.ss_flags!=SS_DISABLE_) return 2;
    stack_t tiny={.ss_sp=&view,.ss_flags=0,.ss_size=1024};
    if(gc(sigaltstack,&tiny,0,0,0)!=-ENOMEM) return 3;
    tiny.ss_flags=77;
    if(gc(sigaltstack,&tiny,0,0,0)!=-EINVAL) return 4;
    if(gc(sigaltstack,16,0,0,0)!=-EFAULT) return 5;
    void *mem=guest_stack_map(); if(!mem) return 90;
    stack_t mine={.ss_sp=mem,.ss_flags=0,.ss_size=GUEST_STACK_SIZE};
    if(gc(sigaltstack,&mine,0,0,0)) return 6;
    if(gc(sigaltstack,0,&view,0,0)) return 7;
    if(view.ss_sp!=mem || view.ss_size!=GUEST_STACK_SIZE || view.ss_flags) return 8;
    stack_t now;
    if(s2(sigaltstack,0,&now) || now.ss_sp!=real.ss_sp) return 9;

    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO|SA_ONSTACK,0,0)) return 10;
    if(raise_guest(SIGUSR1)) return 11;
    if(h_calls!=1 || !inside(h_sp,mem,GUEST_STACK_SIZE)) return 12;
    if(h_frame_stack.ss_sp!=mem || h_frame_stack.ss_flags) return 13;
    if(h_stack_view.ss_flags!=SS_ONSTACK_ || h_stack_view.ss_sp!=mem) return 14;
    if(h_stack_err!=-EPERM) return 15;
    if(h_bad) return 16;
    if(s2(sigaltstack,0,&now) || now.ss_sp!=real.ss_sp) return 17;
    if(gc(sigaltstack,0,&view,0,0) || view.ss_flags) return 18;

    /* Without SA_ONSTACK the guest altstack is not used. */
    if(guest_action(SIGUSR2,on_signal,SA_SIGINFO,0,0)) return 19;
    if(raise_guest(SIGUSR2)) return 20;
    if(h_calls!=2 || inside(h_sp,mem,GUEST_STACK_SIZE)) return 21;
    stack_t off={.ss_flags=SS_DISABLE_};
    if(gc(sigaltstack,&off,0,0,0)) return 22;
    if(gc(sigaltstack,0,&view,0,0) || view.ss_flags!=SS_DISABLE_) return 23;
    return 0;
}

static volatile unsigned long edit_stack_to;
static void on_edit(int sig, siginfo_t *si, void *ctx) {
    struct ucontext *uc=ctx;
    SIGSET_WORD(uc->uc_sigmask)|=BIT(SIGSYS);
    UC_RET(uc)=MAGIC;
    uc->uc_stack.ss_sp=(void *)edit_stack_to;
    uc->uc_stack.ss_flags=0;
    uc->uc_stack.ss_size=GUEST_STACK_SIZE;
}

/* The kernel would obey this frame: it must see neither the mask nor the stack. */
CASE(m1_05_sigreturn_sanitized) {
    int r=setup(); if(r) return r;
    void *mem=guest_stack_map(); if(!mem) return 90;
    edit_stack_to=(unsigned long)mem;
    stack_t real, now, view;
    if(s2(sigaltstack,0,&real)) return 1;
    if(guest_action(SIGUSR1,on_edit,SA_SIGINFO,0,0)) return 2;
    if(raise_guest(SIGUSR1)!=MAGIC) return 3;
    if(guest_mask()!=BIT(SIGSYS)) return 4;
    if(real_mask()&BIT(SIGSYS)) return 5;
    if(!trap_ok(1)) return 6;
    if(s2(sigaltstack,0,&now) || now.ss_sp!=real.ss_sp) return 7;
    if(gc(sigaltstack,0,&view,0,0) || view.ss_sp!=mem) return 8;
    return 0;
}

static void on_fp(int sig, siginfo_t *si, void *ctx) { arch_fp_set(2.5); h_calls=h_calls+1; }

CASE(m1_05_fp_state_survives) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGUSR1,on_fp,SA_SIGINFO,0,0)) return 1;
    long pid=s0(getpid), tid=s0(gettid);
    arch_fp_set(1.5);
    long rc=gc(tgkill,pid,tid,SIGUSR1,0);
    double after=arch_fp_get();
    if(rc || h_calls!=1) return 2;
    return after==1.5?0:3;
}

CASE(m1_05_sigsys_guest_handler) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGSYS,on_signal,SA_SIGINFO,0,0)) return 1;
    if(!trap_ok(1) || h_calls) return 2;        /* seccomp traps stay the shim's */
    if(raise_guest(SIGSYS)) return 3;
    if(h_calls!=1 || h_sig!=SIGSYS || h_code!=-6) return 4;
    if(!(h_view&BIT(SIGSYS)) || (h_frame_mask&BIT(SIGSYS))) return 5;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS))) return 6;
    if(raise_guest(SIGSYS) || h_calls!=1) return 7;
    if(!trap_ok(2)) return 8;
    if(guest_change_mask(SIG_UNBLOCK,BIT(SIGSYS))) return 9;
    if(h_calls!=2 || h_bad) return 10;
    if(guest_action(SIGSYS,SIG_IGN,0,0,0)) return 11;
    if(raise_guest(SIGSYS) || h_calls!=2) return 12;
    if(guest_action(SIGSYS,SIG_DFL,0,0,0)) return 13;
    if(raise_guest(SIGSYS) || h_calls!=2) return 14;
    return trap_ok(3)?0:15;
}

CASE(m1_05_masked_waits) {
    int r=setup(); if(r) return r;
    struct timespec brief={0,1000000};
    unsigned long mask=BIT(SIGSYS)|BIT(SIGUSR2);
    unsigned long traps=shim_stats.traps;
    if(gc(ppoll,0,0,&brief,0)) return 1;
    if(shim_stats.traps!=traps+0) return 2;     /* no fds and no mask: stays out of the shim */
    if(guest_change_mask(SIG_BLOCK,BIT(SIGUSR1))) return 3;
    traps=shim_stats.traps;
    if(gc6(ppoll,0,0,&brief,&mask,8,0)) return 4;
    if(shim_stats.traps!=traps+1) return 5;
    if(guest_mask()!=BIT(SIGUSR1) || real_mask()!=BIT(SIGUSR1)) return 6;
    if(gc6(ppoll,0,0,&brief,&mask,4,0)!=-EINVAL) return 7;
    if(gc6(ppoll,0,0,&brief,16,8,0)!=-EFAULT) return 8;
    long ep=s1(epoll_create1,0);
    if(ep<0) return 90;
    char events[64];
    if(gc6(epoll_pwait,ep,events,4,1,&mask,8)) return 9;
    if(guest_mask()!=BIT(SIGUSR1)) return 10;
    struct { unsigned long *set; unsigned long size; } extra={&mask,8};
    if(gc6(pselect6,0,0,0,0,&brief,&extra)) return 11;
    extra.set=0;
    if(gc6(pselect6,0,0,0,0,&brief,&extra)) return 12;
    if(guest_mask()!=BIT(SIGUSR1)) return 13;
    return trap_ok(1)?0:14;
}

/* A wait's temporary mask opens a pending signal: EINTR, handler, old mask. */
CASE(m1_05_wait_delivers) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO,0,0)) return 1;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGUSR1))) return 2;
    unsigned long temp=BIT(SIGSYS);
    if(raise_guest(SIGUSR1) || h_calls) return 3;
    if(gc(rt_sigsuspend,&temp,8,0,0)!=-EINTR) return 4;
    if(h_calls!=1 || h_frame_mask!=BIT(SIGUSR1) || h_view!=BIT(SIGUSR1) || h_bad) return 5;
    if(guest_mask()!=BIT(SIGUSR1) || real_mask()!=BIT(SIGUSR1)) return 6;

    struct timespec limit={5,0};
    if(raise_guest(SIGUSR1) || h_calls!=1) return 7;
    if(gc6(ppoll,0,0,&limit,&temp,8,0)!=-EINTR) return 8;
    if(h_calls!=2 || h_frame_mask!=BIT(SIGUSR1)) return 9;
    if(guest_mask()!=BIT(SIGUSR1)) return 10;
    if(gc(rt_sigsuspend,&temp,4,0,0)!=-EINVAL) return 11;
    return gc(rt_sigsuspend,16,8,0,0)==-EFAULT?0:12;
}

CASE(m1_05_seccomp_virtual) {
    int r=setup(); if(r) return r;
    struct sock_filter deny={BPF_RET|BPF_K,0,0,SECCOMP_RET_KILL_PROCESS};
    struct sock_fprog prog={1,&deny}, empty={0,&deny};
    if(gc(prctl,PR_GET_SECCOMP,0,0,0)!=0) return 1;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC,&prog,0)) return 2;
    if(gc(prctl,PR_GET_SECCOMP,0,0,0)!=2) return 3;
    if(gc(getpid,0,0,0,0)!=s0(getpid)) return 4;
    if(gc(prctl,PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&prog,0)) return 5;
    if(!trap_ok(1)) return 6;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,8,&prog,0)!=-EINVAL) return 7;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,16,0)!=-EFAULT) return 8;
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&empty,0)!=-EINVAL) return 9;
    if(gc(seccomp,99,0,0,0)!=-EINVAL) return 10;
    if(gc(prctl,PR_SET_SECCOMP,7,0,0)!=-EINVAL) return 11;
    /* Other options stay out of the shim. */
    unsigned long traps=shim_stats.traps;
    if(gc(prctl,PR_GET_NO_NEW_PRIVS,0,0,0)!=1 || shim_stats.traps!=traps) return 12;
    return 0;
}

struct thread { char *stack; int ptid; int ctid; };
static long thread_start(struct thread *t, void (*fn)(void *), void *arg, unsigned long tls) {
    t->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)t->stack)) return -ENOMEM;
    t->ptid=0; t->ctid=-1;
    long flags=THREAD_FLAGS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,(long)&t->ptid,
                       ARCH_CLONE_ARGS(tls,&t->ctid),fn,arg);
}
static int thread_join(struct thread *t) {
    uint64_t deadline=now()+20000000000ULL;
    while(__atomic_load_n(&t->ctid,__ATOMIC_ACQUIRE)) {
        if(now()>deadline) return -1;
        pause_ns(200000);
    }
    return (int)s2(munmap,t->stack,THREAD_STACK_SIZE);
}

struct probe {
    long trap, tid;
    unsigned long sp, tls, mask, local, seccomp;
    stack_t real, view;
};
static void thread_probe(void *arg) {
    struct probe *p=arg;
    volatile char marker;
    p->trap=gc(chroot,3,0,0,0);        /* the first trapped call of this thread */
    p->sp=seen_sp;
    p->local=(unsigned long)&marker;
    s2(sigaltstack,0,&p->real);
    gc(sigaltstack,0,&p->view,0,0);
    p->tls=arch_read_tls();
    p->tid=s0(gettid);
    p->mask=guest_mask();
    p->seccomp=(unsigned long)gc(prctl,PR_GET_SECCOMP,0,0,0);
}

/* TLS and the two tid slots are the arguments the architectures order differently. */
CASE(m1_05_clone_first_trap_has_shim_stack) {
    int r=setup(); if(r) return r;
    stack_t mine, mine_guest;
    if(s2(sigaltstack,0,&mine)) return 1;
    void *mem=guest_stack_map(); if(!mem) return 90;
    mine_guest=(stack_t){.ss_sp=mem,.ss_flags=0,.ss_size=GUEST_STACK_SIZE};
    if(gc(sigaltstack,&mine_guest,0,0,0)) return 2;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS)|BIT(SIGUSR2))) return 3;
    struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
    struct sock_fprog prog={1,&allow};
    if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) return 4;

    static struct probe p;
    struct thread t;
    void *tls=anon(PAGE); if(bad((long)tls)) return 90;
    long tid=thread_start(&t,thread_probe,&p,(unsigned long)tls);
    if(tid<=0) return 5;
    if(thread_join(&t)) return 6;
    if(p.trap!=MAGIC+3) return 7;
    if(p.tid!=tid || t.ptid!=tid) return 8;
    if(p.tls!=(unsigned long)tls) return 9;
    if(p.real.ss_size!=SHIM_ALTSTACK_SIZE || p.real.ss_sp==mine.ss_sp) return 10;
    if(!inside(p.sp,p.real.ss_sp,p.real.ss_size)) return 11;
    if(!inside(p.local,t.stack,THREAD_STACK_SIZE)) return 12;
    if(p.view.ss_flags!=SS_DISABLE_) return 13;  /* CLONE_VM clears the altstack */
    if(p.mask!=(BIT(SIGSYS)|BIT(SIGUSR2))) return 14;
    if(p.seccomp!=2) return 15;
    return shim_stats.blocks==2?0:16;
}

CASE(m1_05_clone_block_reuse) {
    int r=setup(); if(r) return r;
    for(int i=0;i<16;i++) {
        static struct probe p;
        struct thread t;
        p.trap=0;
        long tid=thread_start(&t,thread_probe,&p,(unsigned long)&p);
        if(tid<=0) return 1;
        if(thread_join(&t)) return 2;
        if(p.trap!=MAGIC+3) return 3;
    }
    if(shim_stats.blocks!=2) return 4;
    /* A failed clone must give its block back too. */
    for(int i=0;i<4;i++) {
        char *stack=anon(PAGE); if(bad((long)stack)) return 90;
        if(guest.clone(CLONE_VM|CLONE_THREAD,(long)stack+PAGE,0,0,0,thread_probe,0)!=-EINVAL) return 5;
    }
    return shim_stats.blocks==2?0:6;
}

struct stress { volatile int go, stop; volatile int failed; volatile unsigned long loops; };
static void stress_body(void *arg) {
    struct stress *s=arg;
    while(!__atomic_load_n(&s->go,__ATOMIC_ACQUIRE)) pause_ns(100000);
    for(long i=0;!__atomic_load_n(&s->stop,__ATOMIC_ACQUIRE);i++) {
        if(gc(chroot,i,0,0,0)!=MAGIC+i) s->failed=1;
        if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS))) s->failed=2;
        if(!(guest_mask()&BIT(SIGSYS))) s->failed=3;
        if(guest_change_mask(SIG_UNBLOCK,BIT(SIGSYS))) s->failed=4;
        if(guest_mask()&BIT(SIGSYS)) s->failed=5;
        __atomic_add_fetch(&s->loops,1,__ATOMIC_RELAXED);
    }
}
static volatile int stress_signals;
static void on_stress(int sig, siginfo_t *si, void *ctx) {
    __atomic_add_fetch(&stress_signals,1,__ATOMIC_RELAXED);
    if(gc(chroot,5,0,0,0)!=MAGIC+5) h_bad=1;
}

CASE(m1_05_clone_concurrent) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGUSR1,on_stress,SA_SIGINFO,0,0)) return 1;
    enum { N=4 };
    static struct thread t[N];
    static struct stress s;
    for(int i=0;i<N;i++) if(thread_start(&t[i],stress_body,&s,(unsigned long)&s)<=0) return 2;
    __atomic_store_n(&s.go,1,__ATOMIC_RELEASE);
    long pid=s0(getpid);
    for(int round=0;round<400;round++) {
        for(int i=0;i<N;i++) if(gc(tgkill,pid,t[i].ptid,SIGUSR1,0)) return 3;
        if(!trap_ok(round)) return 4;
        pause_ns(100000);
    }
    __atomic_store_n(&s.stop,1,__ATOMIC_RELEASE);
    for(int i=0;i<N;i++) if(thread_join(&t[i])) return 5;
    if(s.failed) return 10+s.failed;
    if(h_bad) return 6;
    return stress_signals>0 && s.loops>0?0:7;
}

/* A sleeping thread's temporary mask holds nothing against another thread. */
static void late_trap(void *arg) {
    pause_ns(20000000);
    *(volatile long *)arg=gc(chroot,9,0,0,0);
}
CASE(m1_05_wait_other_thread_traps) {
    int r=setup(); if(r) return r;
    static volatile long got;
    struct thread t;
    if(thread_start(&t,late_trap,(void *)&got,(unsigned long)&t)<=0) return 1;
    unsigned long mask=~0UL;
    struct timespec limit={0,100000000};
    if(gc6(ppoll,0,0,&limit,&mask,8,0)) return 2;
    if(thread_join(&t)) return 3;
    return got==MAGIC+9?0:4;
}

CASE(m1_05_fork_child) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO,0,0)) return 1;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS)|BIT(SIGUSR2))) return 2;
    long pid=gc6(clone,SIGCHLD,0,0,0,0,0);
    if(pid<0) return 3;
    if(!pid) {
        if(!trap_ok(1)) die(10);
        if(guest_mask()!=(BIT(SIGSYS)|BIT(SIGUSR2))) die(11);
        if(raise_guest(SIGUSR1) || h_calls!=1 || h_bad) die(12);
        static struct probe p;
        struct thread t;
        if(thread_start(&t,thread_probe,&p,(unsigned long)&p)<=0) die(13);
        if(thread_join(&t) || p.trap!=MAGIC+3) die(14);
        die(0);
    }
    int status=0;
    if(waitfor(pid,&status,0)!=pid || status) return 20+(status>>8);
    if(ARCH_FORK_NR>=0) {
        pid=guest.call(ARCH_FORK_NR,0,0,0,0,0,0);
        if(pid<0) return 4;
        if(!pid) die(trap_ok(2)?0:15);
        if(waitfor(pid,&status,0)!=pid || status) return 5;
    }
    return 0;
}

static void child_on_new_stack(void *arg) { die(trap_ok(4)?7:8); }
CASE(m1_05_fork_with_stack) {
    int r=setup(); if(r) return r;
    char *stack=anon(THREAD_STACK_SIZE); if(bad((long)stack)) return 90;
    long pid=guest.clone(SIGCHLD,(long)stack+THREAD_STACK_SIZE,0,0,0,child_on_new_stack,0);
    if(pid<=0) return 1;
    int status=0;
    return waitfor(pid,&status,0)==pid && status==7<<8?0:2;
}

static char *exec_args[3];
static char *exec_env[512];
static char exec_path[4096];
static int exec_plan(struct vfork_plan *plan, const char *stage, const struct boot_info *boot) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",exec_path,sizeof(exec_path)-1);
    if(n<0) return 1;
    exec_path[n]=0;
    if(shim_build_exec_env(exec_env,512,boot->envp)<0) return 2;
    exec_args[0]="/init"; exec_args[1]=(char *)stage; exec_args[2]=0;
    plan->path=exec_path; plan->argv=exec_args; plan->envp=exec_env;
    return 0;
}

CASE(stage_m1_05_vfork) {
    if(shim_boot(&shim_default_config,boot->envp)) return 1;
    if(stubs_load()) return 2;
    if(shim_set_fast(__NR_chroot,record)) return 3;
    if(!trap_ok(7)) return 4;
    if(guest_change_mask(SIG_BLOCK,BIT(SIGSYS))) return 5;
    return trap_ok(8)?0:6;
}

/* Runs on a painted thread stack, so anything written below sp shows. */
struct vfork_run { struct vfork_plan *plan; long pid; long dirty; int status; char *stack; };
static void vfork_on_painted_stack(void *arg) {
    struct vfork_run *run=arg;
    run->pid=guest.vfork(run->plan);
    volatile char marker;
    /* The stub's own frame ends within this margin. */
    unsigned long *limit=(unsigned long *)(((unsigned long)&marker-1024)&~7UL);
    for(unsigned long *p=(unsigned long *)run->stack;p<limit;p++)
        if(*p!=0xa5a5a5a5a5a5a5a5UL) run->dirty++;
    if(run->pid>0) waitfor(run->pid,&run->status,0);
}
static long vfork_painted(struct vfork_run *run, struct thread *t) {
    /* thread_start maps the stack; paint through a fresh mapping we hand it. */
    long flags=THREAD_FLAGS|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID;
    run->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)run->stack)) return -ENOMEM;
    for(unsigned long i=0;i<THREAD_STACK_SIZE/8;i++) ((unsigned long *)run->stack)[i]=0xa5a5a5a5a5a5a5a5UL;
    t->stack=run->stack; t->ctid=-1;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,0,ARCH_CLONE_ARGS(0,&t->ctid),
                       vfork_on_painted_stack,run);
}

CASE(m1_05_vfork_exec_keeps_parent_stack) {
    int r=setup(); if(r) return r;
    static struct vfork_plan plan;
    static struct vfork_run run;
    plan.flags=CLONE_VM|CLONE_VFORK|SIGCHLD;
    plan.nr=__NR_chroot; plan.a0=6;
    if(exec_plan(&plan,"stage_m1_05_vfork",boot)) return 1;
    run.plan=&plan;
    struct thread t;
    if(vfork_painted(&run,&t)<=0) return 2;
    if(thread_join(&t)) return 3;
    if(run.pid<=0) return 4;
    if(plan.result!=MAGIC+6) return 5;           /* the child's trap was answered */
    if(run.dirty) return 6;
    if(run.status) return 7;
    /* Neither the parent's stack nor any stack it still needs ran the handler. */
    stack_t mine;
    if(s2(sigaltstack,0,&mine)) return 8;
    if(inside(seen_sp,mine.ss_sp,mine.ss_size)) return 9;
    if(inside(seen_sp,run.stack,THREAD_STACK_SIZE)) return 10;
    return 0;
}

/* Shared memory, separate signal state: the parent must not see the child's. */
CASE(m1_05_vfork_child_state_isolated) {
    int r=setup(); if(r) return r;
    static struct vfork_plan plan;
    static struct __kernel_sigaction ignore, view;
    static unsigned long bits;
    bits=BIT(SIGUSR2)|BIT(SIGSYS);
    ignore.sa_handler=SIG_IGN;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO,0,0)) return 1;
    plan.flags=CLONE_VM|CLONE_VFORK|SIGCHLD;
    plan.nr=__NR_rt_sigprocmask; plan.a0=SIG_BLOCK; plan.a1=(long)&bits; plan.a2=0; plan.a3=8;
    long pid=guest.vfork(&plan);
    int status=0;
    if(pid<=0 || waitfor(pid,&status,0)!=pid || status!=111<<8) return 2;
    if(plan.result) return 3;
    if(guest_mask() || real_mask()) return 4;
    plan.nr=__NR_rt_sigaction; plan.a0=SIGUSR1; plan.a1=(long)&ignore; plan.a2=0; plan.a3=8;
    pid=guest.vfork(&plan);
    if(pid<=0 || waitfor(pid,&status,0)!=pid || status!=111<<8) return 5;
    if(plan.result) return 6;
    if(gc(rt_sigaction,SIGUSR1,0,&view,8)) return 7;
    if((void *)view.sa_handler!=(void *)on_signal) return 8;
    if(raise_guest(SIGUSR1) || h_calls!=1) return 9;
    return shim_stats.blocks==2?0:10;
}

CASE(stage_m1_05_exec_ignored) {
    if(shim_boot(&shim_default_config,boot->envp)) return 1;
    if(stubs_load()) return 2;
    struct __kernel_sigaction view;
    if(gc(rt_sigaction,SIGUSR2,0,&view,8) || view.sa_handler!=SIG_IGN) return 3;
    if(gc(rt_sigaction,SIGUSR1,0,&view,8) || view.sa_handler!=SIG_DFL) return 4;
    return 0;
}

CASE(m1_05_exec_keeps_ignored) {
    int r=setup(); if(r) return r;
    static struct vfork_plan plan;
    if(guest_action(SIGUSR2,SIG_IGN,0,0,0)) return 1;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO,0,0)) return 2;
    plan.flags=CLONE_VM|CLONE_VFORK|SIGCHLD;
    plan.nr=__NR_getpid;
    if(exec_plan(&plan,"stage_m1_05_exec_ignored",boot)) return 3;
    long pid=guest.vfork(&plan);
    int status=-1;
    return pid>0 && waitfor(pid,&status,0)==pid && status==0?0:4;
}

static void on_nested(int sig, siginfo_t *si, void *ctx) {
    int d=h_depth+1;
    h_depth=d;
    if(d>h_max) h_max=d;
    h_calls=h_calls+1;
    if(!h_raises) {
        h_raises=1;
        raise_guest(sig);
        h_after=h_max;
    }
    if(!trap_ok(d)) h_bad=1;
    h_depth=d-1;
}

CASE(m1_05_nodefer_nests) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGUSR1,on_nested,SA_SIGINFO|SA_NODEFER,0,0)) return 1;
    if(raise_guest(SIGUSR1)) return 2;
    if(h_calls!=2 || h_after!=2 || h_bad) return 3;
    h_calls=h_max=h_raises=h_after=0;
    if(guest_action(SIGUSR1,on_nested,SA_SIGINFO,0,0)) return 4;
    if(raise_guest(SIGUSR1)) return 5;
    if(h_calls!=2 || h_after!=1 || h_max!=1 || h_bad) return 6;
    return guest_mask()==0?0:7;
}

CASE(m1_05_resethand) {
    int r=setup(); if(r) return r;
    struct __kernel_sigaction view, real;
    if(guest_action(SIGUSR1,on_signal,SA_SIGINFO|SA_RESETHAND,0,0)) return 1;
    if(raise_guest(SIGUSR1) || h_calls!=1) return 2;
    if(gc(rt_sigaction,SIGUSR1,0,&view,8) || view.sa_handler!=SIG_DFL) return 3;
    if(s4(rt_sigaction,SIGUSR1,0,&real,8) || real.sa_handler!=SIG_DFL) return 4;
    return 0;
}

CASE(m1_05_default_and_ignore_stay_real) {
    int r=setup(); if(r) return r;
    long pid=forkproc();
    if(pid<0) return 1;
    if(!pid) {
        if(guest_action(SIGTERM,SIG_IGN,0,0,0)) die(2);
        if(raise_guest(SIGTERM)) die(3);
        if(guest_action(SIGTERM,SIG_DFL,0,0,0)) die(4);
        raise_guest(SIGTERM);
        die(5);
    }
    int status=0;
    return waitfor(pid,&status,0)==pid && (status&127)==SIGTERM?0:2;
}

/* Interrupt a blocking read that the guest issued itself. */
static void signal_then_write(void *arg) {
    long *a=arg;
    pause_ns(30000000);
    s3(tgkill,a[0],a[1],SIGUSR1);
    pause_ns(30000000);
    s3(write,a[2],"x",1);
}
CASE(m1_05_restart_flag_kept) {
    int r=setup(); if(r) return r;
    for(int restart=0;restart<2;restart++) {
        int p[2];
        if(s2(pipe2,p,O_CLOEXEC)) return 90;
        h_calls=0;
        if(guest_action(SIGUSR1,on_signal,SA_SIGINFO|(restart?SA_RESTART:0),0,0)) return 1;
        static long a[3];
        a[0]=s0(getpid); a[1]=s0(gettid); a[2]=p[1];
        struct thread t;
        if(thread_start(&t,signal_then_write,a,(unsigned long)a)<=0) return 2;
        char c=0;
        long got=gc(read,p[0],&c,1,0);
        if(thread_join(&t)) return 3;
        if(h_calls!=1) return 4;
        if(restart?got!=1||c!='x':got!=-EINTR) return 5;
        s1(close,p[0]); s1(close,p[1]);
    }
    return 0;
}

static void on_segv(int sig, siginfo_t *si, void *ctx) {
    volatile char marker;
    struct ucontext *uc=ctx;
    h_calls=h_calls+1;
    h_sp=(unsigned long)&marker;
    h_addr=(unsigned long)si->si_addr;
    UC_PC(uc)+=4;                     /* both stubs fault on a 4-byte load */
}
static unsigned long unmapped_page(void) {
    char *p=anon(PAGE);
    if(bad((long)p)) die(90);
    s2(munmap,p,PAGE);
    return (unsigned long)p;
}

/* Stack overflow's shape: the faulting sp is unusable, only the altstack works. */
CASE(m1_05_segv_on_guest_altstack) {
    int r=setup(); if(r) return r;
    void *mem=guest_stack_map(); if(!mem) return 90;
    stack_t st={.ss_sp=mem,.ss_flags=0,.ss_size=GUEST_STACK_SIZE};
    if(gc(sigaltstack,&st,0,0,0)) return 1;
    if(guest_action(SIGSEGV,on_segv,SA_SIGINFO|SA_ONSTACK,0,0)) return 2;
    unsigned long bad_sp=unmapped_page();
    guest.fault(bad_sp);
    if(h_calls!=1 || h_addr!=bad_sp) return 3;
    if(!inside(h_sp,mem,GUEST_STACK_SIZE)) return 4;
    return guest_mask()==0?0:5;
}

/* No altstack to go to: dying is the kernel's behaviour, not a shim bug. */
CASE(m1_05_segv_without_altstack_dies) {
    int r=setup(); if(r) return r;
    if(guest_action(SIGSEGV,on_segv,SA_SIGINFO,0,0)) return 1;
    unsigned long bad_sp=unmapped_page();
    long pid=forkproc();
    if(pid<0) return 2;
    if(!pid) { guest.fault(bad_sp); die(3); }
    int status=0;
    return waitfor(pid,&status,0)==pid && (status&127)==SIGSEGV?0:3;
}

CASE(m1_05_clone3_falls_back) {
    int r=setup(); if(r) return r;
    return gc(clone3,0,0,0,0)==-ENOSYS?0:1;
}

/* The filter's argument conditions, on the numbers that are hot in real guests. */
CASE(m1_05_conditional_traps) {
    int r=setup(); if(r) return r;
    unsigned long traps=shim_stats.traps;
    char name[16];
    if(gc(prctl,PR_GET_NAME,name,0,0)) return 1;
    if(shim_stats.traps!=traps) return 2;
    /* Only the low word of the option counts; a set high word must still trap. */
    long option=PR_GET_SECCOMP|(1L<<40);
    if(guest.call(__NR_prctl,option,0,0,0,0,0)!=0 || shim_stats.traps!=traps+1) return 3;
    return 0;
}
