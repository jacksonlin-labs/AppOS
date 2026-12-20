#include "shim/internal.h"

struct shim_stats shim_stats;

/* direct: the call came through a rewritten libc stub (direct.c), with a frame built to
 * look like this one; it counts apart from the traps. */
void shim_sigsys_enter(siginfo_t *si, struct ucontext *uc, int direct) {
    struct shim_thread *self=shim_current();
    /* Only seccomp fills si_syscall and leaves a syscall result to write.
     * A kill(SIGSYS) interrupted arbitrary code whose x0 must survive. */
    if(si->si_code!=SYS_SECCOMP) {
        if(shim_service_sigio(si)) return;
        __atomic_add_fetch(&shim_stats.spurious,1,__ATOMIC_RELAXED);
        shim_signal_spurious(self,uc,si);
        return;
    }
    __atomic_add_fetch(direct?&shim_stats.direct:&shim_stats.traps,1,__ATOMIC_RELAXED);
    struct shim_call call={.nr=si->si_syscall,.reg_nr=(long)UC_NR(uc),.data=(unsigned)si->si_errno,
        .arch=si->si_arch,.call_addr=(unsigned long)si->si_call_addr,.uc=uc};
    for(unsigned i=0;i<6;i++) call.args[i]=(long)UC_ARG(uc,i);
#ifdef APPOS_DEBUG
    /* M6-15: what a fault report names as this thread's last call. */
    struct boot_trap *trap=&boot_traps[((unsigned long)self/SHIM_BLOCK_ALIGN)%BOOT_TRAP_SLOTS];
    trap->owner=self; trap->nr=call.nr; trap->call_addr=call.call_addr;
#endif
    self->depth++;
#if APPOS_SYSCALL_STATS
    uint64_t t0=0;
    long outer=self->stat_nr;
    if(shim_syscall_stats) { t0=shim_ticks(); self->stat_nr=call.nr; }
#endif
    long r=shim_dispatch(&call);
    shim_trace_result(&call,r);
#if APPOS_SYSCALL_STATS
    if(shim_syscall_stats) { shim_stats_add((unsigned)call.nr,direct?2:0,shim_ticks()-t0); self->stat_nr=outer; }
#endif
    self->depth--;
    if(r==SHIM_RESTART) ARCH_REWIND(uc,&call);
    else UC_RET(uc)=(unsigned long)r;
    if(!self->depth) shim_signal_leave(self,uc);
}

static void shim_sigsys(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    shim_sigsys_enter(si,ctx,0);
}

/* SA_NODEFER is what makes a nested trap recurse instead of being fatal. The
 * mask keeps every other signal out of dispatch; they land right after it. */
static long handler_setup(void) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)(void *)shim_sigsys;
    a.sa_flags=SA_SIGINFO|SA_NODEFER|SA_ONSTACK|SA_RESTORER;
    a.sa_restorer=(__sigrestore_t)signal_restorer;
    SIGSET_WORD(a.sa_mask)=~(SHIM_SIGSYS_BIT|BOOT_FAULT_BITS);   /* debug: faults report */
    return s4(rt_sigaction,SIGSYS,&a,0,8);
}

long shim_arm(void) {
    long r=shim_thread_arm();
    if(!r) r=shim_signal_arm();
    if(!r) r=handler_setup();
    if(r) return r;
    /* The mask survives exec, and a TRAP with SIGSYS blocked is fatal. */
    unsigned long sigsys=SHIM_SIGSYS_BIT;
    return s4(rt_sigprocmask,SIG_UNBLOCK,&sigsys,0,8);
}
