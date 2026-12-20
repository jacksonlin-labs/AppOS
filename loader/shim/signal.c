/* The guest's signal view, kept apart from the real signal state.
 *
 * Real state belongs to the shim: every thread's altstack is its shim block,
 * SIGSYS always reaches shim_sigsys and is never really blocked. What the guest
 * sets is virtual, and a guest handler is reached in two steps. The kernel
 * delivers to shim_guest_signal on the altstack; that copies the kernel's frame
 * to where the guest expects it, then edits the frame it will rt_sigreturn from
 * so the same return lands in the guest handler with the guest's mask, one atomic
 * step. Guest handlers therefore never run on shim stacks, and every mask and
 * stack value the guest can hand back passes through here on its rt_sigreturn.
 *
 * rt_sigreturn traps from wherever the restorer is (guest code, the vdso, or the
 * anonymous trampoline here), all outside exempt text. It does not return: the
 * trapped frame is abandoned and a real rt_sigreturn runs on the guest's frame.
 */
#include "shim/internal.h"

static unsigned long restorer_page;   /* for guests without SA_RESTORER */
static int table_loaded;

volatile int boot_stage;
struct boot_trap boot_traps[BOOT_TRAP_SLOTS];

/* M6-15, debug builds: a process that dies of a fault says where first. A fault signal
 * the guest leaves at SIG_DFL gets a real handler that writes one line to fd 2 and then
 * dies of the same signal, so the exit status is what the kernel's would be. Shim
 * handlers leave these signals open, so a fault in shim code is reported too, and one in
 * loader text never reaches a guest handler (it would only fault again). */
#define FAULT_BITS BOOT_FAULT_BITS
static int fault_sig(int sig) { return sig>=1 && sig<=SHIM_SIGNALS && (FAULT_BITS>>(sig-1)&1); }

#ifdef APPOS_DEBUG
struct fault_text { char b[1536]; size_t n; };
static void ft_str(struct fault_text *t, const char *s) { while(*s && t->n<sizeof(t->b)-2) t->b[t->n++]=*s++; }
static void ft_num(struct fault_text *t, unsigned long v, unsigned base) {
    char d[24]; unsigned n=0;
    if(base==16) ft_str(t,"0x");
    do { d[n++]="0123456789abcdef"[v%base]; v/=base; } while(v);
    while(n && t->n<sizeof(t->b)-2) t->b[t->n++]=d[--n];
}
static void ft_dec(struct fault_text *t, long v) {
    if(v<0) { ft_str(t,"-"); ft_num(t,0UL-(unsigned long)v,10); }
    else ft_num(t,(unsigned long)v,10);
}
static unsigned long ft_hex(const char **p) {
    unsigned long v=0;
    for(;;(*p)++) {
        char c=**p;
        if(c>='0' && c<='9') v=v*16+(unsigned long)(c-'0');
        else if(c>='a' && c<='f') v=v*16+(unsigned long)(c-'a'+10);
        else return v;
    }
}
static char fault_maps[256*1024];
/* The mapping that holds addr: its range, offset and name, as /proc/self/maps has it. */
static void ft_map(struct fault_text *t, const char *what, unsigned long addr, long size) {
    for(const char *line=fault_maps;line<fault_maps+size && *line;) {
        const char *p=line;
        unsigned long lo=ft_hex(&p);
        if(*p=='-') p++;
        unsigned long hi=ft_hex(&p);
        const char *end=line;
        while(end<fault_maps+size && *end && *end!='\n') end++;
        if(addr>=lo && addr<hi) {
            ft_str(t," "); ft_str(t,what); ft_str(t,"=[");
            for(const char *c=line;c<end && t->n<sizeof(t->b)-2;c++)
                if(*c!=' ') t->b[t->n++]=*c;
                else if(c[1]!=' ') t->b[t->n++]='_';
            ft_str(t,"]+"); ft_num(t,addr-lo,16);
            return;
        }
        line=*end?end+1:end;
    }
    ft_str(t," "); ft_str(t,what); ft_str(t,"=unmapped");
}

static const char *stage_name(int stage) {
    static const char *const names[]={"loader","take","resume","load","enter","guest"};
    return stage>=0 && stage<(int)(sizeof(names)/sizeof(names[0]))?names[stage]:"?";
}

static void fault_report(int sig, const siginfo_t *si, const struct ucontext *uc, const char *via) {
    struct fault_text t={.n=0};
    unsigned long pc=UC_PC(uc), lr=UC_LR(uc), sp=UC_SP(uc), addr=(unsigned long)si->si_addr;
    ft_str(&t,"appos-fault sig="); ft_dec(&t,sig);
    ft_str(&t," code="); ft_dec(&t,si->si_code);
    ft_str(&t," addr="); ft_num(&t,addr,16);
    ft_str(&t," pc="); ft_num(&t,pc,16);
    ft_str(&t," lr="); ft_num(&t,lr,16);
    ft_str(&t," sp="); ft_num(&t,sp,16);
    ft_str(&t," in="); ft_str(&t,pc>=(unsigned long)__text_start && pc<(unsigned long)__text_end?"loader":"other");
    ft_str(&t," via="); ft_str(&t,via);
    ft_str(&t," stage="); ft_str(&t,stage_name(boot_stage));
    ft_str(&t," tid="); ft_dec(&t,s0(gettid));
    if(si->si_code<=0) { ft_str(&t," sender="); ft_dec(&t,si->si_pid); }
    struct shim_thread *self=shim_thread_self();
    if(!self) ft_str(&t," thread=none");
    else {
        ft_str(&t," depth="); ft_dec(&t,(long)self->depth);
        const struct boot_trap *trap=&boot_traps[((unsigned long)self/SHIM_BLOCK_ALIGN)%BOOT_TRAP_SLOTS];
        if(trap->owner==self) {
            ft_str(&t," nr="); ft_dec(&t,trap->nr);
            ft_str(&t," call="); ft_num(&t,trap->call_addr,16);
        } else ft_str(&t," nr=none");
    }
    long n=readfile("/proc/self/maps",fault_maps,sizeof(fault_maps)-1);
    if(n>0) {
        fault_maps[n]=0;
        ft_map(&t,"pc",pc,n);
        ft_map(&t,"lr",lr,n);
        ft_map(&t,"addr",addr,n);
    }
    ft_str(&t,"\n");
    writeall(2,t.b,t.n);
}

/* The kernel's own end, so the parent's status is the same with or without the report. */
static __attribute__((noreturn)) void fault_die(int sig) {
    const struct __kernel_sigaction dfl={0};
    s4(rt_sigaction,sig,&dfl,0,8);
    unsigned long bit=SHIM_SIG_BIT(sig);
    s4(rt_sigprocmask,SIG_UNBLOCK,&bit,0,8);
    s3(tgkill,s0(getpid),s0(gettid),sig);
    die(128+sig);
}

static void shim_fault(int sig, siginfo_t *si, void *ctx) {
    fault_report(sig,si,ctx,"dfl");
    fault_die(sig);
}

static long fault_action(int sig) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)(void *)shim_fault;
    a.sa_flags=SA_SIGINFO|SA_ONSTACK|SA_RESTORER;
    a.sa_restorer=(__sigrestore_t)signal_restorer;
    SIGSET_WORD(a.sa_mask)=~0UL;
    return s4(rt_sigaction,sig,&a,0,8);
}

/* A fault the kernel raised in loader text, while a guest handler holds the signal. */
static int shim_faulted(int sig, const siginfo_t *si, const struct ucontext *uc) {
    unsigned long pc=UC_PC(uc);
    return fault_sig(sig) && si->si_code>0 && pc>=(unsigned long)__text_start && pc<(unsigned long)__text_end;
}

/* The new image, before anything can fault: the exec left every signal blocked. */
void boot_fault_arm(void) {
    for(int sig=1;sig<=SHIM_SIGNALS;sig++) {
        if(!fault_sig(sig)) continue;
        struct __kernel_sigaction real;
        if(s4(rt_sigaction,sig,0,&real,8) || real.sa_handler==SIG_IGN) continue;
        fault_action(sig);
    }
    unsigned long open=FAULT_BITS;
    s4(rt_sigprocmask,SIG_UNBLOCK,&open,0,8);
}
#else
void boot_fault_arm(void) {}
#endif

static long guest_copy(void *local, void *guest, size_t n, int to_guest) {
    struct iov mine={local,n}, theirs={guest,n};
    long pid=s0(getpid);
    long r=to_guest?s6(process_vm_writev,pid,&mine,1,&theirs,1,0)
                   :s6(process_vm_readv,pid,&mine,1,&theirs,1,0);
    if(r==(long)n) return 0;
    /* A sandbox without these calls loses EFAULT, not correctness. */
    if(r==-ENOSYS || r==-EPERM) {
        if(to_guest) memcpy(guest,local,n); else memcpy(local,guest,n);
        return 0;
    }
    return -EFAULT;
}
long shim_guest_read(void *local, long guest, size_t n) { return guest_copy(local,(void *)guest,n,0); }
long shim_guest_write(long guest, const void *local, size_t n) {
    return guest_copy((void *)local,(void *)guest,n,1);
}

void shim_table_lock(struct shim_sigtable *t) {
    while(__atomic_exchange_n(&t->lock,1,__ATOMIC_ACQUIRE)) s0(sched_yield);
}
void shim_table_unlock(struct shim_sigtable *t) { __atomic_store_n(&t->lock,0,__ATOMIC_RELEASE); }

static int on_guest_stack(const struct shim_thread *self, unsigned long sp) {
    const stack_t *s=&self->guest_stack;
    if(s->ss_flags&SS_DISABLE_) return 0;
    return sp>(unsigned long)s->ss_sp && sp-(unsigned long)s->ss_sp<=s->ss_size;
}
static int action_is_handler(const struct __kernel_sigaction *a) {
    return a->sa_handler!=SIG_DFL && a->sa_handler!=SIG_IGN;
}

static void shim_guest_signal(int sig, siginfo_t *si, void *ctx);

/* SIGSYS never changes. The rest keep kernel-side semantics (restart, the
 * SIGCHLD flags, default and ignore) and differ only in who runs the handler. */
static long real_action(int sig, const struct __kernel_sigaction *guest) {
    if(sig==SIGSYS) return 0;
#ifdef APPOS_DEBUG
    if(fault_sig(sig) && guest->sa_handler==SIG_DFL) return fault_action(sig);
#endif
    struct __kernel_sigaction real={0};
    real.sa_flags=guest->sa_flags&(SA_RESTART|SA_NOCLDSTOP|SA_NOCLDWAIT);
    real.sa_handler=guest->sa_handler;
    if(action_is_handler(guest)) {
        real.sa_handler=(__sighandler_t)(void *)shim_guest_signal;
        real.sa_flags|=SA_SIGINFO|SA_ONSTACK|SA_RESTORER;
        real.sa_restorer=(__sigrestore_t)signal_restorer;
        SIGSET_WORD(real.sa_mask)=~FAULT_BITS;
    }
    return s4(rt_sigaction,sig,&real,0,8);
}

/* Apply a guest mask to the frame this handler will return through. Unblocking
 * a held kill(SIGSYS) re-raises it so it lands in guest context on that return. */
static void set_guest_mask(struct shim_thread *self, struct ucontext *uc, unsigned long mask) {
    mask&=~(SHIM_SIG_BIT(SIGKILL)|SHIM_SIG_BIT(SIGSTOP));
    self->guest_sigsys=mask&SHIM_SIGSYS_BIT;
    SIGSET_WORD(uc->uc_sigmask)=mask&~SHIM_SIGSYS_BIT;
    if(self->pending_sigsys && !self->guest_sigsys) {
        self->pending_sigsys=0;
        unsigned long sigsys=SHIM_SIGSYS_BIT;
        s4(rt_sigprocmask,SIG_BLOCK,&sigsys,0,8);
        s3(tgkill,s0(getpid),s0(gettid),SIGSYS);
    }
}

/* Same placement rules as the kernel's sigsp and frame setup. A bad guest stack
 * faults here with SIGSEGV blocked, which is fatal, as it is in the kernel. */
static void deliver(struct shim_thread *self, struct ucontext *uc, int sig, const siginfo_t *si) {
    struct shim_sigtable *table=self->table;
    shim_table_lock(table);
    struct __kernel_sigaction act=table->act[sig-1];
    if(action_is_handler(&act) && (act.sa_flags&SA_RESETHAND)) {
        table->act[sig-1]=(struct __kernel_sigaction){0};
        real_action(sig,&table->act[sig-1]);
    }
    shim_table_unlock(table);
    /* Default or ignore: the guest changed the action as this arrived. */
    if(!action_is_handler(&act)) return;
    unsigned long sp=UC_SP(uc), target=sp-ARCH_REDZONE;
    int on_stack=on_guest_stack(self,sp);
    if((act.sa_flags&SA_ONSTACK) && !(self->guest_stack.ss_flags&SS_DISABLE_) && !on_stack)
        target=(unsigned long)self->guest_stack.ss_sp+self->guest_stack.ss_size;
    struct ucontext *frame=arch_copy_frame(target,uc);
    *arch_frame_info(frame)=*si;
    shim_id_siginfo(self,arch_frame_info(frame));
    frame->uc_link=0;
    frame->uc_stack=self->guest_stack;
    if(on_stack) frame->uc_stack.ss_flags|=SS_ONSTACK_;
    unsigned long view=SIGSET_WORD(uc->uc_sigmask)|self->guest_sigsys;
    SIGSET_WORD(frame->uc_sigmask)=view;
    unsigned long next=view|SIGSET_WORD(act.sa_mask);
    if(!(act.sa_flags&SA_NODEFER)) next|=SHIM_SIG_BIT(sig);
    unsigned long restorer=act.sa_flags&SA_RESTORER?(unsigned long)act.sa_restorer:restorer_page;
    arch_enter_handler(uc,frame,sig,(unsigned long)act.sa_handler,restorer);
    set_guest_mask(self,uc,next);
    __atomic_add_fetch(&shim_stats.guest_signals,1,__ATOMIC_RELAXED);
}

static void defer(struct shim_thread *self, int sig, const siginfo_t *si) {
    if(self->deferred_sig) { if(sig==SIGSYS) self->pending_sigsys=1; return; }
    self->deferred_info=*si;
    self->deferred_sig=sig;
}

static void shim_guest_signal(int sig, siginfo_t *si, void *ctx) {
#ifdef APPOS_DEBUG
    if(shim_faulted(sig,si,ctx)) { fault_report(sig,si,ctx,"shim"); fault_die(sig); }
#endif
    struct shim_thread *self=shim_current();
    /* Dispatch was waiting with the guest's temporary mask. A frame built now
     * would capture shim registers; the wait returns -EINTR and leave delivers. */
    if(self->depth) defer(self,sig,si);
    else {
        deliver(self,ctx,sig,si);
        /* A kill(SIGSYS) that landed while deliver asked the service who sent this. */
        if(self->deferred_sig) shim_signal_leave(self,ctx);
    }
}

static void deliver_sigsys(struct shim_thread *self, struct ucontext *uc, const siginfo_t *si) {
    shim_table_lock(self->table);
    int handled=action_is_handler(&self->table->act[SIGSYS-1]);
    shim_table_unlock(self->table);
    if(!handled) return;              /* the shim must survive a stray kill */
    if(self->guest_sigsys) self->pending_sigsys=1;
    else deliver(self,uc,SIGSYS,si);
}

/* After the syscall result is in uc: the guest frame must capture it. The depth
 * sends a kill(SIGSYS) landing in here to defer, away from the table lock. */
void shim_signal_leave(struct shim_thread *self, struct ucontext *uc) {
    self->depth++;
    for(int sig;(sig=self->deferred_sig);) {
        self->deferred_sig=0;
        if(sig==SIGSYS) deliver_sigsys(self,uc,&self->deferred_info);
        else deliver(self,uc,sig,&self->deferred_info);
    }
    self->depth--;
}

int shim_signal_interrupts(struct shim_thread *self) {
    int sig=self->deferred_sig;
    if(!sig) return 0;
    if(sig!=SIGSYS) return 1;
    shim_table_lock(self->table);
    int handled=action_is_handler(&self->table->act[SIGSYS-1]);
    shim_table_unlock(self->table);
    if(handled && !self->guest_sigsys) return 1;
    /* Kept deferred, a second signal during the wait would be dropped. */
    if(handled) self->pending_sigsys=1;
    self->deferred_sig=0;
    return 0;
}

/* The kernel's handle_signal choice, made before leave builds the guest frame. */
long shim_signal_restart(struct shim_thread *self, long code) {
    struct __kernel_sigaction act={0};
    int sig=self->deferred_sig;
    if(sig) {
        shim_table_lock(self->table);
        act=self->table->act[sig-1];
        shim_table_unlock(self->table);
    }
    int handler=sig && action_is_handler(&act);
    int rerun=code==-APPOS_ERESTARTNOINTR || !handler ||
              (code==-APPOS_ERESTARTSYS && (act.sa_flags&SA_RESTART));
    if(!rerun) return -EINTR;
    __atomic_add_fetch(&shim_stats.service_restarts,1,__ATOMIC_RELAXED);
    return SHIM_RESTART;
}

void shim_signal_spurious(struct shim_thread *self, struct ucontext *uc, const siginfo_t *si) {
    defer(self,SIGSYS,si);
    if(!self->depth) shim_signal_leave(self,uc);
}

static long sys_rt_sigaction(struct shim_call *c) {
    int sig=(int)c->args[0];
    long act=c->args[1], oact=c->args[2];
    struct __kernel_sigaction next, old;
    if(c->args[3]!=8) return -EINVAL;
    if(act && shim_guest_read(&next,act,sizeof(next))) return -EFAULT;
    if(sig<1 || sig>SHIM_SIGNALS || (act && (sig==SIGKILL || sig==SIGSTOP))) return -EINVAL;
    if(act) {
        SIGSET_WORD(next.sa_mask)&=~(SHIM_SIG_BIT(SIGKILL)|SHIM_SIG_BIT(SIGSTOP));
        next.sa_flags&=~(unsigned long)SA_UNSUPPORTED;  /* probes must read it back clear */
    }
    struct shim_sigtable *table=shim_current()->table;
    shim_table_lock(table);
    old=table->act[sig-1];
    long r=0;
    if(act) {
        table->act[sig-1]=next;
        r=real_action(sig,&next);
    }
    shim_table_unlock(table);
    if(r) return r;
    return oact?shim_guest_write(oact,&old,sizeof(old)):0;
}

static long sys_rt_sigprocmask(struct shim_call *c) {
    long how=c->args[0], set=c->args[1], oset=c->args[2];
    struct shim_thread *self=shim_current();
    if(c->args[3]!=8) return -EINVAL;
    unsigned long view=SIGSET_WORD(c->uc->uc_sigmask)|self->guest_sigsys, next=view, bits=0;
    if(set) {
        if(shim_guest_read(&bits,set,8)) return -EFAULT;
        if(how==SIG_BLOCK) next=view|bits;
        else if(how==SIG_UNBLOCK) next=view&~bits;
        else if(how==SIG_SETMASK) next=bits;
        else return -EINVAL;
    }
    if(oset && shim_guest_write(oset,&view,8)) return -EFAULT;
    if(set) set_guest_mask(self,c->uc,next);
    return 0;
}

static long sys_sigaltstack(struct shim_call *c) {
    long uss=c->args[0], uoss=c->args[1];
    struct shim_thread *self=shim_current();
    unsigned long sp=UC_SP(c->uc);
    stack_t next;
    if(uss) {
        if(shim_guest_read(&next,uss,sizeof(next))) return -EFAULT;
        if(on_guest_stack(self,sp)) return -EPERM;
        int mode=next.ss_flags&~(int)0x80000000;       /* SS_AUTODISARM */
        if(mode!=0 && mode!=SS_ONSTACK_ && mode!=SS_DISABLE_) return -EINVAL;
        if(mode==SS_DISABLE_) next=(stack_t){.ss_sp=0,.ss_flags=SS_DISABLE_,.ss_size=0};
        else {
            if(next.ss_size<MINSIGSTKSZ) return -ENOMEM;
            next.ss_flags=0;
        }
    }
    if(uoss) {
        stack_t view=self->guest_stack;
        if(on_guest_stack(self,sp)) view.ss_flags|=SS_ONSTACK_;
        if(shim_guest_write(uoss,&view,sizeof(view))) return -EFAULT;
    }
    if(uss) self->guest_stack=next;
    return 0;
}

/* Never returns on success. The frame came from deliver or from a guest that
 * built its own; either way the kernel must not see its mask or stack as-is. */
static long sys_rt_sigreturn(struct shim_call *c) {
    struct shim_thread *self=shim_current();
    unsigned long sp=UC_SP(c->uc);
    struct ucontext *frame=arch_sigframe_uc(sp);
    /* The kernel applies a handler's edit of uc_stack unless running on it. */
    stack_t edited=frame->uc_stack;
    if(!on_guest_stack(self,sp)) {
        edited.ss_flags&=~SS_ONSTACK_;
        if(edited.ss_flags&SS_DISABLE_) edited=(stack_t){.ss_sp=0,.ss_flags=SS_DISABLE_,.ss_size=0};
        if((edited.ss_flags&SS_DISABLE_) || edited.ss_size>=MINSIGSTKSZ) self->guest_stack=edited;
    }
    frame->uc_stack=shim_real_stack(self);
    set_guest_mask(self,frame,SIGSET_WORD(frame->uc_sigmask));
    __atomic_add_fetch(&shim_stats.guest_sigreturns,1,__ATOMIC_RELAXED);
    self->depth--;
    arch_sigreturn(sp);
}

/* Waits run inside the handler, under the guest's temporary mask with SIGSYS
 * taken out. A trap on this thread cannot happen while it sleeps, but kill can,
 * and the real mask must stay the shim's. */
static long masked_wait(struct shim_call *c, unsigned mask_arg, long mask_value) {
    long a[6];
    for(unsigned i=0;i<6;i++) a[i]=c->args[i];
    a[mask_arg]=mask_value;
    return sc(c->nr,a[0],a[1],a[2],a[3],a[4],a[5]);
}
long shim_poll_masked(int fd, unsigned long mask) {
    struct { int fd; short events, revents; } p={fd,1,0};   /* POLLIN */
    return s5(ppoll,&p,1,0,&mask,8);
}
static long read_wait_mask(struct shim_call *c, long guest, unsigned long *out) {
    *out=SIGSET_WORD(c->uc->uc_sigmask);           /* no mask given: the signals open right now */
    if(guest && shim_guest_read(out,guest,8)) return -EFAULT;
    *out&=~SHIM_SIGSYS_BIT;
    return 0;
}
static long wait_mask_arg(struct shim_call *c, unsigned arg) {
    unsigned long mask;
    if(read_wait_mask(c,c->args[arg],&mask)) return -EFAULT;
    return masked_wait(c,arg,(long)&mask);
}
/* These trap with no mask too (M3-15): a mount table's EPOLLPRI is written by pollpri.c,
 * which waits through the mask given or, with none, the guest's own. */
static long sys_ppoll(struct shim_call *c) {
    unsigned long mask;
    if(read_wait_mask(c,c->args[3],&mask)) return -EFAULT;
    return shim_pri_ppoll(c,&mask);
}
static long sys_epoll_pwait(struct shim_call *c) {
    unsigned long mask;
    if(read_wait_mask(c,c->args[4],&mask)) return -EFAULT;
    return shim_pri_epoll_wait(c,&mask);
}
#if defined(__NR_poll) || defined(__NR_epoll_wait)
/* x86_64's mask-less forms: the guest's mask as it is. */
static long sys_wait_nomask(struct shim_call *c) {
    unsigned long mask;
    if(read_wait_mask(c,0,&mask)) return -EFAULT;
#ifdef __NR_poll
    if(c->nr==__NR_poll) return shim_pri_ppoll(c,&mask);
#endif
    return shim_pri_epoll_wait(c,&mask);
}
#endif

static long sys_pselect6(struct shim_call *c) {
    struct { long set; unsigned long size; } guest, real;
    if(shim_guest_read(&guest,c->args[5],sizeof(guest))) return -EFAULT;
    unsigned long mask;
    if(read_wait_mask(c,guest.set,&mask)) return -EFAULT;
    real.set=(long)&mask;
    real.size=guest.set?guest.size:8;
    return masked_wait(c,5,(long)&real);
}

static long sys_rt_sigsuspend(struct shim_call *c) {
    struct shim_thread *self=shim_current();
    unsigned long mask;
    if(c->args[1]!=8) return -EINVAL;
    if(read_wait_mask(c,c->args[0],&mask)) return -EFAULT;
    /* Only a guest handler ends a suspend, not a held kill(SIGSYS). */
    long r;
    do r=masked_wait(c,0,(long)&mask); while(r==-EINTR && !self->deferred_sig);
    return r;
}

static long seccomp_filter(struct shim_call *c, struct shim_thread *self, unsigned long flags, long prog) {
    struct { unsigned short len; const void *filter; } fprog;
    /* A real filter stacks above ours, could only tighten it, and would trap
     * shim text. NEW_LISTENER would owe the caller an fd we do not have. */
    if(flags&~(unsigned long)(SECCOMP_FILTER_FLAG_TSYNC|SECCOMP_FILTER_FLAG_LOG|
                              SECCOMP_FILTER_FLAG_SPEC_ALLOW|16UL)) return -EINVAL;
    if(shim_guest_read(&fprog,prog,sizeof(fprog))) return -EFAULT;
    if(!fprog.len || fprog.len>BPF_MAXINSNS) return -EINVAL;
    self->guest_seccomp=SECCOMP_MODE_FILTER;
    shim_id_seccomp(c,SECCOMP_MODE_FILTER);
    return 0;
}

static long seccomp_strict(struct shim_call *c, struct shim_thread *self) {
    self->guest_seccomp=SECCOMP_MODE_STRICT;
    shim_id_seccomp(c,SECCOMP_MODE_STRICT);
    return 0;
}

static long sys_seccomp(struct shim_call *c) {
    struct shim_thread *self=shim_current();
    switch(c->args[0]) {
    case SECCOMP_SET_MODE_STRICT:
        if(c->args[1] || c->args[2]) return -EINVAL;
        return seccomp_strict(c,self);
    case SECCOMP_SET_MODE_FILTER:
        return seccomp_filter(c,self,(unsigned long)c->args[1],c->args[2]);
    case SECCOMP_GET_ACTION_AVAIL:
        return c->args[1]?-EINVAL:0;
    default:
        return -EINVAL;
    }
}

/* The filter sends only these two options here. Android's PR_GET_SECCOMP is
 * always 2 for real, so what the guest set is the only meaningful answer. */
long shim_sys_prctl(struct shim_call *c) {
    struct shim_thread *self=shim_current();
    if((int)c->args[0]==PR_GET_SECCOMP) return (long)self->guest_seccomp;
    if(c->args[1]==SECCOMP_MODE_FILTER) return seccomp_filter(c,self,0,c->args[2]);
    if(c->args[1]!=SECCOMP_MODE_STRICT) return -EINVAL;
    return seccomp_strict(c,self);
}

static long restorer_setup(void) {
    if(restorer_page) return 0;
    char *page=anon(PAGE);
    if(bad((long)page)) return (long)page;
    memcpy(page,arch_restorer_code,sizeof(arch_restorer_code));
    arch_icache_sync(page,sizeof(arch_restorer_code));
    long r=s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC);
    if(r) { s2(munmap,page,PAGE); return r; }
    restorer_page=(unsigned long)page;
    return 0;
}

/* Handlers die with exec but ignored signals stay ignored: first arm reads them. */
static void table_load(void) {
    if(table_loaded) return;
    for(int sig=1;sig<=SHIM_SIGNALS;sig++) {
        struct __kernel_sigaction real;
        if(sig==SIGKILL || sig==SIGSTOP || sig==SIGSYS) continue;
        if(!s4(rt_sigaction,sig,0,&real,8) && real.sa_handler==SIG_IGN)
            shim_main_table.act[sig-1].sa_handler=SIG_IGN;
    }
    table_loaded=1;
}

static const struct { long nr; shim_fast_fn fn; } handlers[]={
    {__NR_rt_sigaction,sys_rt_sigaction},
    {__NR_rt_sigprocmask,sys_rt_sigprocmask},
    {__NR_sigaltstack,sys_sigaltstack},
    {__NR_rt_sigreturn,sys_rt_sigreturn},
    {__NR_rt_sigsuspend,sys_rt_sigsuspend},
    {__NR_ppoll,sys_ppoll},
    {__NR_pselect6,sys_pselect6},
    {__NR_epoll_pwait,sys_epoll_pwait},
    {__NR_epoll_pwait2,sys_epoll_pwait},
#ifdef __NR_poll
    {__NR_poll,sys_wait_nomask},
#endif
#ifdef __NR_epoll_wait
    {__NR_epoll_wait,sys_wait_nomask},
#endif
    {__NR_epoll_ctl,shim_pri_epoll_ctl},
    {__NR_seccomp,sys_seccomp},
    {__NR_prctl,shim_sys_prctl},
    {__NR_clone,shim_sys_clone},
    {__NR_clone3,shim_sys_clone3},
    {__NR_exit,shim_sys_exit},
    {__NR_execve,shim_sys_execve},
    {__NR_execveat,shim_sys_execve},
    {ARCH_FORK_NR,shim_sys_clone},
    {ARCH_VFORK_NR,shim_sys_clone},
    {__NR_close,shim_sys_fd_guard},
    {__NR_dup3,shim_sys_fd_guard},
    {__NR_close_range,shim_sys_fd_guard},
    {ARCH_DUP2_NR,shim_sys_fd_guard},
};

long shim_signal_arm(void) {
    long r=restorer_setup();
    if(r) return r;
    table_load();
#ifdef APPOS_DEBUG
    for(int sig=1;sig<=SHIM_SIGNALS;sig++)
        if(fault_sig(sig) && shim_main_table.act[sig-1].sa_handler==SIG_DFL) fault_action(sig);
#endif
    for(unsigned i=0;i<sizeof(handlers)/sizeof(handlers[0]);i++)
        if(handlers[i].nr>=0) shim_set_fast((unsigned)handlers[i].nr,handlers[i].fn);
    shim_vfd_arm();
    return 0;
}
