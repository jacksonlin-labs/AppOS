/* Per-thread shim blocks, and the trapped calls that create or end a thread.
 *
 * The kernel clears the altstack for CLONE_VM without CLONE_VFORK, and keeps
 * the parent's for vfork, so neither child may run a handler on what it
 * inherited: a new thread would use the guest stack, and a vfork child would
 * overwrite the frame of the parent suspended in this very handler. So clone
 * runs here: the child starts on its own block, takes that altstack, then
 * rt_sigreturns into a copy of the trapped frame. It reaches guest code with
 * exact register state and a stack of its own, before any guest instruction.
 */
#define APPOS_SHIM_ASM
#include "shim/internal.h"

static struct shim_thread *blocks;    /* never unmapped, so walking needs no lock */
struct shim_sigtable shim_main_table;

static struct shim_thread *block_map(void) {
    char *raw=mapmem(2*SHIM_BLOCK_ALIGN,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    if(bad((long)raw)) return 0;
    char *base=(char *)(((unsigned long)raw+SHIM_BLOCK_ALIGN-1)&~(SHIM_BLOCK_ALIGN-1));
    char *end=raw+2*SHIM_BLOCK_ALIGN;
    if(base>raw) s2(munmap,raw,(size_t)(base-raw));
    s2(munmap,base+SHIM_BLOCK_SIZE,(size_t)(end-base-SHIM_BLOCK_SIZE));
    /* The guard catches overflow before it reaches this thread's state. */
    if(s3(mprotect,base+PAGE,PAGE,PROT_NONE)) { s2(munmap,base,SHIM_BLOCK_SIZE); return 0; }
    struct shim_thread *t=(struct shim_thread *)base;
    t->state=1;
    __atomic_add_fetch(&shim_stats.blocks,1,__ATOMIC_RELAXED);
    struct shim_thread *head=__atomic_load_n(&blocks,__ATOMIC_RELAXED);
    do t->next=head;
    while(!__atomic_compare_exchange_n(&blocks,&head,t,1,__ATOMIC_RELEASE,__ATOMIC_RELAXED));
    return t;
}

static struct shim_thread *block_alloc(void) {
    for(struct shim_thread *t=__atomic_load_n(&blocks,__ATOMIC_ACQUIRE);t;t=t->next) {
        int free_state=0;
        if(__atomic_compare_exchange_n(&t->state,&free_state,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))
            return t;
    }
    return block_map();
}

static void block_release(struct shim_thread *t) { __atomic_store_n(&t->state,0,__ATOMIC_RELEASE); }

/* A block from the pool keeps its last owner's fields. */
static void block_reset(struct shim_thread *t) {
    t->vfork_child=0;
    t->guest_stack=(stack_t){.ss_sp=0,.ss_flags=SS_DISABLE_,.ss_size=0};
    t->guest_sigsys=0;
    t->guest_seccomp=0;
    t->depth=0;
    t->deferred_sig=0;
    t->pending_sigsys=0;
    t->exec_table=0;
    shim_service_thread_init(t,0,0);
}

long shim_thread_arm(void) {
    stack_t current;
    long r=s2(sigaltstack,0,&current);
    if(r) return r;
    /* A second arm keeps the block: this thread may hold state in it. */
    for(struct shim_thread *t=__atomic_load_n(&blocks,__ATOMIC_ACQUIRE);t;t=t->next)
        if(current.ss_sp==shim_stack_base(t)) return 0;
    struct shim_thread *t=block_alloc();
    if(!t) return -ENOMEM;
    block_reset(t);
    t->table=&shim_main_table;
    stack_t real=shim_real_stack(t);
    return s2(sigaltstack,&real,0);
}

struct shim_thread *shim_thread_self(void) {
    stack_t current;
    if(s2(sigaltstack,0,&current)) return 0;
    for(struct shim_thread *t=__atomic_load_n(&blocks,__ATOMIC_ACQUIRE);t;t=t->next)
        if(current.ss_sp==shim_stack_base(t)) return t;
    return 0;
}

static void child_start(void *arg) {
    struct shim_thread *t=arg;
    stack_t real=shim_real_stack(t);
    if(s2(sigaltstack,&real,0)) die(124);
    arch_sigreturn(t->resume_sp);
}

static long clone_shared_vm(struct shim_call *c, const long *a, struct shim_thread *self) {
    long flags=a[0], stack=a[1];
    struct shim_thread *t=block_alloc();
    if(!t) return -EAGAIN;
    block_reset(t);
    t->guest_sigsys=self->guest_sigsys;
    t->guest_seccomp=self->guest_seccomp;
    if(flags&CLONE_VFORK) {
        /* Same inheritance as the kernel, and freed by the parent: the child's
         * exec or exit is what wakes it. */
        t->vfork_child=1;
        t->guest_stack=self->guest_stack;
    }
    shim_service_thread_init(t,self,(unsigned long)flags);
    if(flags&CLONE_SIGHAND) t->table=self->table;
    else {
        shim_table_lock(self->table);
        t->own_table=*self->table;
        shim_table_unlock(self->table);
        t->own_table.lock=0;
        t->table=&t->own_table;
    }
    struct ucontext *frame=arch_copy_frame((unsigned long)shim_stack_base(t)+SHIM_ALTSTACK_SIZE,c->uc);
    UC_RET(frame)=0;
    if(stack) UC_SP(frame)=(unsigned long)stack;
    frame->uc_stack=shim_real_stack(t);   /* rt_sigreturn reapplies this */
    t->resume_sp=arch_frame_sp(frame);
    /* SIGSYS too: on a vfork child's first instructions the retained altstack
     * still holds this handler's frame. rt_sigreturn restores the guest mask. */
    unsigned long all=~0UL, old;
    s4(rt_sigprocmask,SIG_SETMASK,&all,&old,8);
    long r=arch_clone(flags,(long)((t->resume_sp-256)&~15UL),a[2],a[3],a[4],child_start,t);
    s4(rt_sigprocmask,SIG_SETMASK,&old,0,8);
    /* An exec that worked left this in the memory the child stopped sharing. */
    if((flags&CLONE_VFORK) && t->exec_table) s2(munmap,t->exec_table,t->exec_table_size);
    if((flags&CLONE_VFORK) && t->own_proc.fs_owned) s2(munmap,t->own_proc.fs,sizeof(struct shim_fs));
    if(r<0 || (flags&CLONE_VFORK)) block_release(t);
    return r;
}

/* The child resumes here on its private copy of this altstack. */
static long clone_copied_vm(struct shim_call *c, const long *a, struct shim_thread *self) {
    shim_table_lock(self->table);     /* so the child's copy is not left locked */
    shim_fd_lock();
    shim_fs_fork_lock();
    long r=s6(clone,a[0]&~(long)CLONE_NEWNS,0,a[2],a[3],a[4],0);
    if(!r) {
        if(a[1]) UC_SP(c->uc)=(unsigned long)a[1];
        /* Other threads' blocks now have no owner in this process. */
        for(struct shim_thread *t=blocks;t;t=t->next) if(t!=self) t->state=0;
        shim_exec_forked();
    }
    shim_fs_fork_unlock();
    shim_fd_unlock();
    shim_table_unlock(self->table);
    if(!r) shim_service_forked(self,(unsigned long)a[0]);
    /* The host would refuse it. A namespace here costs the service a copy. */
    if(!r && (a[0]&CLONE_NEWNS) && shim_ns_child()) die(125);
    return r;
}

long shim_sys_clone(struct shim_call *c) {
    long a[5]={c->args[0],c->args[1],c->args[2],c->args[3],c->args[4]};
    if(c->nr==ARCH_FORK_NR || c->nr==ARCH_VFORK_NR) {
        a[0]=c->nr==ARCH_FORK_NR?(long)SIGCHLD:(long)(CLONE_VM|CLONE_VFORK|SIGCHLD);
        a[1]=a[2]=a[3]=a[4]=0;
    }
    struct shim_thread *self=shim_current();
    if(a[0]&CLONE_NEWNS) {
        if(!shim_id_on() || (a[0]&CLONE_VM)) return -EINVAL;
        if(!(self->cred.cap_eff&(1UL<<21))) return -EPERM;
    }
    return a[0]&CLONE_VM?clone_shared_vm(c,a,self):clone_copied_vm(c,a,self);
}

/* clone3 cannot be rewritten without its argument struct: libc falls back. */
long shim_sys_clone3(struct shim_call *c) { (void)c; return -ENOSYS; }

long shim_sys_exit(struct shim_call *c) {
    struct shim_thread *self=shim_current();
    /* A signal after the release would run on a block that is no longer ours. */
    unsigned long all=~0UL;
    s4(rt_sigprocmask,SIG_SETMASK,&all,0,8);
    shim_service_thread_exit(self);
    if(self->vfork_child) s1(exit,c->args[0]);
    arch_thread_exit(&self->state,c->args[0]);
}
