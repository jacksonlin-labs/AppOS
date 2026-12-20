#ifndef APPOS_ARCH_X86_64_H
#define APPOS_ARCH_X86_64_H

#define ARCH_AUDIT 0xc000003eU
#define SYSCALL_INSN_LEN 2
#define UC_RET(uc) ((uc)->uc_mcontext.rax)
static inline __u64 *arch_uc_arg(struct ucontext *uc, unsigned n) {
    switch(n) {
    case 0: return &uc->uc_mcontext.rdi;
    case 1: return &uc->uc_mcontext.rsi;
    case 2: return &uc->uc_mcontext.rdx;
    case 3: return &uc->uc_mcontext.r10;
    case 4: return &uc->uc_mcontext.r8;
    default: return &uc->uc_mcontext.r9;
    }
}
#define UC_ARG(uc,n) (*arch_uc_arg((uc),(n)))
#define UC_PC(uc) ((uc)->uc_mcontext.rip)
#define UC_LR(uc) (0UL)               /* no link register: a fault report shows 0 */
/* Linux's signal sigcontext has no orig_rax slot. For SECCOMP_RET_TRAP,
 * syscall_rollback copies orig_rax into rax before constructing this frame.
 * Read before changing UC_RET; siginfo.si_syscall remains authoritative. */
#define UC_NR(uc) ((uc)->uc_mcontext.rax)
#define UC_SP(uc) ((uc)->uc_mcontext.rsp)
#define SIGSET_WORD(set) (set)
#define ARCH_REDZONE 128UL
#define ARCH_FORK_TRAP_NRS __NR_fork,__NR_vfork,
#define ARCH_FORK_NR ((long)__NR_fork)
#define ARCH_VFORK_NR ((long)__NR_vfork)
#define ARCH_DUP2_NR ((long)__NR_dup2)
#define ARCH_FD_TRAP_NRS SHIM_TRAP_IF_FD(__NR_dup2,0),SHIM_TRAP_IF_FD(__NR_dup2,1),
#define ARCH_VFD_TRAP_NRS __NR_open,__NR_stat,__NR_lstat,__NR_access,__NR_readlink, \
    __NR_mkdir,__NR_rmdir,__NR_unlink,__NR_rename,__NR_link,__NR_symlink, \
    __NR_chmod,__NR_chown,__NR_lchown,__NR_mknod,
/* The syscall runs again: rax is shared with the result and needs the number back. */
#define ARCH_REWIND(uc,call) do { (uc)->uc_mcontext.rax=(unsigned long)(call)->reg_nr; \
                                  (uc)->uc_mcontext.rip-=SYSCALL_INSN_LEN; } while(0)
_Static_assert(offsetof(struct ucontext,uc_mcontext)==40, "x86_64 signal frame ABI");
_Static_assert(offsetof(struct sigcontext,rax)==104 && offsetof(struct sigcontext,rip)==128,
               "x86_64 saved registers ABI");

static __attribute__((always_inline)) inline long sc(long nr, long a, long b, long c,
                                                    long d, long e, long f) {
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c),
                     "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");
    return nr;
}

#ifdef APPOS_ENTRY
__asm__(".text\n.p2align 4\n.global _start\n.type _start,@function\n"
        "_start:\n mov %rsp,%rdi\n and $-16,%rsp\n xor %ebp,%ebp\n call loader_main\n ud2\n"
        ".size _start,.-_start\n"
        ".global signal_restorer\n.type signal_restorer,@function\n"
        "signal_restorer:\n mov $15,%rax\n syscall\n ud2\n"
        ".size signal_restorer,.-signal_restorer\n");
#endif
extern void signal_restorer(void);
void *memcpy(void *, const void *, size_t);

/* clone(flags,stack,a2,a3,a4), then fn(arg) on the child's stack. Arguments
 * stay positional: clone orders tls/ctid per architecture, the shim never does. */
long arch_clone(long flags, long stack, long a2, long a3, long a4,
                void (*fn)(void *), void *arg);
#ifdef APPOS_SHIM_ASM
__asm__(".text\n.p2align 4\n.global arch_clone\n.hidden arch_clone\n.type arch_clone,@function\n"
        "arch_clone:\n push %r12\n push %r13\n mov %r9,%r12\n mov 24(%rsp),%r13\n"
        " mov %rcx,%r10\n mov $56,%eax\n syscall\n test %rax,%rax\n jnz 1f\n"
        " xor %ebp,%ebp\n mov %r13,%rdi\n and $-16,%rsp\n call *%r12\n ud2\n"
        "1: pop %r13\n pop %r12\n ret\n.size arch_clone,.-arch_clone\n");
#endif

/* rt_sigframe: pretcode, ucontext, siginfo, then fpstate. rt_sigreturn runs
 * after the restorer's ret popped pretcode, so sp points at the ucontext. */
static inline siginfo_t *arch_frame_info(struct ucontext *uc) { return (siginfo_t *)(uc+1); }
static inline unsigned long arch_frame_sp(struct ucontext *uc) { return (unsigned long)uc; }
static inline struct ucontext *arch_sigframe_uc(unsigned long sp) { return (struct ucontext *)sp; }
static struct ucontext *arch_copy_frame(unsigned long top, const struct ucontext *uc) {
    const struct _fpstate *fp=uc->uc_mcontext.fpstate;
    size_t fpsize=0;
    if(fp) fpsize=fp->sw_reserved.magic1==FP_XSTATE_MAGIC1?fp->sw_reserved.extended_size:512;
    unsigned long sp=(top-fpsize)&~63UL;
    void *fpcopy=(void *)sp;
    if(fp) memcpy(fpcopy,fp,fpsize);
    sp=(sp-sizeof(*uc)-sizeof(siginfo_t))&~15UL;
    struct ucontext *copy=(struct ucontext *)sp;
    memcpy(copy,uc,sizeof(*uc));
    copy->uc_mcontext.fpstate=fp?fpcopy:0;
    return copy;
}
/* Make uc resume in a handler whose frame is 'frame', as setup_rt_frame does. */
static void arch_enter_handler(struct ucontext *uc, struct ucontext *frame, int sig,
                               unsigned long handler, unsigned long restorer) {
    unsigned long sp=(unsigned long)frame-8;
    *(unsigned long *)sp=restorer;
    uc->uc_mcontext.rdi=(unsigned long)sig;
    uc->uc_mcontext.rsi=(unsigned long)arch_frame_info(frame);
    uc->uc_mcontext.rdx=(unsigned long)frame;
    uc->uc_mcontext.rax=0;
    uc->uc_mcontext.rsp=sp;
    uc->uc_mcontext.rip=handler;
    uc->uc_mcontext.eflags&=~0x10500UL;   /* DF, TF, RF */
}
static __attribute__((always_inline,noreturn)) inline void arch_sigreturn(unsigned long sp) {
    __asm__ volatile("mov %0,%%rsp\n mov $15,%%eax\n syscall\n ud2" :: "r"(sp));
    __builtin_unreachable();
}
/* After the store this stack may belong to a new thread: nothing may touch it. */
static __attribute__((always_inline,noreturn)) inline void arch_thread_exit(int *state, long code) {
    __asm__ volatile("movl $0,(%0)\n mov %1,%%rdi\n mov $60,%%eax\n syscall\n ud2" :: "r"(state), "r"(code));
    __builtin_unreachable();
}

/* mov $15,%rax; syscall: the non-exempt rt_sigreturn for guests without a restorer. */
static const unsigned char arch_restorer_code[]={0x48,0xc7,0xc0,0x0f,0,0,0,0x0f,0x05};

/* mov rax,rdi; mov rdi,rsi; mov rsi,rdx; syscall; ret */
static const unsigned char foreign_svc_stub[]={
    0x48,0x89,0xf8, 0x48,0x89,0xf7, 0x48,0x89,0xd6, 0x0f,0x05, 0xc3
};
#define FOREIGN_SVC_STUB_LEN (sizeof(foreign_svc_stub))
static void arch_icache_sync(void *p, size_t n) { (void)p; (void)n; }
#ifdef APPOS_FOREIGN_STUBS
/* Position-independent test stubs, copied to anonymous RX memory. */
__asm__(".pushsection .rodata\n.p2align 3\n"
"stub_start:\n"
"stub_call6:\n mov %rdi,%rax\n mov %rsi,%rdi\n mov %rdx,%rsi\n mov %rcx,%rdx\n mov %r8,%r10\n"
" mov %r9,%r8\n mov 8(%rsp),%r9\n syscall\n ret\n"
"stub_clone:\n mov 8(%rsp),%rax\n sub $16,%rsi\n mov %r9,0(%rsi)\n mov %rax,8(%rsi)\n"
" mov %rcx,%r10\n mov $56,%eax\n syscall\n test %rax,%rax\n jnz 1f\n"
" pop %rax\n pop %rdi\n and $-16,%rsp\n call *%rax\n xor %edi,%edi\n mov $60,%eax\n syscall\n ud2\n1: ret\n"
/* No stack writes in the child, including after a failed exec. */
"stub_vfork:\n push %rbx\n mov %rdi,%rbx\n mov 0(%rbx),%rdi\n xor %esi,%esi\n xor %edx,%edx\n"
" xor %r10d,%r10d\n xor %r8d,%r8d\n mov $56,%eax\n syscall\n test %rax,%rax\n jnz 2f\n"
" mov 8(%rbx),%rax\n mov 16(%rbx),%rdi\n mov 24(%rbx),%rsi\n mov 32(%rbx),%rdx\n mov 40(%rbx),%r10\n"
" syscall\n mov %rax,72(%rbx)\n mov 48(%rbx),%rdi\n test %rdi,%rdi\n jz 3f\n"
" mov 56(%rbx),%rsi\n mov 64(%rbx),%rdx\n mov $59,%eax\n syscall\n"
"3: mov $111,%edi\n mov $60,%eax\n syscall\n ud2\n2: pop %rbx\n ret\n"
"stub_restorer:\n mov $15,%rax\n syscall\n ud2\n"
/* The load that faults on the switched stack is 4 bytes long. */
"stub_fault:\n mov %rsp,%r9\n mov %rdi,%rsp\n mov (%rsp),%rax\n mov %r9,%rsp\n ret\n"
"stub_end:\n.popsection\n");
#define ARCH_CLONE_ARGS(tls,ctid) (long)(ctid),(long)(tls)
static inline unsigned long arch_read_tls(void) {
    unsigned long v=0; sc(__NR_arch_prctl,0x1003,(long)&v,0,0,0,0); return v;
}
static inline void arch_fp_set(double v) { __asm__ volatile("movsd %0,%%xmm8"::"x"(v):"xmm8"); }
static inline double arch_fp_get(void) { double v; __asm__ volatile("movsd %%xmm8,%0":"=x"(v)); return v; }
#endif
/* Same state the kernel's start_thread gives a new image: rsp and rip set, every
 * general register clear. rdx in particular is an atexit pointer to the guest. */
#define ELF_MACHINE 62 /* EM_X86_64 */
static __attribute__((always_inline,noreturn)) inline void elf_arch_enter(unsigned long pc,
                                                                          unsigned long sp) {
    __asm__ volatile("mov %[sp],%%rsp\n push %[pc]\n"
        "xor %%eax,%%eax\n xor %%ebx,%%ebx\n xor %%ecx,%%ecx\n xor %%edx,%%edx\n"
        "xor %%esi,%%esi\n xor %%edi,%%edi\n xor %%ebp,%%ebp\n"
        "xor %%r8d,%%r8d\n xor %%r9d,%%r9d\n xor %%r10d,%%r10d\n xor %%r11d,%%r11d\n"
        "xor %%r12d,%%r12d\n xor %%r13d,%%r13d\n xor %%r14d,%%r14d\n xor %%r15d,%%r15d\n"
        "ret\n" :: [pc]"r"(pc), [sp]"r"(sp));
    __builtin_unreachable();
}
#endif
