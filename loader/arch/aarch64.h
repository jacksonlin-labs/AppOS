#ifndef APPOS_ARCH_AARCH64_H
#define APPOS_ARCH_AARCH64_H

#define ARCH_AUDIT 0xc00000b7U
#define SYSCALL_INSN_LEN 4
#define UC_RET(uc) ((uc)->uc_mcontext.regs[0])
#define UC_ARG(uc,n) ((uc)->uc_mcontext.regs[(n)])
#define UC_PC(uc) ((uc)->uc_mcontext.pc)
#define UC_LR(uc) ((uc)->uc_mcontext.regs[30])
#define UC_NR(uc) ((uc)->uc_mcontext.regs[8])
#define UC_SP(uc) ((uc)->uc_mcontext.sp)
#define SIGSET_WORD(set) ((set).sig[0])
#define ARCH_REDZONE 0UL
/* No fork/vfork numbers here: everything arrives through clone. */
#define ARCH_FORK_TRAP_NRS
#define ARCH_FORK_NR (-1L)
#define ARCH_VFORK_NR (-1L)
#define ARCH_DUP2_NR (-1L)            /* only dup3 here */
#define ARCH_FD_TRAP_NRS
#define ARCH_VFD_TRAP_NRS
/* The svc runs again with what it first saw: the kernel keeps orig_x0 for this. */
#define ARCH_REWIND(uc,call) do { (uc)->uc_mcontext.regs[0]=(unsigned long)(call)->args[0]; \
                                  (uc)->uc_mcontext.pc-=SYSCALL_INSN_LEN; } while(0)
_Static_assert(offsetof(struct ucontext,uc_mcontext)==176, "aarch64 signal frame ABI");

static __attribute__((always_inline)) inline long sc(long nr, long a, long b, long c,
                                                    long d, long e, long f) {
    register long x8 __asm__("x8")=nr;
    register long x0 __asm__("x0")=a;
    register long x1 __asm__("x1")=b;
    register long x2 __asm__("x2")=c;
    register long x3 __asm__("x3")=d;
    register long x4 __asm__("x4")=e;
    register long x5 __asm__("x5")=f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

/* Only the entry translation unit emits process entry and restorer symbols. */
#ifdef APPOS_ENTRY
__asm__(".text\n.align 2\n.global _start\n.type _start,%function\n"
        "_start:\n mov x0,sp\n bl loader_main\n brk #0\n"
        ".size _start,.-_start\n"
        ".global signal_restorer\n.type signal_restorer,%function\n"
        "signal_restorer:\n mov x8,#139\n svc #0\n brk #0\n"
        ".size signal_restorer,.-signal_restorer\n");
#endif
extern void signal_restorer(void);
void *memcpy(void *, const void *, size_t);

/* clone(flags,stack,a2,a3,a4), then fn(arg) on the child's stack. Arguments
 * stay positional: clone orders tls/ctid per architecture, the shim never does. */
long arch_clone(long flags, long stack, long a2, long a3, long a4,
                void (*fn)(void *), void *arg);
#ifdef APPOS_SHIM_ASM
__asm__(".text\n.align 2\n.global arch_clone\n.hidden arch_clone\n.type arch_clone,%function\n"
        "arch_clone:\n stp x19,x20,[sp,#-16]!\n mov x19,x5\n mov x20,x6\n"
        " mov x8,#220\n svc #0\n cbnz x0,1f\n"
        " mov x0,x20\n blr x19\n brk #0\n"
        "1: ldp x19,x20,[sp],#16\n ret\n.size arch_clone,.-arch_clone\n");
#endif

/* rt_sigframe: siginfo, then ucontext; sp points at the siginfo. */
_Static_assert(sizeof(siginfo_t)==128, "aarch64 rt_sigframe ABI");
static inline siginfo_t *arch_frame_info(struct ucontext *uc) { return (siginfo_t *)uc-1; }
static inline unsigned long arch_frame_sp(struct ucontext *uc) { return (unsigned long)arch_frame_info(uc); }
static inline struct ucontext *arch_sigframe_uc(unsigned long sp) {
    return (struct ucontext *)(sp+sizeof(siginfo_t));
}
/* Room for a sigframe plus the frame record the kernel puts above it. */
static struct ucontext *arch_copy_frame(unsigned long top, const struct ucontext *uc) {
    unsigned long sp=(top-sizeof(siginfo_t)-sizeof(*uc)-16)&~15UL;
    struct ucontext *copy=arch_sigframe_uc(sp);
    memcpy(copy,uc,sizeof(*uc));
    /* extra_context (SVE) points back into the source frame. A syscall boundary
     * discards SVE state anyway, and neither target device has SVE. */
    char *p=(char *)copy->uc_mcontext.__reserved;
    char *end=p+sizeof(copy->uc_mcontext.__reserved);
    while(p+sizeof(struct _aarch64_ctx)<=end) {
        struct _aarch64_ctx *h=(struct _aarch64_ctx *)p;
        if(!h->magic || !h->size) break;
        if(h->magic==EXTRA_MAGIC) { h->magic=0; h->size=0; break; }
        p+=h->size;
    }
    return copy;
}
/* Make uc resume in a handler whose frame is 'frame', as setup_return does. */
static void arch_enter_handler(struct ucontext *uc, struct ucontext *frame, int sig,
                               unsigned long handler, unsigned long restorer) {
    unsigned long *record=(unsigned long *)(frame+1);
    record[0]=uc->uc_mcontext.regs[29];
    record[1]=uc->uc_mcontext.regs[30];
    uc->uc_mcontext.regs[0]=(unsigned long)sig;
    uc->uc_mcontext.regs[1]=(unsigned long)arch_frame_info(frame);
    uc->uc_mcontext.regs[2]=(unsigned long)frame;
    uc->uc_mcontext.regs[29]=(unsigned long)record;
    uc->uc_mcontext.regs[30]=restorer;
    uc->uc_mcontext.sp=arch_frame_sp(frame);
    uc->uc_mcontext.pc=handler;
}
static __attribute__((always_inline,noreturn)) inline void arch_sigreturn(unsigned long sp) {
    __asm__ volatile("mov sp,%0\n mov x8,#139\n svc #0\n brk #0" :: "r"(sp));
    __builtin_unreachable();
}
/* After the store this stack may belong to a new thread: nothing may touch it. */
static __attribute__((always_inline,noreturn)) inline void arch_thread_exit(int *state, long code) {
    __asm__ volatile("stlr wzr,[%0]\n mov x0,%1\n mov x8,#93\n svc #0\n brk #0" :: "r"(state), "r"(code));
    __builtin_unreachable();
}

/* mov x8,#139; svc #0: the non-exempt rt_sigreturn given to guests without a
 * restorer, byte-identical to the vdso's so guest unwinders recognize it. */
static const uint32_t arch_restorer_code[]={0xd2801168,0xd4000001};

/* C ABI: long fn(long nr,long a0,long a1); svc is at offset 12. */
static const uint32_t foreign_svc_stub[]={0xaa0003e8,0xaa0103e0,0xaa0203e1,0xd4000001,0xd65f03c0};
#define FOREIGN_SVC_STUB_LEN (sizeof(foreign_svc_stub))
static void arch_icache_sync(void *lo, size_t n) {
    unsigned long ctr; __asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
    size_t dl=4UL<<((ctr>>16)&15), il=4UL<<(ctr&15);
    uintptr_t end=(uintptr_t)lo+n;
    for(uintptr_t p=(uintptr_t)lo&~(dl-1);p<end;p+=dl) __asm__ volatile("dc cvau, %0"::"r"(p):"memory");
    __asm__ volatile("dsb ish":::"memory");
    for(uintptr_t p=(uintptr_t)lo&~(il-1);p<end;p+=il) __asm__ volatile("ic ivau, %0"::"r"(p):"memory");
    __asm__ volatile("dsb ish; isb":::"memory");
}
#ifdef APPOS_FOREIGN_STUBS
/* Position-independent test stubs, copied to anonymous RX memory. */
__asm__(".pushsection .rodata\n.p2align 3\n"
"stub_start:\n"
"stub_call6:\n mov x8,x0\n mov x0,x1\n mov x1,x2\n mov x2,x3\n mov x3,x4\n mov x4,x5\n"
" mov x5,x6\n svc #0\n ret\n"
"stub_clone:\n sub x1,x1,#16\n stp x5,x6,[x1]\n mov x8,#220\n svc #0\n cbnz x0,1f\n"
" ldp x9,x0,[sp]\n blr x9\n mov x0,#0\n mov x8,#93\n svc #0\n brk #0\n1: ret\n"
/* No stack writes in the child, including after a failed exec. */
"stub_vfork:\n mov x9,x0\n ldr x0,[x9,#0]\n mov x1,#0\n mov x2,#0\n mov x3,#0\n mov x4,#0\n"
" mov x8,#220\n svc #0\n cbnz x0,2f\n"
" ldr x8,[x9,#8]\n ldp x0,x1,[x9,#16]\n ldp x2,x3,[x9,#32]\n svc #0\n str x0,[x9,#72]\n"
" ldr x0,[x9,#48]\n cbz x0,3f\n ldp x1,x2,[x9,#56]\n mov x8,#221\n svc #0\n"
"3: mov x0,#111\n mov x8,#93\n svc #0\n brk #0\n2: ret\n"
"stub_restorer:\n mov x8,#139\n svc #0\n brk #0\n"
/* The load that faults on the switched stack is 4 bytes long. */
"stub_fault:\n mov x9,sp\n mov sp,x0\n ldr x1,[sp]\n mov sp,x9\n ret\n"
"stub_end:\n.popsection\n");
#define ARCH_CLONE_ARGS(tls,ctid) (long)(tls),(long)(ctid)
static inline unsigned long arch_read_tls(void) {
    unsigned long v; __asm__ volatile("mrs %0,tpidr_el0":"=r"(v)); return v;
}
static inline void arch_fp_set(double v) { __asm__ volatile("fmov d8,%d0"::"w"(v):"d8"); }
static inline double arch_fp_get(void) { double v; __asm__ volatile("fmov %d0,d8":"=w"(v)); return v; }
#endif
/* Same state the kernel's start_thread gives a new image: sp and pc set, every
 * general register clear. x16 alone keeps a value, since the branch needs one. */
#define ELF_MACHINE 183 /* EM_AARCH64 */
static __attribute__((always_inline,noreturn)) inline void elf_arch_enter(unsigned long pc,
                                                                          unsigned long sp) {
    __asm__ volatile("mov sp,%[sp]\n mov x16,%[pc]\n"
        "mov x0,xzr\n mov x1,xzr\n mov x2,xzr\n mov x3,xzr\n mov x4,xzr\n mov x5,xzr\n"
        "mov x6,xzr\n mov x7,xzr\n mov x8,xzr\n mov x9,xzr\n mov x10,xzr\n mov x11,xzr\n"
        "mov x12,xzr\n mov x13,xzr\n mov x14,xzr\n mov x15,xzr\n mov x17,xzr\n mov x18,xzr\n"
        "mov x19,xzr\n mov x20,xzr\n mov x21,xzr\n mov x22,xzr\n mov x23,xzr\n mov x24,xzr\n"
        "mov x25,xzr\n mov x26,xzr\n mov x27,xzr\n mov x28,xzr\n mov x29,xzr\n mov x30,xzr\n"
        "br x16\n" :: [pc]"r"(pc), [sp]"r"(sp));
    __builtin_unreachable();
}
#endif
