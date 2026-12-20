/* M4-03: libc's syscall stubs, rewritten to enter the shim without a trap (01 §11).
 *
 * What is rewritten: only the stubs of a libc whose build-id is in libc_sites.h (the
 * image's bionic, the same build in /system/lib64/bootstrap and the runtime APEX), only
 * for the numbers in rewrite_nrs (calls the filter traps whatever their arguments, so a
 * rewritten stub changes where the call is answered, never whether), and only where
 * the bytes are still the stub the table describes. An unknown build-id is never touched.
 *
 * Where: in the pages the guest's linker just mapped. The fence refuses execmod and a
 * private-dirty file page made executable (01 §11, G2), so a page with a stub is replaced
 * by an anonymous copy (RW, filled from the file, patched, then given the linker's
 * protection), which is the anonymous RW->RX the host allows. Every other page of libc
 * stays the file's. Each mapping gets one trampoline page near it, also anonymous.
 *
 * How a call goes (arm64; x86_64 is the same with its own registers):
 *   stub        mov x8,#nr ; b slot                       (was: mov x8,#nr ; svc #0)
 *   slot        x17 = the svc's return address, br shim_direct_entry
 *   entry       saves every register and the FP state on the guest stack (no red zone on
 *               arm64; past it on x86_64), closes every signal but SIGSYS, then builds on
 *               the thread's altstack the frame a seccomp trap would have had there
 *   dispatch    shim_sigsys_enter on that frame, exactly the handler's path
 *   return      rt_sigreturn from shim text, which puts back registers, mask and pc
 * A restart rewinds the pc onto the branch, which comes back here. x16/x17 (rcx/r11) are
 * the ones a stub may lose: arm64's veneer registers, and what syscall itself clobbers on
 * x86_64. A signal before the mask is closed runs the guest handler on the guest stack
 * with a frame whose pc is in shim text; after it, the frame's mask decides, as for a trap.
 */
#include "shim/internal.h"

#define MAP_FIXED_NOREPLACE_ 0x100000
#define SLOT 32UL
#define NOTE_GNU_BUILD_ID 3U

#include "shim/libc_sites.h"

const struct shim_known_lib *shim_patch_extra;

/* Calls the filter traps unconditionally, by measurement (dev/reports/M4-03.md): enough
 * of them in a cold boot that a trap's cost shows. */
static const unsigned rewrite_nrs[]={
    __NR_openat,__NR_newfstatat,__NR_fstat,__NR_faccessat,__NR_readlinkat,__NR_getdents64,
    __NR_rt_sigaction,__NR_rt_sigprocmask,__NR_fchownat,__NR_fchmodat,__NR_fchmod,
    __NR_ioctl,__NR_lgetxattr,__NR_getxattr,__NR_fgetxattr,__NR_mkdirat,__NR_umask,
#ifdef __NR_getuid
    __NR_getuid,
#endif
};
unsigned shim_patch_force_nr;
static int rewritten(unsigned nr) {
    if(nr && nr==shim_patch_force_nr) return 1;
    for(unsigned i=0;i<sizeof(rewrite_nrs)/sizeof(rewrite_nrs[0]);i++)
        if(rewrite_nrs[i]==nr) return 1;
    return 0;
}
/* A rewritten stub must reach dispatch on every call it makes, as the trap did. */
static int always_trapped(unsigned nr) {
    const struct shim_config *cfg=&shim_default_config;
    for(unsigned i=0;i<cfg->trap_count;i++) if(cfg->trap_nrs[i]==nr) return 1;
    return 0;
}

/* -- the entry ------------------------------------------------------------------------- */

#if defined(__aarch64__)
struct direct_regs {
    uint64_t x[31], sp, pc, nzcv;
    __uint128_t q[32];
    uint64_t fpsr, fpcr;
};
_Static_assert(sizeof(struct direct_regs)==800, "shim_direct_entry's save area");
__asm__(".text\n.align 4\n.global shim_direct_entry\n.hidden shim_direct_entry\n"
        ".type shim_direct_entry,%function\n"
        "shim_direct_entry:\n sub sp,sp,#800\n"
        " stp x0,x1,[sp,#0]\n stp x2,x3,[sp,#16]\n stp x4,x5,[sp,#32]\n stp x6,x7,[sp,#48]\n"
        " stp x8,x9,[sp,#64]\n stp x10,x11,[sp,#80]\n stp x12,x13,[sp,#96]\n stp x14,x15,[sp,#112]\n"
        " stp x16,x17,[sp,#128]\n stp x18,x19,[sp,#144]\n stp x20,x21,[sp,#160]\n stp x22,x23,[sp,#176]\n"
        " stp x24,x25,[sp,#192]\n stp x26,x27,[sp,#208]\n stp x28,x29,[sp,#224]\n str x30,[sp,#240]\n"
        " add x9,sp,#800\n str x9,[sp,#248]\n str x17,[sp,#256]\n mrs x9,nzcv\n str x9,[sp,#264]\n"
        " stp q0,q1,[sp,#272]\n stp q2,q3,[sp,#304]\n stp q4,q5,[sp,#336]\n stp q6,q7,[sp,#368]\n"
        " stp q8,q9,[sp,#400]\n stp q10,q11,[sp,#432]\n stp q12,q13,[sp,#464]\n stp q14,q15,[sp,#496]\n"
        " stp q16,q17,[sp,#528]\n stp q18,q19,[sp,#560]\n stp q20,q21,[sp,#592]\n stp q22,q23,[sp,#624]\n"
        " stp q24,q25,[sp,#656]\n stp q26,q27,[sp,#688]\n stp q28,q29,[sp,#720]\n stp q30,q31,[sp,#752]\n"
        " mrs x9,fpsr\n str x9,[sp,#784]\n mrs x9,fpcr\n str x9,[sp,#792]\n"
        " mov x0,sp\n bl shim_direct_c\n brk #0\n"
        ".size shim_direct_entry,.-shim_direct_entry\n"
        ".global shim_direct_switch\n.hidden shim_direct_switch\n.type shim_direct_switch,%function\n"
        "shim_direct_switch:\n mov sp,x0\n mov x0,x2\n blr x1\n brk #0\n"
        ".size shim_direct_switch,.-shim_direct_switch\n");
#else
struct direct_regs {
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags;
    uint64_t pad[6];
    unsigned char fx[512];
};
_Static_assert(sizeof(struct direct_regs)==704 && offsetof(struct direct_regs,fx)==192,
               "shim_direct_entry's save area");
/* In: eax the number, r11 the return address, rcx free; everything else the stub's. */
__asm__(".text\n.p2align 4\n.global shim_direct_entry\n.hidden shim_direct_entry\n"
        ".type shim_direct_entry,@function\n"
        "shim_direct_entry:\n mov %rsp,%rcx\n lea -128(%rsp),%rsp\n and $-64,%rsp\n sub $704,%rsp\n"
        " mov %r8,0(%rsp)\n mov %r9,8(%rsp)\n mov %r10,16(%rsp)\n mov %r11,24(%rsp)\n"
        " mov %r12,32(%rsp)\n mov %r13,40(%rsp)\n mov %r14,48(%rsp)\n mov %r15,56(%rsp)\n"
        " mov %rdi,64(%rsp)\n mov %rsi,72(%rsp)\n mov %rbp,80(%rsp)\n mov %rbx,88(%rsp)\n"
        " mov %rdx,96(%rsp)\n mov %rax,104(%rsp)\n mov %rcx,120(%rsp)\n mov %r11,128(%rsp)\n"
        " pushfq\n pop %rax\n mov %rax,136(%rsp)\n fxsave64 192(%rsp)\n"
        " mov %rsp,%rdi\n call shim_direct_c\n ud2\n"
        ".size shim_direct_entry,.-shim_direct_entry\n"
        ".global shim_direct_switch\n.hidden shim_direct_switch\n.type shim_direct_switch,@function\n"
        "shim_direct_switch:\n mov %rdi,%rsp\n mov %rdx,%rdi\n call *%rsi\n ud2\n"
        ".size shim_direct_switch,.-shim_direct_switch\n");
#endif
extern void shim_direct_entry(void);
extern __attribute__((noreturn)) void shim_direct_switch(unsigned long sp, void (*fn)(struct ucontext *),
                                                          struct ucontext *uc);

static __attribute__((noreturn)) void direct_finish(struct ucontext *uc) {
    shim_sigsys_enter(arch_frame_info(uc),uc,1);
    arch_sigreturn(arch_frame_sp(uc));
}

/* The frame the kernel would have put at the top of the altstack. */
__attribute__((noreturn,used)) void shim_direct_c(struct direct_regs *r) {
    unsigned long block=~SHIM_SIGSYS_BIT, old=0;
    s4(rt_sigprocmask,SIG_SETMASK,&block,&old,8);
    stack_t ss;
    /* Guest code never runs on the shim's altstack: a handler for it is entered on its own. */
    if(s2(sigaltstack,0,&ss) || (ss.ss_flags&(SS_ONSTACK_|SS_DISABLE_))) die(127);
    unsigned long top=(unsigned long)ss.ss_sp+ss.ss_size;
#if defined(__aarch64__)
    struct ucontext *uc=arch_sigframe_uc((top-sizeof(siginfo_t)-sizeof(struct ucontext)-16)&~15UL);
    memset(arch_frame_info(uc),0,sizeof(siginfo_t));
    memset(uc,0,sizeof(*uc));
    for(unsigned i=0;i<31;i++) uc->uc_mcontext.regs[i]=r->x[i];
    uc->uc_mcontext.sp=r->sp;
    uc->uc_mcontext.pc=r->pc;
    uc->uc_mcontext.pstate=r->nzcv&0xf0000000UL;
    struct fpsimd_context *fp=(struct fpsimd_context *)uc->uc_mcontext.__reserved;
    fp->head.magic=FPSIMD_MAGIC;
    fp->head.size=sizeof(*fp);
    fp->fpsr=(uint32_t)r->fpsr;
    fp->fpcr=(uint32_t)r->fpcr;
    for(unsigned i=0;i<32;i++) fp->vregs[i]=r->q[i];
    long nr=(long)r->x[8];
    unsigned long pc=r->pc;
#else
    unsigned long fparea=(top-512)&~63UL;
    struct ucontext *uc=(struct ucontext *)((fparea-sizeof(struct ucontext)-sizeof(siginfo_t))&~15UL);
    memset(arch_frame_info(uc),0,sizeof(siginfo_t));
    memset(uc,0,sizeof(*uc));
    memcpy((void *)fparea,r->fx,512);
    struct _fpstate *fp=(struct _fpstate *)fparea;
    memset(&fp->sw_reserved,0,sizeof(fp->sw_reserved));   /* legacy fxsave: no xstate */
    struct sigcontext *m=&uc->uc_mcontext;
    m->r8=r->r8;m->r9=r->r9;m->r10=r->r10;m->r12=r->r12;m->r13=r->r13;m->r14=r->r14;m->r15=r->r15;
    m->rdi=r->rdi;m->rsi=r->rsi;m->rbp=r->rbp;m->rbx=r->rbx;m->rdx=r->rdx;m->rax=r->rax;
    m->rsp=r->rsp;m->rip=r->rip;m->eflags=r->eflags;
    m->rcx=r->rip;m->r11=r->eflags;            /* what syscall leaves there */
    m->cs=0x33;m->ss=0x2b;
    m->fpstate=fp;
    uc->uc_flags=0x6;                          /* UC_SIGCONTEXT_SS|UC_STRICT_RESTORE_SS */
    long nr=(long)(uint32_t)r->rax;
    unsigned long pc=r->rip;
#endif
    uc->uc_stack=(stack_t){.ss_sp=ss.ss_sp,.ss_flags=0,.ss_size=ss.ss_size};
    SIGSET_WORD(uc->uc_sigmask)=old;
    siginfo_t *si=arch_frame_info(uc);
    si->si_signo=SIGSYS;
    si->si_code=SYS_SECCOMP;
    si->si_errno=SHIM_TRAP_DATA;
    si->si_call_addr=(void *)pc;
    si->si_syscall=(int)nr;
    si->si_arch=ARCH_AUDIT;
    shim_direct_switch(arch_frame_sp(uc)&~15UL,direct_finish,uc);
}

/* -- finding the library ----------------------------------------------------------------- */

static long pread_all(long fd, void *buf, unsigned long n, long off) {
    unsigned long got=0;
    while(got<n) {
        long r=s4(pread64,fd,(char *)buf+got,n-got,off+(long)got);
        if(r==-EINTR) continue;
        if(r<0) return r;
        if(!r) break;
        got+=(unsigned long)r;
    }
    return (long)got;
}

/* The NT_GNU_BUILD_ID of the ELF behind fd, in id; its length, or 0. */
static int same_bytes(const void *a, const void *b, unsigned long n) {
    const unsigned char *x=a, *y=b;
    for(unsigned long i=0;i<n;i++) if(x[i]!=y[i]) return 0;
    return 1;
}
static unsigned build_id(long fd, unsigned char *id) {
    unsigned char head[4096];
    long n=pread_all(fd,head,sizeof(head),0);
    if(n<(long)sizeof(Elf64_Ehdr)) return 0;
    const Elf64_Ehdr *eh=(const Elf64_Ehdr *)head;
    if(eh->e_ident[0]!=0x7f || eh->e_ident[1]!='E' || eh->e_ident[2]!='L' || eh->e_ident[3]!='F' ||
       eh->e_ident[EI_CLASS]!=ELFCLASS64 || eh->e_phentsize!=sizeof(Elf64_Phdr)) return 0;
    if(eh->e_phoff+(unsigned long)eh->e_phnum*sizeof(Elf64_Phdr)>(unsigned long)n) return 0;
    const Elf64_Phdr *ph=(const Elf64_Phdr *)(head+eh->e_phoff);
    for(unsigned i=0;i<eh->e_phnum;i++) {
        if(ph[i].p_type!=PT_NOTE || ph[i].p_filesz>512) continue;
        unsigned char note[512];
        long k=pread_all(fd,note,ph[i].p_filesz,(long)ph[i].p_offset);
        for(long at=0;at+12<=k;) {
            uint32_t namesz, descsz, type;
            memcpy(&namesz,note+at,4);memcpy(&descsz,note+at+4,4);memcpy(&type,note+at+8,4);
            long name=at+12, desc=name+(long)((namesz+3)&~3U), next=desc+(long)((descsz+3)&~3U);
            if(next>k) break;
            if(type==NOTE_GNU_BUILD_ID && namesz==4 && same_bytes(note+name,"GNU",4) &&
               descsz>=8 && descsz<=SHIM_BUILD_ID_MAX) {
                memcpy(id,note+desc,descsz);
                return descsz;
            }
            at=next;
        }
    }
    return 0;
}

static const struct shim_known_lib *known(long fd, uint64_t size) {
    const struct shim_known_lib *pick=0;
    for(unsigned i=0;i<sizeof(known_libs)/sizeof(known_libs[0]) && !pick;i++)
        if(known_libs[i].size==size) pick=&known_libs[i];
    if(!pick && shim_patch_extra && shim_patch_extra->size==size) pick=shim_patch_extra;
    if(!pick) return 0;
    unsigned char id[SHIM_BUILD_ID_MAX];
    unsigned n=build_id(fd,id);
    if(n!=pick->id_len || !same_bytes(id,pick->id,n)) return 0;
    return pick;
}

/* -- rewriting ------------------------------------------------------------------------- */

#if defined(__aarch64__)
#define STUB_BEFORE 4UL                       /* mov x8,#nr */
#define STUB_AFTER 8UL                        /* svc, cmn */
static int stub_is(const unsigned char *p, unsigned nr) {
    uint32_t w[3];memcpy(w,p,12);
    return w[0]==(0xd2800008U|(nr<<5)) && w[1]==0xd4000001U && w[2]==0xb140041fU;
}
static int branch_fits(unsigned long from, unsigned long to) {
    long d=(long)to-(long)from;
    return d>=-(128L<<20) && d<(128L<<20);
}
/* at: the svc, which becomes b slot. */
static void stub_write(unsigned char *p, unsigned long at, unsigned long slot) {
    uint32_t b=0x14000000U|((uint32_t)(((long)slot-(long)at)>>2)&0x3ffffffU);
    memcpy(p+4,&b,4);
}
static void slot_write(unsigned char *s, unsigned nr, unsigned long ret) {
    (void)nr;
    const uint32_t code[4]={0x58000091U,0x580000b0U,0xd61f0200U,0xd503201fU};
    uint64_t lit[2]={ret,(uint64_t)(unsigned long)shim_direct_entry};
    memcpy(s,code,16);memcpy(s+16,lit,16);
}
#define RET_AFTER 4UL                         /* past the svc */
#else
#define STUB_BEFORE 5UL                       /* mov $nr,%eax */
#define STUB_AFTER 2UL                        /* syscall */
static int stub_is(const unsigned char *p, unsigned nr) {
    uint32_t v;memcpy(&v,p+1,4);
    return p[0]==0xb8 && v==nr && p[5]==0x0f && p[6]==0x05;
}
static int branch_fits(unsigned long from, unsigned long to) {
    long d=(long)to-(long)from;
    return d>-(1L<<31)+64 && d<(1L<<31)-64;
}
/* at: the syscall; the mov before it becomes jmp slot. */
static void stub_write(unsigned char *p, unsigned long at, unsigned long slot) {
    int32_t rel=(int32_t)((long)slot-(long)at);
    p[0]=0xe9;memcpy(p+1,&rel,4);
    p[5]=0xeb;p[6]=0xf9;                      /* jmp back onto the jmp: a rewind lands here */
}
static void slot_write(unsigned char *s, unsigned nr, unsigned long ret) {
    uint64_t entry=(uint64_t)(unsigned long)shim_direct_entry;
    memset(s,0xcc,SLOT);
    s[0]=0xb8;memcpy(s+1,&nr,4);
    s[5]=0x49;s[6]=0xbb;memcpy(s+7,&ret,8);
    s[15]=0x48;s[16]=0xb9;memcpy(s+17,&entry,8);
    s[25]=0xff;s[26]=0xe1;
}
#define RET_AFTER 2UL
#endif

static unsigned long hex_at(const char **p, const char *end) {
    unsigned long v=0;
    for(;*p<end;(*p)++) {
        char c=**p;
        unsigned d=c>='0' && c<='9'?(unsigned)(c-'0'):c>='a' && c<='f'?(unsigned)(c-'a'+10):16;
        if(d>15) break;
        v=v<<4|d;
    }
    return v;
}
/* The free page nearest the mapping that both its ends can branch to, from the holes in
 * /proc/self/maps; taken with MAP_FIXED_NOREPLACE, so a race only costs a retry. */
static unsigned long slots_near(unsigned long addr, unsigned long len) {
    for(unsigned attempt=0;attempt<4;attempt++) {
        long fd=s4(openat,AT_FDCWD_,"/proc/self/maps",O_RDONLY|O_CLOEXEC,0);
        if(fd<0) return 0;
        char buf[4096];
        unsigned long have=0, prev=0x10000UL, best=0, best_d=~0UL;
        for(;;) {
            long n=s3(read,fd,buf+have,sizeof(buf)-have);
            if(n==-EINTR) continue;
            if(n<=0) break;
            have+=(unsigned long)n;
            unsigned long used=0;
            for(;;) {
                const char *line=buf+used, *end=buf+have, *nl=line;
                while(nl<end && *nl!='\n') nl++;
                if(nl==end) break;
                const char *q=line;
                unsigned long lo=hex_at(&q,nl);
                if(q<nl && *q=='-') q++;
                unsigned long hi=hex_at(&q,nl);
                /* The hole [prev, lo): its top page below the mapping, its bottom one above. */
                if(lo>prev+PAGE) {
                    unsigned long c=lo<=addr?lo-PAGE:prev>=addr+len?prev:0;
                    if(c && branch_fits(c,addr) && branch_fits(c,addr+len)) {
                        unsigned long d=c<addr?addr-c:c-addr;
                        if(d<best_d) { best=c; best_d=d; }
                    }
                }
                if(hi>prev) prev=hi;
                used=(unsigned long)(nl+1-buf);
            }
            for(unsigned long i=used;i<have;i++) buf[i-used]=buf[i];
            have-=used;
        }
        s1(close,fd);
        if(!best) return 0;
        long r=s6(mmap,best,PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE_,-1,0);
        if(!bad(r) && (unsigned long)r==best) return best;
        if(!bad(r)) s2(munmap,r,PAGE);        /* a kernel without NOREPLACE took it as a hint */
    }
    return 0;
}

struct shim_patch_report shim_patch_last;

static int flush(unsigned long page, const unsigned char *copy, long prot) {
    /* The linker's protection for the copy, which is anonymous: no execmod. */
    long r=s6(mmap,page,PAGE,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(bad(r)) return 0;
    memcpy((void *)page,copy,PAGE);
    if(s3(mprotect,page,PAGE,prot)) return 0;
    arch_icache_sync((void *)page,PAGE);
    return 1;
}

void shim_patch_mapped(long fd, unsigned long addr, unsigned long len, long prot, long off) {
    if(!(prot&PROT_EXEC) || !len || off<0) return;
#if APPOS_SYSCALL_STATS
    if(shim_syscall_stats && (shim_syscall_stats->flags&SHIM_STATS_F_NO_REWRITE)) return;
#endif
    struct stat st;
    if(s2(fstat,fd,&st) || (st.st_mode&0170000)!=0100000) return;
    const struct shim_known_lib *k=known(fd,(uint64_t)st.st_size);
    if(!k) return;
    unsigned long end=addr+len, slots=0, used=0, page=0;
    unsigned patched=0, skipped=0, pending=0;
    unsigned char copy[PAGE];
    int have=0;
    for(unsigned i=0;i<k->n;i++) {
        const struct shim_patch_site *s=&k->sites[i];
        if(s->off<(unsigned long)off+STUB_BEFORE) continue;
        unsigned long at=addr+(s->off-(unsigned long)off);
        if(at+STUB_AFTER>end) continue;
        unsigned long first=(at-STUB_BEFORE)&~(PAGE-1);
        if(!rewritten(s->nr) || !always_trapped(s->nr)) continue;
        if(first!=((at+STUB_AFTER-1)&~(PAGE-1))) { skipped++; continue; }
        if(have && first!=page) {
            if(!flush(page,copy,prot)) skipped+=pending; else patched+=pending;
            have=0;pending=0;
        }
        if(!have) {
            long got=pread_all(fd,copy,PAGE,off+(long)(first-addr));
            if(got<=0) { skipped++; continue; }
            if(got<(long)PAGE) memset(copy+got,0,PAGE-(unsigned long)got);
            page=first;have=1;
        }
        unsigned char *p=copy+(at-STUB_BEFORE-page);
        if(!stub_is(p,s->nr)) { skipped++; continue; }
        if(!slots && !(slots=slots_near(addr,len))) { skipped++; continue; }
        if(used+SLOT>PAGE) { skipped++; continue; }
        slot_write((unsigned char *)(slots+used),s->nr,at+RET_AFTER);
        stub_write(p,at,slots+used);
        used+=SLOT;
        pending++;
    }
    if(have) { if(flush(page,copy,prot)) patched+=pending; else skipped+=pending; }
    if(slots) {
        s3(mprotect,slots,PAGE,PROT_READ|PROT_EXEC);
        arch_icache_sync((void *)slots,PAGE);
    }
    shim_patch_last=(struct shim_patch_report){.addr=addr,.patched=patched,.skipped=skipped,.slots=slots};
}
