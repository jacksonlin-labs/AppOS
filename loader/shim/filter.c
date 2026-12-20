#include "shim/shim.h"
#include "boot.h"

static unsigned emit(struct sock_filter *b, unsigned i, unsigned short code,
                     unsigned char jt, unsigned char jf, unsigned k) {
    b[i]=(struct sock_filter){code,jt,jf,k}; return i+1;
}

/* M6-16 (CR M5-06-2, M5-06 review 1): the loader's text runs every call untrapped, and a
 * guest shares the address space, so it can run the loader's own svc (or syscall) with
 * registers of its choosing: a gadget the IP window cannot tell from the shim. No trap
 * applies there; the filter itself must answer. socket(AF_INET or AF_INET6) is the one
 * call the shim never makes for itself since M6-02 (stand-ins are AF_UNIX, the relay's
 * sockets are the service's, a process without this filter), so from the window it is
 * EACCES, what M5-06 answered every guest, before the window's ALLOW. The family is an
 * int: the low half decides, as in the kernel. Outside the window the trap list has it.
 *
 * APPOS_TEST builds keep it open unless a case closes it (shim_test_text_inet = 0): the
 * cases model the App's own sockets with the loader's svc after installing the filter
 * (m6_04, m6_05). A release or debug App's loader always has it closed. */
#ifdef APPOS_TEST
int shim_test_text_inet=1;
#define TEXT_INET_CLOSED (!__atomic_load_n(&shim_test_text_inet,__ATOMIC_RELAXED))
#else
#define TEXT_INET_CLOSED 1
#endif
#define AF_INET_ 2
#define AF_INET6_ 10

/* A foreign arch means numbers we cannot interpret, so it dies. The IP halves
 * are compared separately; the caller guarantees one 4 GiB window. */
static unsigned prefix(struct sock_filter *b, unsigned long lo, unsigned long hi) {
    unsigned i=0;
    i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,arch));
    i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,1,0,ARCH_AUDIT);
    i=emit(b,i,BPF_RET|BPF_K,0,0,SECCOMP_RET_KILL_PROCESS);
    if(TEXT_INET_CLOSED) {
        /* 11 instructions; every jump out lands on the window's check below. */
        i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,nr));
        i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,0,9,__NR_socket);
        i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,args));
        i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,1,0,AF_INET_);
        i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,0,6,AF_INET6_);
        i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,instruction_pointer)+4);
        i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,0,4,(unsigned)(lo>>32));
        i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,instruction_pointer));
        i=emit(b,i,BPF_JMP|BPF_JGE|BPF_K,0,2,(unsigned)lo);
        i=emit(b,i,BPF_JMP|BPF_JGE|BPF_K,1,0,(unsigned)hi);
        i=emit(b,i,BPF_RET|BPF_K,0,0,SECCOMP_RET_ERRNO|(EACCES&SECCOMP_RET_DATA));
    }
    i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,instruction_pointer)+4);
    i=emit(b,i,BPF_JMP|BPF_JEQ|BPF_K,0,4,(unsigned)(lo>>32));
    i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,instruction_pointer));
    i=emit(b,i,BPF_JMP|BPF_JGE|BPF_K,0,2,(unsigned)lo);
    i=emit(b,i,BPF_JMP|BPF_JGE|BPF_K,1,0,(unsigned)hi);
    i=emit(b,i,BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW);
    i=emit(b,i,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,nr));
    return i;
}

#define ARG_LO(n) ((unsigned)offsetof(struct seccomp_data,args)+8U*(n))
#define TRAP_ACTION (SECCOMP_RET_TRAP|SHIM_TRAP_DATA)
#define MAX_ENTRY_INSNS 7U

static unsigned emit_trap_reload(struct sock_filter *b, unsigned n) {
    n=emit(b,n,BPF_RET|BPF_K,0,0,TRAP_ACTION);
    return emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,offsetof(struct seccomp_data,nr));
}

/* Every path that does not return leaves the syscall number in A. */
static unsigned emit_entry(struct sock_filter *b, unsigned n, unsigned entry) {
    unsigned nr=entry&0xffff, cond=entry>>16;
    if(!cond) {
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,1,nr);
        return emit(b,n,BPF_RET|BPF_K,0,0,TRAP_ACTION);
    }
    /* These arguments are ints, whose high half the kernel never reads. Falling
     * through reloads the number, so one call can have several entries. */
    if(cond&0x8000) {
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,4,nr);
        n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO((cond>>12)&7));
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,1,cond&0xfff);
        return emit_trap_reload(b,n);
    }
    if(cond>=0x30) {
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,4,nr);
        n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO(cond&0xf));
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,1,0,0xffffffffU);
        return emit_trap_reload(b,n);
    }
    if(cond>=0x10) {
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,5,nr);
        n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO(cond&0xf));
        n=emit(b,n,BPF_JMP|BPF_JGE|BPF_K,0,2,cond>=0x20?SHIM_VFD_BAND:SHIM_FD_BASE);
        n=emit(b,n,BPF_JMP|BPF_JGT|BPF_K,1,0,SHIM_FD_TOP);
        return emit_trap_reload(b,n);
    }
    if(cond==SHIM_TRAP_PRCTL_SECCOMP>>16) {
        /* prctl's option is an int: the kernel never reads the high half. */
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,5,nr);
        n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO(0));
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,1,0,PR_SET_SECCOMP);
        n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,1,PR_GET_SECCOMP);
        n=emit(b,n,BPF_RET|BPF_K,0,0,TRAP_ACTION);
        return emit(b,n,BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW);
    }
    /* A zero argument falls through like the forms above, so a call can trap when
     * any of several arguments is set (ppoll: fds or a mask, M3-15). */
    n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,6,nr);
    n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO(cond-1));
    n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,0,2,0);
    n=emit(b,n,BPF_LD|BPF_W|BPF_ABS,0,0,ARG_LO(cond-1)+4);
    n=emit(b,n,BPF_JMP|BPF_JEQ|BPF_K,1,0,0);
    return emit_trap_reload(b,n);
}

long shim_install_filter(const struct shim_config *cfg) {
    unsigned long lo=(unsigned long)__text_start, hi=(unsigned long)__text_end;
    if(cfg->trap_count>SHIM_MAX_TRAP_NRS || (lo>>32)!=(hi>>32)) return -EINVAL;
    struct sock_filter b[BPF_MAXINSNS];
    unsigned n=prefix(b,lo,hi);
    for(unsigned k=0;k<cfg->trap_count;k++) {
        if(n+MAX_ENTRY_INSNS+1>BPF_MAXINSNS) return -EINVAL;
        n=emit_entry(b,n,cfg->trap_nrs[k]);
    }
    n=emit(b,n,BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW);
    struct sock_fprog p={(unsigned short)n,b};
    long r=s3(seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC,&p);
    /* A positive return is the TID that blocked TSYNC, not success. */
    return r>0?-ESRCH:r;
}

long shim_install(const struct shim_config *cfg) {
    /* App processes lack NO_NEW_PRIVS by default (zygote keeps it off). */
    long r=s5(prctl,PR_SET_NO_NEW_PRIVS,1,0,0,0);
    if(r) return r;
    r=shim_install_filter(cfg);
    return r?r:shim_arm();
}
