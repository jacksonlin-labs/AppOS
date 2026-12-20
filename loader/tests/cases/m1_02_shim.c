/* Runs unchanged on the x86_64 loop and on devices; only device runs under
 * enforcing count as fence evidence. Traps come from an anonymous RX page. */
#include "shim/shim.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE passes boot to every case */

/* Last observation, written by fast paths on the altstack. */
static volatile long seen_nr, seen_reg_nr, seen_arg0, seen_pc;
static volatile unsigned seen_data, seen_arch;
static volatile unsigned long seen_call, seen_sp;
static volatile int depth, inner_ok;
static foreign_fn foreign;

static const unsigned nrs[]={__NR_getppid,__NR_uname,__NR_sysinfo};
static const struct shim_config cfg={nrs,sizeof(nrs)/sizeof(nrs[0])};

/* JSONL info line: same schema as the runner, which owns result lines. */
static void note(const char *check, const char *key, const char *val, long a, long b) {
    char line[512], *p=line;
    const char *parts[]={"{\"check\":\"",check,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"",key,"\":\"",val,"\""};
    for(unsigned i=0;i<sizeof(parts)/sizeof(parts[0]);i++) for(const char *s=parts[i];*s;s++) *p++=*s;
    long nums[2]={a,b}; const char *names[2]={",\"a\":",",\"b\":"};
    for(unsigned i=0;i<2;i++) {
        for(const char *s=names[i];*s;s++) *p++=*s;
        unsigned long v=(unsigned long)nums[i]; char d[24]; unsigned n=0;
        if(nums[i]<0) { *p++='-'; v=0UL-v; }
        do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
        while(n) *p++=d[--n];
    }
    *p++='}'; *p++='}'; *p++='\n';
    writeall(1,line,(size_t)(p-line));
}

static long record(struct shim_call *c) {
    volatile int marker=0;
    seen_nr=c->nr; seen_reg_nr=c->reg_nr; seen_arg0=c->args[0];
    seen_data=c->data; seen_arch=c->arch; seen_call=c->call_addr;
    seen_pc=(long)UC_PC(c->uc); seen_sp=(unsigned long)&marker;
    return MAGIC;
}
static long nested_inner(struct shim_call *c) { inner_ok=depth==1; return record(c); }
static long nested_outer(struct shim_call *c) {
    if(depth) return -1;
    depth=1;
    long r=foreign(__NR_uname,0,0);
    depth=0;
    return r==MAGIC?MAGIC+c->args[0]:-2;
}

static int setup(void) {
    foreign=foreign_page();
    if(!foreign) return 90;
    if(shim_install(&cfg)) return 91;
    return shim_set_fast(__NR_getppid,record)?92:0;
}

CASE(m1_02_install_state) {
    const char selinux[]="/proc/self/attr/current";
    char context[128]="unavailable";
    readfile(selinux,context,sizeof(context));
    for(char *p=context;*p;p++) if(*p=='\n'||*p=='"') *p=0;
    note("m1_02_install_state","selinux_context",context,s5(prctl,PR_GET_SECCOMP,0,0,0,0),0);

    struct shim_config too_many={nrs,SHIM_MAX_TRAP_NRS+1};
    if(shim_install_filter(&too_many)!=-EINVAL) return 1;
    int r=setup(); if(r) return r;
    if(s5(prctl,PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return 2;
    if(s5(prctl,PR_GET_SECCOMP,0,0,0,0)!=2) return 3;
    struct __kernel_sigaction a;
    if(s4(rt_sigaction,SIGSYS,0,&a,8)) return 4;
    unsigned long want=SA_SIGINFO|SA_NODEFER|SA_ONSTACK|SA_RESTORER;
    if((a.sa_flags&want)!=want) return 5;
    if((unsigned long)a.sa_handler<(unsigned long)__text_start ||
       (unsigned long)a.sa_handler>=(unsigned long)__text_end) return 6;
    if(a.sa_restorer!=signal_restorer) return 7;
    stack_t st;
    if(s2(sigaltstack,0,&st) || st.ss_flags || st.ss_size!=SHIM_ALTSTACK_SIZE) return 8;
    return 0;
}

CASE(m1_02_trap_rewrites_return) {
    int r=setup(); if(r) return r;
    stack_t st; if(s2(sigaltstack,0,&st)) return 1;
    long got=foreign(__NR_getppid,0x1111,0);
    /* Stub layout: nr shuffles, svc/syscall, then a ret of 4 or 1 bytes. */
    long expected=FOREIGN_SVC_STUB_LEN-(SYSCALL_INSN_LEN==4?4:1);
    long offset=(long)seen_call-(long)foreign;
    note("m1_02_trap_rewrites_return","fields","a=si_errno,b=call_addr_minus_stub",seen_data,offset);
    if(got!=MAGIC) return 2;
    if(seen_nr!=__NR_getppid || seen_reg_nr!=__NR_getppid) return 3;
    if(seen_data!=SHIM_TRAP_DATA) return 4;
    if(seen_arch!=ARCH_AUDIT) return 5;
    if(offset!=expected) return 6;
    if((unsigned long)seen_pc!=seen_call) return 7;
    if(seen_arg0!=0x1111) return 8;
    if(seen_sp<(unsigned long)st.ss_sp || seen_sp>=(unsigned long)st.ss_sp+st.ss_size) return 9;
    if(shim_stats.traps!=1) return 10;
    return 0;
}

CASE(m1_02_exempt_text_passes) {
    long real=s0(getppid);
    int r=setup(); if(r) return r;
    if(s0(getppid)!=real) return 1;
    if(shim_stats.traps) return 2;
    if(foreign(__NR_getppid,0,0)!=MAGIC) return 3;
    return shim_stats.traps==1?0:4;
}

CASE(m1_02_unlisted_passes) {
    long real=s0(getpid);
    int r=setup(); if(r) return r;
    if(foreign(__NR_getpid,0,0)!=real) return 1;
    return shim_stats.traps?2:0;
}

CASE(m1_02_listed_without_fast_path) {
    int r=setup(); if(r) return r;
    if(foreign(__NR_sysinfo,0,0)!=-ENOSYS) return 1;
    return shim_stats.traps==1?0:2;
}

CASE(m1_02_nested_trap) {
    int r=setup(); if(r) return r;
    if(shim_set_fast(__NR_getppid,nested_outer) || shim_set_fast(__NR_uname,nested_inner)) return 1;
    if(foreign(__NR_getppid,7,0)!=MAGIC+7) return 2;
    if(!inner_ok) return 3;
    return shim_stats.traps==2?0:4;
}

CASE(m1_02_kill_sigsys_keeps_registers) {
    int r=setup(); if(r) return r;
    /* A rewrite would turn this kill's 0 into -ENOSYS. */
    if(s2(kill,s0(getpid),SIGSYS)) return 1;
    if(shim_stats.spurious!=1) return 2;
    return shim_stats.traps?3:0;
}

CASE(m1_02_arm_unblocks_sigsys) {
    unsigned long sigsys=1UL<<(SIGSYS-1), mask=0;
    if(s4(rt_sigprocmask,SIG_BLOCK,&sigsys,0,8)) return 1;
    int r=setup(); if(r) return r;
    if(s4(rt_sigprocmask,SIG_BLOCK,0,&mask,8)) return 2;
    if(mask&sigsys) return 3;
    return foreign(__NR_getppid,0,0)==MAGIC?0:4;
}

CASE(m1_02_default_config) {
    if(shim_install(&shim_default_config)) return 1;
    foreign=foreign_page();
    return foreign && foreign(__NR_getpid,0,0)==s0(getpid)?0:2;
}

CASE(m1_02_trap_cost) {
    int r=setup(); if(r) return r;
    enum { N=2000 };
    uint64_t start=now();
    for(int i=0;i<N;i++) if(foreign(__NR_getppid,0,0)!=MAGIC) return 1;
    note("m1_02_trap_cost","unit","a=ns_per_trap,b=iterations",(long)((now()-start)/N),N);
    return 0;
}
