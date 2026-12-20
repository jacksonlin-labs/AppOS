/* M3-03 单点用例：模拟 zygote forkSystemServer 的 fork + specialize，逐步回读。
 * 不走 init，不算启动线证据。Guest calls run through the shim and real service;
 * only the runner writes stdout JSON. Child failure codes identify each check. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS_REC_ (1UL<<14)
#define MS_SLAVE_ (1UL<<19)
#define CAP_VERSION_3 0x20080522
#define TEXT_CAP 8192
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WTERMSIG(s) ((s)&127)

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define g0(n) gc(n,0,0,0,0)

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(page+(stub_call6-stub_start));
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
    /* m2_07_procattr's setup(1): image attach supplies the guest /proc attributes
     * and initial u:r:kernel:s0 context. No SELinux policy load is needed there. */
    if(shim_service_attach_image()) return 93;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}

static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;
    long r;
    do r=gc(wait4,pid,&status,0,0); while(r==-EINTR);
    if(r!=pid) return 200;
    return WIFEXITED(status)?(int)WEXITSTATUS(status):210+WTERMSIG(status);
}

static long read_text(const char *path, char *out, size_t cap) {
    long fd=gc(openat,AT_FDCWD_,path,O_RDONLY,0);
    if(fd<0) return fd;
    size_t n=0;
    for(;;) {
        if(n==cap-1) { gc(close,fd,0,0,0); return -E2BIG; }
        long r=gc(read,fd,out+n,cap-1-n,0);
        if(r==-EINTR) continue;
        if(r<0) { gc(close,fd,0,0,0); return r; }
        if(!r) break;
        n+=(size_t)r;
    }
    out[n]=0;
    gc(close,fd,0,0,0);
    return (long)n;
}
static const char *field(const char *text, const char *key) {
    size_t n=slen(key);
    for(const char *p=text;*p;) {
        size_t i=0;
        while(i<n && p[i]==key[i]) i++;
        if(i==n && p[n]==':') {
            p+=n+1;
            while(*p=='\t' || *p==' ') p++;
            return p;
        }
        while(*p && *p!='\n') p++;
        if(*p) p++;
    }
    return "";
}
static int same(const char *value, const char *want) {
    while(*want) if(*value++!=*want++) return 0;
    return *value=='\n' || !*value;
}
/* Like m2_07's CTX: the read must include exactly the context and its NUL. */
static int context_is(const char *want) {
    char text[256];
    long n=read_text("/proc/self/attr/current",text,sizeof(text));
    return n==(long)slen(want)+1 && equal(text,want);
}
static long put(const char *path, const char *text) {
    long fd=gc(openat,AT_FDCWD_,path,O_WRONLY,0);
    if(fd<0) return fd;
    long r=gc(write,fd,text,slen(text),0);
    gc(close,fd,0,0,0);
    return r;
}
static long mount_link(char *out, size_t cap) {
    long n=gc(readlinkat,AT_FDCWD_,"/proc/self/ns/mnt",out,cap-1);
    if(n<=0 || n>=(long)cap-1) return -EIO;
    out[n]=0;
    return n;
}

struct cap_header { uint32_t version; int pid; };
struct cap_data { uint32_t effective, permitted, inheritable; };
/* system_server's twelve capabilities, including the two in the high word. */
static const uint64_t server_caps=(1ULL<<5)|(1ULL<<12)|(1ULL<<10)|(1ULL<<11)
    |(1ULL<<13)|(1ULL<<16)|(1ULL<<23)|(1ULL<<19)|(1ULL<<25)|(1ULL<<26)
    |(1ULL<<35)|(1ULL<<36);
static int caps_are(const struct cap_data data[2], uint64_t eff, uint64_t prm, uint64_t inh) {
    for(unsigned i=0;i<2;i++) {
        if(data[i].effective!=(uint32_t)(eff>>(32*i))
           || data[i].permitted!=(uint32_t)(prm>>(32*i))
           || data[i].inheritable!=(uint32_t)(inh>>(32*i))) return 0;
    }
    return 1;
}
static void hex_caps(char out[17], uint64_t caps) {
    for(unsigned i=0;i<16;i++) out[i]="0123456789abcdef"[(caps>>(60-4*i))&15];
    out[16]=0;
}
static int uids_are_1000(void) {
    unsigned ids[3]={0,0,0};
    return !gc(getresuid,&ids[0],&ids[1],&ids[2],0)
        && ids[0]==1000 && ids[1]==1000 && ids[2]==1000;
}

CASE(m3_03_specialize) {
    int r=setup(); if(r) return r;
    if(gc(unshare,CLONE_NEWNS,0,0,0)) return 1;
    if(gc6(mount,0,"/",0,MS_REC_|MS_SLAVE_,0,0)) return 2;
    char parent_mnt[128], parent_ctx[256];
    if(mount_link(parent_mnt,sizeof(parent_mnt))<0) return 3;
    long ctx_len=read_text("/proc/self/attr/current",parent_ctx,sizeof(parent_ctx));
    if(ctx_len!=(long)sizeof("u:r:kernel:s0") || !equal(parent_ctx,"u:r:kernel:s0")) return 4;
    long pid=gfork();
    if(pid<0) return 5;
    if(!pid) {
        char text[TEXT_CAP];
        /* a: keep permitted capabilities when all three root uids are dropped. */
        if(gc(prctl,PR_SET_KEEPCAPS,1,0,0)) die(10);
        if(gc(prctl,PR_GET_KEEPCAPS,0,0,0)!=1) die(11);

        /* b: only inheritable changes here; permitted/effective remain intact. */
        struct cap_header h={CAP_VERSION_3,0};
        struct cap_data data[2], out[2];
        if(gc(capget,&h,data,0,0)) die(12);
        uint64_t initial_eff=(uint64_t)data[0].effective|((uint64_t)data[1].effective<<32);
        uint64_t initial_prm=(uint64_t)data[0].permitted|((uint64_t)data[1].permitted<<32);
        data[0].inheritable=(uint32_t)server_caps;
        data[1].inheritable=(uint32_t)(server_caps>>32);
        if(gc(capset,&h,data,0,0)) die(13);
        if(gc(capget,&h,out,0,0) || !caps_are(out,initial_eff,initial_prm,server_caps)) die(14);

        /* c: dropping the bounding set does not drop already held capabilities. */
        for(long cap=0;cap<=40;cap++) if(gc(prctl,PR_CAPBSET_DROP,cap,0,0)) die(15);
        if(gc(prctl,PR_CAPBSET_DROP,41,0,0)!=-EINVAL) die(16);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"CapBnd"),"0000000000000000")) die(17);
        if(gc(prctl,PR_CAPBSET_READ,5,0,0)!=0) die(18);

        /* d: the supplied group list is already in kernel sort order. */
        static const unsigned groups[]={1001,1002,1003,1004,1005,1006,1007,1008,1009,
            1010,1018,1021,1023,1024,1032,1065,3001,3002,3003,3005,3006,3007,3009,3010,3011,3012};
        unsigned got[sizeof(groups)/sizeof(groups[0])];
        const unsigned count=sizeof(groups)/sizeof(groups[0]);
        if(gc(setgroups,count,groups,0,0)) die(19);
        if(gc(getgroups,0,0,0,0)!=count || gc(getgroups,count,got,0,0)!=count) die(20);
        for(unsigned i=0;i<count;i++) if(got[i]!=groups[i]) die(21);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"Groups"),"1001 1002 1003 1004 1005 1006 1007 1008 1009 "
                    "1010 1018 1021 1023 1024 1032 1065 3001 3002 3003 3005 3006 3007 3009 3010 3011 3012 ")) die(22);

        /* e: CORE passes through to the host. Change only its soft limit within
         * the existing hard limit, so no host CAP_SYS_RESOURCE is required. */
        unsigned long lim[2], back[2];
        if(gc(prlimit64,0,RLIMIT_CORE,0,lim)) die(23);
        lim[0]=lim[0]?0:(lim[1]?1:0);
        if(gc(setrlimit,RLIMIT_CORE,lim,0,0)) die(24);
        if(gc(getrlimit,RLIMIT_CORE,back,0,0) || back[0]!=lim[0] || back[1]!=lim[1]) die(25);
        back[0]=back[1]=0;
        if(gc(prlimit64,0,RLIMIT_CORE,0,back) || back[0]!=lim[0] || back[1]!=lim[1]) die(26);

        /* f: real, effective, saved and filesystem gids all move together. */
        if(gc(setresgid,1000,1000,1000,0)) die(27);
        unsigned gids[3]={0,0,0};
        if(gc(getresgid,&gids[0],&gids[1],&gids[2],0)
           || gids[0]!=1000 || gids[1]!=1000 || gids[2]!=1000) die(28);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"Gid"),"1000\t1000\t1000\t1000")) die(29);

        /* g: the guest filter is emulated; the production shim filter stays on. */
        struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
        struct { unsigned short len; const void *filter; } prog={1,&allow};
        if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) die(30);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"Seccomp"),"2")) die(31);

        /* h: neither saved root nor CAP_SETUID remains available. */
        if(gc(setresuid,1000,1000,1000,0)) die(32);
        if(!uids_are_1000()) die(33);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"Uid"),"1000\t1000\t1000\t1000")) die(34);
        if(gc(setresuid,0,0,0,0)!=-EPERM) die(35);
        if(!uids_are_1000()) die(36);
        if(gc(setuid,0,0,0,0)!=-EPERM) die(37);
        if(!uids_are_1000()) die(38);

        /* i: restore effective from kept permitted, then permanently narrow it. */
        for(unsigned i=0;i<2;i++) {
            data[i].effective=data[i].permitted=data[i].inheritable=(uint32_t)(server_caps>>(32*i));
        }
        if(gc(capset,&h,data,0,0)) die(39);
        if(gc(capget,&h,out,0,0) || !caps_are(out,server_caps,server_caps,server_caps)) die(40);
        char hex[17]; hex_caps(hex,server_caps);
        if(read_text("/proc/self/status",text,sizeof(text))<=0
           || !same(field(text,"CapEff"),hex) || !same(field(text,"CapPrm"),hex)) die(41);
        data[0].permitted|=1U<<21; /* CAP_SYS_ADMIN is outside the final permitted set. */
        if(gc(capset,&h,data,0,0)!=-EPERM) die(42);
        if(gc(capget,&h,out,0,0) || !caps_are(out,server_caps,server_caps,server_caps)) die(43);

        /* j: setcon, then a separate open/read with the NUL that getcon expects. */
        static const char context[]="u:r:system_server:s0";
        if(put("/proc/self/attr/current",context)!=(long)sizeof(context)-1) die(44);
        if(!context_is(context)) die(45);

        /* k: Linux requires CAP_SYS_ADMIN for CLONE_NEWNS. storage.rs::ns_unshare
         * calls identity::capable, which tests cred.cap_eff (cred.rs::capable).
         * The final set above excludes bit 21, so success here would be a bug. */
        if(gc(unshare,CLONE_NEWNS,0,0,0)!=-EPERM) die(46);
        char child_mnt[128];
        if(mount_link(child_mnt,sizeof(child_mnt))<0 || !equal(child_mnt,parent_mnt)) die(47);

        /* l: one fresh whole status snapshot must retain the combined state. */
        if(read_text("/proc/self/status",text,sizeof(text))<=0) die(48);
        if(!same(field(text,"Uid"),"1000\t1000\t1000\t1000")) die(49);
        if(!same(field(text,"Gid"),"1000\t1000\t1000\t1000")) die(50);
        if(!same(field(text,"CapBnd"),"0000000000000000")) die(51);
        if(!same(field(text,"Seccomp"),"2")) die(52);
        if(!context_is(context)) die(53);
        die(0);
    }
    int code=child_code(pid);
    if(code) return code;
    if(g0(getuid)!=0 || g0(geteuid)!=0) return 6;
    if(!context_is(parent_ctx)) return 7;
    char after_mnt[128];
    if(mount_link(after_mnt,sizeof(after_mnt))<0 || !equal(after_mnt,parent_mnt)) return 8;
    return 0;
}
