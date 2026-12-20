/* selinuxfs and the process contexts (M2-07), from guest stubs under the production
 * filters, against the real service. Every write is checked by what the next read, map
 * or exec shows, not by its return value alone. Protocol and state only: the fence is
 * the device runs' business. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/android/binder.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MNT "/sys/fs/selinux"
#define SELINUX_MAGIC_ 0xf97cff8cUL
#define ST_RDONLY_ 1
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WTERMSIG(s) ((s)&127)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define DIE_UNLESS(n,cond) do { if(!(cond)) die(n); } while(0)
#define POLICY_SIZE (1536*1024)        /* past the service's 1 MiB per round */

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define g0(n) gc(n,0,0,0,0)

static int stubs_load(void) {
    char *p=anon(PAGE); if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start); memcpy(p,stub_start,n); arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    return 0;
}
/* The production filter and the test call: an exec's SEC_EXEC and ID_EXEC are made
 * by the shim inside its handler, and private numbers do not pass the filter. */
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config test_config;
static const struct shim_config *config(void) {
    unsigned n=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,n*sizeof(test_nrs[0]));
    test_nrs[n++]=(unsigned)APPOS_NR_TEST;
    test_config.trap_nrs=test_nrs;
    test_config.trap_count=n;
    return &test_config;
}
static int setup(int image) {
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(config())) return 92;
    if(image?shim_service_attach_image():shim_service_attach()) return 93;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}

static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0; long r;
    do r=gc(wait4,pid,&status,0,0); while(r==-EINTR);
    if(r!=pid) return 200;
    return WIFEXITED(status)?(int)WEXITSTATUS(status):210+WTERMSIG(status);
}
static int same(const void *a, const void *b, size_t n) {
    const unsigned char *x=a,*y=b; for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0; return 1;
}
static int contains(const char *s, long n, const char *t) {
    size_t len=slen(t); for(long i=0;i+(long)len<=n;i++) if(same(s+i,t,len)) return 1; return 0;
}
static long open_(const char *p, long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
/* The whole file, as one read: what libselinux does. */
static long text(const char *p, char *out, size_t size) {
    long f=open_(p,O_RDONLY); if(f<0) return f;
    long n=gc(read,f,out,size,0); gc(close,f,0,0,0); return n;
}
static int text_is(const char *p, const char *want, size_t len) {
    char b[256]; long n=text(p,b,sizeof(b)); return n==(long)len && same(b,want,len);
}
#define IS(p,lit) text_is(p,lit,sizeof(lit)-1)
/* A context as the kernel reads it out: with its NUL. */
#define CTX(p,lit) text_is(p,lit,sizeof(lit))
static long put(const char *p, const void *data, size_t len) {
    long f=open_(p,O_WRONLY); if(f<0) return f;
    long n=gc(write,f,data,len,0); gc(close,f,0,0,0); return n;
}
#define PUT(p,lit) put(p,lit,sizeof(lit)-1)
/* Write, then read the answer on the same fd: a selinuxfs transaction. */
static long ask(const char *node, const char *q, char *out, size_t size) {
    long f=open_(node,O_RDWR); if(f<0) return f;
    long n=gc(write,f,q,slen(q),0);
    if(n==(long)slen(q)) { memset(out,0,size); n=gc(read,f,out,size-1,0); }
    gc(close,f,0,0,0); return n;
}

struct kstatfs_ { long type, bsize; uint64_t blocks, bfree, bavail, files, ffree; int fsid[2]; long namelen, frsize, flags, spare[4]; };
static long statfs_(const char *p, struct kstatfs_ *s) { return gc(statfs,p,s,0,0); }
static long mount_(void) { return gc6(mount,"selinuxfs",MNT,"selinuxfs",0,0,0); }

/* Policy bytes as a load writes them: the magic, then anything. */
static unsigned char *policy_blob(size_t size, unsigned seed) {
    unsigned char *p=anon(size); if(bad((long)p)) return 0;
    for(size_t i=0;i<size;i++) p[i]=(unsigned char)(i*31+seed);
    p[0]=0x8c; p[1]=0xff; p[2]=0x7c; p[3]=0xf9;
    return p;
}
static long load(size_t size, unsigned seed) {
    unsigned char *p=policy_blob(size,seed); if(!p) return -ENOMEM;
    long r=put(MNT "/load",p,size); s2(munmap,p,size); return r;
}
static int mounted_and_loaded(void) {
    if(mount_()) return 1;
    return load(64,1)==64?0:2;
}

/* text then a decimal number, NUL-terminated. */
static const char *with_number(char *out, const char *prefix, long v) {
    char *w=out; for(const char *t=prefix;*t;) *w++=*t++;
    char digits[24]; int k=0; do { digits[k++]=(char)('0'+v%10); v/=10; } while(v);
    while(k) *w++=digits[--k]; *w=0;
    return out;
}

/* An index or permission number of selinuxfs's class tree. */
static long number(const char *p) {
    char b[24]; long n=text(p,b,sizeof(b)-1); if(n<=0) return -1;
    long v=0; for(long i=0;i<n;i++) { if(b[i]<'0' || b[i]>'9') return -1; v=v*10+(b[i]-'0'); }
    return v;
}

/* libselinux's selinux_mnt: SELINUX_MAGIC at the usual place, writable, or not there yet. */
CASE(m2_07_detect) {
    int r=setup(1); if(r) return r;
    struct kstatfs_ s;
    /* Before first_stage's mount the directory is there and it is not selinuxfs. */
    CHECK(1,statfs_(MNT,&s)==0 && (unsigned long)s.type!=SELINUX_MAGIC_);
    CHECK(2,open_(MNT "/enforce",O_RDONLY)==-ENOENT);
    char t[4096]; long n=text("/proc/filesystems",t,sizeof(t));
    CHECK(3,n>0 && contains(t,n,"nodev\tselinuxfs\n"));
    CHECK(4,mount_()==0);
    CHECK(5,statfs_(MNT,&s)==0 && (unsigned long)s.type==SELINUX_MAGIC_ && !(s.flags&ST_RDONLY_));
    /* statfs of a node there says the same: verify_selinuxmnt may be handed any path. */
    CHECK(6,statfs_(MNT "/enforce",&s)==0 && (unsigned long)s.type==SELINUX_MAGIC_);
    n=text("/proc/mounts",t,sizeof(t));
    CHECK(7,n>0 && contains(t,n,"selinuxfs " MNT " selinuxfs rw"));
    /* The directory lists what libselinux and init open by name. */
    long d=open_(MNT,O_RDONLY|O_DIRECTORY); CHECK(8,d>=0);
    static char dents[8192]; long got=gc(getdents64,d,dents,sizeof(dents),0); gc(close,d,0,0,0);
    CHECK(9,got>0);
    static const char *const want[]={"enforce","load","status","access","policyvers","checkreqprot","null","class","booleans"};
    for(unsigned i=0;i<sizeof(want)/sizeof(want[0]);i++) {
        int found=0;
        for(long at=0;at<got;) {
            unsigned short reclen=*(unsigned short *)(dents+at+16);
            if(same(dents+at+19,want[i],slen(want[i])+1)) found=1;
            at+=reclen;
        }
        CHECK(10+(int)i,found);
    }
    /* null: secilc's -f /sys/fs/selinux/null, before /dev/null exists. */
    struct stat st;
    CHECK(20,gc(newfstatat,AT_FDCWD_,MNT "/null",&st,0)==0 && S_ISCHR(st.st_mode) && st.st_rdev==0x103 && (st.st_mode&0777)==0666);
    long f=open_(MNT "/null",O_RDWR); CHECK(21,f>=0);
    CHECK(22,gc(write,f,"discard",7,0)==7); char b[4]; CHECK(23,gc(read,f,b,4,0)==0); gc(close,f,0,0,0);
    CHECK(24,gc(newfstatat,AT_FDCWD_,MNT "/load",&st,0)==0 && (st.st_mode&0777)==0600 && S_ISREG(st.st_mode));
    /* A second mount is the same filesystem, and the place stays selinuxfs. */
    CHECK(25,gc6(mount,"selinuxfs",MNT,"selinuxfs",0,0,0)==0);
    CHECK(26,statfs_(MNT,&s)==0 && (unsigned long)s.type==SELINUX_MAGIC_);
    return 0;
}

struct status_page { uint32_t version, sequence, enforcing, policyload, deny_unknown; };

/* enforce, and the status page every libselinux user maps: selinux_status_open. */
CASE(m2_07_enforce_status) {
    int r=setup(1); if(r) return r;
    CHECK(1,mount_()==0);
    CHECK(2,IS(MNT "/enforce","0"));
    long f=open_(MNT "/status",O_RDONLY|O_CLOEXEC); CHECK(3,f>=0);
    const volatile struct status_page *s=(void *)gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,f,0);
    CHECK(4,!bad((long)s));
    CHECK(5,s->version==1 && !(s->sequence&1) && s->enforcing==0 && s->policyload==0 && s->deny_unknown==0);
    uint32_t seq=s->sequence;
    /* A writable map is refused, and the read-only one cannot be made writable. */
    CHECK(6,gc6(mmap,0,PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE,f,0)==-EPERM);
    CHECK(7,gc6(mmap,0,PAGE,PROT_READ|PROT_WRITE,MAP_SHARED,f,0)==-EACCES);
    CHECK(8,gc(mprotect,s,PAGE,PROT_READ|PROT_WRITE,0)<0);
    CHECK(9,gc6(mmap,0,2*PAGE,PROT_READ,MAP_SHARED,f,0)==-EIO);
    /* setenforce(1), as init does: read back, and the page moved by one seqlock round. */
    CHECK(10,PUT(MNT "/enforce","1")==1);
    CHECK(11,IS(MNT "/enforce","1"));
    CHECK(12,s->enforcing==1 && s->sequence==seq+2);
    /* No change, no new sequence. Anything nonzero is 1. */
    CHECK(13,PUT(MNT "/enforce","7\n")==2 && IS(MNT "/enforce","1") && s->sequence==seq+2);
    CHECK(14,PUT(MNT "/enforce","x")==-EINVAL && IS(MNT "/enforce","1"));
    CHECK(15,PUT(MNT "/enforce","0")==1 && s->enforcing==0 && s->sequence==seq+4);
    /* read() of status is the same 20 bytes. */
    struct status_page copy; CHECK(16,gc(pread64,f,&copy,sizeof(copy),0)==20);
    CHECK(17,same(&copy,(const void *)s,sizeof(copy)));
    /* A forked child shares the page: the kernel's is one page for everyone. */
    long pid=gfork(); CHECK(18,pid>=0);
    if(!pid) {
        DIE_UNLESS(1,PUT(MNT "/enforce","1")==1);
        die(0);
    }
    CHECK(19,child_code(pid)==0);
    CHECK(20,s->enforcing==1 && s->sequence==seq+6);
    /* checkreqprot: init writes 0 and dies if it cannot. */
    CHECK(21,IS(MNT "/checkreqprot","0"));
    CHECK(22,PUT(MNT "/checkreqprot","1")==1 && IS(MNT "/checkreqprot","1"));
    CHECK(23,PUT(MNT "/checkreqprot","0")==1 && IS(MNT "/checkreqprot","0"));
    CHECK(24,IS(MNT "/policyvers","33") && IS(MNT "/mls","1") && IS(MNT "/deny_unknown","0") && IS(MNT "/reject_unknown","0"));
    CHECK(25,PUT(MNT "/policyvers","34")==-EINVAL);
    return 0;
}

/* load keeps the policy, policy gives it back, the page counts it, class/ appears. */
CASE(m2_07_load) {
    int r=setup(1); if(r) return r;
    CHECK(1,mount_()==0);
    long sf=open_(MNT "/status",O_RDONLY); CHECK(2,sf>=0);
    const volatile struct status_page *s=(void *)gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,sf,0);
    CHECK(3,!bad((long)s));
    uint32_t seq=s->sequence;
    struct stat st;
    CHECK(4,gc(newfstatat,AT_FDCWD_,MNT "/policy",&st,0)==0 && st.st_size==0);
    CHECK(5,open_(MNT "/class/process/index",O_RDONLY)==-ENOENT);
    /* Not a policy: the kernel's parser refuses it, and nothing changes. */
    CHECK(6,PUT(MNT "/load","garbage!")==-EINVAL && s->policyload==0 && s->sequence==seq);
    CHECK(7,open_(MNT "/load",O_RDONLY)>=0);
    unsigned char *p=policy_blob(POLICY_SIZE,7); CHECK(8,p!=0);
    long f=open_(MNT "/load",O_WRONLY); CHECK(9,f>=0);
    CHECK(10,gc(write,f,p,POLICY_SIZE,0)==POLICY_SIZE);
    /* One write, one load; sel_write_load leaves the offset at 0. */
    CHECK(11,s->policyload==1 && s->sequence==seq+2);
    CHECK(12,gc(lseek,f,0,1,0)==0);
    /* policy reads back what was loaded, every byte, and says its size. */
    long pf=open_(MNT "/policy",O_RDONLY); CHECK(13,pf>=0);
    CHECK(14,gc(fstat,pf,&st,0,0)==0 && st.st_size==POLICY_SIZE);
    unsigned char *back=anon(POLICY_SIZE); CHECK(16,!bad((long)back));
    long got=0;
    while(got<POLICY_SIZE) { long n=gc(read,pf,back+got,POLICY_SIZE-got,0); if(n<=0) break; got+=n; }
    CHECK(17,got==POLICY_SIZE && same(back,p,POLICY_SIZE));
    CHECK(18,gc(read,pf,back,16,0)==0);
    gc(close,pf,0,0,0);
    CHECK(19,IS(MNT "/policyvers","33"));
    /* The classes libselinux looks up, numbered from the image's CIL. */
    long process=number(MNT "/class/process/index"), sm=number(MNT "/class/service_manager/index");
    CHECK(20,process>0 && sm>0 && process!=sm);
    CHECK(21,number(MNT "/class/process/perms/fork")==1);
    CHECK(22,number(MNT "/class/service_manager/perms/find")==2);
    CHECK(23,number(MNT "/class/file/perms/read")>0);
    long d=open_(MNT "/class/service_manager/perms",O_RDONLY|O_DIRECTORY); CHECK(24,d>=0);
    static char dents[4096]; long n=gc(getdents64,d,dents,sizeof(dents),0); gc(close,d,0,0,0);
    CHECK(25,n>0 && contains(dents,n,"add") && contains(dents,n,"find") && contains(dents,n,"list"));
    /* A reload on the same fd: new bytes, new count. Not at offset 0: refused. */
    unsigned char *q=policy_blob(4096,9); CHECK(26,q!=0);
    CHECK(30,gc(write,f,q,4096,0)==4096 && s->policyload==2 && s->sequence==seq+4);
    CHECK(31,gc(lseek,f,8,0,0)==8 && gc(write,f,q,4096,0)==-EINVAL && s->policyload==2);
    gc(close,f,0,0,0);
    pf=open_(MNT "/policy",O_RDONLY); CHECK(27,pf>=0);
    CHECK(28,gc(fstat,pf,&st,0,0)==0 && st.st_size==4096);
    CHECK(29,gc(read,pf,back,4096,0)==4096 && back[4]==(unsigned char)(4*31+9));
    return 0;
}

/* The transaction files: access allows all, the others answer as the policy would with
 * no rules but the exec one. */
CASE(m2_07_transactions) {
    int r=setup(1); if(r) return r;
    CHECK(1,mounted_and_loaded()==0);
    char a[256];
    long n=ask(MNT "/access","u:r:servicemanager:s0 u:object_r:default_android_service:s0 2 1",a,sizeof(a));
    CHECK(2,n>0 && same(a,"ffffffff ffffffff 0 0 1 0",26) && n==25);
    CHECK(3,ask(MNT "/access","u:r:init:s0 not-a-context 2",a,sizeof(a))==-EINVAL);
    CHECK(4,ask(MNT "/access","u:r:init:s0 u:r:init:s0",a,sizeof(a))==-EINVAL);
    /* A second question on one fd is busy, as in simple_transaction_get. */
    long f=open_(MNT "/access",O_RDWR); CHECK(5,f>=0);
    const char *q="u:r:init:s0 u:r:init:s0 2 1";
    CHECK(6,gc(write,f,q,slen(q),0)==(long)slen(q)); CHECK(7,gc(pwrite64,f,q,slen(q),0)==-EBUSY);
    gc(close,f,0,0,0);
    n=ask(MNT "/context","u:object_r:system_file:s0",a,sizeof(a));
    CHECK(8,n==(long)sizeof("u:object_r:system_file:s0") && same(a,"u:object_r:system_file:s0",n));
    CHECK(9,ask(MNT "/context","bad",a,sizeof(a))==-EINVAL);
    long process=number(MNT "/class/process/index"), file=number(MNT "/class/file/index");
    CHECK(10,process>0 && file>0);
    /* init's ComputeContextFromExecutable: a service from an X_exec file runs as X. */
    char q2[256];
    n=ask(MNT "/create",with_number(q2,"u:r:init:s0 u:object_r:vold_exec:s0 ",process),a,sizeof(a));
    CHECK(11,n==(long)sizeof("u:r:vold:s0") && same(a,"u:r:vold:s0",n));
    /* No X_exec: no transition, and init calls that a misconfigured service. */
    n=ask(MNT "/create",with_number(q2,"u:r:init:s0 u:object_r:system_file:s0 ",process),a,sizeof(a));
    CHECK(12,n==(long)sizeof("u:r:init:s0") && same(a,"u:r:init:s0",n));
    /* A file in a directory: the directory's type, object_r. */
    n=ask(MNT "/create",with_number(q2,"u:r:init:s0 u:object_r:system_data_file:s0 ",file),a,sizeof(a));
    CHECK(13,n==(long)sizeof("u:object_r:system_data_file:s0") && same(a,"u:object_r:system_data_file:s0",n));
    n=ask(MNT "/member",q2,a,sizeof(a));
    CHECK(14,n==(long)sizeof("u:object_r:system_data_file:s0") && same(a,"u:object_r:system_data_file:s0",n));
    n=ask(MNT "/relabel",q2,a,sizeof(a));
    CHECK(15,n==(long)sizeof("u:object_r:system_data_file:s0") && same(a,"u:object_r:system_data_file:s0",n));
    /* access's seqno follows the loads. */
    CHECK(16,load(64,3)==64);
    n=ask(MNT "/access","u:r:init:s0 u:r:init:s0 2 1",a,sizeof(a));
    CHECK(17,n==25 && same(a,"ffffffff ffffffff 0 0 2 0",25));
    return 0;
}

/* getcon and friends: /proc/<pid>/attr/<name>, read and written. */
CASE(m2_07_procattr) {
    int r=setup(1); if(r) return r;
    CHECK(1,CTX("/proc/self/attr/current","u:r:kernel:s0"));
    CHECK(2,CTX("/proc/thread-self/attr/current","u:r:kernel:s0"));
    CHECK(3,CTX("/proc/self/attr/prev","u:r:kernel:s0"));
    char b[64]; CHECK(4,text("/proc/self/attr/exec",b,sizeof(b))==0);
    CHECK(5,text("/proc/self/attr/fscreate",b,sizeof(b))==0);
    /* setexeccon writes the context and its NUL, on O_RDWR. */
    long f=open_("/proc/thread-self/attr/exec",O_RDWR|O_CLOEXEC); CHECK(6,f>=0);
    CHECK(7,gc(write,f,"u:r:vold:s0",12,0)==12); gc(close,f,0,0,0);
    CHECK(8,CTX("/proc/self/attr/exec","u:r:vold:s0"));
    CHECK(9,CTX("/proc/1/attr/exec","u:r:vold:s0"));
    /* setexeccon(NULL): a write of nothing clears it. */
    f=open_("/proc/thread-self/attr/exec",O_RDWR); CHECK(10,f>=0);
    CHECK(11,gc(write,f,0,0,0)==0); gc(close,f,0,0,0);
    CHECK(12,text("/proc/self/attr/exec",b,sizeof(b))==0);
    CHECK(13,PUT("/proc/self/attr/fscreate","u:object_r:x_file:s0\n")==21);
    CHECK(14,CTX("/proc/self/attr/fscreate","u:object_r:x_file:s0"));
    CHECK(15,PUT("/proc/self/attr/sockcreate","u:r:s:s0")==8 && CTX("/proc/self/attr/sockcreate","u:r:s:s0"));
    CHECK(16,PUT("/proc/self/attr/keycreate","u:object_r:k:s0")==15 && CTX("/proc/self/attr/keycreate","u:object_r:k:s0"));
    CHECK(17,PUT("/proc/self/attr/exec","not a context")==-EINVAL);
    CHECK(18,PUT("/proc/self/attr/prev","u:r:init:s0")==-EINVAL);
    CHECK(19,put("/proc/self/attr/current",0,0)==-EINVAL);
    /* setcon. */
    CHECK(20,PUT("/proc/self/attr/current","u:r:init:s0")==11 && CTX("/proc/self/attr/current","u:r:init:s0"));
    /* A child inherits all of it, through the cred id its shim holds; a child cannot
     * write its parent's, and the parent reads the child's: getpidcon. */
    int up[2], down[2]; CHECK(21,gc(pipe2,up,O_CLOEXEC,0,0)==0 && gc(pipe2,down,O_CLOEXEC,0,0)==0);
    long pid=gfork(); CHECK(22,pid>=0);
    if(!pid) {
        DIE_UNLESS(1,CTX("/proc/self/attr/current","u:r:init:s0"));
        DIE_UNLESS(2,CTX("/proc/self/attr/fscreate","u:object_r:x_file:s0"));
        DIE_UNLESS(3,PUT("/proc/1/attr/exec","u:r:other:s0")==-EACCES);
        DIE_UNLESS(4,PUT("/proc/self/attr/current","u:r:child:s0")==12);
        char go; gc(write,up[1],"r",1,0); gc(read,down[0],&go,1,0);
        die(0);
    }
    gc(close,up[1],0,0,0);
    char ready; if(gc(read,up[0],&ready,1,0)!=1) return 100+child_code(pid);
    char path[64]; with_number(path,"/proc/",pid);
    memcpy(path+slen(path),"/attr/current",sizeof("/attr/current"));
    CHECK(24,CTX(path,"u:r:child:s0"));
    CHECK(25,CTX("/proc/self/attr/current","u:r:init:s0"));
    gc(write,down[1],"g",1,0);
    CHECK(26,child_code(pid)==0);
    CHECK(27,text("/proc/self/attr/exec",b,sizeof(b))==0);
    return 0;
}

static long self_exec(const struct boot_info *boot, const char *stage) {
    char self[1024];
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",self,sizeof(self)-1);
    if(n<0) return n;
    self[n]=0;
    unsigned count=0;
    while(boot->envp[count]) count++;
    char *env[count+2];
    if(shim_build_exec_env(env,count+2,boot->envp)<0) return -E2BIG;
    char *args[]={"/init",(char *)stage,0};
    return s3(execve,self,args,env);
}
static int stage_setup(const struct boot_info *boot) {
    if(stubs_load()) return 70;
    if(shim_boot(config(),boot->envp)) return 71;
    if(shim_service_attach_image()) return 72;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 73;
    return 0;
}
/* What an exec tells the service of its file, as shim_id_exec_prepare sends it for a
 * viewed path: the label, then the file, under the caller's own cred. */
static long announce(const char *label) {
    return guest_call(APPOS_NR_TEST,APPOS_TEST_EXEC_NOTE,(long)label,(long)slen(label)+1,S_IFREG|0755,0,0);
}

/* After the exec below: the file's domain, the old one as prev, the rest reset. */
CASE(stage_m2_07_exec_auto) {
    int r=stage_setup(boot); if(r) return r;
    CHECK(1,CTX("/proc/self/attr/current","u:r:m207:s0"));
    CHECK(2,CTX("/proc/self/attr/prev","u:r:kernel:s0"));
    char b[64]; CHECK(3,text("/proc/self/attr/fscreate",b,sizeof(b))==0);
    CHECK(4,text("/proc/self/attr/exec",b,sizeof(b))==0);
    /* An exec of something with no _exec label keeps the domain. */
    CHECK(5,announce("u:object_r:system_file:s0")==0);
    return (int)-self_exec(boot,"stage_m2_07_exec_keep");
}
CASE(stage_m2_07_exec_keep) {
    int r=stage_setup(boot); if(r) return r;
    CHECK(1,CTX("/proc/self/attr/current","u:r:m207:s0"));
    CHECK(2,CTX("/proc/self/attr/prev","u:r:m207:s0"));
    /* setexeccon wins over the file, once. */
    CHECK(3,PUT("/proc/thread-self/attr/exec","u:r:chosen:s0")==13);
    CHECK(4,announce("u:object_r:other_exec:s0")==0);
    return (int)-self_exec(boot,"stage_m2_07_exec_chosen");
}
CASE(stage_m2_07_exec_chosen) {
    int r=stage_setup(boot); if(r) return r;
    CHECK(1,CTX("/proc/self/attr/current","u:r:chosen:s0"));
    CHECK(2,CTX("/proc/self/attr/prev","u:r:m207:s0"));
    char b[64]; CHECK(3,text("/proc/self/attr/exec",b,sizeof(b))==0);
    return 0;
}
/* The kernel→init step of a boot: before a policy no transition, after one the file's. */
CASE(m2_07_exec_domain) {
    int r=setup(1); if(r) return r;
    CHECK(1,mount_()==0);
    long pid=gfork(); CHECK(2,pid>=0);
    if(!pid) {
        long a=announce("u:object_r:m207_exec:s0"); if(a) die(a<0 && a>-100?(int)(100-a):99);
        die((int)-self_exec(boot,"stage_m2_07_exec_none"));
    }
    int code=child_code(pid); if(code) return 30+code;
    CHECK(4,load(64,2)==64);
    CHECK(5,PUT("/proc/self/attr/fscreate","u:object_r:gone_file:s0")>0);
    CHECK(6,announce("u:object_r:m207_exec:s0")==0);
    return (int)-self_exec(boot,"stage_m2_07_exec_auto");
}
CASE(stage_m2_07_exec_none) {
    int r=stage_setup(boot); if(r) return r;
    CHECK(11,CTX("/proc/self/attr/current","u:r:kernel:s0"));
    return 0;
}

/* The whole way on x86_64, where the image has a program to run: a labelled busybox,
 * its label from the index, through the guest's own execve. */
static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static long run_cat(const char *exe, const char *file, char *out, size_t cap, int *code) {
    int p[2];
    if(gc(pipe2,p,O_CLOEXEC,0,0)) return -1;
    long pid=gfork();
    if(pid<0) return pid;
    if(!pid) {
        gc(dup3,p[1],1,0,0);
        char *argv[]={"busybox","cat",(char *)file,0};
        char *envp[]={0};
        gc(execve,exe,argv,envp,0);
        die(99);
    }
    gc(close,p[1],0,0,0);
    long got=0;
    for(;;) { long k=gc(read,p[0],out+got,cap-1-got,0); if(k==-EINTR) continue; if(k<=0) break; got+=k; }
    gc(close,p[0],0,0,0);
    *code=child_code(pid);
    return got;
}
CASE(m2_07_exec_label) {
    if(!on_x86()) return 0;
    int r=setup(1); if(r) return r;
    CHECK(1,mounted_and_loaded()==0);
    char out[256]; int code;
    long n=run_cat("/system/bin/sebox","/proc/self/attr/current",out,sizeof(out),&code);
    CHECK(2,code==0 && n==(long)sizeof("u:r:sebox:s0") && same(out,"u:r:sebox:s0",n));
    n=run_cat("/system/bin/sebox","/proc/self/attr/prev",out,sizeof(out),&code);
    CHECK(3,code==0 && n==(long)sizeof("u:r:kernel:s0") && same(out,"u:r:kernel:s0",n));
    /* busybox carries system_file: no transition. */
    n=run_cat("/system/bin/busybox","/proc/self/attr/current",out,sizeof(out),&code);
    CHECK(4,code==0 && n==(long)sizeof("u:r:kernel:s0") && same(out,"u:r:kernel:s0",n));
    return 0;
}

/* servicemanager's two ways to the caller's context: the secctx binder hands it, and
 * getpidcon of the sender. Both are the opener's current context. */
CASE(m2_07_binder_secctx) {
    int r=setup(1); if(r) return r;
    long fd=open_("/dev/binder",O_RDWR|O_CLOEXEC); CHECK(1,fd>=0);
    void *area=(void *)gc6(mmap,0,1024*1024,PROT_READ,MAP_PRIVATE,fd,0); CHECK(2,!bad((long)area));
    struct flat_binder_object mgr; memset(&mgr,0,sizeof(mgr));
    mgr.flags=FLAT_BINDER_FLAG_TXN_SECURITY_CTX;
    CHECK(3,gc(ioctl,fd,BINDER_SET_CONTEXT_MGR_EXT,&mgr,0)==0);
    uint32_t enter=BC_ENTER_LOOPER;
    struct binder_write_read bwr; memset(&bwr,0,sizeof(bwr));
    bwr.write_size=4; bwr.write_buffer=(uintptr_t)&enter;
    CHECK(4,gc(ioctl,fd,BINDER_WRITE_READ,&bwr,0)==0);
    int p[2]; CHECK(5,gc(pipe2,p,O_CLOEXEC,0,0)==0);
    long pid=gfork(); CHECK(6,pid>=0);
    if(!pid) {
        DIE_UNLESS(1,PUT("/proc/self/attr/current","u:r:m207_client:s0")==18);
        long c=open_("/dev/binder",O_RDWR|O_CLOEXEC); DIE_UNLESS(2,c>=0);
        DIE_UNLESS(3,!bad(gc6(mmap,0,1024*1024,PROT_READ,MAP_PRIVATE,c,0)));
        struct { uint32_t cmd; struct binder_transaction_data t; } __attribute__((packed)) w;
        memset(&w,0,sizeof(w));
        uint64_t payload=0x1122334455667788ULL;
        w.cmd=BC_TRANSACTION; w.t.target.handle=0; w.t.code=7; w.t.flags=TF_ONE_WAY;
        w.t.data_size=8; w.t.data.ptr.buffer=(uintptr_t)&payload;
        struct binder_write_read cb; memset(&cb,0,sizeof(cb));
        cb.write_size=sizeof(w); cb.write_buffer=(uintptr_t)&w;
        DIE_UNLESS(4,gc(ioctl,c,BINDER_WRITE_READ,&cb,0)==0 && cb.write_consumed==sizeof(w));
        char go; gc(read,p[0],&go,1,0);
        die(0);
    }
    static char rbuf[512];
    const struct binder_transaction_data_secctx *got=0;
    for(int round=0;round<8 && !got;round++) {
        memset(&bwr,0,sizeof(bwr));
        bwr.read_size=sizeof(rbuf); bwr.read_buffer=(uintptr_t)rbuf;
        CHECK(7,gc(ioctl,fd,BINDER_WRITE_READ,&bwr,0)==0);
        for(size_t at=0;at+4<=bwr.read_consumed;) {
            uint32_t cmd=*(uint32_t *)(rbuf+at); at+=4;
            if(cmd==BR_TRANSACTION_SEC_CTX) { got=(const void *)(rbuf+at); break; }
            at+=_IOC_SIZE(cmd);
        }
    }
    CHECK(8,got!=0 && got->transaction_data.code==7);
    const char *ctx=(const char *)(uintptr_t)got->secctx;
    CHECK(9,ctx && same(ctx,"u:r:m207_client:s0",sizeof("u:r:m207_client:s0")));
    /* A oneway call names no sender; the child is that sender. */
    long sender=got->transaction_data.sender_pid?got->transaction_data.sender_pid:pid;
    char path[64]; with_number(path,"/proc/",sender);
    memcpy(path+slen(path),"/attr/current",sizeof("/attr/current"));
    CHECK(10,CTX(path,"u:r:m207_client:s0"));
    gc(write,p[1],"g",1,0);
    CHECK(11,child_code(pid)==0);
    return 0;
}

/* With no image the host's root is the guest's: its /sys/fs/selinux is the host's own,
 * and there is no selinuxfs to mount. */
CASE(m2_07_host_root_unchanged) {
    int r=setup(0); if(r) return r;
    CHECK(1,!shim_view_on());
    struct kstatfs_ g, h;
    long gr=statfs_(MNT,&g), hr=s2(statfs,MNT,&h);
    CHECK(2,gr==hr && (gr || g.type==h.type));
    CHECK(3,mount_()==-ENODEV);
    long gf=open_(MNT "/enforce",O_RDONLY), hf=s4(openat,AT_FDCWD_,MNT "/enforce",O_RDONLY,0);
    CHECK(4,(gf<0)==(hf<0) && (gf>=0 || gf==hf));
    if(gf>=0) gc(close,gf,0,0,0);
    if(hf>=0) s1(close,hf);
    /* The process contexts are the guest's here too. */
    CHECK(5,CTX("/proc/self/attr/current","u:r:kernel:s0"));
    return 0;
}
