/* The guest's exec, from guest stubs under the production filters, against the real
 * service. Most cases exec this binary and continue in a stage, which runs every step of
 * the path but mapping a target (a loader cannot load a loader). The mapping is covered
 * by a tiny ELF written here and by real guests under the production loader: busybox on
 * x86_64, an NDK PIE on the image's linker on the device. Only device runs under enforcing
 * count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "elfload/elfload.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/wait.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS 1000000ULL
#define THREAD_STACK_SIZE (128*1024UL)
#define WIFEXITED_(s) (((s)&127)==0)
#define WEXITSTATUS_(s) (((s)>>8)&255)
#define WTERMSIG_(s) ((s)&127)
#define AID_A 1000
#define AID_B 2000
#define AID_C 3000
#define BIT(sig) (1UL<<((sig)-1))
#define TEXT_CAP 4096
#define SELF_CAP 1024
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define O_PATH_ 010000000
#define STREAM "/dev/appos_stream"
#define VALUE "/sys/appos/value"
#define BAD_ADDR 0x10L
#define F_MINI "m2_13_mini"
#define F_BAD "m2_13_bad"
#define F_LINK_A "m2_13_a"
#define F_LINK_B "m2_13_b"
#define F_SCRIPT "m2_13_script"
#define F_SCRIPT2 "m2_13_script2"
#define DEVICE_ROOT "systems/aosp34-arm64-r04"
#define DEVICE_PROBE "/m2_13_probe"
#define DEVICE_LIBS "/systems/aosp34-arm64-r04/system/lib64/bootstrap"
#define DEVICE_LINKER "/system/bin/bootstrap/linker64"
#define X86_ROOT "m2_13_root"
#define X86_BUSYBOX "/bin/busybox"
#define X86_CHAIN "/m2_13_chain.sh"
#define OUTPUT_CAP 16384
#define RUN_NS 20000000000ULL

extern const char stub_start[], stub_call6[], stub_clone[], stub_vfork[],
                  stub_restorer[], stub_fault[], stub_end[];
struct vfork_plan {
    long flags, nr, a0, a1, a2, a3;
    const char *path;
    char *const *argv;
    char *const *envp;
    long result;
};
_Static_assert(offsetof(struct vfork_plan,path)==48 && offsetof(struct vfork_plan,result)==72,
               "stub_vfork reads these offsets");
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*clone)(long,long,long,long,long,void (*)(void *),void *);
    long (*vfork)(struct vfork_plan *);
    unsigned long restorer;
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(nr,a,b,c,d,e,f) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define g0(nr) gc(nr,0,0,0,0)

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
#define STUB(name) ((unsigned long)page+(unsigned long)(name-stub_start))
    guest.call=(void *)STUB(stub_call6);
    guest.clone=(void *)STUB(stub_clone);
    guest.vfork=(void *)STUB(stub_vfork);
    guest.restorer=STUB(stub_restorer);
    return 0;
}

static char self[SELF_CAP];
static int self_read(void) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",self,sizeof(self)-1);
    if(n<=0) return 1;
    self[n]=0;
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
    if(stubs_load() || self_read()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&test_config)) return 92;
    if(shim_service_attach()) return 93;
    /* An App child inherits the signals ART keeps blocked. */
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}
static int stage_begin(void) { return stubs_load() || self_read()?80:0; }

static long op(long which, long a, long b, long c) {
    return guest.call(APPOS_NR_TEST,which,a,b,c,0,0);
}
static long gfork(void) { return guest.call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long drop_to_guest(long uid) { return gc(setresuid,uid,uid,uid,0); }

static long reap(long pid) {
    int status=0;
    long r;
    do r=gc(wait4,pid,&status,0,0); while(r==-EINTR);
    if(r!=pid) return r<0?r:-EIO;
    return status;
}
/* What a child ended with, for a failure that names itself. */
static int child_code(long pid) {
    long s=reap(pid);
    if(s<0) return 200;
    return WIFEXITED_(s)?(int)WEXITSTATUS_(s):210+WTERMSIG_(s);
}
#define IN_CHILD(...) do { long pid_=gfork(); if(pid_<0) return 201; \
    if(!pid_) { __VA_ARGS__; die(199); } \
    int code_=child_code(pid_); if(code_) return code_; } while(0)

struct thread { char *stack; int ptid; int ctid; };
static long thread_start(struct thread *t, void (*fn)(void *), void *arg) {
    t->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)t->stack)) return -ENOMEM;
    t->ptid=0; t->ctid=-1;
    long flags=THREAD_FLAGS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,(long)&t->ptid,
                       ARCH_CLONE_ARGS(arch_read_tls(),&t->ctid),fn,arg);
}

static char *num_text(char *o, long value) {
    char d[24];
    unsigned n=0;
    unsigned long v=(unsigned long)value;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    char *start=o;
    while(n) *o++=d[--n];
    *o=0;
    return start;
}
static long text_num(const char *s) {
    long v=0;
    for(;*s>='0' && *s<='9';s++) v=v*10+(*s-'0');
    return v;
}
static int contains(const char *hay, const char *needle) {
    size_t n=slen(needle);
    for(;*hay;hay++) {
        size_t i=0;
        while(i<n && hay[i]==needle[i]) i++;
        if(i==n) return 1;
    }
    return 0;
}
static char *append(char *p, const char *s) { while(*s) *p++=*s++; *p=0; return p; }

static const char *base_name(const char *p) {
    const char *b=p;
    for(;*p;p++) if(*p=='/') b=p+1;
    return b;
}

/* The host's answer: this runs from exempt text, under no projection. */
static unsigned long status_hex(const char *key) {
    static char text[TEXT_CAP];
    if(readfile("/proc/self/status",text,sizeof(text))<=0) return ~0UL;
    size_t n=slen(key);
    for(const char *t=text;*t;t++) {
        size_t i=0;
        while(i<n && t[i]==key[i]) i++;
        if(i<n) continue;
        unsigned long v=0;
        for(t+=n;*t && *t!='\n';t++) v=v*16+(unsigned long)(*t<='9'?*t-'0':*t-'a'+10);
        return v;
    }
    return ~0UL;
}
static unsigned long guest_view(void) {
    unsigned long v=~0UL;
    gc(rt_sigprocmask,SIG_BLOCK,0,&v,8);
    return v;
}

static long read_guest(const char *path, char *out, size_t cap) {
    long fd=gc(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    size_t n=0;
    for(;;) {
        long r=gc(read,fd,out+n,cap-1-n,0);
        if(r==-EINTR) continue;
        if(r<0) { gc(close,fd,0,0,0); return r; }
        if(!r) break;
        n+=(size_t)r;
    }
    gc(close,fd,0,0,0);
    out[n]=0;
    return (long)n;
}
static int comm_is(const char *want) {
    char comm[32], expect[17];
    size_t n=slen(want);
    if(n>15) n=15;
    memcpy(expect,want,n);
    expect[n]='\n';
    expect[n+1]=0;
    return read_guest("/proc/self/comm",comm,sizeof(comm))>0 && equal(comm,expect);
}

/* Every fd in the table, the reserved range too: what a failed exec must leave as it was. */
static unsigned long fd_digest(void) {
    long fd=openfile("/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if(fd<0) return 0;
    static char buf[8192];
    unsigned long sum=1;
    long n;
    while((n=s3(getdents64,fd,buf,sizeof(buf)))>0)
        for(long at=0;at<n;) {
            unsigned short reclen;
            memcpy(&reclen,buf+at+16,2);
            long v=text_num(buf+at+19);
            sum+=(unsigned long)(v+1)*(unsigned long)(v+7);
            at+=reclen;
        }
    s1(close,fd);
    return sum;
}
static unsigned count_tasks(void) {
    long fd=openfile("/proc/self/task",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if(fd<0) return 0;
    static char buf[4096];
    unsigned count=0;
    long n;
    while((n=s3(getdents64,fd,buf,sizeof(buf)))>0)
        for(long at=0;at<n;) {
            unsigned short reclen;
            memcpy(&reclen,buf+at+16,2);
            if(buf[at+19]>='0' && buf[at+19]<='9') count++;
            at+=reclen;
        }
    s1(close,fd);
    return count;
}
static long maps_count(void) {
    static char maps[256*1024];
    long n=readfile("/proc/self/maps",maps,sizeof(maps));
    long lines=0;
    for(long i=0;i<n;i++) lines+=maps[i]=='\n';
    return lines;
}

static char *const plain_env[]={"M2_13=plain",0};
/* Run stage with up to three text arguments. */
static long gexec(const char *path, const char *stage, const char *a, const char *b, const char *c) {
    char *argv[6];
    argv[0]="/init"; argv[1]=(char *)stage; argv[2]=(char *)a; argv[3]=a?(char *)b:0;
    argv[4]=a && b?(char *)c:0; argv[5]=0;
    return gc(execve,path,argv,plain_env,0);
}

static volatile int handled;
static void on_signal(int sig) { (void)sig; handled++; }
static long catch(int sig, void (*fn)(int), unsigned long flags, unsigned long mask) {
    struct __kernel_sigaction a={0};
    a.sa_handler=(__sighandler_t)(void *)fn;
    a.sa_flags=flags|SA_RESTORER;
    a.sa_restorer=(__sigrestore_t)guest.restorer;
    SIGSET_WORD(a.sa_mask)=mask;
    return gc(rt_sigaction,sig,&a,0,8);
}

/* A small image for the checks, and with its code, a target that really runs. It takes
 * the one trapped call and exits with the answer: the new image is under the shim and
 * the identity behind it is the guest's. */
#define MINI_FILE (2*PAGE)
#define MINI_ENTRY 512UL
#define INTERP_OFF 768UL
struct mini {
    Elf64_Ehdr e;
    Elf64_Phdr ph[3];
    char pad[MINI_FILE-sizeof(Elf64_Ehdr)-3*sizeof(Elf64_Phdr)];
};
_Static_assert(sizeof(struct mini)==MINI_FILE, "mini image size");
#if defined(__aarch64__)
static const uint32_t mini_code[]={0xd28015e8,0xd4000001,0xd2800bc8,0xd4000001}; /* geteuid, exit_group */
#else
static const unsigned char mini_code[]={0xb8,0x6b,0,0,0,0x0f,0x05,0x89,0xc7,0xb8,0xe7,0,0,0,0x0f,0x05};
#endif

static void mini_init(struct mini *m) {
    memset(m,0,sizeof(*m));
    memcpy(m->e.e_ident,"\177ELF",4);
    m->e.e_ident[EI_CLASS]=ELFCLASS64;
    m->e.e_ident[EI_DATA]=ELFDATA2LSB;
    m->e.e_type=ET_DYN;
    m->e.e_machine=ELF_MACHINE;
    m->e.e_entry=MINI_ENTRY;
    m->e.e_phoff=sizeof(Elf64_Ehdr);
    m->e.e_phentsize=sizeof(Elf64_Phdr);
    m->e.e_phnum=3;
    m->ph[0]=(Elf64_Phdr){.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_filesz=MINI_FILE,
                          .p_memsz=MINI_FILE,.p_align=PAGE};
    memcpy((char *)m+MINI_ENTRY,mini_code,sizeof(mini_code));
}
static void mini_interp(struct mini *m, const char *path) {
    size_t n=slen(path)+1;
    memcpy((char *)m+INTERP_OFF,path,n);
    m->ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=INTERP_OFF,.p_filesz=n};
}
static long file_put(const char *path, const void *data, size_t size, int mode) {
    s3(unlinkat,AT_FDCWD_,path,0);
    long fd=openfile(path,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC,mode);
    if(fd<0) return fd;
    long r=size?writeall((int)fd,data,size):0;
    if(r>=0) r=s2(fchmod,fd,mode);
    s1(close,fd);
    return r<0?r:0;
}
static long link_self(const char *name) {
    s3(unlinkat,AT_FDCWD_,name,0);
    return s3(symlinkat,self,AT_FDCWD_,name);
}

CASE(m2_13_normal) {
    int r=setup(); if(r) return r;
    long host=s0(getpid);
    char pid[24];
    num_text(pid,host);
    gexec(self,"stage_m2_13_normal","x y","",pid);
    return 1;
}

CASE(stage_m2_13_normal) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=5 || !equal(boot->argv[0],"/init") || !equal(boot->argv[2],"x y") ||
       boot->argv[3][0]) return 1;
    /* Nothing of ours in the guest's environment. */
    if(!boot->envp[0] || !equal(boot->envp[0],"M2_13=plain") || boot->envp[1]) return 2;
    /* The host pid never changed, and the guest still reads 1. */
    if(s0(getpid)!=text_num(boot->argv[4])) return 3;
    if(g0(getpid)!=1 || g0(gettid)!=1 || g0(getppid)!=0 || g0(getuid)) return 4;
    static char text[TEXT_CAP];
    long n=read_guest("/proc/self/cmdline",text,sizeof(text));
    if(n<=0) return 5;
    const char *p=text;
    for(unsigned long i=0;i<boot->argc;i++) { if(!equal(p,boot->argv[i])) return 6; p+=slen(p)+1; }
    if(p!=text+n) return 7;
    if(!comm_is(base_name(self))) return 8;
    n=gc(readlinkat,AT_FDCWD_,"/proc/self/exe",text,sizeof(text)-1);
    if(n<=0) return 9;
    text[n]=0;
    if(!equal(text,self)) return 10;
    n=gc(readlinkat,AT_FDCWD_,"/proc/1/exe",text,sizeof(text)-1);
    if(n<=0) return 11;
    text[n]=0;
    if(!equal(text,self)) return 12;
    /* The slots are gone, and the channels are the new image's. */
    if(s3(fcntl,SHIM_FD_EXEC_STATE,F_GETFD,0)!=-EBADF) return 13;
    if(s3(fcntl,SHIM_FD_EXEC_FILE,F_GETFD,0)!=-EBADF) return 14;
    if(s3(fcntl,SHIM_FD_EXEC_INTERP,F_GETFD,0)!=-EBADF) return 15;
    if(op(APPOS_TEST_ECHO,41,0,0)!=41) return 16;
    return gc(prctl,PR_GET_SECCOMP,0,0,0)==0?0:17;
}

/* What a failed exec may not touch. */
struct snapshot { unsigned long view, real, fds, maps; };
static void snap(struct snapshot *s) {
    s->view=guest_view();
    s->real=status_hex("SigBlk:\t");
    s->fds=fd_digest();
    s->maps=(unsigned long)maps_count();
}
static int snap_same(const struct snapshot *a) {
    struct snapshot b;
    snap(&b);
    return a->view==b.view && a->real==b.real && a->fds==b.fds && a->maps==b.maps;
}

static struct mini elf;
static char big_arg[200*1024];

CASE(m2_13_errors) {
    int r=setup(); if(r) return r;
    static char *argv[3]={"/init","stage_m2_13_none",0};
    static char *huge[3]={"/init",big_arg,0};
    static char long_path[6000];
    unsigned long blocked=BIT(SIGUSR2)|BIT(SIGSYS);
    if(catch(SIGUSR1,on_signal,0,0)) return 2;
    if(gc(rt_sigprocmask,SIG_SETMASK,&blocked,0,8)) return 3;
    long stale=gc(openat,AT_FDCWD_,".",O_RDONLY|O_DIRECTORY,0);
    if(stale<0) return 4;
    volatile char *mark=anon(PAGE);
    if(bad((long)mark)) return 5;
    mark[7]=0x5a;
    /* A first forward opens this thread's channel, which is not a leak. */
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 11;
    struct snapshot before;
    snap(&before);
#define WANT(id,expect,path,args) do { \
        if(gc(execve,path,args,plain_env,0)!=(expect)) return id; \
        if(!snap_same(&before)) return 100+id; } while(0)
    WANT(10,-ENOENT,"m2_13_no_such_file",argv);
    WANT(11,-ENOENT,"",argv);
    WANT(12,-ENOTDIR,"/proc/self/status/x",argv);
    WANT(13,-EFAULT,BAD_ADDR,argv);
    memset(long_path,'a',sizeof(long_path)-1);
    WANT(14,-ENAMETOOLONG,long_path,argv);
    /* Directories and files without a bit, the way the kernel refuses them. */
    WANT(15,-EACCES,".",argv);
    mini_init(&elf);
    if(file_put(F_BAD,&elf,sizeof(elf),0644)) return 6;
    WANT(16,-EACCES,F_BAD,argv);
    /* Not a program. */
    if(file_put(F_BAD,"hello\n",6,0755)) return 7;
    WANT(17,-ENOEXEC,F_BAD,argv);
    if(file_put(F_BAD,"",0,0755)) return 8;
    WANT(18,-ENOEXEC,F_BAD,argv);
    /* Truncated, in the header and in the table. */
    mini_init(&elf);
    if(file_put(F_BAD,&elf,32,0755)) return 9;
    WANT(19,-ENOEXEC,F_BAD,argv);
    if(file_put(F_BAD,&elf,sizeof(Elf64_Ehdr)+8,0755)) return 20;
    WANT(21,-ENOEXEC,F_BAD,argv);
    /* Another machine's. */
    elf.e.e_machine=(unsigned short)(ELF_MACHINE+1);
    if(file_put(F_BAD,&elf,sizeof(elf),0755)) return 22;
    WANT(23,-ENOEXEC,F_BAD,argv);
    /* No interpreter there, and one that is not an interpreter. */
    mini_init(&elf);
    mini_interp(&elf,"/m2_13/no-such-linker");
    if(file_put(F_BAD,&elf,sizeof(elf),0755)) return 24;
    WANT(25,-ENOENT,F_BAD,argv);
    mini_init(&elf);
    mini_interp(&elf,"m2_13_text");
    if(file_put("m2_13_text","hello\n",6,0755)) return 26;
    if(file_put(F_BAD,&elf,sizeof(elf),0755)) return 27;
    WANT(28,-ELIBBAD,F_BAD,argv);
    if(file_put("m2_13_text","hello\n",6,0644)) return 29;
    WANT(30,-EACCES,F_BAD,argv);
    /* The kernel's own checks, in the real execve: the old image stands. */
    mini_init(&elf);
    if(file_put(F_MINI,&elf,sizeof(elf),0755)) return 31;
    WANT(32,-EFAULT,F_MINI,BAD_ADDR);
    static char *bad_entry[3]={"/init",(char *)BAD_ADDR,0};
    WANT(33,-EFAULT,F_MINI,bad_entry);
    memset(big_arg,'x',sizeof(big_arg)-1);
    WANT(34,-E2BIG,F_MINI,huge);
    if(gc(execve,F_MINI,argv,BAD_ADDR,0)!=-EFAULT) return 35;
    if(!snap_same(&before)) return 135;
#undef WANT
    /* An exec that failed leaves a working process: memory, handlers, service. */
    if(mark[7]!=0x5a) return 36;
    if(gc(kill,g0(getpid),SIGUSR1,0,0)) return 37;
    if(handled!=1) return 38;
    if(op(APPOS_TEST_ECHO,5,0,0)!=5) return 39;
    if(gc(fcntl,stale,F_GETFD,0,0)) return 40;
    return 0;
}

/* The child is another process: its failed exec must not leak the parent's lock. */
CASE(m2_13_forked_lock) {
    int r=setup(); if(r) return r;
    static char *argv[2]={"/init",0};
    for(unsigned i=0;i<20;i++) {
        if(gc(execve,"m2_13_no_such_file",argv,plain_env,0)!=-ENOENT) return 1;
        IN_CHILD(die(gc(execve,"m2_13_no_such_file",argv,plain_env,0)==-ENOENT?0:9));
    }
    return 0;
}

/* A fork copies a lock another thread holds, and slots that thread opened. Exec fails
 * here at the commit, past every check, to spend the longest time holding both. */
static volatile int churn_stop;
static void th_exec_fails(void *arg) {
    static char *argv[3]={"/init",(char *)BAD_ADDR,0};
    while(!__atomic_load_n(&churn_stop,__ATOMIC_RELAXED))
        if(gc(execve,F_MINI,argv,plain_env,0)!=-EFAULT) die(9);
}

CASE(m2_13_fork_during_exec) {
    int r=setup(); if(r) return r;
    static char *argv[2]={"/init",0};
    mini_init(&elf);
    if(file_put(F_MINI,&elf,sizeof(elf),0755)) return 1;
    static struct thread t;
    if(thread_start(&t,th_exec_fails,0)<=0) return 2;
    int code=0;
    for(unsigned i=0;i<400 && !code;i++) {
        long pid=gfork();
        if(pid<0) { code=3; break; }
        if(!pid) {
            for(long fd=SHIM_FD_EXEC_STATE;fd<=SHIM_FD_EXEC_INTERP;fd++)
                if(fd!=SHIM_FD_WATCH && s3(fcntl,fd,F_GETFD,0)!=-EBADF) die(4);
            die(gc(execve,"m2_13_no_such_file",argv,plain_env,0)==-ENOENT?0:5);
        }
        code=child_code(pid);
    }
    __atomic_store_n(&churn_stop,1,__ATOMIC_RELAXED);
    return code;
}

CASE(stage_m2_13_named) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc<3) return 1;
    if(!comm_is(boot->argv[2])) return 2;
    if(boot->argc>3 && !equal(boot->argv[3],"-")) {
        static char *again[5]={"/init","stage_m2_13_named","exe","-",0};
        if(gc(execve,"/proc/self/exe",again,plain_env,0)) return 3;
    }
    return 0;
}

CASE(m2_13_execveat) {
    int r=setup(); if(r) return r;
    static char *argv[4]={"/init","stage_m2_13_named",0,0};
    static char text[32], rel[SELF_CAP], dir[SELF_CAP];
    long fd;
    argv[2]=text;
    /* An open file, the kernel's /dev/fd/N. */
    IN_CHILD(fd=gc(openat,AT_FDCWD_,self,O_RDONLY,0);
             if(fd<0) die(1);
             num_text(text,fd);
             die((int)-gc6(execveat,fd,"",argv,plain_env,AT_EMPTY_PATH_,0)));
    /* close-on-exec does not matter for an ELF, and O_PATH is enough. */
    IN_CHILD(fd=gc(openat,AT_FDCWD_,self,O_RDONLY|O_CLOEXEC,0);
             if(fd<0) die(2);
             num_text(text,fd);
             die((int)-gc6(execveat,fd,"",argv,plain_env,AT_EMPTY_PATH_,0)));
    IN_CHILD(fd=gc(openat,AT_FDCWD_,self,O_PATH_,0);
             if(fd<0) die(3);
             num_text(text,fd);
             die((int)-gc6(execveat,fd,"",argv,plain_env,AT_EMPTY_PATH_,0)));
    /* A directory fd and a name, through the fd path and through /proc. */
    memcpy(dir,self,slen(self)+1);
    *(char *)base_name(dir)=0;
    memcpy(rel,base_name(self),slen(base_name(self))+1);
    IN_CHILD(fd=gc(openat,AT_FDCWD_,dir,O_RDONLY|O_DIRECTORY,0);
             if(fd<0) die(4);
             memcpy(text,rel,slen(rel)>31?31:slen(rel)+1);
             text[31]=0;
             die((int)-gc6(execveat,fd,rel,argv,plain_env,0,0)));
    IN_CHILD(fd=gc(openat,AT_FDCWD_,self,O_RDONLY,0);
             if(fd<0) die(5);
             static char path[64];
             num_text(text,fd);
             append(append(path,"/proc/self/fd/"),text);
             die((int)-gc(execve,path,argv,plain_env,0)));
    /* /proc/self/exe stands for the current image: this reaches it from the new one. */
    if(link_self(F_LINK_A)) return 6;
    IN_CHILD(die((int)-gexec(F_LINK_A,"stage_m2_13_named",F_LINK_A,"again",0)));
    /* Refusals. */
    if(gc6(execveat,AT_FDCWD_,self,argv,plain_env,1,0)!=-EINVAL) return 7;
    if(gc6(execveat,AT_FDCWD_,"",argv,plain_env,0,0)!=-ENOENT) return 8;
    if(gc6(execveat,999,"",argv,plain_env,AT_EMPTY_PATH_,0)!=-EBADF) return 9;
    if(gc6(execveat,999,"x",argv,plain_env,0,0)!=-EBADF) return 10;
    if(gc6(execveat,SHIM_FD_INSTANCE,"",argv,plain_env,AT_EMPTY_PATH_,0)!=-EBADF) return 11;
    if(gc6(execveat,SHIM_FD_INSTANCE,"x",argv,plain_env,0,0)!=-EBADF) return 12;
    if(gc6(execveat,AT_FDCWD_,F_LINK_A,argv,plain_env,AT_SYMLINK_NOFOLLOW_,0)!=-ELOOP) return 13;
    /* Virtual fds are character devices to exec. */
    long v=gc(openat,AT_FDCWD_,STREAM,O_RDWR,0);
    if(v<0) return 14;
    if(gc6(execveat,v,"",argv,plain_env,AT_EMPTY_PATH_,0)!=-EACCES) return 15;
    return 0;
}

CASE(stage_m2_13_identity) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=5) return 1;
    long host=s0(getpid), gen=text_num(boot->argv[3]);
    if(g0(getpid)!=host || host!=text_num(boot->argv[2])) return 2;
    if(g0(gettid)!=host) return 3;
    if(g0(getppid)!=1) return 4;
    unsigned ids[3]={0};
    if(gc(getresuid,&ids[0],&ids[1],&ids[2],0)) return 5;
    if(ids[0]!=AID_A || ids[1]!=AID_B || ids[2]!=AID_B) return 6;    /* exec saves euid */
    unsigned groups[4]={0};
    if(gc(getgroups,4,groups,0,0)!=2 || groups[0]!=7 || groups[1]!=9) return 7;
    /* A new generation, on a channel that is new with it. */
    long who=op(APPOS_TEST_WHOAMI,0,0,0);
    if(who<0 || (who>>32)==gen || (who&0xffffffffL)!=host) return 8;
    return op(APPOS_TEST_STATS,APPOS_STAT_CHANNELS_EVER,0,0)==1?0:9;
}

CASE(m2_13_identity) {
    int r=setup(); if(r) return r;
    static char pid[24], gen[24];
    IN_CHILD(unsigned groups[2]={7,9};
             if(gc(setgroups,2,groups,0,0)) die(1);
             if(gc(setresuid,AID_A,AID_B,AID_C,0)) die(2);
             long who=op(APPOS_TEST_WHOAMI,0,0,0);
             if(who<0) die(3);
             num_text(pid,g0(getpid));
             num_text(gen,who>>32);
             die((int)-gexec(self,"stage_m2_13_identity",pid,gen,"-")));
    return 0;
}

/* The file's set-id bits belong to the new image's credentials, and reach only there. */
CASE(m2_13_setuid_file) {
    int r=setup(); if(r) return r;
    static char *argv[2]={"mini",0};
    mini_init(&elf);
    if(file_put(F_MINI,&elf,sizeof(elf),0755)) return 1;
    /* A real image, under the shim: it exits with what geteuid told it. */
    long pid=gfork();
    if(pid<0) return 2;
    if(!pid) {
        if(gc(setresuid,AID_A,AID_B,AID_C,0)) die(90);
        die(gc(execve,F_MINI,argv,plain_env,0)==0?0:91);
    }
    if(child_code(pid)!=(AID_B&255)) return 3;
    /* The view of the owner is the caller's fsuid, so the bit selects that. */
    if(file_put(F_MINI,&elf,sizeof(elf),04755)) return 4;
    pid=gfork();
    if(pid<0) return 5;
    if(!pid) {
        if(gc(setresuid,AID_A,AID_B,AID_C,0)) die(90);
        if(gc(setfsuid,AID_C,0,0,0)!=AID_B) die(92);
        die(gc(execve,F_MINI,argv,plain_env,0)==0?0:91);
    }
    if(child_code(pid)!=(AID_C&255)) return 6;
    /* no_new_privs turns the bit off, and takes the effective id back to the real one. */
    pid=gfork();
    if(pid<0) return 7;
    if(!pid) {
        if(gc(setresuid,AID_A,AID_B,AID_C,0)) die(90);
        if(gc(setfsuid,AID_C,0,0,0)!=AID_B) die(92);
        if(gc(prctl,PR_SET_NO_NEW_PRIVS,1,0,0)) die(93);
        die(gc(execve,F_MINI,argv,plain_env,0)==0?0:91);
    }
    return child_code(pid)==(AID_A&255)?0:8;
}

CASE(stage_m2_13_fds) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=7) return 1;
    long keep=text_num(boot->argv[2]), closed=text_num(boot->argv[3]);
    long vfd=text_num(boot->argv[4]), ref=text_num(boot->argv[5]), sync=text_num(boot->argv[6]);
    if(gc(fcntl,closed,F_GETFD,0,0)!=-EBADF) return 2;
    if(gc(fcntl,keep,F_GETFD,0,0)) return 3;
    if(gc(write,keep,"k",1,0)!=1) return 4;
    /* The same object, not a similar one, from the first call of the new image. */
    if(shim_vfd_ref(vfd)!=ref) return 5;
    if(op(APPOS_TEST_VSTAT,ref,APPOS_VSTAT_CLOSES,0)) return 6;
    uint64_t v=77;
    if(gc(ioctl,vfd,APPOS_TDEV_ECHO,&v,0) || v!=78) return 7;
    if(shim_vfd_ref(vfd+1)!=ref) return 8;              /* the dup without CLOEXEC */
    if(gc(fcntl,vfd+2,F_GETFD,0,0)!=-EBADF) return 9;   /* the one with it */
    if(!shim_vfd_ref(sync)) return 10;
    /* The file offset is the open file's, kept where the object is. */
    if(gc(lseek,sync,0,1,0)!=3) return 11;
    /* /proc/self/fd sees what is open, and nothing of the shim's. */
    long dir=gc(openat,AT_FDCWD_,"/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if(dir<0) return 12;
    static char buf[4096];
    long n=gc(getdents64,dir,buf,sizeof(buf),0);
    if(n<=0) return 13;
    for(long at=0;at<n;) {
        unsigned short reclen;
        memcpy(&reclen,buf+at+16,2);
        if(text_num(buf+at+19)>=SHIM_FD_BASE) return 14;
        at+=reclen;
    }
    return 0;
}

CASE(m2_13_fds) {
    int r=setup(); if(r) return r;
    int p[2];
    if(gc(pipe2,p,0,0,0)) return 1;
    int q[2];
    if(gc(pipe2,q,O_CLOEXEC,0,0)) return 2;
    long vfd=gc(openat,AT_FDCWD_,STREAM,O_RDWR,0);
    if(vfd<0) return 3;
    long ref=shim_vfd_ref(vfd);
    if(!ref) return 4;
    if(gc(dup3,vfd,vfd+1,0,0)!=vfd+1) return 5;
    if(gc(dup3,vfd,vfd+2,O_CLOEXEC,0)!=vfd+2) return 6;
    long sync=gc(openat,AT_FDCWD_,VALUE,O_RDWR,0);
    if(sync<0) return 7;
    if(gc(lseek,sync,3,0,0)!=3) return 8;
    long before=op(APPOS_TEST_VSTAT,0,APPOS_VSTAT_CLOSES_ALL,0);
    long pid=gfork();
    if(pid<0) return 9;
    if(!pid) {
        static char a[24],b[24],c[24],d[24],e[24];
        static char *argv[8]={"/init","stage_m2_13_fds",a,b,c,d,e,0};
        num_text(a,p[1]); num_text(b,q[1]); num_text(c,vfd); num_text(d,ref); num_text(e,sync);
        die((int)-gc(execve,self,argv,plain_env,0));
    }
    int code=child_code(pid);
    if(code) return code;
    char byte=0;
    if(gc(read,p[0],&byte,1,0)!=1 || byte!='k') return 10;
    /* The child held copies: its end, exec or not, took nothing from the object. */
    if(op(APPOS_TEST_VSTAT,ref,APPOS_VSTAT_ALIVE,0)!=1) return 11;
    if(op(APPOS_TEST_VSTAT,0,APPOS_VSTAT_CLOSES_ALL,0)!=before) return 12;
    return 0;
}

CASE(stage_m2_13_sigsys) {
    int r=stage_begin(); if(r) return r;
    unsigned long want=BIT(SIGSYS)|BIT(SIGUSR1);
    if(guest_view()!=want) return 1;
    /* The guest's bit is virtual: a real one would be fatal on the next trap. */
    if(status_hex("SigBlk:\t")!=BIT(SIGUSR1)) return 2;
    if(gc(prctl,PR_GET_SECCOMP,0,0,0)!=SECCOMP_MODE_FILTER) return 3;
    struct __kernel_sigaction old;
    memset(&old,0xff,sizeof(old));
    if(gc(rt_sigaction,SIGSYS,0,&old,8) || old.sa_handler!=SIG_IGN) return 4;
    if(op(APPOS_TEST_ECHO,3,0,0)!=3) return 5;
    return 0;
}

CASE(m2_13_sigsys) {
    int r=setup(); if(r) return r;
    IN_CHILD(unsigned long bits=BIT(SIGSYS)|BIT(SIGUSR1);
             struct { unsigned short len; const void *filter; } prog;
             struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
             struct __kernel_sigaction ignore={.sa_handler=SIG_IGN};
             prog.len=1; prog.filter=&allow;
             if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) die(1);
             if(gc(rt_sigaction,SIGSYS,&ignore,0,8)) die(2);
             if(gc(rt_sigprocmask,SIG_SETMASK,&bits,0,8)) die(3);
             die((int)-gexec(self,"stage_m2_13_sigsys",0,0,0)));
    return 0;
}

/* A kill(SIGSYS) the guest held survives exec like any other pending signal. */
CASE(stage_m2_13_pending) {
    int r=stage_begin(); if(r) return r;
    if(guest_view()!=BIT(SIGSYS)) return 1;
    if(catch(SIGSYS,on_signal,0,0)) return 2;
    if(handled) return 3;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 4;
    return handled==1?0:5;
}

CASE(m2_13_pending_sigsys) {
    int r=setup(); if(r) return r;
    IN_CHILD(unsigned long bits=BIT(SIGSYS);
             if(catch(SIGSYS,on_signal,0,0)) die(1);
             if(gc(rt_sigprocmask,SIG_SETMASK,&bits,0,8)) die(2);
             if(gc(kill,g0(getpid),SIGSYS,0,0)) die(3);
             die((int)-gexec(self,"stage_m2_13_pending",0,0,0)));
    return 0;
}

CASE(stage_m2_13_handler) {
    int r=stage_begin(); if(r) return r;
    unsigned long want=BIT(SIGUSR1)|BIT(SIGUSR2);
    if(guest_view()!=want) return 1;
    /* The kernel sees the guest's mask, not the handler's all-blocked one. */
    if(status_hex("SigBlk:\t")!=want) return 2;
    /* The handler itself is gone, and the signal it came for is not pending. */
    struct __kernel_sigaction old;
    memset(&old,0xff,sizeof(old));
    if(gc(rt_sigaction,SIGUSR1,0,&old,8) || old.sa_handler!=SIG_DFL) return 3;
    /* Signals blocked by the handler's mask stay blocked, and still arrive. */
    if(catch(SIGUSR2,on_signal,0,0)) return 4;
    if(gc(kill,g0(getpid),SIGUSR2,0,0)) return 5;
    if(handled) return 6;
    const unsigned long open=BIT(SIGUSR1);
    if(gc(rt_sigprocmask,SIG_SETMASK,&open,0,8)) return 7;
    return handled==1?0:8;
}

static void exec_from_handler(int sig) {
    (void)sig;
    die((int)-gexec(self,"stage_m2_13_handler",0,0,0));
}

CASE(m2_13_from_handler) {
    int r=setup(); if(r) return r;
    IN_CHILD(if(catch(SIGUSR1,exec_from_handler,0,BIT(SIGUSR2))) die(1);
             gc(kill,g0(getpid),SIGUSR1,0,0);
             die(2));
    return 0;
}

CASE(stage_m2_13_threads) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=3) return 1;
    long host=s0(getpid);
    if(host!=text_num(boot->argv[2])) return 2;
    if(s0(gettid)!=host || g0(gettid)!=host) return 3;  /* the survivor takes the pid */
    if(count_tasks()!=1) return 4;
    if(op(APPOS_TEST_ECHO,9,0,0)!=9) return 5;
    return op(APPOS_TEST_STATS,APPOS_STAT_CHANNELS,0,0)==1?0:6;
}

static volatile int threads_up;
static void th_block(void *arg) {
    (void)arg;
    __atomic_add_fetch(&threads_up,1,__ATOMIC_RELEASE);
    op(APPOS_TEST_BLOCK,60000,-EINTR,0);
}
static void th_sleep(void *arg) {
    (void)arg;
    __atomic_add_fetch(&threads_up,1,__ATOMIC_RELEASE);
    struct timespec t={60,0};
    gc(nanosleep,&t,0,0,0);
}
static void th_exec(void *arg) {
    static char pid[24];
    while(__atomic_load_n(&threads_up,__ATOMIC_ACQUIRE)<2) pause_ns(MS/5);
    pause_ns(MS);
    num_text(pid,g0(getpid));
    die(200+(int)-gexec(self,arg,pid,0,0));
}

CASE(m2_13_threads) {
    int r=setup(); if(r) return r;
    for(unsigned round=0;round<40;round++) {
        long pid=gfork();
        if(pid<0) return 1;
        if(!pid) {
            static struct thread t[3];
            if(thread_start(&t[0],th_block,0)<=0) die(2);
            if(thread_start(&t[1],th_sleep,0)<=0) die(3);
            if(thread_start(&t[2],th_exec,"stage_m2_13_threads")<=0) die(4);
            /* The leader is not the one that execs: it goes with the rest. */
            struct timespec sleep={60,0};
            gc(nanosleep,&sleep,0,0,0);
            die(5);
        }
        int code=child_code(pid);
        if(code) return code;
    }
    return 0;
}

static volatile int race_go;
static void th_race(void *arg) {
    while(!__atomic_load_n(&race_go,__ATOMIC_ACQUIRE)) {}
    gexec(arg,"stage_m2_13_named",arg,0,0);
}

/* Two threads, one set of slots: the image that starts is whole. */
CASE(m2_13_two_execers) {
    int r=setup(); if(r) return r;
    if(link_self(F_LINK_A) || link_self(F_LINK_B)) return 1;
    for(unsigned round=0;round<40;round++) {
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) {
            static struct thread t[2];
            if(thread_start(&t[0],th_race,F_LINK_A)<=0) die(3);
            if(thread_start(&t[1],th_race,F_LINK_B)<=0) die(4);
            __atomic_store_n(&race_go,1,__ATOMIC_RELEASE);
            struct timespec sleep={60,0};
            gc(nanosleep,&sleep,0,0,0);
            die(5);
        }
        int code=child_code(pid);
        if(code) return code;
    }
    return 0;
}

CASE(stage_m2_13_vfork) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=3) return 1;
    long uid=text_num(boot->argv[2]);
    if(g0(getuid)!=uid || g0(geteuid)!=uid) return 2;
    if(g0(getppid)!=1) return 3;
    return op(APPOS_TEST_STATS,APPOS_STAT_VFORK,0,0)==0?0:4;
}

CASE(m2_13_vfork) {
    int r=setup(); if(r) return r;
    static struct vfork_plan plan;
    static char *argv[4]={"/init","stage_m2_13_vfork",0,0};
    static char uid[24];
    argv[2]=uid;
    plan.flags=CLONE_VM|CLONE_VFORK|SIGCHLD;
    plan.path=self; plan.argv=argv; plan.envp=(char *const *)plain_env;
    /* A child that never spoke to the service: exec is what registers it. */
    plan.nr=__NR_getppid;
    num_text(uid,0);
    long pid=guest.vfork(&plan);
    if(pid<=0) return 1;
    int code=child_code(pid);
    if(code) return code;
    /* A child that changed who it is: the new image is the child, not the parent. */
    plan.nr=__NR_setresuid; plan.a0=plan.a1=plan.a2=AID_A;
    num_text(uid,AID_A);
    pid=guest.vfork(&plan);
    if(pid<=0) return 2;
    code=child_code(pid);
    if(code) return code;
    if(g0(getuid) || g0(geteuid)) return 3;
    /* A failed exec comes back to the child, whose exit ends the vfork. */
    plan.nr=__NR_getppid;
    plan.path="m2_13_no_such_file";
    pid=guest.vfork(&plan);
    if(pid<=0) return 4;
    if(reap(pid)!=111<<8) return 5;
    /* A script needs a table the parent would be left holding. */
    static char line[SELF_CAP+64];
    append(append(append(line,"#!"),self)," stage_m2_13_script\n");
    if(file_put(F_SCRIPT,line,slen(line),0755)) return 6;
    static char *script_args[4]={"ignored","one","two",0};
    plan.path=F_SCRIPT; plan.argv=script_args;
    long maps=maps_count();
    for(unsigned i=0;i<16;i++) {
        pid=guest.vfork(&plan);
        if(pid<=0) return 7;
        code=child_code(pid);
        if(code) return code;
    }
    return maps_count()==maps?0:8;
}

CASE(stage_m2_13_script) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=5) return 1;
    if(!equal(boot->argv[0],self) || !equal(boot->argv[2],F_SCRIPT)) return 2;
    if(!equal(boot->argv[3],"one") || !equal(boot->argv[4],"two")) return 3;
    return comm_is(F_SCRIPT)?0:4;
}

CASE(stage_m2_13_script2) {
    int r=stage_begin(); if(r) return r;
    /* Each level puts its interpreter, its argument and its own name in front. */
    static const char *const want[]={0,"stage_m2_13_script2","m2_13_inner","tail arg",F_SCRIPT,
                                     F_SCRIPT2,"one"};
    if(boot->argc!=7) return 1;
    if(!equal(boot->argv[0],self)) return 2;
    for(unsigned i=1;i<7;i++) if(!equal(boot->argv[i],want[i])) return 3;
    return comm_is(F_SCRIPT2)?0:4;
}

CASE(m2_13_script) {
    int r=setup(); if(r) return r;
    static char *args[4]={"ignored","one","two",0};
    static char line[SELF_CAP+128];
    append(append(append(line,"#!  "),self)," stage_m2_13_script  \t\nnever read\n");
    if(file_put(F_SCRIPT,line,slen(line),0755)) return 1;
    IN_CHILD(die((int)-gc(execve,F_SCRIPT,args,plain_env,0)));
    /* A script that is another script's interpreter. */
    line[0]=0;
    append(append(append(line,"#!"),self)," stage_m2_13_script2\n");
    if(file_put("m2_13_inner",line,slen(line),0755)) return 2;
    static const char middle[]="#!m2_13_inner tail arg\n";
    if(file_put(F_SCRIPT,middle,sizeof(middle)-1,0755)) return 3;
    /* m2_13_script2 -> m2_13_script -> m2_13_inner "tail arg" -> this binary */
    static const char outer[]="#!" F_SCRIPT " \n";
    static char *one[3]={"ignored","one",0};
    if(file_put(F_SCRIPT2,outer,sizeof(outer)-1,0755)) return 4;
    IN_CHILD(die((int)-gc(execve,F_SCRIPT2,one,plain_env,0)));
    /* Refused, each the way the kernel refuses it. */
#define SCRIPT(id,want,text) do { if(file_put(F_BAD,text,sizeof(text)-1,0755)) return id; \
        if(gc(execve,F_BAD,args,plain_env,0)!=(want)) return id+1; } while(0)
    SCRIPT(10,-ENOEXEC,"#!\n");
    SCRIPT(12,-ENOEXEC,"#!   \t\n");
    SCRIPT(14,-ENOENT,"#!/m2_13/no-such-shell\n");
    SCRIPT(16,-ENOEXEC,"#");
    /* A name the buffer cut off must not run; one that fits needs no newline. */
    static char cut[400];
    memset(cut,'a',sizeof(cut));
    cut[0]='#'; cut[1]='!';
    if(file_put(F_BAD,cut,sizeof(cut),0755)) return 18;
    if(gc(execve,F_BAD,args,plain_env,0)!=-ENOEXEC) return 19;
    SCRIPT(20,-ENOENT,"#!/m2_13/fits");
    /* Past the depth the kernel allows. */
    if(file_put("m2_13_loop","#!m2_13_loop\n",13,0755)) return 22;
    if(gc(execve,"m2_13_loop",args,plain_env,0)!=-ELOOP) return 23;
    /* A script through an fd that exec will close has no name left to give. */
    line[0]=0;
    append(append(append(line,"#!"),self)," stage_m2_13_script\n");
    if(file_put(F_BAD,line,slen(line),0755)) return 24;
    long fd=gc(openat,AT_FDCWD_,F_BAD,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 25;
    if(gc6(execveat,fd,"",args,plain_env,AT_EMPTY_PATH_,0)!=-ENOENT) return 26;
    return 0;
}

CASE(stage_m2_13_chain) {
    int r=stage_begin(); if(r) return r;
    if(boot->argc!=5) return 1;
    long left=text_num(boot->argv[2]), out=text_num(boot->argv[3]), host=text_num(boot->argv[4]);
    if(s0(getpid)!=host || g0(getpid)!=host) return 2;
    if(g0(geteuid)!=AID_A) return 3;
    if(guest_view()!=(BIT(SIGSYS)|BIT(SIGTERM))) return 4;
    if(gc(prctl,PR_GET_SECCOMP,0,0,0)!=SECCOMP_MODE_FILTER) return 5;
    if(gc(write,out,"c",1,0)!=1) return 6;
    if(!left) return 0;
    static char n[24];
    num_text(n,left-1);
    return 100+(int)-gexec(self,"stage_m2_13_chain",n,boot->argv[3],boot->argv[4]);
}

CASE(m2_13_chain) {
    int r=setup(); if(r) return r;
    int p[2];
    if(gc(pipe2,p,0,0,0)) return 1;
    long pid=gfork();
    if(pid<0) return 2;
    if(!pid) {
        static char out[24], host[24];
        unsigned long bits=BIT(SIGSYS)|BIT(SIGTERM);
        struct { unsigned short len; const void *filter; } prog;
        struct sock_filter allow={BPF_RET|BPF_K,0,0,SECCOMP_RET_ALLOW};
        prog.len=1; prog.filter=&allow;
        if(gc(seccomp,SECCOMP_SET_MODE_FILTER,0,&prog,0)) die(3);
        if(drop_to_guest(AID_A)) die(4);
        if(gc(rt_sigprocmask,SIG_SETMASK,&bits,0,8)) die(5);
        num_text(out,p[1]);
        num_text(host,g0(getpid));
        die((int)-gexec(self,"stage_m2_13_chain","2",out,host));
    }
    int code=child_code(pid);
    if(code) return code;
    char got[4];
    if(gc(read,p[0],got,4,0)!=3) return 6;
    return 0;
}

/* Spins through exec until stopped. */
CASE(stage_m2_13_loop) {
    int r=stage_begin(); if(r) return r;
    return (int)-gexec(self,"stage_m2_13_loop",0,0,0);
}

/* A signal sent while the process has no handler of any kind is still the guest's. */
CASE(m2_13_signal_midway) {
    int r=setup(); if(r) return r;
    uint64_t seed=now();
    for(unsigned round=0;round<60;round++) {
        long pid=gfork();
        if(pid<0) return 1;
        if(!pid) die((int)-gexec(self,"stage_m2_13_loop",0,0,0));
        seed=seed*6364136223846793005ULL+1442695040888963407ULL;
        pause_ns(seed>>32&0x7fffff);
        if(gc(kill,pid,SIGTERM,0,0)) return 2;
        long s=reap(pid);
        if(s<0) return 3;
        if(!(WTERMSIG_(s)==SIGTERM && !(s&0xff00))) return 4;
    }
    return 0;
}

/* Between its two images a process has not gone anywhere. */
CASE(m2_13_kill_window) {
    int r=setup(); if(r) return r;
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) die((int)-gexec(self,"stage_m2_13_loop",0,0,0));
    uint64_t end=now()+1000*MS;
    unsigned long calls=0;
    while(now()<end) {
        long k=gc(kill,pid,0,0,0);
        if(k) { gc(kill,pid,SIGKILL,0,0); reap(pid); return 2; }
        calls++;
    }
    if(gc(kill,pid,SIGKILL,0,0)) return 3;
    long s=reap(pid);
    return s>=0 && WTERMSIG_(s)==SIGKILL && calls?0:4;
}

/* The path a device breaks and a laptop does not: an exec's two ends against the service,
 * and the watch socket's close against a new image with no handler yet. */
CASE(m2_13_stress) {
    int r=setup(); if(r) return r;
    static char *argv[2]={"mini",0};
    mini_init(&elf);
    if(file_put(F_MINI,&elf,sizeof(elf),0755)) return 1;
    uint64_t start=now(), end=start+22000*MS;
    unsigned rounds=0;
    while(rounds<3000 && now()<end) {
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) die(100+(int)-gc(execve,F_MINI,argv,plain_env,0));
        int code=child_code(pid);
        if(code) { return code==0?3:code; }
        rounds++;
    }
    char line[128], *p=line;
    p=append(p,"{\"check\":\"m2_13_stress\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"rounds\":");
    num_text(p,rounds);
    p+=slen(p);
    p=append(p,",\"us_per_round\":");
    num_text(p,rounds?(long)((now()-start)/1000/rounds):0);
    p+=slen(p);
    p=append(p,"}}\n");
    writeall(1,line,(size_t)(p-line));
    return rounds>=500?0:4;
}

/* Real guests. Which one depends on where this runs, as in m1_06. */
static int on_device(void) { return s3(faccessat,AT_FDCWD_,DEVICE_ROOT DEVICE_LINKER,4)==0; }

static long loader_path(char *out, size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}

static void note(const char *check, int status, const char *output) {
    char line[1800], *p=line;
    p=append(p,"{\"check\":\""); p=append(p,check);
    p=append(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    num_text(p,status);
    p+=slen(p);
    p=append(p,",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)output;*s && p<line+1740;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\'; *p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=append(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

static long run_guest(const char *root, const char *path, char *const *guest_args, char *const *envp,
                      char *output, int *status) {
    static char loader[ELF_MAX_PATH];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));
    if(r) return r;
    unsigned n=0;
    argv[n++]="/init"; argv[n++]=(char *)root; argv[n++]=(char *)path;
    while(*guest_args && n<15) argv[n++]=*guest_args++;
    argv[n]=0;
    int p[2];
    r=s2(pipe2,p,O_CLOEXEC);
    if(r) return r;
    long pid=forkproc();
    if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);
        s3(dup3,p[1],2,0);
        const unsigned long none=0;
        s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    size_t got=0;
    uint64_t deadline=now()+RUN_NS;
    for(;;) {
        if(now()>=deadline) { s2(kill,pid,SIGKILL); break; }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
        if(k==-EINTR) continue;
        if(k<=0) break;
        got+=(size_t)k;
        if(got==OUTPUT_CAP-1) break;
    }
    output[got]=0;
    s1(close,p[0]);
    long w;
    do w=waitfor(pid,status,0); while(w==-EINTR);
    return w==pid?0:w;
}

static char device_libs[ELF_MAX_PATH+32];
static char *device_env[]={device_libs,"APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
static long device_env_build(void) {
    char *p=append(device_libs,"LD_LIBRARY_PATH=");
    long n=s2(getcwd,p,ELF_MAX_PATH);
    if(n<=0) return -EIO;
    append(p+n-1,DEVICE_LIBS);
    return 0;
}
static char *const x86_env[]={"PATH=/bin:/usr/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};

/* A fixed name, whatever is left of the pid, in every line of a chain. */
static int same_pid(const char *output, const char *key, unsigned want) {
    size_t n=slen(key);
    long pid=-1;
    unsigned seen=0;
    for(const char *t=output;*t;t++) {
        size_t i=0;
        while(i<n && t[i]==key[i]) i++;
        if(i<n) continue;
        long v=text_num(t+n);
        if(pid>=0 && v!=pid) return 0;
        pid=v;
        seen++;
    }
    return seen==want;
}

/* The three execs of init, as real images: an interpreter, a stack and bionic each
 * time, the same process throughout, and each image seeing itself. */
CASE(m2_13_guest_chain) {
    static char output[OUTPUT_CAP];
    int status=-1;
    if(on_device()) {
        char *args[]={"2",0};
        if(device_env_build()) return 1;
        if(run_guest(DEVICE_ROOT,DEVICE_PROBE,args,device_env,output,&status)) return 2;
        note("m2_13_guest_chain",status,output);
        if(status) return 3;
        if(!contains(output,"probe left=2 ") || !contains(output,"probe left=1 ") ||
           !contains(output,"probe left=0 ")) return 4;
        if(!same_pid(output," pid=",3)) return 5;
        if(!contains(output,"exe=" DEVICE_PROBE "\n")) return 6;
        if(!contains(output,"comm=m2_13_probe\n")) return 7;
        if(!contains(output,"cmdline=" DEVICE_PROBE "|0|\n")) return 8;
        if(!contains(output,"auxv=1 execfn=" DEVICE_PROBE "\n")) return 9;
        if(!contains(output,"environ=1\n")) return 10;
        /* The kernel would say the App's uid; /proc/self/exe is a name like any other. */
        if(!contains(output,"aux-uid=0 secure=0\n")) return 22;
        if(!contains(output,"retitled=" DEVICE_PROBE "|Z|\n")) return 25;
        return contains(output,"comm=exe\n") && contains(output,"auxv=1 execfn=/proc/self/exe\n")?0:23;
    }
    static const char chain[]=
        "#!/bin/sh\n"
        "echo \"step $1 pid=$$\"\n"
        "case \"$1\" in\n"
        "1) exec \"$0\" 2 ;;\n"
        "2) exec \"$0\" 3 ;;\n"
        "esac\n"
        "cd /tmp\n"
        "/proc/self/exe\n"
        "echo \"exe=$(readlink /proc/self/exe)\"\n"
        "echo \"comm=$(cat /proc/self/comm)\"\n"
        "echo \"cmdline=$(tr '\\0' '|' </proc/self/cmdline)\"\n"
        "echo \"auxv=$(od -An -tx8 -v /proc/self/auxv | tr -d '\\n')\"\n"
        "exec /bin/cat /proc/self/comm\n";
    if(file_put("/m2_13_chain.sh",chain,sizeof(chain)-1,0755)) return 11;
    if(s3(symlinkat,"/",AT_FDCWD_,X86_ROOT) && s3(faccessat,AT_FDCWD_,X86_ROOT,0)) return 12;
    char *args[]={"sh",(char *)X86_CHAIN,"1",0};
    if(run_guest(X86_ROOT,X86_BUSYBOX,args,x86_env,output,&status)) return 13;
    note("m2_13_guest_chain",status,output);
    if(status) return 14;
    if(!same_pid(output," pid=",3)) return 15;
    if(!contains(output,"step 3 pid=")) return 16;
    /* busybox, reached through its own name: argv[0] says exe, which is no applet. */
    if(!contains(output,"exe: applet not found\n")) return 24;
    if(!contains(output,"exe=" X86_BUSYBOX "\n")) return 17;
    if(!contains(output,"comm=cat\n")) return 18;
    if(!contains(output,"cmdline=tr|")) return 19;
    /* The kernel's vector describes the loader, which has AT_ENTRY in 5a... */
    if(!contains(output,"auxv=")) return 20;
    return contains(output,"0000005a0")?21:0;
}

/* The first guest fails like any other, before anything has happened. */
CASE(m2_13_boot_errors) {
    static char output[OUTPUT_CAP];
    int status=-1;
    char *none[]={0};
    if(run_guest("","/m2_13/no-such-guest",none,x86_env,output,&status)) return 1;
    if(status!=(3+ENOENT)<<8) return 2;
    if(file_put(F_BAD,"hello\n",6,0755)) return 3;
    if(run_guest("",F_BAD,none,x86_env,output,&status)) return 4;
    return status==(3+ENOEXEC)<<8?0:5;
}
