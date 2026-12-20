/* M4-03: libc's svc stubs rewritten to enter the shim directly (direct.c), on x86_64 and the
 * device alike. The library is made up here: an ELF whose only note is a build-id, and a
 * page of stubs shaped like bionic's, mapped by a trapped mmap exactly as the guest's linker
 * maps libc. Its build-id is registered as known for this process only (shim_patch_extra).
 *
 *   m4_03_patch   the known library's stubs are rewritten; each call through one is not a
 *                 trap (shim_stats.traps does not move, .direct does) and gives what the same
 *                 call through a trap gives: return value, errno, side effect. A library
 *                 with another build-id is left as it is, and its stubs still trap.
 *   m4_03_patch_restart  a call the service answers (chroot is forwarded), through a rewritten
 *                 stub, many times while signals arrive: every call completes, every guest
 *                 handler runs. (chroot is rewritten only here: rewrite_nrs does not have it.)
 */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define HOSTS "/system/etc/hosts"
#define TEXT_OFF 0x1000L
#define FILE_SIZE 0x2000L
#define SLOT_SIZE 32U

extern const char stub_start[], stub_call6[], stub_end[];
static long (*gcall)(long,long,long,long,long,long,long);
static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    gcall=(void *)((unsigned long)page+(unsigned long)(stub_call6-stub_start));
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
    if(shim_service_attach_image()) return 93;
    return 0;
}

/* The stubs, one per SLOT_SIZE, in the order of nrs below; each returns the raw result. */
static const unsigned nrs[]={__NR_umask,__NR_newfstatat,__NR_openat,__NR_faccessat,__NR_readlinkat,__NR_chroot};
#define NSTUBS (sizeof(nrs)/sizeof(nrs[0]))
static struct shim_patch_site sites[NSTUBS];
static unsigned long svc_at(unsigned i) {
#if defined(__aarch64__)
    return TEXT_OFF+i*SLOT_SIZE+4;          /* mov x8 ; svc */
#else
    return TEXT_OFF+i*SLOT_SIZE+3+5;        /* mov %rcx,%r10 ; mov $nr,%eax ; syscall */
#endif
}
static void stub_put(unsigned char *p, unsigned nr) {
#if defined(__aarch64__)
    const uint32_t w[4]={0xd2800008U|(nr<<5),0xd4000001U,0xb140041fU,0xd65f03c0U};
    memcpy(p,w,sizeof(w));
#else
    const unsigned char head[]={0x49,0x89,0xca,0xb8};
    memcpy(p,head,4);memcpy(p+4,&nr,4);
    p[8]=0x0f;p[9]=0x05;p[10]=0xc3;
#endif
}
static const unsigned char test_id[16]={'A','P','P','O','S','-','M','4','-','0','3','-','T','E','S','T'};
/* An ELF of FILE_SIZE bytes: header, one PT_NOTE with the build-id, the stubs at TEXT_OFF. */
static long make_lib(int known_id) {
    static unsigned char file[FILE_SIZE];
    memset(file,0,sizeof(file));
    Elf64_Ehdr *eh=(Elf64_Ehdr *)file;
    eh->e_ident[0]=0x7f;eh->e_ident[1]='E';eh->e_ident[2]='L';eh->e_ident[3]='F';
    eh->e_ident[EI_CLASS]=ELFCLASS64;eh->e_ident[EI_DATA]=ELFDATA2LSB;eh->e_ident[EI_VERSION]=EV_CURRENT;
    eh->e_type=ET_DYN;eh->e_version=EV_CURRENT;
    eh->e_phoff=sizeof(*eh);eh->e_phentsize=sizeof(Elf64_Phdr);eh->e_phnum=1;eh->e_ehsize=sizeof(*eh);
    Elf64_Phdr *ph=(Elf64_Phdr *)(file+sizeof(*eh));
    unsigned long note=0x100;
    ph->p_type=PT_NOTE;ph->p_offset=note;ph->p_filesz=ph->p_memsz=12+4+16;ph->p_align=4;
    uint32_t hdr[3]={4,16,3};
    memcpy(file+note,hdr,12);memcpy(file+note+12,"GNU",4);memcpy(file+note+16,test_id,16);
    if(!known_id) file[note+16+15]^=0xff;
    for(unsigned i=0;i<NSTUBS;i++) stub_put(file+TEXT_OFF+i*SLOT_SIZE,nrs[i]);
    /* A file in the App's directory, where guest libraries live (M0-09: PROT_EXEC there is
     * granted); a memfd where that cannot be written. */
    const char *name=known_id?"m4_03_lib_known.so":"m4_03_lib_other.so";
    long fd=s4(openat,AT_FDCWD_,name,O_RDWR|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd>=0) s3(unlinkat,AT_FDCWD_,name,0);
    else fd=s2(memfd_create,name,0);
    if(fd<0) return fd;
    if(writeall((int)fd,file,sizeof(file))<0) { s1(close,fd); return -EIO; }
    return fd;
}
static struct shim_known_lib test_lib;
static long map_lib(long fd) {
    return gcall(__NR_mmap,0,PAGE,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,TEXT_OFF);
}
typedef long (*stub_fn)(long,long,long,long);
static stub_fn stub_of(long base, unsigned i) { return (stub_fn)(base+(long)(i*SLOT_SIZE)); }
static int stub_untouched(long base, unsigned i) {
    unsigned char want[SLOT_SIZE];
    memset(want,0,sizeof(want));
    stub_put(want,nrs[i]);
    const unsigned char *p=(const unsigned char *)(base+(long)(i*SLOT_SIZE));
    for(unsigned k=0;k<12;k++) if(p[k]!=want[k]) return 0;
    return 1;
}

static int same_stat(const struct stat *a, const struct stat *b) {
    return a->st_ino==b->st_ino && a->st_dev==b->st_dev && a->st_size==b->st_size && a->st_mode==b->st_mode;
}

static void put_u(char **q, const char *key, unsigned long v) {
    for(const char *k=key;*k;) *(*q)++=*k++;
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *(*q)++=d[--n];
}
/* What the rewrite did to the known library, for the evidence. */
static void report(long base) {
    char t[256],*q=t;
    put_u(&q,"{\"check\":\"m4_03_patch\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"patched\":",shim_patch_last.patched);
    put_u(&q,",\"skipped\":",shim_patch_last.skipped);
    put_u(&q,",\"slots_page\":",shim_patch_last.slots!=0);
    put_u(&q,",\"this_mapping\":",shim_patch_last.addr==(unsigned long)base);
    *q++='}';*q++='}';*q++='\n';
    writeall(1,t,(size_t)(q-t));
}

CASE(m4_03_patch) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<NSTUBS;i++) sites[i]=(struct shim_patch_site){(uint32_t)svc_at(i),nrs[i]};
    test_lib=(struct shim_known_lib){"m4_03 test",FILE_SIZE,16,{0},sites,NSTUBS};
    memcpy(test_lib.id,test_id,16);
    shim_patch_extra=&test_lib;
    /* Known: the five calls rewrite_nrs has are rewritten, chroot (not in it) is not. */
    long fd=make_lib(1);
    CHECK(1,fd>=0);
    long base=map_lib(fd);
    CHECK(2,!bad(base));
    report(base);
    CHECK(3,shim_patch_last.addr==(unsigned long)base && shim_patch_last.patched==NSTUBS-1 && shim_patch_last.slots);
    for(unsigned i=0;i<NSTUBS-1;i++) CHECK(4,!stub_untouched(base,i));
    CHECK(5,stub_untouched(base,NSTUBS-1));
    /* umask: the old value back, and the new one is what the next (trapped) call sees. */
    unsigned long traps=shim_stats.traps, direct=shim_stats.direct;
    long old=gcall(__NR_umask,022,0,0,0,0,0);
    CHECK(10,stub_of(base,0)(077,0,0,0)==022);
    CHECK(11,shim_stats.traps==traps+1 && shim_stats.direct==direct+1);
    CHECK(12,gcall(__NR_umask,old,0,0,0,0,0)==077);
    /* newfstatat: the same answer through the view. */
    struct stat a, b;
    memset(&a,0,sizeof(a));memset(&b,0,sizeof(b));
    traps=shim_stats.traps;direct=shim_stats.direct;
    CHECK(20,stub_of(base,1)(AT_FDCWD_,(long)HOSTS,(long)&a,0)==0);
    CHECK(21,shim_stats.traps==traps && shim_stats.direct==direct+1);
    CHECK(22,gcall(__NR_newfstatat,AT_FDCWD_,(long)HOSTS,(long)&b,0,0,0)==0 && same_stat(&a,&b));
    /* openat: errno, and a real fd the trapped fstat agrees on. */
    traps=shim_stats.traps;direct=shim_stats.direct;
    CHECK(30,stub_of(base,2)(AT_FDCWD_,(long)"/system/etc/no-such-file",O_RDONLY|O_CLOEXEC,0)==-ENOENT);
    CHECK(31,gcall(__NR_openat,AT_FDCWD_,(long)"/system/etc/no-such-file",O_RDONLY|O_CLOEXEC,0,0,0)==-ENOENT);
    long ofd=stub_of(base,2)(AT_FDCWD_,(long)HOSTS,O_RDONLY|O_CLOEXEC,0);
    CHECK(32,ofd>=0);
    CHECK(33,gcall(__NR_fstat,ofd,(long)&b,0,0,0,0)==0 && same_stat(&a,&b));
    gcall(__NR_close,ofd,0,0,0,0,0);
    /* faccessat and readlinkat, success and failure alike. */
    CHECK(40,stub_of(base,3)(AT_FDCWD_,(long)HOSTS,4,0)==gcall(__NR_faccessat,AT_FDCWD_,(long)HOSTS,4,0,0,0));
    CHECK(41,stub_of(base,3)(AT_FDCWD_,(long)"/nope",0,0)==-ENOENT);
    char l1[256], l2[256];
    long n1=stub_of(base,4)(AT_FDCWD_,(long)"/proc/self/exe",(long)l1,sizeof(l1));
    long n2=gcall(__NR_readlinkat,AT_FDCWD_,(long)"/proc/self/exe",(long)l2,sizeof(l2),0,0);
    CHECK(42,n1>0 && n1==n2);
    for(long i=0;i<n1;i++) CHECK(43,l1[i]==l2[i]);
    CHECK(44,stub_of(base,4)(AT_FDCWD_,(long)HOSTS,(long)l1,sizeof(l1))==-EINVAL);
    /* Six through the rewritten stubs, none of them a trap; four trapped comparisons. */
    CHECK(45,shim_stats.direct==direct+6 && shim_stats.traps==traps+4);
    /* The stub that was not rewritten still traps. */
    traps=shim_stats.traps;
    stub_of(base,5)((long)"/",0,0,0);
    CHECK(50,shim_stats.traps==traps+1);
    /* Unknown build-id: nothing rewritten, and its stubs trap. */
    shim_patch_last=(struct shim_patch_report){0};
    long ufd=make_lib(0);
    CHECK(60,ufd>=0);
    long other=map_lib(ufd);
    CHECK(61,!bad(other));
    CHECK(62,shim_patch_last.addr==0 && shim_patch_last.patched==0);
    for(unsigned i=0;i<NSTUBS;i++) CHECK(63,stub_untouched(other,i));
    traps=shim_stats.traps;direct=shim_stats.direct;
    CHECK(64,stub_of(other,1)(AT_FDCWD_,(long)HOSTS,(long)&b,0)==0 && same_stat(&a,&b));
    CHECK(65,shim_stats.traps==traps+1 && shim_stats.direct==direct);
    /* Not executable: not looked at. */
    shim_patch_last=(struct shim_patch_report){0};
    long ro=gcall(__NR_mmap,0,PAGE,PROT_READ,MAP_PRIVATE,fd,TEXT_OFF);
    CHECK(70,!bad(ro) && shim_patch_last.addr==0 && stub_untouched(ro,0));
    return 0;
}

/* Signals while calls go through a rewritten stub to the service and back. */
static volatile long handled;
static void on_usr1(int sig) { (void)sig; handled++; }
static const unsigned restart_nrs[]={__NR_chroot};
static struct shim_patch_site restart_sites[1];
CASE(m4_03_patch_restart) {
    int r=setup();if(r) return r;
    restart_sites[0]=(struct shim_patch_site){(uint32_t)svc_at(5),restart_nrs[0]};
    test_lib=(struct shim_known_lib){"m4_03 test",FILE_SIZE,16,{0},restart_sites,1};
    memcpy(test_lib.id,test_id,16);
    shim_patch_extra=&test_lib;
    shim_patch_force_nr=__NR_chroot;
    long fd=make_lib(1);
    CHECK(1,fd>=0);
    long base=map_lib(fd);
    CHECK(2,!bad(base) && shim_patch_last.patched==1);
    /* The guest's sigaction goes through the shim; with no restorer it gets the shim's page. */
    struct __kernel_sigaction act={0};
    act.sa_handler=on_usr1;
    act.sa_flags=SA_RESTART;
    CHECK(3,gcall(__NR_rt_sigaction,SIGUSR1,(long)&act,0,8,0,0)==0);
    /* On the device this process starts with the App's mask, and ART blocks SIGUSR1. */
    unsigned long usr1=1UL<<(SIGUSR1-1);
    CHECK(9,gcall(__NR_rt_sigprocmask,SIG_UNBLOCK,(long)&usr1,0,8,0,0)==0);
    /* A guest sends them: the service knows who a guest's kill came from. */
    long me=gcall(__NR_getpid,0,0,0,0,0,0), tid=gcall(__NR_gettid,0,0,0,0,0,0);
    long kid=gcall(__NR_clone,SIGCHLD,0,0,0,0,0);
    CHECK(4,kid>=0);
    if(!kid) {
        struct timespec ms={0,1000000};
        for(unsigned i=0;i<200;i++) {
            long k=gcall(__NR_tgkill,me,tid,SIGUSR1,0,0,0);
            if(k) die(100+(int)(-k&63));
            gcall(__NR_nanosleep,(long)&ms,0,0,0,0,0);
        }
        die(0);
    }
    unsigned long direct=shim_stats.direct;
    long first=stub_of(base,5)((long)"/",0,0,0);
    for(unsigned i=0;i<2000;i++) CHECK(5,stub_of(base,5)((long)"/",0,0,0)==first);
    int status=0;
    long w;
    do w=gcall(__NR_wait4,kid,(long)&status,0,0,0,0); while(w==-EINTR);
    for(unsigned i=0;i<50 && handled<200;i++) pause_ns(1000000);
    {
        char t[256],*q=t;
        put_u(&q,"{\"check\":\"m4_03_patch_restart\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"child_status\":",(unsigned long)status);
        put_u(&q,",\"handled\":",(unsigned long)handled);
        put_u(&q,",\"direct\":",shim_stats.direct-direct);
        put_u(&q,",\"guest_signals\":",shim_stats.guest_signals);
        put_u(&q,",\"me\":",(unsigned long)me);
        *q++='}';*q++='}';*q++='\n';
        writeall(1,t,(size_t)(q-t));
    }
    CHECK(6,w==kid && status==0);
    CHECK(7,handled>0);                  /* signals pending together merge */
    CHECK(8,shim_stats.direct-direct>=2001);
    return 0;
}
