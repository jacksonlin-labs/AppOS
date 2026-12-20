/* Ashmem through guest stubs and the production filter. Each CASE gets a fresh
 * instance; only the alias CASE creates a guest path and removes it on setup. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/capability.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define SET_NAME 0x41007701UL
#define GET_NAME 0x81007702UL
#define SET_SIZE 0x40087703UL
#define GET_SIZE 0x7704UL
#define SET_PROT 0x40087705UL
#define GET_PROT 0x7706UL
#define PIN 0x40087707UL
#define UNPIN 0x40087708UL
#define PIN_STATUS 0x7709UL
#define PURGE 0x770aUL
#define NOT_PURGED 0
#define IS_UNPINNED 0
#define IS_PINNED 1
#define ASHMEM_RDEV ((10<<8)|125)
#define ALL_PROT (PROT_READ|PROT_WRITE|PROT_EXEC)
#define USER_NAME_LEN (256-1-(sizeof("dev/ashmem/")-1))
#define MS 1000000ULL
#define CHECK(n,c) do { if(!(c)) return (n); } while(0)
struct ashmem_pin { uint32_t offset,len; };
extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config config;
static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    unsigned count=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,count*sizeof(test_nrs[0]));
    test_nrs[count++]=(unsigned)APPOS_NR_TEST;
    config.trap_nrs=test_nrs;config.trap_count=count;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}
static long gopen(const char *p) { return gc(openat,AT_FDCWD_,p,O_RDWR|O_CLOEXEC,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long ctl(long fd,long cmd,long arg) { return gc(ioctl,fd,cmd,arg,0); }
static long gmap(long fd,long len,long prot) { return gc6(mmap,0,len,prot,MAP_SHARED,fd,0); }
static long sized(long size) {
    long fd=gopen("/dev/ashmem");
    if(fd>=0 && ctl(fd,SET_SIZE,size)) { gclose(fd);return -EINVAL; }
    return fd;
}
static long pinop(long fd,long cmd,uint32_t off,uint32_t len) {
    struct ashmem_pin p={off,len};return ctl(fd,cmd,(long)&p);
}
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long text(const char *path,char *out,size_t cap) {
    long fd=gc(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);if(fd<0) return fd;
    size_t used=0;
    while(used<cap-1) {
        long n=gc(read,fd,out+used,cap-1-used,0);
        if(n<0) { gclose(fd);return n; }
        if(!n) break;
        used+=(size_t)n;
    }
    out[used]=0;gclose(fd);return (long)used;
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_ok(long pid) {
    int status=0;long n;do n=gc(wait4,pid,&status,0,0);while(n==-EINTR);
    return n==pid && !(status&127) && !((status>>8)&255);
}
static long vstat(long ref,long which) { return guest_call(APPOS_NR_TEST,APPOS_TEST_VSTAT,ref,which,0,0,0); }

CASE(m3_10_ioctl) {
    int r=setup();if(r) return r;
    long fd=gopen("/dev/ashmem");CHECK(1,fd>=0);
    struct stat st;CHECK(2,gc(fstat,fd,&st,0,0)==0);
    CHECK(3,S_ISCHR(st.st_mode) && st.st_rdev==ASHMEM_RDEV && st.st_uid==0 && st.st_gid==0 && (st.st_mode&0777)==0666);
    char name[256]={0};CHECK(4,ctl(fd,GET_NAME,(long)name)==0 && same(name,"dev/ashmem",11));
    CHECK(5,ctl(fd,GET_SIZE,0)==0 && ctl(fd,GET_PROT,0)==ALL_PROT);
    char input[256]="m3_10_ioctl";
    CHECK(6,ctl(fd,SET_NAME,(long)input)==0);
    CHECK(7,ctl(fd,GET_NAME,(long)name)==0 && same(name,input,slen(input)+1));
    CHECK(8,ctl(fd,SET_SIZE,PAGE+1)==0 && ctl(fd,GET_SIZE,0)==PAGE+1);
    CHECK(9,ctl(fd,SET_SIZE,2*PAGE)==0 && ctl(fd,GET_SIZE,0)==2*PAGE);
    CHECK(10,ctl(fd,SET_PROT,PROT_READ)==0 && ctl(fd,GET_PROT,0)==PROT_READ);
    CHECK(11,ctl(fd,SET_PROT,PROT_READ|PROT_WRITE)==-EINVAL && ctl(fd,GET_PROT,0)==PROT_READ);
    CHECK(12,pinop(fd,PIN,0,0)==-EINVAL);
    CHECK(13,ctl(fd,GET_NAME,1)==-EFAULT && ctl(fd,SET_NAME,1)==-EFAULT);
    CHECK(14,ctl(fd,PIN,1)==-EFAULT && ctl(fd,0x771f,0)==-ENOTTY);
    CHECK(15,ctl(fd,GET_NAME,(long)name)==0 && same(name,input,slen(input)+1));
    return (int)gclose(fd);
}

CASE(m3_10_purge_capability) {
    int r=setup();if(r) return r;
    long fd=sized(PAGE);CHECK(1,fd>=0);
    CHECK(2,ctl(fd,PURGE,0)==0);
    long pid=gfork();CHECK(3,pid>=0);
    if(!pid) {
        struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
        struct __user_cap_data_struct d[2];
        if(gc(capget,&h,d,0,0)) die(10);
        d[0].effective&=~(1U<<21);
        if(gc(capset,&h,d,0,0)) die(11);
        if(gc(capget,&h,d,0,0) || (d[0].effective&(1U<<21))) die(12);
        die(ctl(fd,PURGE,0)==-EPERM?0:13);
    }
    CHECK(4,child_ok(pid));
    CHECK(5,ctl(fd,PURGE,0)==0);return (int)gclose(fd);
}

CASE(m3_10_mmap) {
    int r=setup();if(r) return r;
    long fd=gopen("/dev/ashmem");CHECK(1,fd>=0);
    CHECK(2,gmap(fd,PAGE,PROT_READ)==-EINVAL);
    char name[256]="m3_10_mapping";
    CHECK(3,ctl(fd,SET_NAME,(long)name)==0 && ctl(fd,SET_SIZE,PAGE+1)==0);
    CHECK(4,gmap(fd,3*PAGE,PROT_READ)==-EINVAL);
    CHECK(5,ctl(fd,GET_SIZE,0)==PAGE+1);
    long p=gmap(fd,ctl(fd,GET_SIZE,0),PROT_READ|PROT_WRITE);CHECK(6,!bad(p));
    volatile char *mem=(void *)p;mem[PAGE]=42;CHECK(7,mem[PAGE]==42);
    CHECK(8,ctl(fd,SET_SIZE,PAGE)==-EINVAL && ctl(fd,GET_SIZE,0)==PAGE+1);
    char other[256]="other";
    CHECK(9,ctl(fd,SET_NAME,(long)other)==-EINVAL);
    char got[256];CHECK(10,ctl(fd,GET_NAME,(long)got)==0 && same(got,name,slen(name)+1));
    static char maps[65536];long n=text("/proc/self/maps",maps,sizeof(maps));
    CHECK(11,n>0 && has(maps,(size_t)n,"/dev/ashmem/m3_10_mapping (deleted)"));
    CHECK(12,ctl(fd,SET_PROT,PROT_READ)==0 && ctl(fd,GET_PROT,0)==PROT_READ);
    CHECK(13,gmap(fd,PAGE,PROT_WRITE)==-EPERM);
    long q=gmap(fd,PAGE,PROT_READ);CHECK(14,!bad(q) && *(volatile char *)q==mem[0]);
    CHECK(15,gc(munmap,p,PAGE+1,0,0)==0 && gc(munmap,q,PAGE,0,0)==0);
    return (int)gclose(fd);
}

CASE(m3_10_names) {
    int r=setup();if(r) return r;
    long a=sized(PAGE),b=sized(PAGE);CHECK(1,a>=0 && b>=0);
    char name[256],got[256];for(unsigned i=0;i<sizeof(name);i++) name[i]='x';
    CHECK(2,ctl(a,SET_NAME,(long)name)==0 && ctl(a,GET_NAME,(long)got)==0);
    CHECK(3,slen(got)==USER_NAME_LEN && same(got,name,USER_NAME_LEN));
    long p=gmap(a,PAGE,PROT_READ),q=gmap(b,PAGE,PROT_READ);CHECK(4,!bad(p) && !bad(q));
    CHECK(5,ctl(a,GET_NAME,(long)got)==0 && slen(got)==USER_NAME_LEN);
    static char maps[65536];long n=text("/proc/self/maps",maps,sizeof(maps));
    char expected[280]="/dev/ashmem/";unsigned at=12;
    for(unsigned i=0;i<242;i++) expected[at++]='x';
    const char *tail=" (deleted)";for(unsigned i=0;tail[i];i++) expected[at++]=tail[i];expected[at]=0;
    CHECK(6,n>0 && has(maps,(size_t)n,expected) && has(maps,(size_t)n,"/dev/ashmem (deleted)"));
    CHECK(7,gc(munmap,p,PAGE,0,0)==0 && gc(munmap,q,PAGE,0,0)==0);
    CHECK(8,gclose(a)==0 && gclose(b)==0);return 0;
}

CASE(m3_10_pin_ranges) {
    int r=setup();if(r) return r;
    long fd=sized(4*PAGE-1);CHECK(1,fd>=0);
    long p=gmap(fd,4*PAGE-1,PROT_READ|PROT_WRITE);CHECK(2,!bad(p));
    volatile char *mem=(void *)p;mem[PAGE]=63;
    CHECK(3,pinop(fd,PIN,1,PAGE)==-EINVAL && pinop(fd,PIN,0,1)==-EINVAL);
    CHECK(4,pinop(fd,PIN,4*PAGE,PAGE)==-EINVAL && pinop(fd,UNPIN,5*PAGE,0)==-EINVAL);
    CHECK(5,pinop(fd,PIN,0xfffff000U,PAGE)==-EINVAL);
    CHECK(6,pinop(fd,PIN_STATUS,0,0)==IS_PINNED);
    CHECK(7,pinop(fd,UNPIN,PAGE,PAGE)==0 && pinop(fd,UNPIN,3*PAGE,PAGE)==0);
    CHECK(8,pinop(fd,UNPIN,2*PAGE,PAGE)==0 && pinop(fd,PIN_STATUS,PAGE,3*PAGE)==IS_UNPINNED);
    CHECK(9,pinop(fd,PIN,2*PAGE,PAGE)==NOT_PURGED);
    CHECK(10,pinop(fd,PIN_STATUS,2*PAGE,PAGE)==IS_PINNED && pinop(fd,PIN_STATUS,PAGE,PAGE)==IS_UNPINNED);
    CHECK(11,pinop(fd,PIN_STATUS,0,PAGE)==IS_PINNED && pinop(fd,PIN_STATUS,0,2*PAGE)==IS_UNPINNED);
    CHECK(12,pinop(fd,PIN,0,0)==NOT_PURGED && pinop(fd,PIN_STATUS,0,0)==IS_PINNED);
    CHECK(13,pinop(fd,UNPIN,PAGE,0)==0 && pinop(fd,PIN_STATUS,3*PAGE,PAGE)==IS_UNPINNED);
    CHECK(14,ctl(fd,PURGE,0)==0 && mem[PAGE]==63);
    CHECK(15,pinop(fd,PIN,PAGE,0)==NOT_PURGED && pinop(fd,PIN_STATUS,0,0)==IS_PINNED && mem[PAGE]==63);
    CHECK(16,gc(munmap,p,4*PAGE,0,0)==0);return (int)gclose(fd);
}

CASE(m3_10_shared_fork_rights) {
    int r=setup();if(r) return r;
    long fd=sized(PAGE),other=sized(PAGE);CHECK(1,fd>=0 && other>=0);
    long p=gmap(fd,PAGE,PROT_READ|PROT_WRITE),q=gmap(fd,PAGE,PROT_READ|PROT_WRITE);
    long independent=gmap(other,PAGE,PROT_READ|PROT_WRITE);CHECK(2,!bad(p) && !bad(q) && !bad(independent));
    volatile uint32_t *a=(void *)p,*b=(void *)q,*c=(void *)independent;
    *a=123;CHECK(3,*b==123 && *c==0);*c=7;CHECK(4,*a==123);
    long pid=gfork();CHECK(5,pid>=0);
    if(!pid) {
        long child=gmap(fd,PAGE,PROT_READ|PROT_WRITE);
        if(bad(child) || *(volatile uint32_t *)child!=123) die(10);
        *(volatile uint32_t *)child=456;die(0);
    }
    CHECK(6,child_ok(pid) && *a==456 && *b==456);
    int sv[2];CHECK(7,pair(sv,SEQPACKET_)==0);
    long ref=shim_vfd_ref(fd);CHECK(8,ref!=0);
    pid=gfork();CHECK(9,pid>=0);
    if(!pid) {
        if(gclose(fd)) die(11);
        long received=recvfd(sv[1]);
        if(received<0 || shim_vfd_ref(received)!=ref) die(12);
        struct stat st;
        if(gc(fstat,received,&st,0,0) || !S_ISCHR(st.st_mode) || st.st_rdev!=ASHMEM_RDEV) die(13);
        long child=gmap(received,PAGE,PROT_READ|PROT_WRITE);
        if(bad(child) || *(volatile uint32_t *)child!=456) die(14);
        *(volatile uint32_t *)child=789;die(0);
    }
    CHECK(10,sendfd(sv[0],(int)fd)>=0);
    CHECK(11,child_ok(pid) && *a==789 && *b==789 && *c==7);
    CHECK(12,gc(munmap,p,PAGE,0,0)==0 && gc(munmap,q,PAGE,0,0)==0 && gc(munmap,independent,PAGE,0,0)==0);
    CHECK(13,gclose(fd)==0 && gclose(other)==0);
    s1(close,sv[0]);s1(close,sv[1]);return 0;
}

CASE(m3_10_last_close) {
    int r=setup();if(r) return r;
    long start=vstat(0,APPOS_VSTAT_CLOSES_ALL);
    long fd=sized(PAGE);CHECK(1,fd>=0);
    long ref=shim_vfd_ref(fd),alias=gc(dup,fd,0,0,0);CHECK(2,ref!=0 && alias>=0);
    long p=gmap(fd,PAGE,PROT_READ|PROT_WRITE);CHECK(3,!bad(p));
    volatile uint32_t *mem=(void *)p;*mem=111;
    CHECK(4,vstat(ref,APPOS_VSTAT_CLOSES)==0 && gclose(fd)==0);
    CHECK(5,vstat(ref,APPOS_VSTAT_ALIVE)==1 && vstat(ref,APPOS_VSTAT_CLOSES)==0);
    CHECK(6,gclose(alias)==0);
    uint64_t deadline=now()+5000*MS;
    while(vstat(ref,APPOS_VSTAT_ALIVE)==1) { CHECK(7,now()<deadline);pause_ns(MS/2); }
    CHECK(8,vstat(ref,APPOS_VSTAT_CLOSES)==1 && vstat(0,APPOS_VSTAT_CLOSES_ALL)==start+1);
    CHECK(9,*mem==111);*mem=222;CHECK(10,*mem==222);
    CHECK(11,gc(munmap,p,PAGE,0,0)==0);
    CHECK(12,vstat(ref,APPOS_VSTAT_CLOSES)==1 && vstat(0,APPOS_VSTAT_CLOSES_ALL)==start+1);return 0;
}

CASE(m3_10_boot_id_alias) {
    int r=setup();if(r) return r;
    char id[64];long n=text("/proc/sys/kernel/random/boot_id",id,sizeof(id));CHECK(1,n>0);
    while(n>0 && (id[n-1]=='\n' || id[n-1]==' ')) n--;
    CHECK(2,n==36);
    char path[80]="/dev/ashmem";for(long i=0;i<n;i++) path[11+i]=id[i];path[11+n]=0;
    long un=gc(unlinkat,AT_FDCWD_,path,0,0);CHECK(3,un==0 || un==-ENOENT);
    CHECK(4,gc(mknodat,AT_FDCWD_,path,S_IFCHR|0666,ASHMEM_RDEV)==0);
    long fd=gopen(path);CHECK(5,fd>=0);
    struct stat st;CHECK(6,gc(fstat,fd,&st,0,0)==0 && S_ISCHR(st.st_mode) && st.st_rdev==ASHMEM_RDEV);
    CHECK(7,ctl(fd,SET_SIZE,PAGE)==0 && ctl(fd,GET_SIZE,0)==PAGE);
    long p=gmap(fd,PAGE,PROT_READ|PROT_WRITE);CHECK(8,!bad(p));
    *(volatile char *)p=73;CHECK(9,*(volatile char *)p==73);
    CHECK(10,gc(munmap,p,PAGE,0,0)==0 && gclose(fd)==0);
    CHECK(11,gc(unlinkat,AT_FDCWD_,path,0,0)==0);return 0;
}
