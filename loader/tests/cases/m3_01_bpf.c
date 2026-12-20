/* M3-01: bpf(2) and bpffs, as bpfloader and netd use them: guest stubs under the
 * production filter on an @boot instance, every success read back through another call
 * or another process. m3_01_boot runs the real init (device only: the x86_64 fixture has
 * no init) through load_bpf_programs, where the unmodified bpfloader must pin the image's
 * programs, pass its self-test and set bpf.progs_loaded itself, on to zygote-start. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define MS_NOSUID_ 2L
#define MS_NODEV_ 4L
#define MS_NOEXEC_ 8L
#define BPF_FS_MAGIC 0xcafe4a11L
#define FS "/sys/fs/bpf"
#define CG2 "/sys/fs/cgroup"
#define RENAME_NOREPLACE_ 1L
#define AT_REMOVEDIR_ 0x200L

/* enum bpf_cmd */
#define MAP_CREATE 0
#define MAP_LOOKUP 1
#define MAP_UPDATE 2
#define MAP_DELETE 3
#define MAP_NEXT_KEY 4
#define PROG_LOAD 5
#define OBJ_PIN 6
#define OBJ_GET 7
#define PROG_ATTACH 8
#define PROG_DETACH 9
#define GET_INFO 15
#define PROG_QUERY 16
#define T_HASH 1
#define T_ARRAY 2
#define T_DEVMAP 14
#define P_SOCKET_FILTER 1
#define P_CGROUP_SKB 8
#define A_INET_INGRESS 0
#define A_INET_EGRESS 1
#define F_RDONLY (1U<<3)
#define F_WRONLY (1U<<4)
#define F_RDONLY_PROG (1U<<7)
#define BPF_NOEXIST 1
#define BPF_EXIST 2
#define ATTR 144U

#define BOOT_CAP (1U<<20)
#define BOOT_NS 60000000000ULL
#define SMALL_NS 15000000000ULL

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static char *num(char *o,unsigned long v) {
    char d[24];unsigned n=0;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static void put32(void *a,size_t off,uint32_t v) { memcpy((char *)a+off,&v,4); }
static void put64(void *a,size_t off,uint64_t v) { memcpy((char *)a+off,&v,8); }
static uint32_t get32(const void *a,size_t off) { uint32_t v;memcpy(&v,(const char *)a+off,4);return v; }

static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static long gmkdir(const char *p,long mode) { return gc(mkdirat,AT_FDCWD_,p,mode,0); }
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY);if(f<0) return f;
    size_t done=0;
    while(done<size-1) {
        long n=gc(read,f,out+done,size-1-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    out[done]=0;gclose(f);return (long)done;
}
static int mount_fs(void) {
    return gc6(mount,"bpf",FS,"bpf",MS_NOSUID_|MS_NODEV_|MS_NOEXEC_,0,0)==0;
}

static long bpf(long cmd,void *attr,unsigned size) { return gc(bpf,cmd,attr,size,0); }
static long map_create(uint32_t type,uint32_t ks,uint32_t vs,uint32_t max,uint32_t flags,const char *name) {
    char a[ATTR]={0};
    put32(a,0,type);put32(a,4,ks);put32(a,8,vs);put32(a,12,max);put32(a,16,flags);
    if(name) memcpy(a+28,name,slen(name));
    return bpf(MAP_CREATE,a,sizeof(a));
}
static long elem(long cmd,long fd,const void *key,void *value,uint64_t flags) {
    char a[32]={0};
    put32(a,0,(uint32_t)fd);put64(a,8,(uint64_t)key);put64(a,16,(uint64_t)value);put64(a,24,flags);
    return bpf(cmd,a,sizeof(a));
}
static long obj(long cmd,const char *path,long fd,uint32_t flags) {
    char a[16]={0};
    put64(a,0,(uint64_t)path);put32(a,8,(uint32_t)fd);put32(a,12,flags);
    return bpf(cmd,a,sizeof(a));
}
static long prog_load(uint32_t type,const char *name,uint32_t expected) {
    static const uint64_t insns[2]={0xb7ULL /* r0 = 0 */,0x95ULL /* exit */};
    char a[ATTR]={0};
    put32(a,0,type);put32(a,4,2);put64(a,8,(uint64_t)insns);put64(a,16,(uint64_t)"Apache 2.0");
    memcpy(a+48,name,slen(name));put32(a,68,expected);
    return bpf(PROG_LOAD,a,sizeof(a));
}
static long info(long fd,void *buf,uint32_t *len) {
    char a[16]={0};
    put32(a,0,(uint32_t)fd);put32(a,4,*len);put64(a,8,(uint64_t)buf);
    long r=bpf(GET_INFO,a,sizeof(a));
    *len=get32(a,4);return r;
}
static long attach(long cmd,long target,long prog,uint32_t type,uint32_t flags) {
    char a[20]={0};
    put32(a,0,(uint32_t)target);put32(a,4,(uint32_t)prog);put32(a,8,type);put32(a,12,flags);
    return bpf(cmd,a,sizeof(a));
}
static long query(long target,uint32_t type,uint32_t *ids,uint32_t *cnt) {
    char a[40]={0};
    put32(a,0,(uint32_t)target);put32(a,4,type);put64(a,16,(uint64_t)ids);put32(a,24,*cnt);
    long r=bpf(PROG_QUERY,a,sizeof(a));
    *cnt=get32(a,24);return r;
}
static uint32_t lookup32(long fd,uint32_t key) {
    uint32_t v=0xdeadbeef;return elem(MAP_LOOKUP,fd,&key,&v,0)?0xffffffffU:v;
}
static int link_is(long fd,const char *want) {
    char path[64],got[64];char *o=cat(path,"/proc/self/fd/");num(o,(unsigned long)fd);
    long n=gc(readlinkat,AT_FDCWD_,path,got,sizeof(got));
    return n==(long)slen(want) && same(got,want,(size_t)n);
}

/* The mount: bpf_fill_super's root, what statfs and /proc/mounts say, and the subdirectories
 * bpfloader makes with umask 0. */
CASE(m3_01_bpffs) {
    int r=setup();if(r) return r;
    CHECK(1,mount_fs());
    struct { long type,bsize; uint64_t b[5]; int fsid[2]; long namelen,frsize,flags,spare[4]; } sf;
    CHECK(2,!gc(statfs,FS,&sf,0,0) && sf.type==BPF_FS_MAGIC);
    CHECK(3,!gc(statfs,"/",&sf,0,0) && sf.type!=BPF_FS_MAGIC);
    struct stat st;
    CHECK(4,!gstat(FS,&st) && st.st_mode==(S_IFDIR|01777) && st.st_uid==0 && st.st_gid==0);
    static char m[16384];long n=text("/proc/self/mounts",m,sizeof(m));
    CHECK(5,n>0 && has(m,(size_t)n,"bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec"));
    long old=gc(umask,0,0,0,0);
    CHECK(6,!gmkdir(FS "/netd_shared",S_ISVTX|0777));
    gc(umask,old,0,0,0);
    CHECK(7,!gstat(FS "/netd_shared",&st) && st.st_mode==(S_IFDIR|01777));
    CHECK(8,gmkdir(FS "/netd_shared",0777)==-EEXIST);
    CHECK(9,!gc(unlinkat,AT_FDCWD_,FS "/netd_shared",AT_REMOVEDIR_,0) && gstat(FS "/netd_shared",&st)==-ENOENT);
    return 0;
}

/* bpfloader's own check: a 2-element ARRAY, index 1 = 123; then the array and hash rules
 * a map's users meet, and what the fd is to fstat and /proc/self/fd. */
CASE(m3_01_selftest) {
    int r=setup();if(r) return r;
    long fd=map_create(T_ARRAY,4,4,2,0,0);CHECK(1,fd>=0);
    uint32_t key=1,value=123;
    CHECK(2,!elem(MAP_UPDATE,fd,&key,&value,0));
    CHECK(3,lookup32(fd,1)==123 && lookup32(fd,0)==0);
    key=2;
    CHECK(4,elem(MAP_UPDATE,fd,&key,&value,0)==-E2BIG && elem(MAP_LOOKUP,fd,&key,&value,0)==-ENOENT);
    key=1;
    CHECK(5,elem(MAP_UPDATE,fd,&key,&value,BPF_NOEXIST)==-EEXIST && elem(MAP_DELETE,fd,&key,0,0)==-EINVAL);
    uint32_t next=9;
    CHECK(6,!elem(MAP_NEXT_KEY,fd,0,&next,0) && next==0);
    key=0;CHECK(7,!elem(MAP_NEXT_KEY,fd,&key,&next,0) && next==1);
    key=1;CHECK(8,elem(MAP_NEXT_KEY,fd,&key,&next,0)==-ENOENT);
    struct stat st;
    CHECK(9,!gc(fstat,fd,&st,0,0) && (st.st_mode&S_IFMT)==0 && (st.st_mode&0777)==0600);
    CHECK(10,link_is(fd,"anon_inode:bpf-map"));
    CHECK(11,!gclose(fd));
    long h=map_create(T_HASH,8,4,2,0,"stats");CHECK(12,h>=0);
    uint64_t k1=10,k2=20,k3=30;uint32_t v=5;
    CHECK(13,!elem(MAP_UPDATE,h,&k1,&v,BPF_NOEXIST) && elem(MAP_UPDATE,h,&k1,&v,BPF_NOEXIST)==-EEXIST);
    CHECK(14,elem(MAP_UPDATE,h,&k2,&v,BPF_EXIST)==-ENOENT && !elem(MAP_UPDATE,h,&k2,&v,0));
    CHECK(15,elem(MAP_UPDATE,h,&k3,&v,0)==-E2BIG);
    uint64_t nk=0;
    CHECK(16,!elem(MAP_NEXT_KEY,h,0,&nk,0) && (nk==10 || nk==20));
    CHECK(17,!elem(MAP_DELETE,h,&k1,0,0) && elem(MAP_DELETE,h,&k1,0,0)==-ENOENT);
    v=0;CHECK(18,!elem(MAP_LOOKUP,h,&k2,&v,0) && v==5 && elem(MAP_LOOKUP,h,&k1,&v,0)==-ENOENT);
    gclose(h);
    return 0;
}

/* OBJ_PIN as bpfloader does it (a tmp_ name, renameat2 NOREPLACE, chmod, chown), then
 * other processes: OBJ_GET reaches the same map, writes show both ways, an RDONLY fd may
 * not write, a stranger may not get it at all. */
CASE(m3_01_pin_get) {
    int r=setup();if(r) return r;
    CHECK(1,mount_fs());
    CHECK(2,!gmkdir(FS "/t",0777));
    long fd=map_create(T_ARRAY,4,4,4,0,"cfg");CHECK(3,fd>=0);
    CHECK(4,!obj(OBJ_PIN,FS "/t/tmp_map_cfg",fd,0));
    struct stat st;
    CHECK(5,!gstat(FS "/t/tmp_map_cfg",&st) && (st.st_mode&S_IFMT)==S_IFREG && (st.st_mode&07777)==0600);
    CHECK(6,!gc6(renameat2,AT_FDCWD_,FS "/t/tmp_map_cfg",AT_FDCWD_,FS "/t/map_cfg",RENAME_NOREPLACE_,0));
    CHECK(7,!gc(fchmodat,AT_FDCWD_,FS "/t/map_cfg",0660,0));
    CHECK(8,!gc6(fchownat,AT_FDCWD_,FS "/t/map_cfg",0,1000,0,0));
    CHECK(9,!gstat(FS "/t/map_cfg",&st) && (st.st_mode&07777)==0660 && st.st_uid==0 && st.st_gid==1000);
    CHECK(10,gstat(FS "/t/tmp_map_cfg",&st)==-ENOENT);
    CHECK(11,obj(OBJ_PIN,FS "/t/map_cfg",fd,0)==-EEXIST);
    CHECK(12,obj(OBJ_PIN,"/dev/m301pin",fd,0)==-EPERM);
    CHECK(13,obj(OBJ_GET,FS "/t/none",0,0)==-ENOENT);
    CHECK(14,obj(OBJ_GET,FS "/t",0,0)==-EACCES);
    CHECK(15,obj(OBJ_GET,FS "/t/map_cfg",0,F_RDONLY|F_WRONLY)==-EINVAL);
    /* A child writes through its own OBJ_GET; the parent reads it, and the other way. */
    long pid=gfork();CHECK(16,pid>=0);
    if(!pid) {
        long g=obj(OBJ_GET,FS "/t/map_cfg",0,0);if(g<0) die(1);
        uint32_t k=0,v=7;
        die(elem(MAP_UPDATE,g,&k,&v,0)?2:0);
    }
    CHECK(17,!child_code(pid) && lookup32(fd,0)==7);
    uint32_t k=1,v=55;CHECK(18,!elem(MAP_UPDATE,fd,&k,&v,0));
    pid=gfork();CHECK(19,pid>=0);
    if(!pid) {
        long g=obj(OBJ_GET,FS "/t/map_cfg",0,F_RDONLY);if(g<0) die(1);
        if(lookup32(g,1)!=55) die(2);
        uint32_t kk=1,vv=1;
        if(elem(MAP_UPDATE,g,&kk,&vv,0)!=-EPERM) die(3);
        die(link_is(g,"anon_inode:bpf-map")?0:4);
    }
    CHECK(20,!child_code(pid) && lookup32(fd,1)==55);
    pid=gfork();CHECK(21,pid>=0);
    if(!pid) {
        if(gc(setgroups,0,0,0,0) || gc(setresgid,1001,1001,1001,0) || gc(setresuid,1001,1001,1001,0)) die(1);
        die(obj(OBJ_GET,FS "/t/map_cfg",0,F_RDONLY)==-EACCES?0:2);
    }
    CHECK(22,!child_code(pid));
    /* Unlinked and closed, a pinned map is still the map a new pin of it shows. */
    CHECK(23,!gclose(fd));
    long g=obj(OBJ_GET,FS "/t/map_cfg",0,0);CHECK(24,g>=0 && lookup32(g,0)==7);
    CHECK(25,!gc(unlinkat,AT_FDCWD_,FS "/t/map_cfg",0,0) && obj(OBJ_GET,FS "/t/map_cfg",0,0)==-ENOENT);
    CHECK(26,!obj(OBJ_PIN,FS "/t/again",g,0));
    long h=obj(OBJ_GET,FS "/t/again",0,0);CHECK(27,h>=0 && lookup32(h,1)==55);
    gclose(g);gclose(h);
    return 0;
}

/* PROG_LOAD is a stub that keeps what OBJ_GET_INFO_BY_FD reads back; maps say what they
 * were made as, DEVMAP with the RDONLY_PROG the kernel adds. */
CASE(m3_01_info) {
    int r=setup();if(r) return r;
    CHECK(1,mount_fs());
    long p=prog_load(P_SOCKET_FILTER,"skfilter_test",0);CHECK(2,p>0);
    CHECK(3,link_is(p,"anon_inode:bpf-prog"));
    static char buf[512];uint32_t len=256;
    CHECK(4,!info(p,buf,&len) && len>=216 && len<=256);
    CHECK(5,get32(buf,0)==P_SOCKET_FILTER && get32(buf,4)!=0 && same(buf+64,"skfilter_test",14));
    uint32_t id=get32(buf,4);
    CHECK(6,!obj(OBJ_PIN,FS "/prog_test",p,0));
    long q=obj(OBJ_GET,FS "/prog_test",0,F_RDONLY);CHECK(7,q>=0 && q!=p);
    memset(buf,0,sizeof(buf));len=256;
    CHECK(8,!info(q,buf,&len) && get32(buf,4)==id && get32(buf,0)==P_SOCKET_FILTER);
    long m=map_create(T_HASH,8,16,10,0,"uid_map");CHECK(9,m>=0);
    memset(buf,0,sizeof(buf));len=sizeof(buf);
    CHECK(10,!info(m,buf,&len) && len>=80 && len<sizeof(buf));
    CHECK(11,get32(buf,0)==T_HASH && get32(buf,8)==8 && get32(buf,12)==16 && get32(buf,16)==10 &&
             get32(buf,20)==0 && same(buf+24,"uid_map",8));
    memset(buf,0x5a,sizeof(buf));len=8;
    CHECK(12,!info(m,buf,&len) && len==8 && get32(buf,0)==T_HASH && (unsigned char)buf[8]==0x5a);
    memset(buf,0,sizeof(buf));buf[300]=1;len=400;
    CHECK(13,info(m,buf,&len)==-E2BIG);
    long d=map_create(T_DEVMAP,4,4,8,0,0);CHECK(14,d>=0);
    memset(buf,0,sizeof(buf));len=sizeof(buf);
    CHECK(15,!info(d,buf,&len) && get32(buf,0)==T_DEVMAP && get32(buf,20)==F_RDONLY_PROG);
    gclose(p);gclose(q);gclose(m);gclose(d);
    return 0;
}

/* PROG_ATTACH to a cgroup v2 directory as netd does, read back with PROG_QUERY. */
CASE(m3_01_attach) {
    int r=setup();if(r) return r;
    CHECK(1,!gc6(mount,"none",CG2,"cgroup2",MS_NOSUID_|MS_NODEV_|MS_NOEXEC_,"memory_recursiveprot",0));
    long cg=gopen(CG2,O_RDONLY|O_DIRECTORY|O_CLOEXEC);CHECK(2,cg>=0);
    long p=prog_load(P_CGROUP_SKB,"egress_stats",0);CHECK(3,p>=0);
    CHECK(4,!attach(PROG_ATTACH,cg,p,A_INET_EGRESS,0));
    uint32_t ids[4]={0},cnt=4;
    CHECK(5,!query(cg,A_INET_EGRESS,ids,&cnt) && cnt==1 && ids[0]!=0);
    cnt=4;CHECK(6,!query(cg,A_INET_INGRESS,ids,&cnt) && cnt==0);
    long s=prog_load(P_SOCKET_FILTER,"allowlist",0);CHECK(7,s>=0);
    CHECK(8,attach(PROG_ATTACH,cg,s,A_INET_INGRESS,0)==-EINVAL);
    long m=map_create(T_ARRAY,4,4,1,0,0);CHECK(9,m>=0);
    CHECK(10,attach(PROG_ATTACH,cg,m,A_INET_EGRESS,0)==-EINVAL);
    CHECK(11,attach(PROG_ATTACH,m,p,A_INET_EGRESS,0)==-EBADF);
    CHECK(12,!attach(PROG_DETACH,cg,p,A_INET_EGRESS,0));
    cnt=4;CHECK(13,!query(cg,A_INET_EGRESS,ids,&cnt) && cnt==0);
    CHECK(14,attach(PROG_DETACH,cg,p,A_INET_EGRESS,0)==-ENOENT);
    gclose(cg);gclose(p);gclose(s);gclose(m);
    return 0;
}

/* What the kernel refuses before any object is involved. */
CASE(m3_01_errors) {
    int r=setup();if(r) return r;
    static char a[8192];
    CHECK(1,bpf(999,a,ATTR)==-EINVAL && bpf(36,a,ATTR)==-EINVAL);
    memset(a,0,sizeof(a));put32(a,0,T_ARRAY);put32(a,4,4);put32(a,8,4);put32(a,12,2);
    a[300]=1;
    CHECK(2,bpf(MAP_CREATE,a,512)==-E2BIG);
    a[300]=0;
    CHECK(3,bpf(MAP_CREATE,a,8192)==-E2BIG);
    a[100]=1;
    CHECK(4,bpf(MAP_CREATE,a,ATTR)==-EINVAL);
    a[100]=0;
    CHECK(5,bpf(MAP_CREATE,(void *)8,ATTR)==-EFAULT);
    long fd=bpf(MAP_CREATE,a,ATTR);CHECK(6,fd>=0);
    int pipe[2];CHECK(7,!gc(pipe2,pipe,O_CLOEXEC,0,0));
    uint32_t k=0,v=0;
    CHECK(8,elem(MAP_LOOKUP,pipe[0],&k,&v,0)==-EINVAL);
    CHECK(9,elem(MAP_LOOKUP,999,&k,&v,0)==-EBADF);
    CHECK(10,elem(MAP_LOOKUP,fd,(void *)8,&v,0)==-EFAULT);
    CHECK(11,elem(MAP_LOOKUP,fd,&k,&v,7)==-EINVAL);
    CHECK(12,map_create(T_ARRAY,8,4,2,0,0)==-EINVAL && map_create(0,4,4,2,0,0)==-EINVAL);
    CHECK(13,map_create(T_HASH,4,4,2,0,"bad name")==-EINVAL);
    gclose(fd);gclose(pipe[0]);gclose(pipe[1]);
    return 0;
}

/* -- m3_01_boot: the real init, device only ------------------------------------------- */

static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
struct run { size_t got; int status, killed, eof; uint64_t took_ns; };
static long run_boot(char *const *args,char *const *envp,const char *until,uint64_t limit,struct run *out) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    unsigned n=0;argv[n++]="/init";argv[n++]="@boot";
    while(*args && n<15) argv[n++]=*args++;
    argv[n]=0;
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *e2[32];unsigned en=0;if(envp) while(envp[en] && en<30) { e2[en]=envp[en];en++; } e2[en++]="APPOS_GUEST_DIR=systems/aosp34-arm64-r04";e2[en]=0;die((int)-s3(execve,loader,argv,e2));
    }
    s1(close,p[1]);
    out->got=0;out->killed=0;out->eof=0;
    uint64_t start=now(), deadline=start+limit;
    for(;;) {
        if(now()>=deadline) break;
        if(until && !out->killed && has(boot_out,out->got,until)) {
            s2(kill,pid,SIGKILL);out->killed=1;
            deadline=now()+SMALL_NS;
        }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],boot_out+out->got,BOOT_CAP-1-out->got);
        if(k==-EINTR) continue;
        if(k<=0) { out->eof=1;break; }
        out->got+=(size_t)k;
        if(out->got==BOOT_CAP-1) break;
    }
    out->took_ns=now()-start;
    boot_out[out->got]=0;
    s1(close,p[0]);
    if(!out->eof) s2(kill,pid,SIGKILL);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    out->status=status;
    return w==pid?0:w;
}
static const char *find(const char *t) {
    size_t len=slen(t);const char *end=boot_out+slen(boot_out);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,(unsigned long)x->status);
    p=cat(p,",\"ms\":");p=num(p,(unsigned long)(x->took_ns/1000000));
    p=cat(p,",\"file\":\"");p=cat(p,extra);
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1840;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}
/* Show the console from a little before t, if it is there. */
static void note_at(const char *check,const struct run *x,const char *t) {
    const char *at=find(t);
    if(at) note(check,x,at>boot_out+200?at-200:boot_out,"");
}
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    return w==pid && status==0?0:-EIO;
}
/* The instance's property area, as M3-12 reads it: systems/aosp34-arm64-r04/tmpfs/<pid>/<dev>/<file>. */
static long tmpfs_find(const char *rel,char *data,size_t dcap) {
    static char d1[8192],d2[8192];
    long a=s3(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(a<0) return a;
    long n=s3(getdents64,a,d1,sizeof(d1));
    long found=-ENOENT;
    for(long o=0;o<n && found<0;) {
        unsigned short len=*(unsigned short *)(d1+o+16);const char *name=d1+o+19;o+=len;
        if(name[0]<'0' || name[0]>'9') continue;
        char dir[256];char *e=cat(dir,"systems/aosp34-arm64-r04/tmpfs/");cat(e,name);
        long b=s3(openat,AT_FDCWD_,dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(b<0) continue;
        long m=s3(getdents64,b,d2,sizeof(d2));
        for(long q=0;q<m && found<0;) {
            unsigned short l2=*(unsigned short *)(d2+q+16);const char *sub=d2+q+19;q+=l2;
            if(sub[0]=='.') continue;
            char path[384];e=cat(path,dir);*e++='/';e=cat(e,sub);*e++='/';cat(e,rel);
            long f=s3(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC);
            if(f<0) continue;
            size_t done=0;long k;
            while(done<dcap-1 && (k=s3(read,f,data+done,dcap-1-done))>0) done+=(size_t)k;
            data[done]=0;
            found=(long)done;
            s1(close,f);
        }
        s1(close,b);
    }
    s1(close,a);
    return found;
}
/* prop_info is a serial, value[92], then the name. 1 when name has value. */
static int prop_is(const char *file,const char *name,const char *value) {
    static char area[1<<17];
    long n=tmpfs_find(file,area,sizeof(area));
    if(n<=0) return 0;
    size_t len=slen(name)+1;
    for(long at=96;at+(long)len<=n;at++) {
        if(!same(area+at,name,len)) continue;
        if(same(area+at-92,value,slen(value)+1)) return 1;
    }
    return 0;
}
/* The line that starts at the first t, up to its end. */
static int line_has(const char *t,const char *part) {
    const char *s=find(t);if(!s) return 0;
    const char *e=s;while(*e && *e!='\n') e++;
    return has(s,(size_t)(e-s),part);
}

static unsigned count(const char *t,const char *end) {
    size_t len=slen(t);unsigned n=0;
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) n++;
    return n;
}
#define NETD "init: starting service 'netd'"
#define BPFLOADER "init: Service 'bpfloader' (pid "
/* init prints an action's property triggers first: "(ro.crypto.state=encrypted && ... &&
 * zygote-start)". */
#define ZYGOTE_START "zygote-start) from ("
static int boot_checks(void) {
    CHECK(1,!fresh_data());struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,NETD,BOOT_NS,&x));
    const char *netd=find(NETD), *zyg=find(ZYGOTE_START);
    note("m3_01_boot",&x,0,"");
    note_at("m3_01_boot_bpfloader",&x,"init: processing action (load_bpf_programs)");
    note_at("m3_01_boot_netd",&x,netd?NETD:"bpfloader-failed");
    note_at("m3_01_boot_bpfloader_exit",&x,BPFLOADER);
    note_at("m3_01_boot_zygote_start",&x,ZYGOTE_START);
    {   /* What bpfloader made of the image's ELF objects, and the first it could not load. */
        const char *end=boot_out+x.got;
        char tally[96],*o=cat(tally,"loaded=");o=num(o,count("bpfloader: Loaded object: ",end));
        o=cat(o," failed=");o=num(o,count("Failed to load object",end));
        o=cat(o," pins=");num(o,count("LibBpfLoader: prog /sys/fs/bpf/",end)+count("LibBpfLoader: map /sys/fs/bpf/",end));
        note("m3_01_boot_tally",&x,"",tally);
        note_at("m3_01_boot_load_failure",&x,"Failed to load object");
    }
    CHECK(3,find("init: processing action (load_bpf_programs)")!=0);
    CHECK(4,zyg!=0 && netd!=0 && zyg<netd);
    /* bpfloader ran to its end and said so with 0, before netd was started. */
    const char *done=find(BPFLOADER);
    CHECK(5,done!=0 && done<netd && line_has(BPFLOADER,"exited with status 0"));
    CHECK(6,!find("bpfloader-failed") && !find("CRITICAL FAILURE LOADING BPF"));
    /* It set the property itself: netd's waitForProgsLoaded returns at once. */
    CHECK(7,prop_is("__properties__/u:object_r:bpf_progs_loaded_prop:s0","bpf.progs_loaded","1"));
    /* What earlier cards' boot cases look for is still there, before bpfloader. */
    const char *bpf=find("init: processing action (load_bpf_programs)");
    CHECK(8,before("init: init second stage started!",bpf));
    CHECK(9,before("servicemanager: Starting sm instance on /dev/binder",bpf));
    CHECK(10,before("init: processing action (post-fs-data)",bpf));
    CHECK(11,before("apexd: Activated 32 packages.",bpf));
    CHECK(12,!before("Unable to write to file '/proc/sys/",netd));
    CHECK(13,!before("InitFatalReboot",netd) && !before("FATAL",netd) && !before("reboot,",netd));
    CHECK(14,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
CASE(m3_01_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}
