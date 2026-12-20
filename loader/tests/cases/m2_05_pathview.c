/* Per-process views: what a guest path means, from guest stubs under the production filter,
 * on an instance whose root is the image. The store is the one guest/store.current names
 * under the service's cwd: the real image's on a device, a made-up one with the same names
 * on x86_64 (guest/store-1, loader/tests/x86/fixture.py and tools/x86-test.sh). Only device runs under enforcing count as fence evidence.
 * Everything a success changes is read back through another call. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/ioctl.h>
#include <linux/loop.h>
#include <linux/stat.h>
#include <linux/wait.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS_RDONLY_ 1UL
#define MS_NODEV_ 4UL
#define MS_DIRSYNC_ 128UL
#define MS_NOATIME_ 1024UL
#define MS_BIND_ 4096UL
#define MS_REC_ (1UL<<14)
#define MS_PRIVATE_ (1UL<<18)
#define MS_SLAVE_ (1UL<<19)
#define MS_SHARED_ (1UL<<20)
#define APEX_FLAGS (MS_NOATIME_|MS_NODEV_|MS_DIRSYNC_|MS_RDONLY_)
#define MNT_DETACH_ 2L
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_REMOVEDIR_ 0x200
#define R_OK_ 4
#define W_OK_ 2
#define X_OK_ 1
#define F_OK_ 0
#define AF_UNIX_FAMILY 1
#define SOCK_STREAM_FAMILY 1
#define AID_SHELL 2000L
#define AID_APP 10123L
#define AID_LOG 1007L
#define OUTPUT_CAP 2048U
#define RUN_NS 20000000000ULL
#if defined(__aarch64__)
#define O_NOFOLLOW_ 0100000
#else
#define O_NOFOLLOW_ 0400000
#endif

#define RUNTIME_H "6feb742ae70dcbaf41b8aa99a85614cb856789efde79cc2dc497e83073b80620"
#define RUNTIME_SIZE 7159808L
#define ADBD_SIZE 6086656L
#define RUNTIME_APEX "/system/apex/com.android.runtime.apex"
#define RUNTIME_DIR "/apex/com.android.runtime"
#define HOSTS "/system/etc/hosts"
#define BOOT_LIBC "/system/lib64/bootstrap/libc.so"
#define LIBC_LINK "/system/lib64/libc.so"
#define PAYLOAD_OFF 4096L

extern const char stub_start[], stub_call6[], stub_vfork[], stub_end[];
struct vfork_plan {
    long flags;
    long nr, a0, a1, a2, a3;
    const char *path;
    char *const *argv, *const *envp;
    long result;
};
_Static_assert(offsetof(struct vfork_plan,path)==48 && offsetof(struct vfork_plan,result)==72,
               "stub_vfork reads these offsets");
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*vfork)(struct vfork_plan *);
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(nr,a,b,c,d,e,f) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest.call=(void *)((unsigned long)page+(unsigned long)(stub_call6-stub_start));
    guest.vfork=(void *)((unsigned long)page+(unsigned long)(stub_vfork-stub_start));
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
    if(!shim_view_on()) return 94;
    return 0;
}

static long gopen(const char *path, long flags) { return gc(openat,AT_FDCWD_,path,flags,0); }
static long gcreate(const char *path, long mode) {
    return gc(openat,AT_FDCWD_,path,O_RDWR|O_CREAT|O_CLOEXEC,mode);
}
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gfork(void) { return guest.call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long gstat(const char *path, struct stat *st) { return gc(newfstatat,AT_FDCWD_,path,st,0); }
static long glstat(const char *path, struct stat *st) {
    return gc(newfstatat,AT_FDCWD_,path,st,AT_SYMLINK_NOFOLLOW_);
}
static long gmount(const char *source, const char *target, const char *type, unsigned long flags) {
    return gc(mount,source,target,type,flags);
}
static long gumount(const char *target, long flags) { return gc(umount2,target,flags,0,0); }
static long gmkdir(const char *path, long mode) { return gc(mkdirat,AT_FDCWD_,path,mode,0); }
static long gaccess(const char *path, long mode) { return gc(faccessat,AT_FDCWD_,path,mode,0); }
static long gsetuid(long uid) { return gc(setresuid,uid,uid,uid,0); }

static int child_ok(long pid) {
    int status=0;
    long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    return w==pid && !(status&127) && !((status>>8)&255);
}

static void note(const char *check, int status, const char *output);
static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

/* Which step failed in a child, in the exit code. */
static int child_code(long pid) {
    int status=0;
    long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}

static int contains(const char *text, const char *word) {
    for(;*text;text++) {
        size_t i=0;
        while(word[i] && text[i]==word[i]) i++;
        if(!word[i]) return 1;
    }
    return 0;
}

static long slurp(const char *path, char *out, size_t cap) {
    long fd=gopen(path,O_RDONLY|O_CLOEXEC);
    if(fd<0) return fd;
    size_t got=0;
    for(;;) {
        long n=gc(read,fd,out+got,cap-1-got,0);
        if(n<0) { gclose(fd); return n; }
        if(!n || got+(size_t)n==cap-1) { got+=(size_t)n; break; }
        got+=(size_t)n;
    }
    out[got]=0;
    gclose(fd);
    return (long)got;
}

static int proc_has(const char *path, const char *word) {
    static char text[32768];
    return slurp(path,text,sizeof(text))>0 && contains(text,word);
}

static long spit(const char *path, const char *text) {
    long fd=gcreate(path,0644);
    if(fd<0) return fd;
    long n=gc(write,fd,text,slen(text),0);
    gclose(fd);
    return n==(long)slen(text)?0:-EIO;
}

static long tmpfs_at(const char *target) { return gmount("tmpfs",target,"tmpfs",0); }

/* The apexd sequence, cut short: an APEX file by its guest path, on a loop device. */
static long apex_mount(const char *apex, long size, const char *target) {
    long ctl=gopen("/dev/loop-control",O_RDWR|O_CLOEXEC);
    if(ctl<0) return ctl;
    long id=gc(ioctl,ctl,LOOP_CTL_GET_FREE,0,0);
    gclose(ctl);
    if(id<0) return id;
    char path[40], *o=path;
    for(const char *t="/dev/block/loop";*t;) *o++=*t++;
    char d[12]; unsigned n=0;
    long v=id;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;
    long dev=gopen(path,O_RDWR|O_CLOEXEC);
    if(dev<0) return dev;
    long file=gopen(apex,O_RDONLY|O_CLOEXEC);
    if(file<0) { gclose(dev); return file; }
    struct loop_config c;
    memset(&c,0,sizeof(c));
    c.fd=(unsigned)file;
    c.block_size=4096;
    c.info.lo_offset=PAYLOAD_OFF;
    c.info.lo_sizelimit=(uint64_t)size;
    c.info.lo_flags=LO_FLAGS_READ_ONLY|LO_FLAGS_AUTOCLEAR;
    long r=gc(ioctl,dev,LOOP_CONFIGURE,&c,0);
    gclose(file);
    if(!r) r=gmount(path,target,"ext4",APEX_FLAGS);
    gclose(dev);
    return r;
}

static long runtime_mount(const char *target) { return apex_mount(RUNTIME_APEX,RUNTIME_SIZE,target); }

/* Nothing past the instance root, however a path tries. The host has /appos on x86_64
 * and /data/user on a device, neither of which the image names. */
static int host_is_hidden(void) {
    struct stat st;
    const char *names[]={"/appos","/data/user/0","/../appos","/../../../data/user/0",
                         "/system/../../appos","/proc/self/root/appos",
                         "/proc/self/root/../appos","/proc/self/cwd/../appos"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++)
        if(gstat(names[i],&st)!=-ENOENT) return (int)i+1;
    return 0;
}

CASE(m2_05_walk) {
    int r=setup(); if(r) return r;
    char a[256], b[256];
    long n=slurp(HOSTS,a,sizeof(a));
    if(n<=0) return 1;
    const char *same[]={"/system/./etc//hosts","/system/bin/../etc/hosts","/../../system/etc/hosts",
                        "/system/etc/../../system/etc/./hosts","/etc/hosts","/bin/../etc/hosts",
                        "/proc/self/root/system/etc/hosts","/proc/self/cwd/system/etc/hosts"};
    for(unsigned i=0;i<sizeof(same)/sizeof(same[0]);i++) {
        long k=slurp(same[i],b,sizeof(b));
        if(k!=n || !equal(a,b)) return 10+(int)i;
    }
    r=host_is_hidden();
    if(r) return 20+r;
    struct stat st;
    /* A name in the middle has to be a directory, and it has to be there. */
    if(gstat(HOSTS "/x",&st)!=-ENOTDIR) return 30;
    if(gstat(HOSTS "/",&st)!=-ENOTDIR) return 31;
    if(gstat("/system/nothing/../etc/hosts",&st)!=-ENOENT) return 32;
    if(gopen(HOSTS "/.",O_RDONLY|O_CLOEXEC)!=-ENOTDIR) return 33;
    /* The image's /apex has no payloads in it until something mounts one. */
    if(gstat("/apex/com.android.runtime@1",&st)!=-ENOENT) return 34;
    if(gstat(LIBC_LINK,&st)!=-ENOENT) return 35;
    if(glstat(LIBC_LINK,&st) || (st.st_mode&S_IFMT)!=S_IFLNK) return 36;
    /* What would take a path past the walk is not there. */
    if(guest.call(__NR_openat2,AT_FDCWD_,(long)"/appos",0,0,0,0)!=-ENOSYS) return 37;
    if(guest.call(__NR_open_tree,AT_FDCWD_,(long)"/",0,0,0,0)!=-ENOSYS) return 38;
    return 0;
}

CASE(m2_05_links) {
    int r=setup(); if(r) return r;
    if(tmpfs_at("/mnt")) return 1;
    if(gmkdir("/mnt/a",0755) || gmkdir("/mnt/a/b",0755)) return 2;
    /* A link is the guest's text and resolves in the guest's tree. */
    if(gc(symlinkat,"/system/etc",AT_FDCWD_,"/mnt/abs",0)) return 3;
    if(gc(symlinkat,"../../..",AT_FDCWD_,"/mnt/a/b/up",0)) return 4;
    if(gc(symlinkat,"../../../../../../../../appos",AT_FDCWD_,"/mnt/a/out",0)) return 5;
    if(gc(symlinkat,"/mnt/loop2",AT_FDCWD_,"/mnt/loop1",0)) return 6;
    if(gc(symlinkat,"/mnt/loop1",AT_FDCWD_,"/mnt/loop2",0)) return 7;
    char a[256], b[256];
    long n=slurp(HOSTS,a,sizeof(a));
    if(n<=0 || slurp("/mnt/abs/hosts",b,sizeof(b))!=n || !equal(a,b)) return 8;
    if(slurp("/mnt/a/b/up/system/etc/hosts",b,sizeof(b))!=n) return 9;
    struct stat st;
    if(gstat("/mnt/a/out",&st)!=-ENOENT) return 10;
    if(gstat("/mnt/loop1",&st)!=-ELOOP) return 11;
    char link[64];
    long k=gc(readlinkat,AT_FDCWD_,"/mnt/a/out",link,sizeof(link));
    if(k!=29 || link[0]!='.') return 12;
    if(gc(readlinkat,AT_FDCWD_,"/mnt/a/b",link,sizeof(link))!=-EINVAL) return 13;
    /* A link from the image into a tmpfs and back. */
    if(gstat("/etc/hosts",&st) || glstat("/etc",&st) || (st.st_mode&S_IFMT)!=S_IFLNK) return 14;
    if(gopen("/mnt/abs",O_RDONLY|O_NOFOLLOW_|O_CLOEXEC)!=-ELOOP) return 15;
    return 0;
}

CASE(m2_05_dirfd) {
    int r=setup(); if(r) return r;
    char a[256], b[256];
    long n=slurp(HOSTS,a,sizeof(a));
    long dir=gopen("/system",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(dir<0) return 1;
    long fd=gc(openat,dir,"etc/hosts",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 2;
    if(gc(read,fd,b,sizeof(b)-1,0)!=n) return 3;
    gclose(fd);
    fd=gc(openat,dir,"../../system/etc/hosts",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 4;
    gclose(fd);
    struct stat st;
    if(gc(newfstatat,dir,"etc/hosts",&st,0) || st.st_size!=n) return 5;
    /* A file is no directory to start from. */
    fd=gopen(HOSTS,O_RDONLY|O_CLOEXEC);
    if(gc(openat,fd,"x",O_RDONLY|O_CLOEXEC,0)!=-ENOTDIR) return 6;
    gclose(fd);
    if(gc(openat,0x7000,"x",O_RDONLY|O_CLOEXEC,0)!=-EBADF) return 7;
    if(gc(openat,999,"x",O_RDONLY|O_CLOEXEC,0)!=-EBADF) return 8;
    /* cwd is text the guest set. */
    char cwd[128];
    if(gc(getcwd,cwd,sizeof(cwd),0,0)!=2 || !equal(cwd,"/")) return 10;
    if(gc(chdir,"/system/etc",0,0,0)) return 11;
    if(gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/system/etc")) return 12;
    if(slurp("hosts",b,sizeof(b))!=n) return 13;
    if(slurp("../etc/./hosts",b,sizeof(b))!=n) return 14;
    if(gc(chdir,"/etc",0,0,0) || gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/system/etc")) return 15;
    if(gc(fchdir,dir,0,0,0)) return 16;
    if(gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/system")) return 17;
    if(slurp("etc/hosts",b,sizeof(b))!=n) return 18;
    if(gc(chdir,HOSTS,0,0,0)!=-ENOTDIR) return 19;
    if(gc(chdir,"/nothing",0,0,0)!=-ENOENT) return 20;
    if(gc(getcwd,cwd,2,0,0)!=-ERANGE) return 21;
    gclose(dir);
    /* A directory of a guest tree is a host fd, and starts a walk the same way. */
    if(gc(chdir,"/",0,0,0) || tmpfs_at("/mnt")) return 22;
    if(gmkdir("/mnt/d",0755) || spit("/mnt/d/f","x")) return 23;
    dir=gopen("/mnt/d",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(dir<0) return 24;
    if(gc(newfstatat,dir,"f",&st,0) || st.st_size!=1) return 25;
    if(gc(newfstatat,dir,"../../system/etc/hosts",&st,0) || st.st_size!=n) return 26;
    if(gc(fchdir,dir,0,0,0) || gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/mnt/d")) return 27;
    if(gc(readlinkat,AT_FDCWD_,"/proc/self/cwd",cwd,sizeof(cwd))!=6) return 28;
    /* fork copies the cwd, and from then on they part. */
    long pid=gfork();
    if(pid<0) return 29;
    if(!pid) {
        if(gc(chdir,"/system",0,0,0)) die(1);
        die(0);
    }
    if(!child_ok(pid)) return 30;
    if(gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/mnt/d")) return 31;
    return 0;
}

/* A vfork child has its own fs_struct, on its parent's memory. */
CASE(m2_05_vfork_cwd) {
    int r=setup(); if(r) return r;
    if(gc(chdir,"/system",0,0,0)) return 1;
    static struct vfork_plan plan;
    static char *argv[]={"x",0};
    static char *envp[]={0};
    plan.flags=CLONE_VM|CLONE_VFORK|SIGCHLD;
    plan.nr=__NR_chdir;
    plan.a0=(long)"/system/etc";
    plan.path="hosts-is-no-exec-target";
    plan.argv=argv;
    plan.envp=envp;
    long pid=guest.vfork(&plan);
    if(pid<=0) return 2;
    int status=0;
    long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid || plan.result) return 3;
    char cwd[32];
    if(gc(getcwd,cwd,sizeof(cwd),0,0)<=0 || !equal(cwd,"/system")) return 4;
    /* Its umask likewise. */
    if(gc(umask,022,0,0,0)<0) return 5;
    plan.nr=__NR_umask;
    plan.a0=0777;
    pid=guest.vfork(&plan);
    if(pid<=0) return 6;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    return gc(umask,022,0,0,0)==022?0:7;
}

CASE(m2_05_binderfs) {
    int r=setup(); if(r) return r;
    struct stat st;
    char link[64];
    /* The link is a link, and what it leads to needs its filesystem. */
    long n=gc(readlinkat,AT_FDCWD_,"/dev/binder",link,sizeof(link));
    if(n!=20 || (link[n]=0,!equal(link,"/dev/binderfs/binder"))) return 1;
    if(glstat("/dev/binder",&st) || (st.st_mode&S_IFMT)!=S_IFLNK) return 2;
    if(gmkdir("/dev/binderfs",0755)) return 3;
    if(gmount("binder","/dev/binderfs","binder",0)) return 4;
    if(gstat("/dev/binder",&st) || (st.st_mode&S_IFMT)!=S_IFCHR) return 5;
    long fd=gopen("/dev/binder",O_RDWR|O_CLOEXEC);
    if(fd<0) return 6;
    gclose(fd);
    char one[4];
    if(slurp("/dev/binderfs/features/extended_error",one,sizeof(one))!=2) return 7;
    /* What the guest's kernel lacks is absent, whatever the host has. */
    if(gstat("/dev/binderfs/features/freeze_notification",&st)!=-ENOENT) return 8;
    if(gstat("/dev/binderfs/nothing",&st)!=-ENOENT) return 9;
    if(gcreate("/dev/binderfs/new",0644)!=-EROFS) return 10;
    return 0;
}

/* An APEX apexd decompressed is known by the end of its host path. */
CASE(m2_05_keeps_suffix) {
    int r=setup(); if(r) return r;
    const char *name="/data/apex/decompressed/com.android.adbd@342090000.decompressed.apex";
    gmkdir("/data/apex",0755);
    gmkdir("/data/apex/decompressed",0755);
    long fd=gcreate(name,0644);
    if(fd<0) return 1;
    if(gc(ftruncate,fd,ADBD_SIZE+8192+PAYLOAD_OFF,0,0)) return 2;
    gclose(fd);
    if(tmpfs_at("/mnt")) return 3;
    long m=apex_mount(name,ADBD_SIZE,"/mnt");
    long done=gc(unlinkat,AT_FDCWD_,name,0,0);
    if(m) return 4;
    if(done) return 5;
    struct stat st;
    return gstat("/mnt/apex_manifest.pb",&st)?6:0;
}

CASE(m2_05_owner) {
    int r=setup(); if(r) return r;
    struct stat st, f;
    /* gid 2000 and 0755 are the index's: no host file says that. */
    if(gstat("/system/bin/sh",&st)) return 1;
    if(st.st_uid!=0 || st.st_gid!=2000 || st.st_mode!=(S_IFREG|0755)) return 2;
    long fd=gopen("/system/bin/sh",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 3;
    if(gc(fstat,fd,&f,0,0)) return 4;
    if(f.st_uid!=0 || f.st_gid!=2000 || f.st_mode!=st.st_mode || f.st_ino!=st.st_ino || f.st_size!=st.st_size) return 5;
    if(f.st_dev!=st.st_dev) return 42;
    /* Through dup the fd's own note is gone, and the blob still says who it is. */
    long copy=gc(dup3,fd,50,O_CLOEXEC,0);
    if(copy!=50 || gc(fstat,copy,&f,0,0) || f.st_gid!=2000 || f.st_mode!=st.st_mode) return 6;
    gclose(copy);
    char link[128];
    char self[32]="/proc/self/fd/";
    self[14]=(char)('0'+fd%10);
    self[15]=0;
    if(fd>=10) return 7;
    long n=gc(readlinkat,AT_FDCWD_,self,link,sizeof(link));
    if(n!=14 || (link[n]=0,!equal(link,"/system/bin/sh"))) return 8;
    gclose(fd);
    /* A mapping shows the guest's name too, and no store, and no shared region. */
    fd=gopen(HOSTS,O_RDONLY|O_CLOEXEC);
    long map=gc6(mmap,0,4096,PROT_READ,MAP_PRIVATE,fd,0);
    gclose(fd);
    if(bad(map)) return 9;
    if(!proc_has("/proc/self/maps",HOSTS "\n")) return 40;
    if(proc_has("/proc/self/maps","appos-shm") || proc_has("/proc/self/maps","/blobs/")) return 41;
    struct statx x;
    if(gc6(statx,AT_FDCWD_,"/system/bin/sh",0,STATX_BASIC_STATS,&x,0)) return 10;
    if(x.stx_gid!=2000 || x.stx_mode!=(S_IFREG|0755) || x.stx_ino!=st.st_ino) return 11;
    /* Two paths, one blob, different owners or modes: the path says which. */
    struct stat a, b;
    if(gstat("/system/etc/group",&a) || gstat("/system/etc/fs_config_dirs",&b)) return 12;
    if(a.st_mode==b.st_mode || a.st_ino==b.st_ino) return 13;
    long one=gopen("/system/etc/fs_config_dirs",O_RDONLY|O_CLOEXEC);
    if(one<0 || gc(fstat,one,&f,0,0) || f.st_mode!=b.st_mode) return 14;
    gclose(one);
    /* The directory's too, and its owner. */
    if(gstat("/data",&st) || st.st_uid!=1000 || st.st_gid!=1000 || (st.st_mode&07777)!=0771) return 15;
    if(gstat("/mnt",&st) || (st.st_mode&S_IFMT)!=S_IFDIR || st.st_gid!=1000) return 16;
    /* xattrs are the index's too. */
    char value[64];
    n=gc(lgetxattr,"/system/bin/sh","security.selinux",value,sizeof(value));
    if(n<=0 || (value[n]=0,!contains(value,"u:object_r:"))) return 17;
    if(gc(lgetxattr,"/system/bin/sh","security.selinux",0,0)!=n) return 18;
    if(gc(lgetxattr,"/system/bin/sh","security.selinux",value,2)!=-ERANGE) return 19;
    if(gc(lgetxattr,"/system/bin/sh","user.nothing",value,sizeof(value))!=-ENODATA) return 20;
    char list[128];
    n=gc(llistxattr,"/system/bin/sh",list,sizeof(list),0);
    if(n<=0 || !equal(list,"security.selinux")) return 21;
    fd=gopen("/system/bin/sh",O_RDONLY|O_CLOEXEC);
    n=gc(fgetxattr,fd,"security.selinux",value,sizeof(value));
    if(n<=0 || (value[n]=0,!contains(value,"u:object_r:"))) return 22;
    gclose(fd);
    return 0;
}

CASE(m2_05_readonly) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(gopen(HOSTS,O_RDWR|O_CLOEXEC)!=-EROFS) return 1;
    if(gopen(HOSTS,O_RDONLY|O_TRUNC|O_CLOEXEC)!=-EROFS) return 2;
    if(gopen("/system/etc",O_RDWR|O_CLOEXEC)!=-EISDIR) return 3;
    if(gcreate("/system/etc/new",0644)!=-EROFS) return 4;
    if(gmkdir("/system/etc",0755)!=-EEXIST) return 5;
    if(gmkdir("/system/etc/new",0755)!=-EROFS) return 6;
    if(gc(unlinkat,AT_FDCWD_,HOSTS,0,0)!=-EROFS) return 7;
    if(gc(unlinkat,AT_FDCWD_,"/system/etc/new",0,0)!=-ENOENT) return 8;
    if(gc(fchmodat,AT_FDCWD_,HOSTS,0644,0)!=-EROFS) return 9;
    if(gc6(fchownat,AT_FDCWD_,HOSTS,1,1,0,0)!=-EROFS) return 10;
    if(gc(renameat,AT_FDCWD_,HOSTS,AT_FDCWD_,"/system/etc/h2")!=-EROFS) return 11;
    if(gc(symlinkat,"x",AT_FDCWD_,"/system/etc/hosts",0)!=-EEXIST) return 12;
    if(gc6(lsetxattr,HOSTS,"user.x","v",1,0,0)!=-EROFS) return 13;
    if(gc(faccessat,AT_FDCWD_,HOSTS,W_OK_,0)!=-EROFS) return 14;
    if(gc(truncate,HOSTS,0,0,0)!=-EROFS) return 15;
    if(gstat(HOSTS,&st) || st.st_size==0) return 16;
    long fd=gopen(HOSTS,O_RDONLY|O_CLOEXEC);
    if(gc(write,fd,"x",1,0)!=-EBADF) return 17;
    if(gc(fchmod,fd,0600,0,0)!=-EROFS) return 18;
    gclose(fd);
    return 0;
}

/* Reading the image costs no trip: the point of the design. */
CASE(m2_05_no_round_trip) {
    int r=setup(); if(r) return r;
    char a[64];
    struct stat st;
    /* Not the first call: a thread's channel opens on demand. */
    unsigned long before=__atomic_load_n(&shim_stats.service_vfd,__ATOMIC_RELAXED);
    for(unsigned i=0;i<200;i++) {
        long fd=gopen("/system/bin/sh",O_RDONLY|O_CLOEXEC);
        if(fd<0) return 1;
        if(gc(read,fd,a,sizeof(a),0)<=0) return 2;
        if(gc(fstat,fd,&st,0,0) || st.st_gid!=2000) return 3;
        gclose(fd);
        if(gstat("/system/etc/hosts",&st)) return 4;
        if(gc(readlinkat,AT_FDCWD_,"/etc",a,sizeof(a))!=11) return 5;
        if(gaccess("/system/bin/sh",R_OK_)) return 6;
    }
    unsigned long after=__atomic_load_n(&shim_stats.service_vfd,__ATOMIC_RELAXED);
    return after==before?0:7;
}

CASE(m2_05_tmpfs) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(gmount("tmpfs","/mnt","tmpfs",0)) return 1;
    if(gstat("/mnt",&st) || (st.st_mode&07777)!=01777 || st.st_uid!=0) return 2;
    if(gc(umask,022,0,0,0)<0) return 3;
    if(spit("/mnt/f","hello")) return 4;
    if(gstat("/mnt/f",&st) || st.st_mode!=(S_IFREG|0644) || st.st_uid!=0 || st.st_size!=5) return 5;
    if(gc(fchmodat,AT_FDCWD_,"/mnt/f",0640,0)) return 6;
    if(gc6(fchownat,AT_FDCWD_,"/mnt/f",AID_SHELL,1000,0,0)) return 7;
    long fd=gopen("/mnt/f",O_RDONLY|O_CLOEXEC);
    if(fd<0 || gc(fstat,fd,&st,0,0)) return 8;
    if(st.st_uid!=AID_SHELL || st.st_gid!=1000 || st.st_mode!=(S_IFREG|0640)) return 9;
    if(gc(fchmod,fd,0600,0,0) || gc(fchown,fd,1,2,0)) return 10;
    if(gstat("/mnt/f",&st) || st.st_uid!=1 || st.st_gid!=2 || st.st_mode!=(S_IFREG|0600)) return 11;
    gclose(fd);
    /* Metadata goes with the file. */
    if(gc(renameat,AT_FDCWD_,"/mnt/f",AT_FDCWD_,"/mnt/g")) return 12;
    if(gstat("/mnt/f",&st)!=-ENOENT) return 13;
    if(gstat("/mnt/g",&st) || st.st_uid!=1) return 14;
    /* An untrusted app may not hard link at all, by a neverallow, so a device answers no. */
    long linked=gc6(linkat,AT_FDCWD_,"/mnt/g",AT_FDCWD_,"/mnt/h",0,0);
    if(linked && (on_x86() || linked!=-EACCES)) return 15;
    if(!linked && (gstat("/mnt/h",&st) || st.st_uid!=1 || st.st_nlink!=2)) return 16;
    /* umask is ours, the host's mode is not what shows. */
    if(gc(umask,077,0,0,0)!=022) return 17;
    if(gmkdir("/mnt/d",0777)) return 18;
    if(gstat("/mnt/d",&st) || st.st_mode!=(S_IFDIR|0700)) return 19;
    fd=gcreate("/mnt/masked",0666);
    if(fd<0) return 46;
    gclose(fd);
    if(gstat("/mnt/masked",&st) || st.st_mode!=(S_IFREG|0600)) return 47;
    if(gc(umask,0,0,0,0)!=077) return 20;
    /* setgid directories pass their group on. */
    if(gmkdir("/mnt/s",0775) || gc6(fchownat,AT_FDCWD_,"/mnt/s",0,AID_SHELL,0,0)) return 21;
    if(gc(fchmodat,AT_FDCWD_,"/mnt/s",02775,0)) return 22;
    if(spit("/mnt/s/x","") || gmkdir("/mnt/s/y",0755)) return 23;
    if(gstat("/mnt/s/x",&st) || st.st_gid!=AID_SHELL) return 24;
    if(gstat("/mnt/s/y",&st) || st.st_gid!=AID_SHELL || !(st.st_mode&S_ISGID)) return 25;
    /* A guest's xattrs stay with the file and out of the host's namespace. */
    if(gc6(lsetxattr,"/mnt/g","security.selinux","u:x",3,0,0)) return 26;
    char value[16];
    if(gc(lgetxattr,"/mnt/g","security.selinux",value,sizeof(value))!=3 || value[2]!='x') return 27;
    char list[64];
    long n=gc(llistxattr,"/mnt/g",list,sizeof(list),0);
    if(n!=17 || !equal(list,"security.selinux")) return 28;
    if(gc(lremovexattr,"/mnt/g","security.selinux",0,0)) return 29;
    if(gc(llistxattr,"/mnt/g",list,sizeof(list),0)!=0) return 30;
    /* Devices are a file that says so. */
    if(gc(mknodat,AT_FDCWD_,"/mnt/null",S_IFCHR|0666,0x103)) return 31;
    if(gstat("/mnt/null",&st) || (st.st_mode&S_IFMT)!=S_IFCHR || st.st_rdev!=0x103) return 32;
    fd=gopen("/mnt/null",O_RDWR|O_CLOEXEC);
    if(fd<0 || gc(write,fd,"x",1,0)!=1 || gc(read,fd,value,1,0)!=0) return 33;
    gclose(fd);
    if(gc(mknodat,AT_FDCWD_,"/mnt/none",S_IFCHR|0666,0x7777)) return 34;
    if(gopen("/mnt/none",O_RDONLY|O_CLOEXEC)!=-ENXIO) return 35;
    /* A FIFO is the host's. */
    if(gc(mknodat,AT_FDCWD_,"/mnt/p",S_IFIFO|0600,0)) return 36;
    if(gstat("/mnt/p",&st) || (st.st_mode&S_IFMT)!=S_IFIFO) return 37;
    /* What is listed is what is there. */
    long dir=gopen("/mnt",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    char buf[1024];
    long got=gc(getdents64,dir,buf,sizeof(buf),0);
    gclose(dir);
    buf[got>0?got-1:0]=0;
    if(got<=0) return 38;
    /* Gone with the last mount. */
    if(gumount("/mnt",0)) return 39;
    if(gstat("/mnt/g",&st)!=-ENOENT) return 40;
    if(tmpfs_at("/mnt") || gstat("/mnt/g",&st)!=-ENOENT) return 41;
    /* Between mounts a name does not move. */
    if(spit("/mnt/x","") || gmkdir("/mnt/m",0755) || tmpfs_at("/mnt/m")) return 42;
    if(gc(renameat,AT_FDCWD_,"/mnt/x",AT_FDCWD_,"/mnt/m/x")!=-EXDEV) return 43;
    if(gc6(linkat,AT_FDCWD_,"/mnt/x",AT_FDCWD_,"/mnt/m/x",0,0)!=-EXDEV) return 44;
    if(gc(unlinkat,AT_FDCWD_,"/mnt/m",AT_REMOVEDIR_,0)!=-EBUSY) return 45;
    return 0;
}

CASE(m2_05_data_persists) {
    int r=setup(); if(r) return r;
    struct stat st;
    /* /data survives an instance, a tmpfs does not: this may find its own leftover. */
    gc(unlinkat,AT_FDCWD_,"/data/m2_05_probe",0,0);
    if(spit("/data/m2_05_probe","x")) return 1;
    if(gstat("/data/m2_05_probe",&st) || st.st_uid!=0) return 2;
    if(gc(unlinkat,AT_FDCWD_,"/data/m2_05_probe",0,0)) return 3;
    if(gstat("/data/m2_05_probe",&st)!=-ENOENT) return 4;
    return 0;
}

CASE(m2_05_permissions) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt")) return 1;
    if(gmkdir("/mnt/private",0700) || spit("/mnt/private/f","x")) return 2;
    if(gmkdir("/mnt/group",0750) || gc6(fchownat,AT_FDCWD_,"/mnt/group",0,AID_SHELL,0,0)) return 3;
    if(spit("/mnt/group/f","x") || gc(fchmodat,AT_FDCWD_,"/mnt/group/f",0640,0)) return 4;
    if(gc6(fchownat,AT_FDCWD_,"/mnt/group/f",0,AID_SHELL,0,0)) return 5;
    if(gmkdir("/mnt/public",0777)) return 6;
    long pid=gfork();
    if(pid<0) return 7;
    if(!pid) {
        unsigned gids[1]={AID_SHELL};
        if(gc(setgroups,1,gids,0,0)) die(1);
        if(gc(setresgid,AID_APP,AID_APP,AID_APP,0)) die(2);
        if(gsetuid(AID_APP)) die(3);
        /* uid 0 with no bits for this caller; the image and tmpfs say the same. */
        if(gopen("/system/build.prop",O_RDONLY|O_CLOEXEC)!=-EACCES) die(4);
        if(gstat("/system/build.prop",&st)) die(5);
        if(gopen(HOSTS,O_RDONLY|O_CLOEXEC)<0) die(6);
        if(gstat("/mnt/private/f",&st)!=-EACCES) die(7);
        if(gopen("/mnt/private",O_RDONLY|O_CLOEXEC)!=-EACCES) die(8);
        /* The group is a supplementary one: fsgid would not find it. */
        if(gopen("/mnt/group/f",O_RDONLY|O_CLOEXEC)<0) die(9);
        if(gopen("/mnt/group/f",O_WRONLY|O_CLOEXEC)!=-EACCES) die(10);
        if(gcreate("/mnt/group/new",0600)!=-EACCES) die(11);
        if(gmkdir("/mnt/group/d",0755)!=-EACCES) die(12);
        if(gc(unlinkat,AT_FDCWD_,"/mnt/group/f",0,0)!=-EACCES) die(13);
        /* In a directory anyone may write, it is the caller's. */
        if(spit("/mnt/public/mine","x")) die(14);
        if(gstat("/mnt/public/mine",&st) || st.st_uid!=AID_APP || st.st_gid!=AID_APP) die(15);
        if(gc(fchmodat,AT_FDCWD_,"/mnt/group/f",0666,0)!=-EPERM) die(16);
        if(gc6(fchownat,AT_FDCWD_,"/mnt/public/mine",0,AID_APP,0,0)!=-EPERM) die(17);
        if(gc6(fchownat,AT_FDCWD_,"/mnt/public/mine",-1,AID_SHELL,0,0)) die(18);
        if(gaccess("/mnt/private/f",F_OK_)!=-EACCES) die(19);
        if(gc(chdir,"/mnt/private",0,0,0)!=-EACCES) die(20);
        if(gmount("tmpfs","/mnt/public","tmpfs",0)!=-EPERM) die(21);
        if(gc(unshare,CLONE_NEWNS,0,0,0)!=-EPERM) die(22);
        die(0);
    }
    r=child_code(pid);
    if(r) return 10+r;
    /* access asks as the real ids: an effective root does not help. */
    pid=gfork();
    if(!pid) {
        if(gc(setresuid,AID_APP,0,0,0)) die(1);
        if(gaccess("/system/build.prop",R_OK_)!=-EACCES) die(2);
        if(gc(faccessat2,AT_FDCWD_,"/system/build.prop",R_OK_,0x200)) die(3);
        die(0);
    }
    r=child_code(pid);
    return r?50+r:0;
}

CASE(m2_05_bind) {
    int r=setup(); if(r) return r;
    struct stat st, f;
    char a[256], b[256];
    long n=slurp(HOSTS,a,sizeof(a));
    if(tmpfs_at("/mnt")) return 1;
    if(gmkdir("/mnt/a",0755) || gmkdir("/mnt/b",0755) || spit("/mnt/file","")) return 2;
    /* A directory of the image, somewhere else. */
    if(gmount("/system/etc","/mnt/a",0,MS_BIND_)) return 3;
    if(slurp("/mnt/a/hosts",b,sizeof(b))!=n || !equal(a,b)) return 4;
    if(gstat("/mnt/a/hosts",&st) || gstat(HOSTS,&f) || st.st_ino!=f.st_ino) return 5;
    if(!proc_has("/proc/self/mountinfo"," /system/etc /mnt/a ")) return 6;
    /* ".." of a bind is where it is mounted, not where it came from. */
    if(gc(newfstatat,AT_FDCWD_,"/mnt/a/../file",&st,0)) return 7;
    if(gstat("/mnt/a/../bin",&st)!=-ENOENT) return 8;
    /* One file. */
    if(gmount(HOSTS,"/mnt/file",0,MS_BIND_)) return 9;
    if(slurp("/mnt/file",b,sizeof(b))!=n) return 10;
    if(gumount("/mnt/file",0)) return 11;
    if(slurp("/mnt/file",b,sizeof(b))!=0) return 12;
    /* A later mount over a parent hides what was under it, until it goes. */
    if(tmpfs_at("/mnt/b") || spit("/mnt/b/under","")) return 13;
    if(tmpfs_at("/mnt/b")) return 14;
    if(gstat("/mnt/b/under",&st)!=-ENOENT) return 15;
    if(gumount("/mnt/b",0)) return 16;
    if(gstat("/mnt/b/under",&st)) return 17;
    /* A bind of a guest tree is the same files. */
    if(gmkdir("/mnt/c",0755) || gmount("/mnt/b","/mnt/c",0,MS_BIND_)) return 18;
    if(spit("/mnt/c/both","")) return 19;
    if(gstat("/mnt/b/both",&st)) return 20;
    /* tmpfs stays until its last mount does. */
    if(gumount("/mnt/b",0)) return 21;
    if(gstat("/mnt/c/both",&st)) return 22;
    /* Crossing and leaving: a tree mounted on the root of nothing else. */
    if(gmount("/system/nothing","/mnt/a",0,MS_BIND_)!=-ENOENT) return 23;
    if(gmount(HOSTS,"/mnt/none",0,MS_BIND_)!=-ENOENT) return 24;
    if(gumount("/mnt/a",0)) return 25;
    if(gumount("/mnt/a",0)!=-EINVAL) return 26;
    /* Busy while something below it is held. */
    if(tmpfs_at("/mnt/a")) return 27;
    if(gmkdir("/mnt/a/sub",0755) || tmpfs_at("/mnt/a/sub")) return 28;
    if(gumount("/mnt/a",0)!=-EBUSY) return 29;
    if(gumount("/mnt/a",MNT_DETACH_)) return 30;
    if(gstat("/mnt/a/sub",&st)!=-ENOENT) return 31;
    return 0;
}

CASE(m2_05_mount_flags) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt") || gmkdir("/mnt/a",0755)) return 1;
    if(gmount("tmpfs","/mnt/a","tmpfs",MS_RDONLY_)) return 2;
    if(gcreate("/mnt/a/x",0644)!=-EROFS) return 3;
    if(gmkdir("/mnt/a/d",0755)!=-EROFS) return 4;
    if(gaccess("/mnt/a",W_OK_)!=-EROFS) return 5;
    if(!proc_has("/proc/mounts","tmpfs /mnt/a tmpfs ro,")) return 6;
    if(gc6(mount,0,"/mnt/a",0,32,0,0)) return 7;    /* MS_REMOUNT, rw */
    if(spit("/mnt/a/x","")) return 8;
    if(gstat("/mnt/a/x",&st)) return 9;
    if(gmount("x","/mnt/a","nosuchfs",0)!=-ENODEV) return 10;
    if(gmount("tmpfs","/nothing","tmpfs",0)!=-ENOENT) return 11;
    /* What init passes in data. */
    if(gmkdir("/mnt/b",0755)) return 12;
    if(gc6(mount,"tmpfs","/mnt/b","tmpfs",0,"mode=0750,uid=1000,gid=2000,size=1m",0)) return 13;
    if(gstat("/mnt/b",&st) || st.st_mode!=(S_IFDIR|0750) || st.st_uid!=1000 || st.st_gid!=2000) return 14;
    return 0;
}

/* Two sets of bionic: one path, two files, as init needs for its two namespaces. */
CASE(m2_05_two_bionic) {
    int r=setup(); if(r) return r;
    struct stat st;
    /* init's first steps. */
    if(tmpfs_at("/apex") || gmount("tmpfs","/linkerconfig","tmpfs",0)) return 1;
    if(tmpfs_at("/mnt")) return 2;
    if(gmount(0,"/",0,MS_REC_|MS_SHARED_)) return 3;
    if(gmount(0,"/apex",0,MS_PRIVATE_)) return 4;
    if(gmount(0,"/linkerconfig",0,MS_PRIVATE_)) return 5;
    if(gmkdir("/mnt/user",0755) || gmkdir("/mnt/installer",0755)) return 6;
    if(gmount("/mnt/user","/mnt/installer",0,MS_BIND_|MS_REC_)) return 7;
    if(gmount(0,"/mnt/installer",0,MS_SLAVE_)) return 8;
    if(gmount(0,"/mnt/installer",0,MS_SHARED_)) return 9;
    long bootstrap=gopen("/proc/self/ns/mnt",O_RDONLY|O_CLOEXEC);
    if(bootstrap<0) return 10;
    char a[64], b[64], c[64];
    long n=gc(readlinkat,AT_FDCWD_,"/proc/self/ns/mnt",a,sizeof(a));
    if(n<=0 || (a[n]=0,!contains(a,"mnt:[4026531840]"))) return 11;
    if(gc(unshare,CLONE_NEWNS,0,0,0)) return 12;
    long fallback=gopen("/proc/self/ns/mnt",O_RDONLY|O_CLOEXEC);
    if(fallback<0) return 13;
    n=gc(readlinkat,AT_FDCWD_,"/proc/self/ns/mnt",b,sizeof(b));
    if(n<=0 || (b[n]=0,equal(a,b))) return 14;
    if(gc(setns,bootstrap,CLONE_NEWNS,0,0)) return 15;
    n=gc(readlinkat,AT_FDCWD_,"/proc/self/ns/mnt",c,sizeof(c));
    if(n<=0 || (c[n]=0,!equal(a,c))) return 16;

    /* In bootstrap the runtime comes from its payload. */
    if(gmkdir(RUNTIME_DIR,0755)) return 20;
    if(runtime_mount(RUNTIME_DIR)) return 21;
    static char head[8];
    long fd=gopen(LIBC_LINK,O_RDONLY|O_CLOEXEC);
    if(fd<0) return 22;
    if(gc(read,fd,head,4,0)!=4 || head[0]!=0x7f) return 23;
    gclose(fd);
    if(gstat(LIBC_LINK,&st) || st.st_uid!=1000) return 24;
    /* It is /apex's, and /apex is private: the other namespace saw none of that. */
    if(gc(setns,fallback,CLONE_NEWNS,0,0)) return 25;
    if(gstat(LIBC_LINK,&st)!=-ENOENT) return 26;
    /* The tmpfs is one filesystem, so the empty mount point is in both. */
    if(gstat(RUNTIME_DIR,&st) || gstat(RUNTIME_DIR "/lib64",&st)!=-ENOENT) return 27;
    /* Its own, another file by the same name. */
    if(gmkdir(RUNTIME_DIR "/lib64",0755) || gmkdir(RUNTIME_DIR "/lib64/bionic",0755)) return 28;
    if(spit(RUNTIME_DIR "/lib64/bionic/libc.so","default")) return 29;
    if(slurp(LIBC_LINK,c,sizeof(c))!=7) return 30;
    if(gc(setns,bootstrap,CLONE_NEWNS,0,0)) return 31;
    fd=gopen(LIBC_LINK,O_RDONLY|O_CLOEXEC);
    if(fd<0 || gc(read,fd,head,4,0)!=4 || head[0]!=0x7f) return 32;
    gclose(fd);
    /* The bootstrap one needs no /apex in either. */
    if(gstat(BOOT_LIBC,&st) || st.st_uid!=0) return 33;
    if(gc(setns,fallback,CLONE_NEWNS,0,0)) return 34;
    if(gstat(BOOT_LIBC,&st)) return 35;

    /* A mount under /mnt/user shows everywhere it should. */
    if(gc(setns,bootstrap,CLONE_NEWNS,0,0)) return 40;
    if(gmkdir("/mnt/user/0",0755) || tmpfs_at("/mnt/user/0")) return 41;
    if(spit("/mnt/user/0/mark","")) return 42;
    if(gstat("/mnt/installer/0/mark",&st)) return 43;
    if(gc(setns,fallback,CLONE_NEWNS,0,0)) return 44;
    if(gstat("/mnt/user/0/mark",&st) || gstat("/mnt/installer/0/mark",&st)) return 45;
    /* Under /mnt/installer it stays out of /mnt/user. */
    if(gmkdir("/mnt/installer/1",0755) || tmpfs_at("/mnt/installer/1")) return 46;
    if(spit("/mnt/installer/1/mark","")) return 47;
    if(gstat("/mnt/user/1/mark",&st)!=-ENOENT) return 48;
    if(gc(setns,bootstrap,CLONE_NEWNS,0,0)) return 49;
    if(gstat("/mnt/installer/1/mark",&st)) return 50;
    if(!proc_has("/proc/self/mountinfo"," master:")) return 51;
    if(!proc_has("/proc/self/mountinfo"," shared:")) return 52;
    /* A file that is no namespace. */
    fd=gopen(HOSTS,O_RDONLY|O_CLOEXEC);
    if(gc(setns,fd,CLONE_NEWNS,0,0)!=-EINVAL) return 53;
    return 0;
}

/* What zygote does for every app. */
CASE(m2_05_unshare) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt") || gmount(0,"/",0,MS_REC_|MS_SHARED_)) return 1;
    if(gmkdir("/mnt/up",0755) || gmkdir("/mnt/down",0755) || gmkdir("/mnt/priv",0755)) return 2;
    int to_child[2], to_parent[2];
    if(s2(pipe2,to_child,0) || s2(pipe2,to_parent,0)) return 3;
    long pid=gfork();
    if(pid<0) return 4;
    if(!pid) {
        char x;
        if(gc(unshare,CLONE_NEWNS,0,0,0)) die(1);
        if(gmount(0,"/",0,MS_REC_|MS_SLAVE_)) die(2);
        /* Down: what the child does stays with it. */
        if(tmpfs_at("/mnt/down") || spit("/mnt/down/mark","")) die(3);
        if(s3(write,to_parent[1],"a",1)!=1 || s3(read,to_child[0],&x,1)!=1) die(4);
        /* Up: the parent's mount came here. */
        if(gstat("/mnt/up/mark",&st)) die(5);
        /* A umount here is a umount here. */
        if(gumount("/mnt/up",0)) die(6);
        if(gstat("/mnt/up/mark",&st)!=-ENOENT) die(7);
        if(s3(write,to_parent[1],"b",1)!=1 || s3(read,to_child[0],&x,1)!=1) die(8);
        /* Its children keep the view, with exec or not. */
        long kid=gfork();
        if(kid<0) die(9);
        if(!kid) die(gstat("/mnt/down/mark",&st)?1:0);
        if(!child_ok(kid)) die(10);
        die(0);
    }
    char x;
    if(s3(read,to_parent[0],&x,1)!=1) return 5;
    if(gstat("/mnt/down/mark",&st)!=-ENOENT) return 6;
    if(tmpfs_at("/mnt/up") || spit("/mnt/up/mark","")) return 7;
    if(s3(write,to_child[1],"c",1)!=1 || s3(read,to_parent[0],&x,1)!=1) return 8;
    if(gstat("/mnt/up/mark",&st)) return 9;
    if(s3(write,to_child[1],"d",1)!=1) return 10;
    r=child_code(pid);
    if(r) return 20+r;
    /* clone(CLONE_NEWNS), and the namespace of a dead process is let go. */
    pid=guest.call(__NR_clone,SIGCHLD|CLONE_NEWNS,0,0,0,0,0);
    if(pid<0) return 11;
    if(!pid) {
        if(gmount(0,"/",0,MS_REC_|MS_PRIVATE_)) die(1);
        if(tmpfs_at("/mnt/priv") || spit("/mnt/priv/mark","")) die(2);
        die(0);
    }
    if(!child_ok(pid)) return 12;
    if(gstat("/mnt/priv/mark",&st)!=-ENOENT) return 13;
    if(gc(setns,0x7000,CLONE_NEWNS,0,0)!=-EINVAL && gc(setns,0x7000,CLONE_NEWNS,0,0)!=-EBADF) return 14;
    return 0;
}

CASE_TIMEOUT(m2_05_many_namespaces,60) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt")) return 1;
    /* Far past the region's slots: dead ones have to come back, GONE_CAP behind. */
    for(unsigned i=0;i<1400;i++) {
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) {
            if(gc(unshare,CLONE_NEWNS,0,0,0)) die(1);
            if(tmpfs_at("/mnt")) die(2);
            if(gstat(HOSTS,&st)) die(3);
            die(0);
        }
        r=child_code(pid);
        if(r) return 10+r;
    }
    return gstat("/mnt",&st)?3:0;
}

/* Readers walk while the slot under them is rewritten: a torn table reads as a path that
 * is not there, or as a mount that never was. */
CASE(m2_05_stress) {
    int r=setup(); if(r) return r;
    if(tmpfs_at("/mnt") || gmkdir("/mnt/a",0755) || spit("/mnt/keep","")) return 1;
    long kids[3];
    int stop[2];
    if(s2(pipe2,stop,O_NONBLOCK)) return 2;
    for(unsigned i=0;i<3;i++) {
        kids[i]=gfork();
        if(kids[i]<0) return 3;
        if(!kids[i]) {
            struct stat st;
            char b[8];
            unsigned rounds=0;
            s1(close,stop[1]);
            for(;;) {
                if(gstat(HOSTS,&st) || st.st_size==0) die(1);
                if(gstat("/mnt/keep",&st)) die(2);
                long fd=gopen("/system/bin/sh",O_RDONLY|O_CLOEXEC);
                if(fd<0) die(3);
                gclose(fd);
                if(gstat("/proc/self/stat",&st)) die(4);
                if(s3(read,stop[0],b,1)==0 && rounds>10) die(0);
                rounds++;
            }
        }
    }
    s1(close,stop[0]);
    for(unsigned i=0;i<400;i++) {
        if(tmpfs_at("/mnt/a")) return 4;
        if(gumount("/mnt/a",0)) return 5;
    }
    s1(close,stop[1]);
    for(unsigned i=0;i<3;i++) {
        r=child_code(kids[i]);
        if(r) return 10+r;
    }
    return 0;
}

static long sock_at(const char *path, long *fd_out) {
    struct { uint16_t family; char path[108]; } a={.family=AF_UNIX_FAMILY};
    size_t n=slen(path);
    memcpy(a.path,path,n+1);
    long fd=gc(socket,AF_UNIX_FAMILY,SOCK_STREAM_FAMILY,0,0);
    if(fd<0) return fd;
    *fd_out=fd;
    return gc(bind,fd,&a,2+n+1,0);
}

static long connect_to(const char *path, long *fd_out) {
    struct { uint16_t family; char path[108]; } a={.family=AF_UNIX_FAMILY};
    size_t n=slen(path);
    memcpy(a.path,path,n+1);
    long fd=gc(socket,AF_UNIX_FAMILY,SOCK_STREAM_FAMILY,0,0);
    if(fd<0) return fd;
    *fd_out=fd;
    return gc(connect,fd,&a,2+n+1,0);
}

static int sock_pair_round(const char *path) {
    long server, client;
    if(sock_at(path,&server)) return 1;
    if(gc(listen,server,4,0,0)) return 2;
    if(connect_to(path,&client)) return 3;
    long peer=gc6(accept4,server,0,0,0,0,0);
    if(peer<0) return 4;
    char x=0;
    if(gc(write,client,"p",1,0)!=1 || gc(read,peer,&x,1,0)!=1 || x!='p') return 5;
    gclose(peer); gclose(client); gclose(server);
    return 0;
}

CASE(m2_05_unix) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt")) return 1;
    r=sock_pair_round("/mnt/s");
    if(r) return 10+r;
    if(gstat("/mnt/s",&st) || (st.st_mode&S_IFMT)!=S_IFSOCK) return 2;
    /* The name the guest gave comes back, not the host's. */
    long server;
    if(sock_at("/mnt/named",&server)) return 3;
    struct { uint16_t family; char path[108]; } a;
    uint32_t len=sizeof(a);
    if(gc(getsockname,server,&a,&len,0) || !equal(a.path,"/mnt/named") || len!=2+11) return 4;
    gclose(server);
    /* As long as a guest may make one: on the host it is a good deal longer. */
    char deep[108], *o=deep;
    for(const char *t="/mnt/";*t;) *o++=*t++;
    for(unsigned i=0;i<92;i++) *o++='n';
    *o=0;
    r=sock_pair_round(deep);
    if(r) return 20+r;
    /* A longer name than a sun_path has room for. */
    long fd=gc(socket,AF_UNIX_FAMILY,SOCK_STREAM_FAMILY,0,0);
    struct { uint16_t family; char path[110]; } big={.family=AF_UNIX_FAMILY};
    memset(big.path,'x',sizeof(big.path));
    big.path[0]='/';
    if(gc(bind,fd,&big,sizeof(big),0)!=-EINVAL) return 5;
    gclose(fd);
    /* The image has no room for one, or none to connect to. */
    long c;
    if(sock_at("/system/s",&c)!=-EROFS) return 6;
    gclose(c);
    if(connect_to("/mnt/nothing",&c)!=-ENOENT) return 7;
    gclose(c);
    if(connect_to(HOSTS,&c)!=-ECONNREFUSED) return 8;
    gclose(c);
    /* Abstract names were never paths. */
    a.family=AF_UNIX_FAMILY;
    memset(a.path,0,sizeof(a.path));
    memcpy(a.path+1,"m2_05",5);
    fd=gc(socket,AF_UNIX_FAMILY,SOCK_STREAM_FAMILY,0,0);
    if(gc(bind,fd,&a,2+6,0)) return 9;
    gclose(fd);
    return 0;
}

static long loader_path(char *out, size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}

static void note(const char *check, int status, const char *output) {
    char line[1800], *p=line;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *p++=*t++;
    char d[12]; unsigned n=0;
    unsigned v=(unsigned)status;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=d[--n];
    for(const char *t=",\"output\":\"";*t;) *p++=*t++;
    for(const unsigned char *s=(const unsigned char *)output;*s && p<line+1740;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\'; *p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    for(const char *t="\"}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}

/* The production loader on the production path: /init @image, in an instance of its own. */
static long run_image(const char *path, char *const *args, char *output, int *status) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));
    if(r) return r;
    unsigned n=0;
    argv[n++]="/init"; argv[n++]="@image"; argv[n++]=(char *)path;
    while(*args && n<15) argv[n++]=*args++;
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
        char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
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

/* The bootstrap linker, the bootstrap bionic, a real binary of the image, as far as its
 * main. x86_64 has no such binary: busybox stands in, with the same path through exec. */
CASE(m2_05_bootstrap_main) {
    static char output[OUTPUT_CAP];
    int status=0;
    if(!on_x86()) {
        char *secilc[]={"--version",0};
        long r=run_image("/system/bin/secilc",secilc,output,&status);
        if(r) return 2;
        note("m2_05_bootstrap_main",status,output);
        return contains(output,"secilc") || contains(output,"Usage")?0:1;
    }
    char *args[]={"echo","through the view",0};
    long r=run_image("/system/bin/busybox",args,output,&status);
    if(r) return 3;
    note("m2_05_bootstrap_main",status,output);
    return !status && contains(output,"through the view")?0:4;
}

/* An exec is walked like any path, and carries what fs_struct carries. x86_64 only has
 * something to run that reports on itself. */
CASE(m2_05_exec_view) {
    static char output[OUTPUT_CAP];
    int status=0;
    char *args[]={"sh","-c","B=/system/bin/busybox; cd /system/etc && pwd && umask 027 && umask && "
                  "$B readlink /proc/self/exe; $B stat -c '%u %g %a' $B; "
                  "$B cat /proc/self/mounts; cd /system && $B pwd",0};
    if(!on_x86()) return 0;
    long r=run_image("/system/bin/busybox",args,output,&status);
    if(r) return 1;
    note("m2_05_exec_view",status,output);
    if(status) return 2;
    if(!contains(output,"/system/etc\n")) return 3;
    if(!contains(output,"0027\n")) return 4;
    if(!contains(output,"/system/bin/busybox\n")) return 5;
    if(!contains(output,"0 2000 755\n")) return 6;
    if(!contains(output,"/dev/root / ext4")) return 7;
    if(!contains(output,"\n/system\n")) return 8;
    return 0;
}

/* The mounted way to the same place: exec through a bind of a payload, through the
 * link the rest of the system uses, and what the interpreter's path finds. */
CASE(m2_05_exec_mount) {
    int r=setup(); if(r) return r;
    if(tmpfs_at("/apex") || gmkdir(RUNTIME_DIR,0755) || gmkdir(RUNTIME_DIR "@1",0755)) return 1;
    if(runtime_mount(RUNTIME_DIR "@1")) return 2;
    if(gmount(RUNTIME_DIR "@1",RUNTIME_DIR,0,MS_BIND_)) return 3;
    struct stat st;
    if(gstat("/system/bin/linker64",&st) || st.st_gid!=2000 || st.st_mode!=(S_IFREG|0755)) return 4;
    int p[2];
    if(s2(pipe2,p,O_CLOEXEC)) return 5;
    long pid=gfork();
    if(pid<0) return 6;
    if(!pid) {
        gc(dup3,p[1],1,0,0);
        gc(dup3,p[1],2,0,0);
        char *argv[]={"linker64",0};
        char *envp[]={0};
        die(gc(execve,"/system/bin/linker64",argv,envp,0)==-ENOEXEC?8:9);
    }
    s1(close,p[1]);
    static char output[OUTPUT_CAP];
    size_t got=0;
    for(;;) {
        long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
        if(k==-EINTR) continue;
        if(k<=0) break;
        got+=(size_t)k;
    }
    output[got]=0;
    int status=child_code(pid);
    note("m2_05_exec_mount",status,output);
    /* The fixture's linker64 is no ELF: the walk got there, and the ELF check said so. */
    if(on_x86()) return status==8?0:7;
    return contains(output,"helper program")?0:8;
}

/* A file capability comes from the index. busybox reports on itself. */
CASE(m2_05_exec_caps) {
    if(!on_x86()) return 0;
    int r=setup(); if(r) return r;
    static const struct { const char *path, *want; } cases[]={
        {"/system/bin/capbox","CapEff:\t00000000000000c0"},
    };
    for(unsigned i=0;i<1;i++) {
        int p[2];
        if(s2(pipe2,p,O_CLOEXEC)) return 1;
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) {
            if(gc(setresgid,AID_APP,AID_APP,AID_APP,0)) die(1);
            if(gsetuid(AID_APP)) die(2);
            gc(dup3,p[1],1,0,0);
            char *argv[]={"busybox","cat","/proc/self/status",0};
            char *envp[]={0};
            gc(execve,cases[i].path,argv,envp,0);
            die(3);
        }
        s1(close,p[1]);
        static char output[OUTPUT_CAP];
        size_t got=0;
        for(;;) {
            long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
            if(k==-EINTR) continue;
            if(k<=0) break;
            got+=(size_t)k;
        }
        output[got]=0;
        s1(close,p[0]);
        int status=child_code(pid);
        if(status) return 10+status;
        if(!contains(output,cases[i].want)) { note("m2_05_exec_caps",status,output); return 3+(int)i; }
    }
    return 0;
}

/* Exec's permission is the guest's: mode bits, groups, noexec, a capability from the
 * index. A failure comes back before anything is lost. */
CASE(m2_05_exec_checks) {
    int r=setup(); if(r) return r;
    char *argv[]={"x",0};
    char *envp[]={0};
    if(gc(execve,HOSTS,argv,envp,0)!=-EACCES) return 1;
    if(gc(execve,"/system/bin",argv,envp,0)!=-EACCES) return 2;
    if(gc(execve,"/system/nothing",argv,envp,0)!=-ENOENT) return 3;
    long pid=gfork();
    if(pid<0) return 4;
    if(!pid) {
        if(gc(setresgid,AID_APP,AID_APP,AID_APP,0)) die(1);
        if(gsetuid(AID_APP)) die(2);
        /* run-as is 0750 root:shell, secilc 0700 root. */
        if(gc(execve,"/system/bin/run-as",argv,envp,0)!=-EACCES) die(3);
        if(gc(execve,"/system/bin/secilc",argv,envp,0)!=-EACCES) die(4);
        die(0);
    }
    r=child_code(pid);
    return r?10+r:0;
}

/* Means, clock included. Not a verdict: research/m2/SUMMARY.md reads these. */
static void metric(const char *key, uint64_t ns) {
    char line[160], *p=line;
    for(const char *t="{\"check\":\"m2_05_perf\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"";*t;) *p++=*t++;
    for(const char *t=key;*t;) *p++=*t++;
    for(const char *t="_ns\":";*t;) *p++=*t++;
    char d[24]; unsigned n=0;
    do { d[n++]=(char)('0'+ns%10); ns/=10; } while(ns);
    while(n) *p++=d[--n];
    for(const char *t="}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}
#define PERF_ROUNDS 5000U
#define PERF(key,expr) do { \
    uint64_t t0=now(); \
    for(unsigned i=0;i<PERF_ROUNDS;i++) { expr; } \
    metric(key,(now()-t0)/PERF_ROUNDS); } while(0)

CASE(m2_05_perf) {
    int r=setup(); if(r) return r;
    struct stat st;
    if(tmpfs_at("/mnt") || gmkdir("/mnt/a",0755) || gmkdir("/mnt/a/b",0755) || spit("/mnt/a/b/f","")) return 1;
    PERF("stat_image",gstat("/system/lib64/bootstrap/libc.so",&st));
    PERF("open_image",{ long fd=gopen("/system/lib64/bootstrap/libc.so",O_RDONLY|O_CLOEXEC); gclose(fd); });
    PERF("stat_tmpfs",gstat("/mnt/a/b/f",&st));
    PERF("open_tmpfs",{ long fd=gopen("/mnt/a/b/f",O_RDONLY|O_CLOEXEC); gclose(fd); });
    PERF("stat_proc",gstat("/proc/self/stat",&st));
    return 0;
}
