/* loop, device-mapper and mount as apexd drives them, from guest stubs under the production
 * filter, against the real service. Every success is followed by what it should have
 * changed. The store is the guest/store-<n> that guest/store.current names under the
 * service's cwd (M5-09): the real image's on a device, research/image untouched; a made-up
 * one with the same names on x86_64, loader/tests/x86/fixture.py. Only device runs under enforcing count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/ioctl.h>
#include <linux/dm-ioctl.h>
#include <linux/loop.h>
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS 1000000ULL
#define THREAD_STACK_SIZE (128*1024UL)
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define BLKGETSIZE64_ 0x80081272UL
#define BLKSSZGET_ 0x1268L
#define BLKROGET_ 0x125eL
#define BLKFLSBUF_ 0x1261L
#define SEEK_SET_ 0
#define SEEK_END_ 2
#define MS_RDONLY_ 1UL
#define MS_NODEV_ 4UL
#define MS_NOEXEC_ 8UL
#define MS_DIRSYNC_ 128UL
#define MS_NOATIME_ 1024UL
#define MS_BIND_ 4096UL
#define APEX_FLAGS (MS_NOATIME_|MS_NODEV_|MS_DIRSYNC_|MS_RDONLY_)
#define MNT_DETACH_ 2L
#define UMOUNT_NOFOLLOW_ 8L
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define R_OK_ 4
#define W_OK_ 2
#define F_OK_ 0
#define DT_DIR_ 4
#define DT_LNK_ 10
#define EXT4_MAGIC 0xef53
#define EXT4_MAGIC_AT (1024+56)
#if defined(__aarch64__)
#define O_DIRECT_ 0200000
#define O_NOFOLLOW_ 0100000
#else
#define O_DIRECT_ 040000
#define O_NOFOLLOW_ 0400000
#endif

/* The same names on both stores. */
#define RUNTIME_ID "com.android.runtime@1"
#define RUNTIME_H "6feb742ae70dcbaf41b8aa99a85614cb856789efde79cc2dc497e83073b80620"
#define RUNTIME_SIZE 7159808L
#define RUNTIME_MANIFEST_H "5cd36c6ec4280cbc51b9b6dec4841bd10e5c76266c28fed2e9b9ad3a0432e7f8"
#define ADBD_ID "com.android.adbd@342090000"
#define ADBD_H "6fcd2904cc868d0e17904c8273028039b77484fec5695f920db8cc6903f85014"
#define ADBD_SIZE 6086656L
#define ADBD_MANIFEST_H "749e12b5a6339d6c4bc75e411c5dd4f3934e808d7eafc6c70edffafe33045bee"
#define PAYLOAD_OFF 4096L
/* Paths no host has: after a umount the host says ENOENT, which is what a guest's empty
 * mount point has inside it. */
#define MNT_A "/apex/appos.test.a"
#define MNT_B "/apex/appos.test.b"
#define DIGEST "6f2c2a4dbcd0d9f13dc1b36b2f6a1b0ad7b4b6e3d2f40e2fb8f6ddf1d22f8a33"
#define SALT "aabbccdd"

extern const char stub_start[], stub_call6[], stub_clone[], stub_vfork[],
                  stub_restorer[], stub_fault[], stub_end[];
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*clone)(long,long,long,long,long,void (*)(void *),void *);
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
#define STUB(name) ((unsigned long)page+(unsigned long)(name-stub_start))
    guest.call=(void *)STUB(stub_call6);
    guest.clone=(void *)STUB(stub_clone);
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
    if(shim_service_attach()) return 93;
    return 0;
}

static long vopen(const char *path, long flags) { return gc(openat,AT_FDCWD_,path,flags,0); }
static long vclose(long fd) { return gc(close,fd,0,0,0); }
static long gfork(void) { return guest.call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long gstat(const char *path, struct stat *st) { return gc(newfstatat,AT_FDCWD_,path,st,0); }
static long glstat(const char *path, struct stat *st) {
    return gc(newfstatat,AT_FDCWD_,path,st,AT_SYMLINK_NOFOLLOW_);
}
static long gaccess(const char *path, long mode) { return gc(faccessat,AT_FDCWD_,path,mode,0); }
static long gmount(const char *src, const char *dst, const char *fs, unsigned long flags) {
    return gc6(mount,src,dst,fs,flags,0,0);
}
static long gumount(const char *dst, long flags) { return gc(umount2,dst,flags,0,0); }

static int child_ok(long pid) {
    int status=0;
    long r;
    do r=waitfor(pid,&status,0); while(r==-EINTR);
    return r==pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

struct thread { char *stack; int ptid; int ctid; };
static long thread_start(struct thread *t, void (*fn)(void *), void *arg) {
    t->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)t->stack)) return -ENOMEM;
    t->ptid=0; t->ctid=-1;
    long flags=THREAD_FLAGS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,(long)&t->ptid,
                       ARCH_CLONE_ARGS(arch_read_tls(),&t->ctid),fn,arg);
}
static int thread_join(struct thread *t) {
    uint64_t deadline=now()+25000*MS;
    while(__atomic_load_n(&t->ctid,__ATOMIC_ACQUIRE)) {
        if(now()>deadline) return -1;
        pause_ns(MS/5);
    }
    return (int)s2(munmap,t->stack,THREAD_STACK_SIZE);
}

static char *put(char *o, const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *put_num(char *o, unsigned long v) {
    char d[24];
    unsigned n=0;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;
    return o;
}
static void concat(char *o, const char *a, const char *b) { put(put(o,a),b); }
static void dev_path(char *o, const char *base, long id) { put_num(put(o,base),(unsigned long)id); }
static int has(const char *text, const char *needle) {
    size_t n=slen(needle);
    for(;*text;text++) {
        size_t i=0;
        while(i<n && text[i]==needle[i]) i++;
        if(i==n) return 1;
    }
    return 0;
}

/* The whole of a guest-visible file. */
static long slurp(const char *path, char *buf, size_t cap) {
    long fd=vopen(path,O_RDONLY|O_CLOEXEC);
    if(fd<0) return fd;
    size_t n=0;
    while(n+1<cap) {
        long r=gc(read,fd,buf+n,cap-1-n,0);
        if(r<0) { vclose(fd); return r; }
        if(!r) break;
        n+=(size_t)r;
    }
    vclose(fd);
    buf[n]=0;
    return (long)n;
}

/* "guest/store-<n>/" from guest/store.current (exactly "store-<n>\n"), or "" when there
 * is none: every path under it then fails to open, as with no store. */
static const char *store_dir(void) {
    static char dir[80];
    static int done;
    if(done) return dir;
    done=1;
    char text[24];
    long n=slurp("systems/aosp34-arm64-r04/store.current",text,sizeof(text));
    if(n<8 || n>20 || text[n-1]!='\n') return dir;
    text[n-1]=0;
    for(int i=0;i<6;i++) if(text[i]!="store-"[i]) return dir;
    if(text[6]=='0') return dir;
    for(long i=6;i<n-1;i++) if(text[i]<'0' || text[i]>'9') return dir;
    put(put(put(dir,"systems/aosp34-arm64-r04/"),text),"/");
    return dir;
}

static void store_path(char *o, const char *rest) {
    const char *dir=store_dir();
    if(!*dir) { put(o,"systems/aosp34-arm64-r04/no-store.current/"); return; }
    put(put(o,dir),rest);
}

static long blob_open(const char *hash, long flags) {
    char path[200], two[3]={hash[0],hash[1],0};
    store_path(path,"blobs/");
    put(put(put(path+slen(path),two),"/"),hash);
    return vopen(path,flags);
}

static long blob_read(const char *hash, char *buf, size_t cap) {
    char path[200], two[3]={hash[0],hash[1],0};
    store_path(path,"blobs/");
    put(put(put(path+slen(path),two),"/"),hash);
    return slurp(path,buf,cap);
}

static long loop_control(void) { return vopen("/dev/loop-control",O_RDWR|O_CLOEXEC); }

/* Binds a free loop device the way apexd does. Returns its id and leaves *dev open. */
static long loop_bind(const char *hash, long offset, long size, unsigned flags, long *dev) {
    long ctl=loop_control();
    if(ctl<0) return ctl;
    long id=gc(ioctl,ctl,LOOP_CTL_GET_FREE,0,0);
    vclose(ctl);
    if(id<0) return id;
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    long fd=vopen(path,O_RDWR|O_CLOEXEC);
    if(fd<0) return fd;
    long target=blob_open(hash,O_RDONLY|O_CLOEXEC|O_DIRECT_);
    if(target<0) target=blob_open(hash,O_RDONLY|O_CLOEXEC);
    if(target<0) { vclose(fd); return target; }
    struct loop_config c;
    memset(&c,0,sizeof(c));
    c.fd=(unsigned)target;
    c.block_size=4096;
    c.info.lo_offset=(unsigned long)offset;
    c.info.lo_sizelimit=(unsigned long)size;
    c.info.lo_flags=flags;
    long r=gc(ioctl,fd,LOOP_CONFIGURE,&c,0);
    vclose(target);
    if(r) { vclose(fd); return r; }
    *dev=fd;
    return id;
}

static long loop_status(long fd, struct loop_info64 *li) { return gc(ioctl,fd,LOOP_GET_STATUS64,li,0); }

static long loop_free(void) {
    long ctl=loop_control();
    if(ctl<0) return ctl;
    long id=gc(ioctl,ctl,LOOP_CTL_GET_FREE,0,0);
    vclose(ctl);
    return id;
}

static void io_init(struct dm_ioctl *io, size_t size, const char *name) {
    memset(io,0,size);
    /* What libdm sends, and not the NDK's header: any kernel takes 4.0.0. */
    io->version[0]=4;
    io->data_size=(unsigned)size;
    if(name) put(io->name,name);
}

struct dm_buf { struct dm_ioctl io; char data[8192]; };

/* libdm's CreateDevice: create, load one verity target, resume. Returns the minor. */
static long dm_build(long ctl, const char *name, const char *uuid, long id, long sectors, unsigned load_flags) {
    struct dm_buf b;
    io_init(&b.io,sizeof(b.io),name);
    put(b.io.uuid,uuid);
    long r=gc(ioctl,ctl,DM_DEV_CREATE,&b.io,0);
    if(r) return r;
    long minor=(long)(b.io.dev&0xff);
    io_init(&b.io,sizeof(b),name);
    b.io.data_start=sizeof(b.io);
    b.io.target_count=1;
    b.io.flags=load_flags;
    struct dm_target_spec *spec=(void *)b.data;
    spec->sector_start=0;
    spec->length=(unsigned long)sectors;
    put(spec->target_type,"verity");
    char *o=b.data+sizeof(*spec), *start=o;
    o=put(o,"1 /dev/block/loop"); o=put_num(o,(unsigned long)id);
    o=put(o," /dev/block/loop"); o=put_num(o,(unsigned long)id);
    o=put(o," 4096 4096 "); o=put_num(o,(unsigned long)sectors/8);
    o=put(o," "); o=put_num(o,(unsigned long)sectors/8);
    o=put(o," sha256 " DIGEST " " SALT " 2 restart_on_corruption ignore_zero_blocks");
    size_t len=(size_t)(o-start)+1;
    len=(len+7)&~7UL;
    spec->next=(unsigned)(sizeof(*spec)+len);
    b.io.data_size=(unsigned)(sizeof(b.io)+spec->next);
    r=gc(ioctl,ctl,DM_TABLE_LOAD,&b.io,0);
    if(r) return r;
    io_init(&b.io,sizeof(b.io),name);
    r=gc(ioctl,ctl,DM_DEV_SUSPEND,&b.io,0);
    if(r) return r;
    return (b.io.flags&DM_UEVENT_GENERATED_FLAG)?minor:-EPROTO;
}

static long dm_remove(long ctl, const char *name) {
    struct dm_ioctl io;
    io_init(&io,sizeof(io),name);
    return gc(ioctl,ctl,DM_DEV_REMOVE,&io,0);
}

static char big[1<<17];

static long proc_has(const char *path, const char *needle) {
    long n=slurp(path,big,sizeof(big));
    if(n<0) return n;
    return has(big,needle);
}

static long mount_loop(const char *hash, long size, const char *target, long *id) {
    long dev=-1;
    long n=loop_bind(hash,PAYLOAD_OFF,size,LO_FLAGS_AUTOCLEAR,&dev);
    if(n<0) return n;
    char path[40];
    dev_path(path,"/dev/block/loop",n);
    long r=gmount(path,target,"ext4",APEX_FLAGS);
    vclose(dev);
    *id=n;
    return r;
}

static int same_blob(const char *guest_path, const char *hash) {
    static char a[8192], b[8192];
    long x=slurp(guest_path,a,sizeof(a)), y=blob_read(hash,b,sizeof(b));
    if(x<=0 || x!=y) return 1;
    for(long i=0;i<x;i++) if(a[i]!=b[i]) return 1;
    return 0;
}

CASE(m2_04_loop_probe) {
    int r=setup(); if(r) return r;
    long ctl=loop_control();
    if(ctl<0) return 1;
    long id=gc(ioctl,ctl,LOOP_CTL_GET_FREE,0,0);
    if(id<0) return 2;
    if(gc(ioctl,ctl,LOOP_CTL_ADD,0,0)!=-EEXIST) return 3;
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    struct stat st;
    if(gstat(path,&st) || (st.st_mode&S_IFMT)!=S_IFBLK) return 4;
    if(st.st_rdev!=(unsigned long)((7<<8)|(id<<3))) return 5;
    long fd=vopen(path,O_RDWR|O_CLOEXEC);
    if(fd<0) return 6;
    if(gc(fstat,fd,&st,0,0) || (st.st_mode&S_IFMT)!=S_IFBLK) return 7;
    struct loop_config c;
    memset(&c,0,sizeof(c));
    c.fd=(unsigned)-1;
    /* What apexd's probe stands on. */
    if(gc(ioctl,fd,LOOP_CONFIGURE,&c,0)!=-EBADF) return 8;
    c.fd=9999;
    if(gc(ioctl,fd,LOOP_CONFIGURE,&c,0)!=-EBADF) return 9;
    if(gc(ioctl,fd,LOOP_CONFIGURE,(void *)16,0)!=-EFAULT) return 10;
    struct loop_info64 li;
    if(loop_status(fd,&li)!=-ENXIO) return 11;
    if(gc(ioctl,fd,LOOP_CLR_FD,0,0)!=-ENXIO) return 12;
    /* A socket has no loop device in it. */
    int p[2];
    if(gc(pipe2,p,O_CLOEXEC,0,0)) return 13;
    c.fd=(unsigned)p[0];
    if(gc(ioctl,fd,LOOP_CONFIGURE,&c,0)!=-EINVAL) return 14;
    return loop_free()==id?0:15;
}

CASE(m2_04_loop_readback) {
    int r=setup(); if(r) return r;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(id<0) return 1;
    struct loop_info64 li;
    if(loop_status(dev,&li)) return 2;
    if(li.lo_offset!=PAYLOAD_OFF || li.lo_sizelimit!=(unsigned long)RUNTIME_SIZE) return 3;
    if((long)li.lo_number!=id) return 4;
    if(!(li.lo_flags&LO_FLAGS_AUTOCLEAR) || !(li.lo_flags&LO_FLAGS_READ_ONLY)) return 5;
    long blob=blob_open(RUNTIME_H,O_RDONLY|O_CLOEXEC);
    struct stat st;
    if(blob<0 || gc(fstat,blob,&st,0,0)) return 6;
    if(li.lo_inode!=st.st_ino) return 7;
    /* Bound means busy, and the fd check still comes first. */
    struct loop_config c;
    memset(&c,0,sizeof(c));
    c.fd=(unsigned)blob;
    if(gc(ioctl,dev,LOOP_CONFIGURE,&c,0)!=-EBUSY) return 8;
    c.fd=(unsigned)-1;
    if(gc(ioctl,dev,LOOP_CONFIGURE,&c,0)!=-EBADF) return 9;
    /* What it is bound to is no longer free. */
    if(loop_free()==id) return 10;
    unsigned long size=0;
    if(gc(ioctl,dev,BLKGETSIZE64_,&size,0) || size!=(unsigned long)RUNTIME_SIZE) return 11;
    int ssz=0, ro=-1;
    if(gc(ioctl,dev,BLKSSZGET_,&ssz,0) || ssz!=4096) return 12;
    if(gc(ioctl,dev,BLKROGET_,&ro,0) || ro!=1) return 13;
    if(gc(ioctl,dev,BLKFLSBUF_,0,0)) return 14;
    /* The kernel keeps only the name. Android 14's 6.1 has no lo_crypt_name left. */
    if(li.lo_crypt_name[0]) return 15;
    return 0;
}

CASE(m2_04_block_read) {
    int r=setup(); if(r) return r;
    long dev=-1;
    if(loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev)<0) return 1;
    unsigned short magic=0;
    /* offset 4096 of the file is offset 0 of the device. */
    if(gc(pread64,dev,&magic,2,EXT4_MAGIC_AT)!=2 || magic!=EXT4_MAGIC) return 2;
    char a[512], b[512];
    long blob=blob_open(RUNTIME_H,O_RDONLY|O_CLOEXEC);
    if(blob<0) return 3;
    if(gc(pread64,dev,a,sizeof(a),8192)!=sizeof(a)) return 4;
    if(gc(pread64,blob,b,sizeof(b),8192+PAYLOAD_OFF)!=sizeof(b)) return 5;
    for(unsigned i=0;i<sizeof(a);i++) if(a[i]!=b[i]) return 6;
    /* The device ends at the limit, whatever the file holds after it. */
    if(gc(lseek,dev,0,SEEK_END_,0)!=RUNTIME_SIZE) return 7;
    if(gc(read,dev,a,sizeof(a),0)!=0) return 8;
    if(gc(pread64,dev,a,sizeof(a),RUNTIME_SIZE-100)!=100) return 9;
    if(gc(write,dev,a,1,0)!=-EPERM) return 10;
    return 0;
}

CASE(m2_04_sysfs) {
    int r=setup(); if(r) return r;
    long free_id=loop_free();
    char base[64], path[96], text[256];
    dev_path(base,"/sys/block/loop",free_id);
    concat(path,base,"/loop");
    if(gaccess(path,F_OK_)!=-ENOENT) return 1;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,0,&dev);
    if(id!=free_id) return 2;
    if(gaccess(path,F_OK_)) return 3;
    struct stat st;
    if(gstat(path,&st) || (st.st_mode&S_IFMT)!=S_IFDIR) return 4;
    concat(path,base,"/loop/backing_file");
    if(slurp(path,text,sizeof(text))<=0 || !has(text,RUNTIME_H)) return 5;
    concat(path,base,"/loop/offset");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"4096\n")) return 6;
    concat(path,base,"/loop/sizelimit");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"7159808\n")) return 7;
    concat(path,base,"/loop/autoclear");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"0\n")) return 8;
    concat(path,base,"/size");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"13984\n")) return 9;
    concat(path,base,"/ro");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"1\n")) return 10;
    /* ConfigureReadAhead's write, NUL included, and what it leaves. */
    concat(path,base,"/queue/read_ahead_kb");
    long fd=vopen(path,O_RDWR|O_CLOEXEC);
    if(fd<0) return 11;
    if(gc(write,fd,"64",3,0)!=3) return 12;
    vclose(fd);
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"64\n")) return 13;
    concat(path,base,"/queue/scheduler");
    if(slurp(path,text,sizeof(text))<=0 || !equal(text,"none\n")) return 14;
    if(gc(ioctl,dev,LOOP_CLR_FD,0,0)) return 15;
    concat(path,base,"/loop");
    return gaccess(path,F_OK_)==-ENOENT?0:16;
}

CASE(m2_04_autoclear) {
    int r=setup(); if(r) return r;
    for(unsigned round=0;round<200;round++) {
        long dev=-1;
        long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
        if(id<0) return 1;
        long copy=gc(dup,dev,0,0,0);
        if(copy<0) return 2;
        struct loop_info64 li;
        if(vclose(dev) || loop_status(copy,&li)) return 3;
        if(loop_free()==id) return 4;
        /* Another open file holds it too. */
        char path[40];
        dev_path(path,"/dev/block/loop",id);
        long other=vopen(path,O_RDONLY|O_CLOEXEC);
        if(other<0) return 5;
        vclose(copy);
        if(loop_free()==id) return 6;
        /* The very next thing after the last close must see it gone. */
        vclose(other);
        if(loop_free()!=id) return 7;
        other=vopen(path,O_RDONLY|O_CLOEXEC);
        if(other<0 || loop_status(other,&li)!=-ENXIO) return 8;
        vclose(other);
    }
    return 0;
}

CASE(m2_04_autoclear_fork) {
    int r=setup(); if(r) return r;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(id<0) return 1;
    int p[2];
    if(gc(pipe2,p,O_CLOEXEC,0,0)) return 2;
    long pid=gfork();
    if(pid<0) return 3;
    if(!pid) {
        char c;
        vclose(p[1]);
        gc(read,p[0],&c,1,0);
        struct loop_info64 li;
        if(loop_status(dev,&li)) die(1);
        die(0);
    }
    vclose(p[0]);
    vclose(dev);
    if(loop_free()==id) return 4;
    if(gc(write,p[1],"x",1,0)!=1) return 5;
    if(!child_ok(pid)) return 6;
    /* The child's exit was the last close. */
    return loop_free()==id?0:7;
}

CASE(m2_04_clr_fd) {
    int r=setup(); if(r) return r;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,0,&dev);
    if(id<0) return 1;
    if(loop_free()==id) return 2;
    /* Alone on it: cleared on the spot. */
    if(gc(ioctl,dev,LOOP_CLR_FD,0,0)) return 3;
    struct loop_info64 li;
    if(loop_status(dev,&li)!=-ENXIO) return 4;
    if(loop_free()!=id) return 5;
    vclose(dev);
    /* With another opener it stays until that one goes. */
    id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,0,&dev);
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    long other=vopen(path,O_RDONLY|O_CLOEXEC);
    if(other<0) return 6;
    if(gc(ioctl,dev,LOOP_CLR_FD,0,0)) return 7;
    if(loop_status(dev,&li) || !(li.lo_flags&LO_FLAGS_AUTOCLEAR)) return 8;
    vclose(other);
    if(loop_status(dev,&li)) return 9;
    vclose(dev);
    return loop_free()==id?0:10;
}

CASE(m2_04_status_set) {
    int r=setup(); if(r) return r;
    long ctl=loop_control();
    long id=gc(ioctl,ctl,LOOP_CTL_GET_FREE,0,0);
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    long dev=vopen(path,O_RDWR|O_CLOEXEC);
    long blob=blob_open(RUNTIME_H,O_RDONLY|O_CLOEXEC);
    if(dev<0 || blob<0) return 1;
    /* The old way apexd falls back to. */
    if(gc(ioctl,dev,LOOP_SET_FD,blob,0)) return 2;
    struct loop_info64 li;
    memset(&li,0,sizeof(li));
    li.lo_offset=PAYLOAD_OFF;
    li.lo_sizelimit=RUNTIME_SIZE;
    li.lo_flags=LO_FLAGS_AUTOCLEAR;
    put((char *)li.lo_file_name,"some/name");
    if(gc(ioctl,dev,LOOP_SET_STATUS64,&li,0)) return 3;
    if(gc(ioctl,dev,LOOP_SET_BLOCK_SIZE,4096,0)) return 4;
    if(gc(ioctl,dev,LOOP_SET_BLOCK_SIZE,1000,0)!=-EINVAL) return 5;
    struct loop_info64 back;
    if(loop_status(dev,&back)) return 6;
    if(back.lo_offset!=PAYLOAD_OFF || back.lo_sizelimit!=(unsigned long)RUNTIME_SIZE) return 7;
    if(!(back.lo_flags&LO_FLAGS_AUTOCLEAR) || !equal((char *)back.lo_file_name,"some/name")) return 8;
    unsigned short magic=0;
    if(gc(pread64,dev,&magic,2,EXT4_MAGIC_AT)!=2 || magic!=EXT4_MAGIC) return 9;
    return 0;
}

CASE(m2_04_loop_ctl) {
    int r=setup(); if(r) return r;
    long ctl=loop_control();
    if(ctl<0) return 1;
    char path[40];
    dev_path(path,"/dev/block/loop",200);
    if(gaccess(path,F_OK_)!=-ENOENT) return 2;
    if(gc(ioctl,ctl,LOOP_CTL_ADD,200,0)!=200) return 3;
    if(gc(ioctl,ctl,LOOP_CTL_ADD,200,0)!=-EEXIST) return 4;
    if(gaccess(path,F_OK_)) return 5;
    long fd=vopen(path,O_RDWR|O_CLOEXEC);
    if(fd<0) return 6;
    if(gc(ioctl,ctl,LOOP_CTL_REMOVE,200,0)!=-EBUSY) return 7;
    vclose(fd);
    if(gc(ioctl,ctl,LOOP_CTL_REMOVE,200,0)!=200) return 8;
    if(gaccess(path,F_OK_)!=-ENOENT) return 9;
    if(gc(ioctl,ctl,LOOP_CTL_REMOVE,200,0)!=-ENODEV) return 10;
    if(gc(ioctl,ctl,0x4c8f,0,0)!=-ENOTTY) return 11;
    /* Every device bound: get_free makes a new one, with its node. */
    long fds[64];
    unsigned n=0;
    long last=-1;
    while(n<40) {
        long dev=-1;
        last=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
        if(last<0) return 12;
        fds[n++]=dev;
    }
    if(last<20) return 13;
    return 0;
}

CASE(m2_04_dm_version) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    if(ctl<0) return 1;
    struct stat st;
    if(gc(fstat,ctl,&st,0,0) || st.st_rdev!=((10<<8)|236)) return 2;
    struct dm_ioctl io;
    io_init(&io,sizeof(io),0);
    if(gc(ioctl,ctl,DM_VERSION,&io,0)) return 3;
    if(io.version[0]!=4 || io.version[1]!=47) return 4;
    io_init(&io,sizeof(io),0);
    io.version[0]=3;
    if(gc(ioctl,ctl,DM_VERSION,&io,0)!=-EINVAL) return 5;
    /* A refused version is still answered with ours. */
    if(io.version[0]!=4) return 6;
    if(gc(ioctl,ctl,DM_VERSION,(void *)16,0)!=-EFAULT) return 7;
    if(gc(ioctl,ctl,0x1234,&io,0)!=-ENOTTY) return 8;
    struct dm_buf b;
    io_init(&b.io,sizeof(b),0);
    b.io.data_start=sizeof(b.io);
    if(gc(ioctl,ctl,DM_LIST_VERSIONS,&b.io,0)) return 9;
    struct dm_target_versions *v=(void *)((char *)&b+sizeof(b.io));
    int linear=0, verity=0;
    for(;;) {
        linear|=equal(v->name,"linear");
        verity|=equal(v->name,"verity");
        if(!v->next) break;
        v=(void *)((char *)v+v->next);
    }
    return linear && verity?0:10;
}

CASE(m2_04_dm_lifecycle) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    long dev=-1;
    long id=loop_bind(ADBD_H,PAYLOAD_OFF,ADBD_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(ctl<0 || id<0) return 1;
    const char *uuid="00000000-0000-0000-0000-000000000001";
    long sectors=ADBD_SIZE/512;
    long minor=dm_build(ctl,"appos.test",uuid,id,sectors,DM_READONLY_FLAG);
    if(minor<0) return 2;
    char path[64], other[96];
    dev_path(path,"/dev/block/dm-",minor);
    struct stat st;
    if(gstat(path,&st) || (st.st_mode&S_IFMT)!=S_IFBLK) return 3;
    if(st.st_rdev!=(unsigned long)((254<<8)|minor)) return 4;
    if(gaccess("/dev/block/mapper/appos.test",F_OK_)) return 5;
    concat(other,"/dev/block/mapper/by-uuid/",uuid);
    if(gaccess(other,F_OK_)) return 6;
    if(gaccess("/dev/mapper/appos.test",F_OK_)!=-ENOENT) return 7;

    struct dm_ioctl io;
    io_init(&io,sizeof(io),"appos.test");
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0)) return 8;
    if(!(io.flags&DM_ACTIVE_PRESENT_FLAG) || (io.flags&DM_SUSPEND_FLAG)) return 9;
    if(!(io.flags&DM_READONLY_FLAG) || io.target_count!=1 || io.open_count) return 10;
    if(!equal(io.uuid,uuid)) return 11;
    if(io.dev!=(unsigned long)((254<<8)|minor)) return 12;
    /* Same device by its dev number. */
    io_init(&io,sizeof(io),0);
    io.dev=(unsigned long)((254<<8)|minor);
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0) || !equal(io.name,"appos.test")) return 13;

    /* The table as the kernel writes it: devices by number, hashes in lower case. */
    struct dm_buf b;
    io_init(&b.io,sizeof(b),"appos.test");
    b.io.flags=DM_STATUS_TABLE_FLAG;
    if(gc(ioctl,ctl,DM_TABLE_STATUS,&b.io,0)) return 14;
    if(b.io.target_count!=1 || (b.io.flags&DM_BUFFER_FULL_FLAG)) return 15;
    struct dm_target_spec *spec=(void *)((char *)&b+b.io.data_start);
    if(!equal(spec->target_type,"verity") || spec->length!=(unsigned long)sectors) return 16;
    char want[256], *o=want;
    o=put(o,"1 7:"); o=put_num(o,(unsigned long)id<<3); o=put(o," 7:"); o=put_num(o,(unsigned long)id<<3);
    o=put(o," 4096 4096 "); o=put_num(o,(unsigned long)sectors/8);
    o=put(o," "); o=put_num(o,(unsigned long)sectors/8);
    put(o," sha256 " DIGEST " " SALT " 2 restart_on_corruption ignore_zero_blocks");
    if(!equal((char *)(spec+1),want)) return 17;
    io_init(&b.io,sizeof(b),"appos.test");
    if(gc(ioctl,ctl,DM_TABLE_STATUS,&b.io,0)) return 18;
    spec=(void *)((char *)&b+b.io.data_start);
    if(!equal((char *)(spec+1),"V")) return 19;
    /* A buffer too small says so. */
    io_init(&b.io,sizeof(b.io)+60,"appos.test");
    b.io.flags=DM_STATUS_TABLE_FLAG;
    if(gc(ioctl,ctl,DM_TABLE_STATUS,&b.io,0) || !(b.io.flags&DM_BUFFER_FULL_FLAG)) return 20;

    io_init(&b.io,sizeof(b),0);
    if(gc(ioctl,ctl,DM_LIST_DEVICES,&b.io,0)) return 21;
    struct dm_name_list *nl=(void *)((char *)&b+b.io.data_start);
    if(!equal(nl->name,"appos.test") || nl->next) return 22;

    /* The loop device is held by the table, not by the open that bound it. */
    vclose(dev);
    if(loop_free()==id) return 23;
    if(dm_remove(ctl,"appos.test")) return 24;
    if(gstat(path,&st)!=-ENOENT) return 25;
    if(gaccess("/dev/block/mapper/appos.test",F_OK_)!=-ENOENT || gaccess(other,F_OK_)!=-ENOENT) return 26;
    io_init(&io,sizeof(io),"appos.test");
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0)!=-ENXIO) return 27;
    if(dm_remove(ctl,"appos.test")!=-ENXIO) return 28;
    /* And with the table gone, AUTOCLEAR runs. */
    return loop_free()==id?0:29;
}

CASE(m2_04_dm_open_count) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    long dev=-1;
    long id=loop_bind(ADBD_H,PAYLOAD_OFF,ADBD_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    long minor=dm_build(ctl,"appos.test","",id,ADBD_SIZE/512,DM_READONLY_FLAG);
    if(ctl<0 || id<0 || minor<0) return 1;
    char path[64];
    dev_path(path,"/dev/block/dm-",minor);
    for(unsigned round=0;round<200;round++) {
        long fd=vopen(path,O_RDONLY|O_CLOEXEC);
        if(fd<0) return 2;
        struct dm_ioctl io;
        io_init(&io,sizeof(io),"appos.test");
        if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0) || io.open_count!=1) return 3;
        if(dm_remove(ctl,"appos.test")!=-EBUSY) return 4;
        vclose(fd);
        io_init(&io,sizeof(io),"appos.test");
        if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0) || io.open_count) return 5;
    }
    /* Deferred: accepted now, done by the last close. */
    long fd=vopen(path,O_RDONLY|O_CLOEXEC);
    struct dm_ioctl io;
    io_init(&io,sizeof(io),"appos.test");
    io.flags=1<<17;
    if(gc(ioctl,ctl,DM_DEV_REMOVE,&io,0)) return 6;
    if(gaccess(path,F_OK_)) return 7;
    vclose(fd);
    io_init(&io,sizeof(io),"appos.test");
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0)!=-ENXIO) return 8;
    return gaccess(path,F_OK_)==-ENOENT?0:9;
}

CASE(m2_04_dm_read) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    long dev=-1;
    long id=loop_bind(ADBD_H,PAYLOAD_OFF,ADBD_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    long minor=dm_build(ctl,"appos.test","",id,ADBD_SIZE/512,DM_READONLY_FLAG);
    if(ctl<0 || id<0 || minor<0) return 1;
    char path[64];
    dev_path(path,"/dev/block/dm-",minor);
    long fd=vopen(path,O_RDONLY|O_CLOEXEC);
    if(fd<0) return 2;
    unsigned short magic=0;
    if(gc(pread64,fd,&magic,2,EXT4_MAGIC_AT)!=2 || magic!=EXT4_MAGIC) return 3;
    unsigned long size=0;
    if(gc(ioctl,fd,BLKGETSIZE64_,&size,0) || size!=(unsigned long)ADBD_SIZE) return 4;
    int ro=-1;
    if(gc(ioctl,fd,BLKROGET_,&ro,0) || ro!=1) return 5;
    char c;
    if(gc(pread64,fd,&c,1,ADBD_SIZE)!=0) return 6;
    /* /sys tells who sits below, as apexd's database reads it after a restart. */
    char base[64], p[96], text[128];
    dev_path(base,"/sys/block/dm-",minor);
    concat(p,base,"/dm/name");
    if(slurp(p,text,sizeof(text))<=0 || !equal(text,"appos.test\n")) return 7;
    concat(p,base,"/dm/suspended");
    if(slurp(p,text,sizeof(text))<=0 || !equal(text,"0\n")) return 8;
    concat(p,base,"/queue/read_ahead_kb");
    long w=vopen(p,O_RDWR|O_CLOEXEC);
    if(w<0 || gc(write,w,"128",4,0)!=4) return 9;
    vclose(w);
    concat(p,base,"/slaves");
    long d=vopen(p,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(d<0) return 10;
    char dents[256];
    long n=gc(getdents64,d,dents,sizeof(dents),0);
    if(n<=0) return 11;
    char want[32];
    dev_path(want,"loop",id);
    int found=0;
    for(long at=0;at<n;at+=*(unsigned short *)(dents+at+16)) found|=equal(dents+at+19,want);
    return found?0:12;
}

CASE(m2_04_dm_errors) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    long dev=-1;
    long id=loop_bind(ADBD_H,PAYLOAD_OFF,ADBD_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(ctl<0 || id<0) return 1;
    /* verity must be loaded read-only. */
    if(dm_build(ctl,"a","",id,ADBD_SIZE/512,0)!=-EINVAL) return 2;
    if(dm_remove(ctl,"a")) return 3;
    struct dm_ioctl io;
    io_init(&io,sizeof(io),"x/y");
    if(gc(ioctl,ctl,DM_DEV_CREATE,&io,0)!=-EINVAL) return 4;
    io_init(&io,sizeof(io),"dup");
    if(gc(ioctl,ctl,DM_DEV_CREATE,&io,0)) return 5;
    if(!(io.dev>>8)) return 6;
    io_init(&io,sizeof(io),"dup");
    if(gc(ioctl,ctl,DM_DEV_CREATE,&io,0)!=-EBUSY) return 7;
    /* No table yet: not active, and no node a mount could take. */
    io_init(&io,sizeof(io),"dup");
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0) || (io.flags&DM_ACTIVE_PRESENT_FLAG)) return 8;
    if(dm_remove(ctl,"dup")) return 9;
    /* Below the capability the control device turns away. */
    long pid=gfork();
    if(pid<0) return 10;
    if(!pid) {
        if(gc(setresuid,1000,1000,1000,0)) die(1);
        io_init(&io,sizeof(io),0);
        if(gc(ioctl,ctl,DM_VERSION,&io,0)!=-EACCES) die(2);
        if(gmount("/dev/block/loop0",MNT_A,"ext4",APEX_FLAGS)!=-EPERM) die(3);
        if(gumount(MNT_A,0)!=-EPERM) die(4);
        die(0);
    }
    return child_ok(pid)?0:11;
}

CASE(m2_04_mount_loop) {
    int r=setup(); if(r) return r;
    char path[40];
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    dev_path(path,"/dev/block/loop",id);
    char line[128], *o=put(line,path);
    put(o," " MNT_A " ext4 ro,dirsync,seclabel,nodev,noatime 0 0\n");
    if(proc_has("/proc/mounts",line)!=1) return 2;
    if(proc_has("/proc/self/mounts",line)!=1) return 3;
    o=put(line," / " MNT_A " ro,nodev,noatime - ext4 ");
    put(put(o,path)," ro,dirsync,seclabel\n");
    if(proc_has("/proc/self/mountinfo",line)!=1) return 4;
    /* Held by the mount now, not by the fd that was closed. */
    if(loop_free()==id) return 5;

    if(same_blob(MNT_A "/apex_manifest.pb",RUNTIME_MANIFEST_H)) return 6;
    struct stat st;
    if(gstat(MNT_A,&st) || (st.st_mode&S_IFMT)!=S_IFDIR || st.st_uid!=1000) return 7;
    if(st.st_dev!=(unsigned long)((7<<8)|(id<<3))) return 8;
    if(gstat(MNT_A "/bin/linker64",&st)) return 9;
    if((st.st_mode&07777)!=0755 || st.st_uid!=0 || st.st_gid!=2000) return 10;
    if((st.st_mode&S_IFMT)!=S_IFREG) return 11;
    if(gaccess(MNT_A "/bin/linker64",R_OK_)) return 12;
    if(gaccess(MNT_A "/nope",F_OK_)!=-ENOENT) return 13;
    if(gstat(MNT_A "/apex_manifest.pb/x",&st)!=-ENOTDIR) return 14;
    struct statx x;
    if(gc6(statx,AT_FDCWD_,MNT_A "/bin/linker64",0,STATX_BASIC_STATS,&x,0)) return 15;
    if(x.stx_uid!=0 || x.stx_gid!=2000 || (x.stx_mode&S_IFMT)!=S_IFREG) return 16;

    if(gumount(MNT_A,UMOUNT_NOFOLLOW_)) return 17;
    if(proc_has("/proc/mounts",MNT_A)!=0) return 18;
    if(proc_has("/proc/self/mountinfo",MNT_A)!=0) return 19;
    if(gstat(MNT_A "/apex_manifest.pb",&st)!=-ENOENT) return 20;
    /* AUTOCLEAR: the mount was the last holder. */
    if(loop_free()!=id) return 21;
    return gumount(MNT_A,0)==-EINVAL?0:22;
}

CASE(m2_04_mount_dm) {
    int r=setup(); if(r) return r;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    long dev=-1;
    long id=loop_bind(ADBD_H,PAYLOAD_OFF,ADBD_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    long minor=dm_build(ctl,"appos.test","",id,ADBD_SIZE/512,DM_READONLY_FLAG);
    if(ctl<0 || id<0 || minor<0) return 1;
    vclose(dev);
    char path[64];
    dev_path(path,"/dev/block/dm-",minor);
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS)) return 2;
    if(same_blob(MNT_A "/apex_manifest.pb",ADBD_MANIFEST_H)) return 3;
    char line[128], *o=put(line,path);
    put(o," " MNT_A " ext4 ro,dirsync,seclabel,nodev,noatime 0 0\n");
    if(proc_has("/proc/mounts",line)!=1) return 4;
    /* A mounted device is open. */
    struct dm_ioctl io;
    io_init(&io,sizeof(io),"appos.test");
    if(gc(ioctl,ctl,DM_DEV_STATUS,&io,0) || io.open_count!=1) return 5;
    if(dm_remove(ctl,"appos.test")!=-EBUSY) return 6;
    if(loop_free()==id) return 7;
    if(gumount(MNT_A,0)) return 8;
    if(dm_remove(ctl,"appos.test")) return 9;
    return loop_free()==id?0:10;
}

CASE(m2_04_mount_bind) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    if(gmount(MNT_A,MNT_B,0,MS_BIND_)) return 2;
    if(same_blob(MNT_B "/apex_manifest.pb",RUNTIME_MANIFEST_H)) return 3;
    char path[40], line[128];
    dev_path(path,"/dev/block/loop",id);
    put(put(line,path)," " MNT_B " ext4 ro,dirsync,seclabel,nodev,noatime 0 0\n");
    if(proc_has("/proc/mounts",line)!=1) return 4;
    if(proc_has("/proc/self/mountinfo"," / " MNT_B " ro,nodev,noatime - ext4 ")!=1) return 5;
    /* Either name may go first, and the device stays while one is left. */
    if(gumount(MNT_A,0)) return 6;
    if(gaccess(MNT_A "/apex_manifest.pb",F_OK_)!=-ENOENT) return 7;
    if(same_blob(MNT_B "/apex_manifest.pb",RUNTIME_MANIFEST_H)) return 8;
    if(loop_free()==id) return 9;
    /* A part of it. */
    if(gmount(MNT_B "/bin",MNT_A,0,MS_BIND_)) return 10;
    if(gaccess(MNT_A "/linker64",R_OK_)) return 11;
    if(proc_has("/proc/self/mountinfo"," /bin " MNT_A " ")!=1) return 12;
    if(gumount(MNT_B,0) || gumount(MNT_A,0)) return 13;
    return loop_free()==id?0:14;
}

CASE(m2_04_mount_nested) {
    int r=setup(); if(r) return r;
    long a=-1, b=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&a)) return 1;
    /* Stacked: the latest shows, and umount uncovers the one below. */
    if(mount_loop(ADBD_H,ADBD_SIZE,MNT_A,&b)) return 2;
    if(same_blob(MNT_A "/apex_manifest.pb",ADBD_MANIFEST_H)) return 3;
    if(gumount(MNT_A,0)) return 4;
    if(same_blob(MNT_A "/apex_manifest.pb",RUNTIME_MANIFEST_H)) return 5;
    /* A mount under a mount, which keeps the outer one in place. */
    if(mount_loop(ADBD_H,ADBD_SIZE,MNT_A "/bin",&b)) return 6;
    if(gaccess(MNT_A "/bin/bin/adbd",R_OK_)) return 7;
    if(gumount(MNT_A,0)!=-EBUSY) return 8;
    if(gumount(MNT_A "/bin",0)) return 9;
    if(gaccess(MNT_A "/bin/bin/adbd",R_OK_)!=-ENOENT) return 10;
    if(gumount(MNT_A,0)) return 11;
    return proc_has("/proc/mounts",MNT_A)==0?0:12;
}

CASE(m2_04_mount_errors) {
    int r=setup(); if(r) return r;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(id<0) return 1;
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS&~MS_RDONLY_)!=-EACCES) return 2;
    if(gmount(path,MNT_A,"nosuchfs",APEX_FLAGS)!=-ENODEV) return 3;
    if(gmount(path,MNT_A,0,APEX_FLAGS)!=-EINVAL) return 4;
    if(gmount("/dev/block/loop9999",MNT_A,"ext4",APEX_FLAGS)!=-ENOENT) return 5;
    if(gmount("/dev/loop-control",MNT_A,"ext4",APEX_FLAGS)!=-ENOTBLK) return 6;
    if(gmount(path,(void *)16,"ext4",APEX_FLAGS)!=-EFAULT) return 7;
    if(gmount((void *)16,MNT_A,"ext4",APEX_FLAGS)!=-EFAULT) return 8;
    if(gmount(path,"","ext4",APEX_FLAGS)!=-ENOENT) return 9;
    if(gumount((void *)16,0)!=-EFAULT) return 10;
    if(gumount("/",0)!=-EINVAL) return 11;
    if(gumount(MNT_A,0x100)!=-EINVAL) return 12;
    if(gmount(MNT_A,MNT_B,0,MS_BIND_)!=-EPERM) return 13;
    /* Nothing above took: no row, no holder. */
    if(proc_has("/proc/mounts",MNT_A)!=0) return 14;
    vclose(dev);
    if(loop_free()!=id) return 15;

    /* No superblock where one has to be. */
    id=loop_bind(RUNTIME_H,0,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    dev_path(path,"/dev/block/loop",id);
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS)!=-EINVAL) return 16;
    vclose(dev);
    /* A loop device with nothing on it. */
    id=loop_free();
    dev_path(path,"/dev/block/loop",id);
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS)!=-EINVAL) return 17;
    /* A file that is no APEX. */
    long ctl=loop_control();
    (void)ctl;
    long fd=vopen(path,O_RDWR|O_CLOEXEC);
    long host=vopen("/proc/self/exe",O_RDONLY|O_CLOEXEC);
    if(fd<0 || host<0) return 18;
    struct loop_config c;
    memset(&c,0,sizeof(c));
    c.fd=(unsigned)host;
    c.info.lo_offset=PAYLOAD_OFF;
    if(gc(ioctl,fd,LOOP_CONFIGURE,&c,0)) return 19;
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS)!=-EINVAL) return 20;
    /* Plain files and other filesystems are not this card's, and must stay refused. */
    if(gmount("tmpfs",MNT_A,"tmpfs",0)!=-ENODEV) return 21;
    return 0;
}

CASE(m2_04_noexec_flag) {
    int r=setup(); if(r) return r;
    long dev=-1;
    long id=loop_bind(RUNTIME_H,PAYLOAD_OFF,RUNTIME_SIZE,LO_FLAGS_AUTOCLEAR,&dev);
    if(id<0) return 1;
    char path[40];
    dev_path(path,"/dev/block/loop",id);
    if(gmount(path,MNT_A,"ext4",APEX_FLAGS|MS_NOEXEC_)) return 2;
    if(proc_has("/proc/mounts"," ext4 ro,dirsync,seclabel,nodev,noexec,noatime 0 0\n")!=1) return 3;
    return proc_has("/proc/self/mountinfo"," ro,nodev,noexec,noatime - ext4 ")==1?0:4;
}

CASE(m2_04_read_only) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    if(vopen(MNT_A "/apex_manifest.pb",O_WRONLY|O_CLOEXEC)!=-EROFS) return 2;
    if(vopen(MNT_A "/apex_manifest.pb",O_RDWR|O_CLOEXEC)!=-EROFS) return 3;
    if(vopen(MNT_A "/new",O_WRONLY|O_CREAT|O_CLOEXEC)!=-EROFS) return 4;
    if(vopen(MNT_A "/apex_manifest.pb",O_RDONLY|O_CREAT|O_EXCL|O_CLOEXEC)!=-EEXIST) return 5;
    if(vopen(MNT_A "/bin",O_WRONLY|O_CLOEXEC)!=-EISDIR) return 6;
    if(vopen(MNT_A "/apex_manifest.pb",O_RDONLY|O_DIRECTORY|O_CLOEXEC)!=-ENOTDIR) return 7;
    if(gaccess(MNT_A "/apex_manifest.pb",W_OK_)!=-EROFS) return 8;
    if(gaccess(MNT_A "/apex_manifest.pb",16)!=-EINVAL) return 9;
    /* A file a guest may not read stays that way below root. */
    long pid=gfork();
    if(pid<0) return 10;
    if(!pid) {
        if(gc(setresuid,1000,1000,1000,0)) die(1);
        long fd=vopen(MNT_A "/apex_manifest.pb",O_RDONLY|O_CLOEXEC);
        if(fd<0) die(2);
        die(0);
    }
    return child_ok(pid)?0:11;
}

CASE(m2_04_file_io) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    long fd=vopen(MNT_A "/bin/linker64",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 2;
    /* A real file: mapped like one, as a linker needs. */
    unsigned char *map=(void *)gc6(mmap,0,PAGE,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0);
    if(bad((long)map)) return 3;
    if(map[0]!=0x7f || map[1]!='E' || map[2]!='L' || map[3]!='F') return 4;
    char head[4];
    if(gc(read,fd,head,4,0)!=4 || head[1]!='E') return 5;
    /* The mount goes; a file already open stays, as on a kernel with lazy umount. */
    long dup=gc(dup,fd,0,0,0);
    if(dup<0 || gc(close,fd,0,0,0)) return 6;
    if(gc(pread64,dup,head,4,0)!=4 || head[0]!=0x7f) return 7;
    return 0;
}

static int dir_lists(long fd, const char *a, unsigned type_a, const char *b) {
    static char dents[1<<14];
    int saw_a=0, saw_b=0, dots=0;
    for(;;) {
        long n=gc(getdents64,fd,dents,sizeof(dents),0);
        if(n<0) return 1;
        if(!n) break;
        for(long at=0;at<n;) {
            unsigned short len=*(unsigned short *)(dents+at+16);
            const char *name=dents+at+19;
            if(equal(name,a) && (unsigned char)dents[at+18]==type_a) saw_a=1;
            saw_b|=equal(name,b);
            dots+=equal(name,".")+equal(name,"..");
            at+=len;
        }
    }
    return saw_a && saw_b && dots==2?0:2;
}

CASE(m2_04_dirs) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    long fd=vopen(MNT_A,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0) return 2;
    if(dir_lists(fd,"bin",DT_DIR_,"apex_manifest.pb")) return 3;
    /* The end stays the end, and rewinding starts over. */
    char dents[64];
    if(gc(getdents64,fd,dents,sizeof(dents),0)!=0) return 4;
    if(gc(lseek,fd,0,SEEK_SET_,0)!=0) return 5;
    if(dir_lists(fd,"bin",DT_DIR_,"apex_manifest.pb")) return 6;
    if(gc(lseek,fd,0,SEEK_SET_,0)!=0) return 7;
    if(gc(getdents64,fd,dents,4,0)!=-EINVAL) return 8;
    if(gc(getdents64,fd,(void *)16,sizeof(dents),0)!=-EFAULT) return 9;
    char c;
    if(gc(read,fd,&c,1,0)!=-EISDIR) return 10;

    struct stat st;
    if(gc(fstat,fd,&st,0,0) || (st.st_mode&S_IFMT)!=S_IFDIR || st.st_uid!=1000) return 11;
    char link[128];
    char self[40];
    dev_path(self,"/proc/self/fd/",fd);
    long n=gc(readlinkat,AT_FDCWD_,self,link,sizeof(link));
    if(n!=(long)slen(MNT_A) || (link[n]=0,!equal(link,MNT_A))) return 12;
    /* Offset is the open file's, shared across dup and fork. */
    long copy=gc(dup,fd,0,0,0);
    if(copy<0) return 13;
    if(gc(lseek,fd,0,SEEK_SET_,0)!=0) return 14;
    long part=gc(getdents64,fd,dents,sizeof(dents),0);
    if(part<=0) return 15;
    if(gc(lseek,copy,0,1,0)<=0) return 16;
    long pid=gfork();
    if(pid<0) return 17;
    if(!pid) die(gc(lseek,copy,0,SEEK_SET_,0)?1:0);
    if(!child_ok(pid)) return 18;
    if(gc(lseek,fd,0,1,0)!=0) return 19;

    /* Busy while open, unless the guest says otherwise. */
    if(gumount(MNT_A,0)!=-EBUSY) return 20;
    if(gumount(MNT_A,MNT_DETACH_)) return 21;
    if(proc_has("/proc/mounts",MNT_A)!=0) return 22;
    if(gaccess(MNT_A,F_OK_)!=-ENOENT) return 23;
    if(dir_lists(fd,"bin",DT_DIR_,"apex_manifest.pb")) return 24;
    return 0;
}

CASE(m2_04_dir_close) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    /* Each open dir is a node: they have to go, or 5000 of them would fill the table. */
    for(unsigned i=0;i<5000;i++) {
        long fd=vopen(MNT_A "/bin",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(fd<0) return 2;
        vclose(fd);
        /* The very next umount sees it closed. */
        if(i%500==0) {
            if(gumount(MNT_A,0)) return 3;
            if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 4;
        }
    }
    /* A trailing slash asks for a directory. */
    if(vopen(MNT_A "/bin/",O_RDONLY|O_CLOEXEC)<0) return 5;
    if(vopen(MNT_A "/apex_manifest.pb/",O_RDONLY|O_CLOEXEC)!=-ENOTDIR) return 6;
    struct stat st;
    if(gstat(MNT_A "/bin/",&st) || (st.st_mode&S_IFMT)!=S_IFDIR) return 7;
    if(gstat(MNT_A "/apex_manifest.pb/",&st)!=-ENOTDIR) return 8;
    if(gstat(MNT_A "/bin/./../bin//",&st) || (st.st_mode&S_IFMT)!=S_IFDIR) return 9;
    return 0;
}

CASE(m2_04_links) {
    int r=setup(); if(r) return r;
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    char link[128];
    long n=gc(readlinkat,AT_FDCWD_,MNT_A "/bin/linker_asan64",link,sizeof(link));
    if(n!=8 || (link[n]=0,!equal(link,"linker64"))) return 2;
    if(gc(readlinkat,AT_FDCWD_,MNT_A "/bin/linker64",link,sizeof(link))!=-EINVAL) return 3;
    if(gc(readlinkat,AT_FDCWD_,MNT_A "/bin/linker_asan64",link,0)!=-EINVAL) return 4;
    /* A short buffer takes what fits. */
    if(gc(readlinkat,AT_FDCWD_,MNT_A "/bin/linker_asan64",link,3)!=3) return 5;
    struct stat a, b;
    if(gstat(MNT_A "/bin/linker_asan64",&a) || gstat(MNT_A "/bin/linker64",&b)) return 6;
    if(a.st_ino!=b.st_ino || (a.st_mode&S_IFMT)!=S_IFREG) return 7;
    if(glstat(MNT_A "/bin/linker_asan64",&a)) return 8;
    if((a.st_mode&S_IFMT)!=S_IFLNK || a.st_size!=8) return 9;
    if(vopen(MNT_A "/bin/linker_asan64",O_RDONLY|O_NOFOLLOW_|O_CLOEXEC)!=-ELOOP) return 10;
    long fd=vopen(MNT_A "/bin/linker_asan64",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 11;
    vclose(fd);
    /* One that leaves the payload is the host's to answer. */
    n=gc(readlinkat,AT_FDCWD_,MNT_A "/lib64/libbase.so",link,sizeof(link));
    if(n<=0 || (link[n]=0,!equal(link,"/system/lib64/libbase.so"))) return 12;
    long through=gstat(MNT_A "/lib64/libbase.so",&a), direct=gstat("/system/lib64/libbase.so",&b);
    if(through!=direct) return 13;
    if(!through && a.st_ino!=b.st_ino) return 14;
    long one=vopen(MNT_A "/lib64/libbase.so",O_RDONLY|O_CLOEXEC);
    long two=vopen("/system/lib64/libbase.so",O_RDONLY|O_CLOEXEC);
    if((one<0)!=(two<0) || (one<0 && one!=two)) return 15;
    return 0;
}

CASE(m2_04_shared_view) {
    int r=setup(); if(r) return r;
    /* One table for all, until M2-05: a child's mount is everyone's. */
    long pid=gfork();
    if(pid<0) return 1;
    if(!pid) {
        long id=-1;
        die(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)?1:0);
    }
    if(!child_ok(pid)) return 2;
    if(same_blob(MNT_A "/apex_manifest.pb",RUNTIME_MANIFEST_H)) return 3;
    /* Paths around a mount point are none of its business. */
    struct stat st;
    if(gstat(MNT_A "x",&st)!=-ENOENT) return 4;
    if(gstat("/proc/self/stat",&st)) return 5;
    return 0;
}

/* apexd's whole road, for every APEX in the store. */
static long field(const char *row, const char *key, char *out, size_t cap) {
    const char *at=row;
    size_t n=slen(key);
    for(;*at;at++) {
        size_t i=0;
        while(i<n && at[i]==key[i]) i++;
        if(i<n) continue;
        at+=n;
        if(*at=='"') at++;
        size_t o=0;
        while(*at && *at!='"' && *at!=',' && *at!='}' && o+1<cap) out[o++]=*at++;
        out[o]=0;
        return (long)o;
    }
    return -1;
}
static long number_of(const char *s) {
    long v=0;
    for(;*s>='0' && *s<='9';s++) v=v*10+(*s-'0');
    return v;
}

static char table[1<<16];

static void count_line(const char *key, unsigned value) {
    char line[160], *p=line;
    p=put(p,"{\"check\":\"m2_04_all_apex\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");
    p=put(p,key);
    p=put(p,"\":");
    p=put_num(p,value);
    p=put(p,"}}\n");
    writeall(1,line,(size_t)(p-line));
}

CASE(m2_04_all_apex) {
    int r=setup(); if(r) return r;
    char apex[96]; store_path(apex,"apex.jsonl");
    long n=slurp(apex,table,sizeof(table));
    if(n<=0) return 1;
    long ctl=vopen("/dev/device-mapper",O_RDWR|O_CLOEXEC);
    if(ctl<0) return 2;
    unsigned loops=0, dms=0, count=0;
    char *row=table;
    while(*row && *row!='\n') row++;
    while(*row=='\n') row++;
    while(*row) {
        char *end=row;
        while(*end && *end!='\n') end++;
        *end=0;
        char hash[80], size_text[24], kind[8], root[96], id_text[80], name[100];
        if(field(row,"\"active_h\":",hash,sizeof(hash))<=0) return 3;
        if(field(row,"\"payload_size\":",size_text,sizeof(size_text))<=0) return 4;
        if(field(row,"\"activation\":",kind,sizeof(kind))<=0) return 5;
        if(field(row,"\"root\":",root,sizeof(root))<=0) return 6;
        if(field(row,"\"id\":",id_text,sizeof(id_text))<=0) return 7;
        long size=number_of(size_text);
        long dev=-1;
        long id=loop_bind(hash,PAYLOAD_OFF,size,LO_FLAGS_AUTOCLEAR,&dev);
        if(id<0) return 8;
        char source[64];
        if(equal(kind,"dm")) {
            dms++;
            put(put(name,"apex."),id_text);
            long minor=dm_build(ctl,name,"",id,size/512,DM_READONLY_FLAG);
            if(minor<0) return 9;
            dev_path(source,"/dev/block/dm-",minor);
        } else {
            loops++;
            dev_path(source,"/dev/block/loop",id);
        }
        /* apexd closes after the mount: until then AUTOCLEAR has nothing else holding on. */
        if(gmount(source,root,"ext4",APEX_FLAGS)) return 10;
        vclose(dev);
        char path[160];
        concat(path,root,"/apex_manifest.pb");
        struct stat st;
        if(gstat(path,&st) || (st.st_mode&S_IFMT)!=S_IFREG) return 11;
        /* The manifest names what was mounted, in its own encoding. */
        char manifest[512];
        long m=slurp(path,manifest,sizeof(manifest));
        if(m<=0 || m!=st.st_size) return 12;
        char *at=id_text;
        while(*at && *at!='@') at++;
        *at=0;
        int named=0;
        for(long i=0;i+(long)slen(id_text)<=m;i++) {
            size_t k=0;
            while(id_text[k] && manifest[i+(long)k]==id_text[k]) k++;
            named|=!id_text[k];
        }
        if(!named) return 13;
        count++;
        if(end==row) break;
        row=end+1;
    }
    if(!count || !dms || !loops) return 14;
    count_line("loop",loops);
    count_line("dm",dms);
    /* All of it shows, and all of it comes down. */
    if(slurp("/proc/mounts",big,sizeof(big))<=0) return 15;
    unsigned rows=0;
    for(const char *p=big;*p;p++) rows+=has(p,"/apex/") && p[0]==' ' && p[1]=='/' && p[2]=='a' && p[3]=='p';
    return rows==count?0:16;
}

static volatile int stress_failed;
static void stress_body(void *arg) {
    long which=(long)arg;
    char target[48];
    dev_path(target,MNT_A,which);
    char file[80];
    concat(file,target,"/apex_manifest.pb");
    for(unsigned i=0;i<150 && !stress_failed;i++) {
        long id=-1;
        /* Two threads can be told the same free device, and apexd holds a lock for that. */
        long r;
        do r=mount_loop(RUNTIME_H,RUNTIME_SIZE,target,&id); while(r==-EBUSY);
        if(r) { stress_failed=1000+(int)-r; return; }
        struct stat st;
        if(gstat(file,&st) || st.st_size<=0) { stress_failed=2; return; }
        long fd=vopen(file,O_RDONLY|O_CLOEXEC);
        char c;
        if(fd<0 || gc(read,fd,&c,1,0)!=1) { stress_failed=3; return; }
        vclose(fd);
        long d=vopen(target,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(d<0) { stress_failed=4; return; }
        vclose(d);
        /* A fork that landed while the directory was open holds it until that child goes. */
        do r=gumount(target,0); while(r==-EBUSY);
        if(r) { stress_failed=2000+(int)-r; return; }
        if(gstat(file,&st)!=-ENOENT) { stress_failed=5; return; }
    }
}

CASE(m2_04_stress) {
    int r=setup(); if(r) return r;
    /* M7-12: store_dir() fills its static path on first use and is not thread-safe; warm it
     * here so the four threads below only read it (a racing thread saw done=1 with dir still
     * empty, and blob_open got -ENOENT). */
    (void)store_dir();
    struct thread t[4];
    for(long i=0;i<4;i++) if(thread_start(&t[i],stress_body,(void *)i)<=0) return 90;
    /* Forks land in the middle of it, and every open file is someone's. */
    unsigned forks=0;
    while(__atomic_load_n(&t[0].ctid,__ATOMIC_ACQUIRE) && forks<100) {
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) die(0);
        if(!child_ok(pid)) return 3;
        forks++;
    }
    for(unsigned i=0;i<4;i++) if(thread_join(&t[i])) return 4;
    if(stress_failed) return 10+(stress_failed>=1000?stress_failed%1000+20:stress_failed);
    /* Nothing stayed bound. */
    return proc_has("/proc/mounts",MNT_A)==0?0:5;
}

static void metric(const char *key, uint64_t ns) {
    char line[160], *p=line;
    p=put(p,"{\"check\":\"m2_04_perf\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");
    p=put(p,key);
    p=put(p,"_ns\":");
    p=put_num(p,ns);
    p=put(p,"}}\n");
    writeall(1,line,(size_t)(p-line));
}

#define PERF_ROUNDS 5000U
#define PERF(key,expr) do { \
    uint64_t t0=now(); \
    for(unsigned i=0;i<PERF_ROUNDS;i++) { expr; } \
    metric(key,(now()-t0)/PERF_ROUNDS); } while(0)

/* Means, clock included. Not a verdict: research/m2/SUMMARY.md reads these. */
CASE(m2_04_perf) {
    int r=setup(); if(r) return r;
    struct stat st;
    PERF("stat_no_mounts",gstat("/proc/self/stat",&st));
    long id=-1;
    if(mount_loop(RUNTIME_H,RUNTIME_SIZE,MNT_A,&id)) return 1;
    PERF("stat_outside",gstat("/proc/self/stat",&st));
    PERF("stat_under_mount",gstat(MNT_A "/bin/linker64",&st));
    PERF("open_under_mount",{ long fd=vopen(MNT_A "/bin/linker64",O_RDONLY|O_CLOEXEC); vclose(fd); });
    return 0;
}
