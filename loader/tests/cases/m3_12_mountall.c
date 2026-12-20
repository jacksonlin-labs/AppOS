/* M3-12: first_stage's disks and mounts, and mount_all. The stub cases are guests under
 * the production filter on an @boot instance, every success read back through another
 * call; m3_12_boot runs the real init (device only: the x86_64 fixture has no init) as far
 * as zygote-start. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (1U<<21)
#define BOOT_NS 120000000000ULL
#define SMALL_NS 15000000000ULL

static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static void seen(const char *check,const char *what,long v) {
    char line[256],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");o=cat(o,what);
    o=cat(o,"\":");o=num(o,v);o=cat(o,"}}\n");
    writeall(1,line,(size_t)(o-line));
}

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

static long gopen(const char *p,long flags,long mode) { return gc(openat,AT_FDCWD_,p,flags,mode); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st,long flags) { return gc(newfstatat,AT_FDCWD_,p,st,flags); }

/* linkerconfig: umask 022, an ofstream, then UpdatePermission's fchmodat with
 * AT_SYMLINK_NOFOLLOW, which bionic does as an O_PATH open, fchmod (EBADF on O_PATH)
 * and chmod of /proc/self/fd/N. The file stays 0644 for everyone to read. */
CASE(m3_12_chmod_opath) {
    long r=setup();if(r) return r;
    const char *f="/dev/m3_12_conf";
    gc(umask,022,0,0,0);
    long fd=gopen(f,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0666);
    CHECK(1,fd>=0);
    CHECK(2,gc(write,fd,"x\n",2,0)==2);
    gclose(fd);
    struct stat st;
    CHECK(3,!gstat(f,&st,0));
    seen("m3_12_chmod_opath","created",st.st_mode);
    CHECK(4,(st.st_mode&07777)==0644);
    long o=gopen(f,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);
    CHECK(5,o>=0);
    r=gc(fchmod,o,0644,0,0);
    seen("m3_12_chmod_opath","fchmod_opath",r);
    CHECK(6,r==-EBADF);
    char path[64];char *e=cat(path,"/proc/self/fd/");num(e,o);
    r=gc(fchmodat,AT_FDCWD_,path,0644,0);
    seen("m3_12_chmod_opath","chmod_procfd",r);
    CHECK(7,r==0);
    gclose(o);
    CHECK(8,!gstat(f,&st,0));
    seen("m3_12_chmod_opath","after",st.st_mode);
    CHECK(9,(st.st_mode&07777)==0644);
    /* And a different mode does land, read back. */
    o=gopen(f,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);
    e=cat(path,"/proc/self/fd/");num(e,o);
    CHECK(10,gc(fchmodat,AT_FDCWD_,path,0640,0)==0);
    gclose(o);
    CHECK(11,!gstat(f,&st,0) && (st.st_mode&07777)==0640);
    /* chown the same way. */
    o=gopen(f,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);
    e=cat(path,"/proc/self/fd/");num(e,o);
    CHECK(12,gc(fchownat,AT_FDCWD_,path,1000,1017)==0);
    gclose(o);
    CHECK(13,!gstat(f,&st,0) && st.st_uid==1000 && st.st_gid==1017 && (st.st_mode&07777)==0640);
    gc(unlinkat,AT_FDCWD_,f,0,0);
    return 0;
}

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY|O_CLOEXEC,0);if(f<0) return f;
    size_t done=0;
    while(done<size-1) {
        long n=gc(read,f,out+done,size-1-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    out[done]=0;
    gclose(f);return (long)done;
}
static int file_has(const char *p,const char *want) {
    static char b[65536];long n=text(p,b,sizeof(b));return n>0 && has(b,(size_t)n,want);
}
/* A text as an info line, escaped. */
static void shown(const char *check,const char *t) {
    static char line[8192];char *o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"text\":\"");
    for(const unsigned char *s=(const unsigned char *)t;*s && o<line+8000;s++) {
        if(*s=='"' || *s=='\\') { *o++='\\';*o++=(char)*s; }
        else if(*s<32 || *s>126) *o++='|';
        else *o++=(char)*s;
    }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}
static unsigned long dev_of(unsigned major,unsigned minor) {
    return (minor&0xffUL)|((unsigned long)major<<8)|((unsigned long)(minor&~0xffU)<<12);
}

/* struct dm_ioctl, as libdm fills it for DM_DEV_STATUS by name. */
struct dm_ioctl_ {
    uint32_t version[3], data_size, data_start, target_count;
    int32_t open_count;
    uint32_t flags, event_nr, padding;
    uint64_t dev;
    char name[128], uuid[129], data[7];
};
#define DM_DEV_STATUS_ 0xc138fd07UL
#define DM_READONLY_ 1U
#define DM_ACTIVE_PRESENT_ (1U<<5)
static long dm_status(const char *name,struct dm_ioctl_ *io) {
    memset(io,0,sizeof(*io));
    io->version[0]=4;io->data_size=sizeof(*io);io->data_start=sizeof(*io);
    memcpy(io->name,name,slen(name)+1);
    long f=gopen("/dev/device-mapper",O_RDWR|O_CLOEXEC,0);
    if(f<0) return f;
    long r=gc(ioctl,f,DM_DEV_STATUS_,io,0);
    gclose(f);
    return r;
}

/* What first_stage leaves of the disks: / is the system partition, a dm-linear device
 * on super like the other logical partitions, each of those mounted read-only where the
 * fstab says, /metadata mounted and writable, and /data not mounted: that is
 * mount_all's. vold and fs_mgr find the devices by name (DM_DEV_STATUS) and by the
 * links ueventd made. */
CASE(m3_12_first_stage) {
    long r=setup();if(r) return r;
    static char m[65536];
    long n=text("/proc/mounts",m,sizeof(m));CHECK(1,n>0);
    if(!has(m,(size_t)n,"/dev/block/dm-0 / ext4 ")) shown("m3_12_first_stage",m);
    CHECK(2,has(m,(size_t)n,"/dev/block/dm-0 / ext4 ro,seclabel,relatime 0 0\n"));
    CHECK(3,has(m,(size_t)n,"/dev/block/platform/a003c00.virtio_mmio/by-name/metadata /metadata ext4 rw,seclabel,nosuid,nodev,noatime 0 0\n"));
    CHECK(4,has(m,(size_t)n,"/dev/block/dm-4 /vendor ext4 ro,seclabel,relatime 0 0\n"));
    CHECK(5,has(m,(size_t)n,"/dev/block/dm-3 /product ext4 ro,seclabel,relatime 0 0\n"));
    CHECK(6,has(m,(size_t)n,"/dev/block/dm-1 /system_dlkm erofs ro,seclabel,relatime,user_xattr,acl,cache_strategy=readaround 0 0\n"));
    CHECK(7,has(m,(size_t)n,"/dev/block/dm-2 /system_ext ext4 ro,seclabel,relatime 0 0\n"));
    CHECK(8,!has(m,(size_t)n," /data "));
    /* The nodes, by number, by mapper name and in sysfs. */
    struct stat st;
    static const char *const names[]={"system","system_dlkm","system_ext","product","vendor"};
    for(unsigned i=0;i<5;i++) {
        char p[64];char *e=cat(p,"/dev/block/dm-");num(e,i);
        CHECK(10+(int)i,!gstat(p,&st,0) && S_ISBLK(st.st_mode) && st.st_rdev==dev_of(254,i));
        e=cat(p,"/dev/block/mapper/");cat(e,names[i]);
        CHECK(15+(int)i,!gstat(p,&st,0) && st.st_rdev==dev_of(254,i));
        char want[32];e=cat(want,names[i]);cat(e,"\n");
        e=cat(p,"/sys/block/dm-");e=num(e,i);cat(e,"/dm/name");
        CHECK(20+(int)i,file_has(p,want));
        struct dm_ioctl_ io;
        CHECK(25+(int)i,!dm_status(names[i],&io) && io.dev==dev_of(254,i) && (io.flags&DM_READONLY_) && (io.flags&DM_ACTIVE_PRESENT_) && io.target_count==1);
    }
    /* system is 1667712 sectors of super at 2048 (the LP metadata). */
    CHECK(30,file_has("/sys/block/dm-0/size","1667712\n"));
    /* The links, and the disks they name. */
    char l[64];
    long k=gc(readlinkat,AT_FDCWD_,"/dev/block/by-name/super",l,sizeof(l));
    CHECK(31,k==15 && same(l,"/dev/block/vda2",15));
    CHECK(32,!gstat("/dev/block/by-name/super",&st,0) && S_ISBLK(st.st_mode) && st.st_rdev==dev_of(253,2));
    k=gc(readlinkat,AT_FDCWD_,"/dev/block/platform/a003c00.virtio_mmio/by-name/metadata",l,sizeof(l));
    CHECK(33,k==15 && same(l,"/dev/block/vdd1",15));
    CHECK(34,!gstat("/dev/block/vdd1",&st,0) && st.st_rdev==dev_of(253,49));
    long f=gopen("/dev/block/vda2",O_RDONLY|O_CLOEXEC,0);CHECK(35,f>=0);
    uint64_t size=0;CHECK(36,!gc(ioctl,f,0x80081272UL,&size,0) && size==3162112ULL*512);
    gclose(f);
    /* /metadata holds what is written there. */
    CHECK(40,!gc(mkdirat,AT_FDCWD_,"/metadata/m3_12",0700,0));
    CHECK(41,!gstat("/metadata/m3_12",&st,0) && S_ISDIR(st.st_mode));
    gc(unlinkat,AT_FDCWD_,"/metadata/m3_12",0x200,0);
    CHECK(42,gstat("/metadata/m3_12",&st,0)==-ENOENT);
    /* zram0 is the AVD's 252:0, not a dm minor. */
    CHECK(43,!gstat("/dev/block/zram0",&st,0) && st.st_rdev==dev_of(252,0));
    /* /vendor is its own mount of the image: what the fstab is read from. */
    if(on_x86()) return 0;
    struct stat root;
    CHECK(44,!gstat("/",&root,0) && !gstat("/vendor",&st,0) && st.st_dev!=root.st_dev);
    CHECK(45,file_has("/vendor/etc/fstab.ranchu","system   /system     ext4    ro,barrier=1     wait,logical,first_stage_mount"));
    return 0;
}

/* vold's probe for the fscrypt key ioctls, on /data before /data is mounted: that is
 * the system partition's directory there, an ext4 one, so EFAULT for the NULL argument
 * (KeyUtil.cpp caches the answer; ENOTTY would mean no FS keyring for good). */
CASE(m3_12_keyring_probe) {
    long r=setup();if(r) return r;
    long f=gopen("/data",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);CHECK(1,f>=0);
    r=gc(ioctl,f,0xc0506617UL,0,0);
    seen("m3_12_keyring_probe","add_key_null",r);
    CHECK(2,r==-EFAULT);
    gclose(f);
    return 0;
}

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
    size_t len=slen(t);
    for(const char *s=boot_out;*s;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s<end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,x->status);
    p=cat(p,",\"ms\":");p=num(p,(long)(x->took_ns/1000000));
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

#define DM_DEV_CREATE_ 0xc138fd03UL
#define DM_DEV_REMOVE_ 0xc138fd04UL
#define DM_DEV_SUSPEND_ 0xc138fd06UL
#define DM_TABLE_LOAD_ 0xc138fd09UL
struct dm_target_ { uint64_t start, length; int32_t status; uint32_t next; char type[16]; };
/* One dm call by name, with one target when type is given. */
static long dm_call(unsigned long cmd,const char *name,const char *type,uint64_t len,const char *params,struct dm_ioctl_ *out) {
    static uint64_t buf[1024];
    struct dm_ioctl_ *io=(struct dm_ioctl_ *)buf;
    memset(buf,0,sizeof(buf));
    io->version[0]=4;io->data_start=sizeof(*io);io->data_size=sizeof(*io);
    memcpy(io->name,name,slen(name)+1);
    if(type) {
        struct dm_target_ *t=(struct dm_target_ *)((char *)buf+sizeof(*io));
        t->length=len;memcpy(t->type,type,slen(type)+1);
        char *p=(char *)(t+1);size_t n=slen(params);memcpy(p,params,n+1);
        io->target_count=1;
        io->data_size=(uint32_t)((sizeof(*io)+sizeof(*t)+n+1+7)&~7UL);
    }
    long f=gopen("/dev/device-mapper",O_RDWR|O_CLOEXEC,0);
    if(f<0) return f;
    long r=gc(ioctl,f,cmd,buf,0);
    gclose(f);
    if(out) memcpy(out,buf,sizeof(*out));
    return r;
}
static long dm_minor(const struct dm_ioctl_ *io) { return (long)((io->dev&0xff)|((io->dev>>12)&~0xffUL)); }
static uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0]|p[1]<<8); }
static long pread_dev(const char *dev,void *buf,size_t n,long at) {
    long f=gopen(dev,O_RDONLY|O_CLOEXEC,0);if(f<0) return f;
    long r=guest_call(__NR_pread64,f,(long)buf,(long)n,at,0,0);
    gclose(f);return r;
}

/* /data on a first boot, vold's way (fs_mgr mount_all --late, then cryptfs encryptFstab):
 * vdc holds a fresh ext4, mounts and unmounts; vold's userdata device, first the libdm
 * placeholder then default-key on vdc, reads the same filesystem in the clear, takes the
 * in-place encryption's writes and fsync, and mounts as the same /data. From then on vdc
 * itself reads as ciphertext: no superblock, and its mount is EINVAL. */
CASE(m3_12_userdata) {
    s3(unlinkat,AT_FDCWD_,"systems/aosp34-arm64-r04/rw/vdc-encrypted",0);
    long r=setup();if(r) return r;
    static unsigned char sb[1024];
    CHECK(1,pread_dev("/dev/block/vdc",sb,sizeof(sb),1024)==1024);
    CHECK(2,le16(sb+0x38)==0xef53 && le16(sb+0x3a)==1);
    const long flags=2|4|1024;   /* nosuid, nodev, noatime */
    CHECK(3,gc(mount,"/dev/block/vdc","/data","ext4",flags)==0);
    CHECK(4,file_has("/proc/mounts","/dev/block/vdc /data ext4 rw,seclabel,nosuid,nodev,noatime 0 0\n"));
    long f=gopen("/data/m3_12_plain",O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);CHECK(5,f>=0);gclose(f);
    CHECK(6,gc(umount2,"/data",0,0,0)==0);
    struct dm_ioctl_ io;
    CHECK(10,dm_call(DM_DEV_CREATE_,"userdata",0,0,0,&io)==0);
    long minor=dm_minor(&io);
    CHECK(11,dm_call(DM_TABLE_LOAD_,"userdata","error",1,"",0)==0);
    CHECK(12,dm_call(DM_DEV_SUSPEND_,"userdata",0,0,0,0)==0);
    CHECK(13,dm_call(DM_TABLE_LOAD_,"userdata","default-key",(8ULL<<30)/512,
        "aes-xts-plain64 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 0 /dev/block/vdc 0 3 allow_discards sector_size:4096 iv_large_sectors",0)==0);
    CHECK(14,dm_call(DM_DEV_SUSPEND_,"userdata",0,0,0,0)==0);
    char dev[32];char *e=cat(dev,"/dev/block/dm-");num(e,minor);
    seen("m3_12_userdata","minor",minor);
    memset(sb,0,sizeof(sb));
    CHECK(15,pread_dev(dev,sb,sizeof(sb),1024)==1024 && le16(sb+0x38)==0xef53);
    f=gopen(dev,O_WRONLY|O_CLOEXEC,0);CHECK(16,f>=0);
    static char block[4096];
    CHECK(17,guest_call(__NR_pwrite64,f,(long)block,sizeof(block),8192,0,0)==4096);
    CHECK(18,gc(fsync,f,0,0,0)==0);
    gclose(f);
    CHECK(20,gc(mount,dev,"/data","ext4",flags)==0);
    char line[128];e=cat(line,dev);cat(e," /data ext4 rw,seclabel,nosuid,nodev,noatime 0 0\n");
    CHECK(21,file_has("/proc/mounts",line));
    struct stat st;
    CHECK(22,!gstat("/data/m3_12_plain",&st,0));
    gc(unlinkat,AT_FDCWD_,"/data/m3_12_plain",0,0);
    CHECK(23,gc(umount2,"/data",0,0,0)==0);
    /* vdc is ciphertext now. */
    memset(sb,0xaa,sizeof(sb));
    CHECK(30,pread_dev("/dev/block/vdc",sb,sizeof(sb),1024)==1024 && le16(sb+0x38)==0);
    CHECK(31,gc(mount,"/dev/block/vdc","/data","ext4",flags)==-EINVAL);
    CHECK(32,dm_call(DM_DEV_REMOVE_,"userdata",0,0,0,0)==0);
    /* The disk stays encrypted across instances; the next run starts from a fresh one. */
    CHECK(33,s3(unlinkat,AT_FDCWD_,"systems/aosp34-arm64-r04/rw/vdc-encrypted",0)==0);
    return 0;
}

/* A file of the instance's tmpfs mounts, from the host side: each tmpfs is
 * systems/aosp34-arm64-r04/tmpfs/<service pid>/<n>/ under the App's files, and the instance just ended
 * leaves them until the next one starts. The first <n>/<rel> found, read into data. */
static long tmpfs_find(const char *rel,char *out,size_t cap,char *data,size_t dcap) {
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
            size_t l=slen(path);if(l>=cap) l=cap-1;memcpy(out,path,l);out[l]=0;
        }
        s1(close,b);
    }
    s1(close,a);
    return found;
}

/* A fresh instance's data: no /data, /metadata or encrypted vdc left by a run before.
 * Host side, before any shim: the App's own rm. */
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
/* The console line that starts with t has w in it. */
static int line_has(const char *t,const char *w) {
    const char *s=find(t);
    if(!s) return 0;
    const char *e=s;while(*e && *e!='\n') e++;
    return has(s,(size_t)(e-s),w);
}
static const char *line_with(const char *t) {
    const char *s=find(t);
    return s;
}
/* init logs a command's success only past 50 ms, and its failure always: the command's
 * line, if there is one, ends "and succeeded". */
static int succeeded(const char *t) {
    const char *s=find(t);
    if(!s) return 1;
    const char *e=s;while(*e && *e!='\n') e++;
    return e-s>=13 && same(e-13,"and succeeded",13);
}

/* A property of the instance just ended, from its property area as the host sees it:
 * prop_info is a serial, value[92], then the name. 1 when name has value. */
static int prop_is(const char *file,const char *name,const char *value) {
    static char area[1<<17];char where[384];
    long n=tmpfs_find(file,where,sizeof(where),area,sizeof(area));
    if(n<=0) return 0;
    size_t len=slen(name)+1;
    for(long at=96;at+(long)len<=n;at++) {
        if(!same(area+at,name,len)) continue;
        const char *v=area+at-92;
        size_t vl=slen(value)+1;
        if(same(v,value,vl)) return 1;
    }
    return 0;
}

/* The real init past mount_all and vold, through post-fs-data, on a fresh instance:
 * /data and /metadata empty, vdc a fresh filesystem. first_stage's logical partitions
 * let vold stay up; mount_all --late mounts /data through vold's metadata encryption
 * (keystore2, dm-default-key, in-place encryption) and sets ro.crypto.state; post-fs-data
 * runs apexd, derive_sdk, init_user0, derive_classpath, art_boot and odsign. The next
 * trigger is load_bpf_programs, whose bpfloader is M3-01's and M3-11's
 * (dev/change-requests/M3-12-1.md), so the instance is stopped there; zygote-start comes
 * after it. The earlier cards' markers still hold. */
static int boot_checks(void) {
    CHECK(1,!fresh_data());
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,"init: processing action (load_bpf_programs)",BOOT_NS,&x));
    const char *bpf=find("init: processing action (load_bpf_programs)");
    const char *pfd=find("init: processing action (post-fs-data)");
    const char *early=line_with("Command 'mount_all /vendor/etc/fstab.ranchu --early'");
    const char *late=line_with("Command 'mount_all /vendor/etc/fstab.ranchu --late'");
    note("m3_12_boot",&x,bpf?pfd:late?late:early?early:0,"");
    /* M2-09's way to servicemanager. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    CHECK(3,policy!=0 && second>policy && sm>second);
    /* M3-08's cgroups and M3-09's linkerconfig. */
    CHECK(4,!find("FindController") && !find("Cgroups support in kernel is not enabled"));
    CHECK(5,!find("Cannot create parent ptty") && !find("failed to execute linkerconfig"));
    CHECK(6,find("init: linkerconfig generated /linkerconfig with mounted APEX modules info")!=0);
    /* This card: the logical partitions, both mount_all, vold up throughout. */
    CHECK(10,!find("could not find logical partition") && !find("Could not update logical partition"));
    CHECK(11,succeeded("Command 'mount_all /vendor/etc/fstab.ranchu --early'"));
    CHECK(12,succeeded("Command 'mount_all /vendor/etc/fstab.ranchu --late'"));
    const char *fs=find("init: processing action (fs) from (/vendor/etc/init/hw/init.ranchu.rc");
    const char *latefs=find("init: processing action (late-fs) from (/vendor/etc/init/hw/init.ranchu.rc");
    CHECK(9,fs!=0 && latefs>fs && pfd>latefs);
    CHECK(13,!find("Service 'vold' (pid "));
    CHECK(14,!find("Skipping '/dev/block/platform/a003c00.virtio_mmio/by-name/metadata'"));
    /* post-fs-data, all of it, and its exec_start services each done. */
    CHECK(15,pfd!=0 && bpf>pfd);
    CHECK(16,find("apexd: Activated 32 packages.")!=0);
    CHECK(17,line_has("init: Service 'derive_sdk' (pid ","exited with status 0"));
    CHECK(18,line_has("/system/bin/vdc --wait cryptfs init_user0)' (pid ","exited with status 0"));
    CHECK(19,line_has("init: Service 'derive_classpath' (pid ","exited with status 0"));
    CHECK(20,line_has("init: Service 'art_boot' (pid ","exited with status 0"));
    CHECK(21,find("init: Wait for property 'odsign.key.done=1' took")!=0);
    CHECK(22,line_has("init: Service 'apexd-snapshotde' (pid ","exited with status 0"));
    /* Nothing on the way was fatal. */
    CHECK(25,!before("InitFatalReboot",bpf) && !before("FATAL",bpf) && !before("reboot,",bpf));
    CHECK(26,!before("init_user0_failed",bpf) && !before("Rebooting into recovery",bpf));
    /* ro.crypto.state and ro.crypto.type, as fs_mgr's mount_all set them. */
    CHECK(30,prop_is("__properties__/u:object_r:vold_status_prop:s0","ro.crypto.state","encrypted"));
    CHECK(31,prop_is("__properties__/u:object_r:vold_status_prop:s0","ro.crypto.type","file"));
    CHECK(40,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
/* The boot leaves a guest's /data (user/0 and the rest) and /metadata behind, and an
 * encrypted vdc: an @image guest of a later case would see them as its own. Gone again
 * whatever the checks said. */
CASE(m3_12_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();
    long clean=fresh_data();
    return r?r:clean?41:0;
}

/* Every file of a labeled filesystem has security.selinux. One made with no label of its
 * own reads its directory's (vold_prepare_subdirs: mkdir, then lgetfilecon), up to the
 * mount's root, unlabeled past that; a label set is its own from then on. */
CASE(m3_12_label) {
    long r=setup();if(r) return r;
    char v[128],up[128];
    /* /metadata itself: unlabeled on a new instance, whatever init's restorecon set on
     * one that booted before. */
    long u=gc(lgetxattr,"/metadata","security.selinux",up,sizeof(up));
    CHECK(1,u>0 && !gc(mkdirat,AT_FDCWD_,"/metadata/m3_12l",0700,0));
    long n=gc(lgetxattr,"/metadata/m3_12l","security.selinux",v,sizeof(v));
    CHECK(2,n==u && same(v,up,(size_t)u));
    CHECK(3,gc(lgetxattr,"/metadata/m3_12l","security.selinux",0,0)==u);
    CHECK(4,gc(lgetxattr,"/metadata/m3_12l","security.selinux",v,4)==-ERANGE);
    /* On x86 nothing has labeled /metadata. */
    if(on_x86()) CHECK(5,u==24 && same(up,"u:object_r:unlabeled:s0",24));
    const char lab[]="u:object_r:metadata_file:s0";
    CHECK(15,!guest_call(__NR_lsetxattr,(long)"/metadata/m3_12l",(long)"security.selinux",(long)lab,sizeof(lab),0,0));
    CHECK(16,!gc(mkdirat,AT_FDCWD_,"/metadata/m3_12l/a",0700,0));
    n=gc(lgetxattr,"/metadata/m3_12l/a","security.selinux",v,sizeof(v));
    CHECK(7,n==(long)sizeof(lab) && same(v,lab,sizeof(lab)));
    const char own[]="u:object_r:vold_data_file:s0";
    CHECK(8,!guest_call(__NR_lsetxattr,(long)"/metadata/m3_12l/a",(long)"security.selinux",(long)own,sizeof(own),0,0));
    n=gc(lgetxattr,"/metadata/m3_12l/a","security.selinux",v,sizeof(v));
    CHECK(9,n==(long)sizeof(own) && same(v,own,sizeof(own)));
    /* Other names are still only what was set. */
    CHECK(10,gc(lgetxattr,"/metadata/m3_12l/a","user.other",v,sizeof(v))==-ENODATA);
    gc(unlinkat,AT_FDCWD_,"/metadata/m3_12l/a",0x200,0);
    gc(unlinkat,AT_FDCWD_,"/metadata/m3_12l",0x200,0);
    return 0;
}
