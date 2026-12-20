/* M7-07 (docs/12 §8.2–§8.3): the emulated volume as vold and MediaProvider make it, cut
 * short, from guest calls under the production filter on an instance whose root is the
 * image (the real store on a device, the made-up one on x86_64). This case is vold (it
 * mounts), the daemon (it answers FUSE_INIT on /dev/fuse), an app (a child with an app
 * uid), the guest agent (vsock CID_HOST:5000, "pipe:appos.agent") and the shell App (the
 * control channel's listener, open-pipe appos.agent). The lower is a tmpfs at /data with
 * /data/media/0 laid out as MediaProvider leaves it (Download u0_a125 media_rw 02700;
 * Android/data/<pkg> the package's).
 *   m7_07_fuse   /dev/fuse reads EPERM before a mount; `mount -t fuse` takes fd=, sends
 *                FUSE_INIT 7.38 and takes the daemon's 7.36 answer; mountinfo shows
 *                `fuse /dev/fuse rw,lazytime,user_id=0,group_id=0,allow_other`; statfs says
 *                FUSE_SUPER_MAGIC through the mount and a bind of it; the owner view:
 *                Download through FUSE is media_rw 02770, through /data/media the lower's
 *                02700, Android/data/<pkg> the package's either way; an app uid writes
 *                Download through FUSE and is refused through the lower (EACCES); what it
 *                made is media_rw's on the lower (02770 / 0660), which MediaProvider's uid
 *                in group media_rw reads through the lower;
 *                /proc/self/fd/N names the mount a file was opened through (M7-02's patch
 *                0003); mkdir of an existing name in a directory the caller cannot write
 *                is EEXIST (M6-10's CR), a new one EACCES; /sys/fs/fuse/features/fuse_bpf
 *                is ENOENT.
 *   m7_07_media  the agent's first hello after the mount gets one scan-all; a file made
 *                through FUSE is a scan of 0/Download/<name> after the quiet time; a
 *                rename through FUSE a delete of the old name and a scan of the new; a
 *                truncate through a bind of the mount a scan; an unlink a delete; a name the
 *                wire cannot carry a scan of its directory; a write to the lower itself
 *                nothing. The App's frame split across two writes reaches the agent whole,
 *                after a service frame made between the two writes.
 * Each CASE starts a fresh service; the guest files are in the case's own tmpfs mounts. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc5(n,a,b,c,d,e) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_VSOCK_ 40
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define EINTR_ 4
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define MS_NOSUID_ 2UL
#define MS_NODEV_ 4UL
#define MS_NOEXEC_ 8UL
#define MS_NOATIME_ 1024UL
#define MS_BIND_ 4096UL
#define MS_REC_ (1UL<<14)
#define MS_LAZYTIME_ (1UL<<25)
#define FUSE_FLAGS (MS_NOSUID_|MS_NODEV_|MS_NOEXEC_|MS_NOATIME_|MS_LAZYTIME_)
#define FUSE_SUPER_MAGIC_ 0x65735546L
#define AID_MEDIA_RW 1023L
#define AID_EXT_DATA_RW 1078L
#define AID_MP 10125L          /* MediaProvider, as it made Download */
#define AID_PKG 10142L         /* the package of Android/data/p */
#define AID_APP 10200L         /* an app with no storage group */
#define R_OK_ 4
#define W_OK_ 2
#define FUSE_INIT_ 26U
#define MOUNT "/mnt/user/0/emulated"
#define LOWER "/data/media"
/* zygote's /storage, in the case's own tmpfs: the image may have no /storage to mount on. */
#define BIND "/mnt/s"

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static int has(const char *s,const char *t) {
    size_t n=slen(s),k=slen(t);
    for(size_t i=0;i+k<=n;i++) if(same(s+i,t,k)) return 1;
    return 0;
}
static void pause_ms(long ms) { struct timespec t={ms/1000,(ms%1000)*1000000};s2(nanosleep,&t,0); }

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m707.");num(o,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long wait_in(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=s5(ppoll,&p,1,&t,0,0); while(r==-EINTR_);
    return r;
}
static long recv_fds(long fd,char *buf,unsigned long n,long *got) {
    uint64_t control[8];
    struct iov_ io={buf,n};
    struct mh_ m={0,0,&io,1,control,sizeof(control),0};
    long r;
    do r=s3(recvmsg,fd,&m,MSG_CMSG_CLOEXEC_); while(r==-EINTR_);
    if(r<0) return r;
    unsigned char *c=(unsigned char *)control,*end=c+m.controllen;
    while(c+16<=end) {
        unsigned long len;int level,type;
        memcpy(&len,c,8);memcpy(&level,c+8,4);memcpy(&type,c+12,4);
        if(len<16 || c+len>end) break;
        if(level==SOL_SOCKET_ && type==SCM_RIGHTS_) {
            for(unsigned long i=16;i+4<=len;i+=4) {
                int v;memcpy(&v,c+i,4);
                if(*got>=0) s1(close,*got);
                *got=v;
            }
        }
        c+=(len+7)&~7UL;
    }
    return r;
}
static long app_send(long fd,const char *json) {
    char buf[512];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    return s3(write,fd,buf,n+4)==(long)(n+4)?0:-EIO;
}
static long app_recv(long fd,char *out,unsigned cap,long *rfd,long ms) {
    *rfd=-1;
    char len4[4];unsigned long have=0;
    while(have<4) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,len4+have,4-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    uint32_t n;memcpy(&n,len4,4);
    if(n<2 || n>=cap) return -EMSGSIZE;
    have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,out+have,n-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static int is(const char *got,const char *want) { return slen(got)==slen(want) && same(got,want,slen(want)); }
static long app_attach(long listener) {
    if(wait_in(listener,10000)!=1) return -ETIMEDOUT;
    long c=s4(accept4,listener,0,0,SOCK_CLOEXEC_);
    if(c<0) return c;
    struct cred_ cr;uint32_t len=sizeof(cr);
    if(s5(getsockopt,c,SOL_SOCKET_,SO_PEERCRED_,&cr,&len) || cr.uid!=(uint32_t)s0(getuid)) { s1(close,c);return -EACCES; }
    char got[256],want[96];long fd=-1;
    char *o=cat(want,"{\"id\":0,\"event\":\"hello\",\"version\":1,\"pid\":");o=num(o,cr.pid);cat(o,"}");
    if(app_recv(c,got,sizeof(got),&fd,5000) || fd>=0 || !is(got,want)) { s1(close,c);return -EPROTO; }
    return c;
}
static long xread(long fd,char *buf,long n,long ms) {
    long got=0;
    while(got<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,buf+got,n-got);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}

/* -- the guest's side ---------------------------------------------------------------------- */

static long setup(long *ctl) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    long l=app_listen();if(l<0) return 94;
    static char arg[80];
    cat(cat(arg,"--ctl-host="),app_name);
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_image()) return 93;
    if(!shim_view_on()) return 96;
    *ctl=app_attach(l);
    s1(close,l);
    return *ctl<0?95:0;
}

static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gopen(const char *path,long flags,long mode) { return gc(openat,AT_FDCWD_,path,flags,mode); }
static long gmkdir(const char *path,long mode) { return gc(mkdirat,AT_FDCWD_,path,mode,0); }
static long gchown(const char *path,long uid,long gid) { return gc5(fchownat,AT_FDCWD_,path,uid,gid,0); }
static long gchmod(const char *path,long mode) { return gc(fchmodat,AT_FDCWD_,path,mode,0); }
static long gstat(const char *path,struct stat *st) { return gc(newfstatat,AT_FDCWD_,path,st,0); }
static long grename(const char *a,const char *b) { return gc5(renameat2,AT_FDCWD_,a,AT_FDCWD_,b,0); }
static long gunlink(const char *path) { return gc(unlinkat,AT_FDCWD_,path,0,0); }
static long gmount(const char *src,const char *target,const char *type,unsigned long flags,const char *data) {
    return gc5(mount,src,target,type,flags,data);
}
/* A directory of the lower as its maker left it. */
static long dir_as(const char *path,long uid,long gid,long mode) {
    long r=gmkdir(path,mode&0777);
    if(r) return r;
    r=gchown(path,uid,gid);
    return r?r:gchmod(path,mode);
}
static long spit(const char *path,const char *text) {
    long fd=gopen(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0644);
    if(fd<0) return fd;
    long n=gc(write,fd,text,slen(text),0);
    gclose(fd);
    return n==(long)slen(text)?0:-EIO;
}
static long slurp(const char *path,char *out,size_t cap) {
    long fd=gopen(path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    size_t got=0;
    for(;;) {
        long r=gc(read,fd,out+got,cap-1-got,0);
        if(r<0) { gclose(fd);return r; }
        if(!r || got+(size_t)r==cap-1) { got+=(size_t)r;break; }
        got+=(size_t)r;
    }
    out[got]=0;
    gclose(fd);
    return (long)got;
}
static long fs_type(const char *path) {
    long buf[16];
    long r=gc(statfs,path,buf,0,0);
    return r?r:buf[0];
}
/* The child's exit code, 200+signal, or 255. */
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR_);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}

static uint32_t le32(const unsigned char *b) { return (uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24; }
static void put32(unsigned char *b,uint32_t v) { for(unsigned i=0;i<4;i++) b[i]=(unsigned char)(v>>(8*i)); }

static unsigned char fuse_buf[1<<16];
/* vold's part and the daemon's: the lower, the mount, FUSE_INIT answered. 0 or a step. */
static int volume(long *dev) {
    CHECK(10,!gmount("tmpfs","/data","tmpfs",0,0));
    CHECK(11,!dir_as(LOWER,AID_MEDIA_RW,AID_MEDIA_RW,0770));
    CHECK(12,!dir_as(LOWER "/0",AID_MEDIA_RW,AID_MEDIA_RW,02770));
    CHECK(13,!dir_as(LOWER "/0/Download",AID_MP,AID_MEDIA_RW,02700));
    CHECK(14,!dir_as(LOWER "/0/Android",AID_MEDIA_RW,AID_MEDIA_RW,02771));
    CHECK(15,!dir_as(LOWER "/0/Android/data",AID_MEDIA_RW,AID_EXT_DATA_RW,02771));
    CHECK(16,!dir_as(LOWER "/0/Android/data/p",AID_PKG,AID_EXT_DATA_RW,02770));
    CHECK(17,!gmount("tmpfs","/mnt","tmpfs",0,0));
    CHECK(18,!gmkdir("/mnt/user",0755) && !gmkdir("/mnt/user/0",0755) && !gmkdir(MOUNT,0755));
    long fd=gopen("/dev/fuse",O_RDWR|O_CLOEXEC,0);
    CHECK(19,fd>=0);
    CHECK(20,gc(read,fd,fuse_buf,sizeof(fuse_buf),0)==-EPERM);
    char data[96],*o=cat(data,"fd=");o=num(o,fd);cat(o,",rootmode=40000,allow_other,user_id=0,group_id=0");
    CHECK(21,!gmount("/dev/fuse",MOUNT,"fuse",FUSE_FLAGS,data));
    long n=gc(read,fd,fuse_buf,sizeof(fuse_buf),0);
    CHECK(22,n==40+64 && le32(fuse_buf)==(uint32_t)n && le32(fuse_buf+4)==FUSE_INIT_);
    CHECK(23,le32(fuse_buf+40)==7 && le32(fuse_buf+44)==38);
    unsigned char out[16+64];
    memset(out,0,sizeof(out));
    put32(out,sizeof(out));memcpy(out+8,fuse_buf+8,8);
    put32(out+16,7);put32(out+20,36);put32(out+24,131072);put32(out+28,0x400029);
    out[32]=16;out[34]=12;put32(out+36,1U<<20);put32(out+40,1);out[44]=0;out[45]=1;   /* max_pages 256 */
    CHECK(24,gc(write,fd,out,sizeof(out),0)==(long)sizeof(out));
    *dev=fd;
    return 0;
}

static char text[65536];

CASE(m7_07_fuse) {
    long ctl,dev;int r=(int)setup(&ctl);if(r) return r;
    gc(umask,0,0,0,0);
    r=volume(&dev);if(r) return r;
    CHECK(30,slurp("/proc/self/mountinfo",text,sizeof(text))>0);
    CHECK(31,has(text," " MOUNT " rw,nosuid,nodev,noexec,noatime ") &&
             has(text,"- fuse /dev/fuse rw,lazytime,user_id=0,group_id=0,allow_other\n"));
    CHECK(32,fs_type(MOUNT)==FUSE_SUPER_MAGIC_);
    CHECK(33,fs_type(LOWER)!=FUSE_SUPER_MAGIC_);
    /* The owner view, and the lower as it is. */
    struct stat st;
    CHECK(40,!gstat(MOUNT "/0/Download",&st) && st.st_gid==AID_MEDIA_RW && st.st_mode==(S_IFDIR|02770) && st.st_uid==AID_MP);
    CHECK(41,!gstat(LOWER "/0/Download",&st) && st.st_gid==AID_MEDIA_RW && st.st_mode==(S_IFDIR|02700));
    CHECK(42,!gstat(MOUNT "/0/Android/data/p",&st) && st.st_uid==AID_PKG && st.st_gid==AID_EXT_DATA_RW && st.st_mode==(S_IFDIR|02770));
    CHECK(43,!gstat(MOUNT "/0/Android/data",&st) && st.st_gid==AID_EXT_DATA_RW && st.st_mode==(S_IFDIR|02771));
    /* An app: through FUSE it may; through the lower DAC says no. */
    long pid=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);
    if(pid==0) {
        long code=0;
        if(gc(setresgid,AID_APP,AID_APP,AID_APP,0) || gc(setgroups,0,0,0,0) || gc(setresuid,AID_APP,AID_APP,AID_APP,0)) code=1;
        else if(gc(faccessat,AT_FDCWD_,MOUNT "/0/Download",W_OK_,0)) code=2;
        else if(spit(MOUNT "/0/Download/a.txt","hello")) code=3;
        else if(gmkdir(MOUNT "/0/Download/d",0777)) code=4;
        else if(gopen(LOWER "/0/Download/b.txt",O_WRONLY|O_CREAT|O_CLOEXEC,0644)!=-EACCES) code=5;
        else if(gc(faccessat,AT_FDCWD_,LOWER "/0/Download",R_OK_,0)!=-EACCES) code=6;
        else {
            struct stat a;
            if(gstat(MOUNT "/0/Download/a.txt",&a) || a.st_uid!=AID_MEDIA_RW || a.st_gid!=AID_MEDIA_RW || a.st_mode!=(S_IFREG|0660)) code=7;
            else if(gstat(LOWER "/0/Download/a.txt",&a)!=-EACCES) code=8;
        }
        gc(exit_group,code,0,0,0);
    }
    CHECK(50,pid>0);
    r=child_code(pid);
    CHECK(51+r,r==0);
    /* On the lower, what an app made through FUSE is the daemon's: media_rw's, group rw
     * (FuseDaemon makes it there as MediaProvider). */
    CHECK(70,!gstat(LOWER "/0/Download/a.txt",&st) && st.st_uid==AID_MEDIA_RW && st.st_gid==AID_MEDIA_RW && st.st_mode==(S_IFREG|0660));
    CHECK(68,!gstat(LOWER "/0/Download/d",&st) && st.st_uid==AID_MEDIA_RW && st.st_gid==AID_MEDIA_RW && st.st_mode==(S_IFDIR|02770));
    /* MediaProvider, whose view is the lower (pass_through): in media_rw, it reads both. */
    pid=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);
    if(pid==0) {
        long code=0;
        uint32_t groups[1]={AID_MEDIA_RW};
        if(gc(setgroups,1,groups,0,0) || gc(setresgid,AID_MP,AID_MP,AID_MP,0) || gc(setresuid,AID_MP,AID_MP,AID_MP,0)) code=1;
        else { long fd=gopen(LOWER "/0/Download/d",O_RDONLY|O_CLOEXEC,0); if(fd<0) code=2; else gclose(fd); }
        if(!code) { long fd=gopen(LOWER "/0/Download/a.txt",O_RDWR|O_CLOEXEC,0); if(fd<0) code=3; else gclose(fd); }
        gc(exit_group,code,0,0,0);
    }
    CHECK(65,pid>0);
    r=child_code(pid);
    CHECK(60+r,r==0);
    /* /proc/self/fd/N: the mount the file was opened through (patch 0003). */
    CHECK(71,!gmkdir(BIND,0755));
    CHECK(72,!gmount(MOUNT,BIND,"none",MS_BIND_|MS_REC_,0));
    CHECK(73,fs_type(BIND "/0/Download")==FUSE_SUPER_MAGIC_);
    static const char *via[]={MOUNT "/0/Download/a.txt",BIND "/0/Download/a.txt",LOWER "/0/Download/a.txt"};
    for(unsigned i=0;i<3;i++) {
        long fd=gopen(via[i],O_RDONLY|O_CLOEXEC,0);
        CHECK(74+(int)i*3,fd>=0);
        char self[32],*o=cat(self,"/proc/self/fd/");num(o,fd);
        char link[256];
        long n=gc(readlinkat,AT_FDCWD_,self,link,sizeof(link)-1);
        gclose(fd);
        CHECK(75+(int)i*3,n==(long)slen(via[i]) && same(link,via[i],(size_t)n));
        if(i<2) {   /* fstat of that fd: the view of its mount */
            fd=gopen(via[i],O_RDONLY|O_CLOEXEC,0);
            CHECK(76+(int)i*3,fd>=0 && !gc(fstat,fd,&st,0,0) && st.st_gid==AID_MEDIA_RW && st.st_mode==(S_IFREG|0660));
            gclose(fd);
        }
    }
    /* mkdir's errors in Linux's order (M6-10's CR): EEXIST before the parent's write. */
    CHECK(90,!dir_as("/data/t",0,0,0755) && !gmkdir("/data/t/x",0755));
    pid=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);
    if(pid==0) {
        long code=0;
        if(gc(setresuid,AID_APP,AID_APP,AID_APP,0)) code=1;
        else if(gmkdir("/data/t/x",0755)!=-EEXIST) code=2;
        else if(gmkdir("/data/t/y",0755)!=-EACCES) code=3;
        gc(exit_group,code,0,0,0);
    }
    CHECK(91,pid>0);
    r=child_code(pid);
    CHECK(92+r,r==0);
    /* fuse-bpf's feature file is none of the guest's. */
    CHECK(99,gstat("/sys/fs/fuse/features/fuse_bpf",&st)==-ENOENT);
    gclose(dev);
    return 0;
}

/* -- the agent ------------------------------------------------------------------------------- */

struct sockaddr_vm_ { uint16_t family, reserved; uint32_t port, cid; uint8_t flags, zero[3]; };
static long readable(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=gc6(ppoll,&p,1,&t,0,8,0); while(r==-EINTR_);
    if(r<0) return r;
    return r==1 && (p.revents&(POLLIN|POLLHUP|POLLERR))?1:0;
}
static long read_all(long fd,char *buf,long n,long ms) {
    long got=0;
    while(got<n) {
        if(readable(fd,ms)!=1) return -ETIMEDOUT;
        long r=gc(read,fd,buf+got,n-got,0);
        if(r==-EINTR_ || r==-EAGAIN) continue;
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}
static long agent_pipe(void) {
    long fd=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);
    if(fd<0) return fd;
    struct sockaddr_vm_ a={AF_VSOCK_,0,5000,2,0,{0,0,0}};
    long r=gc(connect,fd,&a,sizeof(a),0);
    if(r) { gclose(fd);return r; }
    static const char name[]="pipe:appos.agent";
    long w=gc(write,fd,name,sizeof(name),0);
    if(w!=(long)sizeof(name)) { gclose(fd);return w<0?w:-EIO; }
    return fd;
}
static size_t frame(char *out,const char *json) {
    uint32_t n=(uint32_t)slen(json);
    for(unsigned i=0;i<4;i++) out[i]=(char)(n>>(8*i));
    memcpy(out+4,json,n);
    return 4+n;
}
/* The agent reads exactly json's frame within ms. */
static int agent_gets(long g,const char *json,long ms) {
    char want[1100],got[1100];size_t n=frame(want,json);
    return read_all(g,got,(long)n,ms)==(long)n && same(got,want,n);
}
#define HELLO "{\"type\":\"hello\",\"version\":7}"
#define SCAN(p) "{\"type\":\"scan\",\"path\":\"" p "\"}"
#define DELETE(p) "{\"type\":\"delete\",\"path\":\"" p "\"}"
#define WAIT_MS 8000

CASE(m7_07_media) {
    long ctl,dev;int r=(int)setup(&ctl);if(r) return r;
    gc(umask,0,0,0,0);
    r=volume(&dev);if(r) return r;
    CHECK(30,!gmkdir(BIND,0755));
    CHECK(31,!gmount(MOUNT,BIND,"none",MS_BIND_|MS_REC_,0));
    /* The agent connects and says hello; the App takes its stream. */
    CHECK(32,!app_send(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
    long g=agent_pipe();CHECK(33,g>=0);
    char got[256];long fd=-1;
    CHECK(34,!app_recv(ctl,got,sizeof(got),&fd,5000) && is(got,"{\"id\":1,\"ok\":true,\"fd\":true}") && fd>=0);
    char buf[256];size_t n=frame(buf,HELLO);
    CHECK(35,gc(write,g,buf,(long)n,0)==(long)n);
    char hello[256];size_t hn=frame(hello,HELLO);
    CHECK(36,xread(fd,got,(long)hn,5000)==(long)hn && same(got,hello,hn));
    CHECK(37,agent_gets(g,"{\"type\":\"scan-all\"}",5000));
    /* Made through FUSE: a scan once quiet. */
    CHECK(40,!spit(MOUNT "/0/Download/a.txt","one"));
    CHECK(41,agent_gets(g,SCAN("0/Download/a.txt"),WAIT_MS));
    /* Renamed through FUSE: the old name deleted, the new one scanned (by name order). */
    CHECK(42,!grename(MOUNT "/0/Download/a.txt",MOUNT "/0/Download/b.txt"));
    CHECK(43,agent_gets(g,DELETE("0/Download/a.txt"),WAIT_MS));
    CHECK(44,agent_gets(g,SCAN("0/Download/b.txt"),WAIT_MS));
    /* Written to the lower itself (MediaProvider's own path): nothing. */
    CHECK(45,!spit(LOWER "/0/Download/c.txt","lower"));
    CHECK(46,readable(g,2500)==0);
    /* Truncated through the bind: a scan. */
    CHECK(47,!gc(truncate,BIND "/0/Download/b.txt",1,0,0));
    CHECK(48,agent_gets(g,SCAN("0/Download/b.txt"),WAIT_MS));
    /* Removed through FUSE: a delete. */
    CHECK(49,!gunlink(MOUNT "/0/Download/b.txt"));
    CHECK(50,agent_gets(g,DELETE("0/Download/b.txt"),WAIT_MS));
    /* A name the wire cannot carry: its directory is scanned. */
    CHECK(51,!spit(MOUNT "/0/Download/q\"x.txt","q"));
    CHECK(52,agent_gets(g,SCAN("0/Download"),WAIT_MS));
    /* The App's frame in two writes, a service frame made between them: the service's
     * first, then the App's whole. */
    static const char NET[]="{\"type\":\"net\",\"up\":false}";
    n=frame(buf,NET);
    CHECK(60,s3(write,fd,buf,5)==5);
    CHECK(61,!spit(MOUNT "/0/Download/e.txt","e"));
    CHECK(62,agent_gets(g,SCAN("0/Download/e.txt"),WAIT_MS));
    CHECK(63,s3(write,fd,buf+5,(long)n-5)==(long)n-5);
    CHECK(64,agent_gets(g,NET,5000));
    CHECK(65,readable(g,300)==0);
    gclose(g);
    s1(close,fd);
    gclose(dev);
    return 0;
}
