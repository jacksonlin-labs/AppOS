/* M7-08 (docs/12 §8.4, §6.2): files between the shell App and the guest's shared volume,
 * over the control channel, from guest calls under the production filter on an instance
 * whose root is the image. As in m7_07: the lower is a tmpfs at /data with /data/media/0 as
 * MediaProvider leaves it, the FUSE view mounted by this case (vold and the daemon), the
 * guest agent on pipe:appos.agent, and this case the App on the control channel.
 *   m7_08_files  import with the App's fd: the file is in Download as the service names it,
 *                media_rw:media_rw 0660 and u:object_r:media_rw_data_file:s0 through the lower
 *                and through FUSE, its bytes the fd's (300000 of them through a memfd), and the
 *                agent is told to scan 0/Download/<name>; the same name again is "x (1).ext",
 *                the first untouched; a CJK name as it is. Refused, each with its errno and
 *                nothing written: no fd, "", ".", "..", "../a", "/etc/x", "a/b", "a\\b",
 *                control characters, ".hidden", a 256-byte name. list-dir: the volume's top
 *                ("Download" a directory), Download's files with size and mtime, a link listed
 *                as "l", a FIFO as "o", a name with a newline left out ("skipped":1); refused:
 *                "..", "/", "Download/..", "Download//x", a link to a directory outside.
 *                export: the file's bytes on a read-only fd and its size; refused: a link
 *                (ELOOP), a path through a linked directory (ELOOP), a directory and the top
 *                (EISDIR), a FIFO (EINVAL, the open does not wait), a hard link to a file
 *                outside the volume (EPERM), "../", absolute, empty components, a control
 *                character, a 256-byte component and a 4097-byte path (ENAMETOOLONG), a file
 *                that is not there (ENOENT). Last, the guest agent's pipe asking for an export
 *                is hung up (the agent wire has no such message; only the App asks).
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
#define MEMFD_CLOEXEC_ 1U
#define MS_NOSUID_ 2UL
#define MS_NODEV_ 4UL
#define MS_NOEXEC_ 8UL
#define MS_NOATIME_ 1024UL
#define MS_LAZYTIME_ (1UL<<25)
#define FUSE_FLAGS (MS_NOSUID_|MS_NODEV_|MS_NOEXEC_|MS_NOATIME_|MS_LAZYTIME_)
#define AID_MEDIA_RW 1023L
#define AID_EXT_DATA_RW 1078L
#define AID_MP 10125L
#define FUSE_INIT_ 26U
#define MOUNT "/mnt/user/0/emulated"
#define LOWER "/data/media"
#define DL LOWER "/0/Download"
#define LABEL "u:object_r:media_rw_data_file:s0"
#define BIG 300000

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

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m708.");num(o,s0(getpid));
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
static char frame_buf[8192];
/* One frame, an fd riding on it when pass >= 0. */
static long app_send_fd(long fd,const char *json,long pass) {
    uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(frame_buf)) return -E2BIG;
    memcpy(frame_buf,&n,4);memcpy(frame_buf+4,json,n-1);frame_buf[3+n]='\n';
    struct iov_ io={frame_buf,n+4};
    uint64_t control[3];memset(control,0,sizeof(control));
    struct mh_ m={0,0,&io,1,0,0,0};
    if(pass>=0) {
        unsigned char *c=(unsigned char *)control;
        unsigned long len=20;int level=SOL_SOCKET_,type=SCM_RIGHTS_,v=(int)pass;
        memcpy(c,&len,8);memcpy(c+8,&level,4);memcpy(c+12,&type,4);memcpy(c+16,&v,4);
        m.control=control;m.controllen=24;
    }
    long r;
    do r=s3(sendmsg,fd,&m,0); while(r==-EINTR_);
    return r==(long)(n+4)?0:-EIO;
}
static long app_send(long fd,const char *json) { return app_send_fd(fd,json,-1); }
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

static char reply[16384];
static long reply_fd;
static long next_id=10;
/* A request (its JSON after the id), the reply in `reply`, its fd in reply_fd. 0 or <0. */
static long ask(long ctl,const char *rest,long pass) {
    char json[6000],*o=cat(json,"{\"id\":");o=num(o,++next_id);*o++=',';cat(o,rest);
    if(reply_fd>=0) { s1(close,reply_fd);reply_fd=-1; }
    long r=app_send_fd(ctl,json,pass);
    if(r) return r;
    return app_recv(ctl,reply,sizeof(reply),&reply_fd,15000);
}
/* The reply is exactly {"id":<this>,<rest>}. */
static int replied(const char *rest) {
    char want[512],*o=cat(want,"{\"id\":");o=num(o,next_id);*o++=',';cat(o,rest);
    return is(reply,want);
}
/* The reply is the error errno / name, with no fd. */
static int refused(long errno_,const char *name) {
    char want[128],*o=cat(want,"\"ok\":false,\"errno\":");o=num(o,errno_);o=cat(o,",\"error\":\"");o=cat(o,name);cat(o,"\"}");
    return replied(want) && reply_fd<0;
}
/* The App's source: a memfd holding n bytes of a pattern seeded by k. */
static unsigned char pat(long i,int k) { return (unsigned char)((i*31+k*7+(i>>9))&255); }
static long source(long n,int k) {
    long fd=s2(memfd_create,"m708",MEMFD_CLOEXEC_);
    if(fd<0) return fd;
    static unsigned char chunk[4096];
    for(long at=0;at<n;) {
        long c=n-at<(long)sizeof(chunk)?n-at:(long)sizeof(chunk);
        for(long i=0;i<c;i++) chunk[i]=pat(at+i,k);
        if(s3(write,fd,chunk,c)!=c) { s1(close,fd);return -EIO; }
        at+=c;
    }
    s3(lseek,fd,0,0);
    return fd;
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
    reply_fd=-1;
    return *ctl<0?95:0;
}

static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gopen(const char *path,long flags,long mode) { return gc(openat,AT_FDCWD_,path,flags,mode); }
static long gmkdir(const char *path,long mode) { return gc(mkdirat,AT_FDCWD_,path,mode,0); }
static long gchown(const char *path,long uid,long gid) { return gc5(fchownat,AT_FDCWD_,path,uid,gid,0); }
static long gchmod(const char *path,long mode) { return gc(fchmodat,AT_FDCWD_,path,mode,0); }
static long gstat(const char *path,struct stat *st) { return gc(newfstatat,AT_FDCWD_,path,st,0); }
static long gmount(const char *src,const char *target,const char *type,unsigned long flags,const char *data) {
    return gc5(mount,src,target,type,flags,data);
}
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
/* The guest file at path holds exactly n bytes of pattern k. */
static int holds(const char *path,long n,int k) {
    long fd=gopen(path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    static unsigned char buf[4096];
    long at=0;
    for(;;) {
        long r=gc(read,fd,buf,sizeof(buf),0);
        if(r<0) { gclose(fd);return 0; }
        if(!r) break;
        for(long i=0;i<r;i++) if(buf[i]!=pat(at+i,k)) { gclose(fd);return 0; }
        at+=r;
    }
    gclose(fd);
    return at==n;
}
/* What a file made by the import looks like at path: the owner view and the label. */
static int imported(const char *path,long size) {
    struct stat st;
    if(gstat(path,&st) || st.st_uid!=AID_MEDIA_RW || st.st_gid!=AID_MEDIA_RW || st.st_mode!=(S_IFREG|0660) ||
       st.st_size!=size) return 0;
    char label[128];
    long n=gc(lgetxattr,path,"security.selinux",label,sizeof(label));
    return n==(long)sizeof(LABEL) && same(label,LABEL,sizeof(LABEL));
}
static long entries_in(const char *path) {
    long fd=gopen(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if(fd<0) return fd;
    static char buf[4096];
    long count=0;
    for(;;) {
        long n=gc(getdents64,fd,buf,sizeof(buf),0);
        if(n<=0) break;
        for(long at=0;at<n;) {
            unsigned short reclen;memcpy(&reclen,buf+at+16,2);
            const char *name=buf+at+19;
            if(!(name[0]=='.' && (!name[1] || (name[1]=='.' && !name[2])))) count++;
            at+=reclen;
        }
    }
    gclose(fd);
    return count;
}

static uint32_t le32(const unsigned char *b) { return (uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24; }
static void put32(unsigned char *b,uint32_t v) { for(unsigned i=0;i<4;i++) b[i]=(unsigned char)(v>>(8*i)); }

static unsigned char fuse_buf[1<<16];
/* vold's part and the daemon's (m7_07's): the lower, the mount, FUSE_INIT answered. */
static int volume(long *dev) {
    CHECK(10,!gmount("tmpfs","/data","tmpfs",0,0));
    CHECK(11,!dir_as(LOWER,AID_MEDIA_RW,AID_MEDIA_RW,0770));
    CHECK(12,!dir_as(LOWER "/0",AID_MEDIA_RW,AID_MEDIA_RW,02770));
    CHECK(13,!dir_as(DL,AID_MP,AID_MEDIA_RW,02700));
    CHECK(14,!dir_as(LOWER "/0/Android",AID_MEDIA_RW,AID_MEDIA_RW,02771));
    CHECK(15,!dir_as(LOWER "/0/Android/data",AID_MEDIA_RW,AID_EXT_DATA_RW,02771));
    CHECK(17,!gmount("tmpfs","/mnt","tmpfs",0,0));
    CHECK(18,!gmkdir("/mnt/user",0755) && !gmkdir("/mnt/user/0",0755) && !gmkdir(MOUNT,0755));
    long fd=gopen("/dev/fuse",O_RDWR|O_CLOEXEC,0);
    CHECK(19,fd>=0);
    char data[96],*o=cat(data,"fd=");o=num(o,fd);cat(o,",rootmode=40000,allow_other,user_id=0,group_id=0");
    CHECK(21,!gmount("/dev/fuse",MOUNT,"fuse",FUSE_FLAGS,data));
    long n=gc(read,fd,fuse_buf,sizeof(fuse_buf),0);
    CHECK(22,n==40+64 && le32(fuse_buf+4)==FUSE_INIT_);
    unsigned char out[16+64];
    memset(out,0,sizeof(out));
    put32(out,sizeof(out));memcpy(out+8,fuse_buf+8,8);
    put32(out+16,7);put32(out+20,36);put32(out+24,131072);put32(out+28,0x400029);
    out[32]=16;out[34]=12;put32(out+36,1U<<20);put32(out+40,1);out[44]=0;out[45]=1;
    CHECK(24,gc(write,fd,out,sizeof(out),0)==(long)sizeof(out));
    *dev=fd;
    return 0;
}

/* -- the agent (m7_07's) ---------------------------------------------------------------------- */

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
static int agent_gets(long g,const char *json,long ms) {
    char want[1100],got[1100];size_t n=frame(want,json);
    return read_all(g,got,(long)n,ms)==(long)n && same(got,want,n);
}
#define HELLO "{\"type\":\"hello\",\"version\":7}"
#define SCAN(p) "{\"type\":\"scan\",\"path\":\"" p "\"}"
#define WAIT_MS 8000

CASE(m7_08_files) {
    long ctl,dev;int r=(int)setup(&ctl);if(r) return r;
    gc(umask,0,0,0,0);
    r=volume(&dev);if(r) return r;
    /* The agent, as m7_07_media has it: the App's stream, its hello, the first scan-all. */
    CHECK(30,!app_send(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
    long g=agent_pipe();CHECK(31,g>=0);
    long astream=-1;
    CHECK(32,!app_recv(ctl,reply,sizeof(reply),&astream,5000) && is(reply,"{\"id\":1,\"ok\":true,\"fd\":true}") && astream>=0);
    char buf[512];size_t n=frame(buf,HELLO);
    CHECK(33,gc(write,g,buf,(long)n,0)==(long)n);
    CHECK(34,xread(astream,buf,(long)n,5000)==(long)n);
    CHECK(35,agent_gets(g,"{\"type\":\"scan-all\"}",5000));

    /* import: a file the size of more than one of the service's reads. */
    long src=source(BIG,1);CHECK(40,src>=0);
    CHECK(41,!ask(ctl,"\"op\":\"import\",\"name\":\"a.bin\",\"fd\":true}",src));
    CHECK(42,replied("\"ok\":true,\"name\":\"a.bin\",\"size\":300000}") && reply_fd<0);
    s1(close,src);
    CHECK(43,imported(DL "/a.bin",BIG) && holds(DL "/a.bin",BIG,1));
    CHECK(44,imported(MOUNT "/0/Download/a.bin",BIG));
    CHECK(45,agent_gets(g,SCAN("0/Download/a.bin"),WAIT_MS));
    /* The same name: " (1)", the first file as it was. */
    src=source(1000,2);CHECK(46,src>=0);
    CHECK(47,!ask(ctl,"\"op\":\"import\",\"name\":\"a.bin\",\"fd\":true}",src));
    CHECK(48,replied("\"ok\":true,\"name\":\"a (1).bin\",\"size\":1000}"));
    s1(close,src);
    CHECK(49,imported(DL "/a (1).bin",1000) && holds(DL "/a (1).bin",1000,2) && holds(DL "/a.bin",BIG,1));
    CHECK(50,agent_gets(g,SCAN("0/Download/a (1).bin"),WAIT_MS));
    src=source(5,3);CHECK(51,src>=0);
    CHECK(52,!ask(ctl,"\"op\":\"import\",\"name\":\"中文 名.jpg\",\"fd\":true}",src));
    CHECK(53,replied("\"ok\":true,\"name\":\"中文 名.jpg\",\"size\":5}"));
    CHECK(54,imported(DL "/中文 名.jpg",5));
    CHECK(55,agent_gets(g,SCAN("0/Download/中文 名.jpg"),WAIT_MS));
    /* Refused names: each its errno, nothing written. */
    static const char *const bad_names[]={
        "\"\"", "\".\"", "\"..\"", "\"../a\"", "\"/etc/x\"", "\"a/b\"", "\"a\\\\b\"", "\"a\\u0001b\"",
        "\"a\\nb\"", "\"a\\u007fb\"", "\"a\\u0085b\"", "\".hidden\"",
    };
    for(unsigned i=0;i<sizeof(bad_names)/sizeof(bad_names[0]);i++) {
        char req[256],*o=cat(req,"\"op\":\"import\",\"name\":");o=cat(o,bad_names[i]);cat(o,",\"fd\":true}");
        CHECK(60,!ask(ctl,req,src));
        CHECK(61+(int)i,refused(22,"EINVAL"));
    }
    {
        char req[400],*o=cat(req,"\"op\":\"import\",\"name\":\"");
        for(int i=0;i<256;i++) *o++='x';
        cat(o,"\",\"fd\":true}");
        CHECK(75,!ask(ctl,req,src));
        CHECK(76,refused(36,"ENAMETOOLONG"));
    }
    CHECK(77,!ask(ctl,"\"op\":\"import\",\"name\":\"nofd\"}",-1) && refused(22,"EINVAL"));
    s1(close,src);
    CHECK(78,entries_in(DL)==3);
    CHECK(79,readable(g,1500)==0);

    /* The guest's own furniture: a link out, a directory link out, a FIFO, a hard link to a
     * file outside the volume, a name with a newline. */
    CHECK(80,!spit("/data/secret.txt","secret"));
    CHECK(81,!gmkdir("/data/outside",0755) && !spit("/data/outside/f.txt","out"));
    CHECK(82,!gc(symlinkat,"/data/secret.txt",AT_FDCWD_,DL "/ln",0));
    CHECK(83,!gc(symlinkat,"/data/outside",AT_FDCWD_,LOWER "/0/out",0));
    CHECK(84,!gc(mknodat,AT_FDCWD_,DL "/fifo",S_IFIFO|0600,0));
    /* M7-12: an Android host denies the App domain the link permission on its own files
     * (avc: denied { link } ... app_data_file), so on a device the guest cannot make the hard
     * link at all and the case drops what follows from it. Any other error still fails, and
     * the x86_64 build (no Android host) still has to make the link and see it refused. */
    long hl=gc5(linkat,AT_FDCWD_,"/data/secret.txt",AT_FDCWD_,DL "/hl",0);
#if defined(__x86_64__)
    CHECK(85,!hl);
#else
    CHECK(85,!hl || hl==-EACCES || hl==-EPERM);
#endif
    if(hl) {
        char line[160],*o=cat(line,"{\"check\":\"m7_08_files\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"host_link\":");
        o=num(o,hl);o=cat(o,"}}\n");
        s3(write,1,line,o-line);
    }
    CHECK(86,!spit(DL "/bad\nname","x"));

    /* list-dir */
    CHECK(90,!ask(ctl,"\"op\":\"list-dir\",\"path\":\"\"}",-1) && reply_fd<0);
    CHECK(91,has(reply,"\"ok\":true,\"path\":\"\",\"entries\":[") && has(reply,"{\"name\":\"Download\",\"type\":\"d\"}") &&
             has(reply,"{\"name\":\"out\",\"type\":\"l\"}") && has(reply,"\"more\":false,\"skipped\":0}"));
    CHECK(92,!ask(ctl,"\"op\":\"list-dir\",\"path\":\"Download\"}",-1));
    CHECK(93,has(reply,"{\"name\":\"a.bin\",\"type\":\"f\",\"size\":300000,\"mtime\":") &&
             has(reply,"{\"name\":\"ln\",\"type\":\"l\"}") && has(reply,"{\"name\":\"fifo\",\"type\":\"o\"}") &&
             (hl || has(reply,"{\"name\":\"hl\",\"type\":\"f\",\"size\":6,")) && has(reply,"\"more\":false,\"skipped\":1}") &&
             !has(reply,"bad"));
    static const struct { const char *path; long e; const char *name; } bad_lists[]={
        {"..",22,"EINVAL"}, {"/",22,"EINVAL"}, {"Download/..",22,"EINVAL"}, {"Download//x",22,"EINVAL"},
        {"Download/",22,"EINVAL"}, {"out",40,"ELOOP"}, {"Download/ln",40,"ELOOP"}, {"Download/a.bin",20,"ENOTDIR"},
        {"nope",2,"ENOENT"},
    };
    for(unsigned i=0;i<sizeof(bad_lists)/sizeof(bad_lists[0]);i++) {
        char req[256],*o=cat(req,"\"op\":\"list-dir\",\"path\":\"");o=cat(o,bad_lists[i].path);cat(o,"\"}");
        CHECK(100,!ask(ctl,req,-1));
        CHECK(101+(int)i,refused(bad_lists[i].e,bad_lists[i].name));
    }

    /* export */
    CHECK(120,!ask(ctl,"\"op\":\"export\",\"path\":\"Download/a.bin\"}",-1));
    CHECK(121,replied("\"ok\":true,\"fd\":true,\"name\":\"a.bin\",\"size\":300000}") && reply_fd>=0);
    {
        static unsigned char got[4096];long at=0;
        for(;;) {
            long k=s3(read,reply_fd,got,sizeof(got));
            CHECK(122,k>=0);
            if(!k) break;
            for(long i=0;i<k;i++) CHECK(123,got[i]==pat(at+i,1));
            at+=k;
        }
        CHECK(124,at==BIG);
        CHECK(125,s3(write,reply_fd,"x",1)<0);   /* read-only */
    }
    static const struct { const char *path; long e; const char *name; } bad_exports[]={
        {"Download/ln",40,"ELOOP"}, {"out/f.txt",40,"ELOOP"}, {"Download",21,"EISDIR"}, {"",21,"EISDIR"},
        {"Download/fifo",22,"EINVAL"}, {"Download/hl",1,"EPERM"}, {"../secret.txt",22,"EINVAL"},
        {"Download/../../secret.txt",22,"EINVAL"}, {"/data/secret.txt",22,"EINVAL"}, {"Download//a.bin",22,"EINVAL"},
        {"Download/a\\u0001",22,"EINVAL"}, {"Download\\\\a.bin",22,"EINVAL"}, {"Download/nope",2,"ENOENT"},
    };
    for(unsigned i=0;i<sizeof(bad_exports)/sizeof(bad_exports[0]);i++) {
        if(hl && is(bad_exports[i].path,"Download/hl")) continue;
        char req[256],*o=cat(req,"\"op\":\"export\",\"path\":\"");o=cat(o,bad_exports[i].path);cat(o,"\"}");
        CHECK(130,!ask(ctl,req,-1));
        CHECK(131+(int)i,refused(bad_exports[i].e,bad_exports[i].name));
    }
    {
        char req[5000],*o=cat(req,"\"op\":\"export\",\"path\":\"Download/");
        for(int i=0;i<256;i++) *o++='y';
        cat(o,"\"}");
        CHECK(150,!ask(ctl,req,-1) && refused(36,"ENAMETOOLONG"));
        o=cat(req,"\"op\":\"export\",\"path\":\"");
        for(int i=0;i<2049;i++) { *o++='z';*o++='/'; }
        cat(o-1,"\"}");
        CHECK(151,!ask(ctl,req,-1) && refused(36,"ENAMETOOLONG"));
    }

    /* The guest cannot ask: an export on the agent's pipe hangs that pipe up, the App's
     * stream of it ends, and nothing else reaches the App. */
    n=frame(buf,"{\"type\":\"export\",\"path\":\"Download/a.bin\"}");
    CHECK(160,gc(write,g,buf,(long)n,0)==(long)n);
    CHECK(161,readable(g,5000)==1 && gc(read,g,buf,sizeof(buf),0)==0);
    CHECK(162,wait_in(astream,5000)==1 && s3(read,astream,buf,sizeof(buf))==0);
    CHECK(163,wait_in(ctl,1000)==0);
    if(reply_fd>=0) s1(close,reply_fd);
    s1(close,astream);
    gclose(g);
    gclose(dev);
    return 0;
}
