/* M6-11 (docs/12 §11.1, §6.2): host clipboard frames, exercised as the shell App.
 * An abstract listener accepts shim_service_spawn("--ctl-host=NAME"); the App asks
 * open-pipe clipboard and receives an immediate ok plus SCM_RIGHTS fd. Guest calls
 * use the production syscall filter and vsock CID_HOST:5000, pipe:clipboard + NUL.
 *   m6_11_sink   no App stream: guest frames are dropped and the pipe stays open.
 *   m6_11_relay  exact UTF-8 frames both ways, one-shot echo suppression, fragmented
 *                headers/payloads, reconnect with only the latest pending App frame.
 *   m6_11_bounds bad lengths close only their side; reopen replaces the old App fd;
 *                oversized App frames are streamed away, and App EOF restores Sink.
 * Each CASE starts a fresh service and creates no guest files. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define EINTR_ 4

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

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
/* A listener on the abstract name appos.m611.<pid>; its name in app_name. */
static long app_listen(void) {
    char *o=cat(app_name,"appos.m611.");num(o,s0(getpid));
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
static long app_accept(long s,long ms) {
    if(wait_in(s,ms)!=1) return -ETIMEDOUT;
    return s4(accept4,s,0,0,SOCK_CLOEXEC_);
}
static long peer(long fd,struct cred_ *c) {
    uint32_t len=sizeof(*c);
    return s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,c,&len);
}
/* One frame: JSON (without its LF) in out. */
static long app_send(long fd,const char *json) {
    char buf[512];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    return s3(write,fd,buf,n+4)==(long)(n+4)?0:-EIO;
}
/* Bytes with any fd that rides on them; the last fd in *got. */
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
/* One frame within ms: its JSON (no LF) in out, its fd in *fd (-1: none). 0 on success. */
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
/* A request and its reply; 0 when the reply's JSON is `want` and an fd came iff wanted. */
static long ask(long ctl,const char *req,const char *want,long *fd) {
    char got[512];long rfd=-1;
    if(app_send(ctl,req)) return 1;
    long r=app_recv(ctl,got,sizeof(got),&rfd,5000);
    if(r) return 2;
    if(!is(got,want)) { if(rfd>=0) s1(close,rfd);return 3; }
    if(fd) { if(rfd<0) return 4;*fd=rfd; }
    else if(rfd>=0) { s1(close,rfd);return 5; }
    return 0;
}

/* The service's connection and its hello: {"id":0,"event":"hello","version":1,"pid":P}. */
static long app_attach(long listener,long *service) {
    long c=app_accept(listener,10000);
    if(c<0) return c;
    struct cred_ cr;
    if(peer(c,&cr) || cr.uid!=(uint32_t)s0(getuid) || cr.pid<=0) { s1(close,c);return -EACCES; }
    char got[256],want[96];long fd=-1;
    char *o=cat(want,"{\"id\":0,\"event\":\"hello\",\"version\":1,\"pid\":");o=num(o,cr.pid);cat(o,"}");
    if(app_recv(c,got,sizeof(got),&fd,5000) || fd>=0 || !is(got,want)) { s1(close,c);return -EPROTO; }
    *service=cr.pid;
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

static long setup(long *ctl,long *service) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    long l=app_listen();if(l<0) return 94;
    static char arg[80];
    cat(cat(arg,"--ctl-host="),app_name);
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    *ctl=app_attach(l,service);
    s1(close,l);
    return *ctl<0?95:0;
}

#define AF_VSOCK_ 40
#define TO_GUEST_MAX ((16UL << 20) - 5)
struct sockaddr_vm_ { uint16_t family, reserved; uint32_t port, cid; uint8_t flags, zero[3]; };

static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gwrite(long fd,const void *buf,long n) { return gc(write,fd,buf,n,0); }
static long readable(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=gc6(ppoll,&p,1,&t,0,8,0); while(r==-EINTR_);
    if(r<0) return r;
    return r==1 && (p.revents&(POLLIN|POLLHUP|POLLERR))?1:0;
}
static long read_all(long fd,char *buf,long n) {
    long got=0;
    while(got<n) {
        if(readable(fd,5000)!=1) return -ETIMEDOUT;
        long r=gc(read,fd,buf+got,n-got,0);
        if(r==-EINTR_ || r==-EAGAIN) continue;
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}
static long vsock_pipe(const char *ns,const char *name) {
    long fd=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);
    if(fd<0) return fd;
    struct sockaddr_vm_ a={AF_VSOCK_,0,5000,2,0,{0,0,0}};
    long r=gc(connect,fd,&a,sizeof(a),0);
    if(r) { gclose(fd);return r; }
    char buf[128]="pipe:";size_t n=5;
    if(ns) { memcpy(buf+n,ns,slen(ns));n+=slen(ns);buf[n++]=':'; }
    memcpy(buf+n,name,slen(name)+1);n+=slen(name);
    long w=gwrite(fd,buf,(long)n+1);
    if(w!=(long)n+1) { gclose(fd);return w<0?w:-EIO; }
    return fd;
}
static long open_clipboard(long ctl,long *fd) {
    return ask(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"clipboard\"}",
               "{\"id\":1,\"ok\":true,\"fd\":true}",fd);
}
/* Explicit LE header, independent of text encoding. Tests compare the entire wire frame. */
static size_t frame(char *out,const char *text) {
    uint32_t n=(uint32_t)slen(text);
    for(unsigned i=0;i<4;i++) out[i]=(char)(n>>(8*i));
    memcpy(out+4,text,n);
    return 4+n;
}
static long send_frame(long fd,const char *text,int guest) {
    char buf[256];size_t n=frame(buf,text);
    long w=guest?gwrite(fd,buf,(long)n):s3(write,fd,buf,n);
    return w==(long)n?0:-EIO;
}
static int receive_frame(long fd,const char *text,int guest) {
    char want[256],got[256];size_t n=frame(want,text);
    long r=guest?read_all(fd,got,(long)n):xread(fd,got,(long)n,5000);
    return r==(long)n && same(got,want,n);
}
static long fragmented(long fd,const char *text,int guest) {
    char buf[256];size_t n=frame(buf,text),half=(n-4)/2;
    size_t ends[]={2,4,4+half,n},start=0;
    for(unsigned i=0;i<4;i++) {
        size_t count=ends[i]-start;
        long r=guest?gwrite(fd,buf+start,(long)count):s3(write,fd,buf+start,count);
        if(r!=(long)count) return -EIO;
        start=ends[i];
        /* Force distinct deliveries, rather than relying on stream write boundaries. */
        struct timespec t={0,10000000};s2(nanosleep,&t,0);
    }
    return 0;
}
static int guest_eof(long fd) {
    if(readable(fd,5000)!=1) return 0;
    char b;long r=gc(read,fd,&b,1,0);
    return r==0 || r==-EPIPE || r==-ECONNRESET;
}

CASE(m6_11_sink) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    CHECK(1,ctl>=0 && service>0);
    long g=vsock_pipe(0,"clipboard");CHECK(2,g>=0);
    CHECK(3,!send_frame(g,"sink-one",1));
    CHECK(4,readable(g,300)==0);
    CHECK(5,!send_frame(g,"sink-two",1));
    CHECK(6,readable(g,300)==0);
    CHECK(7,!gclose(g));
    return 0;
}

CASE(m6_11_relay) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    long app=-1;
    /* This reply arrives before there is any guest connection. */
    CHECK(1,!open_clipboard(ctl,&app) && app>=0);
    long g=vsock_pipe(0,"clipboard");CHECK(2,g>=0);
    CHECK(3,!send_frame(g,"剪贴板测试 m6_11",1));
    CHECK(4,receive_frame(app,"剪贴板测试 m6_11",0));
    CHECK(5,!send_frame(app,"h2g-1",0));
    CHECK(6,receive_frame(g,"h2g-1",1));
    CHECK(7,!send_frame(g,"h2g-1",1));
    CHECK(8,wait_in(app,300)==0);
    CHECK(9,!send_frame(g,"h2g-1",1));
    CHECK(10,receive_frame(app,"h2g-1",0));
    CHECK(11,!send_frame(app,"h2g-1",0));
    CHECK(12,readable(g,300)==0);
    CHECK(13,!fragmented(g,"guest-fragments",1));
    CHECK(14,receive_frame(app,"guest-fragments",0));
    CHECK(15,!fragmented(app,"app-fragments",0));
    CHECK(16,receive_frame(g,"app-fragments",1));
    CHECK(17,!gclose(g));
    /* Let the close reach the reactor before exercising disconnected latest-wins. */
    CHECK(18,wait_in(app,300)==0);
    CHECK(19,!send_frame(app,"h2g-pending-1",0));
    CHECK(20,!send_frame(app,"h2g-pending-2",0));
    CHECK(21,wait_in(app,300)==0);
    g=vsock_pipe(0,"clipboard");CHECK(22,g>=0);
    CHECK(23,receive_frame(g,"h2g-pending-2",1));
    CHECK(24,readable(g,300)==0);
    CHECK(25,!gclose(g));
    s1(close,app);
    return 0;
}

CASE(m6_11_bounds) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    long app=-1;CHECK(1,!open_clipboard(ctl,&app));
    long g=vsock_pipe(0,"clipboard");CHECK(2,g>=0);
    static const unsigned char bad_guest[4]={255,255,255,255};
    CHECK(3,gwrite(g,bad_guest,4)==4);
    CHECK(4,guest_eof(g));
    gclose(g);
    g=vsock_pipe(0,"clipboard");CHECK(5,g>=0);
    CHECK(6,!send_frame(app,"after-guest-bad",0));
    CHECK(7,receive_frame(g,"after-guest-bad",1));
    static const unsigned char bad_app[4]={251,255,255,255};
    CHECK(8,s3(write,app,bad_app,4)==4);
    char b;
    CHECK(9,xread(app,&b,1,5000)==-EPIPE);
    s1(close,app);
    CHECK(10,!open_clipboard(ctl,&app));
    CHECK(11,!send_frame(g,"after-app-bad",1));
    CHECK(12,receive_frame(app,"after-app-bad",0));
    CHECK(13,!send_frame(app,"new-app-link",0));
    CHECK(14,receive_frame(g,"new-app-link",1));
    long second=-1;
    CHECK(15,!open_clipboard(ctl,&second));
    CHECK(16,xread(app,&b,1,5000)==-EPIPE);
    s1(close,app);app=second;
    CHECK(17,!send_frame(g,"after-replace",1));
    CHECK(18,receive_frame(app,"after-replace",0));
    CHECK(19,!send_frame(app,"replacement-ok",0));
    CHECK(20,receive_frame(g,"replacement-ok",1));
    /* TO_GUEST_MAX+1 == 16 MiB - 4: skip every payload byte without buffering it. */
    uint32_t n=TO_GUEST_MAX+1;char header[4];
    for(unsigned i=0;i<4;i++) header[i]=(char)(n>>(8*i));
    CHECK(21,s3(write,app,header,4)==4);
    static const char zeros[65536]={0};
    for(uint32_t sent=0;sent<n;) {
        size_t k=n-sent;if(k>sizeof(zeros)) k=sizeof(zeros);
        long w=s3(write,app,zeros,k);
        if(w==-EINTR_) continue;
        CHECK(22,w>0);sent+=(uint32_t)w;
    }
    CHECK(23,readable(g,500)==0);
    CHECK(24,!send_frame(app,"after-oversized",0));
    CHECK(25,receive_frame(g,"after-oversized",1));
    s1(close,app);
    /* EOF ends only the App link; the guest is still a working Sink. */
    CHECK(26,readable(g,300)==0);
    CHECK(27,!send_frame(g,"sink-after-app-eof",1));
    CHECK(28,readable(g,300)==0);
    CHECK(29,!open_clipboard(ctl,&app));
    CHECK(30,wait_in(app,300)==0); /* no replay of a sunk frame */
    CHECK(31,!send_frame(g,"reopened-guest",1));
    CHECK(32,receive_frame(app,"reopened-guest",0));
    CHECK(33,!send_frame(app,"reopened-app",0));
    CHECK(34,receive_frame(g,"reopened-app",1));
    CHECK(35,!gclose(g));
    s1(close,app);
    return 0;
}
