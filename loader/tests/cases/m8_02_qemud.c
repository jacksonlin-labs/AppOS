/* M8-02 (docs/12 §11.4, §6.2): the accelerometer bridge, exercised as the shell App on the one
 * side and as the guest's ranchu sensors HAL on the other (pipe:qemud:sensors over vsock
 * CID_HOST:5000, qemud frames: four hex digits of length, then the payload).
 *   m8_02_qemud   no `sensors` message from the App: list-sensors is 0 and set: tells it nothing;
 *                 after {"event":"sensors","available":["acceleration"]} a new channel gets
 *                 mask 1, set:acceleration:1 / set-delay: become sensor-ctl events (changes
 *                 only, delay clamped to 10..1000), the App's samples become exact
 *                 acceleration:x:y:z frames, bad samples and bad guest commands change nothing,
 *                 :0 and the channel's close say off.
 * The case starts a fresh service and creates no guest files. */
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
/* A listener on the abstract name appos.m802q.<pid>; its name in app_name. */
static long app_listen(void) {
    char *o=cat(app_name,"appos.m802q.");num(o,s0(getpid));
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
/* -- qemud frames, guest side ------------------------------------------------------------- */

static const char HEX[]="0123456789abcdef";
static long qsend(long g,const char *payload) {
    char buf[300];size_t n=slen(payload);
    if(n>255) return -E2BIG;
    for(int i=0;i<4;i++) buf[i]=HEX[(n>>(4*(3-i)))&15];
    memcpy(buf+4,payload,n);
    return gwrite(g,buf,(long)(4+n))==(long)(4+n)?0:-EIO;
}
/* One frame from the service: its payload is want. */
static int qgot(long g,const char *want) {
    char head[4],body[300];
    if(read_all(g,head,4)!=4) return 0;
    long n=0;
    for(int i=0;i<4;i++) {
        char c=head[i];int v=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;
        if(v<0) return 0;
        n=n*16+v;
    }
    if(n!=(long)slen(want) || n>=(long)sizeof(body)) return 0;
    if(n && read_all(g,body,n)!=n) return 0;
    return same(body,want,(size_t)n);
}
/* The HAL's start: time:, list-sensors, and the mask it reads back. */
static int hal_start(long g,const char *mask) {
    return !qsend(g,"time:123456789") && !qsend(g,"list-sensors") && qgot(g,mask);
}

/* -- the App's side: events ------------------------------------------------------------------ */

/* The next frame on the control channel is exactly want (within 5 s). */
static int app_got(long ctl,const char *want) {
    char got[512];long fd=-1;
    if(app_recv(ctl,got,sizeof(got),&fd,5000)) return 0;
    if(fd>=0) { s1(close,fd);return 0; }
    return is(got,want);
}
/* Nothing on the control channel for ms. */
static int app_quiet(long ctl,long ms) { return wait_in(ctl,ms)==0; }
static long sample(long ctl,long x,long y,long z,long t) {
    char j[200];char *o=cat(j,"{\"id\":0,\"event\":\"sensor\",\"type\":\"acceleration\",\"x\":");
    o=num(o,x);o=cat(o,",\"y\":");o=num(o,y);o=cat(o,",\"z\":");o=num(o,z);o=cat(o,",\"t\":");o=num(o,t);cat(o,"}");
    return app_send(ctl,j);
}
#define ON(ms) "{\"id\":0,\"event\":\"sensor-ctl\",\"sensors\":[\"acceleration\"],\"delay-ms\":" ms "}"
#define OFF(ms) "{\"id\":0,\"event\":\"sensor-ctl\",\"sensors\":[],\"delay-ms\":" ms "}"
#define HAS "{\"id\":0,\"event\":\"sensors\",\"available\":[\"acceleration\"]}"

CASE(m8_02_qemud) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    CHECK(1,ctl>=0 && service>0);
    /* Before the App says it has one: the old behaviour exactly. */
    long g=vsock_pipe("qemud","sensors");CHECK(2,g>=0);
    CHECK(3,hal_start(g,"0"));
    CHECK(4,!qsend(g,"set:acceleration:1") && !qsend(g,"set-delay:66"));
    CHECK(5,app_quiet(ctl,300));
    CHECK(6,!sample(ctl,0,9806650,0,1));
    CHECK(7,readable(g,300)==0);
    CHECK(8,!gclose(g));
    /* The App has an accelerometer: a new channel (the next boot's HAL) is offered it. */
    CHECK(10,!app_send(ctl,HAS));
    g=vsock_pipe("qemud","sensors");CHECK(11,g>=0);
    CHECK(12,hal_start(g,"1"));
    CHECK(13,!qsend(g,"set-delay:1000"));
    CHECK(14,app_quiet(ctl,300));               /* off at first: nothing to say */
    CHECK(15,!qsend(g,"set:acceleration:1"));
    CHECK(16,app_got(ctl,ON("1000")));
    CHECK(17,!qsend(g,"set:acceleration:1"));
    CHECK(18,app_quiet(ctl,300));               /* changes only */
    CHECK(19,!qsend(g,"set-delay:66"));
    CHECK(20,app_got(ctl,ON("66")));
    CHECK(21,!qsend(g,"set-delay:1"));
    CHECK(22,app_got(ctl,ON("10")));            /* clamped to the HAL's minDelay */
    /* Samples, exact lines. */
    CHECK(30,!sample(ctl,0,9806650,0,1000));
    CHECK(31,qgot(g,"acceleration:0.000000:9.806650:0.000000"));
    CHECK(32,!sample(ctl,-9806650,-1,39300000,2000));
    CHECK(33,qgot(g,"acceleration:-9.806650:-0.000001:39.300000"));
    /* Bad samples go nowhere; the channel goes on. */
    CHECK(34,!sample(ctl,39300001,0,0,3000));
    CHECK(35,!app_send(ctl,"{\"id\":0,\"event\":\"sensor\",\"type\":\"gyroscope\",\"x\":0,\"y\":0,\"z\":0,\"t\":1}"));
    CHECK(36,!app_send(ctl,"{\"id\":0,\"event\":\"sensor\",\"type\":\"acceleration\",\"x\":0.5,\"y\":0,\"z\":0,\"t\":1}"));
    CHECK(37,readable(g,300)==0);
    /* Bad guest commands change nothing and are not answered. */
    CHECK(40,!qsend(g,"set:acceleration:7") && !qsend(g,"set-delay:-5") && !qsend(g,"set-delay:abc")
             && !qsend(g,"set:gyroscope:1") && !qsend(g,"set:acceleration:"));
    CHECK(41,app_quiet(ctl,300));
    CHECK(42,readable(g,300)==0);
    /* Off: told, and samples stop. */
    CHECK(50,!qsend(g,"set:acceleration:0"));
    CHECK(51,app_got(ctl,OFF("10")));
    CHECK(52,!sample(ctl,1,2,3,4000));
    CHECK(53,readable(g,300)==0);
    /* On again, then the HAL goes away: off. */
    CHECK(60,!qsend(g,"set:acceleration:1"));
    CHECK(61,app_got(ctl,ON("10")));
    CHECK(62,!gclose(g));
    CHECK(63,app_got(ctl,OFF("10")));
    return 0;
}
