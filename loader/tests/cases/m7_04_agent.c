/* M7-04 (docs/12 §5.2, §6.2): the guest agent's pipe, as the shell App sees it.
 * The pipe `appos.agent` has no authentication: any guest process may connect to it and
 * claim to be the agent. The service bridges it to the App's `open-pipe appos.agent` in
 * every build, but checks each guest message (appos_proto::agent): only whitelisted ones
 * reach the App, re-encoded canonically; anything else hangs that guest connection up and
 * ends the App's stream of it, and the App's control channel carries on as before.
 * This case is the App (an abstract listener, shim_service_spawn("--ctl-host=NAME")) and
 * the guest process (guest calls under the production filter, vsock CID_HOST:5000,
 * "pipe:appos.agent" + NUL, frames of a u32le length and one JSON object):
 *   m7_04_relay   hello and net-state, split anywhere and with whitespace, reach the App
 *                 as canonical JSON; the App's net / probe frames reach the guest as sent.
 *   m7_04_reject  after a good hello, each of: a type outside the whitelist (install, exec,
 *                 dns-query), a length above 1024, a length of 0, a length of 0xffffffff,
 *                 malformed JSON, an extra key, a wrong type, a NUL / LF in the payload,
 *                 trailing bytes after the object: the guest reads EOF, the App's stream
 *                 ends with nothing more than that hello, the control channel still answers,
 *                 and a well-behaved agent connecting next is handed to the App as before.
 *   m7_04_queued  a bad connection that the App has not taken yet is dropped from the
 *                 queue: the App's next open-pipe waits for the next guest, not for it.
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
/* A listener on the abstract name appos.m704.<pid>; its name in app_name. */
static long app_listen(void) {
    char *o=cat(app_name,"appos.m704.");num(o,s0(getpid));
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
/* What the agent does: vsock CID_HOST:5000, "pipe:appos.agent" and its NUL. */
static long agent_pipe(void) {
    long fd=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);
    if(fd<0) return fd;
    struct sockaddr_vm_ a={AF_VSOCK_,0,5000,2,0,{0,0,0}};
    long r=gc(connect,fd,&a,sizeof(a),0);
    if(r) { gclose(fd);return r; }
    static const char name[]="pipe:appos.agent";
    long w=gwrite(fd,name,sizeof(name));
    if(w!=(long)sizeof(name)) { gclose(fd);return w<0?w:-EIO; }
    return fd;
}
static long open_agent(long ctl,long id,long *fd) {
    char req[96],want[64],*o;
    o=cat(req,"{\"id\":");o=num(o,id);cat(o,",\"op\":\"open-pipe\",\"name\":\"appos.agent\"}");
    o=cat(want,"{\"id\":");o=num(o,id);cat(o,",\"ok\":true,\"fd\":true}");
    return ask(ctl,req,want,fd);
}
/* One frame for json with the given header length (len < 0: json's own). */
static size_t frame_n(char *out,const char *json,size_t n,long len) {
    uint32_t h=len<0?(uint32_t)n:(uint32_t)len;
    for(unsigned i=0;i<4;i++) out[i]=(char)(h>>(8*i));
    memcpy(out+4,json,n);
    return 4+n;
}
static size_t frame(char *out,const char *json) { return frame_n(out,json,slen(json),-1); }
/* The guest's frame of json, written in pieces of at most `piece` bytes. */
static long gsend(long g,const char *json,size_t piece) {
    char buf[2048];size_t n=frame(buf,json);
    for(size_t at=0;at<n;) {
        size_t k=n-at<piece?n-at:piece;
        if(gwrite(g,buf+at,(long)k)!=(long)k) return -EIO;
        at+=k;
        if(piece<n) { struct timespec t={0,5000000};s2(nanosleep,&t,0); }
    }
    return 0;
}
/* The App reads exactly the canonical frame of json. */
static int app_gets(long fd,const char *json) {
    char want[2048],got[2048];size_t n=frame(want,json);
    return xread(fd,got,(long)n,5000)==(long)n && same(got,want,n);
}
static int guest_gets(long g,const char *json) {
    char want[2048],got[2048];size_t n=frame(want,json);
    return read_all(g,got,(long)n)==(long)n && same(got,want,n);
}
static int guest_eof(long fd) {
    if(readable(fd,5000)!=1) return 0;
    char b;long r=gc(read,fd,&b,1,0);
    return r==0 || r==-EPIPE || r==-ECONNRESET;
}
/* The App's stream ended with nothing more on it. */
static int app_eof(long fd) {
    char b;
    return xread(fd,&b,1,5000)==-EPIPE;
}
/* The control channel still answers as before. */
static int ctl_alive(long ctl,long id) {
    char req[96],want[96],*o;
    o=cat(req,"{\"id\":");o=num(o,id);cat(o,",\"op\":\"open-pipe\",\"name\":\"opengles\"}");
    o=cat(want,"{\"id\":");o=num(o,id);cat(o,",\"ok\":false,\"errno\":2,\"error\":\"ENOENT\"}");
    return !ask(ctl,req,want,0);
}

#define HELLO "{\"type\":\"hello\",\"version\":7}"
#define STATE "{\"type\":\"net-state\",\"registered\":true,\"validated\":false}"

CASE(m7_04_relay) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    long fd=-1;
    CHECK(1,!app_send(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
    CHECK(2,wait_in(ctl,300)==0);
    long g=agent_pipe();CHECK(3,g>=0);
    char got[256];
    CHECK(4,!app_recv(ctl,got,sizeof(got),&fd,5000) && is(got,"{\"id\":1,\"ok\":true,\"fd\":true}") && fd>=0);
    /* Whole, then one byte at a time, then with whitespace: canonical each time. */
    CHECK(5,!gsend(g,HELLO,4096));
    CHECK(6,app_gets(fd,HELLO));
    CHECK(7,!gsend(g,STATE,1));
    CHECK(8,app_gets(fd,STATE));
    CHECK(9,!gsend(g,"{ \"validated\" : true , \"type\":\"net-state\", \"registered\":true }",7));
    CHECK(10,app_gets(fd,"{\"type\":\"net-state\",\"registered\":true,\"validated\":true}"));
    /* Two frames in one write. */
    char two[256];size_t n=frame(two,HELLO);n+=frame(two+n,STATE);
    CHECK(11,gwrite(g,two,(long)n)==(long)n);
    CHECK(12,app_gets(fd,HELLO) && app_gets(fd,STATE));
    /* The App's direction is copied as it is. */
    static const char *host[]={"{\"type\":\"net\",\"up\":true,\"metered\":false,\"mtu\":1500}",
        "{\"type\":\"probe\",\"http\":\"http://www.google.cn/generate_204\",\"https\":\"https://www.google.cn/generate_204\"}",
        "{\"type\":\"net\",\"up\":false}"};
    for(unsigned i=0;i<3;i++) {
        char buf[256];size_t k=frame(buf,host[i]);
        CHECK(20+(int)i,s3(write,fd,buf,k)==(long)k);
        CHECK(30+(int)i,guest_gets(g,host[i]));
    }
    CHECK(40,gclose(g)==0);
    CHECK(41,app_eof(fd));
    s1(close,fd);
    CHECK(42,ctl_alive(ctl,2));
    return 0;
}

/* One bad input after a good hello: guest EOF, the App's stream ends after the hello. */
static int reject_one(long ctl,long id,const char *bytes,size_t n) {
    long fd=-1;
    char req[96],*o=cat(req,"{\"id\":");o=num(o,id);cat(o,",\"op\":\"open-pipe\",\"name\":\"appos.agent\"}");
    if(app_send(ctl,req)) return 1;
    long g=agent_pipe();if(g<0) return 2;
    char got[256],want[64];
    o=cat(want,"{\"id\":");o=num(o,id);cat(o,",\"ok\":true,\"fd\":true}");
    if(app_recv(ctl,got,sizeof(got),&fd,5000) || !is(got,want) || fd<0) { gclose(g);return 3; }
    int rc=0;
    if(gsend(g,HELLO,4096)) rc=4;
    else if(!app_gets(fd,HELLO)) rc=5;
    else if(gwrite(g,bytes,(long)n)!=(long)n) rc=6;
    else if(!guest_eof(g)) rc=7;
    else if(!app_eof(fd)) rc=8;
    gclose(g);s1(close,fd);
    return rc;
}

CASE(m7_04_reject) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    static const char *json[]={
        "{\"type\":\"install\",\"apk\":\"/data/local/tmp/x.apk\"}",
        "{\"type\":\"exec\",\"cmd\":\"id\"}",
        "{\"type\":\"dns-query\",\"q\":\"AAAA\"}",
        "{\"type\":\"hello\",\"version\":7",
        "{\"type\":\"hello\",\"version\":7,\"extra\":1}",
        "{\"type\":\"hello\",\"version\":\"7\"}",
        "{\"type\":\"net-state\",\"registered\":1,\"validated\":false}",
        "{\"type\":\"hello\",\"version\":7}{}",
        "[\"hello\",7]",
        "{\"type\":\"hello\",\"version\":7,\"type\":\"hello\"}",
    };
    long id=10;
    for(unsigned i=0;i<sizeof(json)/sizeof(*json);i++) {
        char buf[256];size_t n=frame(buf,json[i]);
        int e=reject_one(ctl,id++,buf,n);
        if(e) return 100+(int)i*10+e;
    }
    /* NUL and LF inside the payload. */
    {
        char p1[]="{\"type\":\"hello\",\"version\":7}";p1[1]=0;
        char buf[256];size_t n=frame_n(buf,p1,sizeof(p1)-1,-1);
        int e=reject_one(ctl,id++,buf,n);if(e) return 300+e;
        char p2[]="{\"type\":\"hello\",\n\"version\":7}";
        n=frame_n(buf,p2,sizeof(p2)-1,-1);
        e=reject_one(ctl,id++,buf,n);if(e) return 310+e;
    }
    /* Lengths: 0, 1025 (a whole payload of it follows), 0xffffffff (header only). */
    {
        static char big[4+1025];
        for(unsigned i=0;i<1025;i++) big[4+i]=' ';
        memcpy(big+4,"{\"type\":\"hello\",\"version\":7}",28);
        big[0]=(char)(1025&255);big[1]=(char)(1025>>8);big[2]=0;big[3]=0;
        int e=reject_one(ctl,id++,big,sizeof(big));if(e) return 320+e;
        char zero[4]={0,0,0,0};
        e=reject_one(ctl,id++,zero,4);if(e) return 330+e;
        char huge[4]={(char)0xff,(char)0xff,(char)0xff,(char)0xff};
        e=reject_one(ctl,id++,huge,4);if(e) return 340+e;
    }
    /* Exactly 1024 bytes is still a message (whitespace pads the object). */
    {
        long fd=-1;
        CHECK(400,!app_send(ctl,"{\"id\":90,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
        long g=agent_pipe();CHECK(401,g>=0);
        char got[256];
        CHECK(402,!app_recv(ctl,got,sizeof(got),&fd,5000) && is(got,"{\"id\":90,\"ok\":true,\"fd\":true}") && fd>=0);
        static char full[4+1024];
        for(unsigned i=0;i<1024;i++) full[4+i]=' ';
        memcpy(full+4,"{\"type\":\"hello\",\"version\":7}",28);
        full[0]=0;full[1]=4;full[2]=0;full[3]=0;
        CHECK(403,gwrite(g,full,sizeof(full))==(long)sizeof(full));
        CHECK(404,app_gets(fd,HELLO));
        CHECK(405,gclose(g)==0);
        CHECK(406,app_eof(fd));
        s1(close,fd);
    }
    /* Nothing of it reached the App's control channel, which answers as before, and a
     * good agent after all that is handed out as the first one was. */
    CHECK(410,wait_in(ctl,200)==0);
    CHECK(411,ctl_alive(ctl,91));
    long fd=-1;
    CHECK(412,!app_send(ctl,"{\"id\":92,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
    long g=agent_pipe();CHECK(413,g>=0);
    char got[256];
    CHECK(414,!app_recv(ctl,got,sizeof(got),&fd,5000) && is(got,"{\"id\":92,\"ok\":true,\"fd\":true}") && fd>=0);
    CHECK(415,!gsend(g,STATE,4096) && app_gets(fd,STATE));
    gclose(g);s1(close,fd);
    return 0;
}

CASE(m7_04_queued) {
    long ctl,service;int r=(int)setup(&ctl,&service);if(r) return r;
    /* A guest that connects before the App asks and sends a bad message. */
    long bad=agent_pipe();CHECK(1,bad>=0);
    CHECK(2,!gsend(bad,"{\"type\":\"install\"}",4096));
    CHECK(3,guest_eof(bad));
    /* It is not handed out: the App's request waits for the next guest. */
    CHECK(4,!app_send(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"appos.agent\"}"));
    CHECK(5,wait_in(ctl,300)==0);
    long g=agent_pipe();CHECK(6,g>=0);
    char got[256];long fd=-1;
    CHECK(7,!app_recv(ctl,got,sizeof(got),&fd,5000) && is(got,"{\"id\":1,\"ok\":true,\"fd\":true}") && fd>=0);
    CHECK(8,!gsend(g,HELLO,4096) && app_gets(fd,HELLO));
    gclose(bad);gclose(g);s1(close,fd);
    /* A good guest that connected first is still handed out at once, its hello with it. */
    long early=agent_pipe();CHECK(10,early>=0);
    CHECK(11,!gsend(early,HELLO,4096));
    struct timespec t={0,200000000};s2(nanosleep,&t,0);
    fd=-1;
    CHECK(12,!open_agent(ctl,2,&fd));
    CHECK(13,app_gets(fd,HELLO));
    gclose(early);
    CHECK(14,app_eof(fd));
    s1(close,fd);
    return 0;
}
