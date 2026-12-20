/* M7-05 (docs/12 §5.4, §4.3, §6.2): the guest's DNS server 10.0.2.3:53, answered by the
 * host's system resolver through the shell App.
 * A guest query to 10.0.2.3:53, over UDP or TCP, reaches no network: the service checks it
 * (appos_proto::dns) and hands it to the App over the control channel as
 *   {"id":N,"op":"dns-query","q":"<base64 of the query>"}
 * and the App answers {"id":N,"ok":true,"a":"<base64 of the answer>"} (or an error reply),
 * which the guest gets with its own ID; over UDP from 10.0.2.3:53, cut to a TC answer when
 * longer than the client's limit. No answer, an error, a bad answer: SERVFAIL. A query
 * that is no proper query: FORMERR, or nothing, and never to the App. The service exists
 * only while the outbound gate is open and an App is attached.
 * This case is the App (an abstract listener, shim_service_spawn("--ctl-host=NAME ...")) and
 * the guest process (guest calls under the production filter):
 *   m7_05_shut  the gate shut: UDP sendto and connect, TCP connect to 10.0.2.3:53 are
 *               ENETUNREACH and the App is asked nothing.
 *   m7_05_udp   the gate open, the App answering with bytes of its own: the query reaches
 *               the App byte for byte; the answer comes back with the query's ID from
 *               10.0.2.3:53 (sendto / recvfrom, and connect / write / read); the App's error,
 *               a bad answer, no answer within the service's wait: SERVFAIL; an answer above
 *               512 bytes: TC; two questions: FORMERR, the App asked nothing; a response sent
 *               to the server: dropped; another port of 10.0.2.3: ECONNREFUSED.
 *   m7_05_tcp   the gate open: connect is at once, getpeername 10.0.2.3:53; two queries in
 *               one write, split in two, answered in turn, a 2000-byte answer whole; a
 *               length above 1024 closes the connection; another port: ECONNREFUSED.
 *   m7_05_host  as this run's App launched instances (APPOS_OUTBOUND_OPEN): shut, as
 *               m7_05_shut, and the App gave no resolver hook (APPOS_TEST_HOSTDNS); open
 *               (a device's debug test run), the App's own answers: every dns-query of the
 *               service is handed to the App's hook (com.jacksonlin.labs.appos.HostNet, the same code that
 *               answers the resident instance, DnsResolver.rawQuery on the phone's default
 *               network), and for each name the addresses the guest gets over UDP and over
 *               TCP are those the phone answers the hook directly just before or just after
 *               (up to 3 tries: a resolver may rotate them), with the same rcode. When the
 *               phone itself cannot resolve, an info row says so and the case ends with 77.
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
#define AF_INET_ 2
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_DOMAIN_ 39
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define EINTR_ 4
#define EPH_LOW 32768
#define EPH_HIGH 60999
#define UNREACHABLE 77
/* appos_proto::dns: the service waits TIMEOUT_MS + 1500 for the App. */
#define SERVICE_WAIT_MS 6500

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
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static uint64_t ms_now(void) {
    struct timespec t;s2(clock_gettime,1,&t);
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static void nap(long ms) { struct timespec t={ms/1000,(ms%1000)*1000000};s2(nanosleep,&t,0); }

/* -- base64 (the control channel's, strict) ----------------------------------------------- */

static const char B64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static char *b64enc(char *o,const uint8_t *p,size_t n) {
    for(size_t i=0;i<n;i+=3) {
        uint32_t v=(uint32_t)p[i]<<16|(i+1<n?(uint32_t)p[i+1]<<8:0)|(i+2<n?p[i+2]:0);
        *o++=B64[v>>18&63];*o++=B64[v>>12&63];
        *o++=i+1<n?B64[v>>6&63]:'=';*o++=i+2<n?B64[v&63]:'=';
    }
    *o=0;return o;
}
static int b64val(char c) {
    for(int i=0;i<64;i++) if(B64[i]==c) return i;
    return -1;
}
/* Decoded length, or -1. */
static long b64dec(const char *s,size_t n,uint8_t *out,size_t cap) {
    if(n%4) return -1;
    size_t o=0;
    for(size_t i=0;i<n;i+=4) {
        int v[4];int pad=0;
        for(int k=0;k<4;k++) {
            if(s[i+k]=='=' && i+4==n && k>=2) { v[k]=0;pad++;continue; }
            if(pad) return -1;
            v[k]=b64val(s[i+k]);if(v[k]<0) return -1;
        }
        uint32_t w=(uint32_t)v[0]<<18|(uint32_t)v[1]<<12|(uint32_t)v[2]<<6|(uint32_t)v[3];
        uint8_t b[3]={(uint8_t)(w>>16),(uint8_t)(w>>8),(uint8_t)w};
        for(int k=0;k<3-pad;k++) { if(o>=cap) return -1;out[o++]=b[k]; }
    }
    return (long)o;
}

/* -- DNS messages -------------------------------------------------------------------------- */

/* A query for name (type), RD set: its length. */
static size_t mkquery(uint8_t *q,uint16_t id,const char *name,uint16_t type) {
    size_t n=0;
    q[n++]=(uint8_t)(id>>8);q[n++]=(uint8_t)id;q[n++]=0x01;q[n++]=0;
    q[n++]=0;q[n++]=1;for(int i=0;i<6;i++) q[n++]=0;
    const char *p=name;
    while(*p) {
        size_t k=0;while(p[k] && p[k]!='.') k++;
        q[n++]=(uint8_t)k;memcpy(q+n,p,k);n+=k;p+=k;
        if(*p=='.') p++;
    }
    q[n++]=0;q[n++]=(uint8_t)(type>>8);q[n++]=(uint8_t)type;q[n++]=0;q[n++]=1;
    return n;
}
/* An answer to q (its question) with `records` A records 192.0.2.x, under ID `id`. */
static size_t mkanswer(uint8_t *a,const uint8_t *q,size_t qn,uint16_t id,unsigned records) {
    memcpy(a,q,qn);
    a[0]=(uint8_t)(id>>8);a[1]=(uint8_t)id;a[2]=0x81;a[3]=0x80;
    a[6]=(uint8_t)(records>>8);a[7]=(uint8_t)records;
    size_t n=qn;
    for(unsigned i=0;i<records;i++) {
        static const uint8_t rr[12]={0xc0,0x0c,0,1,0,1,0,0,0,60,0,4};
        memcpy(a+n,rr,12);n+=12;
        a[n++]=192;a[n++]=0;a[n++]=(uint8_t)(2+i/250);a[n++]=(uint8_t)(1+i%250);
    }
    return n;
}
static int rcode(const uint8_t *a) { return a[3]&15; }
static unsigned u16at(const uint8_t *p) { return (unsigned)p[0]<<8|p[1]; }
static long skip_name(const uint8_t *a,size_t n,size_t at) {
    while(at<n) {
        uint8_t l=a[at];
        if((l&0xc0)==0xc0) return at+2<=n?(long)(at+2):-1;
        if(l&0xc0) return -1;
        at+=1+l;
        if(!l) return (long)at;
    }
    return -1;
}
/* The A records of an answer, sorted, in ips (at most cap); their count, -1 if malformed. */
static int a_set(const uint8_t *a,size_t n,uint32_t *ips,int cap) {
    if(n<12) return -1;
    unsigned qd=u16at(a+4),an=u16at(a+6);
    long at=12;
    for(unsigned i=0;i<qd;i++) { at=skip_name(a,n,(size_t)at);if(at<0 || (size_t)at+4>n) return -1;at+=4; }
    int k=0;
    for(unsigned i=0;i<an;i++) {
        at=skip_name(a,n,(size_t)at);if(at<0 || (size_t)at+10>n) return -1;
        unsigned type=u16at(a+at),len=u16at(a+at+8);at+=10;
        if((size_t)at+len>n) return -1;
        if(type==1 && len==4 && k<cap) ips[k++]=(uint32_t)a[at]<<24|(uint32_t)a[at+1]<<16|(uint32_t)a[at+2]<<8|a[at+3];
        at+=len;
    }
    for(int i=1;i<k;i++) for(int j=i;j>0 && ips[j-1]>ips[j];j--) { uint32_t t=ips[j];ips[j]=ips[j-1];ips[j-1]=t; }
    return k;
}

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };
struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m705.");num(o,s0(getpid));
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
/* One frame of json (no LF). */
static long app_send(long fd,const char *json) {
    static char buf[40000];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    for(uint32_t at=0;at<n+4;) {
        long w=s3(write,fd,buf+at,n+4-at);
        if(w==-EINTR_) continue;
        if(w<=0) return -EIO;
        at+=(uint32_t)w;
    }
    return 0;
}
static long recv_some(long fd,char *buf,unsigned long n) {
    uint64_t control[8];
    struct iov_ io={buf,n};
    struct mh_ m={0,0,&io,1,control,sizeof(control),0};
    long r;
    do r=s3(recvmsg,fd,&m,MSG_CMSG_CLOEXEC_); while(r==-EINTR_);
    if(r>0 && m.controllen) return -EPROTO;     /* no fd rides on any frame here */
    return r;
}
/* One frame within ms: its JSON (no LF) in out. 0 on success. */
static long app_recv(long fd,char *out,unsigned cap,long ms) {
    char len4[4];unsigned long have=0;
    while(have<4) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_some(fd,len4+have,4-have);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    uint32_t n;memcpy(&n,len4,4);
    if(n<2 || n>=cap) return -EMSGSIZE;
    have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_some(fd,out+have,n-have);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static int starts(const char *s,const char *p) { size_t k=slen(p);return slen(s)>=k && same(s,p,k); }
/* {"id":N,...: N, or -1. */
static long json_id(const char *j) {
    if(!starts(j,"{\"id\":")) return -1;
    long v=0;const char *p=j+6;
    if(*p<'1' || *p>'9') return -1;
    while(*p>='0' && *p<='9') v=v*10+(*p++-'0');
    return *p==','?v:-1;
}
/* The string value of "key" (no escapes in base64): its start and length. */
static const char *json_str(const char *j,const char *key,size_t *len) {
    char pat[24];char *o=cat(pat,"\"");o=cat(o,key);cat(o,"\":\"");
    size_t k=slen(pat),n=slen(j);
    for(size_t i=0;i+k<=n;i++) if(same(j+i,pat,k)) {
        const char *s=j+i+k;size_t m=0;
        while(s[m] && s[m]!='"') m++;
        if(!s[m]) return 0;
        *len=m;return s;
    }
    return 0;
}

/* The service's connection and its hello. */
static long app_attach(long listener) {
    long c=app_accept(listener,10000);
    if(c<0) return c;
    struct cred_ cr;uint32_t len=sizeof(cr);
    if(s5(getsockopt,c,SOL_SOCKET_,SO_PEERCRED_,&cr,&len) || cr.uid!=(uint32_t)s0(getuid)) { s1(close,c);return -EACCES; }
    char got[256];
    if(app_recv(c,got,sizeof(got),5000) || !starts(got,"{\"id\":0,\"event\":\"hello\",")) { s1(close,c);return -EPROTO; }
    return c;
}

static char frame_in[40000];
/* The service's next dns-query within ms: exactly {"id":N,"op":"dns-query","q":"…"}; the
 * query's bytes in q, its length returned (<0: none or malformed); its id in *id. */
static long app_query(long ctl,long *id,uint8_t *q,size_t cap,long ms) {
    long r=app_recv(ctl,frame_in,sizeof(frame_in),ms);
    if(r) return r;
    *id=json_id(frame_in);
    char head[48];char *o=cat(head,"{\"id\":");o=num(o,*id);cat(o,",\"op\":\"dns-query\",\"q\":\"");
    size_t n;const char *b=json_str(frame_in,"q",&n);
    if(*id<1 || !starts(frame_in,head) || !b || b!=frame_in+slen(head) || !same(b+n,"\"}",3)) return -EPROTO;
    return b64dec(b,n,q,cap);
}
static char frame_out[40000];
static long app_answer(long ctl,long id,const uint8_t *a,size_t n) {
    char *o=cat(frame_out,"{\"id\":");o=num(o,id);o=cat(o,",\"ok\":true,\"a\":\"");o=b64enc(o,a,n);cat(o,"\"}");
    return app_send(ctl,frame_out);
}
static long app_error(long ctl,long id,long e,const char *name) {
    char *o=cat(frame_out,"{\"id\":");o=num(o,id);o=cat(o,",\"ok\":false,\"errno\":");o=num(o,e);
    o=cat(o,",\"error\":\"");o=cat(o,name);cat(o,"\"}");
    return app_send(ctl,frame_out);
}

/* -- the guest's side ---------------------------------------------------------------------- */

static long setup(int open,long *ctl) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    long l=app_listen();if(l<0) return 94;
    static char arg[96];
    char *o=cat(cat(arg,"--ctl-host="),app_name);
    if(open) cat(o," --outbound-open");
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    *ctl=app_attach(l);
    s1(close,l);
    return *ctl<0?95:0;
}

static const uint8_t DNS4[4]={10,0,2,3}, GUEST4[4]={10,0,2,15};
static struct sin dns_at(uint16_t port) { struct sin s={AF_INET_,be16(port),{10,0,2,3},{0}};return s; }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long readable(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=gc6(ppoll,&p,1,&t,0,8,0); while(r==-EINTR_);
    if(r<0) return r;
    return r==1 && (p.revents&(POLLIN|POLLHUP|POLLERR))?1:0;
}
/* One datagram within ms; its source in *from when given. */
static long grecv(long fd,uint8_t *buf,size_t cap,struct sin *from,long ms) {
    if(readable(fd,ms)!=1) return -ETIMEDOUT;
    uint32_t len=sizeof(*from);
    if(from) memset(from,0,sizeof(*from));
    return gc6(recvfrom,fd,buf,cap,0,from,from?&len:0);
}
static long read_all(long fd,uint8_t *buf,long n,long ms) {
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
/* One TCP DNS message: its length. */
static long tcp_recv(long fd,uint8_t *buf,size_t cap,long ms) {
    uint8_t l[2];
    if(read_all(fd,l,2,ms)!=2) return -EPIPE;
    long n=(long)u16at(l);
    if((size_t)n>cap || read_all(fd,buf,n,ms)!=n) return -EPIPE;
    return n;
}
static int eq(const void *a,const void *b,unsigned long n) { return same(a,b,n); }
/* What the record says getsockname (peer 0) or getpeername (1) gives. */
static int is4(long fd,int peer,const uint8_t ip[4],long port) {
    struct sin a;memset(&a,0xee,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))!=sizeof(a) || a.family!=AF_INET_ || !eq(a.addr,ip,4)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
static int unix_only(long fd) {
    int domain=-1;unsigned len=sizeof(domain);
    return !s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&domain,&len) && domain==AF_UNIX_;
}
/* A reply of the service's own for q: SERVFAIL / FORMERR shape. */
static int error_for(const uint8_t *a,long n,const uint8_t *q,size_t qn,int code) {
    return n==(long)qn && a[0]==q[0] && a[1]==q[1] && (a[2]&0x80) && rcode(a)==code &&
           u16at(a+4)==1 && u16at(a+6)==0 && eq(a+12,q+12,qn-12);
}

/* The gate shut: no route to 10.0.2.3, nothing asked of the App. */
static int shut_checks(long ctl) {
    uint8_t q[300];size_t qn=mkquery(q,0x0101,"www.example.com",1);
    struct sin d=dns_at(53);
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(10,u>=0);
    CHECK(11,gc6(sendto,u,q,qn,0,&d,sizeof(d))==-ENETUNREACH);
    CHECK(12,gc(connect,u,&d,sizeof(d),0)==-ENETUNREACH);
    long t=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(13,t>=0);
    CHECK(14,gc(connect,t,&d,sizeof(d),0)==-ENETUNREACH);
    CHECK(15,wait_in(ctl,500)==0);
    gclose(u);gclose(t);
    return 0;
}

CASE(m7_05_shut) {
    long ctl;
    int r=(int)setup(0,&ctl);if(r) return r;
    return shut_checks(ctl);
}

CASE_TIMEOUT(m7_05_udp,60) {
    long ctl;
    int r=(int)setup(1,&ctl);if(r) return r;
    static uint8_t q[600],a[2048],got[2048];
    long id;
    struct sin d=dns_at(53),from;
    /* sendto / recvfrom: byte for byte to the App, back with the query's ID from 10.0.2.3:53. */
    size_t qn=mkquery(q,0x1111,"www.example.com",1);
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,u>=0);
    CHECK(2,gc6(sendto,u,q,qn,0,&d,sizeof(d))==(long)qn);
    static uint8_t asked[2048];
    CHECK(3,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)qn && eq(asked,q,qn));
    size_t an=mkanswer(a,q,qn,0xbeef,2);
    CHECK(4,!app_answer(ctl,id,a,an));
    long n=grecv(u,got,sizeof(got),&from,5000);
    CHECK(5,n==(long)an && got[0]==0x11 && got[1]==0x11 && eq(got+2,a+2,an-2));
    CHECK(6,from.family==AF_INET_ && be16(from.port)==53 && eq(from.addr,DNS4,4));
    CHECK(7,unix_only(u));
    /* connect / write / read: the App's error is SERVFAIL. */
    long c=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(10,c>=0);
    CHECK(11,gc(connect,c,&d,sizeof(d),0)==0);
    CHECK(12,is4(c,1,DNS4,53));
    qn=mkquery(q,0x2222,"www.example.com",28);
    CHECK(13,gc(write,c,q,qn,0)==(long)qn);
    CHECK(14,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)qn);
    CHECK(15,!app_error(ctl,id,110,"ETIMEDOUT"));
    n=grecv(c,got,sizeof(got),0,5000);
    CHECK(16,error_for(got,n,q,qn,2));
    /* Above 512 bytes, no OPT: TC, the question only. */
    qn=mkquery(q,0x3333,"www.example.com",1);
    CHECK(20,gc(write,c,q,qn,0)==(long)qn);
    CHECK(21,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)qn);
    an=mkanswer(a,q,qn,0x3333,42);
    CHECK(22,an>512 && !app_answer(ctl,id,a,an));
    n=grecv(c,got,sizeof(got),0,5000);
    CHECK(23,n==(long)qn && got[0]==0x33 && (got[2]&0x02) && rcode(got)==0 && u16at(got+6)==0);
    /* A bad answer ("a" no base64): SERVFAIL. */
    qn=mkquery(q,0x4444,"www.example.com",1);
    CHECK(30,gc(write,c,q,qn,0)==(long)qn);
    CHECK(31,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)qn);
    char *o=cat(frame_out,"{\"id\":");o=num(o,id);cat(o,",\"ok\":true,\"a\":\"!!!!\"}");
    CHECK(32,!app_send(ctl,frame_out));
    n=grecv(c,got,sizeof(got),0,5000);
    CHECK(33,error_for(got,n,q,qn,2));
    /* Two questions: FORMERR, and the App is asked nothing. */
    qn=mkquery(q,0x5555,"www.example.com",1);
    q[5]=2;
    CHECK(40,gc(write,c,q,qn,0)==(long)qn);
    n=grecv(c,got,sizeof(got),0,5000);
    CHECK(41,n==12 && got[0]==0x55 && (got[2]&0x80) && rcode(got)==1);
    CHECK(42,wait_in(ctl,300)==0);
    /* A response sent to the server: no answer to it, nothing to the App. */
    q[5]=1;q[2]|=0x80;
    CHECK(43,gc(write,c,q,qn,0)==(long)qn);
    CHECK(44,readable(c,300)==0 && wait_in(ctl,0)==0);
    /* Another port of 10.0.2.3 refuses. */
    struct sin other=dns_at(54);
    CHECK(45,gc6(sendto,u,q,qn,0,&other,sizeof(other))==-ECONNREFUSED);
    /* No answer at all: SERVFAIL once the service stops waiting. */
    qn=mkquery(q,0x6666,"www.example.com",1);
    uint64_t t0=ms_now();
    CHECK(50,gc(write,c,q,qn,0)==(long)qn);
    CHECK(51,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)qn);
    n=grecv(c,got,sizeof(got),0,SERVICE_WAIT_MS+5000);
    uint64_t waited=ms_now()-t0;
    CHECK(52,error_for(got,n,q,qn,2));
    CHECK(53,waited>=5000);
    /* The App's late answer goes nowhere: the guest has nothing more. */
    an=mkanswer(a,q,qn,0x6666,1);
    CHECK(54,!app_answer(ctl,id,a,an));
    CHECK(55,readable(c,300)==0);
    gclose(u);gclose(c);
    return 0;
}

CASE(m7_05_tcp) {
    long ctl;
    int r=(int)setup(1,&ctl);if(r) return r;
    static uint8_t q1[300],q2[300],a[4096],got[4096],asked[4096],buf[700];
    struct sin d=dns_at(53);
    long t=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,t>=0);
    CHECK(2,gc(connect,t,&d,sizeof(d),0)==0);
    CHECK(3,is4(t,1,DNS4,53) && is4(t,0,GUEST4,-1));
    CHECK(4,unix_only(t));
    size_t n1=mkquery(q1,0x6161,"www.example.com",1), n2=mkquery(q2,0x6262,"example.org",28);
    size_t bn=0;
    buf[bn++]=(uint8_t)(n1>>8);buf[bn++]=(uint8_t)n1;memcpy(buf+bn,q1,n1);bn+=n1;
    buf[bn++]=(uint8_t)(n2>>8);buf[bn++]=(uint8_t)n2;memcpy(buf+bn,q2,n2);bn+=n2;
    CHECK(5,gc(write,t,buf,1,0)==1);
    nap(20);
    CHECK(6,gc(write,t,buf+1,bn-1,0)==(long)bn-1);
    long id;
    CHECK(7,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)n1 && eq(asked,q1,n1));
    size_t an=mkanswer(a,q1,n1,0x0001,124);
    CHECK(8,an>=2000 && !app_answer(ctl,id,a,an));
    CHECK(9,app_query(ctl,&id,asked,sizeof(asked),5000)==(long)n2 && eq(asked,q2,n2));
    size_t an2=mkanswer(a+an,q2,n2,0x0002,0);
    CHECK(10,!app_answer(ctl,id,a+an,an2));
    long n=tcp_recv(t,got,sizeof(got),5000);
    CHECK(11,n==(long)an && got[0]==0x61 && got[1]==0x61 && !(got[2]&0x02) && eq(got+2,a+2,an-2));
    n=tcp_recv(t,got,sizeof(got),5000);
    CHECK(12,n==(long)an2 && got[0]==0x62 && got[1]==0x62);
    /* A length above 1024 ends the connection. */
    uint8_t big[2]={0x08,0x00};
    CHECK(13,gc(write,t,big,2,0)==2);
    CHECK(14,readable(t,3000)==1 && gc(read,t,got,sizeof(got),0)==0);
    CHECK(15,wait_in(ctl,0)==0);
    gclose(t);
    long t2=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(16,t2>=0);
    struct sin other=dns_at(80);
    CHECK(17,gc(connect,t2,&other,sizeof(other),0)==-ECONNREFUSED);
    gclose(t2);
    return 0;
}

/* -- m7_05_host: the App's own resolver ---------------------------------------------------- */

static const char *env(const struct boot_info *boot,const char *key) {
    size_t k=slen(key);
    for(char **e=boot->envp;e && *e;e++) if(starts(*e,key) && (*e)[k]=='=') return *e+k+1;
    return 0;
}
static long hook_connect(const char *name) {
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(name);if(k>100) { s1(close,s);return -ENAMETOOLONG; }
    memcpy(a.path+1,name,k);
    long r=s3(connect,s,&a,(long)(2+1+k));
    if(r) { s1(close,s);return r; }
    return s;
}
static long hook_id=1000000;
static char hook_in[40000];
/* The phone's answer to q, asked of the hook directly: its length (-EIO: the phone's resolver
 * said an error). */
static long host_ask(long hook,const uint8_t *q,size_t qn,uint8_t *a,size_t cap) {
    long id=++hook_id;
    char *o=cat(frame_out,"{\"id\":");o=num(o,id);o=cat(o,",\"op\":\"dns-query\",\"q\":\"");o=b64enc(o,q,qn);cat(o,"\"}");
    if(app_send(hook,frame_out)) return -EPIPE;
    if(app_recv(hook,hook_in,sizeof(hook_in),10000)) return -ETIMEDOUT;
    if(json_id(hook_in)!=id) return -EPROTO;
    char head[48];o=cat(head,"{\"id\":");o=num(o,id);cat(o,",\"ok\":true,\"a\":\"");
    if(!starts(hook_in,head)) return -EIO;
    size_t n;const char *b=json_str(hook_in,"a",&n);
    if(!b) return -EPROTO;
    long r=b64dec(b,n,a,cap);
    if(r<12 || a[0]!=q[0] || a[1]!=q[1]) return -EPROTO;
    return r;
}
/* One dns-query of the service's, handed to the hook and its reply back (both verbatim). */
static long relay_one(long ctl,long hook,const uint8_t *want,size_t wn) {
    if(app_recv(ctl,frame_in,sizeof(frame_in),5000)) return 1;
    size_t n;const char *b=json_str(frame_in,"q",&n);
    static uint8_t asked[2048];
    if(json_id(frame_in)<1 || !b || b64dec(b,n,asked,sizeof(asked))!=(long)wn || !eq(asked,want,wn)) return 2;
    if(app_send(hook,frame_in)) return 3;
    if(app_recv(hook,hook_in,sizeof(hook_in),10000)) return 4;
    if(json_id(hook_in)!=json_id(frame_in)) return 5;
    return app_send(ctl,hook_in)?6:0;
}
struct seen { int rcode, n; uint32_t ips[64]; };
static int seen_of(const uint8_t *a,long n,struct seen *s) {
    if(n<12) return 0;
    s->rcode=rcode(a);s->n=a_set(a,(size_t)n,s->ips,64);
    return s->n>=0;
}
static int seen_eq(const struct seen *x,const struct seen *y) {
    if(x->rcode!=y->rcode || x->n!=y->n) return 0;
    for(int i=0;i<x->n;i++) if(x->ips[i]!=y->ips[i]) return 0;
    return 1;
}

static char row[1024];static unsigned rown;
static void row_text(const char *t) { while(*t && rown<sizeof(row)-4) row[rown++]=*t++; }
static void row_num(const char *k,long v) {
    char b[24];
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":");num(b,v);row_text(b);
}
static void row_str(const char *k,const char *v) {
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":\"");row_text(v);row_text("\"");
}
static void row_ips(const char *k,const struct seen *s) {
    char b[1024];char *o=b;*o=0;
    for(int i=0;i<s->n && o<b+sizeof(b)-20;i++) {
        if(i) o=cat(o," ");
        for(int sh=24;sh>=0;sh-=8) { o=num(o,(long)(s->ips[i]>>sh&255));if(sh) o=cat(o,"."); }
    }
    row_str(k,b);
}
static void row_begin(const char *what) {
    rown=0;row_text("{\"check\":\"m7_05_host\",\"case\":\"");row_text(what);
    row_text("\",\"result\":\"info\",\"detail\":{");
}
static void row_end(void) { row_text("}}\n"); s3(write,1,row,rown); }

/* One name, guest (UDP, then TCP) against the phone just before and just after. */
static int compare(long ctl,long hook,const char *name,uint16_t qid) {
    static uint8_t q[300],a[20000];
    struct sin d=dns_at(53);
    for(int attempt=1;attempt<=3;attempt++) {
        struct seen before,udp,tcp,after;
        size_t qn=mkquery(q,(uint16_t)(qid+attempt*16),name,1);
        long n=host_ask(hook,q,qn,a,sizeof(a));
        if(n==-EIO) {
            row_begin("phone_cannot_resolve");row_str("name",name);row_end();
            return UNREACHABLE;
        }
        CHECK(20,n>0 && seen_of(a,n,&before));
        /* UDP. */
        qn=mkquery(q,(uint16_t)(qid+attempt*16+1),name,1);
        long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(21,u>=0);
        CHECK(22,gc6(sendto,u,q,qn,0,&d,sizeof(d))==(long)qn);
        CHECK(23,!relay_one(ctl,hook,q,qn));
        n=grecv(u,a,sizeof(a),0,10000);
        CHECK(24,n>=12 && a[0]==q[0] && a[1]==q[1] && seen_of(a,n,&udp));
        int truncated=(a[2]&0x02)!=0;
        gclose(u);
        /* TCP. */
        qn=mkquery(q,(uint16_t)(qid+attempt*16+2),name,1);
        long t=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(25,t>=0);
        CHECK(26,gc(connect,t,&d,sizeof(d),0)==0);
        uint8_t l[2]={(uint8_t)(qn>>8),(uint8_t)qn};
        CHECK(27,gc(write,t,l,2,0)==2 && gc(write,t,q,qn,0)==(long)qn);
        CHECK(28,!relay_one(ctl,hook,q,qn));
        n=tcp_recv(t,a,sizeof(a),10000);
        CHECK(29,n>=12 && a[0]==q[0] && a[1]==q[1] && seen_of(a,n,&tcp));
        gclose(t);
        qn=mkquery(q,(uint16_t)(qid+attempt*16+3),name,1);
        n=host_ask(hook,q,qn,a,sizeof(a));
        CHECK(30,n>0 && seen_of(a,n,&after));
        int udp_ok=truncated || seen_eq(&udp,&before) || seen_eq(&udp,&after);
        int tcp_ok=seen_eq(&tcp,&before) || seen_eq(&tcp,&after);
        row_begin("name");row_str("name",name);row_num("attempt",attempt);row_num("rcode",tcp.rcode);
        row_ips("phone",&before);row_ips("guest_udp",&udp);row_ips("guest_tcp",&tcp);
        row_num("udp_truncated",truncated);row_num("same",udp_ok && tcp_ok);row_end();
        if(udp_ok && tcp_ok) return 0;
        nap(500);
    }
    return 31;
}

CASE_TIMEOUT(m7_05_host,120) {
    const char *gate=env(boot,"APPOS_OUTBOUND_OPEN");
    int open=gate && gate[0]=='1' && !gate[1];
    const char *hookname=env(boot,"APPOS_TEST_HOSTDNS");
    row_begin("launch");row_num("gate_open",open);row_num("resolver_hook",hookname!=0);row_end();
    long ctl;
    if(!open) {
        /* A run with the gate shut: the App hands out no resolver, and there is no route. */
        CHECK(1,!hookname);
        int r=(int)setup(0,&ctl);if(r) return r;
        return shut_checks(ctl);
    }
    CHECK(2,hookname!=0);
    int r=(int)setup(1,&ctl);if(r) return r;
    long hook=hook_connect(hookname);CHECK(3,hook>=0);
    static const char *names[]={"www.example.com","connectivitycheck.gstatic.com"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        r=compare(ctl,hook,names[i],(uint16_t)(0x7000+i*0x100));
        if(r) return r;
    }
    /* A name nobody has: the guest's rcode is the phone's. */
    char nx[64];char *o=cat(nx,"appos-m7-05-");o=num(o,s0(getpid));cat(o,".example.com");
    r=compare(ctl,hook,nx,0x7f00);
    if(r) return r;
    s1(close,hook);
    return 0;
}
