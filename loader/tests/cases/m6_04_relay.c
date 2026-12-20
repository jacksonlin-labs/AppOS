/* M6-04 (docs/12 §4.0, §4.5, §4.9 item 6): the guest's external traffic is the relay's,
 * behind the outbound gate, as guest calls under the production filter on an @boot
 * instance. The external end is a second machine: the x86_64 loop's peer container
 * (loader/tests/x86/peer), or on a device the same image on the LAN Docker engine, whose
 * address device-run puts in files/m6_04_peer. A case that needs the peer first checks this
 * App reaches it by a socket of its own (app_reaches_peer); when it does not, the host's
 * network keeps the App out (on the test Pixel 7, its VPN) and the case ends with 77.
 *   m6_04_gate        the gate shut (a service launched without --outbound-open): TCP
 *                     connect, UDP sendto and connect, ICMP echo to the peer are
 *                     ENETUNREACH; the local port table still works. Says whether this
 *                     run's App launched instances with the gate open (info row).
 *   m6_04_tcp         the gate open: connect reaches the peer's echo; the stand-in stays an
 *                     AF_UNIX socket in the guest's hands; getsockname is 10.0.2.15 with an
 *                     ephemeral port, getpeername the peer; 1 MiB goes both ways; the
 *                     guest's half close reaches the peer, whose answer and EOF come back;
 *                     a refused port is ECONNREFUSED and the socket can connect after;
 *                     ::ffff:a.b.c.d on an AF_INET6 socket is relayed too; a native IPv6
 *                     destination and 10.0.2.3 have no route; nothing listens on the host.
 *   m6_04_udp         the gate open: datagrams to the peer come back from the peer's
 *                     address (v4 and v6 sockets); the peer's second socket, an address the
 *                     guest never sent to, is not passed on; a connected socket sends and
 *                     receives with plain write and read and names 10.0.2.15.
 *   m6_04_ping        the gate open: an ICMP echo socket's request to the peer is answered
 *                     from the peer, when this App's own ICMP echo socket gets an answer
 *                     at the same moment; EACCES when the host gives the App none.
 *   m6_04_throughput  the gate open: 100 MiB over HTTP from the peer, through the guest
 *                     and directly from the host before and after (info row with both);
 *                     on a device, the guest's rate is at least half the host's (docs/12
 *                     §4.5: on the two phones). On the x86_64 loop the peer shares the
 *                     container bridge and the host's own rate is memory speed: there the
 *                     download is checked whole, the ratio only recorded. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define IPPROTO_ICMP_ 1
#define SOL_SOCKET_ 1
#define SO_DOMAIN_ 39
#define SHUT_WR_ 1
#define MSG_DONTWAIT_ 0x40
#define EPH_LOW 32768
#define EPH_HIGH 60999
#define ECHO_PORT 17007
#define REFUSED_PORT 17009
#define HTTP_PORT 18080
#define DOWNLOAD (100L<<20)

static int setup(int open) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn(open?"--test-ops --outbound-open":"--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };
struct sin6 { uint16_t family, port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };
static int eq(const void *a,const void *b,unsigned long n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static const uint8_t GUEST4[4]={10,0,2,15};

/* The peer's address: files/m6_04_peer (device-run writes it), else the x86_64 loop's. */
static uint8_t PEER[4]={172,30,204,10};
/* 1 when the file named the peer (a device run: the peer is a LAN machine). */
static int peer_load(void) {
    char b[32];
    long fd=s4(openat,AT_FDCWD,"m6_04_peer",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    long n=s3(read,fd,b,sizeof(b)-1);
    s1(close,fd);
    if(n<=0) return 0;
    b[n]=0;
    uint8_t ip[4];unsigned part=0,v=0,digits=0;
    for(long i=0;i<=n;i++) {
        char ch=b[i];
        if(ch>='0' && ch<='9' && digits<3) { v=v*10+(unsigned)(ch-'0'); digits++; continue; }
        if(!digits || v>255 || part>3) return 0;
        ip[part++]=(uint8_t)v;v=0;digits=0;
        if(ch!='.') break;
    }
    if(part!=4) return 0;
    memcpy(PEER,ip,4);
    return 1;
}
static struct sin peer4(uint16_t port) {
    struct sin s={AF_INET_,be16(port),{0},{0}};memcpy(s.addr,PEER,4);return s;
}
static struct sin6 peer6(uint16_t port) {
    struct sin6 s={AF_INET6_,be16(port),0,{0},0};
    s.addr[10]=s.addr[11]=0xff;memcpy(s.addr+12,PEER,4);return s;
}

/* What the record says getsockname (peer 0) or getpeername (1) gives. */
static int is4(long fd,int peer,const uint8_t ip[4],long port) {
    struct sin a;memset(&a,0xee,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))!=sizeof(a) || a.family!=AF_INET_ || eq(a.addr,ip,4)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
static int is_mapped(long fd,int peer,const uint8_t ip[4],long port) {
    struct sin6 a;memset(&a,0xee,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))!=sizeof(a) || a.family!=AF_INET6_) return 0;
    static const uint8_t prefix[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if(eq(a.addr,prefix,12) || eq(a.addr+12,ip,4)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
/* The fd, as the host kernel has it, is no inet socket: the guest holds AF_UNIX only. */
static int unix_only(long fd) {
    int domain=-1;unsigned len=sizeof(domain);
    return !s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&domain,&len) && domain==AF_UNIX_;
}

static uint64_t ms_now(void) {
    struct timespec t;s2(clock_gettime,1,&t);
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static void nap(long ms) { struct timespec t={ms/1000,(ms%1000)*1000000};s2(nanosleep,&t,0); }

/* An info row of the results: {"check":"<check>","case":"<what>","result":"info","detail":{…}}. */
static char row[512];static unsigned rown;
static void row_text(const char *t) { while(*t && rown<sizeof(row)-2) row[rown++]=*t++; }
static void row_num(const char *k,long v) {
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":");
    char d[24];unsigned k2=0;int neg=v<0;unsigned long u=neg?(unsigned long)-v:(unsigned long)v;
    do { d[k2++]=(char)('0'+u%10); u/=10; } while(u);
    if(neg) row_text("-");
    while(k2) { char ch[2]={d[--k2],0}; row_text(ch); }
}
static void row_begin(const char *check,const char *what) {
    rown=0;row_text("{\"check\":\"");row_text(check);row_text("\",\"case\":\"");row_text(what);
    row_text("\",\"result\":\"info\",\"detail\":{");
}
static void row_end(void) { row_text("}}\n"); s3(write,1,row,rown); }

/* Whether this App, by its own socket, reaches the peer's echo port within 3 s: the
 * premise of every relayed check (docs/12 §4.5: the relay's sockets follow the host's
 * per-uid rules, VPN included). Without it a case says so (info row) and ends with
 * UNREACHABLE: the environment's, not the relay's. */
#define UNREACHABLE 77
static int app_reaches_peer(const char *check) {
    struct sin to=peer4(ECHO_PORT);
    long fd=s3(socket,AF_INET_,SOCK_STREAM_|04000|02000000,0);   /* NONBLOCK, CLOEXEC */
    int ok=0;
    if(fd>=0) {
        long r=s3(connect,fd,&to,sizeof(to));
        if(r==-EINPROGRESS) {
            struct { int fd; short events, revents; } p={(int)fd,4,0};   /* POLLOUT */
            struct timespec limit={3,0};
            if(s5(ppoll,&p,1,&limit,0,8)==1) {
                int err=-1;unsigned len=sizeof(err);
                ok=!s5(getsockopt,fd,SOL_SOCKET_,4,&err,&len) && !err;   /* SO_ERROR */
            }
        } else ok=!r;
        s1(close,fd);
    }
    if(!ok) { row_begin(check,"premise");row_num("app_reaches_peer",0);row_end(); }
    return ok;
}

/* Reads n bytes, or to EOF when n<0: the count, -errno. */
static long read_all(long fd,char *buf,long n) {
    long got=0;
    for(;;) {
        long r=gc(read,fd,buf+got,n<0?65536:n-got,0);
        if(r<0) return r;
        if(!r) return got;
        got+=r;
        if(n>=0 && got==n) return got;
    }
}

CASE(m6_04_gate) {
    int r=setup(0);if(r) return r;
    peer_load();
    struct sin to=peer4(ECHO_PORT);
    long t=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,t>=0 && unix_only(t));
    CHECK(2,gc(connect,t,&to,sizeof(to),0)==-ENETUNREACH);
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(3,u>=0);
    CHECK(4,gc6(sendto,u,"x",1,0,&to,sizeof(to))==-ENETUNREACH);
    CHECK(5,gc(connect,u,&to,sizeof(to),0)==-ENETUNREACH);
    long p=gc(socket,AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_,0);CHECK(6,p>=0);
    uint8_t echo[8]={8,0,0,0,0,0,0,1};
    struct sin pto=peer4(0);
    CHECK(7,gc6(sendto,p,echo,sizeof(echo),0,&pto,sizeof(pto))==-ENETUNREACH);
    /* The port table is not behind the gate. */
    long l=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    struct sin loop={AF_INET_,be16(4401),{127,0,0,1},{0}};
    CHECK(8,gc(bind,l,&loop,sizeof(loop),0)==0 && gc(listen,l,4,0,0)==0);
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(9,gc(connect,c,&loop,sizeof(loop),0)==0);
    /* The App's own launch gate this run, for the evidence. */
    int launched=0;
    for(char **e=boot->envp;e && *e;e++) {
        const char *k="APPOS_OUTBOUND_OPEN=1";const char *v=*e;unsigned i=0;
        while(k[i] && v[i]==k[i]) i++;
        if(!k[i] && !v[i]) launched=1;
    }
    row_begin("m6_04_gate","launch");row_num("app_launch_gate_open",launched);row_end();
    return 0;
}

CASE(m6_04_tcp) {
    int r=setup(1);if(r) return r;
    peer_load();
    if(!app_reaches_peer("m6_04_tcp")) return UNREACHABLE;
    struct sin to=peer4(ECHO_PORT), refused=peer4(REFUSED_PORT);
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,c>=0);
    CHECK(2,gc(connect,c,&refused,sizeof(refused),0)==-ECONNREFUSED);
    CHECK(3,gc(connect,c,&to,sizeof(to),0)==0);
    CHECK(4,unix_only(c));
    CHECK(5,is4(c,0,GUEST4,-1));
    CHECK(6,is4(c,1,PEER,ECHO_PORT));
    CHECK(7,gc(connect,c,&to,sizeof(to),0)==-EISCONN);
    static char out[1<<20], in[(1<<20)+16];
    for(long i=0;i<(long)sizeof(out);i++) out[i]=(char)(i*7+(i>>10));
    /* The writer is a child: the echo comes back while it still writes. */
    long pid=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);CHECK(8,pid>=0);
    if(!pid) {
        long w=0;
        while(w<(long)sizeof(out)) { long n=gc(write,c,out+w,sizeof(out)-(unsigned long)w,0); if(n<=0) gc(exit_group,1,0,0,0); w+=n; }
        gc(exit_group,gc(shutdown,c,SHUT_WR_,0,0)?2:0,0,0,0);
    }
    long got=read_all(c,in,-1);
    int status=0;CHECK(9,gc(wait4,pid,&status,0,0)==pid && status==0);
    CHECK(10,got==(long)sizeof(out)+4);
    CHECK(11,!eq(in,out,sizeof(out)) && !eq(in+sizeof(out),"bye\n",4));
    CHECK(12,gc(close,c,0,0,0)==0);

    /* An AF_INET6 socket to ::ffff:a.b.c.d. */
    struct sin6 to6=peer6(ECHO_PORT);
    long c6=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);CHECK(20,c6>=0);
    CHECK(21,gc(connect,c6,&to6,sizeof(to6),0)==0);
    CHECK(22,is_mapped(c6,0,GUEST4,-1) && is_mapped(c6,1,PEER,ECHO_PORT));
    CHECK(23,gc(write,c6,"v6",2,0)==2 && gc(shutdown,c6,SHUT_WR_,0,0)==0);
    CHECK(24,read_all(c6,in,-1)==6 && !eq(in,"v6bye\n",6));
    gc(close,c6,0,0,0);

    /* No route: a native IPv6 destination (the guest has no global address), and DNS. */
    struct sin6 doc={AF_INET6_,be16(80),0,{0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},0};
    long d6=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);
    CHECK(30,gc(connect,d6,&doc,sizeof(doc),0)==-ENETUNREACH);
    struct sin dns={AF_INET_,be16(53),{10,0,2,3},{0}};
    long d4=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(31,gc(connect,d4,&dns,sizeof(dns),0)==-ENETUNREACH);
    return 0;
}

CASE(m6_04_udp) {
    int r=setup(1);if(r) return r;
    peer_load();
    if(!app_reaches_peer("m6_04_udp")) return UNREACHABLE;
    struct sin to=peer4(ECHO_PORT);
    char buf[64];
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,u>=0 && unix_only(u));
    CHECK(2,gc6(sendto,u,"hello",5,0,&to,sizeof(to))==5);
    /* The peer sends "stranger" from its other port first, then the echo: the first
     * datagram the guest gets is the echo, from the peer's echo port. */
    struct sin from;unsigned fromlen=sizeof(from);
    memset(&from,0,sizeof(from));
    long n=gc6(recvfrom,u,buf,sizeof(buf),0,&from,&fromlen);
    CHECK(3,n==5 && !eq(buf,"hello",5));
    CHECK(4,fromlen==sizeof(from) && from.family==AF_INET_ && !eq(from.addr,PEER,4) && be16(from.port)==ECHO_PORT);
    nap(300);
    CHECK(5,gc6(recvfrom,u,buf,sizeof(buf),MSG_DONTWAIT_,0,0)==-EAGAIN);
    /* Again, and the source port stays the same (the stand-in's one host socket). */
    CHECK(6,gc6(sendto,u,"again",5,0,&to,sizeof(to))==5);
    CHECK(7,gc6(recvfrom,u,buf,sizeof(buf),0,0,0)==5 && !eq(buf,"again",5));

    /* An AF_INET6 socket to ::ffff:a.b.c.d: the source is ::ffff:a.b.c.d. */
    struct sin6 to6=peer6(ECHO_PORT), from6;unsigned from6len=sizeof(from6);
    long u6=gc(socket,AF_INET6_,SOCK_DGRAM_,0,0);CHECK(10,u6>=0);
    CHECK(11,gc6(sendto,u6,"six",3,0,&to6,sizeof(to6))==3);
    memset(&from6,0,sizeof(from6));
    CHECK(12,gc6(recvfrom,u6,buf,sizeof(buf),0,&from6,&from6len)==3 && !eq(buf,"six",3));
    CHECK(13,from6.family==AF_INET6_ && !eq(from6.addr,to6.addr,16) && be16(from6.port)==ECHO_PORT);

    /* Connected: plain write and read, and the addresses a connected socket has. */
    long c=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(20,c>=0);
    CHECK(21,gc(connect,c,&to,sizeof(to),0)==0);
    CHECK(22,is4(c,0,GUEST4,-1) && is4(c,1,PEER,ECHO_PORT));
    CHECK(23,gc(write,c,"conn",4,0)==4);
    CHECK(24,gc(read,c,buf,sizeof(buf),0)==4 && !eq(buf,"conn",4));
    nap(300);
    CHECK(25,gc6(recvfrom,c,buf,sizeof(buf),MSG_DONTWAIT_,0,0)==-EAGAIN);
    for(long fd=u;fd<=c;fd++) gc(close,fd,0,0,0);
    return 0;
}

/* An ICMP echo request on a datagram socket; whether the answer to it came (1), with the
 * source in *from_ok. The socket is the guest's (g) or the App's own. */
static int echo_once(int g,long fd,uint16_t seq,int *from_ok) {
    uint8_t req[16]={8,0,0,0,0,0,(uint8_t)(seq>>8),(uint8_t)seq,'a','p','p','o','s','-','0','4'};
    struct sin to=peer4(0);
    long r=g?gc6(sendto,fd,req,sizeof(req),0,&to,sizeof(to)):s6(sendto,fd,req,sizeof(req),0,&to,sizeof(to));
    if(r!=(long)sizeof(req)) return r<0?(int)r:-1;
    for(int i=0;i<50;i++) {
        uint8_t rep[64];struct sin from;unsigned fl=sizeof(from);
        r=g?gc6(recvfrom,fd,rep,sizeof(rep),MSG_DONTWAIT_,&from,&fl):s6(recvfrom,fd,rep,sizeof(rep),MSG_DONTWAIT_,&from,&fl);
        if(r==(long)sizeof(req) && rep[0]==0 && !eq(rep+8,req+8,8) && rep[6]==req[6] && rep[7]==req[7]) {
            *from_ok=from.family==AF_INET_ && !eq(from.addr,PEER,4);
            return 1;
        }
        nap(100);
    }
    return 0;
}

CASE(m6_04_ping) {
    int r=setup(1);if(r) return r;
    peer_load();
    long p=gc(socket,AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_,0);CHECK(1,p>=0 && unix_only(p));
    long host=s3(socket,AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_);
    int from_ok=0;
    if(host<0) {
        /* No ICMP echo socket for this App on this host: the guest's ping is EACCES. */
        uint8_t req[8]={8,0,0,0,0,0,0,1};
        struct sin to=peer4(0);
        CHECK(2,gc6(sendto,p,req,sizeof(req),0,&to,sizeof(to))==-EACCES);
        row_begin("m6_04_ping","host");row_num("host_icmp_socket_errno",-host);row_end();
        return 0;
    }
    int direct=echo_once(0,host,1,&from_ok);
    int relayed=echo_once(1,p,2,&from_ok);
    int direct2=direct?1:echo_once(0,host,3,&from_ok);
    row_begin("m6_04_ping","answers");row_num("host_direct",direct||direct2);row_num("guest",relayed);row_end();
    CHECK(3,relayed>=0);
    /* The host reaching the peer is the premise; a guest answer must then come. */
    CHECK(4,!(direct||direct2) || relayed==1);
    CHECK(5,relayed!=1 || from_ok);
    return 0;
}

/* GET /100m.bin from the peer on fd (guest g, or the App's own socket): the body's bytes,
 * or -errno; *ms the time from connect to EOF. */
static long download(int g,uint64_t *ms) {
    struct sin to=peer4(HTTP_PORT);
    uint64_t t0=ms_now();
    long fd=g?gc(socket,AF_INET_,SOCK_STREAM_,0,0):s3(socket,AF_INET_,SOCK_STREAM_|02000000,0);   /* SOCK_CLOEXEC */
    if(fd<0) return fd;
    long r=g?gc(connect,fd,&to,sizeof(to),0):s3(connect,fd,&to,sizeof(to));
    static const char req[]="GET /100m.bin HTTP/1.0\r\nHost: peer\r\n\r\n";
    if(!r) r=g?gc(write,fd,req,sizeof(req)-1,0):s3(write,fd,req,sizeof(req)-1);
    if(r<0) { if(g) gc(close,fd,0,0,0); else s1(close,fd); return r; }
    static char buf[1<<20];
    long total=0, header=-1;
    char tail[4]={0};
    for(;;) {
        long n=g?gc(read,fd,buf,sizeof(buf),0):s3(read,fd,buf,sizeof(buf));
        if(n<0) { total=n; break; }
        if(!n) break;
        long i=0;
        while(header<0 && i<n) {
            tail[0]=tail[1];tail[1]=tail[2];tail[2]=tail[3];tail[3]=buf[i++];
            if(!eq(tail,"\r\n\r\n",4)) header=0;
        }
        total+=n-i;
    }
    if(g) gc(close,fd,0,0,0); else s1(close,fd);
    *ms=ms_now()-t0;
    if(!*ms) *ms=1;
    return total;
}

CASE_TIMEOUT(m6_04_throughput,300) {
    int r=setup(1);if(r) return r;
    int lan=peer_load();
    if(!app_reaches_peer("m6_04_throughput")) return UNREACHABLE;
    uint64_t h1=0,g=0,h2=0;
    long b1=download(0,&h1);
    long bg=download(1,&g);
    long b2=download(0,&h2);
    /* KiB/s, each run's own. */
    long k1=b1>0?(long)((uint64_t)b1*1000/1024/h1):0, kg=bg>0?(long)((uint64_t)bg*1000/1024/g):0;
    long k2=b2>0?(long)((uint64_t)b2*1000/1024/h2):0;
    row_begin("m6_04_throughput","measure");
    row_num("bytes",DOWNLOAD);row_num("host_before_ms",(long)h1);row_num("guest_ms",(long)g);
    row_num("host_after_ms",(long)h2);row_num("host_before_kib_s",k1);row_num("guest_kib_s",kg);
    row_num("host_after_kib_s",k2);row_num("host_before_bytes",b1);row_num("guest_bytes",bg);
    row_num("host_after_bytes",b2);row_num("lan_peer",lan);row_end();
    CHECK(1,b1==DOWNLOAD && b2==DOWNLOAD);
    CHECK(2,bg==DOWNLOAD);
    /* At least half the host's rate at the same moment: the mean of before and after. */
    CHECK(3,!lan || kg*4>=k1+k2);
    return 0;
}
