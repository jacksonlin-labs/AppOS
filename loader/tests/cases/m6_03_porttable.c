/* M6-03 (docs/12 §4.3, §4.4, §4.9 item 2): the guest's local ports are the service's port
 * table, never a host inet socket, as guest calls under the production filter on an @boot
 * instance:
 *   m6_03_tcp    A listens on 0.0.0.0:N; children connect through 127.0.0.1, ::1,
 *                ::ffff:127.0.0.1 and 10.0.2.15 and talk both ways; each end's record has
 *                the addresses getsockname and getpeername will give (the accepted end's
 *                made from its peer's); port 0 and a listen with no bind get an ephemeral
 *                port; a second bind of a live port is EADDRINUSE, and once its holder is
 *                killed the port is free at once; nobody listening is ECONNREFUSED, as is
 *                10.0.2.2, and an external address has no route;
 *   m6_03_udp    datagrams between stand-ins carry the sender's address both ways (sendto
 *                and recvfrom, sendmsg and recvmsg, connect and send, v4 and v6, an alias
 *                by dup and a forked child's copy); a port nobody holds swallows them;
 *                multicast and broadcast are dropped and count as sent, joining a group
 *                succeeds and 5353 binds in the table; an external address, 10.0.2.3 and
 *                10.0.2.2 are refused; the kernel's address checks; a closed holder's port
 *                binds again.
 * Neither leaves a listening or bound inet socket of these ports on the host: where
 * /proc/net is readable (the x86_64 container) it is read, and the ports are paths in the
 * instance's port directory. */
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

#define AF_INET_ 2
#define AF_INET6_ 10
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOL_IP_ 0
#define SOL_IPV6_ 41
#define IP_ADD_MEMBERSHIP_ 35
#define IPV6_ADD_MEMBERSHIP_ 20
#define MSG_DONTWAIT_ 0x40
#define SIGKILL_ 9
#define EPH_LOW 32768
#define EPH_HIGH 60999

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

static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}

struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };
struct sin6 { uint16_t family, port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };
/* Nonzero when they differ, as memcmp. */
static int eq(const void *a,const void *b,unsigned long n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static struct sin v4(uint8_t a,uint8_t b,uint8_t c,uint8_t d,uint16_t port) {
    struct sin s={AF_INET_,be16(port),{a,b,c,d},{0}};return s;
}
static struct sin6 v6(const uint8_t *addr,uint16_t port) {
    struct sin6 s={AF_INET6_,be16(port),0,{0},0};memcpy(s.addr,addr,16);return s;
}
static const uint8_t LOOP6[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
static const uint8_t MAPPED_LOOP[16]={0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
static const uint8_t MDNS6[16]={0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb};

/* What the record says getsockname (peer 0) or getpeername (1) gives. */
static int is4(long fd,int peer,const uint8_t ip[4],long port) {
    struct sin a;memset(&a,0xee,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))!=sizeof(a) || a.family!=AF_INET_ || eq(a.addr,ip,4)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
static int is6(long fd,int peer,const uint8_t ip[16],long port) {
    struct sin6 a;memset(&a,0xee,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))!=sizeof(a) || a.family!=AF_INET6_ || eq(a.addr,ip,16)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
static long port_of(long fd,int peer) {
    struct sin6 a;memset(&a,0,sizeof(a));
    if(shim_net_addr(fd,peer,&a,sizeof(a))<0) return -1;
    return be16(a.port);
}

/* The port's path in the instance's port directory exists. */
static int has_path(char proto,unsigned port) {
    char p[160];
    long n=shim_net_dir(p,sizeof(p)-16);
    if(n<=0) return 0;
    p[n++]='/';p[n++]=proto;
    char d[6];int k=0;
    do { d[k++]=(char)('0'+port%10); port/=10; } while(port);
    while(k) p[n++]=d[--k];
    p[n]=0;
    struct stat st;
    return !s4(newfstatat,AT_FDCWD,p,&st,0) && S_ISSOCK(st.st_mode);
}

/* Whether the host has an inet socket of this port in state (0A listening, 07 a UDP one
 * bound) in /proc/net/<name>; 0 where /proc/net cannot be read (Android hides it). */
static int host_has(const char *name,unsigned port,const char *state) {
    char path[32]="/proc/net/";
    unsigned i=10;for(const char *q=name;*q;q++) path[i++]=*q;path[i]=0;
    long fd=s4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    static char buf[65536];
    long n=0,r;
    while(n<(long)sizeof(buf)-1 && (r=s3(read,fd,buf+n,sizeof(buf)-1-(size_t)n))>0) n+=r;
    s1(close,fd);
    buf[n<0?0:n]=0;
    char want[8]=":XXXX ";
    const char *hex="0123456789ABCDEF";
    for(int k=0;k<4;k++) want[1+k]=hex[(port>>(12-4*k))&15];
    /* Each line: sl local_address rem_address st ...; the local port ends the 2nd field. */
    for(char *line=buf;*line;) {
        char *end=line;while(*end && *end!='\n') end++;
        char *f=line;int field=0;
        while(f<end && field<1) { while(f<end && *f==' ') f++; while(f<end && *f!=' ') f++; field++; }
        while(f<end && *f==' ') f++;
        char *local=f;while(f<end && *f!=' ') f++;
        char *colon=f;while(colon>local && *colon!=':') colon--;
        int match=f-colon==5 && !eq(colon,want,5);
        while(f<end && *f==' ') f++;
        while(f<end && *f!=' ') f++;
        while(f<end && *f==' ') f++;
        if(match && end-f>=2 && f[0]==state[0] && f[1]==state[1]) return 1;
        line=*end?end+1:end;
    }
    return 0;
}
static int host_listens(unsigned port) { return host_has("tcp",port,"0A") || host_has("tcp6",port,"0A"); }
static int host_binds_udp(unsigned port) { return host_has("udp",port,"07") || host_has("udp6",port,"07"); }

/* accept, but a child that ends first says why (its code + 100) instead of a hang. */
static long accept_from(long s,long pid) {
    for(int i=0;i<2000;i++) {
        long a=gc(accept4,s,0,0,0);
        if(a!=-EAGAIN) return a;
        int status=0;
        if(gc(wait4,pid,&status,1,0)==pid) return -(100+(status&127?200+(status&127):(status>>8)&255));
        struct timespec ms={0,5000000};
        gc(nanosleep,&ms,0,0,0);
    }
    return -ETIMEDOUT;
}

static long xfer(long fd,const char *out,char *in,long n) {
    if(gc(write,fd,out,n,0)!=n) return -1;
    long got=0;
    while(got<n) { long r=gc(read,fd,in+got,n-got,0); if(r<=0) return -2; got+=r; }
    return 0;
}

#define PORT_TCP 4301
#define PORT_HELD 4302

/* A child connecting by one of four addresses; it sends its port and echoes back. */
static int dial(int kind) {
    static const uint8_t LOOP4[4]={127,0,0,1}, GUEST4[4]={10,0,2,15};
    long c;
    if(kind==0) {
        struct sin to=v4(127,0,0,1,PORT_TCP);
        c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);if(c<0) return 10;
        if(gc(connect,c,&to,sizeof(to),0)) return 11;
        if(!is4(c,1,LOOP4,PORT_TCP) || !is4(c,0,LOOP4,-1)) return 12;
    } else if(kind==1 || kind==2) {
        struct sin6 to=v6(kind==1?LOOP6:MAPPED_LOOP,PORT_TCP);
        c=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);if(c<0) return 13;
        if(gc(connect,c,&to,sizeof(to),0)) return 14;
        if(!is6(c,1,kind==1?LOOP6:MAPPED_LOOP,PORT_TCP) || !is6(c,0,kind==1?LOOP6:MAPPED_LOOP,-1)) return 15;
    } else {
        struct sin to=v4(10,0,2,15,PORT_TCP);
        c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);if(c<0) return 16;
        if(gc(connect,c,&to,sizeof(to),0)) return 17;
        if(!is4(c,1,GUEST4,PORT_TCP) || !is4(c,0,GUEST4,-1)) return 18;
    }
    uint16_t mine=(uint16_t)port_of(c,0);
    char back[2];
    if(xfer(c,(const char *)&mine,back,2)) return 19;
    if(eq(back,&mine,2)) return 20;
    if(gc(close,c,0,0,0)) return 21;
    return 0;
}

CASE(m6_03_tcp) {
    int r=setup();if(r) return r;
    static const uint8_t LOOP4[4]={127,0,0,1}, ANY4[4]={0}, GUEST4[4]={10,0,2,15};
    long s=gc(socket,AF_INET_,SOCK_STREAM_|04000,0,0);CHECK(1,s>=0);   /* SOCK_NONBLOCK */
    struct sin any=v4(0,0,0,0,PORT_TCP);
    CHECK(2,gc(bind,s,&any,sizeof(any),0)==0);
    CHECK(3,gc(listen,s,8,0,0)==0);
    CHECK(4,has_path('t',PORT_TCP));
    CHECK(5,is4(s,0,ANY4,PORT_TCP));
    CHECK(6,!host_listens(PORT_TCP));
    for(int kind=0;kind<4;kind++) {
        long pid=gfork();CHECK(10,pid>=0);
        if(!pid) gc(exit_group,dial(kind),0,0,0);
        long a=accept_from(s,pid);
        if(a<=-100) return (int)(-a-100>255?255:-a);
        CHECK(11,a>=0);
        uint16_t theirs=0;
        long got=0;
        while(got<2) { long n=gc(read,a,(char *)&theirs+got,2-got,0); CHECK(12,n>0); got+=n; }
        CHECK(13,gc(write,a,&theirs,2,0)==2);
        /* The accepted end's record, made from its peer's: the address the client dialled
         * is its own, the client's its peer; a v6 client of a v4 listener reads as v4. */
        const uint8_t *ip=kind==3?GUEST4:LOOP4;
        CHECK(14,is4(a,0,ip,PORT_TCP));
        CHECK(15,is4(a,1,ip,theirs));
        CHECK(16+kind,child_code(pid)==0);
        CHECK(20,gc(close,a,0,0,0)==0);
    }
    CHECK(21,!host_listens(PORT_TCP));

    /* A second bind of a live port; a different protocol's same number is free. */
    long t=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    struct sin loop=v4(127,0,0,1,PORT_TCP);
    CHECK(30,gc(bind,t,&loop,sizeof(loop),0)==-EADDRINUSE);
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    CHECK(31,gc(bind,u,&loop,sizeof(loop),0)==0);
    CHECK(32,gc(close,u,0,0,0)==0);

    /* The holder of a port killed: the next bind takes it at once. */
    int ready[2], hold[2];
    CHECK(33,gc(pipe2,ready,0,0,0)==0 && gc(pipe2,hold,0,0,0)==0);
    long pid=gfork();CHECK(34,pid>=0);
    if(!pid) {
        struct sin held=v4(127,0,0,1,PORT_HELD);
        long h=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
        int code=h<0?1:gc(bind,h,&held,sizeof(held),0)?2:gc(listen,h,4,0,0)?3:0;
        char b=(char)code;
        gc(write,ready[1],&b,1,0);
        for(;;) gc(read,hold[0],&b,1,0);
    }
    char b=1;
    CHECK(35,gc(read,ready[0],&b,1,0)==1 && b==0);
    struct sin held=v4(0,0,0,0,PORT_HELD);
    long t2=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(36,gc(bind,t2,&held,sizeof(held),0)==-EADDRINUSE);
    CHECK(37,gc(kill,pid,SIGKILL_,0,0)==0);
    CHECK(38,child_code(pid)==200+SIGKILL_);
    CHECK(39,gc(bind,t2,&held,sizeof(held),0)==0);
    CHECK(40,gc(listen,t2,4,0,0)==0);
    CHECK(41,!host_listens(PORT_HELD));

    /* Port 0, and a listen with no bind: ephemeral ports. */
    struct sin zero=v4(127,0,0,1,0);
    CHECK(42,gc(bind,t,&zero,sizeof(zero),0)==0);
    CHECK(43,is4(t,0,LOOP4,-1));
    CHECK(44,has_path('t',(unsigned)port_of(t,0)));
    long l=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);
    CHECK(45,gc(listen,l,4,0,0)==0);
    static const uint8_t ANY6[16]={0};
    CHECK(46,is6(l,0,ANY6,-1));

    /* Nobody there. */
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    struct sin none=v4(127,0,0,1,4399), bound_only=v4(127,0,0,1,(uint16_t)port_of(t,0));
    struct sin gw=v4(10,0,2,2,80), ext=v4(8,8,8,8,80);
    CHECK(50,gc(connect,c,&none,sizeof(none),0)==-ECONNREFUSED);
    CHECK(51,gc(connect,c,&bound_only,sizeof(bound_only),0)==-ECONNREFUSED);
    CHECK(52,gc(connect,c,&gw,sizeof(gw),0)==-ECONNREFUSED);
    CHECK(53,gc(connect,c,&ext,sizeof(ext),0)==-ENETUNREACH);
    /* Still connectable after the refusals. */
    struct sin back=v4(127,0,0,1,PORT_HELD);
    CHECK(54,gc(connect,c,&back,sizeof(back),0)==0);
    long a=gc(accept4,t2,0,0,0);CHECK(55,a>=0);
    char x[2];
    CHECK(56,gc(write,c,"ok",2,0)==2 && gc(read,a,x,2,0)==2 && !eq(x,"ok",2));
    for(long fd=s;fd<=a;fd++) gc(close,fd,0,0,0);
    return 0;
}

#define PORT_UDP 4311
#define PORT_UDP6 4312
#define PORT_MDNS 5353

struct gmsghdr { void *name; uint32_t namelen, pad0; void *iov; uint64_t iovlen; void *control; uint64_t controllen; uint32_t flags, pad1; };
struct giovec { void *base; uint64_t len; };

CASE(m6_03_udp) {
    int r=setup();if(r) return r;
    static const uint8_t LOOP4[4]={127,0,0,1};
    long rx=gc(socket,AF_INET_,SOCK_DGRAM_,0,0), tx=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    CHECK(1,rx>=0 && tx>=0);
    struct sin at=v4(127,0,0,1,PORT_UDP);
    CHECK(2,gc(bind,rx,&at,sizeof(at),0)==0);
    CHECK(3,has_path('u',PORT_UDP));
    CHECK(4,!host_binds_udp(PORT_UDP));
    /* sendto and recvfrom, both ways: the source is the sender's port. */
    CHECK(5,gc6(sendto,tx,"hi",2,0,&at,sizeof(at))==2);
    char buf[16];
    struct sin from;uint32_t fromlen=sizeof(from);
    memset(&from,0,sizeof(from));
    CHECK(6,gc6(recvfrom,rx,buf,sizeof(buf),0,&from,&fromlen)==2 && !eq(buf,"hi",2));
    CHECK(7,fromlen==sizeof(from) && from.family==AF_INET_ && !eq(from.addr,LOOP4,4));
    uint16_t txport=be16(from.port);
    CHECK(8,txport>=EPH_LOW && txport<=EPH_HIGH && txport==port_of(tx,0));
    CHECK(9,gc6(sendto,rx,"yo",2,0,&from,fromlen)==2);
    struct sin from2;uint32_t len2=sizeof(from2);
    CHECK(10,gc6(recvfrom,tx,buf,sizeof(buf),0,&from2,&len2)==2 && !eq(buf,"yo",2));
    CHECK(11,be16(from2.port)==PORT_UDP && !eq(from2.addr,LOOP4,4));
    /* A short buffer for the name: cut, the length the whole. */
    CHECK(12,gc6(sendto,tx,"s",1,0,&at,sizeof(at))==1);
    uint8_t small[4];uint32_t smalllen=sizeof(small);
    CHECK(13,gc6(recvfrom,rx,buf,sizeof(buf),0,small,&smalllen)==1 && smalllen==sizeof(struct sin));

    /* sendmsg and recvmsg with a name. */
    struct giovec iov={(void *)"mm",2};
    struct gmsghdr m={&at,sizeof(at),0,&iov,1,0,0,0,0};
    CHECK(20,gc(sendmsg,tx,&m,0,0)==2);
    struct sin from3;memset(&from3,0,sizeof(from3));
    struct giovec in={buf,sizeof(buf)};
    struct gmsghdr rm={&from3,sizeof(from3),0,&in,1,0,0,0,0};
    CHECK(21,gc(recvmsg,rx,&rm,0,0)==2 && !eq(buf,"mm",2));
    CHECK(22,rm.namelen==sizeof(from3) && be16(from3.port)==txport && !eq(from3.addr,LOOP4,4));

    /* connect, then send and recv with no address (not trapped). */
    long cn=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    CHECK(23,gc(connect,cn,&at,sizeof(at),0)==0);
    CHECK(24,is4(cn,1,LOOP4,PORT_UDP) && is4(cn,0,LOOP4,-1));
    CHECK(25,gc6(sendto,cn,"c",1,0,0,0)==1);
    fromlen=sizeof(from);
    CHECK(26,gc6(recvfrom,rx,buf,sizeof(buf),0,&from,&fromlen)==1 && be16(from.port)==port_of(cn,0));
    CHECK(27,gc6(sendto,rx,"d",1,0,&from,fromlen)==1);
    CHECK(28,gc6(recvfrom,cn,buf,sizeof(buf),0,0,0)==1 && buf[0]=='d');

    /* v6, and a v4 sender to a v6 receiver's port: one port space. */
    long rx6=gc(socket,AF_INET6_,SOCK_DGRAM_,0,0), tx6=gc(socket,AF_INET6_,SOCK_DGRAM_,0,0);
    struct sin6 at6=v6(LOOP6,PORT_UDP6);
    CHECK(30,gc(bind,rx6,&at6,sizeof(at6),0)==0);
    CHECK(31,gc6(sendto,tx6,"v6",2,0,&at6,sizeof(at6))==2);
    struct sin6 f6;uint32_t f6len=sizeof(f6);
    CHECK(32,gc6(recvfrom,rx6,buf,sizeof(buf),0,&f6,&f6len)==2 && f6len==sizeof(f6));
    CHECK(33,f6.family==AF_INET6_ && !eq(f6.addr,LOOP6,16) && be16(f6.port)==port_of(tx6,0));
    struct sin to6=v4(127,0,0,1,PORT_UDP6);
    CHECK(34,gc6(sendto,tx,"x4",2,0,&to6,sizeof(to6))==2);
    f6len=sizeof(f6);
    CHECK(35,gc6(recvfrom,rx6,buf,sizeof(buf),0,&f6,&f6len)==2 && be16(f6.port)==txport);
    struct sin6 mapped=v6(MAPPED_LOOP,PORT_UDP);
    CHECK(36,gc6(sendto,tx6,"mp",2,0,&mapped,sizeof(mapped))==2);
    fromlen=sizeof(from);
    CHECK(37,gc6(recvfrom,rx,buf,sizeof(buf),0,&from,&fromlen)==2 && !eq(buf,"mp",2));

    /* An alias by dup, and a forked child's copy. */
    long dupd=gc(dup,rx,0,0,0);CHECK(40,dupd>=0);
    CHECK(41,gc6(sendto,tx,"du",2,0,&at,sizeof(at))==2);
    fromlen=sizeof(from);
    CHECK(42,gc6(recvfrom,dupd,buf,sizeof(buf),0,&from,&fromlen)==2 && be16(from.port)==txport);
    long pid=gfork();CHECK(43,pid>=0);
    if(!pid) gc(exit_group,gc6(sendto,tx,"ch",2,0,&at,sizeof(at))==2?0:1,0,0,0);
    CHECK(44,child_code(pid)==0);
    fromlen=sizeof(from);
    CHECK(45,gc6(recvfrom,rx,buf,sizeof(buf),0,&from,&fromlen)==2 && !eq(buf,"ch",2) && be16(from.port)==txport);

    /* A port nobody holds swallows the datagram. */
    struct sin none=v4(127,0,0,1,4399);
    CHECK(50,gc6(sendto,tx,"nn",2,0,&none,sizeof(none))==2);

    /* Multicast and broadcast: dropped, counted as sent; the group joined; 5353 binds. */
    long md=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    struct sin mdns_any=v4(0,0,0,0,PORT_MDNS), mdns=v4(224,0,0,251,PORT_MDNS);
    CHECK(51,gc(bind,md,&mdns_any,sizeof(mdns_any),0)==0);
    CHECK(52,has_path('u',PORT_MDNS) && !host_binds_udp(PORT_MDNS));
    struct { uint8_t group[4], iface[4]; } mreq={{224,0,0,251},{0,0,0,0}};
    CHECK(53,gc6(setsockopt,md,SOL_IP_,IP_ADD_MEMBERSHIP_,&mreq,sizeof(mreq),0)==0);
    CHECK(54,gc6(sendto,md,"query",5,0,&mdns,sizeof(mdns))==5);
    CHECK(55,gc6(recvfrom,md,buf,sizeof(buf),MSG_DONTWAIT_,0,0)==-EAGAIN);
    struct sin bcast=v4(255,255,255,255,67), subnet=v4(10,0,2,255,137);
    CHECK(56,gc6(sendto,tx,"b",1,0,&bcast,sizeof(bcast))==1);
    CHECK(57,gc6(sendto,tx,"b",1,0,&subnet,sizeof(subnet))==1);
    struct { uint8_t group[16]; uint32_t ifindex; } mreq6={{0},0};
    memcpy(mreq6.group,MDNS6,16);
    CHECK(58,gc6(setsockopt,tx6,SOL_IPV6_,IPV6_ADD_MEMBERSHIP_,&mreq6,sizeof(mreq6),0)==0);
    struct sin6 mdns6=v6(MDNS6,PORT_MDNS);
    CHECK(59,gc6(sendto,tx6,"q6",2,0,&mdns6,sizeof(mdns6))==2);
    struct gmsghdr mm={&mdns,sizeof(mdns),0,&iov,1,0,0,0,0};
    CHECK(60,gc(sendmsg,tx,&mm,0,0)==2);

    /* Off the guest: no route (the outbound gate shut), the gateway refuses. */
    struct sin ext=v4(8,8,8,8,53), dns=v4(10,0,2,3,53), gw=v4(10,0,2,2,53);
    CHECK(61,gc6(sendto,tx,"e",1,0,&ext,sizeof(ext))==-ENETUNREACH);
    CHECK(62,gc6(sendto,tx,"e",1,0,&dns,sizeof(dns))==-ENETUNREACH);
    CHECK(63,gc6(sendto,tx,"e",1,0,&gw,sizeof(gw))==-ECONNREFUSED);
    struct gmsghdr em={&ext,sizeof(ext),0,&iov,1,0,0,0,0};
    CHECK(64,gc(sendmsg,tx,&em,0,0)==-ENETUNREACH);

    /* The kernel's checks: length, then family; AF_UNSPEC is AF_INET to udp_sendmsg. */
    CHECK(70,gc6(sendto,tx,"e",1,0,&at,sizeof(at)-1)==-EINVAL);
    CHECK(71,gc6(sendto,tx,"e",1,0,&at6,sizeof(at6))==-EAFNOSUPPORT);
    struct sin unspec=at;unspec.family=0;
    CHECK(72,gc6(sendto,tx,"u",1,0,&unspec,sizeof(unspec))==1);
    fromlen=sizeof(from);
    CHECK(73,gc6(recvfrom,rx,buf,sizeof(buf),0,&from,&fromlen)==1 && buf[0]=='u');
    struct sin zero=v4(127,0,0,1,0);
    CHECK(74,gc6(sendto,tx,"z",1,0,&zero,sizeof(zero))==-EINVAL);

    /* A second bind of a held port; the holder closed, it binds again. */
    long again=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    CHECK(80,gc(bind,again,&at,sizeof(at),0)==-EADDRINUSE);
    CHECK(81,gc(close,rx,0,0,0)==0 && gc(close,dupd,0,0,0)==0);
    CHECK(82,gc(bind,again,&at,sizeof(at),0)==0);
    CHECK(83,gc6(sendto,tx,"re",2,0,&at,sizeof(at))==2);
    CHECK(84,gc6(recvfrom,again,buf,sizeof(buf),0,0,0)==2 && !eq(buf,"re",2));
    CHECK(85,!host_binds_udp(PORT_UDP) && !host_binds_udp(txport));
    return 0;
}
