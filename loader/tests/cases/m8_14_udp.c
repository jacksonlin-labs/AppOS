/* M8-14: CR M7-06-1's residual multi-destination UDP case (docs/12 §4.5, §4.9 item 3).
 * One unconnected guest stand-in sends to A (17007), then B (17009), making its host
 * socket fall back from connected to permanently unconnected. A sends "stranger" from
 * C (17008) before each echo; the guest never sends to C. After fallback, Peers::admit
 * must still reject C while replies from both A and B arrive with their own addresses.
 * The peer is the x86 container, or files/m6_04_peer as written by device-run.
 * Every expected reply has a 5 s ppoll deadline; empty-queue probes never block. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_INET_ 2
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOL_SOCKET_ 1
#define MSG_DONTWAIT_ 0x40
#define UNREACHABLE 77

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
static int eq(const void *a,const void *b,unsigned long n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static void nap(long ms) { struct timespec t={ms/1000,(ms%1000)*1000000};s2(nanosleep,&t,0); }

static uint8_t PEER[4]={172,30,204,10};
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

/* Same App-owned TCP reachability premise as m6_04; failure is environmental (77). */
static int app_reaches_peer(const char *check) {
    struct sin to=peer4(17007);
    long fd=s3(socket,AF_INET_,SOCK_STREAM_|04000|02000000,0);
    int ok=0;
    if(fd>=0) {
        long r=s3(connect,fd,&to,sizeof(to));
        if(r==-EINPROGRESS) {
            struct { int fd; short events, revents; } p={(int)fd,4,0};
            struct timespec limit={3,0};
            if(s5(ppoll,&p,1,&limit,0,8)==1) {
                int err=-1;unsigned len=sizeof(err);
                ok=!s5(getsockopt,fd,SOL_SOCKET_,4,&err,&len) && !err;
            }
        } else ok=!r;
        s1(close,fd);
    }
    if(!ok) {
        const char *prefix="{\"check\":\"";
        const char *suffix="\",\"case\":\"premise\",\"result\":\"info\",\"detail\":{\"app_reaches_peer\":0}}\n";
        s3(write,1,prefix,slen(prefix));s3(write,1,check,slen(check));s3(write,1,suffix,slen(suffix));
    }
    return ok;
}

/* ppoll bounds the wait; recvfrom is nonblocking even if readiness changes. Check the
 * first datagram only: draining past a stranger would hide the filtering defect. */
static int reply(long fd,const char payload[2],const struct sin *want) {
    struct { int fd; short events, revents; } p={(int)fd,1,0}; /* POLLIN */
    struct timespec limit={5,0};
    if(gc6(ppoll,&p,1,&limit,0,8,0)!=1) return 0;
    char buf[64];struct sin from;unsigned fromlen=sizeof(from);
    memset(&from,0,sizeof(from));
    long n=gc6(recvfrom,fd,buf,sizeof(buf),MSG_DONTWAIT_,&from,&fromlen);
    return n==2 && !eq(buf,payload,2) && fromlen==sizeof(from) &&
        from.family==AF_INET_ && !eq(from.addr,want->addr,4) && from.port==want->port;
}
static int empty_after(long fd,long ms) {
    char buf[64];nap(ms);
    return gc6(recvfrom,fd,buf,sizeof(buf),MSG_DONTWAIT_,0,0)==-EAGAIN;
}

CASE(m8_14_udp_fallback) {
    /* a: retain the peer-file convention and the App's reachability premise. */
    int r=setup(1);if(r) return r;
    peer_load();
    if(!app_reaches_peer("m8_14_udp_fallback")) return UNREACHABLE;
    /* b: one guest socket, never connected and never sending to C (peer:17008). */
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,u>=0);
    struct sin a=peer4(17007),b=peer4(17009);
    /* c: sole destination A; the host kernel rejects C while connected to A. */
    CHECK(10,gc6(sendto,u,"a1",2,0,&a,sizeof(a))==2);
    CHECK(11,reply(u,"a1",&a));
    CHECK(12,empty_after(u,300));
    /* d: B forces sticky AF_UNSPEC fallback and supplies a positive control. */
    CHECK(20,gc6(sendto,u,"b1",2,0,&b,sizeof(b))==2);
    CHECK(21,reply(u,"b1",&b));
    CHECK(22,empty_after(u,300));
    /* e: three independent probes after fallback. 30/40/50=send, +1=first
     * payload/source, +2=no delayed stranger; no retry can consume a bad packet. */
    for(int i=0;i<3;i++) {
        char payload[2]={'a',(char)('2'+i)};
        CHECK(30+i*10,gc6(sendto,u,payload,2,0,&a,sizeof(a))==2);
        CHECK(31+i*10,reply(u,payload,&a));
        CHECK(32+i*10,empty_after(u,500));
    }
    /* f: B remains reachable through the same unconnected host socket. */
    CHECK(60,gc6(sendto,u,"b2",2,0,&b,sizeof(b))==2);
    CHECK(61,reply(u,"b2",&b));
    CHECK(62,empty_after(u,300));
    /* g */
    CHECK(70,gc(close,u,0,0,0)==0);
    return 0;
}
