/* M5-06 (docs/12 §4.0), as M6-02 (§4.2) left it: guest calls under the production filter:
 *   m5_06_inetgate         on @boot, no inet or inet6 socket is the host's: TCP, UDP and ICMP
 *                         echo are AF_UNIX stand-ins (m6_02_* has the rest), other raw
 *                         EACCES, SEQPACKET ESOCKTNOSUPPORT, for every tested flag and with
 *                         the family's high half set; raw IP stand-ins, AF_UNIX and
 *                         NETLINK_ROUTE still open and close;
 *   m5_06_inetgate_noview  without a view (no service to keep a record), both inet DGRAM
 *                         and raw IP return EACCES. */
/* That a socket is an AF_UNIX stand-in is read in the host's view (the shim's own getsockopt):
 * since M6-05 the guest's SO_DOMAIN is the family it asked for (m6_05_* asserts that). */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define AF_NETLINK_ 16
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOCK_RAW_ 3
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define SOCK_NONBLOCK_ 04000
#define IPPROTO_ICMP_ 1
#define IPPROTO_ICMPV6_ 58
#define IPPROTO_RAW_ 255
#define NETLINK_ROUTE_ 0

static int setup_guest(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    return 0;
}

static int setup(void) {
    int r=setup_guest();if(r) return r;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

#define SOL_SOCKET_ 1
#define SO_TYPE_ 3
#define SO_DOMAIN_ 39
static int opt(long fd,long name) {
    int v=-1;uint32_t len=sizeof(v);
    /* The host's view (the shim's own call): since M6-05 the guest's getsockopt says AF_INET. */
    if(s5(getsockopt,fd,SOL_SOCKET_,name,&v,&len)) return -1;
    return v;
}
/* fd is an AF_UNIX socket of the type outside the band; closed either way. */
static int standin(long fd,int type) {
    if(fd<0) return 0;
    int ok=fd<(long)SHIM_VFD_BAND && opt(fd,SO_DOMAIN_)==AF_UNIX_ && opt(fd,SO_TYPE_)==type;
    return gc(close,fd,0,0,0)==0 && ok;
}

CASE(m5_06_inetgate) {
    /* Host permissions vary: observe without asserting, before installing the shim. */
    long host=s3(socket,AF_INET_,SOCK_DGRAM_|SOCK_CLOEXEC_,0);
    if(host>=0) s1(close,host);
    int r=setup();if(r) return r;

    /* A stand-in: an AF_UNIX socket of the type, an ordinary fd. */
    static const long fams[2]={AF_INET_,AF_INET6_}, icmp[2]={IPPROTO_ICMP_,IPPROTO_ICMPV6_};
    static const long flags[2]={0,SOCK_CLOEXEC_|SOCK_NONBLOCK_};
    for(int f=0;f<2;f++) for(int g=0;g<2;g++) {
        long fl=flags[g];
        CHECK(1,standin(gc(socket,fams[f],SOCK_STREAM_|fl,0,0),SOCK_STREAM_));
        CHECK(2,standin(gc(socket,fams[f],SOCK_DGRAM_|fl,0,0),SOCK_DGRAM_));
        CHECK(3,standin(gc(socket,fams[f],SOCK_DGRAM_|fl,icmp[f],0),SOCK_DGRAM_));
        CHECK(4,gc(socket,fams[f],SOCK_RAW_|fl,icmp[f],0)==-EACCES);
        CHECK(5,gc(socket,fams[f],SOCK_SEQPACKET_|fl,0,0)==-ESOCKTNOSUPPORT);
    }

    /* Keep all 64 bits through guest_call: the filter and kernel compare the low int. */
    CHECK(21,standin(gc(socket,(1L<<32)|AF_INET_,SOCK_STREAM_,0,0),SOCK_STREAM_));
    CHECK(22,standin(gc(socket,(1L<<32)|AF_INET6_,SOCK_STREAM_,0,0),SOCK_STREAM_));

    long fd=gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_RAW_,0);CHECK(23,fd>=0);
    CHECK(24,gc(close,fd,0,0,0)==0);
    fd=gc(socket,AF_INET6_,SOCK_RAW_,IPPROTO_RAW_,0);CHECK(25,fd>=0);
    CHECK(26,gc(close,fd,0,0,0)==0);
    fd=gc(socket,AF_UNIX_,SOCK_STREAM_,0,0);CHECK(27,fd>=0);
    CHECK(28,gc(close,fd,0,0,0)==0);
    fd=gc(socket,AF_NETLINK_,SOCK_RAW_,NETLINK_ROUTE_,0);CHECK(29,fd>=0);
    CHECK(30,gc(close,fd,0,0,0)==0);
    return 0;
}

CASE(m5_06_inetgate_noview) {
    int r=setup_guest();if(r) return r;
    if(shim_install(&shim_default_config)) return 92;
    CHECK(31,gc(socket,AF_INET_,SOCK_DGRAM_,0,0)==-EACCES);
    CHECK(32,gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_RAW_,0)==-EACCES);
    return 0;
}
