/* M6-05 (docs/12 §4.6): a stand-in's socket options as guest calls see them, under the
 * production filter on an @boot instance (no external end needed: the gate stays shut).
 * The record keeps what the guest set at SOL_IP, SOL_IPV6, SOL_TCP and SOL_UDP and a few
 * SOL_SOCKET options, and reads back the value set, else what a fresh socket of the kind
 * reads as (the kernel's defaults), else ENOPROTOOPT (ukernel/service/src/sockrec.rs,
 * opt_set / opt_get; loader/shim/sockopt.c). The guest's own AF_UNIX sockets keep the
 * kernel's answers.
 *   m6_05_optdomain  SO_DOMAIN, SO_TYPE, SO_PROTOCOL of every stand-in kind are the ones the
 *                    guest asked for; the host fd stays AF_UNIX (host view, s5).
 *   m6_05_optip      SOL_IP defaults, recorded values, byte lengths, membership and MTU.
 *   m6_05_optipv6    SOL_IPV6 defaults, hops, traffic class, family and bound-state checks.
 *   m6_05_opttcp     SOL_TCP defaults, keepalive ranges, MSS and TCP_INFO in each state.
 *   m6_05_optudp     SOL_UDP cork, unsupported offloads and protocol-level checks.
 *   m6_05_optsock    SOL_SOCKET records, device names, reuseport limits and AF_UNIX passthrough.
 *   m6_05_optmcast   Multicast TTL, loop and hops read back; membership remains set-only.
 * The cases below the skeleton's marker are M6-05's outsourced part (see the header of each). */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wunused-function"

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
#define IPPROTO_TCP_ 6
#define IPPROTO_UDP_ 17
#define IPPROTO_ICMPV6_ 58
#define SOL_IP_ 0
#define SOL_SOCKET_ 1
#define SOL_TCP_ 6
#define SOL_UDP_ 17
#define SOL_IPV6_ 41
#define SO_TYPE_ 3
#define SO_PROTOCOL_ 38
#define SO_DOMAIN_ 39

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

struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };
struct sin6 { uint16_t family, port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };
static int eq(const void *a,const void *b,unsigned long n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }

/* The guest's getsockopt of an int: the value when it read 4 bytes, the -errno it got,
 * -99999 for any other length. */
static int opt_int(long fd,int level,int name) {
    int v=-12345;unsigned len=sizeof(v);
    long r=gc6(getsockopt,fd,level,name,&v,&len,0);
    return r?(int)r:len==sizeof(v)?v:-99999;
}
/* The guest's getsockopt into a buffer of *len bytes: 0 or -errno, *len what came back. */
static long opt_raw(long fd,int level,int name,void *buf,unsigned *len) {
    return gc6(getsockopt,fd,level,name,buf,len,0);
}
static long set_int(long fd,int level,int name,int v) {
    return gc6(setsockopt,fd,level,name,&v,sizeof(v),0);
}
static long set_raw(long fd,int level,int name,const void *buf,unsigned len) {
    return gc6(setsockopt,fd,level,name,buf,len,0);
}
/* The host's view of fd (the shim's own call, which never traps): its SO_DOMAIN. */
static int host_domain(long fd) {
    int v=-1;unsigned len=sizeof(v);
    return s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len)?-1:v;
}

struct kind { int family, type, proto, want_proto; };
static const struct kind KINDS[]={
    {AF_INET_,SOCK_STREAM_,0,IPPROTO_TCP_},
    {AF_INET6_,SOCK_STREAM_,IPPROTO_TCP_,IPPROTO_TCP_},
    {AF_INET_,SOCK_DGRAM_,0,IPPROTO_UDP_},
    {AF_INET6_,SOCK_DGRAM_,IPPROTO_UDP_,IPPROTO_UDP_},
    {AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_,IPPROTO_ICMP_},
    {AF_INET6_,SOCK_DGRAM_,IPPROTO_ICMPV6_,IPPROTO_ICMPV6_},
};

CASE(m6_05_optdomain) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<sizeof(KINDS)/sizeof(KINDS[0]);i++) {
        const struct kind *k=&KINDS[i];
        long fd=gc(socket,k->family,k->type,k->proto,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_SOCKET_,SO_DOMAIN_)==k->family);
        CHECK(3,opt_int(fd,SOL_SOCKET_,SO_TYPE_)==k->type);
        CHECK(4,opt_int(fd,SOL_SOCKET_,SO_PROTOCOL_)==k->want_proto);
        CHECK(5,host_domain(fd)==AF_UNIX_);
        gc(close,fd,0,0,0);
    }
    return 0;
}

/* ---- M6-05 outsourced part: the cases below ---------------------------------------- */

#define IP_TOS_ 1
#define IP_TTL_ 2
#define IP_MTU_DISCOVER_ 10
#define IP_RECVERR_ 11
#define IP_MTU_ 14
#define IP_MULTICAST_IF_ 32
#define IP_MULTICAST_TTL_ 33
#define IP_MULTICAST_LOOP_ 34
#define IP_ADD_MEMBERSHIP_ 35
#define IP_UNICAST_IF_ 50
#define IPV6_UNICAST_HOPS_ 16
#define IPV6_MULTICAST_HOPS_ 18
#define IPV6_MTU_ 24
#define IPV6_V6ONLY_ 26
#define IPV6_TCLASS_ 67
#define TCP_NODELAY_ 1
#define TCP_MAXSEG_ 2
#define TCP_KEEPIDLE_ 4
#define TCP_KEEPINTVL_ 5
#define TCP_KEEPCNT_ 6
#define TCP_INFO_ 11
#define TCP_CONGESTION_ 13
#define UDP_CORK_ 1
#define UDP_SEGMENT_ 103
#define UDP_GRO_ 104
#define SO_KEEPALIVE_ 9
#define SO_REUSEPORT_ 15
#define SO_BINDTODEVICE_ 25
#define SO_MARK_ 36
#define SO_BINDTOIFINDEX_ 62

CASE(m6_05_optip) {
    int r=setup();if(r) return r;
    static const unsigned kinds[]={0,2,1};
    for(unsigned i=0;i<sizeof(kinds)/sizeof(kinds[0]);i++) {
        const struct kind *k=&KINDS[kinds[i]];
        long fd=gc(socket,k->family,k->type,k->proto,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_IP_,IP_TTL_)==64);
        CHECK(3,opt_int(fd,SOL_IP_,IP_TOS_)==0);
        CHECK(4,opt_int(fd,SOL_IP_,IP_MTU_DISCOVER_)==1);
        CHECK(5,opt_int(fd,SOL_IP_,IP_MULTICAST_TTL_)==1);
        CHECK(6,opt_int(fd,SOL_IP_,IP_MULTICAST_LOOP_)==1);
        CHECK(7,set_int(fd,SOL_IP_,IP_TOS_,0x10)==0 && opt_int(fd,SOL_IP_,IP_TOS_)==0x10);
        CHECK(8,set_int(fd,SOL_IP_,IP_TTL_,33)==0 && opt_int(fd,SOL_IP_,IP_TTL_)==33);
        CHECK(9,set_int(fd,SOL_IP_,IP_RECVERR_,1)==0 && opt_int(fd,SOL_IP_,IP_RECVERR_)==1);
        uint8_t tos=0x20;
        CHECK(10,set_raw(fd,SOL_IP_,IP_TOS_,&tos,1)==0 && opt_int(fd,SOL_IP_,IP_TOS_)==0x20);
        uint8_t bytes[8];memset(bytes,0xee,sizeof(bytes));unsigned len=1;
        CHECK(11,opt_raw(fd,SOL_IP_,IP_TOS_,bytes,&len)==0 && len==1 && bytes[0]==0x20 && bytes[1]==0xee);
        CHECK(12,set_int(fd,SOL_IP_,IP_TTL_,-1)==0 && opt_int(fd,SOL_IP_,IP_TTL_)==64);
        CHECK(13,set_int(fd,SOL_IP_,IP_TTL_,0)==-EINVAL && opt_int(fd,SOL_IP_,IP_TTL_)==64);
        CHECK(14,opt_int(fd,SOL_IP_,IP_MTU_)==-ENOTCONN);
        CHECK(15,set_int(fd,SOL_IP_,IP_UNICAST_IF_,3)==0 && opt_int(fd,SOL_IP_,IP_UNICAST_IF_)==3);
        len=sizeof(bytes);CHECK(16,opt_raw(fd,SOL_IP_,IP_ADD_MEMBERSHIP_,bytes,&len)==-ENOPROTOOPT);
        len=sizeof(bytes);CHECK(17,opt_raw(fd,SOL_IP_,60,bytes,&len)==-ENOPROTOOPT);
        const uint8_t raw[3]={0x31,0x80,0xff};
        CHECK(18,set_raw(fd,SOL_IP_,60,raw,sizeof(raw))==0);
        memset(bytes,0xee,sizeof(bytes));len=sizeof(bytes);
        CHECK(19,opt_raw(fd,SOL_IP_,60,bytes,&len)==0 && len==3 && !eq(bytes,raw,3) && bytes[3]==0xee);
        memset(bytes,0xee,sizeof(bytes));len=2;
        CHECK(20,opt_raw(fd,SOL_IP_,60,bytes,&len)==0 && len==2 && !eq(bytes,raw,2) && bytes[2]==0xee);
        int value=1;len=(unsigned)-1;
        CHECK(21,opt_raw(fd,SOL_IP_,IP_TOS_,&value,&len)==-EINVAL);
        CHECK(22,set_raw(fd,SOL_IP_,IP_TOS_,&value,(unsigned)-1)==-EINVAL);
        memset(bytes,0xee,sizeof(bytes));len=sizeof(bytes);
        CHECK(23,opt_raw(fd,SOL_IP_,IP_TTL_,bytes,&len)==0 && len==4 && !eq(bytes,&(int){64},4) && bytes[4]==0xee);
        if(k->type==SOCK_DGRAM_) {
            const uint8_t addr[4]={127,0,0,1};
            CHECK(24,set_raw(fd,SOL_IP_,IP_MULTICAST_IF_,addr,sizeof(addr))==0);
            memset(bytes,0xee,sizeof(bytes));len=sizeof(bytes);
            CHECK(25,opt_raw(fd,SOL_IP_,IP_MULTICAST_IF_,bytes,&len)==0 && len==4 && !eq(bytes,addr,4) && bytes[4]==0xee);
        }
        gc(close,fd,0,0,0);
    }
    /* A local TCP connection supplies IP_MTU without opening the outbound gate. */
    long l=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(30,l>=0);
    struct sin loop={AF_INET_,be16(4601),{127,0,0,1},{0}};
    CHECK(31,gc(bind,l,&loop,sizeof(loop),0)==0 && gc(listen,l,4,0,0)==0);
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(32,c>=0);
    CHECK(33,gc(connect,c,&loop,sizeof(loop),0)==0);
    long s=gc(accept4,l,0,0,0);CHECK(34,s>=0);
    CHECK(35,opt_int(c,SOL_IP_,IP_MTU_)==1500 && opt_int(s,SOL_IP_,IP_MTU_)==1500);
    gc(close,s,0,0,0);gc(close,c,0,0,0);gc(close,l,0,0,0);
    return 0;
}

CASE(m6_05_optipv6) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<2;i++) {
        long fd=gc(socket,AF_INET6_,i?SOCK_DGRAM_:SOCK_STREAM_,0,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_IPV6_,IPV6_V6ONLY_)==0);
        CHECK(3,set_int(fd,SOL_IPV6_,IPV6_V6ONLY_,1)==0 && opt_int(fd,SOL_IPV6_,IPV6_V6ONLY_)==1);
        CHECK(4,opt_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_)==64);
        CHECK(5,set_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_,10)==0 && opt_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_)==10);
        CHECK(6,set_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_,-1)==0 && opt_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_)==64);
        CHECK(7,set_int(fd,SOL_IPV6_,IPV6_TCLASS_,0x28)==0 && opt_int(fd,SOL_IPV6_,IPV6_TCLASS_)==0x28);
        CHECK(8,opt_int(fd,SOL_IPV6_,IPV6_MTU_)==-ENOTCONN);
        int value=12;
        CHECK(9,set_raw(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_,&value,2)==-EINVAL);
        CHECK(10,opt_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_)==64);
        struct sin6 loop={AF_INET6_,be16((uint16_t)(4610+i)),0,{0},0};loop.addr[15]=1;
        CHECK(11,gc(bind,fd,&loop,sizeof(loop),0)==0);
        CHECK(12,set_int(fd,SOL_IPV6_,IPV6_V6ONLY_,0)==-EINVAL && opt_int(fd,SOL_IPV6_,IPV6_V6ONLY_)==1);
        gc(close,fd,0,0,0);
    }
    long fd=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(20,fd>=0);
    CHECK(21,set_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_,10)==-ENOPROTOOPT);
    CHECK(22,opt_int(fd,SOL_IPV6_,IPV6_UNICAST_HOPS_)==-ENOPROTOOPT);
    gc(close,fd,0,0,0);
    return 0;
}

CASE(m6_05_opttcp) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<2;i++) {
        int family=i?AF_INET6_:AF_INET_;
        long fd=gc(socket,family,SOCK_STREAM_,0,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_TCP_,TCP_NODELAY_)==0);
        CHECK(3,set_int(fd,SOL_TCP_,TCP_NODELAY_,1)==0 && opt_int(fd,SOL_TCP_,TCP_NODELAY_)==1);
        CHECK(4,opt_int(fd,SOL_TCP_,TCP_MAXSEG_)==536);
        CHECK(5,opt_int(fd,SOL_TCP_,TCP_KEEPIDLE_)==7200);
        CHECK(6,opt_int(fd,SOL_TCP_,TCP_KEEPINTVL_)==75);
        CHECK(7,opt_int(fd,SOL_TCP_,TCP_KEEPCNT_)==9);
        CHECK(8,set_int(fd,SOL_TCP_,TCP_KEEPIDLE_,30)==0 && opt_int(fd,SOL_TCP_,TCP_KEEPIDLE_)==30);
        CHECK(9,set_int(fd,SOL_TCP_,TCP_KEEPINTVL_,5)==0 && opt_int(fd,SOL_TCP_,TCP_KEEPINTVL_)==5);
        CHECK(10,set_int(fd,SOL_TCP_,TCP_KEEPCNT_,4)==0 && opt_int(fd,SOL_TCP_,TCP_KEEPCNT_)==4);
        CHECK(11,set_int(fd,SOL_TCP_,TCP_KEEPIDLE_,0)==-EINVAL);
        CHECK(12,set_int(fd,SOL_TCP_,TCP_KEEPIDLE_,32768)==-EINVAL);
        CHECK(13,set_int(fd,SOL_TCP_,TCP_KEEPINTVL_,0)==-EINVAL);
        CHECK(14,set_int(fd,SOL_TCP_,TCP_KEEPINTVL_,32768)==-EINVAL);
        CHECK(15,set_int(fd,SOL_TCP_,TCP_KEEPCNT_,0)==-EINVAL);
        CHECK(16,set_int(fd,SOL_TCP_,TCP_KEEPCNT_,128)==-EINVAL);
        CHECK(17,opt_int(fd,SOL_TCP_,TCP_KEEPIDLE_)==30 && opt_int(fd,SOL_TCP_,TCP_KEEPINTVL_)==5 && opt_int(fd,SOL_TCP_,TCP_KEEPCNT_)==4);
        uint8_t info[240];memset(info,0xee,sizeof(info));unsigned len=232;
        CHECK(18,opt_raw(fd,SOL_TCP_,TCP_INFO_,info,&len)==0 && len==232 && info[0]==7 && info[232]==0xee);
        char name[20];memset(name,0xee,sizeof(name));len=sizeof(name);
        const char cubic[16]="cubic";
        CHECK(19,opt_raw(fd,SOL_TCP_,TCP_CONGESTION_,name,&len)==0 && len==16 && !eq(name,cubic,16) && (uint8_t)name[16]==0xee);
        int value=0;
        CHECK(20,set_raw(fd,SOL_TCP_,TCP_NODELAY_,&value,2)==-EINVAL && opt_int(fd,SOL_TCP_,TCP_NODELAY_)==1);
        /* The same socket progresses through listen; a new client connects locally. */
        struct sin loop={AF_INET_,be16((uint16_t)(4620+i)),{127,0,0,1},{0}};
        struct sin6 loop6={AF_INET6_,be16((uint16_t)(4620+i)),0,{0},0};loop6.addr[15]=1;
        void *addr=i?(void *)&loop6:(void *)&loop;unsigned alen=i?sizeof(loop6):sizeof(loop);
        CHECK(21,gc(bind,fd,addr,alen,0)==0 && gc(listen,fd,4,0,0)==0);
        len=232;CHECK(22,opt_raw(fd,SOL_TCP_,TCP_INFO_,info,&len)==0 && len==232 && info[0]==10);
        long c=gc(socket,family,SOCK_STREAM_,0,0);CHECK(23,c>=0);
        CHECK(24,gc(connect,c,addr,alen,0)==0);
        long s=gc(accept4,fd,0,0,0);CHECK(25,s>=0);
        long connected[2]={c,s};
        for(unsigned j=0;j<2;j++) {
            CHECK(26,opt_int(connected[j],SOL_TCP_,TCP_MAXSEG_)==1448);
            memset(info,0xee,sizeof(info));len=232;
            CHECK(27,opt_raw(connected[j],SOL_TCP_,TCP_INFO_,info,&len)==0 && len==232 && info[0]==1 && info[232]==0xee);
            uint32_t mss,pmtu;memcpy(&mss,info+16,4);memcpy(&pmtu,info+60,4);
            CHECK(28,mss==1448 && pmtu==1500);
            uint8_t first[8];memcpy(first,info,sizeof(first));
            memset(info,0xee,sizeof(info));len=8;
            CHECK(29,opt_raw(connected[j],SOL_TCP_,TCP_INFO_,info,&len)==0 && len==8 && !eq(info,first,8));
            uint8_t sentinel[232];memset(sentinel,0xee,sizeof(sentinel));
            CHECK(30,!eq(info+8,sentinel,sizeof(sentinel)));
        }
        gc(close,s,0,0,0);gc(close,c,0,0,0);gc(close,fd,0,0,0);
    }
    long udp=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(40,udp>=0);
    CHECK(41,set_int(udp,SOL_TCP_,TCP_NODELAY_,1)==-ENOPROTOOPT);
    CHECK(42,opt_int(udp,SOL_TCP_,TCP_NODELAY_)==-ENOPROTOOPT);
    gc(close,udp,0,0,0);
    return 0;
}

CASE(m6_05_optudp) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<2;i++) {
        long fd=gc(socket,i?AF_INET6_:AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_UDP_,UDP_CORK_)==0);
        CHECK(3,set_int(fd,SOL_UDP_,UDP_CORK_,1)==0 && opt_int(fd,SOL_UDP_,UDP_CORK_)==1);
        CHECK(4,set_int(fd,SOL_UDP_,UDP_SEGMENT_,1200)==-ENOPROTOOPT);
        CHECK(5,opt_int(fd,SOL_UDP_,UDP_SEGMENT_)==-ENOPROTOOPT);
        CHECK(6,set_int(fd,SOL_UDP_,UDP_GRO_,1)==-ENOPROTOOPT);
        CHECK(7,opt_int(fd,SOL_UDP_,UDP_GRO_)==-ENOPROTOOPT);
        gc(close,fd,0,0,0);
    }
    long tcp=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(10,tcp>=0);
    CHECK(11,set_int(tcp,SOL_UDP_,UDP_CORK_,1)==-ENOPROTOOPT);
    CHECK(12,opt_int(tcp,SOL_UDP_,UDP_CORK_)==-ENOPROTOOPT);
    long ping=gc(socket,AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_,0);CHECK(13,ping>=0);
    CHECK(14,set_int(ping,SOL_UDP_,UDP_CORK_,1)==-ENOPROTOOPT);
    CHECK(15,opt_int(ping,SOL_UDP_,UDP_CORK_)==-ENOPROTOOPT);
    gc(close,ping,0,0,0);gc(close,tcp,0,0,0);
    return 0;
}

CASE(m6_05_optsock) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<2;i++) {
        long fd=gc(socket,AF_INET_,i?SOCK_DGRAM_:SOCK_STREAM_,0,0);CHECK(1,fd>=0);
        CHECK(2,opt_int(fd,SOL_SOCKET_,SO_MARK_)==0);
        CHECK(3,set_int(fd,SOL_SOCKET_,SO_MARK_,0x10063)==0 && opt_int(fd,SOL_SOCKET_,SO_MARK_)==0x10063);
        int value=0;unsigned len=sizeof(value);
        CHECK(4,set_raw(fd,SOL_SOCKET_,SO_MARK_,&value,2)==-EINVAL && opt_int(fd,SOL_SOCKET_,SO_MARK_)==0x10063);
        value=-1;
        CHECK(5,s5(getsockopt,fd,SOL_SOCKET_,SO_MARK_,&value,&len)==0 && len==4 && value==0);
        char name[16];memset(name,0xee,sizeof(name));len=sizeof(name);
        CHECK(6,opt_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,name,&len)==0 && len==0 && (uint8_t)name[0]==0xee);
        CHECK(7,set_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,"wlan0",6)==0);
        len=sizeof(name);
        CHECK(8,opt_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,name,&len)==0 && len==6 && !eq(name,"wlan0",6) && (uint8_t)name[6]==0xee);
        CHECK(9,set_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,"nosuch0",8)==0);
        len=sizeof(name);
        CHECK(10,opt_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,name,&len)==0 && len==8 && !eq(name,"nosuch0",8));
        memset(name,0xee,sizeof(name));len=3;
        CHECK(11,opt_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,name,&len)==-EINVAL);
        CHECK(12,set_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,"",1)==0);
        len=sizeof(name);
        CHECK(13,opt_raw(fd,SOL_SOCKET_,SO_BINDTODEVICE_,name,&len)==0 && len==0 && (uint8_t)name[0]==0xee);
        CHECK(14,opt_int(fd,SOL_SOCKET_,SO_BINDTOIFINDEX_)==0);
        CHECK(15,set_int(fd,SOL_SOCKET_,SO_BINDTOIFINDEX_,7)==0 && opt_int(fd,SOL_SOCKET_,SO_BINDTOIFINDEX_)==7);
        CHECK(16,opt_int(fd,SOL_SOCKET_,SO_REUSEPORT_)==0);
        CHECK(17,set_int(fd,SOL_SOCKET_,SO_REUSEPORT_,1)==0 && opt_int(fd,SOL_SOCKET_,SO_REUSEPORT_)==1);
        CHECK(18,set_int(fd,SOL_SOCKET_,SO_KEEPALIVE_,1)==0 && opt_int(fd,SOL_SOCKET_,SO_KEEPALIVE_)==1);
        gc(close,fd,0,0,0);
    }
    /* SO_REUSEPORT is recorded, but the local port table still has one listener. */
    long a=gc(socket,AF_INET_,SOCK_STREAM_,0,0),b=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(30,a>=0 && b>=0);
    CHECK(31,set_int(a,SOL_SOCKET_,SO_REUSEPORT_,1)==0 && set_int(b,SOL_SOCKET_,SO_REUSEPORT_,1)==0);
    CHECK(32,opt_int(a,SOL_SOCKET_,SO_REUSEPORT_)==1 && opt_int(b,SOL_SOCKET_,SO_REUSEPORT_)==1);
    struct sin loop={AF_INET_,be16(4630),{127,0,0,1},{0}};
    CHECK(33,gc(bind,a,&loop,sizeof(loop),0)==0 && gc(listen,a,4,0,0)==0);
    CHECK(34,gc(bind,b,&loop,sizeof(loop),0)==-EADDRINUSE);
    gc(close,b,0,0,0);gc(close,a,0,0,0);
    int sv[2];CHECK(40,gc(socketpair,AF_UNIX_,SOCK_STREAM_,0,sv)==0);
    CHECK(41,opt_int(sv[0],SOL_SOCKET_,SO_DOMAIN_)==AF_UNIX_);
    uint8_t guest[8],host[8];memset(guest,0xee,sizeof(guest));memset(host,0xee,sizeof(host));
    unsigned glen=sizeof(guest),hlen=sizeof(host);
    long gr=opt_raw(sv[0],SOL_IP_,IP_TTL_,guest,&glen);
    long hr=s5(getsockopt,sv[0],SOL_IP_,IP_TTL_,host,&hlen);
    CHECK(42,gr==hr && glen==hlen && !eq(guest,host,sizeof(guest)));
    gc(close,sv[0],0,0,0);gc(close,sv[1],0,0,0);
    return 0;
}

CASE(m6_05_optmcast) {
    int r=setup();if(r) return r;
    long fd=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,fd>=0);
    CHECK(2,set_int(fd,SOL_IP_,IP_MULTICAST_TTL_,5)==0 && opt_int(fd,SOL_IP_,IP_MULTICAST_TTL_)==5);
    CHECK(3,set_int(fd,SOL_IP_,IP_MULTICAST_TTL_,-1)==0 && opt_int(fd,SOL_IP_,IP_MULTICAST_TTL_)==1);
    CHECK(4,set_int(fd,SOL_IP_,IP_MULTICAST_LOOP_,0)==0 && opt_int(fd,SOL_IP_,IP_MULTICAST_LOOP_)==0);
    long fd6=gc(socket,AF_INET6_,SOCK_DGRAM_,0,0);CHECK(5,fd6>=0);
    CHECK(6,set_int(fd6,SOL_IPV6_,IPV6_MULTICAST_HOPS_,7)==0 && opt_int(fd6,SOL_IPV6_,IPV6_MULTICAST_HOPS_)==7);
    struct { uint8_t multiaddr[4], interface[4]; } req={{224,0,0,251},{0,0,0,0}};
    CHECK(7,set_raw(fd,SOL_IP_,IP_ADD_MEMBERSHIP_,&req,sizeof(req))==0);
    uint8_t buf[8];unsigned len=sizeof(buf);
    CHECK(8,opt_raw(fd,SOL_IP_,IP_ADD_MEMBERSHIP_,buf,&len)==-ENOPROTOOPT);
    gc(close,fd6,0,0,0);gc(close,fd,0,0,0);
    return 0;
}
