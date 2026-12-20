/* M6-02 (docs/12 §4.0, §4.2): a guest inet socket is an AF_UNIX stand-in with a record of the
 * service's, as guest calls under the production filter on an @boot instance:
 *   m6_02_standin   TCP, UDP and ICMP echo sockets of both families are AF_UNIX stand-ins of
 *                   the right type outside the fd band, flags kept, the record saying what the
 *                   guest asked for; SOCK_RAW with IPPROTO_RAW is still the raw stand-in, every
 *                   other raw and AF_PACKET still EACCES; a family with its high half set is
 *                   read as an int and never reaches the host; connect to an external address
 *                   is ENETUNREACH (the outbound gate shut, no relay yet);
 *   m6_02_alias     one record per open file: an alias by dup, a forked child's copy and a fd
 *                   passed to another process by SCM_RIGHTS each find the record, and what one
 *                   alias does to it (bind) the next one sees. */
/* That a socket is an AF_UNIX stand-in is read in the host's view (the shim's own getsockopt):
 * since M6-05 the guest's SO_DOMAIN is the family it asked for (m6_05_* asserts that). */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define AF_PACKET_ 17
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOCK_RAW_ 3
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define SOCK_NONBLOCK_ 04000
#define IPPROTO_ICMP_ 1
#define IPPROTO_TCP_ 6
#define IPPROTO_UDP_ 17
#define IPPROTO_ICMPV6_ 58
#define IPPROTO_RAW_ 255
#define SOL_SOCKET_ 1
#define SO_TYPE_ 3
#define SO_DOMAIN_ 39
#define SCM_RIGHTS_ 1
#define F_GETFD_ 1
#define F_GETFL_ 3
#define FD_CLOEXEC_ 1
#define O_NONBLOCK_ 04000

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
static int opt(long fd,long name) {
    int v=-1;uint32_t len=sizeof(v);
    /* The host's view (the shim's own call): since M6-05 the guest's getsockopt says AF_INET. */
    if(s5(getsockopt,fd,SOL_SOCKET_,name,&v,&len)) return -1;
    return v;
}
/* An AF_UNIX socket of the type, an ordinary fd. */
static int standin(long fd,int type) {
    return fd>=0 && fd<(long)SHIM_VFD_BAND && opt(fd,SO_DOMAIN_)==AF_UNIX_ && opt(fd,SO_TYPE_)==type;
}
static int record(long fd,long family,long type,long proto) {
    long out[3]={-1,-1,-1};
    return !shim_net_query(fd,out) && out[0]==family && out[1]==type && out[2]==proto;
}

struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };
struct sin6 { uint16_t family, port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static struct sin v4(uint8_t a,uint8_t b,uint8_t c,uint8_t d,uint16_t port) {
    struct sin s={AF_INET_,be16(port),{a,b,c,d},{0}};return s;
}
static struct sin6 v6(const uint8_t *addr,uint16_t port) {
    struct sin6 s={AF_INET6_,be16(port),0,{0},0};memcpy(s.addr,addr,16);return s;
}
static const uint8_t EXT6[16]={0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88};
static const uint8_t MAPPED_EXT[16]={0,0,0,0,0,0,0,0,0,0,0xff,0xff,8,8,8,8};
static const uint8_t ANY6[16]={0};
static const uint8_t LOOP6[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};

struct want { long family, type, proto, unix_type, record_proto; };
static const struct want KINDS[]={
    {AF_INET_,SOCK_STREAM_,0,SOCK_STREAM_,IPPROTO_TCP_},
    {AF_INET_,SOCK_STREAM_,IPPROTO_TCP_,SOCK_STREAM_,IPPROTO_TCP_},
    {AF_INET_,SOCK_DGRAM_,0,SOCK_DGRAM_,IPPROTO_UDP_},
    {AF_INET_,SOCK_DGRAM_,IPPROTO_UDP_,SOCK_DGRAM_,IPPROTO_UDP_},
    {AF_INET_,SOCK_DGRAM_,IPPROTO_ICMP_,SOCK_DGRAM_,IPPROTO_ICMP_},
    {AF_INET6_,SOCK_STREAM_,0,SOCK_STREAM_,IPPROTO_TCP_},
    {AF_INET6_,SOCK_DGRAM_,0,SOCK_DGRAM_,IPPROTO_UDP_},
    {AF_INET6_,SOCK_DGRAM_,IPPROTO_ICMPV6_,SOCK_DGRAM_,IPPROTO_ICMPV6_},
};

CASE(m6_02_standin) {
    int r=setup();if(r) return r;
    for(unsigned i=0;i<sizeof(KINDS)/sizeof(KINDS[0]);i++) {
        const struct want *w=&KINDS[i];
        long fd=gc(socket,w->family,w->type,w->proto,0);
        CHECK(1,standin(fd,(int)w->unix_type));
        CHECK(2,record(fd,w->family,w->type,w->record_proto));
        CHECK(3,!(gc(fcntl,fd,F_GETFD_,0,0)&FD_CLOEXEC_) && !(gc(fcntl,fd,F_GETFL_,0,0)&O_NONBLOCK_));
        CHECK(4,gc(close,fd,0,0,0)==0);
        fd=gc(socket,w->family,w->type|SOCK_CLOEXEC_|SOCK_NONBLOCK_,w->proto,0);
        CHECK(5,standin(fd,(int)w->unix_type));
        CHECK(6,(gc(fcntl,fd,F_GETFD_,0,0)&FD_CLOEXEC_) && (gc(fcntl,fd,F_GETFL_,0,0)&O_NONBLOCK_));
        CHECK(7,record(fd,w->family,w->type,w->record_proto));
        CHECK(8,gc(close,fd,0,0,0)==0);
    }
    /* inet_create's refusals. */
    CHECK(10,gc(socket,AF_INET_,SOCK_STREAM_,IPPROTO_UDP_,0)==-EPROTONOSUPPORT);
    CHECK(11,gc(socket,AF_INET_,SOCK_DGRAM_,IPPROTO_ICMPV6_,0)==-EPROTONOSUPPORT);
    CHECK(12,gc(socket,AF_INET6_,SOCK_DGRAM_,IPPROTO_ICMP_,0)==-EPROTONOSUPPORT);
    CHECK(13,gc(socket,AF_INET_,SOCK_SEQPACKET_,0,0)==-ESOCKTNOSUPPORT);
    CHECK(14,gc(socket,AF_INET6_,SOCK_STREAM_|0x40,0,0)==-EINVAL);
    /* Raw: IPPROTO_RAW is the band's raw stand-in, with no record; the rest EACCES. */
    long raw=gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_RAW_,0);
    CHECK(15,raw>=(long)SHIM_VFD_BAND && raw<(long)SHIM_FD_BASE);
    long out[3];
    CHECK(16,shim_net_query(raw,out)==-ENOTSOCK);
    CHECK(17,gc(close,raw,0,0,0)==0);
    CHECK(18,gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_ICMP_,0)==-EACCES);
    CHECK(19,gc(socket,AF_INET6_,SOCK_RAW_,IPPROTO_ICMPV6_,0)==-EACCES);
    CHECK(20,gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_TCP_,0)==-EACCES);
    CHECK(21,gc(socket,AF_PACKET_,SOCK_RAW_,0x300,0)==-EACCES);       /* htons(ETH_P_ALL) */
    CHECK(22,gc(socket,AF_PACKET_,SOCK_DGRAM_,0x300,0)==-EACCES);
    CHECK(23,gc(socket,(1L<<32)|AF_PACKET_,SOCK_RAW_,0x300,0)==-EACCES);
    /* A family with its high half set is the int the kernel reads: a stand-in, not the host's. */
    long fd=gc(socket,(1L<<32)|AF_INET_,SOCK_STREAM_,0,0);
    CHECK(24,standin(fd,SOCK_STREAM_) && record(fd,AF_INET_,SOCK_STREAM_,IPPROTO_TCP_));
    CHECK(25,gc(close,fd,0,0,0)==0);
    fd=gc(socket,(1L<<32)|AF_INET6_,(1L<<32)|SOCK_DGRAM_,0,0);
    CHECK(26,standin(fd,SOCK_DGRAM_) && record(fd,AF_INET6_,SOCK_DGRAM_,IPPROTO_UDP_));
    CHECK(27,gc(close,fd,0,0,0)==0);
    /* No route out: the outbound gate is shut and there is no relay. */
    struct sin dns=v4(8,8,8,8,53);
    struct sin6 dns6=v6(EXT6,53), mapped=v6(MAPPED_EXT,443);
    for(unsigned i=0;i<sizeof(KINDS)/sizeof(KINDS[0]);i++) {
        const struct want *w=&KINDS[i];
        fd=gc(socket,w->family,w->type,w->proto,0);CHECK(30,fd>=0);
        if(w->family==AF_INET_) CHECK(31,gc(connect,fd,&dns,sizeof(dns),0)==-ENETUNREACH);
        else {
            CHECK(32,gc(connect,fd,&dns6,sizeof(dns6),0)==-ENETUNREACH);
            CHECK(33,gc(connect,fd,&mapped,sizeof(mapped),0)==-ENETUNREACH);
            /* The family is the record's: a TCP socket of AF_INET6 takes no sockaddr_in. */
            if(w->type==SOCK_STREAM_) CHECK(34,gc(connect,fd,&dns,sizeof(dns),0)==-EINVAL);
            else CHECK(35,gc(connect,fd,&dns,sizeof(dns),0)==-ENETUNREACH);
        }
        CHECK(36,gc(close,fd,0,0,0)==0);
    }
    fd=gc(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_,0,0);
    CHECK(37,gc(connect,fd,&dns6,sizeof(dns6),0)==-EAFNOSUPPORT);
    CHECK(38,gc(connect,fd,&dns,sizeof(dns)-1,0)==-EINVAL);
    CHECK(39,gc(connect,fd,&dns,sizeof(dns),0)==-ENETUNREACH);
    CHECK(40,gc(close,fd,0,0,0)==0);
    /* An AF_UNIX socket of the guest's own is not a stand-in: the kernel's answer. */
    fd=gc(socket,AF_UNIX_,SOCK_STREAM_,0,0);CHECK(41,fd>=0);
    CHECK(42,shim_net_query(fd,out)==-ENOTSOCK);
    CHECK(43,gc(connect,fd,&dns,sizeof(dns),0)==-EINVAL);
    CHECK(44,gc(close,fd,0,0,0)==0);
    return 0;
}

/* sendmsg / recvmsg of one fd, SCM_RIGHTS. */
struct gmsghdr { void *name; uint32_t namelen, pad0; void *iov; uint64_t iovlen; void *control; uint64_t controllen; uint32_t flags, pad1; };
struct giovec { void *base; uint64_t len; };
struct cmsg1 { uint64_t len; int32_t level, type; int32_t fd; int32_t pad; };
static long send_fd(long sock,long fd) {
    char byte='x';
    struct giovec iov={&byte,1};
    struct cmsg1 c={20,SOL_SOCKET_,SCM_RIGHTS_,(int32_t)fd,0};
    struct gmsghdr m={0,0,0,&iov,1,&c,sizeof(c),0,0};
    return gc(sendmsg,sock,&m,0,0);
}
static long recv_fd(long sock) {
    char byte=0;
    struct giovec iov={&byte,1};
    struct cmsg1 c={0,0,0,-1,0};
    struct gmsghdr m={0,0,0,&iov,1,&c,sizeof(c),0,0};
    long n=gc(recvmsg,sock,&m,0,0);
    if(n!=1) return n<0?n:-EIO;
    if(c.level!=SOL_SOCKET_ || c.type!=SCM_RIGHTS_ || c.len!=20) return -EPROTO;
    return c.fd;
}

CASE(m6_02_alias) {
    int r=setup();if(r) return r;
    struct sin dns=v4(8,8,8,8,53);
    struct sin6 dns6=v6(EXT6,53);
    /* dup: the alias finds the record, and sees the bind the original made. */
    long s=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,s>=0);
    long d=gc(dup,s,0,0,0);CHECK(2,d>=0 && d!=s);
    CHECK(3,record(d,AF_INET_,SOCK_STREAM_,IPPROTO_TCP_));
    struct sin here=v4(127,0,0,1,4000), there=v4(127,0,0,1,4001);
    CHECK(4,gc(bind,s,&here,sizeof(here),0)==0);
    CHECK(5,gc(bind,d,&there,sizeof(there),0)==-EINVAL);
    CHECK(6,gc(connect,d,&dns,sizeof(dns),0)==-ENETUNREACH);
    CHECK(7,gc(close,s,0,0,0)==0);
    /* The record follows the open file, not the fd number. */
    CHECK(8,record(d,AF_INET_,SOCK_STREAM_,IPPROTO_TCP_));
    CHECK(9,gc(bind,d,&there,sizeof(there),0)==-EINVAL);
    CHECK(10,gc(close,d,0,0,0)==0);
    /* A fresh one is unbound: the refusal above was the record's. */
    s=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(11,s>=0);
    CHECK(12,gc(bind,s,&there,sizeof(there),0)==0);
    CHECK(13,gc(close,s,0,0,0)==0);

    /* fork: the child's copy binds; the parent's sees it. */
    s=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);CHECK(20,s>=0);
    long pid=gfork();CHECK(21,pid>=0);
    if(!pid) {
        struct sin6 any=v6(ANY6,4002);
        int code=0;
        if(!record(s,AF_INET6_,SOCK_STREAM_,IPPROTO_TCP_)) code=1;
        else if(gc(bind,s,&any,sizeof(any),0)!=0) code=2;
        else if(gc(connect,s,&dns6,sizeof(dns6),0)!=-ENETUNREACH) code=3;
        gc(exit_group,code,0,0,0);
    }
    CHECK(22,child_code(pid)==0);
    struct sin6 loop=v6(LOOP6,4003);
    CHECK(23,gc(bind,s,&loop,sizeof(loop),0)==-EINVAL);
    CHECK(24,gc(close,s,0,0,0)==0);

    /* SCM_RIGHTS to another process: it finds the record and binds; the sender sees it. */
    int sv[2];
    CHECK(30,gc(socketpair,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0,sv)==0);
    s=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(31,s>=0);
    pid=gfork();CHECK(32,pid>=0);
    if(!pid) {
        gc(close,sv[0],0,0,0);
        gc(close,s,0,0,0);        /* only what arrives counts */
        long got=recv_fd(sv[1]);
        int code=0;
        struct sin mine=v4(127,0,0,1,4004);
        if(got<0) code=10;
        else if(!standin(got,SOCK_DGRAM_)) code=11;
        else if(!record(got,AF_INET_,SOCK_DGRAM_,IPPROTO_UDP_)) code=12;
        else if(gc(bind,got,&mine,sizeof(mine),0)!=0) code=13;
        else if(gc(connect,got,&dns,sizeof(dns),0)!=-ENETUNREACH) code=14;
        gc(exit_group,code,0,0,0);
    }
    gc(close,sv[1],0,0,0);
    CHECK(33,send_fd(sv[0],s)==1);
    CHECK(34,child_code(pid)==0);
    struct sin other=v4(127,0,0,1,4005);
    CHECK(35,gc(bind,s,&other,sizeof(other),0)==-EINVAL);
    CHECK(36,gc(close,s,0,0,0)==0);
    CHECK(37,gc(close,sv[0],0,0,0)==0);
    return 0;
}
