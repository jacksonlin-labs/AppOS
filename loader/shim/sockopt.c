/* M6-05 (docs/12 §4.6): a stand-in's socket options. A guest inet socket is an AF_UNIX
 * stand-in (net.c, M6-02); what it is in the guest's eyes, options included, is the
 * service's record (proto.h, SOCK). getsockopt and setsockopt trap for the inet levels
 * and a few SOL_SOCKET optnames (dispatch.c); identity.c's handlers ask net.c, which asks
 * here first. Any socket that is no stand-in, and any option not listed below, is the
 * kernel's, as before.
 *   SOL_SOCKET  SO_DOMAIN, SO_PROTOCOL       the family and protocol the guest asked for
 *                                            (SO_TYPE: the stand-in's own is the same)
 *               SO_ERROR                     a non-blocking connect's dial: waits for it and
 *                                            takes its errno; else the kernel's
 *               SO_MARK, SO_BINDTODEVICE,    recorded and read back, never set on a host
 *               SO_BINDTOIFINDEX,            socket: netd's fwmarkd reads then writes
 *               SO_REUSEPORT                 SO_MARK on every socket it marks (P0-04)
 *               SO_KEEPALIVE set             the stand-in's own (it reads back from the
 *                                            kernel) and the record's, for the relay
 *   SOL_IP, SOL_IPV6, SOL_TCP, SOL_UDP       recorded and read back, with the kernel's
 *                                            defaults and checks (sockrec.rs); TCP_INFO a
 *                                            fixed picture; UDP_SEGMENT, UDP_GRO ENOPROTOOPT;
 *                                            the relay copies TCP_NODELAY, SO_KEEPALIVE and
 *                                            TCP_KEEP* onto an external connection
 * The tables' optnames at SOL_IP and SOL_IPV6 (64 to 69) stay nf_sockopt's (net.c). */
#include "shim/internal.h"

#define SOL_IP_ 0
#define SOL_SOCKET_ 1
#define SOL_TCP_ 6
#define SOL_UDP_ 17
#define SOL_IPV6_ 41
#define SO_ERROR_ 4
#define SO_KEEPALIVE_ 9
#define SO_REUSEPORT_ 15
#define SO_BINDTODEVICE_ 25
#define SO_MARK_ 36
#define SO_PROTOCOL_ 38
#define SO_DOMAIN_ 39
#define SO_BINDTOIFINDEX_ 62
#define CAP_NET_ADMIN_ 12
#define CAP_NET_RAW_ 13

/* nf_sockopt's optnames, the tables' (net.c): at SOL_IP IPT_SO_SET_* 64, 65 and IPT_SO_GET_* 64
 * to 67; at SOL_IPV6 IP6T_SO_SET_* 64, 65 and IP6T_SO_GET_* 64, 65, 68, 69. IPV6_RECVTCLASS
 * (66) and IPV6_TCLASS (67) are ipv6_setsockopt's own, answered before nf_sockopt is asked. */
int shim_nf_sockopt(int level, int optname, int set) {
    if(optname<64 || optname>69) return 0;
    if(level==SOL_IP_) return optname<=(set?65:67);
    if(level==SOL_IPV6_) return optname<=65 || (!set && optname>=68);
    return 0;
}

/* Whether (level, optname) is the record's for a stand-in. */
static int ours(int level, int optname, int set) {
    switch(level) {
    case SOL_SOCKET_:
        switch(optname) {
        case SO_REUSEPORT_: case SO_BINDTODEVICE_: case SO_MARK_: case SO_BINDTOIFINDEX_: return 1;
        case SO_KEEPALIVE_: return set;
        case SO_ERROR_: case SO_PROTOCOL_: case SO_DOMAIN_: return !set;
        default: return 0;
        }
    case SOL_IP_: case SOL_IPV6_: return !shim_nf_sockopt(level,optname,set);
    case SOL_TCP_: case SOL_UDP_: return 1;
    default: return 0;
    }
}

/* sock_getsockopt's int: at most sizeof(int) bytes of it, and the length back. */
static long put_int(long optval, long optlen, int v) {
    int len;
    if(shim_guest_read(&len,optlen,sizeof(len))) return -EFAULT;
    if(len<0) return -EINVAL;
    if(len>(int)sizeof(v)) len=sizeof(v);
    if(shim_guest_write(optval,&v,(size_t)len) || shim_guest_write(optlen,&len,sizeof(len))) return -EFAULT;
    return 0;
}

static long get(struct shim_call *c, const struct shim_standin *s, int level, int optname, long optval, long optlen) {
    if(level==SOL_SOCKET_ && optname==SO_DOMAIN_) return put_int(optval,optlen,s->family);
    if(level==SOL_SOCKET_ && optname==SO_PROTOCOL_) return put_int(optval,optlen,s->proto);
    int len;
    if(shim_guest_read(&len,optlen,sizeof(len))) return -EFAULT;
    if(len<0) return -EINVAL;
    long arg=(long)(uint32_t)optname|((long)(uint32_t)len<<32);
    if(level==SOL_SOCKET_ && optname==SO_ERROR_) {
        long r[3]={0,0,0};
        long e=shim_standin_call(c,APPOS_SOCK_GETOPT,-1,s,level,arg,0,r);
        if(e) return e;
        if(r[0]) return put_int(optval,optlen,(int)r[0]);
        return sc(c->nr,c->args[0],SOL_SOCKET_,SO_ERROR_,optval,optlen,0);   /* the stand-in's own */
    }
    long n=shim_standin_call(c,APPOS_SOCK_GETOPT,-1,s,level,arg,optval,0);
    if(n<0) return n;
    int got=(int)n;
    return shim_guest_write(optlen,&got,sizeof(got))?-EFAULT:0;
}

static long set(struct shim_call *c, const struct shim_standin *s, int level, int optname, long optval, int optlen) {
    if(optlen<0) return -EINVAL;
    if(level==SOL_SOCKET_) {
        /* sock_setsockopt reads an int for all but the device name. */
        if(optname!=SO_BINDTODEVICE_ && optlen<(int)sizeof(int)) return -EINVAL;
        if(optname==SO_MARK_ &&
           !(shim_current()->cred.cap_eff&((1UL<<CAP_NET_ADMIN_)|(1UL<<CAP_NET_RAW_))))
            return -EPERM;
        if(optname==SO_KEEPALIVE_) {
            long r=sc(c->nr,c->args[0],SOL_SOCKET_,SO_KEEPALIVE_,optval,optlen,0);
            if(r) return r;
        }
    }
    long arg=(long)(uint32_t)optname|((long)(uint32_t)optlen<<32);
    return shim_standin_call(c,APPOS_SOCK_OPT,-1,s,level,arg,optval,0);
}

/* net.c's get/setsockopt: 1 with *out set when fd is a stand-in and the option its record's. */
int shim_sockopt(struct shim_call *c, int set_, long *out) {
    long fd=c->args[0];
    int level=(int)c->args[1], optname=(int)c->args[2];
    if(!ours(level,optname,set_) || shim_fd_reserved(fd)) return 0;
    struct shim_standin s;
    if(!shim_standin(c,fd,&s)) return 0;
    *out=set_?set(c,&s,level,optname,c->args[3],(int)c->args[4]):get(c,&s,level,optname,c->args[3],c->args[4]);
    return 1;
}
