/* The instance's network namespace (M3-02, proto.h Network): iptables' tables and the
 * netlink families that read and change it are the service's.
 *
 * Two kinds of stand-in live in the fd band, where a fd number traps for read, write and
 * the send and receive calls (dispatch.c), and each kind is known by its socket type:
 *   AF_UNIX SOCK_SEQPACKET  a NETLINK_ROUTE or NETLINK_NETFILTER socket. The service
 *                           holds the other end: a send traps, the service answers it
 *                           into that end before the send returns, and the guest reads
 *                           the answer from its own socket, poll and epoll included.
 *                           Its end closing is how the service learns the socket is gone.
 *   AF_UNIX SOCK_DGRAM      a socket(AF_INET or AF_INET6, SOCK_RAW, IPPROTO_RAW), which an
 *                           App may not have. iptables only asks the tables through it.
 * A virtual fd's placeholder in the band is SOCK_STREAM, so the kinds never mix. The type
 * is the socket's own, so dup, fork, exec and SCM_RIGHTS keep what it is; F_DUPFD keeps it
 * in the band (vfd.c). The tables are reached through any inet socket of the right family,
 * as nf_sockopt does: iptables needs none of the raw socket's own behaviour.
 *
 * A socket(AF_VSOCK, SOCK_STREAM) (M3-04) is a virtual fd like any, an open of the
 * service's vsock node: the emulator's pipes that are not graphics go through vsock
 * (proto.h, VSOCK), and connect(2) to the host's pipe port is what makes it one. */
#include "shim/internal.h"
#include <linux/stat.h>

#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define AF_NETLINK_ 16
#define AF_VSOCK_ 40
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOCK_RAW_ 3
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define SOCK_NONBLOCK_ 04000
#define IPPROTO_RAW_ 255
#define SOL_SOCKET_ 1
#define SOL_IP_ 0
#define SOL_IPV6_ 41
#define SOL_NETLINK_ 270
#define SO_TYPE_ 3
#define SO_DOMAIN_ 39
#define NETLINK_ROUTE_ 0
#define NETLINK_NETFILTER_ 12
#define MSG_DONTWAIT_ 0x40
#define CAP_NET_RAW_ 13

/* The guest's struct msghdr and iovec, as the kernel reads them. */
struct gmsg {
    uint64_t name;
    uint32_t namelen, pad0;
    uint64_t iov, iovlen, control, controllen;
    uint32_t flags, pad1;
};
struct giov { uint64_t base, len; };

static int sock_type(long fd) {
    int v=0;
    uint32_t len=sizeof(v);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len) || v!=AF_UNIX_) return -1;
    len=sizeof(v);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_TYPE_,&v,&len)) return -1;
    return v;
}
static int in_band(long fd) { return fd>=(long)SHIM_VFD_BAND && fd<(long)SHIM_FD_BASE; }

/* 1 with its key when fd is a netlink stand-in. */
static int nl_key(long fd, uint64_t *dev, uint64_t *ino) {
    struct stat st;
    if(!in_band(fd) || s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode) || sock_type(fd)!=SOCK_SEQPACKET_) return 0;
    *dev=st.st_dev;
    *ino=st.st_ino;
    return 1;
}
int shim_nl_fd(long fd) {
    uint64_t d,i;
    return nl_key(fd,&d,&i);
}
int shim_net_standin(long fd) {
    if(!in_band(fd)) return 0;
    int t=sock_type(fd);
    return t==SOCK_SEQPACKET_ || t==SOCK_DGRAM_;
}

/* The guest's end goes into the band; the flags it asked for stay on it. */
static long park(int fd, long type) {
    shim_fd_lock();
    long high=s3(fcntl,fd,type&SOCK_CLOEXEC_?F_DUPFD_CLOEXEC:F_DUPFD,SHIM_VFD_BAND);
    if(high>=0 && (unsigned long)high>=SHIM_FD_BASE) { s1(close,high); high=-EMFILE; }
    shim_fd_unlock();
    s1(close,fd);
    return high;
}

static long nl_socket(struct shim_call *c, long type, long proto) {
    long base=type&0xf;
    if(type&~(0xfL|SOCK_CLOEXEC_|SOCK_NONBLOCK_)) return -EINVAL;
    if(base!=SOCK_DGRAM_ && base!=SOCK_RAW_) return -ESOCKTNOSUPPORT;
    int sv[2];
    long r=s4(socketpair,AF_UNIX_,SOCK_SEQPACKET_|(type&(SOCK_CLOEXEC_|SOCK_NONBLOCK_)),0,sv);
    if(r) return r;
    long fd=park(sv[0],type);
    if(fd<0) { s1(close,sv[1]); return fd; }
    struct stat st;
    r=s2(fstat,fd,&st);
    if(!r) {
        long args[6]={proto,(long)st.st_dev,(long)st.st_ino,0,0,0};
        struct shim_reply reply={.send_fd=sv[1],.recv_fd=-1};
        r=shim_service_request(c,APPOS_NR_NL_OPEN,args,&reply);
    }
    s1(close,sv[1]);
    if(r<0) { s1(close,fd); return r; }
    return fd;
}

static long rawip_socket(long type) {
    if(!(shim_current()->cred.cap_eff&(1UL<<CAP_NET_RAW_))) return -EPERM;
    long r=s3(socket,AF_UNIX_,SOCK_DGRAM_|(type&(SOCK_CLOEXEC_|SOCK_NONBLOCK_)),0);
    if(r<0) return r;
    return park((int)r,type);
}

static long vsock_socket(struct shim_call *c, long type) {
    if(type&~(0xfL|SOCK_CLOEXEC_|SOCK_NONBLOCK_)) return -EINVAL;
    long args[6]={APPOS_VSOCK_SOCKET,0,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long id=shim_service_request(c,APPOS_NR_VSOCK,args,&reply);
    if(id<0) return id;
    struct appos_vnode node;
    if(!shim_vfd_node_copy((unsigned)id,&node)) return -ENXIO;
    /* SOCK_CLOEXEC and SOCK_NONBLOCK are O_CLOEXEC and O_NONBLOCK. */
    return shim_vfd_open(c,id,&node,O_RDWR|(type&(SOCK_CLOEXEC_|SOCK_NONBLOCK_)));
}

/* connect(2): 1 with *out set when the address is AF_VSOCK and the fd one of ours. */
int shim_vsock_connect(struct shim_call *c, long *out) {
    long fd=c->args[0];
    uint16_t family=0;
    if(!shim_view_on() || !c->args[1] || c->args[2]<2 ||
       shim_guest_read(&family,c->args[1],2) || family!=AF_VSOCK_)
        return 0;
    if(shim_vfd_node_of(fd)<0) return 0;   /* the host's socket, or none: its answer */
    /* struct sockaddr_vm: family, reserved, port, cid, flags, zero[3]. */
    struct { uint16_t family, reserved; uint32_t port, cid; uint8_t flags, zero[3]; } vm;
    if((unsigned long)c->args[2]<sizeof(vm)) { *out=-EINVAL; return 1; }
    if(shim_guest_read(&vm,c->args[1],sizeof(vm))) { *out=-EFAULT; return 1; }
    struct stat st;
    if(s2(fstat,fd,&st)) { *out=-EBADF; return 1; }
    long args[6]={APPOS_VSOCK_CONNECT,(long)st.st_dev,(long)st.st_ino,(long)vm.cid,(long)vm.port,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    *out=shim_service_request(c,APPOS_NR_VSOCK,args,&reply);
    return 1;
}

/* M6-02 (docs/12 §4.0, §4.2): a guest never holds a host inet socket. INTERNET is the App's
 * uid's, and so every guest process's; what keeps the guest off the host's network is that
 * socket(AF_INET or AF_INET6) is never the host's answer:
 *   SOCK_STREAM (TCP)                     an AF_UNIX SOCK_STREAM stand-in
 *   SOCK_DGRAM, UDP or ICMP echo (ping)   an AF_UNIX SOCK_DGRAM stand-in
 *   SOCK_RAW, IPPROTO_RAW                 the raw IP stand-in in the band (iptables' tables)
 *   any other raw, and AF_PACKET          EACCES, as M5-06 had every inet socket
 * A stand-in is an ordinary fd, not the band's: its reads and writes are the host kernel's
 * AF_UNIX ones. The service keeps what it is in the guest's eyes, a record by its
 * (st_dev, st_ino) (proto.h, SOCK): family, type, protocol, then addresses, options and
 * state. bind(2) and connect(2) trap always; one naming an inet address on a stand-in is the
 * record's. An external destination is the relay's behind the outbound gate (M6-04, below).
 * Without a view there is no service to keep a record: EACCES, as before.
 *
 * M6-03 (docs/12 §4.3, §4.4): a local destination is the service's port table. Each TCP or
 * UDP port the guest binds is a path, net/t<port> or net/u<port> in the instance's port
 * directory (SOCK_NETDIR), and the service binds the stand-in there; listen(2) traps to give
 * an unbound one its port; connect(2) is the stand-in's own AF_UNIX connect to the path the
 * service names, so the accepted end and its peer credentials are the kernel's. A UDP
 * stand-in's datagrams name addresses, so in a process that has one sendto and recvfrom
 * with an address, and sendmsg and recvmsg, trap (udp_arm: a filter of its own, as
 * identity.c's SO_PASSCRED one): a local destination becomes its port's path, the source a
 * datagram came from the loopback address with the port its sender's path carries, a
 * multicast or broadcast one is dropped and counted as sent, an external one has no route.
 * Which fds those are a table by fd number says (udp_kind), checked against the file's
 * inode, so a closed and reused fd number is no trap; the service's record decides.
 *
 * M6-04 (docs/12 §4.0, §4.5): an external destination is the relay's, behind the outbound
 * gate, which is the instance's launch parameter and shut unless the App opened it. A
 * stream's connect(2) is the service's whole: it dials from a host socket of its own and
 * connects the stand-in to it, or gives back the dial's errno. A datagram to an external
 * address goes to the relay's socket for that destination in the port directory,
 * x<port>-<ip>-<port> for UDP, y<ident>-<ip>-0 for ICMP echo (relay_path); when it is not
 * there (first use, idle, the gate shut) the service is asked (SOCK_ROUTE) and says
 * ENETUNREACH with the gate shut. A datagram from such a socket came from the address its
 * name spells (source_of). The guest has no global IPv6 address: a native IPv6 external
 * destination has no route.
 *
 * M7-05 (docs/12 §5.4): 10.0.2.3, the guest's DNS server, goes the same way. The service
 * answers port 53 itself (dns.rs) while the gate is open and the App attached; until then
 * it has no route, as before. */
#define AF_PACKET_ 17
#define AF_UNSPEC_ 0
#define SOCK_MAX_ 11
#define IPPROTO_UDP_ 17
#define POLLOUT_ 4
#define SO_SNDTIMEO_ 21
#define MSG_WAITALL_ 0x100
#define IP_MULTICAST_IF_ 32
#define IPV6_MULTICAST_IF_ 17

/* A guest sockaddr_un as the kernel takes one. */
struct sun { uint16_t family; char path[108]; };

/* What a fd is to the datagram calls, by fd number, while its inode is the one seen. */
enum { K_NONE=1, K_UDP4, K_UDP6, K_PING4, K_PING6, K_TCP4, K_TCP6 };
#define KIND_CAP 1024U
static struct kind_slot { uint64_t dev, ino; uint8_t kind, bound; } kinds[KIND_CAP];

static void kind_note(long fd, const struct stat *st, int kind, int bound) {
    if(fd<0 || (unsigned long)fd>=KIND_CAP) return;
    struct kind_slot *k=&kinds[fd];
    k->kind=0;
    k->dev=st->st_dev;
    k->ino=st->st_ino;
    k->bound=(uint8_t)bound;
    __atomic_store_n(&k->kind,(uint8_t)kind,__ATOMIC_RELEASE);
}

static void udp_arm(void);

static long inet_socket(struct shim_call *c, long family, long type, long proto) {
    long base=type&0xf;
    if(type&~(0xfL|SOCK_CLOEXEC_|SOCK_NONBLOCK_)) return -EINVAL;
    if(base==SOCK_RAW_) return proto==IPPROTO_RAW_?rawip_socket(type):-EACCES;
    if(base!=SOCK_STREAM_ && base!=SOCK_DGRAM_) return base>=SOCK_MAX_?-EINVAL:-ESOCKTNOSUPPORT;
    long fd=s3(socket,AF_UNIX_,base|(type&(SOCK_CLOEXEC_|SOCK_NONBLOCK_)),0);
    if(fd<0) return fd;
    if((unsigned long)fd>=SHIM_VFD_BAND) { s1(close,fd); return -EMFILE; }
    long args[6]={APPOS_SOCK_OPEN,family,base,proto,0,0};
    struct shim_reply reply={.send_fd=(int)fd,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_SOCK,args,&reply);
    if(r<0) { s1(close,fd); return r; }
    struct stat st;
    int v6=family==AF_INET6_, udp=!proto || proto==IPPROTO_UDP_;
    if(base==SOCK_STREAM_) {
        if(!s2(fstat,fd,&st)) kind_note(fd,&st,v6?K_TCP6:K_TCP4,0);
    } else {
        if(!s2(fstat,fd,&st)) kind_note(fd,&st,udp?(v6?K_UDP6:K_UDP4):(v6?K_PING6:K_PING4),0);
        udp_arm();
    }
    return fd;
}

/* fsops.c's socket(2): 1 with *out set when the call was the network's. */
int shim_net_socket(struct shim_call *c, long *out) {
    /* ints, as the kernel reads them: the filter traps on the low half alone, so a family
     * with its high half set must not slip past to the host. */
    long family=(int)c->args[0], type=(int)c->args[1], proto=(int)c->args[2];
    if(family==AF_INET_ || family==AF_INET6_) {
        /* Never the host's answer: an App with INTERNET would get a real socket. */
        *out=shim_view_on()?inet_socket(c,family,type,proto):-EACCES;
        return 1;
    }
    if(family==AF_PACKET_) { *out=-EACCES; return 1; }
    if(!shim_view_on()) return 0;
    if(family==AF_NETLINK_ && (proto==NETLINK_ROUTE_ || proto==NETLINK_NETFILTER_)) {
        *out=nl_socket(c,type,proto);
        return 1;
    }
    if(family==AF_VSOCK_ && (type&0xf)==SOCK_STREAM_ && !proto) {
        *out=vsock_socket(c,type);
        return 1;
    }
    return 0;
}

/* The instance's port directory, asked of the service once per image. */
static char netdir[108];
static unsigned netdir_len;

static unsigned net_dir(struct shim_call *c) {
    unsigned n=__atomic_load_n(&netdir_len,__ATOMIC_ACQUIRE);
    if(n) return n;
    char buf[sizeof(netdir)];
    long args[6]={APPOS_SOCK_NETDIR,(long)buf,sizeof(buf),0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=c?shim_service_request(c,APPOS_NR_SOCK,args,&reply):shim_service_closed_any(APPOS_NR_SOCK,args,&reply);
    if(r<=0 || (unsigned long)r>=sizeof(buf)) return 0;
    memcpy(netdir,buf,(size_t)r+1);
    __atomic_store_n(&netdir_len,(unsigned)r,__ATOMIC_RELEASE);
    return (unsigned)r;
}

/* A separate immutable cache keeps even a failed lookup once per image. A fork
 * inherits a ready result. If it catches a lookup in progress, the child replaces
 * that record rather than waiting for a thread that no longer exists. Publication
 * is lock-free, so service requests never run under a lock also taken by fork. */
struct abstract_cache {
    long owner;
    unsigned ready;
    char prefix[28];
};
static struct abstract_cache *abstract_cache;

const char *abstract_id(void) {
    if(!shim_service_present() || !shim_view_on()) return 0;
    long pid=s0(getpid);
    for(;;) {
        struct abstract_cache *old=__atomic_load_n(&abstract_cache,__ATOMIC_ACQUIRE);
        if(old && __atomic_load_n(&old->ready,__ATOMIC_ACQUIRE))
            return old->prefix[0]?old->prefix:0;
        if(old && old->owner==pid) { s0(sched_yield); continue; }
        struct abstract_cache *fresh=mapmem(PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
        if(bad((long)fresh)) return 0;
        fresh->owner=pid;
        if(!__atomic_compare_exchange_n(&abstract_cache,&old,fresh,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
            s2(munmap,fresh,PAGE);
            continue;
        }
        char path[108]={0};
        long args[6]={APPOS_SOCK_NETDIR,(long)path,sizeof(path),0,0,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        long n=shim_service_closed_any(APPOS_NR_SOCK,args,&reply);
        if(n>5 && n<(long)sizeof(path) && path[0]=='/' && !path[n] &&
           path[n-4]=='/' && path[n-3]=='n' && path[n-2]=='e' && path[n-1]=='t') {
            long end=n-4, start=end;
            while(start>0 && path[start-1]!='/') start--;
            long count=end-start;
            int valid=count>=1 && count<=20;
            for(long k=start;k<end;k++) {
                char ch=path[k];
                if(!((ch>='0' && ch<='9') || (ch>='A' && ch<='Z') ||
                     (ch>='a' && ch<='z') || ch=='_' || ch=='-')) valid=0;
            }
            if(valid) {
                memcpy(fresh->prefix,"appos.",6);
                memcpy(fresh->prefix+6,path+start,(size_t)count);
                fresh->prefix[6+count]='.';
            }
        }
        __atomic_store_n(&fresh->ready,1,__ATOMIC_RELEASE);
        return fresh->prefix[0]?fresh->prefix:0;
    }
}

/* Same layout as fsops.c's sun_, kept here to leave its pathname handling alone. */
struct sun_ { uint16_t family; char path[108]; };

long abstract_in(const struct sun_ *in, long len, struct sun_ *out, long *out_len) {
    *out_len=len;
    if(len<=2 || len>(long)sizeof(*in) || in->family!=AF_UNIX_ || in->path[0]) return 0;
    const char *prefix=abstract_id();
    if(!prefix) return 0;
    size_t n=slen(prefix);
    if((size_t)len+n>sizeof(*out)) return -EINVAL;
    memset(out,0,sizeof(*out));
    out->family=AF_UNIX_;
    memcpy(out->path+1,prefix,n);
    memcpy(out->path+1+n,in->path+1,(size_t)len-3);
    *out_len=len+(long)n;
    return 0;
}

void abstract_out(void *address, uint32_t *len) {
    struct sun_ *a=address;
    if(*len<=2 || *len>sizeof(*a) || a->family!=AF_UNIX_ || a->path[0]) return;
    const char *prefix=abstract_id();
    if(!prefix) return;
    size_t n=slen(prefix);
    if(*len<3+n) return;
    for(size_t k=0;k<n;k++) if(a->path[1+k]!=prefix[k]) return;
    for(size_t k=1;k<(size_t)*len-2-n;k++) a->path[k]=a->path[k+n];
    *len-=(uint32_t)n;
}

long shim_abstract_copy(long addr, long lenp, uint32_t have, void *address, uint32_t len) {
    abstract_out(address,&len);
    uint32_t copy=have<len?have:len;
    if(copy>128) copy=128;
    if(shim_guest_write(addr,address,copy) || shim_guest_write(lenp,&len,sizeof(len))) return -EFAULT;
    return 0;
}

/* Read only a bounded sockaddr; abstract names are bytes, never C strings. */
static long abstract_dest(long addr, long len, struct sun_ *out, long *out_len) {
    *out_len=len;
    if(!addr || len<=2 || len>(long)sizeof(*out) ||
       !shim_service_present() || !shim_view_on()) return 0;
    struct sun_ in={0};
    if(shim_guest_read(&in,addr,(size_t)len)) return -EFAULT;
    return abstract_in(&in,len,out,out_len);
}

/* A port's path, net/t<port> or net/u<port>: its sockaddr_un length, 0 without a directory. */
static uint32_t port_path(struct shim_call *c, char proto, unsigned port, struct sun *out) {
    unsigned n=net_dir(c);
    if(!n || n+8>sizeof(out->path)) return 0;
    out->family=AF_UNIX_;
    memcpy(out->path,netdir,n);
    out->path[n++]='/';
    out->path[n++]=proto;
    char digits[5];
    unsigned d=0;
    do { digits[d++]=(char)('0'+port%10); port/=10; } while(port && d<sizeof(digits));
    while(d) out->path[n++]=digits[--d];
    out->path[n]=0;
    return 2+n+1;
}

static long sock_call(struct shim_call *c, long op, long fd, const struct stat *st, long a3, long a4, long a5,
                      long out[3]) {
    long args[6]={op,(long)st->st_dev,(long)st->st_ino,a3,a4,a5};
    struct shim_reply reply={.send_fd=(int)fd,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_SOCK,args,&reply);
    if(out) for(int i=0;i<3;i++) out[i]=reply.args[i];
    return r;
}

/* bind(2) and connect(2): 1 with *out set when fd is a stand-in and the address an inet
 * one (or AF_UNSPEC). The service says which: a key it has no record of is the host's.
 * Both send the stand-in: bind is the service's on it, a local connect the shim's, to the
 * path of the port the service names (proto.h, SOCK_CONNECT). */
int shim_net_inet_addr(struct shim_call *c, int connect, long *out) {
    long fd=c->args[0];
    uint16_t family=0xffff;
    if(!shim_view_on() || !c->args[1] || c->args[2]<2 || in_band(fd) || shim_fd_reserved(fd) ||
       shim_guest_read(&family,c->args[1],2) ||
       (family!=AF_INET_ && family!=AF_INET6_ && family!=AF_UNSPEC_))
        return 0;
    struct stat st;
    if(s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return 0;
    long reply[3]={0,0,0};
    /* M6-05: a non-blocking socket's external dial goes on after EINPROGRESS (proto.h). */
    long nb=connect && (s3(fcntl,fd,F_GETFL,0)&O_NONBLOCK)?1:0;
    long r=sock_call(c,connect?APPOS_SOCK_CONNECT:APPOS_SOCK_BIND,fd,&st,c->args[1],(long)(int)c->args[2],nb,reply);
    if(r==-ENOTSOCK) return 0;
    *out=r;
    if(r) return 1;
    int type=sock_type(fd);
    if(type==SOCK_DGRAM_ && (unsigned long)fd<KIND_CAP && kinds[fd].ino==st.st_ino) kinds[fd].bound=1;
    if(!connect || !reply[0]) return 1;
    if(reply[0]==2) {
        uint16_t unspec=AF_UNSPEC_;
        s3(connect,fd,&unspec,sizeof(unspec));
        return 1;
    }
    struct sun sun;
    uint32_t len=port_path(c,type==SOCK_STREAM_?'t':'u',(unsigned)reply[1],&sun);
    if(!len) { *out=-ECONNREFUSED; return 1; }
    r=s3(connect,fd,&sun,len);
    if(r==-ENOENT || r==-ECONNREFUSED) {
        /* Nobody holds the port any more: the entry goes if its holder has (SOCK_RECLAIM). */
        sock_call(c,APPOS_SOCK_RECLAIM,-1,&st,reply[1],0,0,0);
        r=-ECONNREFUSED;
    }
    *out=r;
    return 1;
}

static int same(const char *a, const char *b, unsigned n) {
    while(n--) if(*a++!=*b++) return 0;
    return 1;
}

/* listen(2): a stand-in without a port gets one first, and the record says it listens. A
 * stand-in's AF_UNIX name is none or a path in the port directory; any other socket, and
 * a stand-in the service does not know, is the kernel's. */
static long sys_listen(struct shim_call *c) {
    long fd=c->args[0];
    if(shim_fd_reserved(fd)) return -EBADF;
    if(!shim_view_on() || in_band(fd) || sock_type(fd)!=SOCK_STREAM_) return shim_real(c);
    struct sun name;
    uint32_t len=sizeof(name);
    if(s3(getsockname,fd,&name,&len)) return shim_real(c);
    if(len>2) {
        unsigned n=net_dir(c);
        if(!n || len<2+n+1 || !same(name.path,netdir,n) || name.path[n]!='/') return shim_real(c);
    }
    struct stat st;
    if(s2(fstat,fd,&st)) return shim_real(c);
    long r=sock_call(c,APPOS_SOCK_AUTOBIND,fd,&st,1,0,0,0);
    if(r==-ENOTSOCK) return shim_real(c);
    return r?r:shim_real(c);
}

/* Whether an AF_UNIX socket could be a stand-in, by its own name: none (a fresh, a
 * connected or a relayed one), a path in the port directory (a bound or listening one, and
 * what accept(2) gave a listening one), or the abstract appos-net. name of a TCP client's
 * port. Any other name is the guest's own AF_UNIX socket, without asking the service. */
static int maybe_standin(struct shim_call *c, long fd) {
    struct sun name;
    uint32_t len=sizeof(name);
    memset(&name,0,sizeof(name));
    if(s3(getsockname,fd,&name,&len)) return 0;
    if(len<=2) return 1;
    if(!name.path[0]) return len>=2+11 && same(name.path+1,"appos-net.",10);
    unsigned n=net_dir(c);
    return n && len>=2+n+2 && same(name.path,netdir,n) && name.path[n]=='/';
}

/* What fd is (K_*): the table's answer while the file is the one it saw, else the
 * service's record's (M6-05: sent along, so a socket accept(2) gave a listening stand-in
 * gets its record). */
static int standin_kind(struct shim_call *c, long fd, struct stat *st) {
    if(fd<0 || in_band(fd) || shim_fd_reserved(fd) || s2(fstat,fd,st) || !S_ISSOCK(st->st_mode)) return K_NONE;
    if((unsigned long)fd<KIND_CAP) {
        struct kind_slot *k=&kinds[fd];
        int kind=__atomic_load_n(&k->kind,__ATOMIC_ACQUIRE);
        if(kind && k->ino==st->st_ino && k->dev==st->st_dev) return kind;
    }
    int kind=K_NONE, type=sock_type(fd);
    if((type==SOCK_DGRAM_ || type==SOCK_STREAM_) && maybe_standin(c,fd)) {
        long out[3]={0,0,0};
        if(!sock_call(c,APPOS_SOCK_QUERY,fd,st,0,0,0,out) && out[1]==type) {
            int v6=out[0]==AF_INET6_;
            if(type==SOCK_STREAM_) kind=v6?K_TCP6:K_TCP4;
            else kind=out[2]==IPPROTO_UDP_?(v6?K_UDP6:K_UDP4):(v6?K_PING6:K_PING4);
        }
    }
    kind_note(fd,st,kind,0);
    return kind;
}

/* What fd is to the datagram calls: a UDP or ping stand-in's kind, else K_NONE. */
static int udp_kind(struct shim_call *c, long fd, struct stat *st) {
    int kind=standin_kind(c,fd,st);
    return kind==K_TCP4 || kind==K_TCP6?K_NONE:kind;
}

int shim_standin(struct shim_call *c, long fd, struct shim_standin *out) {
    struct stat st;
    int kind=standin_kind(c,fd,&st);
    switch(kind) {
    case K_TCP4: case K_TCP6: *out=(struct shim_standin){AF_INET_,SOCK_STREAM_,6,0,0}; break;
    case K_UDP4: case K_UDP6: *out=(struct shim_standin){AF_INET_,SOCK_DGRAM_,IPPROTO_UDP_,0,0}; break;
    case K_PING4: *out=(struct shim_standin){AF_INET_,SOCK_DGRAM_,1,0,0}; break;
    case K_PING6: *out=(struct shim_standin){AF_INET6_,SOCK_DGRAM_,58,0,0}; break;
    default: return 0;
    }
    if(kind==K_TCP6 || kind==K_UDP6) out->family=AF_INET6_;
    out->dev=st.st_dev;
    out->ino=st.st_ino;
    return 1;
}

long shim_standin_call(struct shim_call *c, long op, long send_fd, const struct shim_standin *s,
                       long a3, long a4, long a5, long out[3]) {
    long args[6]={op,(long)s->dev,(long)s->ino,a3,a4,a5};
    struct shim_reply reply={.send_fd=(int)send_fd,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_SOCK,args,&reply);
    if(out) for(int i=0;i<3;i++) out[i]=reply.args[i];
    return r;
}

/* getsockname(2), getpeername(2) of a stand-in (dispatch.c, before fsops.c's): the
 * record's sockaddr_in or sockaddr_in6, cut to the guest's buffer, the full length back;
 * getpeername of an unconnected one ENOTCONN, of one whose non-blocking connect dials
 * after the dial (proto.h, SOCK_ADDR). 0 for any other socket. */
int shim_net_sockname(struct shim_call *c, long *out) {
    long fd=c->args[0], addr=c->args[1], lenp=c->args[2];
    struct shim_standin s;
    if(!shim_shm || !shim_view_on() || in_band(fd) || shim_fd_reserved(fd) || !addr || !lenp ||
       !shim_standin(c,fd,&s))
        return 0;
    uint32_t have=0;
    if(shim_guest_read(&have,lenp,4)) { *out=-EFAULT; return 1; }
    if((int)have<0) { *out=-EINVAL; return 1; }
    uint8_t buf[28];
    long n=shim_standin_call(c,APPOS_SOCK_ADDR,fd,&s,c->nr==__NR_getpeername,(long)buf,sizeof(buf),0);
    if(n<0) { *out=n; return 1; }
    uint32_t len=(uint32_t)n;
    if(shim_guest_write(addr,buf,have<len?have:len) || shim_guest_write(lenp,&len,4)) { *out=-EFAULT; return 1; }
    *out=0;
    return 1;
}

static int kind_v6(int kind) { return kind==K_UDP6 || kind==K_PING6; }

/* A UDP stand-in names a source once it sends: its port's path (SOCK_AUTOBIND). */
static long udp_source(struct shim_call *c, long fd, const struct stat *st) {
    if((unsigned long)fd<KIND_CAP && kinds[fd].ino==st->st_ino && kinds[fd].bound) return 0;
    long r=sock_call(c,APPOS_SOCK_AUTOBIND,fd,st,0,0,0,0);
    if(!r && (unsigned long)fd<KIND_CAP && kinds[fd].ino==st->st_ino) kinds[fd].bound=1;
    return r;
}

/* A send's wait for room, through the guest's signal mask, as shim_recv_wait's for data. */
static long send_wait(struct shim_call *c, long fd) {
    struct shim_thread *self=shim_current();
    struct { long sec, usec; } tv={0,0};
    unsigned size=sizeof(tv);
    struct timespec limit={0,0};
    int timed=!s5(getsockopt,fd,SOL_SOCKET_,SO_SNDTIMEO_,&tv,&size) && (tv.sec || tv.usec);
    limit.tv_sec=tv.sec;
    limit.tv_nsec=tv.usec*1000;
    unsigned long mask=SIGSET_WORD(c->uc->uc_sigmask)&~SHIM_SIGSYS_BIT;
    for(;;) {
        struct { int fd; short events, revents; } p={(int)fd,POLLOUT_,0};
        long r=s5(ppoll,&p,1,timed?&limit:0,&mask,8);
        if(r>0) return 0;
        if(!r) return -EAGAIN;
        if(r!=-EINTR) return r;
        if(shim_signal_interrupts(self)) return shim_signal_restart(self,-APPOS_ERESTARTSYS);
    }
}

static int nonblocking(long fd, long flags) {
    return (flags&MSG_DONTWAIT_) || (s3(fcntl,fd,F_GETFL,0)&O_NONBLOCK);
}

/* sendto or sendmsg, the guest's call with the name replaced (0: none), waiting as a
 * blocking socket would but through the guest's mask. */
static long send_as(struct shim_call *c, long fd, const struct gmsg *m, long flags, const void *name, uint32_t namelen) {
    struct gmsg local=*m;
    local.name=(uint64_t)name;
    local.namelen=namelen;
    for(;;) {
        long r=s3(sendmsg,fd,&local,flags|MSG_DONTWAIT_);
        if(r!=-EAGAIN || nonblocking(fd,flags)) return r;
        long w=send_wait(c,fd);
        if(w) return w;
    }
}

static long iov_total(const struct gmsg *m) {
    long total=0;
    for(uint64_t i=0;i<m->iovlen && i<1024;i++) {
        struct giov v;
        if(shim_guest_read(&v,(long)(m->iov+i*sizeof(v)),sizeof(v))) return -EFAULT;
        total+=(long)v.len;
    }
    return total;
}

/* The number after `kind` in the last part of an AF_UNIX name (u<port>, i<ident>); 0 if
 * the name is not one. */
static unsigned name_num(const char *path, unsigned long len, char kind) {
    while(len && !path[len-1]) len--;
    unsigned long at=0;
    for(unsigned long i=0;i<len;i++) if(path[i]=='/') at=i+1;
    if(len-at<2 || len-at>6 || path[at]!=kind || path[at+1]=='0') return 0;
    unsigned v=0;
    for(unsigned long i=at+1;i<len;i++) {
        if(path[i]<'0' || path[i]>'9') return 0;
        v=v*10+(unsigned)(path[i]-'0');
    }
    return v<=65535?v:0;
}

/* The external address a relay socket's name spells (relay.rs, peer_name): the last part
 * of the path is x<port>-<8 hex digits>-<port> or y<ident>-<8 hex digits>-0. */
static int relay_name(const char *path, unsigned long len, struct shim_inet *a) {
    while(len && !path[len-1]) len--;
    unsigned long at=0;
    for(unsigned long i=0;i<len;i++) if(path[i]=='/') at=i+1;
    if(len-at<13 || (path[at]!='x' && path[at]!='y')) return 0;   /* y1-<8 hex>-0 */
    unsigned long i=at+1;
    unsigned local=0, digits=0;
    while(i<len && path[i]>='0' && path[i]<='9' && digits<6) { local=local*10+(unsigned)(path[i++]-'0'); digits++; }
    if(!digits || !local || local>65535 || i>=len || path[i++]!='-') return 0;
    uint32_t ip=0;
    for(int k=0;k<8;k++,i++) {
        if(i>=len) return 0;
        char ch=path[i];
        unsigned d=ch>='0' && ch<='9'?(unsigned)(ch-'0'):ch>='a' && ch<='f'?(unsigned)(ch-'a'+10):16;
        if(d>15) return 0;
        ip=ip<<4|d;
    }
    if(i>=len || path[i++]!='-') return 0;
    unsigned port=0;
    digits=0;
    while(i<len && path[i]>='0' && path[i]<='9' && digits<6) { port=port*10+(unsigned)(path[i++]-'0'); digits++; }
    if(i!=len || !digits || port>65535 || (path[at]=='y' && port)) return 0;
    memset(a,0,sizeof(*a));
    a->family=AF_INET_;
    a->ip[0]=(uint8_t)(ip>>24);a->ip[1]=(uint8_t)(ip>>16);a->ip[2]=(uint8_t)(ip>>8);a->ip[3]=(uint8_t)ip;
    a->port=(uint16_t)port;
    return 1;
}

static void put_num(char *p, unsigned *n, unsigned v) {
    char d[10];
    unsigned k=0;
    do { d[k++]=(char)('0'+v%10); v/=10; } while(v && k<sizeof(d));
    while(k) p[(*n)++]=d[--k];
}

/* The relay's socket for destination a of the stand-in named by `local`: its sockaddr_un
 * length, 0 without a directory or room. */
static uint32_t relay_path(struct shim_call *c, int ping, unsigned local, const struct shim_inet *a, struct sun *out) {
    unsigned n=net_dir(c);
    if(!n || n+24>sizeof(out->path)) return 0;
    out->family=AF_UNIX_;
    memcpy(out->path,netdir,n);
    out->path[n++]='/';
    out->path[n++]=ping?'y':'x';
    put_num(out->path,&n,local);
    out->path[n++]='-';
    static const char hex[]="0123456789abcdef";
    for(int k=0;k<4;k++) { out->path[n++]=hex[a->ip[k]>>4]; out->path[n++]=hex[a->ip[k]&15]; }
    out->path[n++]='-';
    put_num(out->path,&n,ping?0:a->port);
    out->path[n]=0;
    return 2+n+1;
}

/* A datagram from a UDP or ping stand-in to an external IPv4 address: to the relay's socket
 * for it, made by the service first when it is not there (SOCK_ROUTE). */
static long relay_send(struct shim_call *c, long fd, const struct stat *st, int kind, const struct shim_inet *a,
                       const struct gmsg *m, long flags) {
    int ping=kind==K_PING4 || kind==K_PING6;
    if(a->family!=AF_INET_) return -ENETUNREACH;          /* no global IPv6 address */
    if(!ping && !a->port) return -EINVAL;
    for(int asked=0;;asked=1) {
        struct sun name;
        uint32_t len=sizeof(name);
        memset(&name,0,sizeof(name));
        unsigned local=0;
        if(!s3(getsockname,fd,&name,&len) && len>2) local=name_num(name.path,len-2,ping?'i':'u');
        if(local) {
            struct sun sun;
            uint32_t sunlen=relay_path(c,ping,local,a,&sun);
            if(!sunlen) return -ENETUNREACH;
            long r=send_as(c,fd,m,flags,&sun,sunlen);
            if((r!=-ENOENT && r!=-ECONNREFUSED) || asked) return r;
        } else if(asked) {
            return -ENETUNREACH;
        }
        uint8_t raw[16];
        if(shim_inet_encode(a,AF_INET_,raw)!=16) return -EINVAL;
        long r=sock_call(c,APPOS_SOCK_ROUTE,fd,st,(long)raw,16,0,0);
        if(r) return r;
        if(!ping && (unsigned long)fd<KIND_CAP && kinds[fd].ino==st->st_ino) kinds[fd].bound=1;
    }
}

/* A send naming an inet address: 1 with *out set when fd is a stand-in. On a TCP one the
 * name is ignored, as tcp_sendmsg does; on a UDP or ping one it is the port table's or
 * nobody's (docs/12 §4.3). */
static int inet_send(struct shim_call *c, long fd, const struct gmsg *m, long flags, long *out) {
    uint16_t family=0xffff;
    if(!shim_view_on() || !m->name || m->namelen<2 || shim_guest_read(&family,(long)m->name,2) ||
       (family!=AF_INET_ && family!=AF_INET6_ && family!=AF_UNSPEC_))
        return 0;
    struct stat st;
    int kind=udp_kind(c,fd,&st);
    if(kind==K_NONE) {
        long q[3]={0,0,0};
        if(sock_type(fd)!=SOCK_STREAM_ || sock_call(c,APPOS_SOCK_QUERY,-1,&st,0,0,0,q)) return 0;
        /* A stream's blocking send is all or nothing: the kernel's own wait. */
        struct gmsg plain=*m;
        plain.name=0;
        plain.namelen=0;
        *out=s3(sendmsg,fd,&plain,flags);
        return 1;
    }
    int v6=kind_v6(kind);
    uint8_t raw[128];
    uint32_t len=m->namelen<sizeof(raw)?m->namelen:(uint32_t)sizeof(raw);
    if(shim_guest_read(raw,(long)m->name,len)) { *out=-EFAULT; return 1; }
    if(v6 && family==AF_UNSPEC_) { *out=send_as(c,fd,m,flags,0,0); return 1; }   /* udpv6_sendmsg: no name */
    if(v6 && family!=AF_INET6_ && family!=AF_INET_) { *out=-EINVAL; return 1; }
    struct shim_inet a;
    long r=shim_inet_parse(raw,len,v6?AF_INET6_:AF_INET_,v6?SHIM_INET_V4_ON_V6:SHIM_INET_UNSPEC_AS_V4,&a);
    if(r) { *out=r; return 1; }
    switch(shim_inet_class(&a)) {
    case SHIM_INET_MULTICAST:
        /* Dropped, and sent as far as the guest can tell: nothing reaches the LAN. */
        *out=iov_total(m);
        return 1;
    case SHIM_INET_GATEWAY: *out=-ECONNREFUSED; return 1;
    /* M7-05: the guest's DNS server is the relay's way too; the service has its socket
     * (x<port>-0a000203-53) only while it answers, else SOCK_ROUTE says ENETUNREACH. */
    case SHIM_INET_DNS:
    case SHIM_INET_EXTERNAL: *out=relay_send(c,fd,&st,kind,&a,m,flags); return 1;
    default: break;
    }
    if(kind==K_PING4 || kind==K_PING6) { *out=iov_total(m); return 1; }   /* no local echo */
    if(!a.port) { *out=-EINVAL; return 1; }
    r=udp_source(c,fd,&st);
    if(r) { *out=r; return 1; }
    struct sun sun;
    uint32_t sunlen=port_path(c,'u',a.port,&sun);
    if(!sunlen) { *out=-ENETUNREACH; return 1; }
    r=send_as(c,fd,m,flags,&sun,sunlen);
    /* Nobody at the port, or a socket connected elsewhere: UDP drops it. */
    if(r==-ENOENT || r==-ECONNREFUSED || r==-EPERM) r=iov_total(m);
    *out=r;
    return 1;
}

/* Where a datagram to a UDP stand-in came from: the external address a relay socket's
 * name spells; else the loopback address of the receiver's family, with the port its
 * sender's path carries. */
static uint32_t source_of(int kind, const struct sun *sun, uint32_t sunlen, uint8_t out[28]) {
    struct shim_inet a;
    memset(&a,0,sizeof(a));
    char proto=0;
    uint16_t port=0;
    if(sunlen>2 && relay_name(sun->path,sunlen-2,&a)) {
        long n=shim_inet_encode(&a,kind_v6(kind)?AF_INET6_:AF_INET_,out);
        return n>0?(uint32_t)n:0;
    }
    if(sunlen>2 && shim_inet_port_name(sun->path,sunlen-2,&proto,&port) && proto=='u') a.port=port;
    if(kind_v6(kind)) { a.family=AF_INET6_; a.ip[15]=1; }
    else { a.family=AF_INET_; a.ip[0]=127; a.ip[3]=1; }
    long n=shim_inet_encode(&a,kind_v6(kind)?AF_INET6_:AF_INET_,out);
    return n>0?(uint32_t)n:0;
}

static long recv_loop(struct shim_call *c, long fd, struct gmsg *m, long flags) {
    for(;;) {
        long r=s3(recvmsg,fd,m,flags|MSG_DONTWAIT_);
        if(r!=-EAGAIN || nonblocking(fd,flags)) return r;
        long w=shim_recv_wait(c,fd);
        if(w) return w;
    }
}

/* dispatch.c's recvmsg, before identity.c's: 1 with *out set for a UDP or ping stand-in. */
int shim_net_recvmsg(struct shim_call *c, long *out) {
    long fd=c->args[0], msg=c->args[1], flags=(int)c->args[2];
    struct stat st;
    if(!shim_view_on() || shim_fd_reserved(fd)) return 0;
    int kind=udp_kind(c,fd,&st);
    if(kind==K_NONE) return 0;
    struct gmsg m;
    if(shim_guest_read(&m,msg,sizeof(m))) { *out=-EFAULT; return 1; }
    struct gmsg local=m;
    struct sun sun;
    memset(&sun,0,sizeof(sun));
    local.name=(uint64_t)&sun;
    local.namelen=sizeof(sun);
    long r=recv_loop(c,fd,&local,flags);
    if(r>=0) {
        uint32_t namelen=0;
        if(m.name) {
            uint8_t src[28];
            namelen=source_of(kind,&sun,local.namelen,src);
            if(shim_guest_write((long)m.name,src,namelen<m.namelen?namelen:m.namelen)) r=-EFAULT;
        }
        if(shim_guest_write(msg+(long)__builtin_offsetof(struct gmsg,namelen),&namelen,sizeof(namelen)) ||
           shim_guest_write(msg+(long)__builtin_offsetof(struct gmsg,controllen),&local.controllen,sizeof(local.controllen)) ||
           shim_guest_write(msg+(long)__builtin_offsetof(struct gmsg,flags),&local.flags,sizeof(local.flags)))
            r=-EFAULT;
    }
    *out=r;
    return 1;
}

/* For tests, from the guest's own stack: the address fd's record keeps, as getsockname
 * (peer 0) or getpeername (1) of an inet socket would say it; its length. */
long shim_net_addr(long fd, int peer, void *buf, unsigned size) {
    struct stat st;
    if(in_band(fd) || s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return -ENOTSOCK;
    long args[6]={APPOS_SOCK_ADDR,(long)st.st_dev,(long)st.st_ino,peer,(long)buf,size};
    struct shim_reply reply={.send_fd=(int)fd,.recv_fd=-1};
    return shim_service_closed_any(APPOS_NR_SOCK,args,&reply);
}

/* For tests: the port directory, into out; its length, 0 without one. */
long shim_net_dir(char *out, unsigned size) {
    unsigned n=net_dir(0);
    if(!n || n+1>size) return 0;
    memcpy(out,netdir,n+1);
    return n;
}

/* The family of fd's stand-in record, 0 for a fd that is none. */
static long standin_family(struct shim_call *c, long fd) {
    struct stat st;
    if(in_band(fd) || s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return 0;
    long args[6]={APPOS_SOCK_QUERY,(long)st.st_dev,(long)st.st_ino,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,APPOS_NR_SOCK,args,&reply)?0:reply.args[0];
}

/* For tests, from the guest's own stack: what the record of fd's stand-in says it is, 0
 * with family, type and protocol in out, -ENOTSOCK for a fd that is no stand-in. */
long shim_net_query(long fd, long out[3]) {
    struct stat st;
    if(in_band(fd) || s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return -ENOTSOCK;
    long args[6]={APPOS_SOCK_QUERY,(long)st.st_dev,(long)st.st_ino,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_closed_any(APPOS_NR_SOCK,args,&reply);
    if(!r) for(int i=0;i<3;i++) out[i]=reply.args[i];
    return r;
}

static long nl_call(struct shim_call *c, long nr, long fd, long a2, long a3, long a4, long a5, long out[3]) {
    uint64_t dev, ino;
    if(!nl_key(fd,&dev,&ino)) return -ENOTSOCK;
    long args[6]={(long)dev,(long)ino,a2,a3,a4,a5};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,nr,args,&reply);
    if(out) for(int i=0;i<3;i++) out[i]=reply.args[i];
    return r;
}

/* bind(2) and connect(2) on a netlink stand-in. */
long shim_nl_bind(struct shim_call *c, int connect) {
    return nl_call(c,APPOS_NR_NL_BIND,c->args[0],c->args[1],c->args[2],connect,0,0);
}

/* getsockname(2), getpeername(2): netlink_getname, a whole sockaddr_nl. */
long shim_nl_name(struct shim_call *c, int peer) {
    long out[3];
    uint32_t have=0;
    if(shim_guest_read(&have,c->args[2],4)) return -EFAULT;
    if((int)have<0) return -EINVAL;
    long r=nl_call(c,APPOS_NR_NL_NAME,c->args[0],peer,0,0,0,out);
    if(r) return r;
    struct { uint16_t family, pad; uint32_t pid, groups; } nl={AF_NETLINK_,0,(uint32_t)out[0],(uint32_t)out[1]};
    uint32_t len=sizeof(nl);
    if(shim_guest_write(c->args[1],&nl,have<len?have:len) || shim_guest_write(c->args[2],&len,4)) return -EFAULT;
    return 0;
}

static long nl_send(struct shim_call *c, long fd, const struct gmsg *m, long flags) {
    return nl_call(c,APPOS_NR_NL_SEND,fd,(long)m,flags,0,0,0);
}

/* write and writev from vfd.c's band read/write, for a netlink stand-in. */
long shim_nl_write(struct shim_call *c) {
    struct giov one={(uint64_t)c->args[1],(uint64_t)c->args[2]};
    struct gmsg m={0};
    if(c->nr==__NR_write) { m.iov=(uint64_t)&one; m.iovlen=1; }
    else { m.iov=(uint64_t)c->args[1]; m.iovlen=(uint64_t)c->args[2]; }
    return nl_send(c,c->args[0],&m,0);
}

static long sys_sendto(struct shim_call *c) {
    long fd=c->args[0];
    if(shim_fd_reserved(fd)) return -EBADF;
    struct giov one={(uint64_t)c->args[1],(uint64_t)c->args[2]};
    struct gmsg m={0};
    m.iov=(uint64_t)&one;
    m.iovlen=1;
    m.name=(uint64_t)c->args[4];
    m.namelen=(uint32_t)c->args[5];
    if(shim_nl_fd(fd)) return nl_send(c,fd,&m,c->args[3]);
    long out;
    if(!in_band(fd) && inet_send(c,fd,&m,(int)c->args[3],&out)) return out;
    struct sun_ dest;
    long len;
    out=abstract_dest(c->args[4],(int)c->args[5],&dest,&len);
    if(out) return out;
    if(len!=(int)c->args[5])
        return s6(sendto,fd,c->args[1],c->args[2],c->args[3],&dest,len);
    if(in_band(fd)) return shim_real(c);
    /* M6-03's filter (udp_arm): any other sendto naming an address. */
    if(sock_type(fd)==SOCK_STREAM_ || sock_type(fd)<0) return shim_real(c);
    return send_as(c,fd,&m,(int)c->args[3],(const void *)m.name,m.namelen);
}

static long sys_sendmsg(struct shim_call *c) {
    long fd=c->args[0];
    if(shim_fd_reserved(fd)) return -EBADF;
    struct gmsg m;
    if(shim_nl_fd(fd)) {
        if(shim_guest_read(&m,c->args[1],sizeof(m))) return -EFAULT;
        return nl_send(c,fd,&m,c->args[2]);
    }
    if(shim_guest_read(&m,c->args[1],sizeof(m))) return -EFAULT;
    long out;
    if(!in_band(fd) && inet_send(c,fd,&m,(int)c->args[2],&out)) return out;
    struct sun_ dest;
    long len;
    out=abstract_dest((long)m.name,(int)m.namelen,&dest,&len);
    if(out) return out;
    if(len!=(int)m.namelen) {
        m.name=(uint64_t)&dest;
        m.namelen=(uint32_t)len;
        return s3(sendmsg,fd,&m,c->args[2]);
    }
    if(in_band(fd)) return shim_real(c);
    /* M6-03's filter: every other sendmsg. A stream's blocking send is all or nothing. */
    int type=sock_type(fd);
    if(type==SOCK_STREAM_ || type<0) return shim_real(c);
    return send_as(c,fd,&m,(int)c->args[2],(const void *)m.name,m.namelen);
}

/* What the kernel's netlink_recvmsg names as the sender: the kernel itself. */
static void kernel_name(long name, long lenp) {
    struct { uint16_t family, pad; uint32_t pid, groups; } nl={AF_NETLINK_,0,0,0};
    uint32_t have=0, len=sizeof(nl);
    if(!name || !lenp || shim_guest_read(&have,lenp,4)) return;
    if(!shim_guest_write(name,&nl,have<len?have:len)) shim_guest_write(lenp,&len,4);
}

/* recvfrom through the guest's signal mask, as identity.c's recvmsg waits. */
static long sys_recvfrom(struct shim_call *c) {
    long fd=c->args[0], flags=(int)c->args[3];
    if(shim_fd_reserved(fd)) return -EBADF;
    if(!shim_service_present() || !shim_view_on()) return shim_real(c);
    if(!shim_nl_fd(fd)) {
        /* UDP stand-ins retain their inet source; all other trapped addresses
         * use a full kernel buffer before copying a guest-sized result. */
        struct stat st;
        int kind=in_band(fd)?K_NONE:udp_kind(c,fd,&st);
        if(kind==K_NONE) {
            uint8_t address[128]={0};
            uint32_t have=0, len=sizeof(address);
            long addr=c->args[4], lenp=c->args[5];
            if(addr && lenp && shim_guest_read(&have,lenp,4)) return -EFAULT;
            if(addr && lenp && (int)have<0) return -EINVAL;
            long r;
            for(;;) {
                r=s6(recvfrom,fd,c->args[1],c->args[2],flags&MSG_WAITALL_?flags:flags|MSG_DONTWAIT_,
                     addr?(long)address:0,addr?(lenp?(long)&len:0):0);
                if((flags&MSG_WAITALL_) || r!=-EAGAIN || nonblocking(fd,flags)) break;
                long w=shim_recv_wait(c,fd);
                if(w) return w;
            }
            if(r>=0 && addr && lenp) {
                long out=shim_abstract_copy(addr,lenp,have,address,len);
                if(out) return out;
            }
            return r;
        }
        struct giov one={(uint64_t)c->args[1],(uint64_t)c->args[2]};
        struct sun sun;
        memset(&sun,0,sizeof(sun));
        struct gmsg m={0};
        m.iov=(uint64_t)&one;
        m.iovlen=1;
        m.name=(uint64_t)&sun;
        m.namelen=sizeof(sun);
        long r=recv_loop(c,fd,&m,flags);
        if(r>=0 && c->args[4] && c->args[5]) {
            uint32_t have=0;
            uint8_t src[28];
            uint32_t n=source_of(kind,&sun,m.namelen,src);
            if(shim_guest_read(&have,c->args[5],4) || shim_guest_write(c->args[4],src,have<n?have:n) ||
               shim_guest_write(c->args[5],&n,4))
                return -EFAULT;
        }
        return r;
    }
    long r;
    for(;;) {
        r=s6(recvfrom,fd,c->args[1],c->args[2],flags|MSG_DONTWAIT_,0,0);
        if(r!=-EAGAIN || (flags&MSG_DONTWAIT_) || (s3(fcntl,fd,F_GETFL,0)&O_NONBLOCK)) break;
        long w=shim_recv_wait(c,fd);
        if(w) return w;
    }
    if(r>=0) kernel_name(c->args[4],c->args[5]);
    return r;
}

/* accept's fd is returned unchanged. A failed copyout closes the new fd, as
 * the kernel does when move_addr_to_user fails. No UDP socket can accept. */
static long sys_accept(struct shim_call *c) {
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(!c->args[1]) return shim_real(c);
    uint8_t address[128]={0};
    uint32_t have=0, len=sizeof(address);
    if(!c->args[2] || shim_guest_read(&have,c->args[2],4)) return -EFAULT;
    if((int)have<0) return -EINVAL;
    /* accept(2) is accept4 with no flags: an arm64 App's host seccomp policy has no plain accept
     * (bionic only calls accept4), which the guest's own static programs may still use. */
    long r=sc(__NR_accept4,c->args[0],(long)address,(long)&len,c->nr==__NR_accept4?c->args[3]:0,0,0);
    if(r<0) return r;
    /* M6-05 (docs/12 §4.6): a listening stand-in's connection names its inet peer, the
     * client's address as the port table had it. A connection the service made into the
     * port (docs/12 §4.8) has no client record: its AF_UNIX name, as before. */
    struct shim_standin s, conn;
    if(shim_view_on() && !in_band(c->args[0]) && shim_standin(c,c->args[0],&s) && s.type==SOCK_STREAM_ &&
       shim_standin(c,r,&conn)) {
        uint8_t peer[28];
        long n=shim_standin_call(c,APPOS_SOCK_ADDR,r,&conn,1,(long)peer,sizeof(peer),0);
        if(n>0) {
            uint32_t full=(uint32_t)n;
            if(shim_guest_write(c->args[1],peer,have<full?have:full) || shim_guest_write(c->args[2],&full,4)) {
                s1(close,r);
                return -EFAULT;
            }
            return r;
        }
    }
    long out=shim_abstract_copy(c->args[1],c->args[2],have,address,len);
    if(out) { s1(close,r); return out; }
    return r;
}

/* IP_MULTICAST_IF .. IP_DROP_SOURCE_MEMBERSHIP, MCAST_JOIN_GROUP .. MCAST_MSFILTER and
 * IP_MULTICAST_ALL at SOL_IP; IPV6_MULTICAST_IF .. IPV6_DROP_MEMBERSHIP, IPV6_MULTICAST_ALL
 * and the MCAST_* at SOL_IPV6. */
static int mcast_opt(long level, long optname) {
    if(level==SOL_IP_) return (optname>=IP_MULTICAST_IF_ && optname<=40) || (optname>=42 && optname<=49);
    if(level==SOL_IPV6_) return (optname>=IPV6_MULTICAST_IF_ && optname<=21) || optname==29 || (optname>=42 && optname<=48);
    return 0;
}

/* get/setsockopt from identity.c: 1 with *out set when the call was the network's. Past an
 * inet protocol's own options its getsockopt and setsockopt go to nf_sockopt, which reaches
 * the tables of the socket's family: IPT_SO_* (64 to 67) at SOL_IP of an AF_INET socket,
 * IP6T_SO_* (64 to 69: the revisions are 68 and 69) at SOL_IPV6 of an AF_INET6 one. A raw
 * stand-in is either, by the level it is asked at. */
int shim_net_sockopt(struct shim_call *c, int set, long *out) {
    long fd=c->args[0], level=c->args[1], optname=c->args[2], optval=c->args[3], optlen=c->args[4];
    if(!shim_view_on()) return 0;
    /* M6-05: a stand-in's options (sockopt.c); the tables' optnames stay nf_sockopt's. */
    if(!shim_nf_sockopt((int)level,(int)optname,set) && shim_sockopt(c,set,out)) return 1;
    if(set && mcast_opt(level,optname)) {
        /* M6-03: joined, left and set on a UDP or ping stand-in, as far as the guest can
         * tell; the record keeps them, and no group is ever joined on the host. */
        struct stat st;
        int kind=udp_kind(c,fd,&st);
        if(kind==K_NONE) return 0;
        if((int)optlen<0) { *out=-EINVAL; return 1; }
        *out=sock_call(c,APPOS_SOCK_OPT,-1,&st,level,(optname&0xffffffffL)|((long)(uint32_t)optlen<<32),optval,0);
        return 1;
    }
    if(level==SOL_NETLINK_) {
        if(!shim_nl_fd(fd)) return 0;
        *out=nl_call(c,APPOS_NR_NL_OPT,fd,set,optname,optval,set?(long)(uint32_t)optlen:optlen,0);
        return 1;
    }
    /* The raw stand-in in the band and the guest's other sockets: 64 to 69 as before M6-05. */
    if((level!=SOL_IP_ && level!=SOL_IPV6_) || optname<64 || optname>(set?65:level==SOL_IP_?67:69)) return 0;
    long family;
    if(in_band(fd) && sock_type(fd)==SOCK_DGRAM_) family=level==SOL_IP_?AF_INET_:AF_INET6_;
    else {
        int v=0;
        uint32_t len=sizeof(v);
        if(s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len)) return 0;
        /* An inet stand-in (M6-02) is the family its record says. */
        if(v==AF_UNIX_) v=(int)standin_family(c,fd);
        if(!(v==AF_INET_ && level==SOL_IP_) && !(v==AF_INET6_ && level==SOL_IPV6_)) return 0;
        family=v;
    }
    int len=0;
    if(set) len=(int)optlen;
    else {
        if(shim_guest_read(&len,optlen,sizeof(len))) { *out=-EFAULT; return 1; }
        if(len<0) { *out=-EINVAL; return 1; }
    }
    long args[6]={family,set,optname,optval,(long)(uint32_t)len,0};
    *out=shim_service_call(c,APPOS_NR_XT,args);
    /* nf_getsockopt puts the length back as it was. */
    if(!set && *out>=0 && shim_guest_write(optlen,&len,sizeof(len))) *out=-EFAULT;
    return 1;
}

/* M7-03 (proto.h, NET_IFREQ): the interface ioctls a socket answers from its network
 * namespace's devices. Here that is the instance's links (netlink.rs), never the host's:
 * if_nametoindex("eth0") is SIOCGIFINDEX, and the host has no eth0 (RouteController's
 * ESRCH in P0); iproute2's SIOCGIFNAME of ifindex 2 named the host's bond0 or dummy0.
 * The kernel takes cmd as an unsigned int. SIOCOUTQNSD (a protocol's) and SIOCGSKNS (a
 * namespace fd) are not the devices', nor SIOCPROTOPRIVATE (0x89e0: AF_UNIX's own). */
static int ifreq_cmd(unsigned cmd) {
    if(cmd>=0x890b && cmd<=0x89df) return cmd!=0x894b && cmd!=0x894c;
    return (cmd>=0x89f0 && cmd<=0x89ff) || (cmd>=0x8b00 && cmd<=0x8bff);
}
int shim_net_ioctl(struct shim_call *c, long *out) {
    long fd=c->args[0];
    unsigned cmd=(unsigned)c->args[1];
    struct stat st;
    struct shim_standin s;
    if(!ifreq_cmd(cmd) || !shim_view_on() || s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return 0;
    /* The family the guest made it with: inet_ioctl answers SIOCGIFADDR and the like only
     * for AF_INET. The raw stand-in in the band is taken as AF_INET. */
    long family=0;
    if(shim_nl_fd(fd)) family=AF_NETLINK_;
    else if(in_band(fd) && sock_type(fd)==SOCK_DGRAM_) family=AF_INET_;
    else if(shim_standin(c,fd,&s)) family=s.family;
    else {
        int v=0;
        uint32_t len=sizeof(v);
        if(!s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len)) family=v;
    }
    long args[6]={(long)cmd,c->args[2],family,0,0,0};
    *out=shim_service_call(c,APPOS_NR_NET_IFREQ,args);
    return 1;
}

/* getsockopt and setsockopt until identity.c's handlers, which ask shim_net_sockopt first too. */
static long sys_sockopt(struct shim_call *c) {
    long out;
    if(shim_net_sockopt(c,c->nr==__NR_setsockopt,&out)) return out;
    return shim_real(c);
}

static const struct { long nr; shim_fast_fn fn; } handlers[]={
    {__NR_getsockopt,sys_sockopt},{__NR_setsockopt,sys_sockopt},
    {__NR_sendto,sys_sendto},{__NR_sendmsg,sys_sendmsg},{__NR_recvfrom,sys_recvfrom},
    {__NR_listen,sys_listen},{__NR_accept,sys_accept},{__NR_accept4,sys_accept},
};

/* M6-03: what traps in a process once it has a UDP or ping stand-in. Inherited by its
 * children and kept through exec, so an image that makes another stand-in after an exec
 * stacks a second copy; the calls answer the same. The optnames trap at every level:
 * SO_RCVTIMEO and its neighbours pass through shim_net_sockopt untouched. */
static const unsigned udp_nrs[]={
    SHIM_TRAP_IF_ARG(__NR_sendto,4),SHIM_TRAP_IF_ARG(__NR_recvfrom,4),__NR_sendmsg,__NR_recvmsg,
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,17),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,18),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,19),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,20),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,21),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,29),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,32),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,34),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,35),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,36),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,37),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,38),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,39),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,40),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,42),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,43),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,44),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,45),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,46),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,47),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,48),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,49),
};
static int udp_filtered;

static void udp_arm(void) {
    static const struct shim_config cfg={udp_nrs,sizeof(udp_nrs)/sizeof(udp_nrs[0])};
    if(__atomic_load_n(&udp_filtered,__ATOMIC_ACQUIRE)) return;
    if(!shim_install_filter(&cfg)) __atomic_store_n(&udp_filtered,1,__ATOMIC_RELEASE);
}

void shim_net_arm(void) {
    for(unsigned i=0;i<sizeof(handlers)/sizeof(handlers[0]);i++)
        shim_set_fast((unsigned)handlers[i].nr,handlers[i].fn);
}
