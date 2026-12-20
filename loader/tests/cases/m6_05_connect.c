/* M6-05 (docs/12 §4.6): what a stand-in says it is and when it connects, as guest calls
 * under the production filter on an @boot instance. The external end is m6_04's peer
 * (loader/tests/x86/peer; on a device the LAN container whose address device-run puts in
 * files/m6_04_peer); a case that needs it ends with 77 when this App cannot reach it by a
 * socket of its own (the environment, not the relay).
 *   m6_05_names     getsockname and getpeername through the real calls name inet
 *                   addresses (a listener, its client, the connection accept gave it, on v4
 *                   and v6 sockets); an unconnected one's getpeername is ENOTCONN; accept and
 *                   accept4 fill the client's address (cut to a short buffer, the full
 *                   length back; plain accept is the shim's accept4: an arm64 App's host
 *                   policy has none); a NULL address still accepts (accept4); SO_DOMAIN and SO_PROTOCOL of
 *                   stand-ins are the guest's, of the guest's own AF_UNIX sockets the kernel's.
 *   m6_05_nonblock  the gate open: a non-blocking connect to the peer is EINPROGRESS at
 *                   once; poll says writable within 3 s (its revents, and a write before
 *                   confirming, go in an info row); SO_ERROR waits for the dial and says 0;
 *                   getpeername names the peer; the next connect is 0, the one after
 *                   EISCONN; the stream echoes. To a refused port: EINPROGRESS, getpeername
 *                   ENOTCONN, SO_ERROR ECONNREFUSED once then 0, connect ECONNABORTED, and
 *                   the same socket dials the echo port after; a second refused one tells
 *                   connect itself ECONNREFUSED.
 *   m6_05_relayopt  the gate open: TCP_NODELAY, SO_KEEPALIVE, TCP_KEEPIDLE, TCP_KEEPINTVL,
 *                   TCP_KEEPCNT set before and after connect read back; where /proc/net/tcp
 *                   is readable (the x86_64 loop) the relay's host connection to the peer
 *                   has the keepalive timer running within the idle time the guest set
 *                   (set before the dial, and on a second connection after it). */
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
#define SOCK_NONBLOCK_ 04000
#define SOL_SOCKET_ 1
#define SOL_TCP_ 6
#define SO_ERROR_ 4
#define SO_KEEPALIVE_ 9
#define SO_PROTOCOL_ 38
#define SO_DOMAIN_ 39
#define TCP_NODELAY_ 1
#define TCP_KEEPIDLE_ 4
#define TCP_KEEPINTVL_ 5
#define TCP_KEEPCNT_ 6
#define SHUT_WR_ 1
#define POLLOUT_ 4
#define EPH_LOW 32768
#define EPH_HIGH 60999
#define ECHO_PORT 17007
#define REFUSED_PORT 17009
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
struct sin6 { uint16_t family, port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };
static int eq(const void *a,const void *b,unsigned long n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}
static uint16_t be16(uint16_t v) { return (uint16_t)(v>>8|v<<8); }
static const uint8_t LOOP4[4]={127,0,0,1}, ANY4[4]={0,0,0,0}, GUEST4[4]={10,0,2,15};

/* The peer's address: files/m6_04_peer (device-run writes it), else the x86_64 loop's. */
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

/* An info row: {"check":"<check>","case":"<what>","result":"info","detail":{…}}. */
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

/* Whether this App, by its own socket, reaches the peer's echo port within 3 s. */
static int app_reaches_peer(const char *check) {
    struct sin to=peer4(ECHO_PORT);
    long fd=s3(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_|02000000,0);
    int ok=0;
    if(fd>=0) {
        long r=s3(connect,fd,&to,sizeof(to));
        if(r==-EINPROGRESS) {
            struct { int fd; short events, revents; } p={(int)fd,POLLOUT_,0};
            struct timespec limit={3,0};
            if(s5(ppoll,&p,1,&limit,0,8)==1) {
                int err=-1;unsigned len=sizeof(err);
                ok=!s5(getsockopt,fd,SOL_SOCKET_,SO_ERROR_,&err,&len) && !err;
            }
        } else ok=!r;
        s1(close,fd);
    }
    if(!ok) { row_begin(check,"premise");row_num("app_reaches_peer",0);row_end(); }
    return ok;
}

/* The guest's getsockname (peer 0) or getpeername (1): an AF_INET name of ip and port
 * (-1: any ephemeral one) of length 16. */
static int name4(long fd,int peer,const uint8_t ip[4],long port) {
    struct sin a;memset(&a,0xee,sizeof(a));
    unsigned len=sizeof(a);
    long r=peer?gc(getpeername,fd,&a,&len,0):gc(getsockname,fd,&a,&len,0);
    if(r || len!=sizeof(a) || a.family!=AF_INET_ || eq(a.addr,ip,4)) return 0;
    return port<0?be16(a.port)>=EPH_LOW && be16(a.port)<=EPH_HIGH:be16(a.port)==port;
}
static int opt_int(long fd,int level,int name) {
    int v=-12345;unsigned len=sizeof(v);
    long r=gc6(getsockopt,fd,level,name,&v,&len,0);
    return r?(int)r:len==sizeof(v)?v:-99999;
}
static long set_int(long fd,int level,int name,int v) {
    return gc6(setsockopt,fd,level,name,&v,sizeof(v),0);
}

/* Reads to EOF: the count, -errno. */
static long read_all(long fd,char *buf,long cap) {
    long got=0;
    for(;;) {
        long r=gc(read,fd,buf+got,cap-got,0);
        if(r<0) return r;
        if(!r) return got;
        got+=r;
        if(got==cap) return got;
    }
}

CASE(m6_05_names) {
    int r=setup(0);if(r) return r;
    /* A listener on the wildcard address, and its unconnected state. */
    long l=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,l>=0);
    struct sin any={AF_INET_,be16(4501),{0},{0}};
    CHECK(2,gc(bind,l,&any,sizeof(any),0)==0 && gc(listen,l,4,0,0)==0);
    CHECK(3,name4(l,0,ANY4,4501));
    struct sin a;unsigned len=sizeof(a);
    CHECK(4,gc(getpeername,l,&a,&len,0)==-ENOTCONN);
    long fresh=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(5,name4(fresh,0,ANY4,0) && gc(getpeername,fresh,&a,&len,0)==-ENOTCONN);
    len=(unsigned)-1;CHECK(6,gc(getsockname,fresh,&a,&len,0)==-EINVAL);
    /* A client by loopback, and the connection accept4 gives with its address. */
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    struct sin loop={AF_INET_,be16(4501),{127,0,0,1},{0}};
    CHECK(10,gc(connect,c,&loop,sizeof(loop),0)==0);
    CHECK(11,name4(c,1,LOOP4,4501) && name4(c,0,LOOP4,-1));
    struct sin mine;len=sizeof(mine);CHECK(12,!gc(getsockname,c,&mine,&len,0));
    struct sin got;memset(&got,0xee,sizeof(got));len=sizeof(got);
    long s=gc(accept4,l,&got,&len,02000000);CHECK(13,s>=0);
    CHECK(14,len==sizeof(got) && got.family==AF_INET_ && !eq(got.addr,LOOP4,4) && got.port==mine.port);
    CHECK(15,name4(s,0,LOOP4,4501) && name4(s,1,LOOP4,be16(mine.port)));
    CHECK(16,opt_int(s,SOL_SOCKET_,SO_DOMAIN_)==AF_INET_ && opt_int(s,SOL_SOCKET_,SO_PROTOCOL_)==6);
    CHECK(17,opt_int(c,SOL_SOCKET_,SO_DOMAIN_)==AF_INET_ && opt_int(c,SOL_SOCKET_,SO_PROTOCOL_)==6);
    /* accept: a 4-byte buffer gets 4 bytes and the full length; a NULL one accepts. */
    long c2=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(20,gc(connect,c2,&loop,sizeof(loop),0)==0);
    uint8_t shortbuf[8];memset(shortbuf,0xee,sizeof(shortbuf));unsigned slen=4;
    long s2=gc(accept,l,shortbuf,&slen,0);CHECK(21,s2>=0);
    uint16_t fam=AF_INET_;
    CHECK(22,slen==16 && !eq(shortbuf,&fam,2) && shortbuf[4]==0xee);
    long c3=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(23,gc(connect,c3,&loop,sizeof(loop),0)==0);
    CHECK(24,gc(accept4,l,0,0,0)>=0);
    /* AF_INET6: a listener on ::1 and its client's name. */
    long l6=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);
    struct sin6 loop6={AF_INET6_,be16(4502),0,{0},0};loop6.addr[15]=1;
    CHECK(30,gc(bind,l6,&loop6,sizeof(loop6),0)==0 && gc(listen,l6,4,0,0)==0);
    long c6=gc(socket,AF_INET6_,SOCK_STREAM_,0,0);CHECK(31,gc(connect,c6,&loop6,sizeof(loop6),0)==0);
    struct sin6 g6;memset(&g6,0xee,sizeof(g6));len=sizeof(g6);
    long s6=gc(accept,l6,&g6,&len,0);CHECK(32,s6>=0);
    CHECK(33,len==sizeof(g6) && g6.family==AF_INET6_ && !eq(g6.addr,loop6.addr,16) && be16(g6.port)>=EPH_LOW);
    struct sin6 p6;len=sizeof(p6);
    CHECK(34,!gc(getpeername,c6,&p6,&len,0) && len==sizeof(p6) && p6.family==AF_INET6_ && be16(p6.port)==4502);
    CHECK(35,opt_int(c6,SOL_SOCKET_,SO_DOMAIN_)==AF_INET6_);
    /* The guest's own AF_UNIX sockets keep the kernel's answers. */
    int sv[2];CHECK(40,gc(socketpair,AF_UNIX_,SOCK_STREAM_,0,sv)==0);
    CHECK(41,opt_int(sv[0],SOL_SOCKET_,SO_DOMAIN_)==AF_UNIX_ && opt_int(sv[0],SOL_SOCKET_,SO_PROTOCOL_)==0);
    uint16_t un[64];len=sizeof(un);
    CHECK(42,!gc(getsockname,sv[0],un,&len,0) && un[0]==AF_UNIX_);
    CHECK(43,opt_int(sv[0],SOL_TCP_,TCP_NODELAY_)==-EOPNOTSUPP);
    return 0;
}

CASE(m6_05_nonblock) {
    int r=setup(1);if(r) return r;
    peer_load();
    if(!app_reaches_peer("m6_05_nonblock")) return UNREACHABLE;
    struct sin to=peer4(ECHO_PORT), refused=peer4(REFUSED_PORT);
    long c=gc(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_,0,0);CHECK(1,c>=0);
    CHECK(2,gc(connect,c,&to,sizeof(to),0)==-EINPROGRESS);
    long early=gc(write,c,"x",1,0);
    struct { int fd; short events, revents; } p={(int)c,POLLOUT_,0};
    struct timespec limit={3,0};
    long polled=gc6(ppoll,&p,1,&limit,0,8,0);
    row_begin("m6_05_nonblock","poll");row_num("write_before_confirm",early);row_num("ppoll",polled);
    row_num("revents",p.revents);row_end();
    CHECK(3,polled==1 && (p.revents&POLLOUT_));
    CHECK(4,opt_int(c,SOL_SOCKET_,SO_ERROR_)==0);
    CHECK(5,name4(c,1,PEER,ECHO_PORT) && name4(c,0,GUEST4,-1));
    CHECK(6,gc(connect,c,&to,sizeof(to),0)==0);
    CHECK(7,gc(connect,c,&to,sizeof(to),0)==-EISCONN);
    long w=early==1?0:gc(write,c,"x",1,0);
    CHECK(8,early==1 || w==1);
    CHECK(9,gc(write,c,"yz",2,0)==2 && gc(shutdown,c,SHUT_WR_,0,0)==0);
    /* Non-blocking reads: wait with poll for the echo and its EOF. */
    char buf[64];long got=0;
    for(int i=0;i<300 && got<7;i++) {
        long n=gc(read,c,buf+got,sizeof(buf)-(unsigned long)got,0);
        if(n==0) break;
        if(n>0) { got+=n; continue; }
        CHECK(10,n==-EAGAIN);
        struct { int fd; short events, revents; } q={(int)c,1,0};struct timespec t={0,10000000};
        gc6(ppoll,&q,1,&t,0,8,0);
    }
    CHECK(11,got==7 && !eq(buf,"xyzbye\n",7));
    gc(close,c,0,0,0);

    /* A refused port: the error waits for SO_ERROR, once; connect then ECONNABORTED. */
    long f=gc(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_,0,0);CHECK(20,f>=0);
    CHECK(21,gc(connect,f,&refused,sizeof(refused),0)==-EINPROGRESS);
    struct sin a;unsigned len=sizeof(a);
    CHECK(22,gc(getpeername,f,&a,&len,0)==-ENOTCONN);
    CHECK(23,opt_int(f,SOL_SOCKET_,SO_ERROR_)==ECONNREFUSED);
    CHECK(24,opt_int(f,SOL_SOCKET_,SO_ERROR_)==0);
    CHECK(25,gc(connect,f,&refused,sizeof(refused),0)==-ECONNABORTED);
    /* The same socket dials again, to the echo port. */
    CHECK(26,gc(connect,f,&to,sizeof(to),0)==-EINPROGRESS);
    CHECK(27,gc(connect,f,&to,sizeof(to),0)==0);
    CHECK(28,name4(f,1,PEER,ECHO_PORT));
    gc(close,f,0,0,0);
    /* connect itself, after EINPROGRESS, says the dial's error. */
    long g=gc(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_,0,0);
    CHECK(30,gc(connect,g,&refused,sizeof(refused),0)==-EINPROGRESS);
    CHECK(31,gc(connect,g,&refused,sizeof(refused),0)==-ECONNREFUSED);
    CHECK(32,opt_int(g,SOL_SOCKET_,SO_ERROR_)==0);
    return 0;
}

/* The keepalive timer of the host's TCP connection to the peer's echo port that is not in
 * `skip` (inodes): 1 with its jiffies-to-go in *when and its inode; 0 when there is none;
 * -1 when /proc/net/tcp cannot be read (a device). */
static int keepalive_of(const unsigned long *skip,int nskip,unsigned long *when,unsigned long *inode) {
    static char text[65536];
    long fd=s4(openat,AT_FDCWD,"/proc/net/tcp",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return -1;
    long n=0,k;
    while(n<(long)sizeof(text)-1 && (k=s3(read,fd,text+n,sizeof(text)-1-(unsigned long)n))>0) n+=k;
    s1(close,fd);
    if(n<=0) return -1;
    text[n]=0;
    char want[16];
    static const char hex[]="0123456789ABCDEF";
    /* rem_address: the IPv4 address as a little-endian word, then the port. */
    for(int i=0;i<4;i++) { want[i*2]=hex[PEER[3-i]>>4]; want[i*2+1]=hex[PEER[3-i]&15]; }
    want[8]=':';
    for(int i=0;i<4;i++) want[9+i]=hex[(ECHO_PORT>>(12-4*i))&15];
    want[13]=0;
    for(char *line=text;*line;) {
        char *end=line;while(*end && *end!='\n') end++;
        /* sl local rem st tx:rx tr:when retr uid timeout inode */
        char *f[12];int nf=0;char *q=line;
        while(q<end && nf<12) {
            while(q<end && *q==' ') q++;
            if(q>=end) break;
            f[nf++]=q;
            while(q<end && *q!=' ') q++;
        }
        if(nf>=10 && !eq(f[2],want,13) && f[3][0]=='0' && f[3][1]=='1') {
            unsigned long ino=0;for(char *d=f[9];*d>='0' && *d<='9';d++) ino=ino*10+(unsigned long)(*d-'0');
            int skipped=0;for(int i=0;i<nskip;i++) skipped|=skip[i]==ino;
            if(!skipped && f[5][0]=='0' && f[5][1]=='2') {
                unsigned long v=0;
                for(char *d=f[5]+3;*d && *d!=' ';d++) v=v*16+(unsigned long)(*d<='9'?*d-'0':*d-'A'+10);
                *when=v;*inode=ino;
                return 1;
            }
        }
        line=*end?end+1:end;
    }
    return 0;
}

CASE(m6_05_relayopt) {
    int r=setup(1);if(r) return r;
    peer_load();
    if(!app_reaches_peer("m6_05_relayopt")) return UNREACHABLE;
    struct sin to=peer4(ECHO_PORT);
    /* Set before the dial. */
    long c=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,c>=0);
    CHECK(2,set_int(c,SOL_SOCKET_,SO_KEEPALIVE_,1)==0 && set_int(c,SOL_TCP_,TCP_KEEPIDLE_,5)==0);
    CHECK(3,set_int(c,SOL_TCP_,TCP_KEEPINTVL_,2)==0 && set_int(c,SOL_TCP_,TCP_KEEPCNT_,4)==0);
    CHECK(4,set_int(c,SOL_TCP_,TCP_NODELAY_,1)==0);
    CHECK(5,gc(connect,c,&to,sizeof(to),0)==0);
    CHECK(6,opt_int(c,SOL_SOCKET_,SO_KEEPALIVE_)==1 && opt_int(c,SOL_TCP_,TCP_KEEPIDLE_)==5);
    CHECK(7,opt_int(c,SOL_TCP_,TCP_KEEPINTVL_)==2 && opt_int(c,SOL_TCP_,TCP_KEEPCNT_)==4);
    CHECK(8,opt_int(c,SOL_TCP_,TCP_NODELAY_)==1);
    CHECK(9,set_int(c,SOL_TCP_,TCP_KEEPIDLE_,0)==-EINVAL && set_int(c,SOL_TCP_,TCP_KEEPCNT_,128)==-EINVAL);
    unsigned long when=0, first=0;
    int seen=keepalive_of(0,0,&when,&first);
    row_begin("m6_05_relayopt","before");row_num("proc_net_tcp",seen);row_num("when_jiffies",(long)when);row_end();
    if(seen>=0) CHECK(10,seen==1 && when<=5*100+50);
    /* Set after the dial, on a second connection. */
    long d=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(20,d>=0);
    CHECK(21,gc(connect,d,&to,sizeof(to),0)==0);
    CHECK(22,set_int(d,SOL_TCP_,TCP_KEEPIDLE_,3)==0 && set_int(d,SOL_SOCKET_,SO_KEEPALIVE_,1)==0);
    CHECK(23,set_int(d,SOL_TCP_,TCP_NODELAY_,1)==0 && opt_int(d,SOL_TCP_,TCP_NODELAY_)==1);
    unsigned long second=0;
    seen=keepalive_of(&first,1,&when,&second);
    row_begin("m6_05_relayopt","after");row_num("proc_net_tcp",seen);row_num("when_jiffies",(long)when);row_end();
    if(seen>=0) CHECK(24,seen==1 && when<=3*100+50);
    /* Both still echo. */
    char buf[16];
    CHECK(30,gc(write,c,"a",1,0)==1 && gc(shutdown,c,SHUT_WR_,0,0)==0 && read_all(c,buf,sizeof(buf))==5);
    CHECK(31,gc(write,d,"b",1,0)==1 && gc(shutdown,d,SHUT_WR_,0,0)==0 && read_all(d,buf,sizeof(buf))==5);
    return 0;
}
