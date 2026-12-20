/* M6-13 (docs/12 §4.9 item 1, "identity"): a stand-in's aliases made before it is anything
 * (an AF_INET socket with no address, no peer, not listening) are the same socket after it
 * becomes one. Each run makes the socket, then the alias, then binds, listens or connects
 * through the original, and checks that the alias sees the same names, sends and receives
 * on the same flow, and that epoll reports it:
 *
 *   alias kinds   dup (same process), fork (a child's copy), SCM_RIGHTS (passed to another
 *                 process before the call), epoll (an epoll set the socket joined before
 *                 the call; the event arrives)
 *   m6_13_tcp     connect to a local listener (127.0.0.1) and to the external peer's echo
 *                 (relayed, gate open); and bind + listen locally with accept through the
 *                 alias
 *   m6_13_udp     bind locally and receive through the alias with the sender's address,
 *                 then connect back and send through the alias; connect to the external
 *                 peer's echo and send through one, receive through the other
 *
 * Guest calls under the production filter on an @boot instance whose service has the gate
 * open (--outbound-open, the test builds' switch). The external runs need the peer
 * (m6_04's: the x86_64 loop's container, or files/m6_04_peer on a device); when this App
 * does not reach it, they are skipped with an info row (the local runs still count).
 * A failing run prints {"check":…,"case":"fail","detail":{proto,kind,target,step}}. */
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
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOL_SOCKET_ 1
#define SO_DOMAIN_ 39
#define SCM_RIGHTS_ 1
#define SIGKILL_ 9
#define NONBLOCK_ 04000
#define POLLIN_ 1
#define ECHO_PORT 17007
#define EPH_LOW 32768
#define EPH_HIGH 60999

static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops --outbound-open")) return 91;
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
static struct sin v4(const uint8_t ip[4],uint16_t port) {
    struct sin s={AF_INET_,be16(port),{0},{0}};memcpy(s.addr,ip,4);return s;
}
static const uint8_t LOOP4[4]={127,0,0,1}, GUEST4[4]={10,0,2,15};

/* The peer: files/m6_04_peer (device-run writes it), else the x86_64 loop's container. */
static uint8_t PEER[4]={172,30,204,10};
static void peer_load(void) {
    char b[32];
    long fd=s4(openat,AT_FDCWD,"m6_04_peer",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return;
    long n=s3(read,fd,b,sizeof(b)-1);
    s1(close,fd);
    if(n<=0) return;
    b[n]=0;
    uint8_t ip[4];unsigned part=0,v=0,digits=0;
    for(long i=0;i<=n;i++) {
        char ch=b[i];
        if(ch>='0' && ch<='9' && digits<3) { v=v*10+(unsigned)(ch-'0'); digits++; continue; }
        if(!digits || v>255 || part>3) return;
        ip[part++]=(uint8_t)v;v=0;digits=0;
        if(ch!='.') break;
    }
    if(part==4) memcpy(PEER,ip,4);
}

static char row[512];static unsigned rown;
static void row_text(const char *t) { while(*t && rown<sizeof(row)-2) row[rown++]=*t++; }
static void row_num(const char *k,long v) {
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":");
    char d[24];unsigned m=0;int neg=v<0;unsigned long u=neg?0UL-(unsigned long)v:(unsigned long)v;
    do { d[m++]=(char)('0'+u%10); u/=10; } while(u);
    if(neg) row_text("-");
    while(m) { char ch[2]={d[--m],0}; row_text(ch); }
}
static void row_str(const char *k,const char *v) {
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":\"");row_text(v);row_text("\"");
}
static void row_begin(const char *check,const char *what,const char *result) {
    rown=0;row_text("{\"check\":\"");row_text(check);row_text("\",\"case\":\"");row_text(what);
    row_text("\",\"result\":\"");row_text(result);row_text("\",\"detail\":{");
}
static void row_end(void) { row_text("}}\n"); s3(write,1,row,rown); }

/* Whether this App reaches the peer's echo by a socket of its own within 3 s (m6_04's
 * premise: the relay's sockets follow the host's rules, VPN included). */
static int app_reaches_peer(void) {
    struct sin to=v4(PEER,ECHO_PORT);
    long fd=s3(socket,AF_INET_,SOCK_STREAM_|NONBLOCK_|02000000,0);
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
    return ok;
}

static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long reap(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    return w;
}
/* Waits up to ms for fd to be readable: 1 when it is. */
static int readable(long fd,long ms) {
    struct { int fd; short events, revents; } p={(int)fd,POLLIN_,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=gc6(ppoll,&p,1,&t,0,8,0); while(r==-EINTR);
    return r==1 && (p.revents&POLLIN_);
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

/* --- An alias ------------------------------------------------------------------------ */
enum { K_DUP, K_FORK, K_SCM, K_EPOLL, K_COUNT };
static const char *const KIND[K_COUNT]={"dup","fork","scm","epoll"};

/* What another process's alias answers: a call's result, an address, up to 16 bytes. */
struct reply { long ret; struct sin addr; long n; char data[16]; };

struct alias { int kind; long s, fd, ep, pid, cmd, res; };

/* The other process: serves one command byte at a time on fd, its copy of the socket.
 * p, s: getpeername / getsockname; w: write the 5 bytes "ALIAS"; r: wait 3 s, then
 * recvfrom up to 16 bytes with the source; a: wait 3 s, then accept4 and the peer name. */
static __attribute__((noreturn)) void serve(long fd,long cmd,long res) {
    for(;;) {
        char c=0;
        if(gc(read,cmd,&c,1,0)!=1) gc(exit_group,0,0,0,0);
        struct reply out;memset(&out,0,sizeof(out));
        unsigned len=sizeof(out.addr);
        if(c=='p') out.ret=gc(getpeername,fd,&out.addr,&len,0);
        else if(c=='s') out.ret=gc(getsockname,fd,&out.addr,&len,0);
        else if(c=='w') out.ret=gc(write,fd,"ALIAS",5,0);
        else if(c=='r') {
            out.ret=readable(fd,3000)?gc6(recvfrom,fd,out.data,sizeof(out.data),0,&out.addr,&len):-ETIMEDOUT;
            out.n=out.ret;
        } else if(c=='a') {
            long a=readable(fd,3000)?gc(accept4,fd,&out.addr,&len,0):-ETIMEDOUT;
            out.ret=a<0?a:0;
            if(a>=0) gc(close,a,0,0,0);
        } else out.ret=-EINVAL;
        gc(write,res,&out,sizeof(out),0);
    }
}

static long ask(struct alias *a,char c,struct reply *out) {
    if(gc(write,a->cmd,&c,1,0)!=1) return -EIO;
    long got=0;
    while(got<(long)sizeof(*out)) {
        long n=gc(read,a->res,(char *)out+got,(long)sizeof(*out)-got,0);
        if(n==-EINTR) continue;
        if(n<=0) return -EIO;
        got+=n;
    }
    return out->ret;
}

/* The alias of s, made now (before s is anything). */
static int alias_make(struct alias *a,int kind,long s) {
    memset(a,0,sizeof(*a));
    a->kind=kind;a->s=s;a->fd=-1;a->ep=-1;a->pid=-1;a->cmd=a->res=-1;
    if(kind==K_DUP) { a->fd=gc(dup,s,0,0,0); return a->fd>=0?0:1; }
    if(kind==K_EPOLL) {
        a->ep=gc(epoll_create1,0,0,0,0);
        if(a->ep<0) return 2;
        struct epoll_event ev={.events=EPOLLIN,.data={.u64=(uint64_t)s}};
        return gc(epoll_ctl,a->ep,EPOLL_CTL_ADD,s,&ev)?3:0;
    }
    int cmd[2], res[2], sp[2]={-1,-1};
    if(gc(pipe2,cmd,0,0,0) || gc(pipe2,res,0,0,0)) return 4;
    if(kind==K_SCM && gc(socketpair,AF_UNIX_,SOCK_STREAM_,0,sp)) return 5;
    long pid=gfork();
    if(pid<0) return 6;
    if(!pid) {
        gc(close,cmd[1],0,0,0);gc(close,res[0],0,0,0);
        long fd=s;
        if(kind==K_SCM) {
            /* This process holds no copy of its own: only the one it is passed. */
            gc(close,s,0,0,0);gc(close,sp[0],0,0,0);
            fd=recv_fd(sp[1]);
            char ok=fd>=0?'k':'x';
            gc(write,res[1],&ok,1,0);
            if(fd<0) gc(exit_group,1,0,0,0);
        }
        serve(fd,cmd[0],res[1]);
    }
    gc(close,cmd[0],0,0,0);gc(close,res[1],0,0,0);
    a->pid=pid;a->cmd=cmd[1];a->res=res[0];
    if(kind==K_SCM) {
        gc(close,sp[1],0,0,0);
        long sent=send_fd(sp[0],s);
        gc(close,sp[0],0,0,0);
        char ok=0;
        if(sent!=1 || gc(read,a->res,&ok,1,0)!=1 || ok!='k') return 7;
    }
    return 0;
}

static void alias_end(struct alias *a) {
    if(a->fd>=0) gc(close,a->fd,0,0,0);
    if(a->ep>=0) gc(close,a->ep,0,0,0);
    if(a->pid>0) {
        gc(close,a->cmd,0,0,0);gc(close,a->res,0,0,0);
        gc(kill,a->pid,SIGKILL_,0,0);
        reap(a->pid);
    }
}

/* The alias's getpeername (peer 1) or getsockname (0), into out: 0 or -errno. */
static long alias_name(struct alias *a,int peer,struct sin *out) {
    memset(out,0,sizeof(*out));
    unsigned len=sizeof(*out);
    if(a->kind==K_DUP) return peer?gc(getpeername,a->fd,out,&len,0):gc(getsockname,a->fd,out,&len,0);
    if(a->kind==K_EPOLL) return peer?gc(getpeername,a->s,out,&len,0):gc(getsockname,a->s,out,&len,0);
    struct reply r;
    long ret=ask(a,peer?'p':'s',&r);
    *out=r.addr;
    return ret;
}
/* "ALIAS" written through the alias (for epoll: through the socket itself). */
static long alias_write(struct alias *a) {
    if(a->kind==K_DUP) return gc(write,a->fd,"ALIAS",5,0);
    if(a->kind==K_EPOLL) return gc(write,a->s,"ALIAS",5,0);
    struct reply r;
    return ask(a,'w',&r);
}
/* Up to 16 bytes through the alias within 3 s, with the source (UDP). For epoll the
 * event comes first: the set the socket joined before it was connected reports it. */
static long alias_read(struct alias *a,char out[16],struct sin *from) {
    unsigned len=sizeof(*from);
    memset(from,0,sizeof(*from));
    if(a->kind==K_DUP) return readable(a->fd,3000)?gc6(recvfrom,a->fd,out,16,0,from,&len):-ETIMEDOUT;
    if(a->kind==K_EPOLL) {
        struct epoll_event ev;memset(&ev,0,sizeof(ev));
        long n=gc6(epoll_pwait,a->ep,&ev,1,3000,0,0);
        if(n!=1 || !(ev.events&EPOLLIN) || ev.data.u64!=(uint64_t)a->s) return -ETIMEDOUT;
        return gc6(recvfrom,a->s,out,16,0,from,&len);
    }
    struct reply r;
    long ret=ask(a,'r',&r);
    if(ret>0) memcpy(out,r.data,(unsigned long)(ret>16?16:ret));
    *from=r.addr;
    return ret;
}
/* accept through the alias (for epoll: the event, then accept on the socket). */
static long alias_accept(struct alias *a) {
    if(a->kind==K_DUP) {
        long c=readable(a->fd,3000)?gc(accept4,a->fd,0,0,0):-ETIMEDOUT;
        if(c>=0) gc(close,c,0,0,0);
        return c<0?c:0;
    }
    if(a->kind==K_EPOLL) {
        struct epoll_event ev;memset(&ev,0,sizeof(ev));
        if(gc6(epoll_pwait,a->ep,&ev,1,3000,0,0)!=1 || !(ev.events&EPOLLIN)) return -ETIMEDOUT;
        long c=gc(accept4,a->s,0,0,0);
        if(c>=0) gc(close,c,0,0,0);
        return c<0?c:0;
    }
    struct reply r;
    return ask(a,'a',&r);
}

/* Reads exactly n bytes from fd within 3 s each. */
static long read_n(long fd,char *buf,long n) {
    long got=0;
    while(got<n) {
        if(!readable(fd,3000)) return -ETIMEDOUT;
        long r=gc(read,fd,buf+got,n-got,0);
        if(r<=0) return r<0?r:-EIO;
        got+=r;
    }
    return got;
}

/* The socket's own name and the alias's are the same; ip/port as expected (port<0: any
 * ephemeral port). */
static int names_agree(struct alias *a,int peer,const uint8_t ip[4],long port) {
    struct sin mine, theirs;memset(&mine,0,sizeof(mine));
    unsigned len=sizeof(mine);
    long r=peer?gc(getpeername,a->s,&mine,&len,0):gc(getsockname,a->s,&mine,&len,0);
    if(r || mine.family!=AF_INET_ || eq(mine.addr,ip,4)) return 0;
    if(port<0 ? be16(mine.port)<EPH_LOW || be16(mine.port)>EPH_HIGH : be16(mine.port)!=port) return 0;
    if(alias_name(a,peer,&theirs)) return 0;
    return !eq(&mine,&theirs,8);
}

/* --- TCP ----------------------------------------------------------------------------- */

/* connect through the socket, then talk through the alias: local (a listener here) or
 * external (the peer's echo). */
static int tcp_connect(int kind,int external,uint16_t port) {
    long l=-1;
    if(!external) {
        struct sin at=v4(LOOP4,port);
        l=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(1,l>=0);
        CHECK(2,!gc(bind,l,&at,sizeof(at),0) && !gc(listen,l,4,0,0));
    }
    long s=gc(socket,AF_INET_,SOCK_STREAM_,0,0);CHECK(3,s>=0);
    struct alias a;
    int r=alias_make(&a,kind,s);
    if(r) { alias_end(&a); return 10+r; }
    struct sin to=external?v4(PEER,ECHO_PORT):v4(LOOP4,port);
    long c=gc(connect,s,&to,sizeof(to),0);
    long acc=-1;
    int step=0;
    if(c) step=20;
    else if(!external && (acc=gc(accept4,l,0,0,0))<0) step=21;
    else if(!names_agree(&a,1,external?PEER:LOOP4,external?ECHO_PORT:port)) step=22;
    else if(!names_agree(&a,0,external?GUEST4:LOOP4,-1)) step=23;
    else if(alias_write(&a)!=5) step=24;
    else {
        char got[16];struct sin from;
        if(external) {
            /* The echo of the alias's bytes comes back to the socket, and the next to the alias. */
            if(read_n(s,got,5)!=5 || eq(got,"ALIAS",5)) step=25;
            else if(gc(write,s,"MINE!",5,0)!=5) step=26;
            else if(alias_read(&a,got,&from)!=5 || eq(got,"MINE!",5)) step=27;
        } else {
            if(read_n(acc,got,5)!=5 || eq(got,"ALIAS",5)) step=25;
            else if(gc(write,acc,"REPLY",5,0)!=5) step=26;
            else if(alias_read(&a,got,&from)!=5 || eq(got,"REPLY",5)) step=27;
        }
    }
    alias_end(&a);
    gc(close,s,0,0,0);
    if(acc>=0) gc(close,acc,0,0,0);
    if(l>=0) gc(close,l,0,0,0);
    return step;
}

/* bind + listen through the socket, a client connects, accept through the alias. */
static int tcp_listen(int kind,uint16_t port) {
    long s=gc(socket,AF_INET_,SOCK_STREAM_|NONBLOCK_,0,0);CHECK(1,s>=0);
    struct alias a;
    int r=alias_make(&a,kind,s);
    if(r) { alias_end(&a); return 10+r; }
    struct sin at=v4(LOOP4,port);
    long c=-1;
    int step=0;
    if(gc(bind,s,&at,sizeof(at),0) || gc(listen,s,4,0,0)) step=30;
    else if(!names_agree(&a,0,LOOP4,port)) step=31;
    else if((c=gc(socket,AF_INET_,SOCK_STREAM_,0,0))<0 || gc(connect,c,&at,sizeof(at),0)) step=32;
    else if(alias_accept(&a)) step=33;
    alias_end(&a);
    gc(close,s,0,0,0);
    if(c>=0) gc(close,c,0,0,0);
    return step;
}

/* --- UDP ----------------------------------------------------------------------------- */

static int udp_local(int kind,uint16_t port,uint16_t other) {
    long s=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,s>=0);
    struct alias a;
    int r=alias_make(&a,kind,s);
    if(r) { alias_end(&a); return 10+r; }
    struct sin at=v4(LOOP4,port), them=v4(LOOP4,other);
    long t=-1;
    int step=0;
    char got[16];struct sin from;
    if(gc(bind,s,&at,sizeof(at),0)) step=40;
    else if(!names_agree(&a,0,LOOP4,port)) step=41;
    else if((t=gc(socket,AF_INET_,SOCK_DGRAM_,0,0))<0 || gc(bind,t,&them,sizeof(them),0)) step=42;
    else if(gc6(sendto,t,"DGRAM",5,0,&at,sizeof(at))!=5) step=43;
    /* Received through the alias, from the sender's address. */
    else if(alias_read(&a,got,&from)!=5 || eq(got,"DGRAM",5)) step=44;
    else if(from.family!=AF_INET_ || eq(from.addr,LOOP4,4) || be16(from.port)!=other) step=45;
    /* Connected through the socket, sent through the alias: from the bound port. */
    else if(gc(connect,s,&them,sizeof(them),0)) step=46;
    else if(!names_agree(&a,1,LOOP4,other)) step=47;
    else if(alias_write(&a)!=5) step=48;
    else {
        unsigned len=sizeof(from);
        memset(&from,0,sizeof(from));
        if(!readable(t,3000) || gc6(recvfrom,t,got,sizeof(got),0,&from,&len)!=5 || eq(got,"ALIAS",5)) step=49;
        else if(eq(from.addr,LOOP4,4) || be16(from.port)!=port) step=50;
    }
    alias_end(&a);
    gc(close,s,0,0,0);
    if(t>=0) gc(close,t,0,0,0);
    return step;
}

/* The peer echoes from 17007 and sends "stranger" from 17008, which never passes. */
static int udp_external(int kind) {
    long s=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);CHECK(1,s>=0);
    struct alias a;
    int r=alias_make(&a,kind,s);
    if(r) { alias_end(&a); return 10+r; }
    struct sin to=v4(PEER,ECHO_PORT);
    int step=0;
    char got[16];struct sin from;
    if(gc(connect,s,&to,sizeof(to),0)) step=60;
    else if(!names_agree(&a,1,PEER,ECHO_PORT)) step=61;
    else if(!names_agree(&a,0,GUEST4,-1)) step=62;
    else if(alias_write(&a)!=5) step=63;
    else {
        unsigned len=sizeof(from);
        memset(&from,0,sizeof(from));
        if(!readable(s,3000) || gc6(recvfrom,s,got,sizeof(got),0,&from,&len)!=5 || eq(got,"ALIAS",5)) step=64;
        else if(eq(from.addr,PEER,4) || be16(from.port)!=ECHO_PORT) step=65;
        else if(gc(write,s,"MINE!",5,0)!=5) step=66;
        else if(alias_read(&a,got,&from)!=5 || eq(got,"MINE!",5)) step=67;
        else if(eq(from.addr,PEER,4) || be16(from.port)!=ECHO_PORT) step=68;
    }
    alias_end(&a);
    gc(close,s,0,0,0);
    return step;
}

static void report(const char *check,const char *proto,int kind,const char *target,int step) {
    row_begin(check,step?"fail":"run",step?"fail":"info");
    row_str("proto",proto);row_str("kind",KIND[kind]);row_str("target",target);row_num("step",step);
    row_end();
}

CASE(m6_13_tcp) {
    int r=setup();if(r) return r;
    peer_load();
    int external=app_reaches_peer();
    if(!external) { row_begin("m6_13_tcp","premise","info");row_num("app_reaches_peer",0);row_end(); }
    int failed=0;
    for(int k=0;k<K_COUNT;k++) {
        int step=tcp_connect(k,0,(uint16_t)(4331+k));
        report("m6_13_tcp","tcp",k,"local",step);
        if(step && !failed) failed=1+k;
        step=tcp_listen(k,(uint16_t)(4341+k));
        report("m6_13_tcp","tcp",k,"listen",step);
        if(step && !failed) failed=11+k;
        if(external) {
            step=tcp_connect(k,1,0);
            report("m6_13_tcp","tcp",k,"external",step);
            if(step && !failed) failed=21+k;
        }
    }
    return failed;
}

CASE(m6_13_udp) {
    int r=setup();if(r) return r;
    peer_load();
    int external=app_reaches_peer();
    if(!external) { row_begin("m6_13_udp","premise","info");row_num("app_reaches_peer",0);row_end(); }
    int failed=0;
    for(int k=0;k<K_COUNT;k++) {
        int step=udp_local(k,(uint16_t)(4351+k),(uint16_t)(4361+k));
        report("m6_13_udp","udp",k,"local",step);
        if(step && !failed) failed=1+k;
        if(external) {
            step=udp_external(k);
            report("m6_13_udp","udp",k,"external",step);
            if(step && !failed) failed=21+k;
        }
    }
    return failed;
}
