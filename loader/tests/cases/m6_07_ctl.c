/* M6-07 (docs/12 §6.2, §4.8): the control channel between the shell App and the service.
 * This case is the App: it listens on an abstract name, the service connects to it, and
 * the frames are the App's (u32le length, one JSON line, an fd by SCM_RIGHTS):
 *   m6_07_local  the service's hello; open-local tcp P hands over a stream connected to a
 *                guest listener on 127.0.0.1:P (guest calls under the production filter),
 *                which carries bytes both ways; no host inet socket listens on P; nobody on
 *                a port, a closed listener, port 0, udp, an unknown op: the errors.
 *   m6_07_pipe   open-pipe of the test build's bridge (appos.ctltest) waits for the guest's
 *                pipe:appos.ctltest and then carries bytes both ways and its close; a second
 *                request meanwhile is EBUSY, an unknown name ENOENT; a guest that connects
 *                first is handed out at once.
 *   m6_07_reap   an @boot instance through the loader with APPOS_CTL_HOST in its
 *                environment (as Main starts it): the service connects, the guest's own
 *                environment has no APPOS_CTL_HOST (x86_64: its shell prints it), and once
 *                this side closes the connection the service and the instance are gone
 *                within REAP_NS and the console ends: the App's death, the reaper's path.
 * The first two get their service by shim_service_spawn("--ctl-host=NAME"), a test
 * service; the third through the loader's environment. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_INET_ 2
#define SOCK_STREAM_ 1
#define SOCK_NONBLOCK_ 04000
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define EINTR_ 4
#define PORT 4701
#define PIPE_NAME "appos.ctltest"
#define REAP_NS 5000000000ULL
#define READY_NS 20000000000ULL
#define READY "m6_07 ready"
#define READY_DEV "init: starting service 'servicemanager'"

static int on_x86(void) { return s3(faccessat,AT_FDCWD,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
/* A listener on the abstract name appos.m607.<pid>; its name in app_name. */
static long app_listen(void) {
    char *o=cat(app_name,"appos.m607.");num(o,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long wait_in(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=s5(ppoll,&p,1,&t,0,0); while(r==-EINTR_);
    return r;
}
static long app_accept(long s,long ms) {
    if(wait_in(s,ms)!=1) return -ETIMEDOUT;
    return s4(accept4,s,0,0,SOCK_CLOEXEC_);
}
static long peer(long fd,struct cred_ *c) {
    uint32_t len=sizeof(*c);
    return s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,c,&len);
}
/* One frame: JSON (without its LF) in out. */
static long app_send(long fd,const char *json) {
    char buf[512];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    return s3(write,fd,buf,n+4)==(long)(n+4)?0:-EIO;
}
/* Bytes with any fd that rides on them; the last fd in *got. */
static long recv_fds(long fd,char *buf,unsigned long n,long *got) {
    uint64_t control[8];
    struct iov_ io={buf,n};
    struct mh_ m={0,0,&io,1,control,sizeof(control),0};
    long r;
    do r=s3(recvmsg,fd,&m,MSG_CMSG_CLOEXEC_); while(r==-EINTR_);
    if(r<0) return r;
    unsigned char *c=(unsigned char *)control,*end=c+m.controllen;
    while(c+16<=end) {
        unsigned long len;int level,type;
        memcpy(&len,c,8);memcpy(&level,c+8,4);memcpy(&type,c+12,4);
        if(len<16 || c+len>end) break;
        if(level==SOL_SOCKET_ && type==SCM_RIGHTS_) {
            for(unsigned long i=16;i+4<=len;i+=4) {
                int v;memcpy(&v,c+i,4);
                if(*got>=0) s1(close,*got);
                *got=v;
            }
        }
        c+=(len+7)&~7UL;
    }
    return r;
}
/* One frame within ms: its JSON (no LF) in out, its fd in *fd (-1: none). 0 on success. */
static long app_recv(long fd,char *out,unsigned cap,long *rfd,long ms) {
    *rfd=-1;
    char len4[4];unsigned long have=0;
    while(have<4) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,len4+have,4-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    uint32_t n;memcpy(&n,len4,4);
    if(n<2 || n>=cap) return -EMSGSIZE;
    have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,out+have,n-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static int is(const char *got,const char *want) { return slen(got)==slen(want) && same(got,want,slen(want)); }
/* A request and its reply; 0 when the reply's JSON is `want` and an fd came iff wanted. */
static long ask(long ctl,const char *req,const char *want,long *fd) {
    char got[512];long rfd=-1;
    if(app_send(ctl,req)) return 1;
    long r=app_recv(ctl,got,sizeof(got),&rfd,5000);
    if(r) return 2;
    if(!is(got,want)) { if(rfd>=0) s1(close,rfd);return 3; }
    if(fd) { if(rfd<0) return 4;*fd=rfd; }
    else if(rfd>=0) { s1(close,rfd);return 5; }
    return 0;
}

/* The service's connection and its hello: {"id":0,"event":"hello","version":1,"pid":P}. */
static long app_attach(long listener,long *service) {
    long c=app_accept(listener,10000);
    if(c<0) return c;
    struct cred_ cr;
    if(peer(c,&cr) || cr.uid!=(uint32_t)s0(getuid) || cr.pid<=0) { s1(close,c);return -EACCES; }
    char got[256],want[96];long fd=-1;
    char *o=cat(want,"{\"id\":0,\"event\":\"hello\",\"version\":1,\"pid\":");o=num(o,cr.pid);cat(o,"}");
    if(app_recv(c,got,sizeof(got),&fd,5000) || fd>=0 || !is(got,want)) { s1(close,c);return -EPROTO; }
    *service=cr.pid;
    return c;
}

static long xread(long fd,char *buf,long n,long ms) {
    long got=0;
    while(got<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,buf+got,n-got);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}

/* -- the guest's side ---------------------------------------------------------------------- */

static long setup(long *ctl,long *service) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    long l=app_listen();if(l<0) return 94;
    static char arg[80];
    cat(cat(arg,"--ctl-host="),app_name);
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    *ctl=app_attach(l,service);
    s1(close,l);
    return *ctl<0?95:0;
}

struct sin { uint16_t family, port; uint8_t addr[4]; uint8_t zero[8]; };
static struct sin loop4(unsigned port) {
    struct sin s;memset(&s,0,sizeof(s));
    s.family=AF_INET_;s.port=(uint16_t)((port>>8)|((port&255)<<8));
    s.addr[0]=127;s.addr[3]=1;
    return s;
}
static long gwait(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    return gc6(ppoll,&p,1,&t,0,8,0);
}
static long gread(long fd,char *buf,long n,long ms) {
    long got=0;
    while(got<n) {
        long r=gc(read,fd,buf+got,n-got,0);
        if(r==-EAGAIN) { if(gwait(fd,ms)!=1) return -ETIMEDOUT;continue; }
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}
static long gaccept(long s,long ms) {
    for(long waited=0;waited<ms;waited+=5) {
        long a=gc(accept4,s,0,0,0);
        if(a!=-EAGAIN) return a;
        struct timespec t={0,5000000};
        gc(nanosleep,&t,0,0,0);
    }
    return -ETIMEDOUT;
}
/* The port's path in the instance's port directory (M6-03). */
static int has_path(unsigned port) {
    char p[160];
    long n=shim_net_dir(p,sizeof(p)-16);
    if(n<=0) return 0;
    p[n++]='/';p[n++]='t';
    char d[6];int k=0;
    do { d[k++]=(char)('0'+port%10);port/=10; } while(port);
    while(k) p[n++]=d[--k];
    p[n]=0;
    struct stat st;
    return !s4(newfstatat,AT_FDCWD,p,&st,0) && S_ISSOCK(st.st_mode);
}
/* A host inet socket listening on port (x86_64: /proc/net is readable; Android hides it). */
static int host_listens(unsigned port) {
    static char buf[65536];
    char want[8]=":XXXX ";
    const char *hex="0123456789ABCDEF";
    for(int k=0;k<4;k++) want[1+k]=hex[(port>>(12-4*k))&15];
    for(int v6=0;v6<2;v6++) {
        long fd=s4(openat,AT_FDCWD,v6?"/proc/net/tcp6":"/proc/net/tcp",O_RDONLY|O_CLOEXEC,0);
        if(fd<0) continue;
        long n=0,r;
        while(n<(long)sizeof(buf)-1 && (r=s3(read,fd,buf+n,sizeof(buf)-1-(size_t)n))>0) n+=r;
        s1(close,fd);
        for(long i=0;i+8<n;i++) if(same(buf+i,want,6) && has(buf+i,n-i<40?(size_t)(n-i):40," 0A ")) return 1;
    }
    return 0;
}

static void note(const char *check,const char *what,long v) {
    char line[256],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");o=cat(o,what);o=cat(o,"\":");
    o=num(o,v);o=cat(o,"}}\n");
    writeall(1,line,(size_t)(o-line));
}

CASE(m6_07_local) {
    long ctl,service;
    int r=(int)setup(&ctl,&service);if(r) return r;
    CHECK(1,service>0 && service!=s0(getpid));
    long s=gc(socket,AF_INET_,SOCK_STREAM_|SOCK_NONBLOCK_,0,0);CHECK(2,s>=0);
    struct sin at=loop4(PORT);
    CHECK(3,gc(bind,s,&at,sizeof(at),0)==0);
    CHECK(4,gc(listen,s,4,0,0)==0);
    CHECK(5,has_path(PORT));
    long fd=-1;
    CHECK(6,!ask(ctl,"{\"id\":1,\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":4701}","{\"id\":1,\"ok\":true,\"fd\":true}",&fd));
    long a=gaccept(s,5000);CHECK(7,a>=0);
    char buf[8];
    CHECK(8,s3(write,fd,"ping",4)==4);
    CHECK(9,gread(a,buf,4,5000)==4 && same(buf,"ping",4));
    CHECK(10,gc(write,a,"pong",4,0)==4);
    CHECK(11,xread(fd,buf,4,5000)==4 && same(buf,"pong",4));
    /* The guest's end closes: the App reads its end. */
    CHECK(12,gc(close,a,0,0,0)==0);
    CHECK(13,xread(fd,buf,1,5000)==-EPIPE);
    s1(close,fd);
    CHECK(14,!host_listens(PORT));
    CHECK(20,!ask(ctl,"{\"id\":2,\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":4702}",
                  "{\"id\":2,\"ok\":false,\"errno\":111,\"error\":\"ECONNREFUSED\"}",0));
    CHECK(21,!ask(ctl,"{\"id\":3,\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":0}",
                  "{\"id\":3,\"ok\":false,\"errno\":22,\"error\":\"EINVAL\"}",0));
    CHECK(22,!ask(ctl,"{\"id\":4,\"op\":\"open-local\",\"proto\":\"udp\",\"port\":4701}",
                  "{\"id\":4,\"ok\":false,\"errno\":93,\"error\":\"EPROTONOSUPPORT\"}",0));
    CHECK(23,!ask(ctl,"{\"id\":5,\"op\":\"frobnicate\"}","{\"id\":5,\"ok\":false,\"errno\":38,\"error\":\"ENOSYS\"}",0));
    CHECK(24,gc(close,s,0,0,0)==0);
    CHECK(25,!ask(ctl,"{\"id\":6,\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":4701}",
                  "{\"id\":6,\"ok\":false,\"errno\":111,\"error\":\"ECONNREFUSED\"}",0));
    note("m6_07_local","service_pid",service);
    return 0;
}

/* qemu_pipe_open_ns: the device, then "pipe:<name>" and its NUL. */
static long guest_pipe(void) {
    long fd=gc(openat,AT_FDCWD,"/dev/goldfish_pipe_dprctd",O_RDWR|O_NONBLOCK,0);
    if(fd<0) return fd;
    static const char name[]="pipe:" PIPE_NAME;
    long w=gc(write,fd,name,sizeof(name),0);
    if(w!=(long)sizeof(name)) { gc(close,fd,0,0,0);return w<0?w:-EIO; }
    return fd;
}

CASE(m6_07_pipe) {
    long ctl,service;
    int r=(int)setup(&ctl,&service);if(r) return r;
    char got[256];long fd=-1;
    /* The App first: no reply until the guest connects. */
    CHECK(1,!app_send(ctl,"{\"id\":1,\"op\":\"open-pipe\",\"name\":\"" PIPE_NAME "\"}"));
    CHECK(2,wait_in(ctl,300)==0);
    CHECK(3,!ask(ctl,"{\"id\":2,\"op\":\"open-pipe\",\"name\":\"" PIPE_NAME "\"}",
                 "{\"id\":2,\"ok\":false,\"errno\":16,\"error\":\"EBUSY\"}",0));
    CHECK(4,!ask(ctl,"{\"id\":3,\"op\":\"open-pipe\",\"name\":\"opengles\"}",
                 "{\"id\":3,\"ok\":false,\"errno\":2,\"error\":\"ENOENT\"}",0));
    long g=guest_pipe();CHECK(5,g>=0);
    CHECK(6,!app_recv(ctl,got,sizeof(got),&fd,5000));
    CHECK(7,is(got,"{\"id\":1,\"ok\":true,\"fd\":true}") && fd>=0);
    char buf[8];
    CHECK(8,gc(write,g,"g2h",3,0)==3);
    CHECK(9,xread(fd,buf,3,5000)==3 && same(buf,"g2h",3));
    CHECK(10,s3(write,fd,"h2g",3)==3);
    CHECK(11,gread(g,buf,3,5000)==3 && same(buf,"h2g",3));
    CHECK(12,gc(close,g,0,0,0)==0);
    CHECK(13,xread(fd,buf,1,5000)==-EPIPE);
    s1(close,fd);
    /* The guest first: handed out at once. */
    g=guest_pipe();CHECK(20,g>=0);
    CHECK(21,gc(write,g,"early",5,0)==5);
    struct timespec t={0,200000000};s2(nanosleep,&t,0);
    fd=-1;
    CHECK(22,!ask(ctl,"{\"id\":4,\"op\":\"open-pipe\",\"name\":\"" PIPE_NAME "\"}","{\"id\":4,\"ok\":true,\"fd\":true}",&fd));
    CHECK(23,xread(fd,buf,5,5000)==5 && same(buf,"early",5));
    CHECK(24,s3(write,fd,"ok",2)==2);
    CHECK(25,gread(g,buf,2,5000)==2 && same(buf,"ok",2));
    /* The App's end closes: the guest's pipe hangs up. */
    s1(close,fd);
    CHECK(26,gwait(g,5000)==1);
    long e=gc(read,g,buf,1,0);
    CHECK(27,e==0 || e==-EPIPE || e==-ECONNRESET);
    gc(close,g,0,0,0);
    return 0;
}

/* -- m6_07_reap ---------------------------------------------------------------------------- */

static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-5;
}
static long read_file(const char *path,char *out,size_t cap) {
    long fd=s4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);if(fd<0) return fd;
    size_t got=0;
    while(got<cap-1) { long r=s3(read,fd,out+got,cap-1-got);if(r<=0) break;got+=(size_t)r; }
    s1(close,fd);out[got]=0;
    return (long)got;
}
static int proc_visible(long pid) {
    char path[48];num(cat(path,"/proc/"),pid);
    return s3(faccessat,AT_FDCWD,path,0)==0;
}
/* Alive: there, and neither a zombie nor dead. A process /proc hides (the service on a
 * device: PR_SET_DUMPABLE=0 since M6-13, and the App's /proc is hidepid) is alive while
 * this uid may still signal it, as m4_02_reap has it. */
static int alive(long pid) {
    char path[48],stat[512];
    cat(num(cat(path,"/proc/"),pid),"/stat");
    long n=read_file(path,stat,sizeof(stat));
    if(n<=0) return !on_x86() && !proc_visible(pid) && !s2(kill,pid,0);
    long close=-1;for(long i=0;i<n;i++) if(stat[i]==')') close=i;
    if(close<0 || close+2>=n) return 0;
    return stat[close+2]!='Z' && stat[close+2]!='X';
}

static char out[65536];
static size_t got;
static int eof;
static void drain(long fd,uint64_t until,const char *stop) {
    while(now()<until && !eof) {
        if(stop && has(out,got,stop)) return;
        struct pollfd p={(int)fd,POLLIN,0};
        struct timespec tick={0,50000000};
        if(s5(ppoll,&p,1,&tick,0,0)<=0) continue;
        long k=got<sizeof(out)-1?s3(read,fd,out+got,sizeof(out)-1-got):s3(read,fd,out,sizeof(out)-1);
        if(k==-EINTR_) continue;
        if(k<=0) { eof=1;break; }
        if(got<sizeof(out)-1) got+=(size_t)k;
    }
    out[got]=0;
}

static int reap(void) {
    static char loader[1024];
    CHECK(90,!loader_path(loader,sizeof(loader)));
    long l=app_listen();CHECK(91,l>=0);
    static char env[96];
    cat(cat(env,"APPOS_CTL_HOST="),app_name);
    int p[2];CHECK(92,!s2(pipe2,p,O_CLOEXEC));
    char *x86[]={"/init","@boot","/system/bin/busybox","sh","-c",
                 "echo ctlenv $(busybox env | busybox grep -c APPOS_CTL_HOST); echo " READY "; busybox sleep 1000",0};
    char *dev[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",env,0};
    char *dev_envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                      "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",env,0};
    long root=forkproc();CHECK(93,root>=0);
    if(!root) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,on_x86()?x86:dev,on_x86()?envp:dev_envp));
    }
    s1(close,p[1]);
    long service=-1;
    long ctl=app_attach(l,&service);
    s1(close,l);
    got=0;eof=0;
    const char *ready=on_x86()?READY:READY_DEV;
    drain(p[0],now()+READY_NS,ready);
    int up=has(out,got,ready);
    int env_clean=!on_x86() || has(out,got,"ctlenv 0");
    int service_up=service>0 && alive(service);
    /* Still running when the App goes: its end is the only reason for what follows. */
    drain(p[0],now()+(on_x86()?500000000ULL:3000000000ULL),0);
    int status=0,gone=0;
    int running=!eof && waitfor(root,&status,1)==0;   /* WNOHANG */
    uint64_t start=now();
    if(ctl>=0) s1(close,ctl);
    while(now()<start+REAP_NS) {
        drain(p[0],now()+100000000ULL,0);
        if(!gone) {
            long w=waitfor(root,&status,1);   /* WNOHANG */
            if(w==root) gone=1;
        }
        if(gone && eof && !(service>0 && alive(service))) break;
    }
    long ms=(long)((now()-start)/1000000);
    int service_after=service>0 && alive(service);
    if(!gone) { s2(kill,root,SIGKILL);long w;do w=waitfor(root,&status,0); while(w==-EINTR_); }
    if(service_after) s2(kill,service,SIGKILL);
    s1(close,p[0]);
    note("m6_07_reap","clear_ms",ms);
    note("m6_07_reap","running_at_close",running);
    {
        char line[700],*o=cat(line,"{\"check\":\"m6_07_reap\",\"case\":\"console\",\"result\":\"info\",\"detail\":{\"tail\":\"");
        size_t from=got>500?got-500:0;
        for(size_t i=from;i<got && o<line+sizeof(line)-8;i++) {
            unsigned char c=(unsigned char)out[i];
            *o++=c=='"' || c=='\\' || c<32 || c>126?'.':(char)c;
        }
        o=cat(o,"\"}}\n");
        writeall(1,line,(size_t)(o-line));
    }
    CHECK(1,ctl>=0);
    CHECK(2,up);
    CHECK(3,env_clean);
    CHECK(4,service_up);
    CHECK(8,running);
    CHECK(5,gone);
    CHECK(6,!service_after);
    CHECK(7,eof);
    return 0;
}

CASE_TIMEOUT(m6_07_reap,90) {
    if(on_x86()) return reap();
    if(fresh_data()) return 40;
    int r=reap();long clean=fresh_data();return r?r:clean?41:0;
}
