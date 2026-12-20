/* M4-02: an instance that is killed leaves nothing behind (01 §9.5). An @boot instance
 * through the loader, whose guest double-forks an orphan (it comes to init, the loader,
 * a subreaper) and keeps a child of its own; then one of two kills:
 *
 *   m4_02_reap_root  the instance root (init, the loader) is killed.
 *   m4_02_reap_app   the App stand-in, the loader's parent, is killed: as the user's
 *                    swipe, the Phantom Process Killer, lmkd or `am force-stop` kill the
 *                    shell App. Its service watches it (`--app-pid`).
 *
 * Within REAP_NS: no process holds the instance socket (SHIM_FD_INSTANCE, which every
 * guest has), the service is gone, and the console pipe has ended (every writer, the
 * service's stderr too, has closed it). x86_64 runs busybox. The device runs the image's
 * init, as far as servicemanager (its daemons are the processes; before init's second
 * stage mounts /apex nothing dynamic can run, sh included), on a fresh /data cleared
 * again afterwards. Both kinds of kill run on both. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/errno.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define EINTR_ 4
#define SHIM_FD_INSTANCE 0x7000
#define OUT_CAP 65536U
#define READY_NS 20000000000ULL
#define REAP_NS 5000000000ULL
#define HOLDERS_MAX 64
#define READY "m4_02 ready"
#define READY_DEV "init: starting service 'servicemanager'"
/* After servicemanager has started: init's next services get going. */
#define SETTLE_DEV_NS 3000000000ULL

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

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

static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}

/* /proc and systems/aosp34-arm64-r04/tmpfs are listed without O_DIRECTORY: its value is per-arch (arm64 040000, x86_64 0200000, which on arm64 is O_DIRECT and fails on procfs). */
/* -- control channel: the service's hello, authenticated by SO_PEERCRED ----------------- */

struct ctl_sun { uint16_t family; char path[108]; };
struct ctl_cred { int32_t pid; uint32_t uid, gid; };
static char app_name[48];
static long app_listen(void) {
    num(cat(app_name,"appos.m402."),s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct ctl_sun a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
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
    long c;
    do c=s4(accept4,s,0,0,SOCK_CLOEXEC_); while(c==-EINTR_);
    return c;
}
static long peer(long fd,struct ctl_cred *c) {
    uint32_t len=sizeof(*c);
    return s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,c,&len);
}
/* The hello has no attached fd; read its header and payload even when split. */
static long app_read(long fd,char *out,unsigned n,long ms) {
    unsigned have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,out+have,n-have);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned)r;
    }
    return 0;
}
static long app_recv(long fd,char *out,unsigned cap,long ms) {
    uint32_t n;
    long r=app_read(fd,(char *)&n,4,ms);
    if(r) return r;
    if(n<2 || n>=cap) return -EMSGSIZE;
    r=app_read(fd,out,n,ms);
    if(r) return r;
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static long app_attach(long listener,long *service) {
    long c=app_accept(listener,10000);
    if(c<0) return c;
    struct ctl_cred cr;
    if(peer(c,&cr) || cr.uid!=(uint32_t)s0(getuid) || cr.pid<=0) { s1(close,c);return -EACCES; }
    char got[256];
    if(app_recv(c,got,sizeof(got),5000) || !has(got,slen(got),"\"event\":\"hello\"")) {
        s1(close,c);return -EPROTO;
    }
    /* Only the numeric pid is compared, independent of JSON field order. */
    size_t n=slen(got);
    for(size_t i=0;i+6<=n;i++) if(same(got+i,"\"pid\":",6)) {
        const char *p=got+i+6;while(*p==' ' || *p=='\t') p++;
        long pid=0;unsigned digits=0;
        while(*p>='0' && *p<='9' && digits<10) { pid=pid*10+(*p++-'0');digits++; }
        while(*p==' ' || *p=='\t') p++;
        if(digits && (*p==',' || *p=='}') && pid==cr.pid) { *service=cr.pid;return c; }
        break;
    }
    s1(close,c);return -EPROTO;
}

/* -- /proc ---------------------------------------------------------------------------- */

static long read_file(const char *path,char *out,size_t cap) {
    long fd=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);if(fd<0) return fd;
    size_t got=0;
    while(got<cap-1) {
        long k=s3(read,fd,out+got,cap-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        got+=(size_t)k;
    }
    s1(close,fd);
    out[got]=0;
    return (long)got;
}
static int proc_visible(long pid);
/* Alive: there, and neither a zombie nor dead. A process /proc hides (the service on a
 * device, M6-13) is alive while this uid may still signal it. */
static int alive(long pid) {
    char path[48],stat[512];
    cat(num(cat(path,"/proc/"),pid),"/stat");
    long n=read_file(path,stat,sizeof(stat));
    if(n<=0) return !on_x86() && !proc_visible(pid) && !s2(kill,pid,0);
    long close=-1;for(long i=0;i<n;i++) if(stat[i]==')') close=i;
    if(close<0 || close+2>=n) return 0;
    char state=stat[close+2];
    return state!='Z' && state!='X';
}
static long fd_link(long pid,char *out,size_t cap) {
    char path[64];
    num(cat(num(cat(path,"/proc/"),pid),"/fd/"),SHIM_FD_INSTANCE);
    long n=s4(readlinkat,AT_FDCWD_,path,out,cap-1);
    if(n>=0) out[n]=0;
    return n;
}
static long pids[1024];
static unsigned list_pids(void) {
    static char dents[32768];
    unsigned n=0;
    long d=s4(openat,AT_FDCWD_,"/proc",O_RDONLY|O_CLOEXEC,0);
    if(d<0) return 0;
    for(;;) {
        long k=s3(getdents64,d,dents,sizeof(dents));
        if(k<=0) break;
        for(long i=0;i<k;) {
            const char *name=dents+i+19;unsigned short rec;memcpy(&rec,dents+i+16,2);i+=rec;
            long v=0;int ok=*name!=0;
            for(const char *c=name;*c;c++) { if(*c<'0' || *c>'9') { ok=0;break; } v=v*10+(*c-'0'); }
            if(ok && n<sizeof(pids)/sizeof(pids[0])) pids[n++]=v;
        }
    }
    s1(close,d);
    return n;
}
/* Every process holding the instance socket LINK. */
static unsigned holders(const char *link,long *out) {
    unsigned n=list_pids(), found=0;
    long me=s0(getpid);
    for(unsigned i=0;i<n;i++) {
        char have[64];
        if(pids[i]==me || fd_link(pids[i],have,sizeof(have))<0 || !equal(have,link)) continue;
        if(found<HOLDERS_MAX) out[found]=pids[i];
        found++;
    }
    return found;
}
/* The service may be hidden by the device's hidepid=2 /proc mount. */
static int proc_visible(long pid) {
    char path[48];num(cat(path,"/proc/"),pid);
    return s3(faccessat,AT_FDCWD_,path,0)==0;
}

/* -- the instance ------------------------------------------------------------------------ */

static char out[OUT_CAP];
static size_t got;
static int eof;
/* The console until UNTIL, or until it has `want` (when given) or has ended. */
static void drain(long fd,uint64_t until,const char *want) {
    while(!eof && now()<until) {
        if(want && has(out,got,want)) return;
        struct pollfd ready={(int)fd,POLLIN,0};
        struct timespec tick={0,50000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=got<OUT_CAP-1?s3(read,fd,out+got,OUT_CAP-1-got):s3(read,fd,out,OUT_CAP-1);
        if(k==-EINTR_) continue;
        if(k<=0) { eof=1;break; }
        if(got<OUT_CAP-1) got+=(size_t)k;
    }
    out[got]=0;
}
static __attribute__((noreturn)) void exec_instance(const char *loader,int console,char *ctl_env) {
    char *x86[]={"/init","@boot","/system/bin/busybox","sh","-c",
                 "(busybox sleep 1000 &); busybox sleep 1000 & echo " READY "; wait",0};
    char *dev[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",ctl_env,0};
    char *dev_envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                      "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",ctl_env,0};
    s3(dup3,console,1,0);s3(dup3,console,2,0);
    const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
    die((int)-s3(execve,loader,on_x86()?x86:dev,on_x86()?envp:dev_envp));
}

struct seen { long ready, before, service, ms, after, service_after, status, link_r, listed, nproc; char link[64]; };

static void note(const char *check,const struct seen *x) {
    char line[1024],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"ready\":");o=num(o,x->ready);
    o=cat(o,",\"holders_before\":");o=num(o,x->before);
    o=cat(o,",\"service_found\":");o=num(o,x->service>0);
    o=cat(o,",\"clear_ms\":");o=num(o,x->ms);
    o=cat(o,",\"holders_after\":");o=num(o,x->after);
    o=cat(o,",\"service_alive_after\":");o=num(o,x->service_after);
    o=cat(o,",\"console_eof\":");o=num(o,eof);
    o=cat(o,",\"status\":");o=num(o,x->status);
    o=cat(o,",\"link_r\":");o=num(o,x->link_r);
    o=cat(o,",\"root_listed\":");o=num(o,x->listed);
    o=cat(o,",\"proc_entries\":");o=num(o,x->nproc);
    o=cat(o,",\"console_tail\":\"");
    size_t from=got>400?got-400:0;
    for(size_t i=from;i<got && o<line+sizeof(line)-8;i++) {
        unsigned char c=(unsigned char)out[i];
        *o++=c=='"' || c=='\\' || c<32 || c>126?'.':(char)c;
    }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}

/* Boots the instance (under an App stand-in when `app`), kills the root or the stand-in,
 * and watches the instance go. */
static int reap(const char *check,int app) {
    static char loader[1024];
    struct seen x={-1,-1,-1,-1,-1,-1,-1,0,0,0,{0}};
    got=0;eof=0;
    CHECK(90,!loader_path(loader,sizeof(loader)));
    int p[2];CHECK(91,!s2(pipe2,p,O_CLOEXEC));
    int q[2];CHECK(92,!s2(pipe2,q,O_CLOEXEC));
    long listener=app_listen();CHECK(93,listener>=0);
    char ctl_env[80];cat(cat(ctl_env,"APPOS_CTL_HOST="),app_name);
    long stand_in=-1, root;
    if(!app) {
        root=forkproc();
        if(!root) { s1(close,listener);exec_instance(loader,p[1],ctl_env); }
    } else {
        stand_in=forkproc();
        if(!stand_in) {
            s1(close,listener);
            long l=forkproc();
            if(!l) exec_instance(loader,p[1],ctl_env);
            s1(close,p[1]);
            writeall(q[1],&l,sizeof(l));
            for(;;) pause_ns(1000000000ULL);
        }
        root=-1;
        if(stand_in>0) {
            struct pollfd ready={q[0],POLLIN,0};
            struct timespec wait={5,0};
            if(s5(ppoll,&ready,1,&wait,0,0)==1 && s3(read,q[0],&root,sizeof(root))!=sizeof(root)) root=-1;
        }
    }
    s1(close,p[1]);s1(close,q[0]);s1(close,q[1]);
    CHECK(1,root>0 && (!app || stand_in>0));
    const char *ready=on_x86()?READY:READY_DEV;
    drain(p[0],now()+READY_NS,ready);
    x.ready=has(out,got,ready);
    if(x.ready && !on_x86()) drain(p[0],now()+SETTLE_DEV_NS,0);
    long seen[HOLDERS_MAX];
    x.link_r=fd_link(root,x.link,sizeof(x.link));
    if(x.link_r<=0) x.link[0]=0;
    x.nproc=list_pids();
    for(long i=0;i<x.nproc;i++) if(pids[i]==root) x.listed=1;
    if(x.link_r>0) x.before=holders(x.link,seen);
    long ctl=app_attach(listener,&x.service);
    uint64_t start=now();
    s2(kill,app?stand_in:root,SIGKILL);
    uint64_t deadline=start+REAP_NS;
    unsigned left=1;
    int service=x.service>0;
    while(now()<deadline) {
        drain(p[0],now()+100000000ULL,0);
        left=x.link[0]?holders(x.link,seen):0;
        service=x.service>0 && alive(x.service);
        if(!left && !service && eof) break;
    }
    x.ms=(long)((now()-start)/1000000);
    x.after=left;x.service_after=service;
    /* Keep control open until all liveness observations are complete. */
    if(ctl>=0) s1(close,ctl);
    s1(close,listener);
    s1(close,p[0]);
    long w;int status=0;
    do w=waitfor(app?stand_in:root,&status,0); while(w==-EINTR_);
    x.status=status;
    note(check,&x);
    /* Whatever this case's instance left is not left for the next case. */
    for(unsigned i=0;i<left && i<HOLDERS_MAX;i++) s2(kill,seen[i],SIGKILL);
    if(service && x.service>0) s2(kill,x.service,SIGKILL);
    CHECK(2,x.ready);
    CHECK(3,x.link[0] && x.before>=3);     /* init, its child and the orphan at least */
    CHECK(4,x.service>0);
    CHECK(5,!x.after);
    CHECK(6,!x.service_after);
    CHECK(7,eof);
    CHECK(8,(status&127)==SIGKILL);
    return 0;
}

static int reap_case(const char *check,int app) {
    if(on_x86()) return reap(check,app);
    if(fresh_data()) return 40;
    int r=reap(check,app);long clean=fresh_data();return r?r:clean?41:0;
}
CASE_TIMEOUT(m4_02_reap_root,90) { return reap_case("m4_02_reap_root",0); }
CASE_TIMEOUT(m4_02_reap_app,90) { return reap_case("m4_02_reap_app",1); }
