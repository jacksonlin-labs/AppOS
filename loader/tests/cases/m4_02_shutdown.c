/* M4-02: the machine shut down from a running Android leaves nothing behind (device
 * only: the x86_64 fixture has no init). An @boot instance with the App's display runs
 * to sys.boot_completed=1, then it is turned off one of two ways:
 *
 *   m4_02_shutdown_app    path 1, the App's 关机: the App presses the machine's power
 *                         button (GESTURE op 4, Main.pressPower), the service sets
 *                         sys.powerctl=shutdown on init's property socket. The instance
 *                         runs as the App's own does: neither debugging switch.
 *   m4_02_shutdown_guest  path 2, the guest's own: a client inside sets sys.powerctl, as
 *                         `reboot -p` does (here this case, which with APPOS_HOST_ROOT=1
 *                         reads as root on init's socket).
 *
 * Either way init runs its shutdown and ends in reboot(2), or the service stops the
 * machine past its grace (power.rs). Then, within SHUT_NS: no process holds the
 * instance socket, the service (identified by control-channel hello and SO_PEERCRED)
 * is gone, the console has ended (every writer, the
 * service's stderr too, closed it), and no process of this uid that started after this
 * case did is left: everything but the App, the runner and the case itself. Path 3, the
 * App killed, is tools/device-reap-check.sh's, from the host. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/errno.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CASE_S 300
#define BOOT_NS 200000000000ULL
/* After boot_completed: what boot_completed starts gets going. */
#define SETTLE_NS 5000000000ULL
/* power.rs SHUTDOWN_GRACE is 30 s; the kills after it take well under a second. */
#define SHUT_NS 45000000000ULL
/* A process past its last fd but not yet a zombie (a large address space takes a while
 * to tear down) is on its way out: the uid scan gives it this long. */
#define LEFT_NS 5000000000ULL
#define BOOT_CAP (16U<<20)
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SHIM_FD_INSTANCE 0x7000
#define GFX_MAGIC 0x58464741u
#define GFX_KIND_GESTURE 4
#define GESTURE_POWER 4
#define PROP_MSG_SETPROP2 0x00020001u
#define HOLDERS_MAX 512
#define COMPLETED "init: processing action (sys.boot_completed=1)"
#define RECEIVED "Received sys.powerctl='shutdown'"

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
static long parse_num(const char *s) {
    long n=0;int any=0;
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    return any?n:-1;
}
static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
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
    return w==pid && status==0?0:-EIO;
}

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
/* starttime of a live process (not a zombie), or -1. */
static long start_ticks(long pid) {
    char path[48],stat[1024];
    cat(num(cat(path,"/proc/"),pid),"/stat");
    long n=read_file(path,stat,sizeof(stat));
    if(n<=0) return -1;
    long close=-1;for(long i=0;i<n;i++) if(stat[i]==')') close=i;
    if(close<0 || close+2>=n || stat[close+2]=='Z' || stat[close+2]=='X') return -1;
    const char *s=stat+close+1;
    for(unsigned field=0;field<20;field++) {
        while(*s==' ') s++;
        if(field==19) return parse_num(s);
        while(*s && *s!=' ') s++;
    }
    return -1;
}
/* Field 4 of /proc/PID/stat: the parent, or -1. */
static long ppid_of(long pid) {
    char path[48],stat[1024];
    cat(num(cat(path,"/proc/"),pid),"/stat");
    long n=read_file(path,stat,sizeof(stat));
    if(n<=0) return -1;
    long close=-1;for(long i=0;i<n;i++) if(stat[i]==')') close=i;
    if(close<0 || close+4>=n) return -1;
    return parse_num(stat+close+4);
}
static long uid_of(long pid) {
    char path[48],status[4096];
    cat(num(cat(path,"/proc/"),pid),"/status");
    long n=read_file(path,status,sizeof(status));
    for(long i=0;i+4<n;i++) if((i==0 || status[i-1]=='\n') && same(status+i,"Uid:",4)) {
        const char *s=status+i+4;while(*s=='\t' || *s==' ') s++;
        return parse_num(s);
    }
    return -1;
}
static long fd_link(long pid,char *out,size_t cap) {
    char path[64];
    num(cat(num(cat(path,"/proc/"),pid),"/fd/"),SHIM_FD_INSTANCE);
    long n=s4(readlinkat,AT_FDCWD_,path,out,cap-1);
    if(n>=0) out[n]=0;
    return n;
}
static long pids[8192];
static unsigned list_pids(void) {
    static char dents[65536];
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
static long held[HOLDERS_MAX];
static unsigned holders(const char *link) {
    unsigned n=list_pids(), found=0;
    long me=s0(getpid);
    for(unsigned i=0;i<n;i++) {
        char have[64];
        if(pids[i]==me || fd_link(pids[i],have,sizeof(have))<0 || !equal(have,link)) continue;
        if(found<HOLDERS_MAX) held[found]=pids[i];
        found++;
    }
    return found;
}
/* The service may be hidden by the device's hidepid=2 /proc mount. */
static int proc_visible(long pid) {
    char path[48];num(cat(path,"/proc/"),pid);
    return s3(faccessat,AT_FDCWD_,path,0)==0;
}
/* The service's liveness: its start time where /proc shows it, else (hidden, M6-13)
 * whether this uid may still signal it. */
static int service_alive(long pid) {
    if(proc_visible(pid)) return start_ticks(pid)>=0;
    return !on_x86() && !s2(kill,pid,0);
}
/* This process's parent, its parent and so on (the runner that started this case, and
 * what started it): a run of this case alone starts them within the same clock tick. */
static long mine[16];
static unsigned mine_n;
static void ancestors(void) {
    mine_n=0;
    for(long p=s0(getppid);p>1 && mine_n<16;p=ppid_of(p)) mine[mine_n++]=p;
}
static int is_mine(long pid) {
    for(unsigned i=0;i<mine_n;i++) if(mine[i]==pid) return 1;
    return 0;
}
/* Live processes of this uid, other than this one and its ancestors, that started at or
 * after SINCE. */
static long left_pid[16];
static unsigned leftovers(long since) {
    unsigned n=list_pids(), found=0;
    long me=s0(getpid), uid=s0(getuid);
    for(unsigned i=0;i<n;i++) {
        if(pids[i]==me || is_mine(pids[i]) || uid_of(pids[i])!=uid) continue;
        long start=start_ticks(pids[i]);
        if(start<since) continue;
        if(found<16) left_pid[found]=pids[i];
        found++;
    }
    return found;
}

/* -- the App and the guest's property socket ---------------------------------------------- */

static long read_full(long fd,void *p,size_t n) {
    size_t have=0;
    while(have<n) {
        long k=s3(read,fd,(char *)p+have,n-have);
        if(k==-EINTR_) continue;
        if(k<=0) return -EIO;
        have+=(size_t)k;
    }
    return 0;
}
static long press_power(const char *name) {
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    size_t len=slen(name);if(!len || len>100) return -EINVAL;
    memcpy(addr.path+1,name,len);
    long fd=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);if(fd<0) return fd;
    long r=s3(connect,fd,&addr,2+1+len);
    if(r) { s1(close,fd);return r; }
    struct { uint32_t magic,kind; uint64_t arg; } h={GFX_MAGIC,GFX_KIND_GESTURE,1};
    int32_t step[4]={GESTURE_POWER,0,0,0};
    r=writeall(fd,&h,sizeof(h));r=r<0?r:0;
    if(!r) { r=writeall(fd,step,sizeof(step));r=r<0?r:0; }
    int32_t rc=-1;
    if(!r) r=read_full(fd,&rc,4);
    s1(close,fd);
    return r?r:rc;
}
/* A guest socket by its name in /dev/socket: systems/aosp34-arm64-r04/tmpfs/<service>/<dev>/socket/NAME. */
static long guest_socket(const char *name,int type) {
    static char dirs[4096],subs[4096];
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_CLOEXEC,0);
    if(top<0) return top;
    long n=s3(getdents64,top,dirs,sizeof(dirs));
    s1(close,top);
    size_t nl0=slen(name);
    for(long i=0;i<n;) {
        const char *dir=dirs+i+19;unsigned short rec;memcpy(&rec,dirs+i+16,2);i+=rec;
        if(dir[0]<'0' || dir[0]>'9') continue;
        char path[160]="systems/aosp34-arm64-r04/tmpfs/";size_t pl=31,nl=slen(dir);
        if(nl>20) continue;
        memcpy(path+pl,dir,nl);pl+=nl;path[pl]=0;
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
        if(d<0) continue;
        long m=s3(getdents64,d,subs,sizeof(subs));
        s1(close,d);
        for(long j=0;j<m;) {
            const char *sub=subs+j+19;unsigned short rec2;memcpy(&rec2,subs+j+16,2);j+=rec2;
            if(sub[0]<'0' || sub[0]>'9') continue;
            size_t sl=slen(sub);if(pl+1+sl+8+nl0+1>=sizeof(addr.path)) continue;
            size_t q=0;
            memcpy(addr.path,path,pl);q=pl;addr.path[q++]='/';
            memcpy(addr.path+q,sub,sl);q+=sl;
            memcpy(addr.path+q,"/socket/",8);q+=8;
            memcpy(addr.path+q,name,nl0+1);q+=nl0;
            long fd=s3(socket,AF_UNIX_,type|SOCK_CLOEXEC_,0);if(fd<0) return fd;
            if(!s3(connect,fd,&addr,2+q+1)) return fd;
            s1(close,fd);
        }
    }
    return -ENOENT;
}
static long setprop(const char *name,const char *value) {
    long fd=guest_socket("property_service",SOCK_STREAM_);
    if(fd<0) return fd;
    char buf[128];size_t n=0;
    uint32_t v=PROP_MSG_SETPROP2;memcpy(buf,&v,4);n=4;
    const char *texts[2]={name,value};
    for(unsigned i=0;i<2;i++) {
        uint32_t len=(uint32_t)slen(texts[i]);memcpy(buf+n,&len,4);n+=4;
        memcpy(buf+n,texts[i],len);n+=len;
    }
    long r=writeall(fd,buf,n);r=r<0?r:0;
    uint32_t answer=~0U;
    if(!r) r=read_full(fd,&answer,4);
    s1(close,fd);
    return r?r:(long)answer;
}

/* -- the case -------------------------------------------------------------------------- */

static char boot_out[BOOT_CAP];
static size_t got;
static unsigned long dropped;
static int eof;
static void drain(long fd,uint64_t until,const char *want) {
    static char spill[65536];
    while(!eof && now()<until) {
        if(want && has(boot_out+(got>4096?got-4096:0),got>4096?4096:got,want)) return;
        struct pollfd ready={(int)fd,POLLIN,0};
        struct timespec tick={0,50000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        int full=got>=BOOT_CAP-1;
        long k=full?s3(read,fd,spill,sizeof(spill)):s3(read,fd,boot_out+got,BOOT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) { eof=1;break; }
        if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
    }
    boot_out[got]=0;
}

struct seen { long boot_ms, completed, before, service, trigger, shut_ms, after, service_after, left, left_first, left_ms, status; };
static char left_what[256];

static void note(const char *check,const struct seen *x) {
    char line[3000],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"boot_ms\":");o=num(o,x->boot_ms);
    o=cat(o,",\"boot_completed\":");o=num(o,x->completed);
    o=cat(o,",\"holders_before\":");o=num(o,x->before);
    o=cat(o,",\"service_found\":");o=num(o,x->service>0);
    o=cat(o,",\"trigger\":");o=num(o,x->trigger);
    o=cat(o,",\"init_received\":");o=num(o,has(boot_out,got,RECEIVED));
    o=cat(o,",\"init_reboot_start\":");o=num(o,has(boot_out,got,"Reboot start, reason: shutdown"));
    o=cat(o,",\"power_down\":");o=num(o,has(boot_out,got,"reboot: Power down"));
    o=cat(o,",\"grace_ran_out\":");o=num(o,has(boot_out,got,"init's shutdown did not end"));
    o=cat(o,",\"shut_ms\":");o=num(o,x->shut_ms);
    o=cat(o,",\"holders_after\":");o=num(o,x->after);
    o=cat(o,",\"service_alive_after\":");o=num(o,x->service_after);
    o=cat(o,",\"console_eof\":");o=num(o,eof);
    o=cat(o,",\"uid_left\":");o=num(o,x->left);
    for(long i=0;i<x->left && i<16;i++) { o=cat(o,i?",":",\"left_pids\":\"");o=num(o,left_pid[i]); }
    if(x->left) o=cat(o,"\"");
    o=cat(o,",\"uid_left_first\":");o=num(o,x->left_first);
    o=cat(o,",\"uid_clear_ms\":");o=num(o,x->left_ms);
    o=cat(o,",\"left_what\":\"");
    for(const char *c=left_what;*c && o<line+sizeof(line)-300;c++) *o++=*c=='"' || *c=='\\' || *c<32 || *c>126?'.':*c;
    o=cat(o,"\"");
    o=cat(o,",\"status\":");o=num(o,x->status);
    o=cat(o,",\"console_dropped\":");o=num(o,(long)dropped);
    o=cat(o,",\"console_tail\":\"");
    size_t from=got>2000?got-2000:0;
    for(size_t i=from;i<got && o<line+sizeof(line)-8;i++) {
        unsigned char c=(unsigned char)boot_out[i];
        *o++=c=='"' || c=='\\' || c<32 || c>126?'.':(char)c;
    }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}

static int shutdown(const char *check,const char *host,int guest) {
    static char loader[1024];
    struct seen x={-1,0,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
    left_what[0]=0;
    got=0;eof=0;dropped=0;
    long since=start_ticks(s0(getpid));
    ancestors();
    CHECK(90,since>=0);
    CHECK(91,!loader_path(loader,sizeof(loader)));
    CHECK(1,!fresh_data());
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    long listener=app_listen();CHECK(94,listener>=0);
    char ctl_env[80];cat(cat(ctl_env,"APPOS_CTL_HOST="),app_name);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,ctl_env,guest?"APPOS_HOST_ROOT=1":0,0};
    int p[2];CHECK(92,!s2(pipe2,p,O_CLOEXEC));
    long pid=forkproc();
    if(!pid) {
        s1(close,listener);
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    CHECK(93,pid>0);
    uint64_t start=now();
    drain(p[0],start+BOOT_NS,COMPLETED);
    x.completed=has(boot_out,got,COMPLETED);
    x.boot_ms=(long)((now()-start)/1000000);
    if(x.completed) drain(p[0],now()+SETTLE_NS,0);
    char link[64]={0};
    if(fd_link(pid,link,sizeof(link))>0) x.before=holders(link);
    long ctl=app_attach(listener,&x.service);
    x.trigger=guest?setprop("sys.powerctl","shutdown"):press_power(host);
    uint64_t t0=now(), deadline=t0+SHUT_NS;
    unsigned left=1;int service=1;
    while(now()<deadline) {
        drain(p[0],now()+200000000ULL,0);
        left=link[0]?holders(link):0;
        service=x.service>0 && service_alive(x.service);
        if(!left && !service && eof) break;
    }
    x.shut_ms=(long)((now()-t0)/1000000);
    x.after=left;x.service_after=service;
    /* Closing control earlier would itself shut the machine down. */
    if(ctl>=0) s1(close,ctl);
    s1(close,listener);
    /* Whatever is still there is killed, so it is counted once and not left behind. */
    if(!eof) s2(kill,pid,SIGKILL);
    s1(close,p[0]);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    x.status=status;
    uint64_t t1=now();
    x.left=x.left_first=leftovers(since);
    if(x.left) {
        /* What the first straggler was: its stat (state, flags) and command line. */
        char path[48],buf[200];
        cat(num(cat(path,"/proc/"),left_pid[0]),"/stat");
        long n=read_file(path,buf,sizeof(buf));
        char *o=cat(left_what,n>0?buf:"?");
        cat(num(cat(path,"/proc/"),left_pid[0]),"/cmdline");
        n=read_file(path,buf,sizeof(buf));
        for(long i=0;i<n;i++) if(!buf[i]) buf[i]=' ';
        cat(cat(o," | "),n>0?buf:"?");
    }
    while(x.left && now()<t1+LEFT_NS) { pause_ns(100000000ULL);x.left=leftovers(since); }
    x.left_ms=(long)((now()-t1)/1000000);
    note(check,&x);
    for(unsigned i=0;i<left && i<HOLDERS_MAX;i++) s2(kill,held[i],SIGKILL);
    for(long i=0;i<x.left && i<16;i++) s2(kill,left_pid[i],SIGKILL);
    if(service && x.service>0) s2(kill,x.service,SIGKILL);
    CHECK(2,x.completed);
    CHECK(3,link[0] && x.before>=10);
    CHECK(4,x.service>0);
    CHECK(5,guest?x.trigger==0:x.trigger==1);   /* PROP_SUCCESS / one step played */
    CHECK(6,has(boot_out,got,RECEIVED));         /* init took it: its shutdown ran */
    CHECK(7,!x.after);
    CHECK(8,!x.service_after);
    CHECK(9,eof);
    CHECK(10,!x.left);
    return 0;
}

CASE_TIMEOUT(m4_02_shutdown_app,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=shutdown("m4_02_shutdown_app",host,0);long clean=fresh_data();return r?r:clean?41:0;
}
CASE_TIMEOUT(m4_02_shutdown_guest,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=shutdown("m4_02_shutdown_guest",host,1);long clean=fresh_data();return r?r:clean?41:0;
}
