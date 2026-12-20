/* M7-09 (docs/12 §11.2, docs/11 F-DEV-01): the guest's battery on the real boot is the phone's.
 * The case is the App, as m7_07_sdcard is (it boots the instance with a fresh /data, the App's
 * display and the control channel, and speaks ADB to the guest's adbd over `open-local tcp 5555`
 * as the shell user), but it cannot read the phone's battery itself: the debug test run's App
 * hands it Battery's hook (APPOS_TEST_BATTERY), each connection to which gets one `battery`
 * message of the phone's sticky ACTION_BATTERY_CHANGED, the same code as the resident
 * instance's. The case sends it right after the service's hello, as Battery does, and then
 * whenever the hook's reading changes. What success looks like:
 *   health      the guest's `dumpsys battery` has `present: true` (P0-15: false, level 0) and
 *               its `level` is the phone's at that moment; the charger the phone is on is the
 *               guest's (`AC powered` / `USB powered` / `Wireless powered`, or none of them);
 *   sysfs       the shell reads the same level in /sys/class/power_supply/battery/capacity.
 * The host's reading is recorded as level and charger only.
 *   m7_09_battery   the real init with APPOS_GFX_HOST and APPOS_CTL_HOST (device only) */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CASE_S 300
/* adbd's CNXN by then, and the volume mounted by VOLUME_NS, or the case gives up. */
#define BOOT_NS 210000000000ULL
#define VOLUME_NS 240000000000ULL
/* A path written or removed, in MediaStore or out of it. MediaProvider is still on its first
 * scans of the internal and external volumes this soon after boot; scanFile waits behind them. */
#define SCAN_MS 60000
#define CMD_MS 30000
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define ADB_PORT "5555"
/* ADB (system/core/adb/protocol.txt). */
#define A_CNXN 0x4e584e43u
#define A_AUTH 0x48545541u
#define A_OPEN 0x4e45504fu
#define A_OKAY 0x59414b4fu
#define A_CLSE 0x45534c43u
#define A_WRTE 0x45545257u
#define A_VERSION 0x01000001u
#define A_MAXDATA (256U*1024)

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static int has(const char *s,const char *t) { return find_in(s,slen(s),t)!=0; }
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}

/* -- notes ----------------------------------------------------------------------------------- */

static char line[24000];
static void note(const char *check,const char *what,const char *text,size_t n) {
    char *o=cat(cat(cat(line,"{\"check\":\""),check),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"what\":\"");
    for(const char *s=what;*s && o<line+200;s++) *o++=*s=='"' || *s=='\\'?'.':*s;
    o=cat(o,"\",\"output\":\"");
    for(size_t i=0;i<n && o<line+sizeof(line)-16;i++) {
        unsigned char c=(unsigned char)text[i];
        if(c=='"' || c=='\\') { *o++='\\';*o++=(char)c; }
        else if(c=='\n') { *o++='\\';*o++='n'; }
        else *o++=c<32 || c>126?' ':(char)c;
    }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}

/* -- the guest's console: read all along, or the guest blocks on it ------------------------- */

#define CONSOLE_KEEP (256U*1024)
static long console_fd=-1;
static char console[CONSOLE_KEEP];
static size_t con_got;
static void console_take(void) {
    if(con_got>CONSOLE_KEEP-4096) {   /* keep the newer half */
        memcpy(console,console+CONSOLE_KEEP/2,con_got-CONSOLE_KEEP/2);
        con_got-=CONSOLE_KEEP/2;
    }
    long k=s3(read,console_fd,console+con_got,CONSOLE_KEEP-1-con_got);
    if(k>0) con_got+=(size_t)k;
    else if(k!=-EINTR_ && k!=-EAGAIN) { s1(close,console_fd);console_fd=-1; }
    console[con_got]=0;
}
/* Until fd is readable (1) or ms pass (0), the console read meanwhile. fd -1: just wait. */
static long wait_in(long fd,long ms) {
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    for(;;) {
        uint64_t t=now();
        if(t>=until) return 0;
        uint64_t left=until-t;
        struct pollfd p[2]={{(int)fd,POLLIN,0},{(int)console_fd,POLLIN,0}};
        struct timespec tick={(long)(left/1000000000ULL),(long)(left%1000000000ULL)};
        long r=s5(ppoll,p,2,&tick,0,0);
        if(r==-EINTR_) continue;
        if(r<0) return r;
        if(console_fd>=0 && (p[1].revents&(POLLIN|POLLHUP|POLLERR))) console_take();
        if(fd>=0 && (p[0].revents&(POLLIN|POLLHUP|POLLERR))) return 1;
    }
}

/* -- the App's side of the control channel (m6_07_ctl.c) ------------------------------------ */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m709b.");num(o,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long app_send(long fd,const char *json) {
    char buf[512];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    return s3(write,fd,buf,n+4)==(long)(n+4)?0:-EIO;
}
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
static long app_attach(long listener,long ms) {
    if(wait_in(listener,ms)!=1) return -ETIMEDOUT;
    long c=s4(accept4,listener,0,0,SOCK_CLOEXEC_);
    if(c<0) return c;
    struct cred_ cr;uint32_t len=sizeof(cr);
    if(s5(getsockopt,c,SOL_SOCKET_,SO_PEERCRED_,&cr,&len) || cr.uid!=(uint32_t)s0(getuid)) { s1(close,c);return -EACCES; }
    char got[256];long fd=-1;
    if(app_recv(c,got,sizeof(got),&fd,5000) || fd>=0 || !has(got,"\"event\":\"hello\"")) { s1(close,c);return -EPROTO; }
    return c;
}
/* open-local tcp 5555: the stream, or -errno (ECONNREFUSED while nobody listens). */
static long ctl_id=1;
static long open_adb(long ctl) {
    char req[128],got[256];long fd=-1;
    char *o=cat(req,"{\"id\":");o=num(o,ctl_id++);cat(o,",\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":" ADB_PORT "}");
    if(app_send(ctl,req)) return -EIO;
    long r=app_recv(ctl,got,sizeof(got),&fd,5000);
    if(r) return r;
    if(fd>=0) return fd;
    const char *e=find_in(got,slen(got),"\"errno\":");
    if(!e) return -EPROTO;
    long v=0;for(e+=8;*e>='0' && *e<='9';e++) v=v*10+(*e-'0');
    return v?-v:-EPROTO;
}

/* -- ADB ------------------------------------------------------------------------------------- */

struct amsg { uint32_t cmd, arg0, arg1, len, check, magic; };
static char apayload[A_MAXDATA+1];
static long xread(long fd,void *p,size_t n,long ms) {
    size_t have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long k=s3(read,fd,(char *)p+have,n-have);
        if(k==-EINTR_) continue;
        if(k<=0) return k?k:-EPIPE;
        have+=(size_t)k;
    }
    return 0;
}
#define PUT_MAX 4096U
static long adb_put(long fd,uint32_t cmd,uint32_t a0,uint32_t a1,const void *data,uint32_t len) {
    static char buf[24+PUT_MAX];
    if(len>PUT_MAX) return -E2BIG;
    struct amsg m={cmd,a0,a1,len,0,cmd^0xffffffffu};
    for(uint32_t i=0;i<len;i++) m.check+=((const unsigned char *)data)[i];
    memcpy(buf,&m,24);if(len) memcpy(buf+24,data,len);
    return s3(write,fd,buf,24+len)==(long)(24+len)?0:-EIO;
}
/* One message; its payload in apayload. */
static long adb_get(long fd,struct amsg *m,long ms) {
    long r=xread(fd,m,24,ms);if(r) return r;
    if(m->magic!=(m->cmd^0xffffffffu) || m->len>A_MAXDATA) return -EPROTO;
    r=xread(fd,apayload,m->len,ms);if(r) return r;
    apayload[m->len]=0;
    return 0;
}
/* CNXN both ways: 0, -EACCES when adbd wants AUTH. */
static long adb_hello(long fd) {
    static const char host[]="host::\0";
    long r=adb_put(fd,A_CNXN,A_VERSION,A_MAXDATA,host,sizeof(host)-1);if(r) return r;
    struct amsg m;
    for(int i=0;i<4;i++) {
        r=adb_get(fd,&m,10000);if(r) return r;
        if(m.cmd==A_CNXN) return 0;
        if(m.cmd==A_AUTH) return -EACCES;
    }
    return -EPROTO;
}
static uint32_t local_id;
static char out[65536];
static size_t out_len;
/* A service's stream: OPEN, its WRTEs into out, until adbd closes it (or the stream ends,
 * which `root:` does). 0, or -errno. */
static long adb_service(long fd,const char *service,long ms) {
    static char open_[512];
    size_t n=slen(service);if(n+1>sizeof(open_)) return -E2BIG;
    memcpy(open_,service,n+1);
    uint32_t me=++local_id, them=0;
    out_len=0;out[0]=0;
    long r=adb_put(fd,A_OPEN,me,0,open_,(uint32_t)n+1);if(r) return r;
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    for(;;) {
        uint64_t t=now();
        if(t>=until) return -ETIMEDOUT;
        struct amsg m;
        r=adb_get(fd,&m,(long)((until-t)/1000000ULL)+1);
        if(r) return r;
        if(m.arg1!=me) continue;
        if(m.cmd==A_OKAY) { them=m.arg0;continue; }
        if(m.cmd==A_WRTE) {
            them=m.arg0;
            size_t k=m.len<sizeof(out)-1-out_len?m.len:sizeof(out)-1-out_len;
            memcpy(out+out_len,apayload,k);out_len+=k;out[out_len]=0;
            r=adb_put(fd,A_OKAY,me,them,0,0);if(r) return r;
            continue;
        }
        if(m.cmd==A_CLSE) { adb_put(fd,A_CLSE,me,them,0,0);return 0; }
    }
}

/* -- the boot -------------------------------------------------------------------------------- */

static long loader_path(char *o,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",o,cap-32);
    if(n<0) return n;
    while(n && o[n-1]!='/') n--;
    memcpy(o+n,"libapposloader.so",18);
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
static long instance=-1;
static long boot_instance(const char *host) {
    static char loader[1024], env_host[128], env_ctl[96];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    cat(cat(env_host,"APPOS_GFX_HOST="),host);
    cat(cat(env_ctl,"APPOS_CTL_HOST="),app_name);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,env_ctl,0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    instance=pid;console_fd=p[0];
    return 0;
}
static void stop(long ctl,long adb) {
    if(adb>=0) s1(close,adb);
    if(ctl>=0) s1(close,ctl);   /* the App's end: the service reaps the instance (M6-07) */
    if(instance>0) {
        int status=0;long w=0;
        for(int i=0;i<50 && (w=waitfor(instance,&status,1))==0;i++) wait_in(-1,100);   /* WNOHANG */
        if(w!=instance) { s2(kill,instance,SIGKILL);do w=waitfor(instance,&status,0); while(w==-EINTR_); }
    }
    if(console_fd>=0) s1(close,console_fd);
}

/* -- the checks ------------------------------------------------------------------------------ */

static long ctl_fd=-1, adb_fd=-1;
/* A stream to adbd, past CNXN, within ns. */
static long adb_connect(uint64_t ns) {
    uint64_t until=now()+ns;
    long last=-ETIMEDOUT;
    while(now()<until) {
        long fd=open_adb(ctl_fd);
        if(fd>=0) {
            long r=adb_hello(fd);
            if(!r) return fd;
            s1(close,fd);last=r;
            if(r==-EACCES) return r;
        } else last=fd;
        wait_in(-1,1000);
    }
    return last;
}
static long sh(const char *cmd) {
    static char service[480];
    cat(cat(service,"shell:"),cmd);
    long r=adb_service(adb_fd,service,CMD_MS);
    note("m7_09_battery_cmd",cmd,out,out_len);
    return r;
}

static const char *env(const struct boot_info *b,const char *key) {
    size_t k=slen(key);
    for(char **e=b->envp;e && *e;e++) if(same(*e,key,k) && (*e)[k]=='=') return *e+k+1;
    return 0;
}

/* -- the phone's reading, through the App's hook -------------------------------------------- */

static char frame[512];
/* One `battery` message from the hook: its JSON in frame; the level, or -errno. */
static long hook_reading(const char *name) {
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(name);if(k+1>sizeof(a.path)) { s1(close,s);return -ENAMETOOLONG; }
    memcpy(a.path+1,name,k);
    long r=s3(connect,s,&a,(long)(2+1+k));
    if(r) { s1(close,s);return r; }
    static char buf[sizeof(frame)+8];size_t have=0;
    for(;;) {
        if(wait_in(s,5000)!=1) { s1(close,s);return -ETIMEDOUT; }
        long n=s3(read,s,buf+have,sizeof(buf)-1-have);
        if(n==-EINTR_) continue;
        if(n<0) { s1(close,s);return n; }
        if(!n) break;
        have+=(size_t)n;
        if(have>=sizeof(buf)-1) { s1(close,s);return -EMSGSIZE; }
    }
    s1(close,s);
    uint32_t len;
    if(have<6) return -EPROTO;
    memcpy(&len,buf,4);
    if(len+4!=have || buf[have-1]!='\n' || len>=sizeof(frame)) return -EPROTO;
    memcpy(frame,buf+4,len-1);frame[len-1]=0;
    if(!has(frame,"{\"id\":0,\"event\":\"battery\",\"level\":")) return -EPROTO;
    const char *p=find_in(frame,slen(frame),"\"level\":")+8;
    long v=0;int digits=0;
    for(;*p>='0' && *p<='9';p++,digits++) v=v*10+(*p-'0');
    return digits && v<=100?v:-EPROTO;
}
/* The charger of the message: the dumpsys line that says true for it, or 0 for none. */
static const char *powered_line(void) {
    if(has(frame,"\"plugged\":\"ac\"") || has(frame,"\"plugged\":\"dock\"")) return "AC powered: true";
    if(has(frame,"\"plugged\":\"usb\"")) return "USB powered: true";
    if(has(frame,"\"plugged\":\"wireless\"")) return "Wireless powered: true";
    return 0;
}
static const char *plugged_name(void) {
    static const char *const kinds[]={"ac","usb","wireless","dock","none"};
    for(unsigned i=0;i<5;i++) {
        char pat[32];cat(cat(cat(pat,"\"plugged\":\""),kinds[i]),"\"");
        if(has(frame,pat)) return kinds[i];
    }
    return "?";
}
static void reading_row(const char *what,long level) {
    char *o=cat(cat(cat(line,"{\"check\":\"m7_09_battery_host\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"what\":\""),what),"\",\"level\":");
    o=num(o,level);o=cat(cat(cat(o,",\"plugged\":\""),plugged_name()),"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}
/* `  level: N` of the last dumpsys battery, or -1. */
static long dumpsys_level(void) {
    const char *p=find_in(out,out_len,"\n  level: ");
    if(!p) return -1;
    p+=10;long v=0;int digits=0;
    for(;*p>='0' && *p<='9';p++,digits++) v=v*10+(*p-'0');
    return digits?v:-1;
}

/* -- the checks ------------------------------------------------------------------------------ */

#define HEALTH_MS 120000
#define MATCH_MS 60000

static int battery_checks(const char *host,const char *hook) {
    long l=app_listen();CHECK(90,l>=0);
    CHECK(91,!boot_instance(host));
    ctl_fd=app_attach(l,20000);
    s1(close,l);
    CHECK(1,ctl_fd>=0);
    /* After the hello, before the guest's health HAL: the phone's reading. */
    long level=hook_reading(hook);
    CHECK(2,level>=0);
    CHECK(3,!app_send(ctl_fd,frame));
    reading_row("sent at hello",level);
    adb_fd=adb_connect(BOOT_NS);
    CHECK(4,adb_fd>=0);
    CHECK(5,!sh("id -u") && has(out,"2000"));
    /* BatteryService up and the health HAL's battery found. */
    uint64_t until=now()+(uint64_t)HEALTH_MS*1000000ULL;
    while(sh("dumpsys battery") || !has(out,"present: true")) {
        CHECK(6,now()<until);
        wait_in(-1,2000);
    }
    /* The guest's level is the phone's: the phone may move meanwhile, so each try asks the hook
     * again and hands a change on, as the resident App's receiver does. */
    until=now()+(uint64_t)MATCH_MS*1000000ULL;
    for(;;) {
        long now_level=hook_reading(hook);
        CHECK(7,now_level>=0);
        if(now_level!=level) { CHECK(8,!app_send(ctl_fd,frame));level=now_level;reading_row("changed",level); }
        CHECK(9,!sh("dumpsys battery") && has(out,"present: true"));
        long guest=dumpsys_level();
        const char *pw=powered_line();
        int plug_ok=pw?has(out,pw):(has(out,"AC powered: false") && has(out,"USB powered: false") &&
                                   has(out,"Wireless powered: false"));
        if(guest==level && plug_ok) break;
        CHECK(10,now()<until);
        wait_in(-1,3000);
    }
    char want[16];cat(num(want,level),"\n");
    CHECK(11,!sh("cat /sys/class/power_supply/battery/capacity") && out_len==slen(want) && has(out,want));
    CHECK(12,!sh("cat /sys/class/power_supply/battery/present") && has(out,"1"));
    reading_row("matched",level);
    return 0;
}

CASE_TIMEOUT(m7_09_battery,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    if(!host) return 80;
    const char *hook=env(boot,"APPOS_TEST_BATTERY");
    if(!hook) return 83;
    if(fresh_data()) return 81;
    int r=battery_checks(host,hook);
    if(r) {
        size_t from=con_got>3000?con_got-3000:0;
        note("m7_09_battery_console","tail",console+from,con_got-from);
        if(adb_fd>=0) {
            sh("dumpsys battery");
            sh("su 0 logcat -d -v brief -s health android.hardware.health-service.example BatteryService healthd '*:S'");
            sh("ls -l /sys/class/power_supply/ /sys/class/power_supply/battery/");
        }
    }
    stop(ctl_fd,adb_fd);
    long clean=fresh_data();
    return r?r:clean?82:0;
}
