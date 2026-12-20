/* M8-15: boot the real init, allow 60 s to settle after boot_completed, then
 * compare all guest /proc/<pid>/stat CPU ticks across a 10 s idle window.
 * Report the top ten; any process using more than 50% of one core fails.
 * The App's display/control channel and shell-user ADB match m8_04_memory.
 * Device only; x86 returns before looking for a guest image or display. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CASE_S 300
/* adbd's CNXN by then, or the case gives up. */
#define BOOT_NS 210000000000ULL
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
    char *o=cat(app_name,"appos.m815.");num(o,s0(getpid));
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
/* The next frame that is not an event (a reply, or a request of the service's, which this
 * case does not answer), within ms. */
static long ctl_reply(long ctl,char *got,unsigned cap,long *fd,long ms) {
    for(;;) {
        long r=app_recv(ctl,got,cap,fd,ms);
        if(r) return r;
        if(*fd<0 && has(got,"{\"id\":0,\"event\":")) { continue; }
        if(has(got,"\"op\":")) { if(*fd>=0) s1(close,*fd);continue; }
        return 0;
    }
}
/* Events that came meanwhile, for up to ms. */
static void ctl_drain(long ctl,long ms) {
    char got[512];long fd=-1;
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    while(now()<until) {
        long left=(long)((until-now())/1000000ULL);
        if(wait_in(ctl,left<1?1:left)!=1) return;
        if(app_recv(ctl,got,sizeof(got),&fd,1000)) return;
        if(fd>=0) { s1(close,fd);fd=-1; }
    }
}
/* open-local tcp 5555: the stream, or -errno (ECONNREFUSED while nobody listens). */
static long ctl_id=1;
static long open_adb(long ctl) {
    char req[128],got[256];long fd=-1;
    char *o=cat(req,"{\"id\":");o=num(o,ctl_id++);cat(o,",\"op\":\"open-local\",\"proto\":\"tcp\",\"port\":" ADB_PORT "}");
    if(app_send(ctl,req)) return -EIO;
    long r=ctl_reply(ctl,got,sizeof(got),&fd,5000);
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
static char out[1024U*1024];
static size_t out_len;
/* A service's stream: OPEN, its WRTEs into out, until adbd closes it (or the stream ends,
 * which `root:` does). 0, or -errno. */
static long adb_service(long fd,const char *service,long ms) {
    static char open_[512];
    size_t n=slen(service);if(n+1>sizeof(open_)) return -E2BIG;
    memcpy(open_,service,n+1);
    uint32_t me=++local_id, them=0;
    int overflow=0;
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
            if(k<m.len) overflow=1;
            memcpy(out+out_len,apayload,k);out_len+=k;out[out_len]=0;
            r=adb_put(fd,A_OKAY,me,them,0,0);if(r) return r;
            continue;
        }
        if(m.cmd==A_CLSE) { adb_put(fd,A_CLSE,me,them,0,0);return overflow?-E2BIG:0; }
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
    static char service[600];
    cat(cat(service,"shell:"),cmd);
    long r=adb_service(adb_fd,service,CMD_MS);
    note("m8_15_idle_cmd",cmd,out,out_len);
    return r;
}

/* -- idle CPU samples ----------------------------------------------------------------------- */

#define PROC_CAP 4096
struct cpu_row { uint64_t pid, ticks, start; char comm[64]; };
static struct cpu_row before[PROC_CAP], after[PROC_CAP];
static size_t before_n, after_n;

static int uint_field(const char **p,uint64_t *v) {
    const char *s=*p;
    while(*s==' ') s++;
    if(*s<'0' || *s>'9') return 0;
    uint64_t n=0;
    do {
        unsigned d=(unsigned)(*s++-'0');
        if(n>(UINT64_MAX-d)/10) return 0;
        n=n*10+d;
    } while(*s>='0' && *s<='9');
    if(*s && *s!=' ' && *s!='\r' && *s!='\n') return 0;
    *p=s;*v=n;return 1;
}
/* comm (field 2) can contain spaces and ')': fields follow the LAST ')'.
 * Keep starttime too, so a reused pid cannot inherit another process's baseline. */
static int stat_row(char *s,struct cpu_row *row) {
    const char *p=s;
    if(!uint_field(&p,&row->pid) || *p++!=' ' || *p++!='(') return 0;
    const char *end=0;
    for(const char *q=p;*q;q++) if(*q==')') end=q;
    if(!end || end[1]!=' ') return 0;
    size_t n=(size_t)(end-p);if(n>=sizeof(row->comm)) n=sizeof(row->comm)-1;
    memcpy(row->comm,p,n);row->comm[n]=0;
    p=end+2;
    uint64_t user=0,system=0;
    for(int field=3;field<=22;field++) {
        while(*p==' ') p++;
        if(!*p || *p=='\r') return 0;
        if(field==14 || field==15 || field==22) {
            uint64_t v;
            if(!uint_field(&p,&v)) return 0;
            if(field==14) user=v;
            else if(field==15) system=v;
            else row->start=v;
        } else {
            while(*p && *p!=' ' && *p!='\r') p++;
        }
    }
    if(user>UINT64_MAX-system) return 0;
    row->ticks=user+system;
    return 1;
}

/* Shell builtins avoid one cat process per pid. A completion marker and bounds
 * checks ensure truncated/empty samples cannot pass as an idle guest. */
static long snapshot(struct cpu_row *rows,size_t *count,uint64_t *stamp) {
    static const char marker[]="M8_15_STATS_DONE";
    static const char cmd[]=
        "shell:for f in /proc/[0-9]*/stat; do "
        "{ IFS= read -r s < \"$f\" && printf '%s\\n' \"$s\"; } 2>/dev/null; "
        "done; echo M8_15_STATS_DONE";
    uint64_t start=now();
    long r=adb_service(adb_fd,cmd,CMD_MS);
    *stamp=start+(now()-start)/2;
    if(r) return r;
    *count=0;
    int done=0;
    for(char *p=out;*p;) {
        char *end=p;
        while(*end && *end!='\n') end++;
        if(!*end) return -EPROTO;
        *end=0;
        size_t len=(size_t)(end-p);
        if(len && p[len-1]=='\r') len--;
        if(len==sizeof(marker)-1 && same(p,marker,len)) { done=1;break; }
        if(*count==PROC_CAP) return -E2BIG;
        if(!stat_row(p,&rows[*count])) return -EPROTO;
        (*count)++;
        p=end+1;
    }
    return done && *count?0:-EPROTO;
}

static int idle_checks(const char *host) {
    long l=app_listen();CHECK(90,l>=0);
    long r=boot_instance(host);
    if(r) { s1(close,l);return 91; }
    ctl_fd=app_attach(l,20000);
    s1(close,l);
    CHECK(1,ctl_fd>=0);
    adb_fd=adb_connect(BOOT_NS);
    CHECK(3,adb_fd>=0);
    CHECK(4,!sh("id -u") && has(out,"2000"));
    uint64_t until=now()+150000000000ULL;
    for(;;) {
        if(!sh("getprop sys.boot_completed") && out[0]=='1'
           && (out[1]=='\r' || out[1]=='\n' || !out[1])) break;
        CHECK(5,now()<until);
        ctl_drain(ctl_fd,2000);
    }
    /* Drain console/control while idle, as throughout the copied boot helpers. */
    until=now()+60000000000ULL;
    while(now()<until) ctl_drain(ctl_fd,1000);

    uint64_t hz=100, value=0;
    if(!sh("getconf CLK_TCK 2>/dev/null")) {
        const char *p=out;
        if(uint_field(&p,&value) && value>0 && value<=1000000) hz=value;
    }
    char clock[32];num(cat(clock,"CLK_TCK="),(long)hz);
    note("m8_15_idle_clock","guest getconf; fallback 100",clock,slen(clock));

    uint64_t t0,t1;
    CHECK(10,!snapshot(before,&before_n,&t0));
    until=now()+10000000000ULL;
    while(now()<until) ctl_drain(ctl_fd,1000);
    CHECK(11,!snapshot(after,&after_n,&t1) && t1>t0);
    uint64_t elapsed=t1-t0;
    struct { size_t row; uint64_t delta; } top[10];
    size_t top_n=0,matched=0;
    int busy=0;
    for(size_t i=0;i<after_n;i++) {
        for(size_t j=0;j<before_n;j++) {
            if(after[i].pid!=before[j].pid || after[i].start!=before[j].start) continue;
            CHECK(12,after[i].ticks>=before[j].ticks);
            uint64_t delta=after[i].ticks-before[j].ticks;
            /* Bound arithmetic before converting ticks to percent of ONE core. */
            CHECK(13,delta<=UINT64_MAX/1000000000000ULL
                     && elapsed<=UINT64_MAX/hz/50);
            if(delta*100000000000ULL>hz*elapsed*50) busy=1;
            matched++;
            size_t k=0;
            while(k<top_n && top[k].delta>=delta) k++;
            if(k<10) {
                if(top_n<10) top_n++;
                for(size_t m=top_n-1;m>k;m--) top[m]=top[m-1];
                top[k].row=i;top[k].delta=delta;
            }
            break;
        }
    }
    CHECK(14,matched>0);
    char report[2048],*o=report;
    for(size_t k=0;k<top_n;k++) {
        struct cpu_row *row=&after[top[k].row];
        uint64_t tenths=top[k].delta*1000000000000ULL/(hz*elapsed);
        o=num(o,(long)row->pid);o=cat(cat(cat(o," "),row->comm)," ");
        o=num(o,(long)(tenths/10));*o++='.';*o++=(char)('0'+tenths%10);
        o=cat(o,"%\n");
    }
    note("m8_15_idle_top","pid comm percent of one core",report,(size_t)(o-report));
    CHECK(15,!busy);
    return 0;
}

CASE_TIMEOUT(m8_15_idle_cpu,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    if(!host) return 80;
    if(fresh_data()) return 81;
    int r=idle_checks(host);
    if(r) {
        size_t from=con_got>3000?con_got-3000:0;
        note("m8_15_idle_console","tail",console+from,con_got-from);
    }
    stop(ctl_fd,adb_fd);
    long clean=fresh_data();
    return r?r:clean?82:0;
}

