/* M8-01 (docs/12 §11.3, docs/11 F-DEV-02): a guest App's sound reaches the phone. The case is the
 * App, as m7_09_battery is (it boots the instance with a fresh /data, the App's display and the
 * control channel, and speaks ADB to the guest's adbd over `open-local tcp 5555` as the shell
 * user). The debug test run's App hands it Audio's hook (APPOS_TEST_AUDIO): 'p' plays an
 * appos.pcm stream the case opened with the resident App's own code (AudioTrack, focus) and
 * answers what it wrote when the stream ends; 'd' gives the APK's classes.dex, whose
 * com.jacksonlin.labs.appos.Audio$Tone the case copies into the guest and runs with app_process: an ordinary
 * AudioTrack in the guest, so the sound takes the real path (AudioFlinger, the audio HAL,
 * libtinyalsav2, /dev/snd). What success looks like:
 *   played    a 3 s tone: the App's AudioTrack wrote at least 90 % of 3 s of frames at the
 *             header's rate, and not silence (peak ≥ 64 of 32767: the tone is at half scale, the
 *             guest's default media volume takes it down to a few hundred);
 *   frozen    an App that holds the stream and never reads: a 2 s tone still plays out in the
 *             guest (its AudioTrack head reaches the end) and the HAL's standby closes the PCM
 *             (the service's close line, with frames dropped), so AudioFlinger is not stuck;
 *   absent    no App stream: the same, without any stream.
 * The service's first line for each ioctl command (the HAL's actual set, docs/12 §11.3's TODO)
 * is recorded as a note.
 *   m8_01_audio   the real init with APPOS_GFX_HOST and APPOS_CTL_HOST (device only) */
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
    char *o=cat(app_name,"appos.m801a.");num(o,s0(getpid));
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
    static char service[600];
    cat(cat(service,"shell:"),cmd);
    long r=adb_service(adb_fd,service,CMD_MS);
    note("m8_01_audio_cmd",cmd,out,out_len);
    return r;
}

static const char *env(const struct boot_info *b,const char *key) {
    size_t k=slen(key);
    for(char **e=b->envp;e && *e;e++) if(same(*e,key,k) && (*e)[k]=='=') return *e+k+1;
    return 0;
}

/* open-pipe appos.pcm: the App's stream, answered at once; -errno otherwise. */
static long open_pcm(long ctl) {
    char req[96],got[256];long fd=-1;
    char *o=cat(req,"{\"id\":");o=num(o,ctl_id++);cat(o,",\"op\":\"open-pipe\",\"name\":\"appos.pcm\"}");
    if(app_send(ctl,req)) return -EIO;
    long r=app_recv(ctl,got,sizeof(got),&fd,5000);
    if(r) return r;
    if(fd<0 || !has(got,"\"ok\":true")) { if(fd>=0) s1(close,fd);return -EPROTO; }
    return fd;
}

/* -- the App's audio hook ---------------------------------------------------------------------- */

static long hook_connect(const char *name) {
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(name);if(k+1>sizeof(a.path)) { s1(close,s);return -ENAMETOOLONG; }
    memcpy(a.path+1,name,k);
    long r=s3(connect,s,&a,(long)(2+1+k));
    if(r) { s1(close,s);return r; }
    return s;
}
/* 'p' with the stream: the hook plays it from now on; its connection, for the result. */
static long hook_play(const char *name,long stream) {
    long s=hook_connect(name);
    if(s<0) return s;
    char p='p';
    uint64_t control[3];
    struct iov_ io={&p,1};
    struct mh_ m={0,0,&io,1,control,sizeof(control),0};
    unsigned long len=20;int level=SOL_SOCKET_,type=SCM_RIGHTS_,fd=(int)stream;
    memset(control,0,sizeof(control));
    memcpy(control,&len,8);memcpy((char *)control+8,&level,4);memcpy((char *)control+12,&type,4);
    memcpy((char *)control+16,&fd,4);
    m.controllen=24;
    long r;
    do r=s3(sendmsg,s,&m,0); while(r==-EINTR_);
    if(r!=1) { s1(close,s);return r<0?r:-EIO; }
    return s;
}
/* The hook's one line when its stream ended, within ms. */
static char result[256];
static long hook_result(long s,long ms) {
    size_t have=0;
    while(have<sizeof(result)-1) {
        if(wait_in(s,ms)!=1) return -ETIMEDOUT;
        long n=s3(read,s,result+have,sizeof(result)-1-have);
        if(n==-EINTR_) continue;
        if(n<=0) break;
        have+=(size_t)n;
        if(result[have-1]=='\n') break;
    }
    result[have]=0;
    return have && result[have-1]=='\n'?0:-EPROTO;
}
static long field(const char *json,const char *key) {
    char pat[32];cat(cat(cat(pat,"\""),key),"\":");
    const char *p=find_in(json,slen(json),pat);
    if(!p) return -1;
    p+=slen(pat);long v=0;int digits=0;
    for(;*p>='0' && *p<='9';p++,digits++) v=v*10+(*p-'0');
    return digits?v:-1;
}
static char *dex;
static uint32_t dex_len;
static long hook_dex(const char *name) {
    long s=hook_connect(name);
    if(s<0) return s;
    char d='d';
    if(s3(write,s,&d,1)!=1) { s1(close,s);return -EIO; }
    long r=xread(s,&dex_len,4,10000);
    if(!r && (dex_len==0 || dex_len>(32U<<20))) r=-EMSGSIZE;
    if(!r) {
        dex=anon(((size_t)dex_len+PAGE-1)&~(size_t)(PAGE-1));
        if(bad((long)dex)) r=-ENOMEM;
    }
    if(!r) r=xread(s,dex,dex_len,10000);
    s1(close,s);
    return r;
}

/* -- copying a file into the guest: `exec:` with the bytes as WRTEs ---------------------------- */

static long adb_push(const char *path,const char *data,uint32_t len) {
    static char open_[256];
    char *o=cat(cat(cat(open_,"exec:cat > "),path),"");
    size_t n=(size_t)(o-open_);
    uint32_t me=++local_id, them=0;
    long r=adb_put(adb_fd,A_OPEN,me,0,open_,(uint32_t)n+1);if(r) return r;
    struct amsg m;
    for(;;) {   /* its OKAY: the remote id */
        r=adb_get(adb_fd,&m,10000);if(r) return r;
        if(m.arg1!=me) continue;
        if(m.cmd==A_OKAY) { them=m.arg0;break; }
        if(m.cmd==A_CLSE) return -EPIPE;
    }
    for(uint32_t at=0;at<len;) {
        uint32_t k=len-at<PUT_MAX?len-at:PUT_MAX;
        r=adb_put(adb_fd,A_WRTE,me,them,data+at,k);if(r) return r;
        for(;;) {
            r=adb_get(adb_fd,&m,10000);if(r) return r;
            if(m.arg1!=me) continue;
            if(m.cmd==A_OKAY) break;
            if(m.cmd==A_CLSE) return -EPIPE;
            if(m.cmd==A_WRTE) adb_put(adb_fd,A_OKAY,me,them,0,0);
        }
        at+=k;
    }
    adb_put(adb_fd,A_CLSE,me,them,0,0);
    uint64_t until=now()+5000000000ULL;
    while(now()<until) {
        if(adb_get(adb_fd,&m,5000)) break;
        if(m.arg1==me && m.cmd==A_CLSE) break;
    }
    return 0;
}

/* -- the service's own lines on the console ------------------------------------------------- */

/* How many console lines so far contain t. */
static unsigned console_count(const char *t) {
    unsigned n=0;size_t len=slen(t);
    for(size_t i=0;i+len<=con_got;i++) if(same(console+i,t,len)) n++;
    return n;
}
/* The service's snd lines, for the note: the ioctl set and the closes. */
static void snd_lines(void) {
    static char lines[16384];size_t o=0;
    const char *t="appos-kernel: snd:";size_t k=slen(t);
    for(size_t i=0;i+k<=con_got && o<sizeof(lines)-256;i++) {
        if(!same(console+i,t,k)) continue;
        size_t j=i;
        while(j<con_got && console[j]!='\n' && o<sizeof(lines)-2) lines[o++]=console[j++];
        lines[o++]='\n';
        i=j;
    }
    note("m8_01_audio_snd","the service's snd lines",lines,o);
}

#define TONE "CLASSPATH=/data/local/tmp/appos-tone.dex app_process / 'com.jacksonlin.labs.appos.Audio$Tone' "
#define CLOSED "appos-kernel: snd: pcmC0D0p closed:"
#define STANDBY_MS 30000

/* A tone of ms in the guest that played out: the line its main prints, head = all frames. */
static int tone(const char *ms,long frames) {
    char cmd[160];cat(cat(cmd,TONE),ms);
    if(sh(cmd)) return 0;
    char want[64];num(cat(num(want,frames)," frames, head "),frames);
    return find_in(out,out_len,want)!=0;
}
/* A PCM close line beyond the first `before`, within ms; its "N dropped" in *dropped. */
static int closed_after(unsigned before,long ms,long *dropped) {
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    while(console_count(CLOSED)<=before) {
        if(now()>=until) return 0;
        wait_in(-1,200);
    }
    /* The (before+1)th close line. */
    unsigned seen=0;size_t k=slen(CLOSED);
    for(size_t i=0;i+k<=con_got;i++) {
        if(!same(console+i,CLOSED,k)) continue;
        if(seen++<before) continue;
        const char *p=console+i+k;
        const char *d=find_in(p,con_got-(size_t)(p-console),"frames to the App, ");
        if(!d) return 0;
        d+=19;long v=0;
        for(;*d>='0' && *d<='9';d++) v=v*10+(*d-'0');
        *dropped=v;
        return 1;
    }
    return 0;
}

static int audio_checks(const char *host,const char *hook) {
    long l=app_listen();CHECK(90,l>=0);
    CHECK(91,!boot_instance(host));
    ctl_fd=app_attach(l,20000);
    s1(close,l);
    CHECK(1,ctl_fd>=0);
    adb_fd=adb_connect(BOOT_NS);
    CHECK(2,adb_fd>=0);
    CHECK(3,!sh("id -u") && has(out,"2000"));
    uint64_t until=now()+120000000000ULL;
    while(sh("getprop sys.boot_completed") || !has(out,"1")) {
        CHECK(4,now()<until);
        wait_in(-1,2000);
    }
    wait_in(-1,5000);
    /* The tone tool. */
    CHECK(5,!hook_dex(hook));
    CHECK(6,!adb_push("/data/local/tmp/appos-tone.dex",dex,dex_len));
    char want[32];num(want,(long)dex_len);
    CHECK(7,!sh("wc -c < /data/local/tmp/appos-tone.dex") && has(out,want));
    /* played: the App's own player on the stream. */
    long s=open_pcm(ctl_fd);
    CHECK(10,s>=0);
    long h=hook_play(hook,s);
    s1(close,s);
    CHECK(11,h>=0);
    CHECK(12,tone("3000",144000));
    CHECK(13,!hook_result(h,STANDBY_MS));
    s1(close,h);
    note("m8_01_audio_played","the App's AudioTrack",result,slen(result));
    long frames=field(result,"frames"),rate=field(result,"rate"),peak=field(result,"peak");
    CHECK(14,rate>=8000 && rate<=48000);
    CHECK(15,frames*10>=rate*3*9);
    CHECK(16,peak>=64);
    /* frozen: a stream nobody reads. */
    unsigned before=console_count(CLOSED);
    long frozen=open_pcm(ctl_fd);
    CHECK(20,frozen>=0);
    CHECK(21,tone("2000",96000));
    long dropped=-1;
    CHECK(22,closed_after(before,STANDBY_MS,&dropped));
    CHECK(23,dropped>0);
    s1(close,frozen);
    /* absent: no stream at all. */
    before=console_count(CLOSED);
    CHECK(30,tone("1000",48000));
    CHECK(31,closed_after(before,STANDBY_MS,&dropped));
    CHECK(32,dropped>0);
    CHECK(33,!sh("dumpsys media.audio_flinger") && has(out,"Output thread"));
    return 0;
}

CASE_TIMEOUT(m8_01_audio,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    if(!host) return 80;
    const char *hook=env(boot,"APPOS_TEST_AUDIO");
    if(!hook) return 83;
    if(fresh_data()) return 81;
    int r=audio_checks(host,hook);
    snd_lines();
    if(r) {
        size_t from=con_got>3000?con_got-3000:0;
        note("m8_01_audio_console","tail",console+from,con_got-from);
        if(adb_fd>=0) {
            sh("su 0 logcat -d -v brief -s android.hardware.audio.service AudioFlinger AudioPolicyService "
               "audio_hw_generic TinyalsaSink '*:S'");
            sh("ls -l /dev/snd");
        }
    }
    if(adb_fd>=0) sh("su 0 ls /data/tombstones");
    stop(ctl_fd,adb_fd);
    long clean=fresh_data();
    return r?r:clean?82:0;
}
