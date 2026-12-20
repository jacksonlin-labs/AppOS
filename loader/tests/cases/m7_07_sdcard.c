/* M7-07 (docs/12 §8.2–§8.3, docs/11 F-FILE-01): /sdcard on the real boot, as an app and a
 * person at `adb shell` find it. The case is the App: it boots the instance as m7_03_netd
 * does (a fresh /data, the App's display, the control channel), speaks ADB to the guest's
 * adbd over `open-local tcp 5555` as the shell user (no root: MediaProvider refuses root),
 * and installs the guest agent itself from the App's own APK (assets/appos-agent.apk,
 * stored, read out of base.apk) with `exec:cmd package install -S`, then starts it, as the
 * App's Agent does after sys.boot_completed. What success looks like:
 *   volume      `sm list-volumes` has `emulated;0 mounted`; /storage/emulated/0 shows the
 *               owner view (group media_rw, 2770);
 *   MediaStore  the external_primary volume answers a query; `content insert` of a download,
 *               the row read back with _data under /storage/emulated/0/Download and
 *               volume_name external_primary, `content delete`, gone;
 *   agent       its hello reaches the App's open-pipe; it logs `storage mounted` and an
 *               extdir of /storage/emulated/0/Android/data/com.jacksonlin.labs.appos.agent/files
 *               (getExternalFilesDir) and the boot's scan-all;
 *               (read as root: the guest's logd does not take the shell user's log group,
 *               M6-10's finding);
 *   by path     a file the shell writes by path into a directory it makes below
 *               /storage/emulated/0/Download is in
 *               MediaStore within SCAN_MS (the service's debounce, the agent's scan); once
 *               removed by path, its row is gone within SCAN_MS.
 *   m7_07_sdcard   the real init with APPOS_GFX_HOST and APPOS_CTL_HOST (device only) */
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
    char *o=cat(app_name,"appos.m707s.");num(o,s0(getpid));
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
    note("m7_07_sdcard_cmd",cmd,out,out_len);
    return r;
}

/* -- the agent, out of the App's own APK ---------------------------------------------------- */

static unsigned char zip_buf[1U<<20];
static char agent_apk[1U<<20];
static size_t agent_len;
static uint32_t z32(const unsigned char *b) { return (uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24; }
static uint32_t z16(const unsigned char *b) { return (uint32_t)b[0]|(uint32_t)b[1]<<8; }
static long pread_all(long fd,void *p,size_t n,long off) {
    size_t have=0;
    while(have<n) {
        long k=s4(pread64,fd,(char *)p+have,n-have,off+(long)have);
        if(k==-EINTR_) continue;
        if(k<=0) return k?k:-EIO;
        have+=(size_t)k;
    }
    return 0;
}
/* base.apk beside this runner's lib/arm64, and its stored assets/appos-agent.apk. */
static long agent_from_apk(void) {
    static const char want[]="assets/appos-agent.apk";
    char path[1024];
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",path,sizeof(path)-16);
    if(n<0) return n;
    for(int up=0;up<3;up++) { while(n && path[n-1]!='/') n--; if(up<2 && n) n--; }
    if(!n) return -ENOENT;
    memcpy(path+n,"base.apk",9);
    long fd=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    long size=s3(lseek,fd,0,2);
    long r=-ENOENT;
    size_t tail=size>65557?65557:(size_t)size;
    if(size<22 || pread_all(fd,zip_buf,tail,size-(long)tail)) goto out;
    long eocd=-1;
    for(long i=(long)tail-22;i>=0;i--) if(z32(zip_buf+i)==0x06054b50u) { eocd=i;break; }
    if(eocd<0) goto out;
    uint32_t cd_size=z32(zip_buf+eocd+12), cd_off=z32(zip_buf+eocd+16);
    if(cd_size>sizeof(zip_buf) || pread_all(fd,zip_buf,cd_size,cd_off)) goto out;
    for(uint32_t at=0;at+46<=cd_size && z32(zip_buf+at)==0x02014b50u;) {
        uint32_t method=z16(zip_buf+at+10), csize=z32(zip_buf+at+20), usize=z32(zip_buf+at+24);
        uint32_t nlen=z16(zip_buf+at+28), elen=z16(zip_buf+at+30), clen=z16(zip_buf+at+32), loc=z32(zip_buf+at+42);
        if(nlen==sizeof(want)-1 && at+46+nlen<=cd_size && same(zip_buf+at+46,want,nlen)) {
            unsigned char lh[30];
            if(method!=0 || csize!=usize || usize>sizeof(agent_apk) || pread_all(fd,lh,30,loc) || z32(lh)!=0x04034b50u) { r=-EINVAL;goto out; }
            if(pread_all(fd,agent_apk,usize,(long)loc+30+z16(lh+26)+z16(lh+28))) { r=-EIO;goto out; }
            agent_len=usize;r=0;goto out;
        }
        at+=46+nlen+elen+clen;
    }
out:
    s1(close,fd);
    return r;
}
/* exec:cmd package install -S n, the APK on the stream, a WRTE once adbd says OKAY to the
 * last: 0 when the answer says Success. */
static long adb_install(long fd,const char *apk,size_t n,long ms) {
    char svc[96],*o=cat(svc,"exec:cmd package install -r -S ");num(o,(long)n);
    uint32_t me=++local_id,them=0;
    out_len=0;out[0]=0;
    long r=adb_put(fd,A_OPEN,me,0,svc,(uint32_t)slen(svc)+1);if(r) return r;
    size_t sent=0;int ready=0;
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    for(;;) {
        if(ready && sent<n) {
            uint32_t k=n-sent<PUT_MAX?(uint32_t)(n-sent):PUT_MAX;
            r=adb_put(fd,A_WRTE,me,them,apk+sent,k);if(r) return r;
            sent+=k;ready=0;
        }
        uint64_t t=now();
        if(t>=until) return -ETIMEDOUT;
        struct amsg m;
        r=adb_get(fd,&m,(long)((until-t)/1000000ULL)+1);if(r) return r;
        if(m.arg1!=me) continue;
        if(m.cmd==A_OKAY) { them=m.arg0;ready=1;continue; }
        if(m.cmd==A_WRTE) {
            them=m.arg0;
            size_t k=m.len<sizeof(out)-1-out_len?m.len:sizeof(out)-1-out_len;
            memcpy(out+out_len,apayload,k);out_len+=k;out[out_len]=0;
            r=adb_put(fd,A_OKAY,me,them,0,0);if(r) return r;
            continue;
        }
        if(m.cmd==A_CLSE) { adb_put(fd,A_CLSE,me,them,0,0);break; }
    }
    note("m7_07_sdcard_cmd","install agent",out,out_len);
    return sent==n && has(out,"Success")?0:-EIO;
}
/* The App's open-pipe appos.agent, and the agent's hello on it within ms. */
static long agent_link(long ms) {
    char req[96],got[256],*o=cat(req,"{\"id\":");o=num(o,ctl_id++);cat(o,",\"op\":\"open-pipe\",\"name\":\"appos.agent\"}");
    long fd=-1;
    if(app_send(ctl_fd,req)) return -EIO;
    long r=app_recv(ctl_fd,got,sizeof(got),&fd,ms);
    if(r) return r;
    if(fd<0 || !has(got,"\"ok\":true")) { if(fd>=0) s1(close,fd);return -EPROTO; }
    char hdr[4];
    if(xread(fd,hdr,4,ms)) { s1(close,fd);return -ETIMEDOUT; }
    uint32_t n;memcpy(&n,hdr,4);
    if(n<2 || n>1024 || xread(fd,got,n,ms)) { s1(close,fd);return -EPROTO; }
    got[n]=0;
    note("m7_07_sdcard_cmd","agent",got,n);
    if(!has(got,"\"type\":\"hello\"")) { s1(close,fd);return -EPROTO; }
    return fd;
}

/* -- the checks ------------------------------------------------------------------------------ */

#define DL "/storage/emulated/0/Download"
#define FILES "content://media/external_primary/file"
#define DOWNLOADS "content://media/external_primary/downloads"
/* sh(cmd) until its output has (want) or lacks (!want) text, within ms. */
static int sh_until(const char *cmd,const char *text,int want,long ms) {
    uint64_t until=now()+(uint64_t)ms*1000000ULL;
    for(;;) {
        if(!sh(cmd) && has(out,text)==want) return 1;
        if(now()>=until) return 0;
        wait_in(-1,2000);
    }
}

static int sdcard_checks(const char *host) {
    long l=app_listen();CHECK(90,l>=0);
    CHECK(91,!boot_instance(host));
    ctl_fd=app_attach(l,20000);
    s1(close,l);
    CHECK(1,ctl_fd>=0);
    uint64_t start=now();
    adb_fd=adb_connect(BOOT_NS);
    CHECK(2,adb_fd>=0);
    CHECK(3,!sh("id -u") && has(out,"2000"));
    /* The volume: vold's FUSE mount, MediaProvider's handshake, MOUNTED. */
    CHECK(4,sh_until("sm list-volumes","emulated;0 mounted",1,
                     (long)((start+VOLUME_NS>now()?start+VOLUME_NS-now():1)/1000000ULL)));
    CHECK(5,!sh("stat -c '%g %a' /storage/emulated/0") && has(out,"1023 2770"));
    CHECK(6,!sh("ls -ld /sdcard/"));
    /* MediaStore: the volume, then a row in and out. */
    CHECK(10,sh_until("content query --uri " FILES " --projection _id --where '_id<0'","No result found",1,SCAN_MS));
    CHECK(11,!sh("content insert --uri " DOWNLOADS " --bind _display_name:s:m707-ins.txt --bind mime_type:s:text/plain"));
    CHECK(12,!sh("content query --uri " DOWNLOADS " --projection _data:volume_name --where \"_display_name='m707-ins.txt'\""));
    CHECK(13,has(out,"_data=" DL "/m707-ins.txt") && has(out,"volume_name=external_primary"));
    CHECK(14,!sh("content delete --uri " DOWNLOADS " --where \"_display_name='m707-ins.txt'\""));
    CHECK(15,!sh("content query --uri " DOWNLOADS " --projection _data --where \"_display_name='m707-ins.txt'\"") &&
             has(out,"No result found"));
    /* The agent, as the App puts it there. */
    CHECK(20,!agent_from_apk() && agent_len>0);
    CHECK(21,!adb_install(adb_fd,agent_apk,agent_len,60000));
    CHECK(22,!sh("am start-foreground-service -n com.jacksonlin.labs.appos.agent/.AgentService"));
    long pipe=agent_link(30000);
    CHECK(23,pipe>=0);
    CHECK(24,sh_until("su 0 logcat -d -v brief -s AppOSAgent","scan-all",1,10000));
    CHECK(25,has(out,"storage mounted extdir=/storage/emulated/0/Android/data/com.jacksonlin.labs.appos.agent/files"));
    /* By path: written, in the index after the debounce; removed, out of it. */
    /* In a directory the shell makes through FUSE: MediaProvider, whose view is the lower,
     * must be able to go in (the daemon's ownership on the lower). */
    CHECK(30,!sh("mkdir -p " DL "/m707 && echo m707 > " DL "/m707/m707-path.txt && ls -ln " DL "/m707/m707-path.txt"));
    if(!sh_until("content query --uri " FILES " --projection _data:volume_name --where \"_display_name='m707-path.txt'\"",
                  "_data=" DL "/m707/m707-path.txt",1,SCAN_MS)) {
        /* Which half failed: the notification, or MediaProvider's scan of it. */
        sh("su 0 logcat -d -v brief -s AppOSAgent");
        sh("content call --uri content://media --method scan_file --arg " DL "/m707/m707-path.txt");
        sh("su 0 ls -lnd /data/media/0/Download /data/media/0/Download/m707 /data/media/0/Download/m707/m707-path.txt");
        sh("su 0 sh -c \"logcat -d -v brief | grep -iE 'm707|MediaScanner|MediaProvider|FuseDaemon|ScanFile' | tail -60\"");
        sh("content query --uri " FILES " --projection _data:volume_name --where \"_display_name='m707-path.txt'\"");
        return 31;
    }
    CHECK(32,has(out,"volume_name=external_primary"));
    CHECK(33,!sh("rm " DL "/m707/m707-path.txt && rmdir " DL "/m707"));
    CHECK(34,sh_until("content query --uri " FILES " --projection _data --where \"_display_name='m707-path.txt'\"",
                      "No result found",1,SCAN_MS));
    sh("su 0 logcat -d -v brief -s AppOSAgent StorageManagerService MediaProvider FuseDaemon vold '*:S'");
    s1(close,pipe);
    return 0;
}

CASE_TIMEOUT(m7_07_sdcard,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    if(!host) return 80;
    if(fresh_data()) return 81;
    int r=sdcard_checks(host);
    if(r) {
        size_t from=con_got>3000?con_got-3000:0;
        note("m7_07_sdcard_console","tail",console+from,con_got-from);
        /* The service's media lines (counts only). */
        static char media[8192];size_t mn=0;
        for(size_t i=0;i<con_got && mn<sizeof(media)-200;) {
            size_t e=i;while(e<con_got && console[e]!='\n') e++;
            if(find_in(console+i,e-i,"media:") || find_in(console+i,e-i,"fuse ")) {
                size_t k=e-i<190?e-i:190;memcpy(media+mn,console+i,k);mn+=k;media[mn++]='\n';
            }
            i=e+1;
        }
        note("m7_07_sdcard_console","media",media,mn);
        if(adb_fd>=0) sh("su 0 logcat -d -v brief -s AppOSAgent StorageManagerService MediaProvider FuseDaemon vold '*:S'");
    }
    stop(ctl_fd,adb_fd);
    long clean=fresh_data();
    return r?r:clean?82:0;
}
