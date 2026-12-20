/* M3-03: zygote64 up, system_server forked and specialized, on the real init chain.
 *
 *   m3_03_boot   the real init with the shell App's display (device only)
 *
 * The instance boots `/init @boot /system/bin/init selinux_setup` with APPOS_GFX_HOST, as
 * m3_07_boot does: without the App's display surfaceflinger exits, and its rc restarts
 * zygote. zygote64 starts at zygote-start, runs ART, preloads, listens on
 * /dev/socket/zygote and forks system_server: fork, specialize (setgroups, rlimits,
 * setresgid, seccomp, setresuid, capset, setcon), then the framework's Java.
 *
 * What success looks like from outside, and where it is read:
 *   the console      init started zygote once and never saw it end; the earlier boot
 *                    cases' marks are still there; no FATAL, InitFatalReboot or reboot.
 *   the guest's logd zygote's "end preload", and no ZygoteFailure or runtime abort from
 *                    it (APPOS_HOST_ROOT=1 lets this process read logd as root).
 *   the service      APPOS_TRACE=1 makes it print a thread's credentials each time they
 *                    change ("appos-kernel: cred"), the fields /proc/<pid>/status and
 *                    attr/current are made of. system_server's last line says Uid 1000
 *                    four times, Seccomp 2 and u:r:system_server:s0.
 *   the host         system_server's host process is still alive at the end, and
 *                    /dev/socket/zygote takes a connection.
 * Both switches are debugging only: an App's own boot sets neither. The instance never
 * stops by itself: the case ends it. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (1U<<21)
#define BOOT_NS 18000000000ULL    /* the runner kills a case at 30 s */
#define GRACE_NS 3000000000ULL    /* system_server and zygote have to outlive this */
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define O_DIRECTORY_ 0200000

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static char boot_out[BOOT_CAP];
static size_t got;
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static const char *find(const char *t) { return find_in(boot_out,got,t); }
static unsigned count(const char *t) {
    unsigned n=0;size_t len=slen(t);
    for(size_t i=0;i+len<=got;i++) if(same(boot_out+i,t,len)) n++;
    return n;
}
static int before(const char *t,const char *end) { return find_in(boot_out,(size_t)(end-boot_out),t)!=0; }
static size_t line_end(size_t i) { while(i<got && boot_out[i]!='\n') i++; return i; }

/* init's line for a service's own end: "Service 'NAME' (pid N) exited with status S". */
static const char *ended(const char *name,const char *how) {
    static char pat[96];
    char *p=pat;
    for(const char *t="init: Service '";*t;) *p++=*t++;
    for(const char *t=name;*t;) *p++=*t++;
    for(const char *t="' (pid ";*t;) *p++=*t++;
    *p=0;
    size_t len=slen(pat);
    for(size_t i=0;i+len<=got;i++) {
        if(!same(boot_out+i,pat,len)) continue;
        if(!how) return boot_out+i;
        size_t e=line_end(i);
        if(find_in(boot_out+i,e-i,how)) return boot_out+i;
    }
    return 0;
}
static const char *exited(const char *name) { return ended(name,"exited with status"); }
static unsigned starts(const char *name) {
    static char pat[96];
    char *p=pat;
    for(const char *t="init: starting service '";*t;) *p++=*t++;
    for(const char *t=name;*t;) *p++=*t++;
    *p++='\'';*p=0;
    return count(pat);
}

/* What the App put in our environment: the backend's socket name. */
static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}

/* -- system_server's credentials, as the service prints them --------------------------- */

#define SS_CTX "current u:r:system_server:s0"
/* "appos-kernel: cred TID/HOST COMM: Uid ... current CTX": the last such line of the
 * thread that took system_server's context, and that thread's host pid. */
struct ss { const char *line; size_t len; long tid, host; };
static long parse_num(const char *s,const char **end) {
    long n=0;int any=0;
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    if(end) *end=s;
    return any?n:-1;
}
static int find_ss(struct ss *out) {
    static const char key[]="appos-kernel: cred ";
    out->line=0;out->tid=-1;
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *k=find_in(boot_out+i,e-i,key);
        if(k) {
            const char *s=k+sizeof(key)-1, *q;
            long tid=parse_num(s,&q), host=-1;
            if(*q=='/') host=parse_num(q+1,0);
            if(out->tid<0 && find_in(k,(size_t)(boot_out+e-k),SS_CTX)) { out->tid=tid;out->host=host; }
            if(out->tid>=0 && tid==out->tid) { out->line=k;out->len=(size_t)(boot_out+e-k); }
        }
        i=e+1;
    }
    return out->line!=0;
}
static int ss_has(const struct ss *s,const char *t) { return s->line && find_in(s->line,s->len,t)!=0; }

/* -- the boot -------------------------------------------------------------------------- */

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

struct run { int status, killed, eof, alive, listening; long boot_ms, ss_ms; uint64_t start; };
static long instance_pid, console_fd=-1;

/* Read the console until `until`; 1 at its end (every guest and the service gone). */
static int drain(uint64_t until) {
    while(now()<until && got<BOOT_CAP-1) {
        struct pollfd ready={(int)console_fd,POLLIN,0};
        struct timespec tick={0,50000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,console_fd,boot_out+got,BOOT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) { boot_out[got]=0;return 1; }
        got+=(size_t)k;
    }
    boot_out[got]=0;
    return 0;
}

/* Boot until system_server has its context and GRACE_NS more, or the deadline, or the
 * end of zygote. The instance is left running: logd is read from it before it ends. */
static long run_boot(const char *host,struct run *x) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,"APPOS_HOST_ROOT=1","APPOS_TRACE=1",0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    instance_pid=pid;console_fd=p[0];
    got=0;x->ss_ms=-1;
    x->start=now();
    uint64_t deadline=x->start+BOOT_NS;
    struct ss s;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) break;
        if(ended("zygote",0)) break;
        if(x->ss_ms<0 && find(SS_CTX) && find_ss(&s)) {
            x->ss_ms=(long)((now()-x->start)/1000000);
            uint64_t until=now()+GRACE_NS;
            if(until<deadline) deadline=until;
        }
    }
    x->boot_ms=(long)((now()-x->start)/1000000);
    return 0;
}
static void finish(struct run *x) {
    s2(kill,instance_pid,SIGKILL);x->killed=1;
    x->eof=drain(now()+SMALL_NS);
    s1(close,console_fd);
    long w;
    do w=waitfor(instance_pid,&x->status,0); while(w==-EINTR_);
}

/* -- the guest's sockets, reached from outside (APPOS_HOST_ROOT) ----------------------- */

/* The instance's /dev tmpfs is systems/aosp34-arm64-r04/tmpfs/<service pid>/<minor>/; connect to its
 * socket/<name> of the given type. */
static long guest_socket(const char *name,int type) {
    static char dirs[4096],subs[4096];
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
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
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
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

static char log_line[60000];
static char *lp;
static unsigned log_lines, log_total;
static int preload_done, zygote_fatal;
static long zygote_pid=-1;
static void log_begin(const char *check) {
    lp=log_line;
    for(const char *t="{\"check\":\"";*t;) *lp++=*t++;
    for(const char *t=check;*t;) *lp++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"";*t;) *lp++=*t++;
}
static void log_end(void) {
    for(const char *t="\"}}\n";*t;) *lp++=*t++;
    writeall(1,log_line,(size_t)(lp-log_line));
}
static void put_text(const char *s,size_t n) {
    for(size_t i=0;i<n && lp<log_line+sizeof(log_line)-64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *lp++='\\';*lp++=(char)c; }
        else *lp++=c<32 || c>126?' ':(char)c;
    }
}
static void put_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *lp++=d[--n];
}
static void next_part(const char *base,unsigned *part) {
    log_end();(*part)++;
    char name[40];char *q=name;
    for(const char *t=base;*t;) *q++=*t++;
    *q++='_';
    unsigned v=*part;char d[8];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
    while(dn) *q++=d[--dn];
    *q=0;
    log_begin(name);
}
static int has_part(const char *tag,const char *part) {
    size_t k=slen(part);
    for(size_t j=0;tag[j];j++) if(same(tag+j,part,k)) return 1;
    return 0;
}
static int wanted_tag(const char *tag) {
    static const char *const tags[]={"Zygote","zygote","AndroidRuntime","art","nativeloader",
        "libc","DEBUG","SystemServer","system_server","Runtime","linker","SELinux",
        "ActivityManager","PackageManager","ServiceManager","SystemServiceManager"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(has_part(tag,tags[i])) return 1;
    return 0;
}
/* Warnings that repeat by the hundred at boot and say nothing here. */
static int noisy(const char *tag,const char *msg) {
    static const char *const tags[]={"InterfaceController","keystore2","vold","hwservicemanager",
        "android.system.suspend-service","SurfaceFlinger","RanchuHwc","BootAnimation",
        "android.hardware.graphics.composer3-serv","Gralloc3","libminijail","mediaextractor",
        "mediaswcodec"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return equal(tag,"System") && find_in(msg,slen(msg),"No Compatibility callbacks")!=0;
}
/* zygote's own lines decide two checks; everything at warning or above and the
 * framework's tags at any level go into info lines the App can carry. */
static void logd_dump(void) {
    static char entry[5200];
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    unsigned part=0;
    log_begin("m3_03_logd");
    if(fd<0) { put_text("no logdr: ",10);put_num((unsigned long)-fd);log_end();return; }
    const char cmd[]="dumpAndClose lids=0,3,4 tail=12000";
    if(writeall(fd,cmd,sizeof(cmd))<0) { put_text("write failed",12);log_end();s1(close,fd);return; }
    uint64_t until=now()+3000000000ULL;
    while(now()<until) {
        struct pollfd ready={(int)fd,POLLIN,0};
        struct timespec tick={0,200000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,fd,entry,sizeof(entry)-1);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        log_total++;
        uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
        if(hdr<20 || (long)hdr+len>k || len<3) continue;
        int32_t pid;uint32_t sec,nsec;memcpy(&pid,entry+4,4);memcpy(&sec,entry+12,4);memcpy(&nsec,entry+16,4);
        uint32_t uid=0;if(hdr>=28) memcpy(&uid,entry+24,4);
        const char *pay=entry+hdr;entry[hdr+len]=0;
        unsigned prio=(unsigned char)pay[0];
        const char *tag=pay+1;size_t tl=slen(tag);
        if(1+tl+1>len) continue;
        const char *msg=tag+tl+1;size_t ml=slen(msg);
        if(pid==zygote_pid) {
            if(equal(tag,"Zygote") && find_in(msg,ml,"end preload")) preload_done=1;
            if(prio>=7 || find_in(msg,ml,"ZygoteFailure") || find_in(msg,ml,"Runtime aborting") ||
               find_in(msg,ml,"JNI FatalError")) zygote_fatal=1;
        }
        if(!wanted_tag(tag) && (prio<5 || noisy(tag,msg))) continue;
        if(lp>log_line+sizeof(log_line)-1200) next_part("m3_03_logd",&part);
        put_num(sec%1000);*lp++='.';
        { unsigned ms=nsec/1000000;*lp++=(char)('0'+ms/100);*lp++=(char)('0'+ms/10%10);*lp++=(char)('0'+ms%10); }
        *lp++=' ';put_num((unsigned long)pid);*lp++=' ';put_num(uid);*lp++=' ';
        *lp++="??VDIWEFS"[prio<9?prio:0];*lp++=' ';
        put_text(tag,tl<40?tl:40);*lp++=':';*lp++=' ';
        while(ml && (msg[ml-1]=='\n')) ml--;
        put_text(msg,ml<600?ml:600);*lp++='\\';*lp++='n';
        log_lines++;
    }
    s1(close,fd);
    put_text(" [entries ",10);put_num(log_total);put_text(" kept ",6);put_num(log_lines);*lp++=']';
    log_end();
}

/* The service's trace and cred lines of zygote and system_server, for the record. */
static void trace_dump(const struct ss *s) {
    unsigned part=0;
    log_begin("m3_03_trace");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *t=find_in(boot_out+i,e-i,"appos-kernel: trace ");
        if(!t) t=find_in(boot_out+i,e-i,"appos-kernel: cred ");
        if(t) {
            size_t n=(size_t)(boot_out+e-t);
            const char *s1_=t+14;   /* past "appos-kernel: " */
            const char *colon=find_in(s1_,n-14,": ");
            int keep=colon && (find_in(s1_,(size_t)(colon-s1_)," main") || find_in(s1_,(size_t)(colon-s1_)," system_server") ||
                               find_in(s1_,(size_t)(colon-s1_)," zygote64"));
            if(!keep && s->tid>=0) {
                const char *q;long tid=parse_num(find_in(s1_,n-14," ")+1,&q);
                keep=tid==s->tid;
            }
            if(keep) {
                if(lp>log_line+sizeof(log_line)-600) next_part("m3_03_trace",&part);
                put_text(s1_,n-14<400?n-14:400);*lp++='\\';*lp++='n';
            }
        }
        i=e+1;
    }
    log_end();
}

/* -- notes ----------------------------------------------------------------------------- */

static void note(const char *check,const struct run *x,const char *from,size_t cap) {
    static char line[7000];
    char *p=line,*end=line+sizeof(line)-40;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *p++=*t++;
    {   unsigned long v=(unsigned long)x->status;char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"ms\":";*t;) *p++=*t++;
    {   unsigned long v=(unsigned long)x->boot_ms;char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"ss_ms\":";*t;) *p++=*t++;
    {   long v=x->ss_ms;if(v<0) { *p++='-';v=-v; }
        char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"alive\":";*t;) *p++=*t++;
    *p++=x->alive?'1':'0';
    for(const char *t=",\"listening\":";*t;) *p++=*t++;
    *p++=x->listening?'1':'0';
    for(const char *t=",\"preload\":";*t;) *p++=*t++;
    *p++=preload_done?'1':'0';
    for(const char *t=",\"zygote_fatal\":";*t;) *p++=*t++;
    *p++=zygote_fatal?'1':'0';
    for(const char *t=",\"output\":\"";*t;) *p++=*t++;
    const char *s=from?from:boot_out;
    for(size_t i=0;s[i] && i<cap && p<end;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *p++='\\';*p++=(char)c; }
        else *p++=c<32 || c>126?'.':(char)c;
    }
    for(const char *t="\"}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}
static void note_at(const char *check,const struct run *x,const char *t) {
    const char *at=find(t);
    if(at) note(check,x,at>boot_out+400?at-400:boot_out,2400);
}
/* Every console line naming zygote, system_server or netd, and the service's own lines
 * other than trace and cred, in order. */
static void note_lines(const struct run *x) {
    static char text[6000];
    size_t n=0;
    static const char *const keys[]={"zygote","system_server","netd","appos-kernel: "};
    for(size_t i=0;i<got && n<sizeof(text)-200;) {
        size_t e=line_end(i);
        int keep=0;
        for(unsigned k=0;k<sizeof(keys)/sizeof(keys[0]) && !keep;k++) keep=find_in(boot_out+i,e-i,keys[k])!=0;
        if(find_in(boot_out+i,e-i,"appos-kernel: trace ") || find_in(boot_out+i,e-i,"appos-kernel: cred ")) keep=0;
        if(keep) {
            size_t len=e-i;if(len>200) len=200;
            memcpy(text+n,boot_out+i,len);n+=len;text[n++]='\n';
        }
        i=e+1;
    }
    text[n]=0;
    note("m3_03_boot_lines",x,text,sizeof(text));
}

/* -- the case -------------------------------------------------------------------------- */

#define SF "surfaceflinger"
#define ALLOC "vendor.gralloc-3-0"
#define HWC "vendor.hwcomposer-3"
#define ZYGOTE_START "zygote-start) from ("
#define BPFLOADER "init: Service 'bpfloader' (pid "
#define ZYGOTE_PID "init: ... started service 'zygote' has pid "
static int boot_checks(const char *host) {
    CHECK(1,!fresh_data());
    struct run x={0};
    CHECK(2,!run_boot(host,&x));
    /* While the instance still runs: zygote's socket, system_server's host process, the
     * guest's log. */
    {   const char *z=find(ZYGOTE_PID);
        if(z) zygote_pid=parse_num(z+slen(ZYGOTE_PID),0);
    }
    long zfd=guest_socket("zygote",SOCK_STREAM_);
    x.listening=zfd>=0;
    if(zfd>=0) s1(close,zfd);
    struct ss s;
    int have_ss=find_ss(&s);
    x.alive=have_ss && s.host>0 && s2(kill,s.host,0)==0;
    logd_dump();
    finish(&x);
    note("m3_03_boot",&x,0,2600);
    note_lines(&x);
    if(have_ss) note("m3_03_boot_system_server",&x,s.line,s.len);
    note_at("m3_03_boot_zygote_start",&x,"init: starting service 'zygote'");
    note("m3_03_boot_tail",&x,got>2400?boot_out+got-2400:boot_out,2400);
    trace_dump(&s);
    /* zygote64 came up once, and nothing ended it. */
    CHECK(3,starts("zygote")==1 && zygote_pid>0);
    CHECK(4,!ended("zygote",0));
    CHECK(5,!zygote_fatal);
    CHECK(6,preload_done);
    CHECK(7,x.listening);
    /* system_server: specialized to uid 1000, seccomp and its domain, and still there. */
    CHECK(8,have_ss);
    CHECK(9,ss_has(&s,"Uid 1000 1000 1000 1000 Gid 1000 1000 1000 1000"));
    CHECK(10,ss_has(&s,"Seccomp 2 "));
    CHECK(11,ss_has(&s,SS_CTX));
    CHECK(12,x.alive);
    /* What earlier cards' boot cases look for is still there. */
    const char *zyg=find(ZYGOTE_START), *bpf=find(BPFLOADER);
    CHECK(13,zyg!=0 && bpf!=0 && bpf<zyg);
    CHECK(14,before("init: processing action (load_bpf_programs)",zyg));
    CHECK(15,before("servicemanager: Starting sm instance on /dev/binder",zyg));
    CHECK(16,before("init: processing action (post-fs-data)",zyg));
    CHECK(17,before("apexd: Activated 32 packages.",zyg));
    CHECK(18,starts("netd")==1 && !ended("netd",0));
    CHECK(19,find("appos-kernel: gfx host @") && find(": attached, flags 0x3"));
    CHECK(20,starts(ALLOC)==1 && starts(HWC)==1 && starts(SF)==1);
    CHECK(21,!exited(ALLOC) && !exited(HWC) && !exited(SF));
    CHECK(22,find("init: starting service 'bootanim'")!=0);
    CHECK(23,!find("bpfloader-failed"));
    CHECK(24,!find("InitFatalReboot") && !find("FATAL") && !find("reboot,"));
    CHECK(25,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE(m3_03_boot) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);                                  /* the App's backend is listening */
    int r=boot_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
