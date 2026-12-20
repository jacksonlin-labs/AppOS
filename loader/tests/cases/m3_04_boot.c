/* M3-04: system_server through its bootstrap, core and other services, on the real init
 * chain with the shell App's display.
 *
 *   m3_04_boot   the real init with APPOS_GFX_HOST (device only)
 *
 * The instance boots `/init @boot /system/bin/init selinux_setup` as m3_03_boot does,
 * and runs until system_server has been up for long enough to start every service it
 * starts at boot. What success looks like, and where it is read:
 *   the console      zygote started once and never ended; the earlier boot cases' marks.
 *   the service      APPOS_TRACE=1: the thread that took system_server's context
 *                    (exactly one) and its host process alive at the end; the binder
 *                    driver's lines for the context manager ("appos-kernel: sm ...").
 *   the guest's logd system_server's own lines (APPOS_HOST_ROOT=1): its boot phases, no
 *                    "Timeout waiting for default display", no Watchdog "Blocked in",
 *                    at most NETD_RETRIES "returning null INetd instance".
 * Both switches are debugging only: an App's own boot sets neither. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
/* The console with APPOS_TRACE runs to megabytes; past this it is read and dropped,
 * never left in the pipe, where the service's and init's writes would block on it. */
#define BOOT_CAP (1U<<23)
/* The case has CASE_TIMEOUT 60 s (CR M3-04-1): the boot stops 2 s after phase 550 or here.
 * Pixel 5 sees 550 at about 32 s, Pixel 7 at 23 to 27 s (first-boot dexopt). */
#define BOOT_NS 48000000000ULL
#define CASE_S 60

#define SMALL_NS 2000000000ULL
#define NETD_RETRIES 3
/* PHASE_ACTIVITY_MANAGER_READY: startOtherServices is over and AMS.systemReady runs. */
#define PHASE_DONE 550
#define GRACE_NS 2000000000ULL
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
struct ss { const char *line; size_t len; long tid, host; unsigned tids; };
static long parse_num(const char *s,const char **end) {
    long n=0;int any=0;
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    if(end) *end=s;
    return any?n:-1;
}
/* The first thread to take system_server's context and its last cred line, and how many
 * threads were specialized into it from zygote's (a second one is a restart). A process
 * system_server forks itself already has the context, and is not counted. */
#define ZYGOTE_CTX "current u:r:zygote:s0"
static int find_ss(struct ss *out) {
    static const char key[]="appos-kernel: cred ";
    static long zyg[256];
    static long done[16];
    unsigned nz=0;
    out->line=0;out->tid=-1;out->tids=0;
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *k=find_in(boot_out+i,e-i,key);
        if(k) {
            const char *s=k+sizeof(key)-1, *q;
            size_t kl=(size_t)(boot_out+e-k);
            long tid=parse_num(s,&q), host=-1;
            if(*q=='/') host=parse_num(q+1,0);
            if(find_in(k,kl,ZYGOTE_CTX)) {
                unsigned j=0;while(j<nz && zyg[j]!=tid) j++;
                if(j==nz && nz<256) zyg[nz++]=tid;
            } else if(find_in(k,kl,SS_CTX)) {
                unsigned j=0;while(j<nz && zyg[j]!=tid) j++;
                if(j<nz) {
                    unsigned d=0;while(d<out->tids && done[d]!=tid) d++;
                    if(d==out->tids && d<16) done[out->tids++]=tid;
                    if(out->tid<0) { out->tid=tid;out->host=host; }
                }
            }
            if(out->tid>=0 && tid==out->tid) { out->line=k;out->len=kl; }
        }
        i=e+1;
    }
    return out->line!=0;
}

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

struct run { int status, killed, eof, alive; long boot_ms, ss_ms, ready_ms; unsigned live_phase; uint64_t start; };
static long instance_pid, console_fd=-1;

static unsigned long dropped;
static int drain(uint64_t until) {
    static char spill[65536];
    while(now()<until) {
        struct pollfd ready={(int)console_fd,POLLIN,0};
        struct timespec tick={0,50000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        int full=got>=BOOT_CAP-1;
        long k=full?s3(read,console_fd,spill,sizeof(spill)):s3(read,console_fd,boot_out+got,BOOT_CAP-1-got);
        if(k==-EINTR_) continue;
        if(k<=0) { boot_out[got]=0;return 1; }
        if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
    }
    boot_out[got]=0;
    return 0;
}

static long guest_socket(const char *name,int type);
static unsigned phase_of(const char *msg,size_t ml);
/* system_server's highest boot phase so far: SystemServiceManager's "Starting phase N"
 * in logd's system buffer, read with the pid filter while the instance runs. */
static long logd_ss_pid=-1;   /* system_server's pid as logd has it, when the trace cannot say */
static unsigned live_phase(long pid) {
    static char entry[5200];
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return 0;
    char cmd[64]="dumpAndClose lids=3 tail=600";
    char *q=cmd+slen(cmd);
    if(pid>0) {
        for(const char *t=" pid=";*t;) *q++=*t++;
        char d[24];unsigned n=0;unsigned long v=(unsigned long)pid;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *q++=d[--n];
    }
    *q=0;
    unsigned best=0;
    if(writeall(fd,cmd,(size_t)(q-cmd)+1)<0) { s1(close,fd);return 0; }
    uint64_t until=now()+800000000ULL;
    while(now()<until) {
        struct pollfd ready={(int)fd,POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,fd,entry,sizeof(entry)-1);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
        if(hdr<20 || (long)hdr+len>k || len<3) continue;
        const char *pay=entry+hdr;entry[hdr+len]=0;
        const char *tag=pay+1;size_t tl=slen(tag);
        if(1+tl+1>len || !equal(tag,"SystemServiceManager")) continue;
        { int32_t from;memcpy(&from,entry+4,4);if(logd_ss_pid<0) logd_ss_pid=from; }
        const char *msg=tag+tl+1;
        unsigned ph=phase_of(msg,slen(msg));if(ph>best) best=ph;
    }
    s1(close,fd);
    return best;
}

/* Boot until the deadline or the end of zygote; the instance is left running. */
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
    got=0;x->ss_ms=-1;x->ready_ms=-1;
    x->start=now();
    uint64_t deadline=x->start+BOOT_NS;
    uint64_t next_poll=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) break;
        if(ended("zygote",0)) break;
        if(x->ss_ms<0 && find(SS_CTX)) x->ss_ms=(long)((now()-x->start)/1000000);
        if(x->ready_ms<0 && now()>=next_poll && now()-x->start>6000000000ULL) {
            struct ss s;
            int traced=find_ss(&s);
            {
                unsigned ph=live_phase(traced?s.tid:-1);
                if(ph>x->live_phase) x->live_phase=ph;
                if(ph>=PHASE_DONE) {
                    x->ready_ms=(long)((now()-x->start)/1000000);
                    uint64_t until=now()+GRACE_NS;
                    if(until<deadline) deadline=until;
                }
            }
            next_poll=now()+1000000000ULL;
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

/* -- logd ------------------------------------------------------------------------------ */

static char log_line[60000];
static char *lp;
static unsigned log_lines, log_total;
static long ss_pid=-1;
/* What system_server's own lines say. */
static unsigned netd_null, display_timeout, wd_blocked, ss_fatal, phase_max, ss_lines;
static int ss_other_done;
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
static int noisy(const char *tag,const char *msg) {
    static const char *const tags[]={"InterfaceController","keystore2","vold","hwservicemanager",
        "android.system.suspend-service","SurfaceFlinger","RanchuHwc","BootAnimation",
        "android.hardware.graphics.composer3-serv","Gralloc3","libminijail","mediaextractor",
        "mediaswcodec"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return equal(tag,"System") && find_in(msg,slen(msg),"No Compatibility callbacks")!=0;
}
static unsigned phase_of(const char *msg,size_t ml) {
    const char *p=find_in(msg,ml,"Starting phase ");
    if(!p) return 0;
    long v=parse_num(p+15,0);
    return v>0?(unsigned)v:0;
}
/* system_server's own lines at any level, everybody's at warning or above. */
static void logd_dump(void) {
    static char entry[5200];
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    unsigned part=0;
    log_begin("m3_04_logd");
    if(fd<0) { put_text("no logdr: ",10);put_num((unsigned long)-fd);log_end();return; }
    const char cmd[]="dumpAndClose lids=0,3,4 tail=40000";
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
        int mine=ss_pid>0 && pid==ss_pid;
        if(mine) {
            ss_lines++;
            if(equal(tag,"NetdService") && find_in(msg,ml,"returning null INetd")) netd_null++;
            if(find_in(msg,ml,"Timeout waiting for default display")) display_timeout++;
            if(equal(tag,"Watchdog") && find_in(msg,ml,"Blocked in")) wd_blocked++;
            if(prio>=7 || find_in(msg,ml,"FATAL EXCEPTION IN SYSTEM PROCESS")) ss_fatal++;
            unsigned ph=phase_of(msg,ml);if(ph>phase_max) phase_max=ph;
            if(find_in(msg,ml,"StartOtherServices") || find_in(msg,ml,"Making services ready")) ss_other_done=1;
        }
        if(!mine && (prio<5 || noisy(tag,msg))) continue;
        if(mine && prio<4) continue;
        if(lp>log_line+sizeof(log_line)-1200) next_part("m3_04_logd",&part);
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

/* The service's lines other than cred: trace of system_server, sm, everything else. */
static void kernel_dump(const struct ss *s) {
    unsigned part=0;
    log_begin("m3_04_kernel");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *t=find_in(boot_out+i,e-i,"appos-kernel: ");
        /* cred lines only of system_server's context: who took it, and when. */
        if(t && (!find_in(boot_out+i,e-i,"appos-kernel: cred ") || find_in(boot_out+i,e-i,SS_CTX))) {
            size_t n=(size_t)(boot_out+e-t);
            int keep=1;
            /* system_server's fcntl(-1, F_DUPFD_CLOEXEC) repeats by the hundred. */
            if(find_in(t,n,"appos-kernel: trace ")) keep=!find_in(t,n,": nr 25 0xffffffff 0x406 ");
            if(keep) {
                if(lp>log_line+sizeof(log_line)-600) next_part("m3_04_kernel",&part);
                put_text(t+14,n-14<400?n-14:400);*lp++='\\';*lp++='n';
            }
        }
        i=e+1;
    }
    log_end();
}

/* -- the context manager, as the binder driver prints it (APPOS_TRACE) ---------------- */

/* "appos-kernel: sm addService 'NAME' from PID -> status 0 ...": NAME is registered. */
static int sm_added(const char *name) {
    static char pat[96];
    char *p=pat;
    for(const char *t="appos-kernel: sm addService '";*t;) *p++=*t++;
    for(const char *t=name;*t;) *p++=*t++;
    *p++='\'';*p=0;
    size_t len=slen(pat);
    for(size_t i=0;i+len<=got;i++) {
        if(!same(boot_out+i,pat,len)) continue;
        size_t e=line_end(i);
        if(find_in(boot_out+i,e-i,"-> status 0 ")) return 1;
    }
    return 0;
}
/* A get or check of NAME from PID that came back with a binder. */
static int sm_found_by(const char *name,long pid) {
    static char tail[48];
    char *p=tail;
    for(const char *t="' from ";*t;) *p++=*t++;
    { char d[24];unsigned n=0;unsigned long v=(unsigned long)pid;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=" -> status 0 object 1";*t;) *p++=*t++;
    *p=0;
    static const char *const ops[]={"appos-kernel: sm getService '","appos-kernel: sm checkService '"};
    for(unsigned o=0;o<2;o++) {
        size_t len=slen(ops[o]);
        for(size_t i=0;i+len<=got;i++) {
            if(!same(boot_out+i,ops[o],len)) continue;
            size_t e=line_end(i), nl=slen(name);
            if(i+len+nl<=e && same(boot_out+i+len,name,nl) && find_in(boot_out+i,e-i,tail)) return 1;
        }
    }
    return 0;
}
static const char *const SM_NAMES[]={"activity","package","window","connectivity","network_management"};

/* -- notes ----------------------------------------------------------------------------- */

static void put_kv(const char *k,long v) {
    *lp++=',';*lp++='"';for(const char *t=k;*t;) *lp++=*t++;*lp++='"';*lp++=':';
    if(v<0) { *lp++='-';v=-v; }
    put_num((unsigned long)v);
}
static void summary(const struct run *x,const struct ss *s) {
    lp=log_line;
    for(const char *t="{\"check\":\"m3_04_boot\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *lp++=*t++;
    put_num((unsigned long)x->status);
    put_kv("ms",x->boot_ms);put_kv("ss_ms",x->ss_ms);put_kv("ready_ms",x->ready_ms);put_kv("live_phase",x->live_phase);put_kv("ss_pid",ss_pid);put_kv("ss_tids",s->tids);
    put_kv("alive",x->alive);put_kv("zygote_starts",starts("zygote"));put_kv("ss_lines",ss_lines);
    put_kv("phase_max",phase_max);put_kv("other_done",ss_other_done);put_kv("netd_null",netd_null);
    put_kv("display_timeout",display_timeout);put_kv("watchdog_blocked",wd_blocked);put_kv("ss_fatal",ss_fatal);
    put_kv("boot_completed",find("sys.boot_completed")!=0);
    for(unsigned k=0;k<sizeof(SM_NAMES)/sizeof(SM_NAMES[0]);k++) put_kv(SM_NAMES[k],sm_added(SM_NAMES[k]));
    put_kv("netd_found",ss_pid>0 && sm_found_by("netd",ss_pid));
    put_kv("sm_lines",count("appos-kernel: sm "));put_kv("console_bytes",(long)got);put_kv("console_dropped",(long)dropped);
    for(const char *t="}}\n";*t;) *lp++=*t++;
    writeall(1,log_line,(size_t)(lp-log_line));
}
/* Every console line naming zygote, system_server or netd, init's property and service
 * lines, in order. */
static void note_lines(void) {
    unsigned part=0;
    log_begin("m3_04_boot_lines");
    static const char *const keys[]={"zygote","system_server","netd","init: "};
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        int keep=0;
        for(unsigned k=0;k<sizeof(keys)/sizeof(keys[0]) && !keep;k++) keep=find_in(boot_out+i,e-i,keys[k])!=0;
        if(find_in(boot_out+i,e-i,"appos-kernel: ")) keep=0;
        if(keep) {
            if(lp>log_line+sizeof(log_line)-600) next_part("m3_04_boot_lines",&part);
            size_t len=e-i;if(len>220) len=220;
            put_text(boot_out+i,len);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    log_end();
}

/* -- a boot that stopped short ------------------------------------------------------- */

/* The service's own trouble reaches the console unprefixed: a Rust panic's
 * "thread '...' panicked at" and its next lines. Those, and the console's last bytes. */
static void panic_dump(void) {
    unsigned part=0;
    log_begin("m3_04_panic");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        if(find_in(boot_out+i,e-i,"panicked") || find_in(boot_out+i,e-i,"RUST_BACKTRACE")) {
            size_t end=e;
            for(int k=0;k<3 && end<got;k++) end=line_end(end+1);
            if(lp>log_line+sizeof(log_line)-1200) next_part("m3_04_panic",&part);
            put_text(boot_out+i,end-i<900?end-i:900);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    log_end();
    log_begin("m3_04_console_tail");
    size_t from=got>3000?got-3000:0;
    put_text(boot_out+from,got-from);
    log_end();
}
/* -- the case -------------------------------------------------------------------------- */

#define SF "surfaceflinger"
#define ZYGOTE_START "zygote-start) from ("
#define BPFLOADER "init: Service 'bpfloader' (pid "
static int boot_checks(const char *host) {
    CHECK(1,!fresh_data());
    struct run x={0};
    CHECK(2,!run_boot(host,&x));
    struct ss s;
    int have_ss=find_ss(&s);
    ss_pid=have_ss?s.tid:logd_ss_pid;
    x.alive=have_ss && s.host>0 && s2(kill,s.host,0)==0;
    logd_dump();
    finish(&x);
    if(x.live_phase<PHASE_DONE) panic_dump();
    summary(&x,&s);
    note_lines();
    kernel_dump(&s);
    /* zygote64 came up once, and nothing ended it; one system_server, still there. */
    CHECK(3,starts("zygote")==1);
    CHECK(4,!ended("zygote",0));
    CHECK(5,have_ss && s.tids==1);
    CHECK(6,x.alive);
    CHECK(7,!ss_fatal);
    /* bootstrap, core and other: AMS.systemReady's phase, seen live or in the dump. */
    CHECK(12,phase_max>=PHASE_DONE || x.live_phase>=PHASE_DONE);
    CHECK(8,!display_timeout);
    CHECK(9,!wd_blocked);
    CHECK(10,netd_null<=NETD_RETRIES);
    /* servicemanager has the framework's services, and NMS.create's getNetd had netd. */
    for(unsigned k=0;k<sizeof(SM_NAMES)/sizeof(SM_NAMES[0]);k++) CHECK(30+(int)k,sm_added(SM_NAMES[k]));
    CHECK(11,sm_found_by("netd",ss_pid));
    /* What earlier cards' boot cases look for is still there. */
    const char *zyg=find(ZYGOTE_START), *bpf=find(BPFLOADER);
    CHECK(13,zyg!=0 && bpf!=0 && bpf<zyg);
    CHECK(14,before("init: processing action (load_bpf_programs)",zyg));
    CHECK(15,before("servicemanager: Starting sm instance on /dev/binder",zyg));
    CHECK(16,before("apexd: Activated 32 packages.",zyg));
    CHECK(17,starts("netd")==1 && !ended("netd",0));
    CHECK(18,starts(SF)==1 && !exited(SF));
    /* lmkd stays (M3-11): started once at early-init, never ended. */
    CHECK(22,starts("lmkd")==1 && !ended("lmkd",0));
    CHECK(19,!find("bpfloader-failed"));
    CHECK(20,!find("InitFatalReboot") && !find("FATAL") && !find("reboot,"));
    CHECK(21,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE_TIMEOUT(m3_04_boot,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=boot_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
