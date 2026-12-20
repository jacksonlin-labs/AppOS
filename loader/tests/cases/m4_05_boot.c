/* M4-05: the real init chain from AMS.systemReady (phase 600, m3_04_boot's end) to
 * sys.boot_completed=1, with the shell App's display.
 *
 *   m4_05_boot   the real init with APPOS_GFX_HOST (device only)
 *
 * The instance boots `/init @boot /system/bin/init selinux_setup` as m3_04_boot does and
 * runs until init has run its sys.boot_completed=1 actions and HOLD_NS more, or BOOT_NS.
 * The guest's logd is read as a stream from the start (APPOS_HOST_ROOT=1), so nothing a
 * long boot logs is lost to a later tail. What success looks like, and where it is read:
 *   the console      init's "processing action (sys.boot_completed=1)"; zygote started
 *                    once and never ended; lmkd never ended.
 *   the service      APPOS_TRACE=1: the thread that took system_server's context (exactly
 *                    one) and its host process alive at the end.
 *   the guest's logd SystemServiceManager's phases up to 1000; phase 550 or "Making services
 *                    ready" (startOtherServices is over: other_done); ActivityManager's "Start proc" exactly
 *                    once each for com.android.systemui and com.android.launcher3, neither
 *                    "has died"; no Watchdog "Blocked in"; no FATAL EXCEPTION in
 *                    system_server.
 * Both switches are debugging only: an App's own boot sets neither. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
/* The console with APPOS_TRACE runs to megabytes; past this it is read and dropped,
 * never left in the pipe, where the service's and init's writes would block on it. */
#define BOOT_CAP (24U<<20)
#define LOG_CAP (8U<<20)
#define CASE_S 300
/* The boot gets this long; what follows (logd's last entries, the kill, the notes) fits
 * in the case's last 25 s. */
#define BOOT_NS 270000000000ULL
/* After sys.boot_completed=1: long enough to see SystemUI and the Launcher stay. */
#define HOLD_NS 20000000000ULL
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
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
static size_t line_end(size_t i) { while(i<got && boot_out[i]!='\n') i++; return i; }
static long parse_num(const char *s,const char **end) {
    long n=0;int any=0;
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    if(end) *end=s;
    return any?n:-1;
}
static char *cat(char *p,const char *s) { while(*s) *p++=*s++; return p; }

static const char *ended(const char *name) {
    static char pat[96];
    char *p=cat(cat(cat(pat,"init: Service '"),name),"' (pid ");*p=0;
    return find(pat);
}
static unsigned starts(const char *name) {
    static char pat[96];
    char *p=cat(cat(cat(pat,"init: starting service '"),name),"'");*p=0;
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

/* -- system_server's credentials, as the service prints them (m3_04_boot's) ----------- */

#define SS_CTX "current u:r:system_server:s0"
#define ZYGOTE_CTX "current u:r:zygote:s0"
struct ss { long tid, host; unsigned tids; };
static int find_ss(struct ss *out) {
    static const char key[]="appos-kernel: cred ";
    static long zyg[256], done[16];
    unsigned nz=0;
    out->tid=-1;out->host=-1;out->tids=0;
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
        }
        i=e+1;
    }
    return out->tid>=0;
}
/* The host pid the service printed for guest pid PID, or PID itself. */
static long host_of(long pid) {
    char pat[48];char *p=cat(pat,"appos-kernel: cred ");
    { char d[24];unsigned n=0;unsigned long v=(unsigned long)pid;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    *p++='/';*p=0;
    const char *k=find(pat);
    if(!k) return pid;
    long h=parse_num(k+slen(pat),0);
    return h>0?h:pid;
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

/* -- what logd's stream says, as it arrives --------------------------------------------- */

struct app { const char *name; unsigned starts, died; long pid; long start_ms; };
static struct app apps[]={{"com.android.systemui",0,0,-1,-1},{"com.android.launcher3",0,0,-1,-1}};
#define NAPPS (sizeof(apps)/sizeof(apps[0]))

struct run {
    int status, killed, eof, alive;
    long boot_ms, ss_ms, other_ms, completed_ms, logd_ms;
    unsigned phase_max, other_done, ready_line, wd_blocked, ss_fatal, app_fatal, start_procs, died, anr;
    unsigned long log_entries;
    uint64_t start;
};
static struct run x;
static const unsigned PHASES[]={100,200,480,500,520,550,600,1000};
#define NPHASES (sizeof(PHASES)/sizeof(PHASES[0]))
static long phase_ms[NPHASES];
static long instance_pid, console_fd=-1, logd_fd=-1;
static long logd_ss_pid=-1;
static unsigned long dropped;
static char store[LOG_CAP];
static size_t stored, store_dropped;
static long ms_now(void) { return (long)((now()-x.start)/1000000); }

static void keep_text(const char *s,size_t n) {
    for(size_t i=0;i<n;i++) {
        if(stored>=LOG_CAP-1) { store_dropped++;return; }
        unsigned char c=(unsigned char)s[i];
        store[stored++]=c<32 || c>126?' ':(char)c;
    }
}
static void keep_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) { char c=d[--n];keep_text(&c,1); }
}
static unsigned phase_of(const char *msg,size_t ml) {
    const char *p=find_in(msg,ml,"Starting phase ");
    if(!p) return 0;
    long v=parse_num(p+15,0);
    return v>0?(unsigned)v:0;
}
/* "Start proc PID:NAME/..." and "Process NAME (pid PID) has died". */
static void app_lines(const char *msg,size_t ml) {
    const char *p=find_in(msg,ml,"Start proc ");
    if(p) {
        x.start_procs++;
        const char *q;long pid=parse_num(p+11,&q);
        if(*q!=':') return;
        q++;
        for(unsigned i=0;i<NAPPS;i++) {
            size_t nl=slen(apps[i].name);
            if(same(q,apps[i].name,nl) && q[nl]=='/') {
                apps[i].starts++;apps[i].pid=pid;
                if(apps[i].start_ms<0) apps[i].start_ms=ms_now();
            }
        }
        return;
    }
    p=find_in(msg,ml,"Process ");
    if(p && find_in(msg,ml,") has died")) {
        x.died++;
        for(unsigned i=0;i<NAPPS;i++) {
            size_t nl=slen(apps[i].name);
            if(same(p+8,apps[i].name,nl) && p[8+nl]==' ') apps[i].died++;
        }
    }
}
static int noisy(const char *tag) {
    static const char *const tags[]={"InterfaceController","keystore2","vold","hwservicemanager",
        "android.system.suspend-service","SurfaceFlinger","RanchuHwc","BootAnimation",
        "android.hardware.graphics.composer3-serv","Gralloc3","libminijail","mediaextractor",
        "mediaswcodec","SELinux"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return 0;
}
static int loud(const char *tag) {
    static const char *const tags[]={"ActivityManager","ActivityTaskManager","SystemServiceManager",
        "Zygote","AndroidRuntime","SystemServer","SystemServerTiming","Watchdog","ZygoteProcess",
        "PackageManager","WindowManager","SystemUIService","Launcher","DexOpt","dex2oat",
        "BootReceiver","PhoneWindowManager","KeyguardViewMediator","ActivityThread"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return 0;
}
static void logd_entry(const char *entry,long k) {
    uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
    if(hdr<20 || (long)hdr+len>k || len<3) return;
    x.log_entries++;
    int32_t pid;uint32_t sec,nsec;memcpy(&pid,entry+4,4);memcpy(&sec,entry+12,4);memcpy(&nsec,entry+16,4);
    uint32_t uid=0;if(hdr>=28) memcpy(&uid,entry+24,4);
    const char *pay=entry+hdr;
    unsigned prio=(unsigned char)pay[0];
    const char *tag=pay+1;size_t tl=slen(tag);
    if(1+tl+1>len) return;
    const char *msg=tag+tl+1;size_t ml=slen(msg);
    if(equal(tag,"SystemServiceManager")) {
        if(logd_ss_pid<0) logd_ss_pid=pid;
        unsigned ph=phase_of(msg,ml);
        if(ph>x.phase_max) x.phase_max=ph;
        for(unsigned i=0;i<NPHASES;i++) if(ph==PHASES[i] && phase_ms[i]<0) phase_ms[i]=ms_now();
        /* startBootPhase(550) runs in AMS.systemReady's callback, which startOtherServices
         * calls last: its "Making services ready" line can be lost to a logd burst. */
        if(ph>=550 && !x.other_done) { x.other_done=1;x.other_ms=ms_now(); }
    }
    int ss=logd_ss_pid>0 && pid==logd_ss_pid;
    if(ss) {
        if(equal(tag,"Watchdog") && find_in(msg,ml,"Blocked in")) x.wd_blocked++;
        if(find_in(msg,ml,"FATAL EXCEPTION IN SYSTEM PROCESS")) x.ss_fatal++;
        if(find_in(msg,ml,"Making services ready")) {
            x.ready_line=1;
            if(!x.other_done) { x.other_done=1;x.other_ms=ms_now(); }
        }
        if(equal(tag,"ActivityManager")) app_lines(msg,ml);
        if(equal(tag,"ActivityManager") && find_in(msg,ml,"ANR in ")) x.anr++;
    } else if(equal(tag,"AndroidRuntime") && find_in(msg,ml,"FATAL EXCEPTION")) x.app_fatal++;
    if(noisy(tag) && !ss) return;
    if(!(prio>=5 || (prio>=4 && (ss || loud(tag))))) return;
    keep_num(sec%1000);keep_text(".",1);
    { unsigned ms=nsec/1000000;char d[3]={(char)('0'+ms/100),(char)('0'+ms/10%10),(char)('0'+ms%10)};keep_text(d,3); }
    keep_text(" ",1);keep_num((unsigned long)pid);keep_text(" ",1);keep_num(uid);keep_text(" ",1);
    keep_text(&"??VDIWEFS"[prio<9?prio:0],1);keep_text(" ",1);
    keep_text(tag,tl<40?tl:40);keep_text(": ",2);
    while(ml && msg[ml-1]=='\n') ml--;
    keep_text(msg,ml<600?ml:600);
    if(stored<LOG_CAP-1) store[stored++]='\n';
}
static void logd_open(void) {
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return;
    /* No dumpAndClose: everything logd has, then every new entry as it comes. */
    const char cmd[]="stream lids=0,3,4";
    if(writeall(fd,cmd,sizeof(cmd))<0) { s1(close,fd);return; }
    logd_fd=fd;x.logd_ms=ms_now();
}

/* The console and logd's stream until UNTIL; 1 when the console has ended. */
static int drain(uint64_t until) {
    static char spill[65536], entry[5200];
    int eof=0;
    while(now()<until) {
        struct pollfd ready[2]={{(int)console_fd,POLLIN,0},{(int)logd_fd,POLLIN,0}};
        struct timespec tick={0,50000000};
        long n=s5(ppoll,ready,logd_fd>=0?2:1,&tick,0,0);
        if(n<=0) continue;
        if(logd_fd>=0 && (ready[1].revents&(POLLIN|POLLHUP|POLLERR))) {
            long k=s3(read,logd_fd,entry,sizeof(entry)-1);
            if(k>0) { entry[k]=0;logd_entry(entry,k); }
            else if(k!=-EINTR_) { s1(close,logd_fd);logd_fd=-1; }
        }
        if(ready[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            int full=got>=BOOT_CAP-1;
            long k=full?s3(read,console_fd,spill,sizeof(spill)):s3(read,console_fd,boot_out+got,BOOT_CAP-1-got);
            if(k==-EINTR_) continue;
            if(k<=0) { eof=1;break; }
            if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
        }
    }
    boot_out[got]=0;
    return eof;
}

#define COMPLETED "init: processing action (sys.boot_completed=1)"
/* Boot until init has run sys.boot_completed's actions and HOLD_NS more, the deadline, or
 * the end of zygote; the instance is left running. */
static long run_boot(const char *host) {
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
    got=0;
    x.start=now();
    uint64_t deadline=x.start+BOOT_NS, next_try=0;
    size_t scanned=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) break;
        if(ended("zygote")) break;
        if(x.ss_ms<0 && find(SS_CTX)) x.ss_ms=ms_now();
        if(logd_fd<0 && now()>=next_try && now()-x.start>2000000000ULL) {
            logd_open();next_try=now()+1000000000ULL;
        }
        if(x.completed_ms<0) {
            size_t from=scanned>64?scanned-64:0;
            if(find_in(boot_out+from,got-from,COMPLETED)) {
                x.completed_ms=ms_now();
                uint64_t until=now()+HOLD_NS;
                if(until<deadline) deadline=until;
            }
            scanned=got;
        }
    }
    x.boot_ms=ms_now();
    return 0;
}
static void finish(void) {
    /* logd's last entries before the instance goes. */
    drain(now()+SMALL_NS/2);
    if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
    s2(kill,instance_pid,SIGKILL);x.killed=1;
    x.eof=drain(now()+SMALL_NS);
    s1(close,console_fd);
    long w;
    do w=waitfor(instance_pid,&x.status,0); while(w==-EINTR_);
}

/* -- notes ----------------------------------------------------------------------------- */

static char line[60000];
static char *lp;
static void note_begin(const char *check) {
    lp=cat(cat(cat(line,"{\"check\":\""),check),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"");
}
static void note_end(void) { lp=cat(lp,"\"}}\n");writeall(1,line,(size_t)(lp-line)); }
static void put_text(const char *s,size_t n) {
    for(size_t i=0;i<n && lp<line+sizeof(line)-64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *lp++='\\';*lp++=(char)c; }
        else if(c=='\n') { *lp++='\\';*lp++='n'; }
        else *lp++=c<32 || c>126?' ':(char)c;
    }
}
static void put_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *lp++=d[--n];
}
static void next_part(const char *base,unsigned *part) {
    note_end();(*part)++;
    char name[40];char *q=cat(cat(name,base),"_");
    unsigned v=*part;char d[8];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
    while(dn) *q++=d[--dn];
    *q=0;
    note_begin(name);
}
/* The kept logd lines, in parts. */
static void logd_notes(void) {
    unsigned part=0;
    note_begin("m4_05_logd");
    for(size_t i=0;i<stored;) {
        size_t e=i;while(e<stored && store[e]!='\n') e++;
        if(lp>line+sizeof(line)-1400) next_part("m4_05_logd",&part);
        put_text(store+i,e-i);*lp++='\\';*lp++='n';
        i=e+1;
    }
    note_end();
}
/* The service's lines other than cred and sm: each distinct failed call (trace) at most
 * TRACE_REPEATS times, whoever made it; everything else as it is. */
#define TRACE_REPEATS 2
static uint32_t seen_hash[8192];
static uint8_t seen_n[8192];
static int fresh_trace(const char *t,size_t n) {
    const char *body=find_in(t,n,": nr ");
    if(!body) return 1;
    uint32_t h=2166136261u;
    for(const char *c=body;c<t+n;c++) h=(h^(unsigned char)*c)*16777619u;
    if(!h) h=1;
    for(unsigned i=h&8191,k=0;k<8192;i=(i+1)&8191,k++) {
        if(!seen_hash[i]) { seen_hash[i]=h;seen_n[i]=1;return 1; }
        if(seen_hash[i]==h) return seen_n[i]<TRACE_REPEATS?++seen_n[i]:0;
    }
    return 0;
}
static void kernel_notes(void) {
    unsigned part=0;
    note_begin("m4_05_kernel");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *t=find_in(boot_out+i,e-i,"appos-kernel: ");
        if(t && !find_in(boot_out+i,e-i,"appos-kernel: cred ") && !find_in(boot_out+i,e-i,"appos-kernel: sm ")) {
            size_t n=(size_t)(boot_out+e-t);
            int keep=1;
            if(find_in(t,n,"appos-kernel: trace ")) keep=!find_in(t,n,": nr 25 0xffffffff 0x406 ") && fresh_trace(t,n);
            if(keep) {
                if(lp>line+sizeof(line)-600) next_part("m4_05_kernel",&part);
                put_text(t+14,n-14<400?n-14:400);*lp++='\\';*lp++='n';
            }
        }
        i=e+1;
    }
    note_end();
}
/* init's lines and every other console line that is not the service's, in order. */
static void console_notes(void) {
    unsigned part=0;
    note_begin("m4_05_boot_lines");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        if(!find_in(boot_out+i,e-i,"appos-kernel: ") && !find_in(boot_out+i,e-i,"init: Parsing ") &&
           !find_in(boot_out+i,e-i,"init: Command '") && !find_in(boot_out+i,e-i,"init: processing action")) {
            if(lp>line+sizeof(line)-600) next_part("m4_05_boot_lines",&part);
            size_t len=e-i;if(len>220) len=220;
            put_text(boot_out+i,len);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    note_end();
    note_begin("m4_05_console_tail");
    size_t from=got>3000?got-3000:0;
    put_text(boot_out+from,got-from);
    note_end();
}
static void put_kv(const char *k,long v) {
    *lp++=',';*lp++='"';lp=cat(lp,k);*lp++='"';*lp++=':';
    if(v<0) { *lp++='-';v=-v; }
    put_num((unsigned long)v);
}
static void summary(const struct ss *s,const long *alive) {
    lp=cat(line,"{\"check\":\"m4_05_boot\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    put_num((unsigned long)x.status);
    put_kv("ms",x.boot_ms);put_kv("ss_ms",x.ss_ms);put_kv("logd_ms",x.logd_ms);
    put_kv("other_ms",x.other_ms);for(unsigned i=0;i<NPHASES;i++) {
        char k[24];char *q=cat(k,"phase");
        { char d[8];unsigned n=0;unsigned v=PHASES[i];do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *q++=d[--n]; }
        cat(q,"_ms")[0]=0;put_kv(k,phase_ms[i]);
    }
    put_kv("boot_completed_ms",x.completed_ms);put_kv("boot_completed",x.completed_ms>=0);
    put_kv("phase_max",x.phase_max);put_kv("other_done",x.other_done);put_kv("ready_line",x.ready_line);
    put_kv("ss_pid",s->tid);put_kv("ss_tids",s->tids);put_kv("alive",x.alive);
    for(unsigned i=0;i<NAPPS;i++) {
        char k[48];char *q=cat(k,i?"launcher":"systemui");
        cat(q,"_starts")[0]=0;put_kv(k,apps[i].starts);
        cat(q,"_pid")[0]=0;put_kv(k,apps[i].pid);
        cat(q,"_ms")[0]=0;put_kv(k,apps[i].start_ms);
        cat(q,"_died")[0]=0;put_kv(k,apps[i].died);
        cat(q,"_alive")[0]=0;put_kv(k,alive[i]);
    }
    put_kv("start_procs",x.start_procs);put_kv("procs_died",x.died);put_kv("anr",x.anr);
    put_kv("watchdog_blocked",x.wd_blocked);put_kv("ss_fatal",x.ss_fatal);put_kv("app_fatal",x.app_fatal);
    put_kv("zygote_starts",starts("zygote"));
    /* Started only when something needs them: seen or not, never asserted. */
    put_kv("webview_zygote_creds",count("current u:r:webview_zygote:s0"));put_kv("app_zygote_creds",count("current u:r:app_zygote:s0"));
    put_kv("log_entries",(long)x.log_entries);put_kv("log_kept",(long)stored);put_kv("log_dropped",(long)store_dropped);
    put_kv("console_bytes",(long)got);put_kv("console_dropped",(long)dropped);
    lp=cat(lp,"}}\n");
    writeall(1,line,(size_t)(lp-line));
}

/* -- the case -------------------------------------------------------------------------- */

static int boot_checks(const char *host) {
    x.ss_ms=x.other_ms=x.completed_ms=x.logd_ms=-1;
    for(unsigned i=0;i<NPHASES;i++) phase_ms[i]=-1;
    CHECK(1,!fresh_data());
    CHECK(2,!run_boot(host));
    struct ss s;
    int have_ss=find_ss(&s);
    x.alive=have_ss && s.host>0 && s2(kill,s.host,0)==0;
    long alive[NAPPS];
    for(unsigned i=0;i<NAPPS;i++) alive[i]=apps[i].pid>0 && !apps[i].died && s2(kill,host_of(apps[i].pid),0)==0;
    finish();
    summary(&s,alive);
    logd_notes();
    kernel_notes();
    console_notes();
    /* zygote64 came up once, and nothing ended it; one system_server, still there. */
    CHECK(3,starts("zygote")==1);
    CHECK(4,!ended("zygote"));
    CHECK(5,have_ss && s.tids==1);
    CHECK(6,x.alive);
    CHECK(7,!x.ss_fatal);
    CHECK(8,!x.wd_blocked);
    /* startOtherServices over, then every phase to PHASE_BOOT_COMPLETED and init's actions. */
    CHECK(9,x.other_done);
    CHECK(10,x.phase_max>=1000);
    CHECK(11,x.completed_ms>=0);
    /* SystemUI and the Launcher, each started once and still there. */
    for(unsigned i=0;i<NAPPS;i++) {
        CHECK(20+(int)i,apps[i].starts==1);
        CHECK(30+(int)i,alive[i]);
    }
    CHECK(12,starts("lmkd")==1 && !ended("lmkd"));
    CHECK(13,!find("InitFatalReboot") && !find("reboot,"));
    CHECK(14,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE_TIMEOUT(m4_05_boot,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=boot_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
