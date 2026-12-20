/* M5-13 (P0-10b): the guest at the Launcher, then five minutes with nothing killed.
 *
 *   m5_13_boot     a keeper process boots the real init with APPOS_GFX_HOST and holds it
 *   m5_13_hold_a   the first half of the hold (HOLD_MS / 2)
 *   m5_13_hold_b   the second half; then the keeper stops the instance and reports
 *
 * Android's Phantom Process Killer (PhantomProcessList.trimPhantomProcessesIfNecessary)
 * kills an App's child processes past 32 (all Apps together), the App's own setting being
 * the host's "Disable child process restrictions". With it on, G2 saw 14 guest core
 * processes go at once about 178 s into an idle desktop (research/evidence/g2/REPORT.md).
 * The case decides nothing about the host's setting: it is the guest's view of whether
 * anything was killed, for runs in the setting the card names (research/m5/p0-10b/).
 *
 * Boot plus five minutes is past a case's 300 s (tests/runner.h), so the instance belongs
 * to a keeper the first case forks: the keeper boots as m4_01_launcher does (fresh /data,
 * APPOS_HOST_ROOT=1 for the guest's logd), reads the console and logd's stream, counts the
 * App's processes every SAMPLE_NS, and writes what it has seen to
 * m5_13/state once a second. The cases only read that file; the last one asks the keeper
 * to stop (m5_13/stop). The keeper gives up by itself after KEEPER_NS, so a run cut short
 * leaves nothing behind for long. What success looks like:
 *   boot     sys.boot_completed=1 on the console and the Launcher displayed or focused
 *            (logd), within BOOT_NS; more than PPK_CAP processes then, or the run could
 *            not tell a trim from nothing.
 *   hold     HOLD_MS from then: the instance never ended; the process count never at or
 *            under PPK_CAP; no core init service (CORE below) "received signal 9" that
 *            init had not sent itself ("Sending signal 9 to service"); no FATAL EXCEPTION in
 *            system_server; neither com.android.systemui nor com.android.launcher3 "has
 *            died"; logd still answers a new connection at the end; the instance ends
 *            by the keeper's SIGKILL.
 * The count is what PhantomProcessList counts, the uid's processes other than the App's
 * own: here the pids /proc lists, which under hidepid are this uid's. The list that class
 * reads, the App's cgroup.procs, is closed to untrusted_app (avc denied, cgroup_v2), and
 * /proc/<pid>/stat of the instance's processes was readable in some runs and ENOENT in
 * others (M5-13), so the ones that started with the instance and could be read are beside
 * it for the notes only (readable_*).
 * The guest kills processes of its own: init stops services with SIGKILL, idmap2d goes, and
 * AMS kills an App that does not answer (com.android.bluetooth here, an "Untracked pid" for
 * init). Those are counted for the notes, never failed on.
 * The host's own record (ActivityManager's "Killing PhantomProcessRecord") is not readable
 * from the App; the card's runs take it with adb beside this case.
 *
 * Only by its own prefix: under `all` (or `m5`) the cases say so and pass, since the hold
 * alone is five minutes and m4_01 / m4_05 boot the same instance there. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CASE_S 300
#define CONSOLE_CAP (8U<<20)
#define LOG_CAP (2U<<20)
#define HITS_CAP (256U<<10)
/* sys.boot_completed and the Launcher by then (m4_01_launcher's figure). */
#define BOOT_NS 225000000000ULL
/* After both: the Launcher's first frames and the logd burst of boot_completed. */
#define SETTLE_NS 8000000000ULL
#define HOLD_MS 300000L
#define HALF_MS (HOLD_MS/2)
/* Boot, settle, the hold, and the cases' own slack: then the keeper stops by itself. */
#define KEEPER_NS (BOOT_NS+SETTLE_NS+(uint64_t)HOLD_MS*1000000ULL+120000000000ULL)
#define SAMPLE_NS 2000000000ULL
#define STATE_NS 1000000000ULL
/* PhantomProcessList's default max_phantom_processes. */
#define PPK_CAP 32
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define TAG_INPUT_FOCUS 62001
#define LOG_ID_EVENTS 2
#define DIR_ "m5_13"
#define STATE DIR_ "/state"
#define STATE_TMP DIR_ "/state.tmp"
#define STOP DIR_ "/stop"
#define LOGD_TXT DIR_ "/logd.txt"
#define HITS_TXT DIR_ "/console.txt"

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static char *cat(char *p,const char *s) { while(*s) *p++=*s++; return p; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?0UL-(unsigned long)v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static long parse_num(const char *s) {
    long n=0;int any=0,neg=0;
    if(*s=='-') { neg=1;s++; }
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    return any?(neg?-n:n):-1;
}
static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}
/* The run's case prefix: the hold runs only when it names this card. */
static int own_run(const struct boot_info *b) {
    if(b->argc<2) return 0;
    const char *p=b->argv[1],*want="m5_13";
    while(*want) if(*p++!=*want++) return 0;
    return 1;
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
static long write_file(const char *path,const char *s,size_t n) {
    long fd=s4(openat,AT_FDCWD_,path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0) return fd;
    long r=writeall((int)fd,s,n);
    s1(close,fd);
    return r<0?r:0;
}

/* -- /proc: the uid's processes ----------------------------------------------------------- */

/* starttime of a live process (not a zombie), or -1. */
static long start_ticks(long pid) {
    char path[48],stat[1024];
    cat(num(cat(path,"/proc/"),pid),"/stat");
    long n=readfile(path,stat,sizeof(stat));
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
/* The test loader's own processes (the runner, the cases) are not the instance's. */
static int test_loader(long pid) {
    char path[48],exe[512];
    cat(num(cat(path,"/proc/"),pid),"/exe");
    long n=s4(readlinkat,AT_FDCWD_,path,exe,sizeof(exe)-1);
    if(n<0) return 0;
    exe[n]=0;
    return find_in(exe,(size_t)n,"libapposloader-test")!=0;
}
/* The App's own process: /proc/self/cgroup's ".../pid_<App>", or -1. */
static long app_pid_of(void) {
    static char text[2048];
    long n=readfile("/proc/self/cgroup",text,sizeof(text));
    const char *p=n>0?find_in(text,(size_t)n,"/pid_"):0;
    return p?parse_num(p+5):-1;
}
/* The pids /proc lists other than APP; *READABLE, those that started at or after SINCE and
 * are not the test loader's, as far as /proc lets them be read. */
static long count_procs(long app,long since,long *readable) {
    static char dents[65536];
    long d=s4(openat,AT_FDCWD_,"/proc",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if(d<0) return -1;
    long listed=0,seen_app=0,after=0;
    for(;;) {
        long r=s3(getdents64,d,dents,sizeof(dents));
        if(r<=0) break;
        for(long i=0;i<r;) {
            const char *name=dents+i+19;unsigned short rec;memcpy(&rec,dents+i+16,2);i+=rec;
            long v=0;int ok=*name!=0;
            for(const char *c=name;*c;c++) { if(*c<'0' || *c>'9') { ok=0;break; } v=v*10+(*c-'0'); }
            if(!ok) continue;
            if(v==app) { seen_app=1;continue; }
            listed++;
            if(since>=0 && start_ticks(v)>=since && !test_loader(v)) after++;
        }
    }
    s1(close,d);
    *readable=after;
    /* The App is always listed: without its pid, one of the listed is it. */
    return seen_app?listed:listed-1;
}

/* -- the guest's sockets: systems/aosp34-arm64-r04/tmpfs/<pid>/<n>/socket/NAME ------------------------------- */

static long guest_socket(const char *name,int type) {
    static char dirs[4096],subs[4096];
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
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
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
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

/* -- the keeper ----------------------------------------------------------------------------- */

/* phase: 0 booting, 1 holding (ready), 3 ended. reason: 0 none, 1 stopped by m5_13_hold_b,
 * 2 boot timed out, 3 the instance ended by itself, 4 the keeper's own deadline. */
struct keep {
    long phase, reason, completed_ms, displayed_ms, focus_ms, ready_ms, hold_ms;
    long procs_ready, procs_now, procs_min, procs_max, procs_end, samples;
    long sig9_boot, sig9_hold, core_sig9_hold, untracked_hold, ss_fatal, launcher_died, systemui_died;
    long logd_ms, logd_lost, logd_reopen, logd_end, log_entries, alive, status, killed;
    long ended_ms, keeper_ms, console_bytes, since_ticks, app_pid, readable_ready, readable_now,
         readable_min, readable_end;
    uint64_t start;
};
#define KEEP_FIELDS 37
_Static_assert(offsetof(struct keep,start)==KEEP_FIELDS*sizeof(long),"struct keep: longs, then start");
static struct keep k;
static long instance_pid=-1, console_fd=-1, logd_fd=-1, since=-1;
static char console[CONSOLE_CAP];
static size_t got, line_from;
static char store[LOG_CAP];
static size_t stored;
static char hits[HITS_CAP];
static size_t hit_n;
static long ms_now(void) { return (long)((now()-k.start)/1000000); }
static int holding(void) { return k.phase==1; }

static void keep_bytes(char *buf,size_t cap,size_t *n,const char *s,size_t len) {
    for(size_t i=0;i<len && *n<cap-1;i++) {
        unsigned char c=(unsigned char)s[i];
        buf[(*n)++]=c<32 || c>126?' ':(char)c;
    }
}
static void keep_line(char *buf,size_t cap,size_t *n,long ms,const char *tag,size_t tl,const char *msg,size_t ml) {
    char d[24];char *e=num(d,ms);keep_bytes(buf,cap,n,d,(size_t)(e-d));keep_bytes(buf,cap,n," ",1);
    if(tag) { keep_bytes(buf,cap,n,tag,tl<40?tl:40);keep_bytes(buf,cap,n,": ",2); }
    while(ml && (msg[ml-1]=='\n' || !msg[ml-1])) ml--;
    keep_bytes(buf,cap,n,msg,ml<400?ml:400);
    if(*n<cap-1) buf[(*n)++]='\n';
}
static void text_entry(const char *tag,size_t tl,const char *msg,size_t ml,unsigned prio) {
    int keep=prio>=6;
    if(equal(tag,"ActivityTaskManager") && find_in(msg,ml,"Displayed com.android.launcher3/")) {
        if(k.displayed_ms<0) k.displayed_ms=ms_now();
        keep=1;
    }
    if(find_in(msg,ml,"FATAL EXCEPTION IN SYSTEM PROCESS")) { if(holding()) k.ss_fatal++;keep=1; }
    if(equal(tag,"ActivityManager") && find_in(msg,ml,"has died")) {
        if(holding() && find_in(msg,ml,"Process com.android.launcher3 ")) k.launcher_died++;
        if(holding() && find_in(msg,ml,"Process com.android.systemui ")) k.systemui_died++;
        keep=1;
    }
    if(keep) keep_line(store,LOG_CAP,&stored,ms_now(),tag,tl,msg,ml);
}
static void event_entry(const char *pay,size_t len) {
    if(len<4) return;
    uint32_t tag;memcpy(&tag,pay,4);
    if(tag!=TAG_INPUT_FOCUS) return;
    if(find_in(pay+4,len-4,"launcher3") && find_in(pay+4,len-4,"ntering") && k.focus_ms<0) k.focus_ms=ms_now();
    keep_line(store,LOG_CAP,&stored,ms_now(),"input_focus",11,pay+4,len-4);
}
static void logd_entry(const char *entry,long n) {
    uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
    if(hdr<24 || (long)hdr+len>n || len<1) return;
    k.log_entries++;
    uint32_t lid;memcpy(&lid,entry+20,4);
    const char *pay=entry+hdr;
    if(lid==LOG_ID_EVENTS) { event_entry(pay,len);return; }
    if(len<3) return;
    unsigned prio=(unsigned char)pay[0];
    const char *tag=pay+1;size_t tl=slen(tag);
    if(1+tl+1>len) return;
    const char *msg=tag+tl+1;
    text_entry(tag,tl,msg,slen(msg),prio);
}
static void logd_open(void) {
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return;
    /* tail=1 on a reopen: what was read before is not read again. */
    const char *cmd=k.logd_ms<0?"stream lids=0,2,3,4":"stream lids=0,2,3,4 tail=1";
    if(writeall((int)fd,cmd,slen(cmd)+1)<0) { s1(close,fd);return; }
    logd_fd=fd;
    if(k.logd_ms<0) k.logd_ms=ms_now(); else k.logd_reopen++;
}
/* The long-running daemons a guest does not come back from (G2 saw the Phantom Process
 * Killer take init, zygote64, servicemanager, vold, netd and the HALs at once). */
static int core(const char *name,size_t n) {
    static const char *const names[]={"zygote","zygote_secondary","servicemanager","hwservicemanager",
        "vndservicemanager","surfaceflinger","logd","lmkd","vold","netd","ueventd","statsd","keystore2",
        "installd","tombstoned","adbd"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);i++) if(slen(names[i])==n && same(names[i],name,n)) return 1;
    return 0;
}
/* The services init itself sent SIGKILL to and has not seen end yet. */
static char sent[16][48];
static unsigned sent_n;
/* NAME from "...'NAME'..." after MARK, or 0. */
static const char *quoted_after(const char *l,size_t n,const char *mark,size_t *len) {
    const char *m=find_in(l,n,mark);if(!m) return 0;
    const char *s=m+slen(mark),*e=s;
    while(e<l+n && *e!='\'') e++;
    if(e>=l+n || e-s>=47) return 0;
    *len=(size_t)(e-s);return s;
}
static int take_sent(const char *name,size_t n) {
    for(unsigned i=0;i<sent_n && i<16;i++) if(slen(sent[i])==n && same(sent[i],name,n)) { sent[i][0]=0;return 1; }
    return 0;
}
/* init's lines about its services, as the console shows them. */
static void console_lines(void) {
    for(;;) {
        size_t e=line_from;while(e<got && console[e]!='\n') e++;
        if(e>=got) return;
        const char *l=console+line_from;size_t n=e-line_from;
        size_t nl;const char *name;
        if((name=quoted_after(l,n,"init: Sending signal 9 to service '",&nl))) {
            memcpy(sent[sent_n%16],name,nl);sent[sent_n%16][nl]=0;sent_n++;
            keep_line(hits,HITS_CAP,&hit_n,ms_now(),0,0,l,n);
        } else if(find_in(l,n,"received signal")) {
            if(find_in(l,n,"received signal 9")) {
                if(find_in(l,n,"init: Untracked pid")) { if(holding()) k.untracked_hold++; }
                else if((name=quoted_after(l,n,"init: Service '",&nl)) && !take_sent(name,nl)) {
                    if(holding()) { k.sig9_hold++;if(core(name,nl)) k.core_sig9_hold++; }
                    else k.sig9_boot++;
                }
            }
            keep_line(hits,HITS_CAP,&hit_n,ms_now(),0,0,l,n);
        } else if(find_in(l,n,"init: Service '") || find_in(l,n,"init: Sending signal") ||
                  find_in(l,n,"sys.boot_completed=1")) {
            keep_line(hits,HITS_CAP,&hit_n,ms_now(),0,0,l,n);
        }
        if(k.completed_ms<0 && find_in(l,n,"init: processing action (sys.boot_completed=1)")) k.completed_ms=ms_now();
        line_from=e+1;
    }
}
/* The console and logd's stream until UNTIL; 1 when the console has ended. */
static int drain(uint64_t until) {
    static char spill[65536], entry[5200];
    while(now()<until) {
        struct pollfd ready[2]={{(int)console_fd,POLLIN,0},{(int)logd_fd,POLLIN,0}};
        struct timespec tick={0,50000000};
        long n=s5(ppoll,ready,logd_fd>=0?2:1,&tick,0,0);
        if(n<=0) continue;
        if(logd_fd>=0 && (ready[1].revents&(POLLIN|POLLHUP|POLLERR))) {
            long r=s3(read,logd_fd,entry,sizeof(entry)-1);
            if(r>0) { entry[r]=0;logd_entry(entry,r); }
            else if(r!=-EINTR_) { s1(close,logd_fd);logd_fd=-1;if(holding()) k.logd_lost++; }
        }
        if(ready[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            int full=got>=CONSOLE_CAP-1;
            long r=full?s3(read,console_fd,spill,sizeof(spill)):s3(read,console_fd,console+got,CONSOLE_CAP-1-got);
            if(r==-EINTR_) continue;
            if(r<=0) return 1;
            k.console_bytes+=r;
            if(!full) { got+=(size_t)r;console_lines(); }
        }
    }
    return 0;
}
static long start_instance(const char *host) {
    static char loader[1024], env_host[128]="APPOS_GFX_HOST=";
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    size_t n=slen(host);if(n>100) return -EINVAL;
    memcpy(env_host+15,host,n+1);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,"APPOS_HOST_ROOT=1",0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    instance_pid=pid;console_fd=p[0];
    return 0;
}
static char sbuf[4096];
static void write_state(void) {
    k.keeper_ms=ms_now();
    if(k.phase==1) k.hold_ms=k.keeper_ms-k.ready_ms;
    static const char *const names[]={"phase","reason","completed_ms","displayed_ms","focus_ms",
        "ready_ms","hold_ms","procs_ready","procs_now","procs_min","procs_max","procs_end","samples",
        "sig9_boot","sig9_hold","core_sig9_hold","untracked_hold","ss_fatal","launcher_died","systemui_died","logd_ms",
        "logd_lost","logd_reopen","logd_end","log_entries","alive","status","killed","ended_ms",
        "keeper_ms","console_bytes","since_ticks","app_pid","readable_ready","readable_now","readable_min","readable_end"};
    _Static_assert(sizeof(names)/sizeof(names[0])==KEEP_FIELDS,"a name for each field");
    const long *v=&k.phase;
    char *p=sbuf;*p++='\n';
    for(unsigned i=0;i<KEEP_FIELDS;i++) { p=cat(cat(p,names[i]),"=");p=num(p,v[i]);*p++='\n'; }
    if(!write_file(STATE_TMP,sbuf,(size_t)(p-sbuf)))
        s5(renameat2,AT_FDCWD_,STATE_TMP,AT_FDCWD_,STATE,0);
}
static void sample(void) {
    long readable=-1, n=count_procs(k.app_pid,since,&readable);
    if(n<0) return;
    k.procs_now=n;k.readable_now=readable;k.samples++;
    if(n>k.procs_max) k.procs_max=n;
    if(holding() && (k.procs_min<0 || n<k.procs_min)) k.procs_min=n;
    if(holding() && (k.readable_min<0 || readable<k.readable_min)) k.readable_min=readable;
}
static __attribute__((noreturn)) void keeper(const char *host) {
    long nul=s4(openat,AT_FDCWD_,"/dev/null",O_RDWR|O_CLOEXEC,0);
    if(nul>=0) { s3(dup3,nul,0,0);s3(dup3,nul,1,0);s3(dup3,nul,2,0); }
    long *v=&k.phase;for(unsigned i=0;i<KEEP_FIELDS;i++) v[i]=-1;
    k.phase=0;k.reason=0;k.samples=0;k.sig9_boot=k.sig9_hold=k.core_sig9_hold=k.untracked_hold=0;
    k.ss_fatal=k.launcher_died=k.systemui_died=k.logd_lost=k.logd_reopen=k.log_entries=0;
    k.console_bytes=0;k.killed=0;k.alive=0;
    k.start=now();
    write_state();
    if(start_instance(host)) { k.phase=3;k.reason=3;write_state();die(1); }
    since=start_ticks(instance_pid);
    k.since_ticks=since;k.app_pid=app_pid_of();
    k.alive=1;
    uint64_t next_logd=0,next_sample=0,next_state=0,ready_at=0;
    int reaped=0;
    for(;;) {
        int eof=drain(now()+200000000ULL);
        int status=0;
        if(waitfor(instance_pid,&status,WNOHANG)==instance_pid) { k.status=status;reaped=1;k.reason=3;break; }
        if(eof) { k.reason=3;break; }
        uint64_t t=now();
        if(logd_fd<0 && t>=next_logd && t-k.start>2000000000ULL) { logd_open();next_logd=t+1000000000ULL; }
        if(k.phase==0 && !ready_at && k.completed_ms>=0 && (k.displayed_ms>=0 || k.focus_ms>=0)) ready_at=t+SETTLE_NS;
        if(k.phase==0 && ready_at && t>=ready_at) {
            k.phase=1;k.ready_ms=ms_now();sample();k.procs_ready=k.procs_now;k.procs_min=k.procs_now;
            k.readable_ready=k.readable_now;k.readable_min=k.readable_now;
        }
        if(k.phase==0 && !ready_at && t-k.start>BOOT_NS) { k.reason=2;break; }
        if(t>=next_sample) { sample();next_sample=t+SAMPLE_NS; }
        if(t-k.start>KEEPER_NS) { k.reason=4;break; }
        if(!s3(faccessat,AT_FDCWD_,STOP,0)) { k.reason=1;break; }
        if(t>=next_state) { write_state();next_state=t+STATE_NS; }
    }
    if(k.phase==1) k.hold_ms=ms_now()-k.ready_ms;
    if(k.reason!=3) {
        /* Still up: logd answers a new connection, and the count once more, before the kill. */
        long fd=guest_socket("logdr",SOCK_SEQPACKET_);
        k.logd_end=fd>=0;if(fd>=0) s1(close,fd);
        long readable=-1, n=count_procs(k.app_pid,since,&readable);
        k.procs_end=n;k.readable_end=readable;
        if(n>=0 && k.phase==1 && n<k.procs_min) k.procs_min=n;
        drain(now()+1000000000ULL);
        if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
        s2(kill,instance_pid,SIGKILL);k.killed=1;
        drain(now()+1000000000ULL);
        long w;int status=0;
        do w=waitfor(instance_pid,&status,0); while(w==-EINTR_);
        k.status=status;
    } else {
        /* Ended by itself: its status, or (console closed, still not gone after 5 s) a kill. */
        if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
        uint64_t end=now()+5000000000ULL;
        while(!reaped && now()<end) {
            int status=0;
            if(waitfor(instance_pid,&status,WNOHANG)==instance_pid) { k.status=status;reaped=1; }
            else pause_ns(100000000ULL);
        }
        if(!reaped) {
            s2(kill,instance_pid,SIGKILL);k.killed=2;
            long w;int status=0;
            do w=waitfor(instance_pid,&status,0); while(w==-EINTR_);
            k.status=status;
        }
        k.logd_end=0;
    }
    k.alive=0;
    s1(close,console_fd);
    k.ended_ms=ms_now();
    write_file(LOGD_TXT,store,stored);
    /* The console's last 3000 bytes after init's lines about its services. */
    size_t from=got>3000?got-3000:0;
    keep_bytes(hits,HITS_CAP,&hit_n,"--- tail\n",9);
    keep_bytes(hits,HITS_CAP,&hit_n,console+from,got-from);
    write_file(HITS_TXT,hits,hit_n);
    k.phase=3;
    write_state();
    die(0);
}

/* -- the cases: m5_13/state ------------------------------------------------------------------ */

static char state[4096];
static long state_len;
static long read_state(void) { state_len=readfile(STATE,state,sizeof(state));return state_len; }
static long st(const char *key) {
    char pat[48];char *p=cat(cat(cat(pat,"\n"),key),"=");*p=0;
    const char *s=state_len>0?find_in(state,(size_t)state_len,pat):0;
    return s?parse_num(s+slen(pat)):-1;
}
/* Until the hold reaches MS or the keeper has ended, at most WAIT_NS. */
static void wait_hold(long ms,uint64_t wait_ns) {
    uint64_t end=now()+wait_ns;
    while(now()<end) {
        if(read_state()>0 && (st("phase")==3 || (st("phase")==1 && st("hold_ms")>=ms))) return;
        pause_ns(500000000ULL);
    }
    read_state();
}
static void stop_keeper(void) {
    write_file(STOP,"stop\n",5);
    uint64_t end=now()+30000000000ULL;
    while(now()<end) {
        if(read_state()>0 && st("phase")==3) return;
        pause_ns(250000000ULL);
    }
}

static char line[70000];
static char *lp;
static void put_text(const char *s,size_t n) {
    for(size_t i=0;i<n && lp<line+sizeof(line)-64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *lp++='\\';*lp++=(char)c; }
        else if(c=='\n') { *lp++='\\';*lp++='n'; }
        else *lp++=c<32 || c>126?' ':(char)c;
    }
}
static void note(const char *check,const char *text,size_t n) {
    lp=cat(cat(cat(line,"{\"check\":\""),check),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"");
    put_text(text,n);
    lp=cat(lp,"\"}}\n");
    writeall(1,line,(size_t)(lp-line));
}
static void note_state(const char *check) { note(check,state,state_len>0?(size_t)state_len:0); }
/* A file as notes of at most CHUNK bytes each, cut at line ends: CHECK, CHECK_1, ... */
#define CHUNK 50000
static void note_file(const char *check,const char *path) {
    static char text[LOG_CAP];
    long n=readfile(path,text,sizeof(text));
    if(n<0) { note(check,"missing",7);return; }
    if(!n) { note(check,"",0);return; }
    unsigned part=0;
    for(long i=0;i<n;part++) {
        long e=i+CHUNK<n?i+CHUNK:n;
        while(e<n && e>i && text[e-1]!='\n') e--;
        if(e==i) e=i+CHUNK<n?i+CHUNK:n;
        char name[48];char *q=cat(name,check);
        if(part) { q=cat(q,"_");q=num(q,part); }
        *q=0;
        note(name,text+i,(size_t)(e-i));
        i=e;
    }
}
static void skipped(const char *check) {
    static const char why[]="skipped: the hold runs only by its own prefix (device-run.sh <serial> <label> m5_13)";
    note(check,why,sizeof(why)-1);
}

CASE_TIMEOUT(m5_13_boot,CASE_S) {
    if(on_x86()) return 0;
    if(!own_run(boot)) { skipped("m5_13_boot");return 0; }
    const char *host=gfx_host(boot);
    CHECK(80,host);
    s3(mkdirat,AT_FDCWD_,DIR_,0700);
    s3(unlinkat,AT_FDCWD_,STATE,0);s3(unlinkat,AT_FDCWD_,STOP,0);
    s3(unlinkat,AT_FDCWD_,LOGD_TXT,0);s3(unlinkat,AT_FDCWD_,HITS_TXT,0);
    CHECK(1,!fresh_data());
    long pid=forkproc();
    CHECK(2,pid>=0);
    if(!pid) { s0(setsid);keeper(host); }
    /* The keeper is this case's child until the case ends; then it is the runner's. */
    uint64_t end=now()+BOOT_NS+SETTLE_NS+20000000000ULL;
    while(now()<end) {
        if(read_state()>0 && st("phase")>=1) break;
        pause_ns(500000000ULL);
    }
    read_state();
    note_state("m5_13_boot");
    if(st("phase")!=1) {
        stop_keeper();read_state();note_state("m5_13_boot_end");
        note_file("m5_13_console",HITS_TXT);note_file("m5_13_logd",LOGD_TXT);
        fresh_data();
        CHECK(3,st("completed_ms")>=0);
        CHECK(4,st("displayed_ms")>=0 || st("focus_ms")>=0);
        return 5;
    }
    /* Fewer than PPK_CAP + 1 and a trim could not be told from nothing. */
    CHECK(6,st("procs_ready")>PPK_CAP);
    return 0;
}
CASE_TIMEOUT(m5_13_hold_a,CASE_S) {
    if(on_x86()) return 0;
    if(!own_run(boot)) { skipped("m5_13_hold_a");return 0; }
    wait_hold(HALF_MS,(uint64_t)(HALF_MS+60000)*1000000ULL);
    note_state("m5_13_hold_a");
    CHECK(1,state_len>0);
    CHECK(2,st("phase")==1 && st("alive")==1);
    CHECK(3,st("hold_ms")>=HALF_MS);
    CHECK(4,st("procs_min")>PPK_CAP);
    CHECK(5,st("core_sig9_hold")==0);
    CHECK(6,st("ss_fatal")==0 && st("launcher_died")==0 && st("systemui_died")==0);
    return 0;
}
CASE_TIMEOUT(m5_13_hold_b,CASE_S) {
    if(on_x86()) return 0;
    if(!own_run(boot)) { skipped("m5_13_hold_b");return 0; }
    wait_hold(HOLD_MS,(uint64_t)(HALF_MS+60000)*1000000ULL);
    long held=st("hold_ms"), phase=st("phase");
    if(state_len>0 && phase!=3) stop_keeper();
    read_state();
    note_state("m5_13_hold_b");
    note_file("m5_13_console",HITS_TXT);
    note_file("m5_13_logd",LOGD_TXT);
    long clean=fresh_data();
    CHECK(1,state_len>0 && st("phase")==3);
    /* Stopped by this case, not ended by itself or by a deadline. */
    CHECK(2,phase==1 && st("reason")==1);
    CHECK(3,held>=HOLD_MS);
    CHECK(4,st("procs_min")>PPK_CAP && st("procs_end")>PPK_CAP);
    CHECK(5,st("core_sig9_hold")==0);
    CHECK(6,st("ss_fatal")==0 && st("launcher_died")==0 && st("systemui_died")==0);
    CHECK(7,st("logd_end")==1);
    long status=st("status");
    CHECK(8,st("killed")==1 && (status&127)==SIGKILL);
    CHECK(9,!clean);
    return 0;
}
