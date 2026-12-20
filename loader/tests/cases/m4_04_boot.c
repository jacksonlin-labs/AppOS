/* M4-04: a cold boot and a warm one held well past sys.boot_completed, with nothing
 * crashing over and over.
 *
 *   m4_04_coldboot   a fresh /data: first boot, its dexopt and setup (device only)
 *   m4_04_warmboot   the /data the cold boot left: the second boot (device only)
 *
 * Each boots `/init @boot /system/bin/init selinux_setup` with the App's display, as the
 * App does: neither APPOS_HOST_ROOT nor APPOS_TRACE (a release build has neither, M4-06),
 * so every judgement here stands on what a release instance shows too:
 *   the console      init's lines (kmsg): starts, exits and how, sys.boot_completed,
 *                    "updatable components ... exited 4 times", a fatal reboot; the
 *                    service's own lines (a Rust panic).
 *   guest /data      as the host holds it: /data/tombstones (crash_dump through
 *                    tombstoned), /data/system/dropbox (what AMS and BootReceiver filed).
 * After boot_completed the instance runs HOLD_S more, then the checks: zygote started
 * once and never ended (system_server never died: zygote follows it), and nothing
 * filed a system_server crash, watchdog or restart; no critical
 * service ended; no service ended abnormally (a signal, or a non-zero status) more than
 * once; no UPDATABLE_CRASHING; no service panic; no process with more than two
 * tombstones, none in the hold's last minute (CR M4-04-3); and if anything
 * crashed, its tombstone is on /data. The warm boot also wants the cold boot's /data.
 *
 * Diagnosis only: files/m4_04_diag (device-run APPOS_M4_04_DIAG=1) boots with both
 * switches and streams the guest's logd into notes; the checks stay the same. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (24U<<20)
#define LOG_CAP (6U<<20)
#define CASE_S 300
/* Pixel 5 reaches boot_completed in 41-62 s from a fresh /data (M4-05/M4-01): with the
 * hold that leaves this much for a slow boot, and 25 s for the notes after. */
#define BOOT_NS 270000000000ULL
#define HOLD_S 120
#define HOLD_NS ((uint64_t)HOLD_S*1000000000ULL)
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define O_DIRECTORY_ 0200000

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int diag(void) { return s3(faccessat,AT_FDCWD_,"m4_04_diag",0)==0; }

static char boot_out[BOOT_CAP];
static size_t got;
/* The host's /proc cannot say how many system_servers there are: hidepid=2 hides a
 * non-dumpable process from the App, and every guest process is one. */
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static const char *find(const char *t) { return find_in(boot_out,got,t); }
static unsigned count_in(const char *hay,size_t n,const char *t) {
    unsigned k=0;size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) k++;
    return k;
}
static unsigned count(const char *t) { return count_in(boot_out,got,t); }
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

/* -- logd, diagnosis only (m4_05_boot's stream reader) ---------------------------------- */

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

static char store[LOG_CAP];
static size_t stored, store_dropped;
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
static unsigned long log_entries;
/* Warnings and worse, from everyone: what crashed, and why. */
static void logd_entry(const char *entry,long k) {
    uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
    if(hdr<20 || (long)hdr+len>k || len<3) return;
    log_entries++;
    int32_t pid;uint32_t sec,nsec;memcpy(&pid,entry+4,4);memcpy(&sec,entry+12,4);memcpy(&nsec,entry+16,4);
    uint32_t uid=0;if(hdr>=28) memcpy(&uid,entry+24,4);
    const char *pay=entry+hdr;
    unsigned prio=(unsigned char)pay[0];
    const char *tag=pay+1;size_t tl=slen(tag);
    if(1+tl+1>len) return;
    const char *msg=tag+tl+1;size_t ml=slen(msg);
    int am=equal(tag,"ActivityManager") && (find_in(msg,ml,"Start proc ") || find_in(msg,ml,"has died") ||
                                           find_in(msg,ml,"crash") || find_in(msg,ml,"Low on memory"));
    if(prio<5 && !am && !equal(tag,"DEBUG") && !equal(tag,"lowmemorykiller")) return;
    keep_num(sec%1000);keep_text(".",1);
    { unsigned ms=nsec/1000000;char d[3]={(char)('0'+ms/100),(char)('0'+ms/10%10),(char)('0'+ms%10)};keep_text(d,3); }
    keep_text(" ",1);keep_num((unsigned long)pid);keep_text(" ",1);keep_num(uid);keep_text(" ",1);
    keep_text(&"??VDIWEFS"[prio<9?prio:0],1);keep_text(" ",1);
    keep_text(tag,tl<40?tl:40);keep_text(": ",2);
    while(ml && msg[ml-1]=='\n') ml--;
    keep_text(msg,ml<500?ml:500);
    if(stored<LOG_CAP-1) store[stored++]='\n';
}

/* -- the boot -------------------------------------------------------------------------- */

struct run {
    int status, killed, eof, diag;
    long boot_ms, completed_ms, held_ms, logd_ms;
    uint64_t start;
};
static struct run x;
static long instance_pid, console_fd=-1, logd_fd=-1;
static unsigned long dropped;
static long ms_now(void) { return (long)((now()-x.start)/1000000); }

static void logd_open(void) {
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return;
    const char cmd[]="stream lids=0,3,4";
    if(writeall(fd,cmd,sizeof(cmd))<0) { s1(close,fd);return; }
    logd_fd=fd;x.logd_ms=ms_now();
}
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
static long run_boot(const char *host) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,x.diag?"APPOS_HOST_ROOT=1":0,"APPOS_TRACE=1",0};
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
    uint64_t deadline=x.start+BOOT_NS, next_try=0, held_from=0;
    size_t scanned=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) break;
        if(x.diag && logd_fd<0 && now()>=next_try && now()-x.start>2000000000ULL) {
            logd_open();next_try=now()+1000000000ULL;
        }
        if(x.completed_ms<0) {
            size_t from=scanned>64?scanned-64:0;
            if(find_in(boot_out+from,got-from,COMPLETED)) {
                x.completed_ms=ms_now();
                held_from=now();
                uint64_t until=now()+HOLD_NS;
                if(until<deadline) deadline=until;
            }
            scanned=got;
        }
    }
    if(held_from) x.held_ms=(long)((now()-held_from)/1000000);
    x.boot_ms=ms_now();
    return 0;
}
static void finish(void) {
    drain(now()+SMALL_NS/2);
    if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
    s2(kill,instance_pid,SIGKILL);x.killed=1;
    x.eof=drain(now()+SMALL_NS);
    s1(close,console_fd);
    long w;
    do w=waitfor(instance_pid,&x.status,0); while(w==-EINTR_);
}

/* -- what the console says about init's services --------------------------------------- */

#define MAX_SVC 256
struct svc { char name[64]; unsigned starts, bad_exits, exits; };
static struct svc svcs[MAX_SVC];
static unsigned nsvc;
static struct svc *svc_of(const char *s,size_t n) {
    if(n>63) n=63;
    for(unsigned i=0;i<nsvc;i++) if(slen(svcs[i].name)==n && same(svcs[i].name,s,n)) return &svcs[i];
    if(nsvc==MAX_SVC) return 0;
    struct svc *v=&svcs[nsvc++];
    memcpy(v->name,s,n);v->name[n]=0;
    return v;
}
/* "received signal N" (A14's init) or "killed by signal N", other than the SIGKILL and
 * SIGTERM init itself sends to stop a service (ctl.stop: odsign, idmap2d). */
static int crash_signal(const char *s,size_t n) {
    const char *p=find_in(s,n,"received signal ");
    if(!p) p=find_in(s,n,"killed by signal ");
    if(!p) return 0;
    long sig=parse_num(p+(p[0]=='r'?16:17),0);
    return sig!=9 && sig!=15;
}
/* "init: starting service 'NAME'..." and "init: Service 'NAME' (pid N) exited with
 * status S" / "killed by signal S". */
static void scan_services(void) {
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        const char *t=find_in(boot_out+i,e-i,"init: starting service '");
        if(t) {
            const char *s=t+24, *q=s;while(q<boot_out+e && *q!='\'') q++;
            struct svc *v=svc_of(s,(size_t)(q-s));if(v) v->starts++;
        } else if((t=find_in(boot_out+i,e-i,"init: Service '"))) {
            const char *s=t+15, *q=s;while(q<boot_out+e && *q!='\'') q++;
            struct svc *v=svc_of(s,(size_t)(q-s));
            if(v) {
                size_t rest=(size_t)(boot_out+e-q);
                const char *st=find_in(q,rest,"exited with status ");
                v->exits++;
                if(crash_signal(q,rest) || (st && parse_num(st+19,0)!=0)) v->bad_exits++;
            }
        }
        i=e+1;
    }
}
static const char *const CRITICAL[]={"ueventd","servicemanager","hwservicemanager","lmkd","zygote"};
#define NCRIT (sizeof(CRITICAL)/sizeof(CRITICAL[0]))

static long read_small(const char *path,char *out,size_t cap) {
    long fd=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    long n=s3(read,fd,out,cap-1);
    s1(close,fd);
    if(n<0) return n;
    out[n]=0;
    return n;
}

/* -- guest /data as the host holds it -------------------------------------------------- */

#define TOMB_DIR "systems/aosp34-arm64-r04/rw/data/tombstones"
#define DROPBOX_DIR "systems/aosp34-arm64-r04/rw/data/system/dropbox"
/* What was there before this boot (the warm boot's /data has the cold boot's). */
static char before[16384];
static size_t before_len;
static void remember(const char *name) {
    size_t nl=slen(name);
    if(before_len+nl+1<sizeof(before)) { memcpy(before+before_len,name,nl+1);before_len+=nl+1; }
}
static int was_before(const char *name) {
    for(size_t i=0;i<before_len;) { if(equal(before+i,name)) return 1; i+=slen(before+i)+1; }
    return 0;
}
static int snapshot;
#define MAX_TOMB 64
struct tomb { char file[24]; char proc[96]; char sig[48]; char abort_msg[200]; long mtime; };
static struct tomb tombs[MAX_TOMB];
static unsigned ntomb, tomb_pb, tomb_max_per_proc, tomb_late;
/* M7-10: Bluetooth's (the stack's or its HAL's) new tombstones. */
static unsigned tomb_bt;
/* Wall clock at the kill, for the tombstones' mtimes. */
static long end_rt;
#define SETTLE_S 60
static char tomb_worst[96];
static void copy_until(char *out,size_t cap,const char *s,const char *end,char stop) {
    size_t k=0;
    while(s<end && *s!=stop && *s!='\n' && k+1<cap) out[k++]=*s++;
    out[k]=0;
}
static void scan_tombstones(void) {
    static char ents[16384], head[16384];
    long d=s4(openat,AT_FDCWD_,TOMB_DIR,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(d<0) return;
    long n=s3(getdents64,d,ents,sizeof(ents));
    s1(close,d);
    for(long i=0;i<n;) {
        const char *name=ents+i+19;unsigned short rec;memcpy(&rec,ents+i+16,2);i+=rec;
        size_t nl=slen(name);
        if(nl<12 || !same(name,"tombstone_",10)) continue;
        if(snapshot) { remember(name);continue; }
        if(was_before(name)) continue;
        if(nl>3 && same(name+nl-3,".pb",3)) { tomb_pb++;continue; }
        if(ntomb==MAX_TOMB || nl>=sizeof(tombs[0].file)) continue;
        struct tomb *t=&tombs[ntomb++];
        memcpy(t->file,name,nl+1);
        char path[64]=TOMB_DIR "/";
        memcpy(path+sizeof(TOMB_DIR),name,nl+1);
        struct stat st;
        if(!s4(newfstatat,AT_FDCWD_,path,&st,0)) t->mtime=(long)st.st_mtime;
        if(t->mtime>end_rt-SETTLE_S) tomb_late++;
        long k=read_small(path,head,sizeof(head));
        if(k<=0) continue;
        const char *end=head+k, *p;
        if((p=find_in(head,(size_t)k,">>> "))) copy_until(t->proc,sizeof(t->proc),p+4,end,' ');
        if((p=find_in(head,(size_t)k,"signal "))) copy_until(t->sig,sizeof(t->sig),p,end,',');
        if((p=find_in(head,(size_t)k,"Abort message: '"))) {
            copy_until(t->abort_msg,sizeof(t->abort_msg),p+16,end,'\n');
            size_t al=slen(t->abort_msg);
            if(al && t->abort_msg[al-1]=='\'') t->abort_msg[al-1]=0;
        }
    }
    for(unsigned a=0;a<ntomb;a++) {
        if(find_in(tombs[a].proc,slen(tombs[a].proc),"bluetooth")) tomb_bt++;
        unsigned same_proc=0;
        for(unsigned b=0;b<ntomb;b++) if(equal(tombs[a].proc,tombs[b].proc)) same_proc++;
        if(same_proc>tomb_max_per_proc) { tomb_max_per_proc=same_proc;memcpy(tomb_worst,tombs[a].proc,sizeof(tomb_worst)); }
    }
}
/* Dropbox file names are TAG@MILLIS.EXT. */
static const char *const TAGS[]={"SYSTEM_TOMBSTONE","system_app_native_crash","data_app_native_crash",
    "system_app_crash","data_app_crash","system_server_crash","system_server_native_crash",
    "system_app_anr","data_app_anr","system_server_watchdog","SYSTEM_RESTART","system_server_lowmem",
    "system_app_wtf","system_server_wtf"};
#define NTAGS (sizeof(TAGS)/sizeof(TAGS[0]))
static unsigned tag_n[NTAGS], dropbox_files;
static char dropbox_names[8192];
static size_t dropbox_len;
static void scan_dropbox(void) {
    static char ents[65536];
    long d=s4(openat,AT_FDCWD_,DROPBOX_DIR,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(d<0) return;
    for(;;) {
        long n=s3(getdents64,d,ents,sizeof(ents));
        if(n<=0) break;
        for(long i=0;i<n;) {
            const char *name=ents+i+19;unsigned short rec;memcpy(&rec,ents+i+16,2);i+=rec;
            if(name[0]=='.') continue;
            const char *at=name;while(*at && *at!='@') at++;
            if(!*at) continue;
            if(snapshot) { remember(name);continue; }
            if(was_before(name)) continue;
            dropbox_files++;
            size_t tl=(size_t)(at-name);
            for(unsigned t=0;t<NTAGS;t++) if(slen(TAGS[t])==tl && same(TAGS[t],name,tl)) tag_n[t]++;
            size_t nl=slen(name);
            if(dropbox_len+nl+2<sizeof(dropbox_names)) {
                memcpy(dropbox_names+dropbox_len,name,nl);dropbox_len+=nl;dropbox_names[dropbox_len++]=' ';
            }
        }
    }
    s1(close,d);
}
static unsigned tag(const char *t) {
    for(unsigned i=0;i<NTAGS;i++) if(equal(TAGS[i],t)) return tag_n[i];
    return 0;
}

/* -- notes ----------------------------------------------------------------------------- */

static char line[60000];
static char *lp;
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
static const char *prefix;
static char note_name[48];
static void note_begin(const char *what) {
    char *q=cat(cat(cat(note_name,prefix),"_"),what);*q=0;
    lp=cat(cat(cat(line,"{\"check\":\""),note_name),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"");
}
static void note_end(void) { lp=cat(lp,"\"}}\n");writeall(1,line,(size_t)(lp-line)); }
static void next_part(const char *what,unsigned *part) {
    note_end();(*part)++;
    char name[48];char *q=cat(cat(cat(cat(name,prefix),"_"),what),"_");
    unsigned v=*part;char d[8];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
    while(dn) *q++=d[--dn];
    *q=0;
    lp=cat(cat(cat(line,"{\"check\":\""),name),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"");
}
static void put_kv(const char *k,long v) {
    *lp++=',';*lp++='"';lp=cat(lp,k);*lp++='"';*lp++=':';
    if(v<0) { *lp++='-';v=-v; }
    put_num((unsigned long)v);
}
static void put_ks(const char *k,const char *v) {
    *lp++=',';*lp++='"';lp=cat(lp,k);lp=cat(lp,"\":\"");put_text(v,slen(v));*lp++='"';
}
/* init's lines other than parsing and commands, the service's, and the rest. */
static void console_notes(void) {
    unsigned part=0;
    note_begin("console");
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        if(!find_in(boot_out+i,e-i,"init: Parsing ") && !find_in(boot_out+i,e-i,"init: Command '") &&
           !find_in(boot_out+i,e-i,"appos-kernel: cred ") && !find_in(boot_out+i,e-i,"appos-kernel: sm ") &&
           !find_in(boot_out+i,e-i,"appos-kernel: trace ") && !find_in(boot_out+i,e-i,"init: processing action")) {
            if(lp>line+sizeof(line)-600) next_part("console",&part);
            size_t len=e-i;if(len>300) len=300;
            put_text(boot_out+i,len);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    note_end();
}
static void logd_notes(void) {
    unsigned part=0;
    note_begin("logd");
    for(size_t i=0;i<stored;) {
        size_t e=i;while(e<stored && store[e]!='\n') e++;
        if(lp>line+sizeof(line)-1200) next_part("logd",&part);
        put_text(store+i,e-i);*lp++='\\';*lp++='n';
        i=e+1;
    }
    note_end();
}
static void crash_notes(void) {
    note_begin("crashes");
    for(unsigned i=0;i<ntomb;i++) {
        if(lp>line+sizeof(line)-800) break;
        put_text(tombs[i].file,slen(tombs[i].file));put_text(" ",1);
        put_text(tombs[i].proc,slen(tombs[i].proc));put_text(" | ",3);
        put_text(tombs[i].sig,slen(tombs[i].sig));put_text(" | ",3);
        put_text(tombs[i].abort_msg,slen(tombs[i].abort_msg));put_text("\n",1);
    }
    put_text("dropbox: ",9);put_text(dropbox_names,dropbox_len);put_text("\n",1);
    for(unsigned i=0;i<nsvc;i++) if(svcs[i].bad_exits || svcs[i].starts>1) {
        if(lp>line+sizeof(line)-200) break;
        put_text(svcs[i].name,slen(svcs[i].name));put_text(" starts=",8);put_num(svcs[i].starts);
        put_text(" exits=",7);put_num(svcs[i].exits);put_text(" bad=",5);put_num(svcs[i].bad_exits);put_text("\n",1);
    }
    note_end();
}

/* -- the case -------------------------------------------------------------------------- */

static int boot_checks(const char *host,int cold) {
    x.completed_ms=x.held_ms=x.logd_ms=-1;
    x.diag=diag();
    int warm_data=s3(faccessat,AT_FDCWD_,"systems/aosp34-arm64-r04/rw/data/system/packages.xml",0)==0;
    if(cold) CHECK(1,!fresh_data());
    snapshot=1;scan_tombstones();scan_dropbox();snapshot=0;
    CHECK(2,!run_boot(host));
    { struct timespec ts;s2(clock_gettime,0,&ts);end_rt=(long)ts.tv_sec; }
    finish();
    scan_services();
    scan_tombstones();
    scan_dropbox();
    unsigned worst_bad=0, worst_starts=0;
    const char *worst_name="", *most_started="";
    for(unsigned i=0;i<nsvc;i++) {
        if(svcs[i].bad_exits>worst_bad) { worst_bad=svcs[i].bad_exits;worst_name=svcs[i].name; }
        if(svcs[i].starts>worst_starts) { worst_starts=svcs[i].starts;most_started=svcs[i].name; }
    }
    unsigned crit_bad=0;
    for(unsigned i=0;i<NCRIT;i++) if(starts(CRITICAL[i])!=1 || ended(CRITICAL[i])) crit_bad++;
    unsigned signalled=0;
    for(size_t i=0;i<got;) {
        size_t e=line_end(i);
        if(find_in(boot_out+i,e-i,"init: Service '") && crash_signal(boot_out+i,e-i)) signalled++;
        i=e+1;
    }
    /* Native crashes AMS heard of (crash_dump's report) and init services a signal ended. */
    unsigned native=tag("system_app_native_crash")+tag("data_app_native_crash")+tag("system_server_native_crash");
    unsigned crashes=signalled+native;
    unsigned updatable=count("updatable components");
    unsigned panics=count("panicked at");
    unsigned fatal=count("InitFatalReboot")+count("reboot,");
    /* What BootReceiver and AMS file when system_server crashes, hangs or restarts. */
    unsigned ss_deaths=tag("system_server_crash")+tag("system_server_native_crash")+
                       tag("system_server_watchdog")+tag("SYSTEM_RESTART");

    lp=cat(cat(cat(line,"{\"check\":\""),prefix),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    put_num((unsigned long)x.status);
    put_kv("diag",x.diag);put_kv("cold",cold);put_kv("warm_data",warm_data);
    put_kv("ms",x.boot_ms);put_kv("boot_completed_ms",x.completed_ms);put_kv("held_ms",x.held_ms);put_kv("hold_s",HOLD_S);
    put_kv("zygote_starts",starts("zygote"));put_kv("zygote_ended",ended("zygote")!=0);
    put_kv("critical_bad",crit_bad);put_kv("services",nsvc);
    put_kv("worst_bad_exits",worst_bad);put_ks("worst_bad_name",worst_name);
    put_kv("most_starts",worst_starts);put_ks("most_started",most_started);
    put_kv("updatable_crashing",updatable);put_kv("service_panics",panics);put_kv("fatal_reboot",fatal);
    put_kv("system_server_deaths",ss_deaths);
    put_kv("signalled",signalled);put_kv("native_crash_reports",native);put_kv("crashes",crashes);
    put_kv("tombstones",ntomb);put_kv("tombstone_pb",tomb_pb);put_kv("tombstones_one_proc",tomb_max_per_proc);put_kv("tombstones_last_60s",tomb_late);put_kv("tombstones_bluetooth",tomb_bt);put_ks("tombstones_worst",tomb_worst);
    put_kv("dropbox_files",dropbox_files);
    for(unsigned t=0;t<NTAGS;t++) if(tag_n[t]) put_kv(TAGS[t],tag_n[t]);
    put_kv("log_entries",(long)log_entries);put_kv("log_dropped",(long)store_dropped);
    put_kv("console_bytes",(long)got);put_kv("console_dropped",(long)dropped);
    lp=cat(lp,"}}\n");
    writeall(1,line,(size_t)(lp-line));
    crash_notes();
    console_notes();
    if(x.diag) logd_notes();

    CHECK(3,x.completed_ms>=0);
    CHECK(4,x.held_ms>=HOLD_S*1000L-1000);
    /* zygote kills itself when system_server dies, and init would start it again. */
    CHECK(5,starts("zygote")==1 && !ended("zygote"));
    CHECK(6,!ss_deaths);
    CHECK(7,!crit_bad);
    CHECK(8,worst_bad<=1);
    CHECK(9,!updatable);
    CHECK(10,!panics);
    CHECK(11,!fatal);
    CHECK(12,!crashes || ntomb>0);
    /* CR M4-04-3: Bluetooth has no controller here (the HAL's /dev/hvc5), so its stack
     * aborts on the HAL's init error and once more on the HAL's stale state, then stays
     * up with Bluetooth off. A loop is more than that, or a crash still in the last
     * SETTLE_S of the hold. */
    CHECK(13,tomb_max_per_proc<=2);
    CHECK(16,!tomb_late);
    /* M7-10: with the service's controller on /dev/hvc5 the HAL initializes and the stack
     * comes up, so Bluetooth has no crash at all. */
    CHECK(17,!tomb_bt);
    CHECK(14,x.killed && (x.status&127)==SIGKILL);
    if(!cold) CHECK(15,warm_data);
    return 0;
}
CASE_TIMEOUT(m4_04_coldboot,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    prefix="m4_04_coldboot";
    /* The warm boot after this one wants its /data. */
    return boot_checks(host,1);
}
CASE_TIMEOUT(m4_04_warmboot,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    prefix="m4_04_warmboot";
    int r=boot_checks(host,0);long clean=fresh_data();return r?r:clean?41:0;
}
