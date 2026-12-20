/* M6-01 (CR M4-04-2): VINTF's kernel check at a cold boot.
 *
 *   m6_01_vintf   the real init with APPOS_GFX_HOST (device only)
 *
 * The instance boots as m4_01_launcher's does (`/init @boot /system/bin/init
 * selinux_setup`, a fresh /data, the App's display, the guest's logd read as a stream
 * from 2 s on with APPOS_HOST_ROOT=1) until sys.boot_completed and the Launcher, then
 * SETTLE more. system_server's Build.isBuildConsistent() runs VintfObject's check at
 * systemReady; when it fails, ActivityTaskManager shows "There's an internal problem
 * with your device" (CR M4-04-2). What the guest's logd says of it:
 *   libvintf      "Could not open /proc/config.gz" / "Cannot fetch or parse
 *                 /proc/config.gz": the config was not there (the base: EACCES).
 *   VintfObject   "VintfObject.verifyWithoutAvb() returns N: <why>" when N is not 0.
 *   Build         "Vendor interface is incompatible, error=N".
 *   ActivityTaskManager  "Build fingerprint is not consistent, warning user": the dialog.
 * Checks: never a config.gz line, never "Missing config". Then by the host's kernel,
 * which is what the guest's uname() reports (research/m6/m6-01/uname.md: not emulated):
 *   6.1 and later (Pixel 7)   no VintfObject failure, no Build line, no dialog.
 *   older (Pixel 5, 4.19)     the known limitation: VintfObject fails on the kernel version
 *                             alone ("No kernel entry found for kernel version 4.19"),
 *                             and so does Build; nothing about the config.
 * Only APPOS_HOST_ROOT is set, for the logd socket (as m4_01). */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CONSOLE_CAP (8U<<20)
#define LOG_CAP (256U<<10)
#define CASE_S 300
#define BOOT_NS 225000000000ULL
/* After both: AMS's systemReady dialogs come before boot_completed; this is margin. */
#define SETTLE_NS 10000000000ULL
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define O_DIRECTORY_ 0200000
#define TAG_INPUT_FOCUS 62001
#define LOG_ID_EVENTS 2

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

static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}
/* The host kernel's major version: what the guest's uname() says too. */
static long host_major(char *release,size_t cap) {
    char u[6*65];
    if(s1(uname,u)) return -1;
    const char *r=u+2*65;size_t i=0;
    while(i<cap-1 && i<64 && r[i]) { release[i]=r[i];i++; }
    release[i]=0;
    long n=0;for(i=0;r[i]>='0' && r[i]<='9';i++) n=n*10+(r[i]-'0');
    return i?n:-1;
}

/* -- the boot (m4_01_launcher's) -------------------------------------------------------- */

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
/* logd's socket in the guest's tmpfs: systems/aosp34-arm64-r04/tmpfs/<pid>/<n>/socket/NAME. */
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

/* -- what logd says ---------------------------------------------------------------------- */

struct run {
    int status, killed;
    long completed_ms, displayed_ms, focus_ms, logd_ms;
    unsigned config_missing, config_lines, vintf_fail, vintf_version_only, build_bad, dialog;
    unsigned long log_entries;
    uint64_t start;
};
static struct run x;
static long instance_pid, console_fd=-1, logd_fd=-1;
static char console[CONSOLE_CAP];
static size_t got;
static unsigned long dropped;
static char store[LOG_CAP];
static size_t stored, store_dropped;
static long ms_now(void) { return (long)((now()-x.start)/1000000); }

static void keep_text(const char *s,size_t n) {
    for(size_t i=0;i<n;i++) {
        if(stored>=LOG_CAP-1) { store_dropped++;return; }
        unsigned char c=(unsigned char)s[i];
        store[stored++]=c<32 || c>126 || c=='"' || c=='\\'?' ':(char)c;
    }
}
static void keep_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) { char c=d[--n];keep_text(&c,1); }
}
static void keep_line(long ms,const char *tag,size_t tl,const char *msg,size_t ml) {
    keep_num((unsigned long)ms);keep_text(" ",1);
    keep_text(tag,tl<40?tl:40);keep_text(": ",2);
    while(ml && (msg[ml-1]=='\n' || !msg[ml-1])) ml--;
    keep_text(msg,ml<900?ml:900);
    if(stored<LOG_CAP-1) store[stored++]='|';
}
static void text_entry(const char *tag,size_t tl,const char *msg,size_t ml,unsigned prio) {
    int keep=0;
    if(equal(tag,"libvintf")) {
        keep=1;
        if(find_in(msg,ml,"/proc/config.gz")) x.config_lines++;
    }
    if(equal(tag,"VintfObject")) {
        keep=1;
        if(find_in(msg,ml,"returns ") && !find_in(msg,ml,"returns 0")) {
            x.vintf_fail++;
            if(find_in(msg,ml,"Missing config")) x.config_missing++;
            else if(find_in(msg,ml,"No kernel entry found for kernel version")) x.vintf_version_only++;
        }
    }
    if(equal(tag,"Build") && find_in(msg,ml,"Vendor interface is incompatible")) { keep=1;x.build_bad++; }
    if(equal(tag,"ActivityTaskManager")) {
        if(find_in(msg,ml,"Build fingerprint is not consistent")) { keep=1;x.dialog++; }
        if(find_in(msg,ml,"Displayed com.android.launcher3/") && x.displayed_ms<0) { keep=1;x.displayed_ms=ms_now(); }
    }
    if(keep || (prio>=7)) keep_line(ms_now(),tag,tl,msg,ml);
}
static void event_entry(const char *pay,size_t len) {
    if(len<4) return;
    uint32_t tag;memcpy(&tag,pay,4);
    if(tag!=TAG_INPUT_FOCUS) return;
    if(find_in(pay+4,len-4,"launcher3") && find_in(pay+4,len-4,"ntering") && x.focus_ms<0) x.focus_ms=ms_now();
    keep_line(ms_now(),"input_focus",11,pay+4,len-4);
}
static void logd_entry(const char *entry,long k) {
    uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
    if(hdr<24 || (long)hdr+len>k || len<1) return;
    x.log_entries++;
    uint32_t lid;memcpy(&lid,entry+20,4);
    const char *pay=entry+hdr;
    if(lid==LOG_ID_EVENTS) { event_entry(pay,len);return; }
    if(len<3) return;
    unsigned prio=(unsigned char)pay[0];
    const char *tag=pay+1;size_t tl=slen(tag);
    if(1+tl+1>len) return;
    const char *msg=tag+tl+1;size_t ml=slen(msg);
    text_entry(tag,tl,msg,ml,prio);
}
static void logd_open(void) {
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return;
    const char cmd[]="stream lids=0,2,3,4";
    if(writeall(fd,cmd,sizeof(cmd))<0) { s1(close,fd);return; }
    logd_fd=fd;x.logd_ms=ms_now();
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
            long k=s3(read,logd_fd,entry,sizeof(entry)-1);
            if(k>0) { entry[k]=0;logd_entry(entry,k); }
            else if(k!=-EINTR_) { s1(close,logd_fd);logd_fd=-1; }
        }
        if(ready[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            int full=got>=CONSOLE_CAP-1;
            long k=full?s3(read,console_fd,spill,sizeof(spill)):s3(read,console_fd,console+got,CONSOLE_CAP-1-got);
            if(k==-EINTR_) continue;
            if(k<=0) return 1;
            if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
        }
    }
    console[got]=0;
    return 0;
}

#define COMPLETED "init: processing action (sys.boot_completed=1)"
static long run_boot(const char *host) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);if(k>100) return -EINVAL;
    memcpy(env_host+15,host,k+1);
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
    got=0;
    x.start=now();
    uint64_t deadline=x.start+BOOT_NS, next_try=0;
    size_t scanned=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) return -EPIPE;
        if(logd_fd<0 && now()>=next_try && now()-x.start>2000000000ULL) {
            logd_open();next_try=now()+1000000000ULL;
        }
        if(x.completed_ms<0) {
            size_t from=scanned>64?scanned-64:0;
            if(find_in(console+from,got-from,COMPLETED)) x.completed_ms=ms_now();
            scanned=got;
        }
        if(x.completed_ms>=0 && (x.displayed_ms>=0 || x.focus_ms>=0)) break;
    }
    if(drain(now()+SETTLE_NS)) return -EPIPE;
    return 0;
}
static void finish(void) {
    drain(now()+SMALL_NS);
    if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
    s2(kill,instance_pid,SIGKILL);x.killed=1;
    drain(now()+SMALL_NS/2);
    s1(close,console_fd);
    long w;
    do w=waitfor(instance_pid,&x.status,0); while(w==-EINTR_);
}

/* -- notes --------------------------------------------------------------------------------- */

static char line[LOG_CAP+4096];
static char *num(char *p,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *p++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *p++=d[--n];
    return p;
}
static char *kv(char *p,const char *k,long v) { p=cat(p,",\"");p=cat(p,k);p=cat(p,"\":");return num(p,v); }
static void notes(const char *release,long major,long boot) {
    char *p=cat(line,"{\"check\":\"m6_01_vintf\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"release\":\"");
    for(size_t i=0;release[i];i++) { char c=release[i];*p++=(c>=0x20 && c<0x7f && c!='"' && c!='\\')?c:'.'; }
    *p++='"';
    p=kv(p,"major",major);p=kv(p,"boot",boot);p=kv(p,"completed_ms",x.completed_ms);
    p=kv(p,"displayed_ms",x.displayed_ms);p=kv(p,"focus_ms",x.focus_ms);p=kv(p,"logd_ms",x.logd_ms);
    p=kv(p,"log_entries",(long)x.log_entries);p=kv(p,"config_lines",x.config_lines);
    p=kv(p,"config_missing",x.config_missing);p=kv(p,"vintf_fail",x.vintf_fail);
    p=kv(p,"vintf_version_only",x.vintf_version_only);p=kv(p,"build_bad",x.build_bad);
    p=kv(p,"dialog",x.dialog);p=kv(p,"status",x.status);p=kv(p,"store_dropped",(long)store_dropped);
    p=cat(p,",\"output\":\"");
    memcpy(p,store,stored);p+=stored;
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

static int vintf_checks(const char *host) {
    char release[80];
    long major=host_major(release,sizeof(release));
    x.completed_ms=x.displayed_ms=x.focus_ms=x.logd_ms=-1;
    CHECK(1,!fresh_data());
    long boot=run_boot(host);
    finish();
    notes(release,major,boot);
    CHECK(2,!boot);
    CHECK(3,x.completed_ms>=0);
    CHECK(4,x.displayed_ms>=0 || x.focus_ms>=0);
    CHECK(5,x.logd_ms>=0 && x.log_entries>0);
    CHECK(6,major>0);
    /* The config is there for libvintf on both: no line about /proc/config.gz, nothing missing. */
    CHECK(7,!x.config_lines);
    CHECK(8,!x.config_missing);
    if(major>=6) {
        /* Pixel 7: the check passes, so no dialog. */
        CHECK(9,!x.vintf_fail);
        CHECK(10,!x.build_bad);
        CHECK(11,!x.dialog);
    } else {
        /* Pixel 5: only the kernel version (uname is the host's 4.19, not emulated). */
        CHECK(12,x.vintf_fail && x.vintf_fail==x.vintf_version_only);
    }
    CHECK(13,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE_TIMEOUT(m6_01_vintf,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=vintf_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
