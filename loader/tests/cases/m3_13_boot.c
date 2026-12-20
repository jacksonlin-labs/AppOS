/* M3-13 on the real init chain: servicemanager is `critical`, and killed it is
 * restarted by init, not counted toward the four-in-four-minutes fatal reboot; the
 * clients that come after it get handle 0 from the new one. The case kills it with
 * SIGKILL from outside the instance the moment its first "Starting sm instance" line
 * is on the console, which is init's `on init`, long before vold. init's restart period
 * puts the second start about five seconds after the first. vold then registers with the
 * new manager, and vdc, a new process that must find vold through it, does init_user0
 * in post-fs-data: the chain gets as far as before (M3-12, M3-14, M3-15), to
 * load_bpf_programs, where the instance is stopped. The earlier cards' markers hold.
 * Device only: x86_64 has no image. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <asm/errno.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (1U<<21)
#define BOOT_NS 45000000000ULL    /* CR M4-02-2: the case has 60 s (CASE_TIMEOUT below) */
#define SMALL_NS 5000000000ULL
#define SM_LINE "servicemanager: Starting sm instance on /dev/binder"
#define BPF_LINE "init: processing action (load_bpf_programs)"

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static char *num(char *o,long v) {
    char d[24];int k=0;if(v<0) { *o++='-';v=-v; }
    do { d[k++]=(char)('0'+v%10);v/=10; } while(v);
    while(k) *o++=d[--k];*o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++;*o=0;return o; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}

static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}

/* A guest's comm is its file's name (the shim's exec sets it), and its pid is its host
 * pid: the App sees its own processes in /proc. The one called `name`, or 0. */
static long by_comm(const char *name) {
    static char d[16384];
    long dir=s3(openat,AT_FDCWD_,"/proc",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(dir<0) return 0;
    long found=0,n;
    size_t want=slen(name);
    while(!found && (n=s3(getdents64,dir,d,sizeof(d)))>0) {
        for(long o=0;o<n && !found;) {
            unsigned short len=*(unsigned short *)(d+o+16);const char *e=d+o+19;o+=len;
            long pid=0;const char *c=e;
            while(*c>='0' && *c<='9') pid=pid*10+(*c++-'0');
            if(*c || !pid) continue;
            char path[48];cat(num(cat(path,"/proc/"),pid),"/comm");
            long f=s3(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC);
            if(f<0) continue;
            char comm[32];long k=s3(read,f,comm,sizeof(comm));
            s1(close,f);
            if(k==(long)want+1 && same(comm,name,want) && comm[want]=='\n') found=pid;
        }
    }
    s1(close,dir);
    return found;
}

struct run { size_t got; int status, killed, eof; uint64_t took_ns; long sm_pid, sm_kill; uint64_t sm_ms; };
/* m3_15's run_boot, which also kills servicemanager once, at its first start line. */
static long run_boot(char *const *args,char *const *envp,const char *until,uint64_t limit,struct run *out) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    unsigned n=0;argv[n++]="/init";argv[n++]="@boot";
    while(*args && n<15) argv[n++]=*args++;
    argv[n]=0;
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *e2[32];unsigned en=0;if(envp) while(envp[en] && en<30) { e2[en]=envp[en];en++; } e2[en++]="APPOS_GUEST_DIR=systems/aosp34-arm64-r04";e2[en]=0;die((int)-s3(execve,loader,argv,e2));
    }
    s1(close,p[1]);
    out->got=0;out->killed=0;out->eof=0;out->sm_pid=0;out->sm_kill=1;out->sm_ms=0;
    uint64_t start=now(), deadline=start+limit;
    for(;;) {
        if(now()>=deadline) break;
        if(!out->sm_pid && has(boot_out,out->got,SM_LINE)) {
            /* Its line is out, so it is running; its comm may lag the exec by a moment. */
            for(int i=0;i<50 && !out->sm_pid;i++) {
                out->sm_pid=by_comm("servicemanager");
                if(!out->sm_pid) { struct timespec t={0,20000000};s2(nanosleep,&t,0); }
            }
            if(!out->sm_pid) out->sm_pid=-1;
            else out->sm_kill=s2(kill,out->sm_pid,SIGKILL);
            out->sm_ms=(now()-start)/1000000;
        }
        if(until && !out->killed && has(boot_out,out->got,until)) {
            s2(kill,pid,SIGKILL);out->killed=1;
            deadline=now()+SMALL_NS;
        }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],boot_out+out->got,BOOT_CAP-1-out->got);
        if(k==-EINTR) continue;
        if(k<=0) { out->eof=1;break; }
        out->got+=(size_t)k;
        if(out->got==BOOT_CAP-1) break;
    }
    out->took_ns=now()-start;
    boot_out[out->got]=0;
    s1(close,p[0]);
    if(!out->eof) s2(kill,pid,SIGKILL);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    out->status=status;
    return w==pid?0:w;
}
static const char *find_from(const char *from,const char *t) {
    size_t len=slen(t);const char *end=boot_out+slen(boot_out);
    for(const char *s=from;s+len<=end;s++) if(same(s,t,len)) return s;
    return 0;
}
static const char *find(const char *t) { return find_from(boot_out,t); }
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static const char *line_end(const char *s) { while(*s && *s!='\n') s++;return s; }
/* The line starting at s has w in it. */
static int has_on_line(const char *s,const char *w) { return s && has(s,(size_t)(line_end(s)-s),w); }
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,x->status);
    p=cat(p,",\"ms\":");p=num(p,(long)(x->took_ns/1000000));
    p=cat(p,",\"sm_pid\":");p=num(p,x->sm_pid);
    p=cat(p,",\"sm_kill\":");p=num(p,x->sm_kill);
    p=cat(p,",\"sm_kill_ms\":");p=num(p,(long)x->sm_ms);
    p=cat(p,",\"file\":\"");p=cat(p,extra);
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1780;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}
static const char *back(const char *s,size_t n) { return !s?0:s>boot_out+n?s-n:boot_out; }
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    return w==pid && status==0?0:-EIO;
}

static int boot_checks(void) {
    CHECK(1,!fresh_data());
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,BPF_LINE,BOOT_NS,&x));
    const char *bpf=find(BPF_LINE);
    const char *sm1=find(SM_LINE);
    const char *died=find("init: Service 'servicemanager' (pid ");
    const char *sm2=sm1?find_from(sm1+1,SM_LINE):0;
    const char *vdc=find("/system/bin/vdc --wait cryptfs init_user0)' (pid ");
    note("m3_13_boot",&x,back(died,300),"");
    note("m3_13_boot_restart",&x,back(sm2,600),"");
    note("m3_13_boot_end",&x,back(bpf?bpf:boot_out+x.got,1500),"");
    /* The earlier cards: M2-09's way to servicemanager, M3-08's cgroups, M3-09's
     * linkerconfig, M3-12's mount_all and post-fs-data, M3-14's cold boot. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    CHECK(3,policy!=0 && second>policy && sm1>second);
    CHECK(4,!find("FindController") && !find("Cgroups support in kernel is not enabled"));
    CHECK(5,!find("Cannot create parent ptty") && !find("failed to execute linkerconfig"));
    CHECK(6,find("apexd: Activated 32 packages.")!=0);
    const char *pfd=find("init: processing action (post-fs-data)");
    CHECK(7,pfd!=0 && bpf>pfd && !find("Service 'vold' (pid "));
    const char *cold=find("ueventd: Coldboot took");
    CHECK(8,cold!=0 && cold<bpf);
    /* This card. Killed from outside at its first start, the pid init reaps... */
    CHECK(10,x.sm_pid>0 && x.sm_kill==0);
    char pid_text[64];cat(num(cat(pid_text,"init: Service 'servicemanager' (pid "),x.sm_pid),")");
    CHECK(11,died>sm1 && has_on_line(died,pid_text) && has_on_line(died,"received signal 9"));
    /* ...started again by init, before the chain goes on past post-fs-data... */
    CHECK(12,sm2>died && sm2<bpf);
    CHECK(13,!find_from(sm2+1,SM_LINE) && !find_from(died+1,"init: Service 'servicemanager' (pid "));
    /* ...and a new process finds vold through it. */
    CHECK(14,vdc>sm2 && has_on_line(vdc,"exited with status 0"));
    /* Not counted toward a fatal reboot, nothing else fatal on the way. */
    CHECK(15,!find("critical process 'servicemanager'") && !find("exited 4 times"));
    CHECK(16,!before("InitFatalReboot",bpf) && !before("FATAL",bpf) && !before("reboot,",bpf));
    CHECK(17,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
CASE_TIMEOUT(m3_13_boot,60) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}
