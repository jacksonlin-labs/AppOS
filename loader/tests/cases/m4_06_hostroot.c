/* M4-06: compare release switches with the default debug build in the x86 harness.
 * No runner-private helpers: each observation is a standalone JSONL record. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/wait.h>

static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0;return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?0UL-(unsigned long)v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) {
        size_t j=0;while(j<len && s[i+j]==t[j]) j++;
        if(j==len) return 1;
    }
    return 0;
}
static int arg(const char *cmd,long n,const char *want) {
    for(long i=0;i<n;i+=(long)slen(cmd+i)+1) if(equal(cmd+i,want)) return 1;
    return 0;
}
struct seen {
    long pid, status, exited, ms, hostroot, trace, marker, unknown, ready, cleaned;
};
static void note(const char *probe,const struct seen *x) {
    char line[1024],*o=cat(line,"{\"check\":\"m4_06_hostroot\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"probe\":\"");
    o=cat(o,probe);o=cat(o,"\",\"pid\":");o=num(o,x->pid);
    o=cat(o,",\"status\":");o=num(o,x->status);
    o=cat(o,",\"exited\":");o=num(o,x->exited);
    o=cat(o,",\"elapsed_ms\":");o=num(o,x->ms);
    o=cat(o,",\"host_root_arg\":");o=num(o,x->hostroot);
    o=cat(o,",\"trace_arg\":");o=num(o,x->trace);
    o=cat(o,",\"host_root_stderr\":");o=num(o,x->marker);
    o=cat(o,",\"unknown_argument\":");o=num(o,x->unknown);
    o=cat(o,",\"guest_ready\":");o=num(o,x->ready);
    o=cat(o,",\"all_reaped\":");o=num(o,x->cleaned);
    o=cat(o,"}}\n");writeall(1,line,(size_t)(o-line));
}

/* Called only with a readable pipe (or EOF); avoid a blocking read at the deadline. */
static void drain(int fd,char *out,size_t *got,size_t cap) {
    /* A noisy child must not keep us here beyond the outer observation deadline. */
    for(unsigned reads=0;reads<16;reads++) {
        struct pollfd p={fd,POLLIN,0};struct timespec tick={0,0};
        if(s5(ppoll,&p,1,&tick,0,0)<=0) break;
        char discard[512];
        long n=*got<cap-1?s3(read,fd,out+*got,cap-1-*got):s3(read,fd,discard,sizeof(discard));
        if(n==-4) continue;
        if(n<=0) break;
        if(*got<cap-1) *got+=(size_t)n;
    }
    out[*got]=0;
}
/* The case is a subreaper: service_child's double fork is adopted here. Each loader
 * gets its own host process group, containing its service and this trivial guest. */
static int cleanup(long root,int group,int reaped) {
    if(root>0) {
        if(group) s2(kill,-root,SIGKILL);
        if(!reaped) s2(kill,root,SIGKILL);
    }
    uint64_t end=now()+1000000000ULL;
    while(now()<end) {
        int status;long r=waitfor(-1,&status,WNOHANG);
        if(r==-10) return 1; /* ECHILD: all direct and adopted children reaped. */
        if(r>0 || r==-4) continue;
        if(r<0) return 0;
        pause_ns(10000000);
    }
    return 0;
}

static int service_probe(const char *probe,const char *service,const char *switch_,int debug) {
    struct seen x={.pid=-1,.status=-1};
    int sock[2],p[2];
    if(pair(sock,SEQPACKET_)) return 90;
    if(s2(pipe2,p,O_CLOEXEC)) { s1(close,sock[0]);s1(close,sock[1]);return 91; }
    uint64_t start=now();long pid=forkproc();x.pid=pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        long fd=s3(fcntl,sock[1],F_DUPFD,16);
        s1(close,p[0]);s1(close,p[1]);s1(close,sock[0]);s1(close,sock[1]);
        if(fd<0 || s3(dup3,fd,3,0)<0) die(126);
        s1(close,fd);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *argv[]={(char *)service,"--instance-fd=3",(char *)switch_,0};char *envp[]={"APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
        s3(execve,service,argv,envp);die(127);
    }
    s1(close,p[1]);s1(close,sock[1]);
    char out[4096]={0};size_t got=0;int status=0;
    uint64_t end=start+2000000000ULL;
    while(pid>0 && now()<end) {
        drain(p[0],out,&got,sizeof(out));
        long r=waitfor(pid,&status,WNOHANG);
        if(r==pid) { x.exited=1;x.status=status;break; }
        if(r<0 && r!=-4) break;
        if(debug && has(out,got,"appos-kernel: host-root")) break;
        pause_ns(10000000);
    }
    drain(p[0],out,&got,sizeof(out));
    x.ms=(long)((now()-start)/1000000);
    x.marker=has(out,got,"appos-kernel: host-root");
    char reject[80];cat(cat(reject,"appos-kernel: unknown argument "),switch_);
    x.unknown=has(out,got,reject);
    /* Keep the peer open through observation: an accepted switch must not merely
     * fail because the instance socket was invalid or disconnected. */
    s1(close,sock[0]);s1(close,p[0]);
    x.cleaned=cleanup(pid,0,(int)x.exited);note(probe,&x);
    if(pid<0 || !x.cleaned) return 1;
    if(debug) return !x.marker || x.unknown?2:0;
    return !x.exited || (x.status&127) || (x.status>>8)!=2 || !x.unknown?3:0;
}

/* Match both the actual executable (where it reads) and the command line, including this
 * case's --app-pid, so an unrelated service cannot satisfy the positive control. */
static long find_service(const char *service,char *cmd,size_t cap) {
    long dir=openfile("/proc",O_RDONLY|O_CLOEXEC,0);if(dir<0) return -1;
    char dents[8192],owner[48];num(cat(owner,"--app-pid="),s0(getpid));
    long found=-1;
    for(;;) {
        long n=s3(getdents64,dir,dents,sizeof(dents));if(n<=0) break;
        for(long i=0;i<n;) {
            const char *name=dents+i+19;unsigned short rec;memcpy(&rec,dents+i+16,2);
            if(rec<20 || i+rec>n) goto done;
            i+=rec;
            long pid=0;int valid=*name!=0;
            for(const char *c=name;*c;c++) { if(*c<'0'||*c>'9') { valid=0;break; } pid=pid*10+*c-'0'; }
            if(!valid) continue;
            char path[64],exe[256];cat(cat(cat(path,"/proc/"),name),"/exe");
            long k=s4(readlinkat,AT_FDCWD_,path,exe,sizeof(exe)-1);
            /* M6-13 (CR M6-13-1): the service is not dumpable, so its exe link does not
             * read for this uid; its command line (argv[0] and --app-pid) still names it. */
            if(k>=0) { exe[k]=0;if(!equal(exe,service)) continue; }
            cat(cat(cat(path,"/proc/"),name),"/cmdline");
            k=readfile(path,cmd,cap);
            if(k>0 && equal(cmd,service) && arg(cmd,k,owner)) { found=pid;goto done; }
        }
    }
done:
    s1(close,dir);return found;
}
static int loader_probe(const char *probe,const char *loader,const char *service,int debug) {
    struct seen x={.pid=-1,.status=-1};int p[2];
    if(s2(pipe2,p,O_CLOEXEC)) return 92;
    uint64_t start=now();long root=forkproc();
    if(!root) {
        if(s2(setpgid,0,0)) die(125);
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);s1(close,p[0]);s1(close,p[1]);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *argv[]={"/init","@boot","/system/bin/busybox","sh","-c",
                      "echo m4_06_ready; exec busybox sleep 1000",0};
        char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04","APPOS_HOST_ROOT=1","APPOS_TRACE=1",0};
        s3(execve,loader,argv,envp);die(127);
    }
    s1(close,p[1]);
    char out[8192]={0},cmd[2048];size_t got=0;
    uint64_t end=start+3000000000ULL;
    while(root>0 && now()<end) {
        drain(p[0],out,&got,sizeof(out));
        x.ready=has(out,got,"m4_06_ready");
        x.pid=find_service(service,cmd,sizeof(cmd));
        if(x.pid>0 && x.ready) {
            long n=0;char path[64];cat(num(cat(path,"/proc/"),x.pid),"/cmdline");
            n=readfile(path,cmd,sizeof(cmd));
            if(n>0) { x.hostroot=arg(cmd,n,"--host-root");x.trace=arg(cmd,n,"--trace");break; }
        }
        pause_ns(10000000);
    }
    x.ms=(long)((now()-start)/1000000);
    if(x.pid>0) s2(kill,x.pid,SIGKILL);
    x.cleaned=cleanup(root,1,0);s1(close,p[0]);note(probe,&x);
    if(root<0 || x.pid<=0 || !x.ready || !x.cleaned) return 4;
    return debug?(!x.hostroot || !x.trace?5:0):(x.hostroot || x.trace?6:0);
}

CASE(m4_06_hostroot) {
    (void)boot;
#if defined(__x86_64__)
    if(s5(prctl,PR_SET_CHILD_SUBREAPER,1,0,0,0)) return 93;
    int r=service_probe("release_hostroot","/appos/release/libapposkernel.so","--host-root",0);
    int t=service_probe("release_trace","/appos/release/libapposkernel.so","--trace",0);if(!r) r=t;
    t=service_probe("debug_hostroot","/appos/libapposkernel.so","--host-root",1);if(!r) r=t;
    t=loader_probe("release_env","/appos/release/libapposloader.so","/appos/release/libapposkernel.so",0);if(!r) r=t;
    t=loader_probe("debug_env","/appos/libapposloader.so","/appos/libapposkernel.so",1);if(!r) r=t;
    return r;
#else
    /* The paired artifacts and busybox fixture belong to tools/x86-test.sh. */
    const char line[]="{\"check\":\"m4_06_hostroot\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"x86_only\":1}}\n";
    writeall(1,line,sizeof(line)-1);return 0;
#endif
}
