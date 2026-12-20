/* M5-07 (docs/12 §7.1): the service checks the store's index headers before anything
 * else and ends with its own exit status (APPOS service EXIT_STORE_MISMATCH, 78) and one
 * stderr line the App matches, when they do not name this build's image. Each variant
 * is a store of its own in a scratch directory under the cwd, the service run there
 * directly (as m5_04 does), so its exit status is seen here. Each store is guest/store-1
 * with guest/store.current naming it (M5-09); "legacy" is a good store in the pre-M5-09
 * guest/store with no pointer, which the service no longer reads (CR M5-09-1): no store.
 * The current header is this run's own store's (what this run's guest/store.current names): the real image's on a device, the descriptor's in the x86
 * fixture. On x86_64 the release service is checked too: the check is not a debug one. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE passes boot to every case */

#define EXIT_STORE_MISMATCH 78
#define MARKER "appos-kernel: store version mismatch (exit 78): "
#define GUEST_ROOT "systems/aosp34-arm64-r04"
#define WORK_CAP 64
#if defined(__aarch64__)
#define RM "/system/bin/rm"
#else
#define RM "/bin/rm"
#endif

static char *put(char *p, const char *s) { while(*s) *p++=*s++; *p=0; return p; }
/* Printable ASCII of what the service said, as a JSON string body, at most max bytes. */
static char *putsafe(char *p, const char *s, size_t n, size_t max) {
    for(size_t i=0;i<n && i<max;i++) {
        char c=s[i];
        *p++=(c>=0x20 && c<0x7f && c!='"' && c!='\\')?c:'.';
    }
    return p;
}
static char *putnum(char *p, long v) {
    unsigned long u=(unsigned long)v; char d[24]; unsigned n=0;
    if(v<0) { *p++='-'; u=0UL-u; }
    do { d[n++]=(char)('0'+u%10); u/=10; } while(u);
    while(n) *p++=d[--n];
    return p;
}
static int contains(const char *s, size_t n, const char *want) {
    size_t len=slen(want);
    for(size_t i=0;i+len<=n;i++) {
        size_t j=0; while(j<len && s[i+j]==want[j]) j++;
        if(j==len) return 1;
    }
    return 0;
}
static int readable(int fd, long ms) {
    struct pollfd p={fd,POLLIN,0}; struct timespec t={ms/1000,(ms%1000)*1000000L};
    long r;
    do { r=s5(ppoll,&p,1,&t,0,0); } while(r==-4);
    return r>0 && (p.revents&(POLLIN|POLLHUP));
}

/* The service beside this loader, as in nativeLibraryDir and /appos. */
static long beside(char *out, size_t cap, const char *name) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-1);
    if(n<0) return n;
    while(n>0 && out[n-1]!='/') n--;
    size_t k=slen(name);
    if(!n || (size_t)n+k+1>cap) return -36;
    memcpy(out+n,name,k+1);
    return 0;
}

static long write_file(const char *path, const char *body, size_t n) {
    long fd=openfile(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0) return fd;
    long r=writeall((int)fd,body,n);
    s1(close,fd);
    return r<0?r:0;
}

static void remove_tree(const char *dir) {
    long pid=forkproc();
    if(!pid) {
        char *argv[]={RM,"-rf",(char *)dir,0}; char *envp[]={0};
        s3(execve,RM,argv,envp); die(127);
    }
    int status=0; long w;
    if(pid>0) do { w=waitfor(pid,&status,0); } while(w==-4);
}

/* <work>/guest/store-1 and a guest/store.current naming it (legacy: <work>/guest/store and
 * no pointer) with these indexes: the first line of each (index, apex, ramdisk), 0 for a
 * file left out. When any index is present, layout.json (from this run's store) is written too. */
static long make_store(const char *work, const char *const lines[3], const char *layout,
                       size_t layout_len, int legacy) {
    const char *dir=legacy?"/" GUEST_ROOT "/store":"/" GUEST_ROOT "/store-1";
    static const char *const names[3]={"index.jsonl","apex.jsonl","ramdisk.jsonl"};
    char path[WORK_CAP+96];
    long r=s3(mkdirat,AT_FDCWD_,work,0700);
    if(r) return r;
    char *p=put(path,work); put(p,"/systems");
    if((r=s3(mkdirat,AT_FDCWD_,path,0700))) return r;
    p=put(path,work); put(p,"/" GUEST_ROOT);
    if((r=s3(mkdirat,AT_FDCWD_,path,0700))) return r;
    p=put(path,work); put(p,dir);
    if((r=s3(mkdirat,AT_FDCWD_,path,0700))) return r;
    if(!legacy) {
        p=put(path,work); put(p,"/" GUEST_ROOT "/store.current");
        if((r=write_file(path,"store-1\n",8))) return r;
    }
    int any=0;
    for(int i=0;i<3;i++) {
        if(!lines[i]) continue;
        any=1;
        char body[512];
        size_t n=slen(lines[i]);
        if(n+32>sizeof(body)) return -7;
        memcpy(body,lines[i],n);
        const char row[]="\n{\"p\":\"/\",\"t\":\"d\"}\n";
        memcpy(body+n,row,sizeof(row)-1);
        p=put(path,work); p=put(p,dir); p=put(p,"/"); put(p,names[i]);
        if((r=write_file(path,body,n+sizeof(row)-1))) return r;
    }
    if(any && layout && layout_len) {
        p=put(path,work); p=put(p,dir); put(p,"/layout.json");
        if((r=write_file(path,layout,layout_len))) return r;
    }
    return 0;
}

/* Runs the service in work; *exited 1 and *code its status if it ended within ms,
 * else it is killed. Its stderr goes to err (n bytes). */
static long run_service(const char *service, const char *work, long ms,
                        int *exited, int *code, char *err, size_t cap, size_t *n) {
    int sock[2], p[2];
    *exited=0; *code=-1; *n=0;
    if(pair(sock,SEQPACKET_)) return -90;
    if(s2(pipe2,p,O_CLOEXEC)) { s1(close,sock[0]); s1(close,sock[1]); return -91; }
    long pid=forkproc();
    if(!pid) {
        s3(dup3,p[1],1,0); s3(dup3,p[1],2,0);
        long fd=s3(fcntl,sock[1],F_DUPFD,16);
        s1(close,p[0]); s1(close,p[1]); s1(close,sock[0]); s1(close,sock[1]);
        if(fd<0 || s3(dup3,fd,3,0)<0) die(126);
        s1(close,fd);
        if(s1(chdir,work)) die(125);
        const unsigned long none=0; s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *argv[]={(char *)service,"--instance-fd=3",0};
        char *envp[]={"APPOS_GUEST_DIR=" GUEST_ROOT,0};
        s3(execve,service,argv,envp); die(127);
    }
    s1(close,p[1]); s1(close,sock[1]);
    long r=pid<0?pid:0;
    int status=0;
    if(pid>0) {
        uint64_t end=now()+(uint64_t)ms*1000000ULL;
        while(now()<end) {
            long w=waitfor(pid,&status,WNOHANG);
            if(w==pid) { *exited=1; break; }
            if(w<0 && w!=-4) { r=w; break; }
            pause_ns(10000000);
        }
        if(*exited) *code=(status&127)?-(status&127):((status>>8)&255);
        else {
            s2(kill,pid,SIGKILL);
            long w; do { w=waitfor(pid,&status,0); } while(w==-4);
        }
        while(*n<cap && readable(p[0],*exited?200:50)) {
            long got=s3(read,p[0],err+*n,cap-*n);
            if(got<=0) break;
            *n+=(size_t)got;
        }
    }
    s1(close,sock[0]); s1(close,p[0]);
    return r;
}

struct variant { const char *name; const char *lines[3]; int mismatch; const char *says; int legacy; };

static int check_one(const char *service, const char *label, const struct variant *v,
                     const char *layout, size_t layout_len, int k) {
    char work[WORK_CAP], *w=put(work,"m5_07-"); w=putnum(w,s0(getpid)); *w++='-'; w=putnum(w,k); *w=0;
    remove_tree(work);
    int exited=0, code=-1; char err[2048]; size_t n=0;
    long made=make_store(work,v->lines,layout,layout_len,v->legacy);
    long r=made?made:run_service(service,work,v->mismatch?3000:700,&exited,&code,err,sizeof(err),&n);
    remove_tree(work);
    int ok=!r && (v->mismatch
        ? exited && code==EXIT_STORE_MISMATCH && contains(err,n,MARKER) && contains(err,n,v->says)
        : !exited && !contains(err,n,MARKER) && (!v->says || contains(err,n,v->says)));
    char line[1024], *p=line;
    p=put(p,"{\"check\":\"m5_07_store\",\"case\":\""); p=put(p,label); p=put(p,"_"); p=put(p,v->name);
    p=put(p,"\",\"result\":\""); p=put(p,ok?"pass":"fail");
    p=put(p,"\",\"detail\":{\"setup\":"); p=putnum(p,r);
    p=put(p,",\"exited\":"); p=putnum(p,exited);
    p=put(p,",\"code\":"); p=putnum(p,code);
    p=put(p,",\"marker\":"); p=putnum(p,contains(err,n,MARKER));
    p=put(p,",\"stderr\":\""); p=putsafe(p,err,n,240);
    p=put(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
    return ok?0:1;
}

/* The first line of this run's own store's index.jsonl: the store systems/<id>/store.current
 * names (exactly "store-<n>\n"; none, no header). */
static long own_header(char *out, size_t cap) {
    char name[40], path[128];
    long k=readfile(GUEST_ROOT "/store.current",name,sizeof(name)-1);
    if(k<8 || name[k-1]!='\n') return -2;
    name[k-1]=0;
    char *q=put(path,GUEST_ROOT "/"); q=put(q,name); put(q,"/index.jsonl");
    long n=readfile(path,out,cap-1);
    if(n<0) return n;
    for(long i=0;i<n;i++) if(out[i]=='\n') { out[i]=0; return i; }
    return -22;
}

static long own_layout(char *out, size_t cap) {
    char name[40], path[128];
    long k=readfile(GUEST_ROOT "/store.current",name,sizeof(name)-1);
    if(k<8 || name[k-1]!='\n') return -2;
    name[k-1]=0;
    char *q=put(path,GUEST_ROOT "/"); q=put(q,name); put(q,"/layout.json");
    return readfile(path,out,cap);
}

CASE(m5_07_store) {
    static char header[256], layout[32768];
    if(own_header(header,sizeof(header))<=0) return 90;
    long layout_len=own_layout(layout,sizeof(layout));
    if(layout_len<=0 || (size_t)layout_len>=sizeof(layout)) return 92;
    const char *other_build="{\"format\":1,\"build\":\"M5-07.not.this.build\"}";
    const char *other_format="{\"format\":99,\"build\":\"UE1A.230829.036.A1\"}";
    const struct variant variants[]={
        {"current",{header,header,header},0,0,0},
        {"absent",{0,0,0},0,"appos-kernel: no store at ",0},
        {"build",{other_build,header,header},1,"index.jsonl header",0},
        {"format",{header,header,other_format},1,"ramdisk.jsonl header",0},
        {"partial",{header,0,header},1,"apex.jsonl missing",0},
        {"fixture",{"{\"format\":1,\"build\":\"fixture\"}",header,header},1,"index.jsonl header",0},
        {"legacy",{header,header,header},0,"appos-kernel: no store: no ",1},
    };
    char service[512];
    if(beside(service,sizeof(service),"libapposkernel.so")) return 91;
    int failed=0, k=0;
    for(size_t i=0;i<sizeof(variants)/sizeof(variants[0]);i++)
        failed|=check_one(service,"debug",&variants[i],layout,(size_t)layout_len,k++);
#if defined(__x86_64__)
    for(size_t i=0;i<sizeof(variants)/sizeof(variants[0]);i++)
        failed|=check_one("/appos/release/libapposkernel.so","release",&variants[i],layout,(size_t)layout_len,k++);
#endif
    return failed;
}
