/* M3-07: SurfaceFlinger's first frame on the real init chain.
 *
 *   m3_07_boot   the real init with the shell App's display (device only)
 *
 * The instance boots `/init @boot /system/bin/init selinux_setup` with APPOS_GFX_HOST,
 * so its service attaches to the App's graphics backend (M3-06) before init runs. Then
 * the image's own graphics stack comes up through init: vendor.gralloc-3-0 (allocator
 * 3.0 ranchu), vendor.hwcomposer-3 (composer3 ranchu, HostFrameComposer), and
 * surfaceflinger (`class core`, `on boot`). SurfaceFlinger asks init to start bootanim
 * only after it has configured the primary display (SurfaceFlinger::init aborts without
 * one), so init's "starting service 'bootanim'" is the console's "default display is
 * up" line. The service boots an instance with a display without the capture's
 * `-no-boot-anim` (bootconfig.rs), so bootanimation draws: the App's PixelCopy of its
 * Surface stops being all black.
 *
 * What success looks like from outside: that console line; allocator, composer and
 * SurfaceFlinger each started once and none "exited with status"; the App's backend saw
 * a post and its Surface has lit pixels; the earlier boot cases' marks are still there.
 * APPOS_HOST_ROOT=1 lets this process read the guest's logd as root (debugging only):
 * the graphics processes' log lines go into an info line, with the frame saved as
 * files/gfx-frame.png. The instance never stops by itself: the case ends it. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define BOOT_CAP (1U<<21)
#define BOOT_NS 18000000000ULL    /* the runner kills a case at 30 s */
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define O_DIRECTORY_ 0200000
/* appos_gfx_wire.h */
#define GFX_MAGIC 0x58464741u
#define GFX_KIND_QUERY 3
/* A frame with more than LIT pixels brighter than DARK in some channel is not black. */
#define DARK 24
#define LIT 200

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
static int parse_num(const char *s,long *v) {
    int neg=*s=='-';if(neg) s++;
    if(*s<'0' || *s>'9') return 0;
    long n=0;while(*s>='0' && *s<='9') n=n*10+(*s++-'0');
    *v=neg?-n:n;return 1;
}

/* init's line for a service's own end: "Service 'NAME' (pid N) exited with status S". */
static const char *exited(const char *name) {
    static char pat[96];
    char *p=pat;
    for(const char *t="init: Service '";*t;) *p++=*t++;
    for(const char *t=name;*t;) *p++=*t++;
    for(const char *t="' (pid ";*t;) *p++=*t++;
    *p=0;
    size_t len=slen(pat);
    for(size_t i=0;i+len<=got;i++) {
        if(!same(boot_out+i,pat,len)) continue;
        size_t e=i;while(e<got && boot_out[e]!='\n') e++;
        if(find_in(boot_out+i,e-i,"exited with status")) return boot_out+i;
    }
    return 0;
}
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

/* -- the App's backend: a QUERY, status JSON and PixelCopy points ---------------------- */

static char status_json[16384];
static long status_len;
static const char *jfind(const char *t) { return status_len>0?find_in(status_json,(size_t)status_len,t):0; }
static long query(const char *name,const int32_t *xy,unsigned n) {
    status_len=-1;
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    size_t len=slen(name);if(!len || len>100) return -EINVAL;
    memcpy(addr.path+1,name,len);
    long fd=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);if(fd<0) return fd;
    long r=s3(connect,fd,&addr,2+1+len);
    if(r) { s1(close,fd);return r; }
    struct { uint32_t magic,kind; uint64_t arg; } h={GFX_MAGIC,GFX_KIND_QUERY,n};
    r=writeall(fd,&h,sizeof(h));r=r<0?r:0;
    if(!r && n) { r=writeall(fd,xy,8UL*n);r=r<0?r:0; }
    uint32_t size=0;size_t have=0;
    while(!r && have<4) { long k=s3(read,fd,(char *)&size+have,4-have);if(k==-EINTR_) continue;if(k<=0) r=-EIO;else have+=(size_t)k; }
    if(!r && size>=sizeof(status_json)) r=-E2BIG;
    have=0;
    while(!r && have<size) { long k=s3(read,fd,status_json+have,size-have);if(k==-EINTR_) continue;if(k<=0) r=-EIO;else have+=(size_t)k; }
    s1(close,fd);
    if(r) return r;
    status_json[size]=0;status_len=(long)size;
    return 0;
}
/* The i-th point of "px":[r,g,b,...] as one number: Main.readback's (-1, t) and (-2, _)
 * points answer a count, not a colour, spread over the three bytes. */
static long px(unsigned i) {
    const char *s=jfind("\"px\":[");if(!s) return -1;
    s+=6;
    long v=0;
    for(unsigned k=0;k<=i;k++) {
        v=0;
        for(unsigned c=0;c<3;c++) {
            long b;if(!parse_num(s,&b)) return -1;
            v=v<<8|b;
            while(*s && *s!=',' && *s!=']') s++;
            if(*s==',') s++;
        }
    }
    return v;
}
static const int32_t lit_point[]={-1,DARK};
/* The frame for the record: lit pixels, the PNG, and a few points down the middle. */
static const int32_t record_points[]={-1,DARK, -2,0, 240,100, 240,250, 240,350, 240,400, 240,450, 240,550, 240,700, 120,400, 360,400};
#define NRECORD 11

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

struct run { int status, killed, eof; long lit, queries, frame_ms, boot_ms; uint64_t start; };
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

#define BOOTANIM "init: starting service 'bootanim'"
/* Boot until bootanim is started and the App's Surface has lit pixels, or the deadline.
 * The instance is left running: logd is read from it before it ends. */
static long run_boot(const char *host,struct run *x) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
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
    got=0;x->lit=-1;x->queries=0;x->frame_ms=-1;
    x->start=now();
    uint64_t deadline=x->start+BOOT_NS, next=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) break;
        if(!find(BOOTANIM) || now()<next) continue;
        next=now()+400000000ULL;
        x->queries++;
        if(query(host,lit_point,1)) continue;
        x->lit=px(0);
        if(x->lit>LIT) { x->frame_ms=(long)((now()-x->start)/1000000);break; }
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

/* -- the guest's logd, read as root (APPOS_HOST_ROOT) ---------------------------------- */

/* The instance's tmpfs is systems/aosp34-arm64-r04/tmpfs/<service pid>/<minor>/; /dev's has socket/logdr. */
static long logdr_connect(void) {
    static char dirs[4096],subs[4096];
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(top<0) return top;
    long n=s3(getdents64,top,dirs,sizeof(dirs));
    s1(close,top);
    for(long i=0;i<n;) {
        const char *name=dirs+i+19;unsigned short rec;memcpy(&rec,dirs+i+16,2);i+=rec;
        if(name[0]<'0' || name[0]>'9') continue;
        char path[160]="systems/aosp34-arm64-r04/tmpfs/";size_t pl=31,nl=slen(name);
        if(nl>20) continue;
        memcpy(path+pl,name,nl);pl+=nl;path[pl]=0;
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
        if(d<0) continue;
        long m=s3(getdents64,d,subs,sizeof(subs));
        s1(close,d);
        for(long j=0;j<m;) {
            const char *sub=subs+j+19;unsigned short rec2;memcpy(&rec2,subs+j+16,2);j+=rec2;
            if(sub[0]<'0' || sub[0]>'9') continue;
            size_t sl=slen(sub);if(pl+1+sl+13>=sizeof(addr.path)) continue;
            size_t q=0;
            memcpy(addr.path,path,pl);q=pl;addr.path[q++]='/';
            memcpy(addr.path+q,sub,sl);q+=sl;
            memcpy(addr.path+q,"/socket/logdr",14);q+=13;
            long fd=s3(socket,AF_UNIX_,SOCK_SEQPACKET_|SOCK_CLOEXEC_,0);if(fd<0) return fd;
            if(!s3(connect,fd,&addr,2+q+1)) return fd;
            s1(close,fd);
        }
    }
    return -ENOENT;
}

static char log_line[30000];
static char *lp;
static unsigned log_lines, log_total;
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
static int wanted_tag(const char *tag) {
    static const char *const tags[]={"SurfaceFlinger","RenderEngine","Ranchu","HWC","hwc","Hwc",
        "gralloc","Gralloc","allocator","EGL","HostConnection","GoldfishAddressSpace","qemu_pipe",
        "QemuPipe","BootAnimation","bootanim","libEGL","OpenGLRenderer","ServiceManager",
        "hwservicemanager","composer","Composer","DisplayDevice","Scheduler","RefreshRate",
        "BufferQueue","GraphicBuffer","mapper","Mapper","goldfish","libc","DEBUG"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) {
        size_t k=slen(tags[i]);
        for(size_t j=0;tag[j];j++) if(same(tag+j,tags[i],k)) return 1;
    }
    return 0;
}
/* Warnings that repeat by the hundred at boot and say nothing about graphics. */
static int noisy_tag(const char *tag) {
    static const char *const tags[]={"System","Zygote","zygote64","zygote","InterfaceController",
        "Resources","keystore2","vold","hwservicemanager","android.system.suspend-service"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return 0;
}
/* Everything at warning or above, and the graphics stack's tags at any level; split into
 * info lines the App can carry. */
static void logd_dump(void) {
    static char entry[5200];
    long fd=logdr_connect();
    log_begin("m3_07_logd");
    if(fd<0) { put_text("no logdr: ",10);put_num((unsigned long)-fd);log_end();return; }
    const char cmd[]="dumpAndClose lids=0,3,4 tail=4000";
    if(writeall(fd,cmd,sizeof(cmd))<0) { put_text("write failed",12);log_end();s1(close,fd);return; }
    unsigned part=0;
    uint64_t until=now()+2000000000ULL;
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
        int32_t pid;uint32_t sec,nsec,lid;memcpy(&pid,entry+4,4);memcpy(&sec,entry+12,4);memcpy(&nsec,entry+16,4);memcpy(&lid,entry+20,4);
        const char *pay=entry+hdr;entry[hdr+len]=0;
        unsigned prio=(unsigned char)pay[0];
        const char *tag=pay+1;size_t tl=slen(tag);
        if(1+tl+1>len) continue;
        const char *msg=tag+tl+1;size_t ml=slen(msg);
        if((prio<5 || noisy_tag(tag)) && !wanted_tag(tag)) continue;
        if(lp>log_line+sizeof(log_line)-1200) {
            log_end();part++;
            char name[32]="m3_07_logd_";char *q=name+11;
            unsigned v=part;char d[8];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
            while(dn) *q++=d[--dn];
            *q=0;
            log_begin(name);
        }
        put_num(sec%1000);*lp++='.';
        { unsigned ms=nsec/1000000;*lp++=(char)('0'+ms/100);*lp++=(char)('0'+ms/10%10);*lp++=(char)('0'+ms%10); }
        *lp++=' ';put_num((unsigned long)pid);*lp++=' ';*lp++="??VDIWEFS"[prio<9?prio:0];*lp++=' ';
        put_text(tag,tl<40?tl:40);*lp++=':';*lp++=' ';
        while(ml && (msg[ml-1]=='\n')) ml--;
        put_text(msg,ml<600?ml:600);*lp++='\\';*lp++='n';
        log_lines++;
    }
    s1(close,fd);
    put_text(" [entries ",10);put_num(log_total);put_text(" kept ",6);put_num(log_lines);*lp++=']';
    log_end();
}

/* -- notes ----------------------------------------------------------------------------- */

static void note(const char *check,const struct run *x,const char *from,size_t cap) {
    static char line[3200];
    char *p=line,*end=line+sizeof(line)-40;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *p++=*t++;
    {   unsigned long v=(unsigned long)x->status;char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"ms\":";*t;) *p++=*t++;
    {   unsigned long v=(unsigned long)x->boot_ms;char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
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
/* Every console line naming one of the graphics services, in order. */
static void note_graphics(const struct run *x) {
    static char text[2800];
    size_t n=0;
    static const char *const keys[]={"surfaceflinger","gralloc","hwcomposer","bootanim","appos-kernel: gfx"};
    for(size_t i=0;i<got && n<sizeof(text)-200;) {
        size_t e=i;while(e<got && boot_out[e]!='\n') e++;
        int keep=0;
        for(unsigned k=0;k<sizeof(keys)/sizeof(keys[0]) && !keep;k++) keep=find_in(boot_out+i,e-i,keys[k])!=0;
        if(keep) {
            size_t len=e-i;if(len>180) len=180;
            memcpy(text+n,boot_out+i,len);n+=len;text[n++]='\n';
        }
        i=e+1;
    }
    text[n]=0;
    note("m3_07_boot_graphics",x,text,sizeof(text));
}
static void note_app(const struct run *x) {
    static char line[17000];
    char *p=line;
    for(const char *t="{\"check\":\"m3_07_boot_app\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"lit\":";*t;) *p++=*t++;
    {   long v=x->lit;if(v<0) { *p++='-';v=-v; }
        char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"frame_ms\":";*t;) *p++=*t++;
    {   long v=x->frame_ms;if(v<0) { *p++='-';v=-v; }
        char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);while(n) *p++=d[--n]; }
    for(const char *t=",\"app\":";*t;) *p++=*t++;
    if(status_len>0 && status_len<16000) { memcpy(p,status_json,(size_t)status_len);p+=status_len; }
    else for(const char *t="null";*t;) *p++=*t++;
    for(const char *t="}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}

/* -- the case -------------------------------------------------------------------------- */

#define SF "surfaceflinger"
#define ALLOC "vendor.gralloc-3-0"
#define HWC "vendor.hwcomposer-3"
#define ZYGOTE_START "zygote-start) from ("
#define BPFLOADER "init: Service 'bpfloader' (pid "
static int boot_checks(const char *host) {
    CHECK(1,!fresh_data());
    struct run x={0};
    CHECK(2,!run_boot(host,&x));
    /* The frame for the record, then the guest's log, while the instance still runs. */
    long recorded=query(host,record_points,NRECORD);
    long saved=recorded?-1:px(1);
    if(!recorded && px(0)>x.lit) x.lit=px(0);
    logd_dump();
    finish(&x);
    note("m3_07_boot",&x,0,2600);
    note_graphics(&x);
    note_at("m3_07_boot_bootanim",&x,BOOTANIM);
    note_at("m3_07_boot_sf_end",&x,"init: Service 'surfaceflinger' (pid ");
    note_at("m3_07_boot_kernel",&x,"appos-kernel: ");
    note("m3_07_boot_tail",&x,got>2400?boot_out+got-2400:boot_out,2400);
    note_app(&x);
    {   /* where the saved frame is: files/gfx-frame.png */
        static char l[160];char *p=l;
        for(const char *t="{\"check\":\"m3_07_boot_png\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"saved\":";*t;) *p++=*t++;
        *p++=saved==1?'1':'0';
        for(const char *t="}}\n";*t;) *p++=*t++;
        writeall(1,l,(size_t)(p-l));
    }
    /* The service attached to the App before init ran. */
    CHECK(3,find("appos-kernel: gfx host @") && find(": attached, flags 0x3"));
    /* The graphics stack came up through init: each started once, none ended by itself. */
    CHECK(4,starts(ALLOC)==1 && starts(HWC)==1 && starts(SF)==1);
    CHECK(5,!exited(ALLOC));
    CHECK(6,!exited(HWC));
    CHECK(7,!exited(SF));
    /* The default display is up: SurfaceFlinger::init asks for bootanim only after it. */
    const char *anim=find(BOOTANIM);
    CHECK(8,anim!=0);
    /* The App's backend got a post, and the Surface shows a frame that is not black. */
    CHECK(9,status_len>0 && jfind("\"posted\":true"));
    CHECK(10,x.lit>LIT);
    /* What earlier cards' boot cases look for is still there, before the display. */
    const char *zyg=find(ZYGOTE_START), *bpf=find(BPFLOADER);
    CHECK(11,zyg!=0 && zyg<anim && bpf!=0 && bpf<anim);
    CHECK(12,before("init: processing action (load_bpf_programs)",anim));
    CHECK(13,before("servicemanager: Starting sm instance on /dev/binder",anim));
    CHECK(14,before("init: processing action (post-fs-data)",anim));
    CHECK(15,before("apexd: Activated 32 packages.",anim));
    CHECK(16,find("init: starting service 'netd'")!=0 && !exited("netd"));
    CHECK(17,!find("bpfloader-failed"));
    CHECK(18,!find("InitFatalReboot") && !find("FATAL") && !find("reboot,"));
    CHECK(19,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE(m3_07_boot) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);                                  /* the App's backend is listening */
    int r=boot_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
