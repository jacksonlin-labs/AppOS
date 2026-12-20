/* M3-06: the guest's own GLES stack drawing through the shell App's backend.
 *
 * Each case boots /init @boot /metadata/appos/m3_06_probe with APPOS_GFX_HOST, the
 * socket the App's backend listens on (Main hands it to this process). The probe
 * (loader/app/guest/m3_06_probe.c) draws one frame through the image's
 * libEGL_emulation/libGLESv2_emulation over `opengles` and posts it. Then this side asks
 * the App itself (a QUERY connection, gfx/entry/appos_gfx_wire.h) for the backend's
 * state and PixelCopy of its Surface at fixed points, and ends the instance.
 *
 * What success looks like from the other side: the probe's EGL came up against the
 * backend (renderer string, native fence extension); its fences signal, which only the
 * backend's TIMELINE_INC does (M3-05's stub holds every wait); the DMA ColorBuffer reads
 * back the address_space bytes; the App's Surface shows the frame's colours where they
 * were drawn; after the instance ends, the App saw its pipes close and its process
 * cleaned up and its ColorBuffers released through refcount. The image, the App and the
 * probe are only on the device. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define OUT_CAP (1U<<20)
#define BOOT_NS 20000000000ULL    /* the runner kills a case at 30 s */
#define PROBE "/metadata/appos/m3_06_probe"
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
/* appos_gfx_wire.h */
#define GFX_MAGIC 0x58464741u
#define GFX_KIND_QUERY 3
#define GFX_W 480
#define GFX_H 800

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static char out[OUT_CAP];
static size_t got;
static char status_json[16384];
static long status_len;

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static const char *find(const char *t) { return find_in(out,got,t); }
static const char *jfind(const char *t) { return status_len>0?find_in(status_json,(size_t)status_len,t):0; }
static int parse_num(const char *s,long *v) {
    int neg=*s=='-';if(neg) s++;
    if(*s<'0' || *s>'9') return 0;
    long n=0;while(*s>='0' && *s<='9') n=n*10+(*s++-'0');
    *v=neg?-n:n;return 1;
}
/* The number after `key` on the probe line that starts with `line`. */
static int num(const char *line,const char *key,long *v) {
    const char *s=find(line);if(!s) return 0;
    size_t k=slen(key);
    for(;*s && *s!='\n';s++) if(same(s,key,k)) return parse_num(s+k,v);
    return 0;
}
/* A number in the App's status: "key":N. */
static int jnum(const char *key,long *v) {
    char pat[64]="\"";size_t k=slen(key);memcpy(pat+1,key,k);memcpy(pat+1+k,"\":",3);
    const char *s=jfind(pat);
    return s && parse_num(s+k+3,v);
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

static long loader_path(char *dst,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",dst,cap-32);
    if(n<0) return n;
    while(n && dst[n-1]!='/') n--;
    memcpy(dst+n,"libapposloader.so",18);
    return 0;
}

/* The boot cases' fresh_data clears rw/metadata; device-run keeps the probe in probes/. */
static long restore_probe(void) {
    char *argv[]={"sh","-c","mkdir -p systems/aosp34-arm64-r04/rw/metadata/appos && cp -f systems/aosp34-arm64-r04/probes/m3_06_probe systems/aosp34-arm64-r04/rw/metadata/appos/ &&"
                  " chmod 755 systems/aosp34-arm64-r04/rw/metadata/appos/m3_06_probe",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-EIO;
}

/* One QUERY: the App's status JSON, with PixelCopy at `n` points. */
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

struct run { int status, killed; long boot; };

/* Boot the probe; stop reading at its "probe done" line (or the deadline), and leave
 * the instance running for the readback: the caller ends it with finish(). */
static long instance_pid;
static long start_probe(const char *host,struct run *x) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    char *argv[]={"/init","@boot",PROBE,0};
    char *envp[]={"PATH=/system/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",env_host,0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    instance_pid=pid;
    got=0;x->killed=0;
    uint64_t start=now(),deadline=start+BOOT_NS;
    while(now()<deadline) {
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long n=s3(read,p[0],out+got,OUT_CAP-1-got);
        if(n==-EINTR_) continue;
        if(n<=0) break;
        got+=(size_t)n;out[got]=0;
        if(find("m306 probe done") || got==OUT_CAP-1) break;
    }
    out[got]=0;
    x->boot=(long)((now()-start)/1000000);
    return p[0];
}
static void finish(long fd,struct run *x) {
    s2(kill,instance_pid,SIGKILL);x->killed=1;
    long w;
    do w=waitfor(instance_pid,&x->status,0); while(w==-EINTR_);
    s1(close,fd);
}

static int keep(const char *s,size_t n) {
    static const char *const marks[]={"m306 ","appos-kernel: gfx","FATAL","CANNOT","abort","linker"};
    for(unsigned i=0;i<sizeof(marks)/sizeof(marks[0]);i++) {
        size_t k=slen(marks[i]);
        for(size_t j=0;j+k<=n;j++) if(same(s+j,marks[i],k)) return 1;
    }
    return 0;
}
/* One info line: the probe's lines, then the App's status JSON as it came. */
static void note(const char *check,const struct run *x) {
    static char line[24000];
    char *p=line,*end=line+sizeof(line)-200;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"boot_ms\":";*t;) *p++=*t++;
    char d[24];unsigned n=0;unsigned long v=(unsigned long)x->boot;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    for(const char *t=",\"output\":\"";*t;) *p++=*t++;
    for(const char *s=out;*s && p<end;) {
        size_t len=0;while(s[len] && s[len]!='\n') len++;
        if(keep(s,len)) {
            for(size_t i=0;i<len && p<end;i++) {
                unsigned char c=(unsigned char)s[i];
                if(c=='"' || c=='\\') { *p++='\\';*p++=(char)c; }
                else *p++=c<32 || c>126?'.':(char)c;
            }
            if(p<end) { *p++='\\';*p++='n'; }
        }
        s+=len;if(*s) s++;
    }
    for(const char *t="\",\"app\":";*t;) *p++=*t++;
    if(status_len>0 && p+status_len<end) { memcpy(p,status_json,(size_t)status_len);p+=status_len; }
    else for(const char *t="null";*t;) *p++=*t++;
    for(const char *t="}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}

/* Where the frame's colours are, in Surface pixels with y down: the quad covers the top
 * three quarters (A left, B right), the clear colour C the bottom quarter. */
static const int32_t points[]={120,200, 360,200, 120,520, 360,520, 240,740, 60,780};
static const unsigned char want[][3]={{230,40,40},{40,200,60},{230,40,40},{40,200,60},{32,64,191},{32,64,191}};
#define NPOINTS 6

static int close_to(long a,long b) { return a-b<=4 && b-a<=4; }
/* Every point within 4 of its colour, from status "px":[r,g,b,...]. */
static int pixels_match(void) {
    const char *s=jfind("\"px\":[");if(!s) return 0;
    s+=6;
    for(unsigned i=0;i<NPOINTS;i++) for(unsigned c=0;c<3;c++) {
        long v;if(!parse_num(s,&v) || !close_to(v,want[i][c])) return 0;
        while(*s && *s!=',' && *s!=']') s++;
        if(*s==',') s++;
    }
    return 1;
}
/* The post reaches the Surface through the backend's post worker: ask until it shows. */
static long read_frame(const char *host) {
    long r=-1;
    for(int i=0;i<25;i++) {
        r=query(host,points,NPOINTS);
        if(!r && pixels_match()) return 0;
        struct timespec t={0,200000000};s4(clock_nanosleep,CLOCK_MONOTONIC,0,&t,0);
    }
    return r?r:-1;
}

/* The frame end to end. */
CASE(m3_06_frame) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);                                  /* the App's backend is listening */
    CHECK(89,!restore_probe());
    struct run x={0};
    long fd=start_probe(host,&x);CHECK(90,fd>=0);
    long frame=read_frame(host);
    finish(fd,&x);
    note("m3_06_frame",&x);
    CHECK(91,find("m306 probe done frames=1"));
    CHECK(92,!find("FATAL") && !find("CANNOT LINK"));
    /* The service attached before the guest ran. */
    CHECK(1,find("appos-kernel: gfx host @") && find(": attached, flags 0x3"));
    /* The raw renderControl connection and the address_space DMA upload. */
    long v=-1;
    CHECK(2,num("m306 raw ","renderer_version=",&v) && v>0);
    CHECK(3,find("m306 dma cb=") && num("m306 dma ","updated=",&v) && v==0 && num("m306 dma ","match=",&v) && v==1);
    /* The image's EGL against the backend: native fences offered, a GLES renderer. */
    CHECK(4,find("m306 loaded egl=/vendor/lib64/egl/libEGL_emulation.so"));
    CHECK(5,find("m306 egl init=1 version=1.4") && num("m306 egl init=1","native_fence=",&v) && v==1);
    CHECK(6,find("m306 egl current=1 gl_renderer="));
    CHECK(7,find("m306 shaders compiled=1 linked=1"));
    CHECK(8,num("m306 texture ","uploaded=",&v) && v>0 && num("m306 texture ","error=0x",&v) && v==0);
    CHECK(9,num("m306 draw ","error=0x",&v) && v==0);
    /* Fences: an explicit native fence and the swap's present fence, both signaled. */
    CHECK(10,find("m306 native_fence fd=1 signaled=1"));
    CHECK(11,find("m306 swap queued=1 fence=1 signaled=1"));
    CHECK(12,find("m306 posted cb=") && num("m306 posted ","result=",&v) && v==0);
    /* The App: the backend as G1 set it up, and what this instance sent it. */
    CHECK(20,status_len>0);
    CHECK(21,jfind("\"renderer\":true") && jfind("\"has_gl\":true") && jfind("\"subwindow\":true"));
    CHECK(22,jfind("\"dl_egl\":true") && jfind("\"dl_gles\":true") && jfind("\"dl_vulkan\":true"));
    CHECK(23,jfind("\"vulkan_feature\":false") && jfind("\"udmabuf_feature\":false") && jfind("\"has_vk\":false"));
    CHECK(24,jnum("udmabuf_fds",&v) && v==0);
    CHECK(25,jnum("triggers",&v) && v>=2 && jnum("incs",&v) && v>=2);
    CHECK(26,jnum("dma",&v) && v>=1);
    CHECK(27,jnum("pipes",&v) && v>=2 && jnum("processes",&v) && v>=1);
    CHECK(28,jfind("\"posted\":true"));
    /* PixelCopy of the App's Surface: the frame, where it was drawn. */
    CHECK(30,jfind("\"copy\":0"));
    CHECK(31,!frame && pixels_match());
    return 0;
}

/* After the instance is gone the App has let go of it, and the next one draws again:
 * pipes closed, the process cleaned up, a new session. */
CASE(m3_06_teardown) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    CHECK(89,!restore_probe());
    long sessions0=0,cleanups0=0,closes0=0;
    CHECK(81,!query(host,0,0));
    jnum("sessions",&sessions0);jnum("cleanups",&cleanups0);jnum("cb_closes",&closes0);
    struct run x={0};
    long fd=start_probe(host,&x);CHECK(90,fd>=0);
    long frame=read_frame(host);
    long open_during=-1;jnum("pipes_open",&open_during);
    finish(fd,&x);
    /* The service sees its guest go, closes the App's streams, and says so. */
    long open=-1,cleanups=-1,sessions=-1,closes=-1;
    for(int i=0;i<50;i++) {
        if(!query(host,0,0) && jnum("pipes_open",&open) && !open && jnum("cleanups",&cleanups) && cleanups>cleanups0 &&
           jnum("cb_closes",&closes) && closes>=closes0+3) break;
        struct timespec t={0,100000000};s4(clock_nanosleep,CLOCK_MONOTONIC,0,&t,0);
    }
    jnum("sessions",&sessions);
    note("m3_06_teardown",&x);
    CHECK(91,find("m306 probe done frames=1"));
    CHECK(1,!frame);
    CHECK(2,sessions==sessions0+1);
    CHECK(3,open_during>=2);
    CHECK(4,open==0);
    CHECK(5,cleanups>cleanups0);
    /* refcount: the probe's three ColorBuffers (DMA, two window buffers) let go. */
    CHECK(7,closes>=closes0+3);
    CHECK(6,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
