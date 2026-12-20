/* M6-01 (CR M4-04-2): the guest's /proc/config.gz is the image kernel's IKCONFIG.
 *
 *   m6_01_config   x86_64 and device
 *
 * The service serves it from the store (kernel.jsonl, store format 2) once the boot
 * attach has run the first stage. What a guest reads there: a regular file, mode 0444,
 * st_size its length, gzip; opened for writing EACCES. Its text, as the host's zcat
 * (busybox on x86_64, toybox on a device) gunzips it: within the first lines
 * "# Linux/arm64 6.1.23 Kernel Configuration", and the line CONFIG_ADVISE_SYSCALLS=y, the
 * option libvintf found missing on Pixel 7. On x86_64 the store is the fixture's (made
 * up, the same lines); on a device the real image's. On the base the path is the host's:
 * absent, or EACCES to an App, so the case fails there. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"
extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define GZ_CAP (1U<<20)
#define TEXT_CAP (1U<<20)
#define EINTR_ 4

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static void seen(const char *what,long v) {
    char line[256],*o=cat(line,"{\"check\":\"m6_01_config\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");
    o=cat(o,what);o=cat(o,"\":");o=num(o,v);o=cat(o,"}}\n");
    writeall(1,line,(size_t)(o-line));
}
/* The first lines of what zcat printed, printable ASCII only. */
static void seen_text(const char *s,size_t n) {
    static char line[1024];
    char *o=cat(line,"{\"check\":\"m6_01_config\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"head\":\"");
    for(size_t i=0;i<n && i<400;i++) { char c=s[i];*o++=c=='\n'?'|':(c>=0x20 && c<0x7f && c!='"' && c!='\\')?c:'.'; }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}

static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static unsigned char gz[GZ_CAP];
static char text[TEXT_CAP];

/* Whether LINE is one of TEXT's lines; within the first LIMIT lines when LIMIT. */
static int has_line(const char *t,size_t n,const char *want,unsigned limit) {
    size_t k=slen(want);unsigned line=0;
    for(size_t i=0;i<n;) {
        size_t e=i;while(e<n && t[e]!='\n') e++;
        if(e-i==k && same(t+i,want,k)) return 1;
        if(limit && ++line>=limit) return 0;
        i=e+1;
    }
    return 0;
}

/* The host's zcat, started before the shim is installed (a child exec'd after it would
 * keep its filter): it reads the config.gz from in[1] and writes the text to out[0]. */
static long zcat_pid=-1;
static int zin=-1,zout=-1;
static long zcat_start(void) {
    int in[2],out[2];
    long r=s2(pipe2,in,O_CLOEXEC);if(r) return r;
    r=s2(pipe2,out,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,in[0],0,0);s3(dup3,out[1],1,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *envp[]={0};
        if(on_x86()) { char *argv[]={"/bin/busybox","zcat",0};s3(execve,argv[0],argv,envp); }
        else { char *argv[]={"/system/bin/toybox","zcat",0};s3(execve,argv[0],argv,envp); }
        die(127);
    }
    s1(close,in[0]);s1(close,out[1]);
    zcat_pid=pid;zin=in[1];zout=out[0];
    return 0;
}
/* N bytes of gz through it; the text's length, or a negative errno. The input fits the
 * pipe (CONFIG_GZ fits 64 KiB on both phones' configs; a larger one is read as it goes). */
static long zcat(const unsigned char *data,size_t n,int *code) {
    size_t sent=0,got=0;int ended=0;
    while(sent<n || zout>=0) {
        struct pollfd ready[2]={{zout,POLLIN,0},{sent<n?zin:-1,POLLOUT,0}};
        struct timespec tick={5,0};
        long k=s5(ppoll,ready,2,&tick,0,0);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        if(sent<n && (ready[1].revents&(POLLOUT|POLLERR|POLLHUP))) {
            long w=s3(write,zin,data+sent,n-sent>4096?4096:n-sent);
            if(w>0) sent+=(size_t)w; else if(w!=-EINTR_) sent=n;
            if(sent>=n) { s1(close,zin);zin=-1; }
        }
        if(ready[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            long r=s3(read,zout,text+got,TEXT_CAP-1-got);
            if(r==-EINTR_) continue;
            if(r<=0) { s1(close,zout);zout=-1;ended=1;break; }
            got+=(size_t)r;
            if(got>=TEXT_CAP-1) break;
        }
    }
    if(zin>=0) { s1(close,zin);zin=-1; }
    if(zout>=0) { s1(close,zout);zout=-1; }
    int status=0;long w;
    if(!ended) s2(kill,zcat_pid,SIGKILL);
    do w=waitfor(zcat_pid,&status,0); while(w==-EINTR_);
    *code=(status&127)?-(status&127):((status>>8)&255);
    text[got]=0;
    return (long)got;
}

CASE(m6_01_config) {
    CHECK(80,!zcat_start());
    int r=setup();if(r) return r;
    struct stat st;
    long st_r=gc(newfstatat,AT_FDCWD_,"/proc/config.gz",&st,0);
    seen("stat",st_r);
    CHECK(1,st_r==0);
    seen("mode",(long)st.st_mode);seen("size",(long)st.st_size);
    CHECK(2,st.st_mode==(S_IFREG|0444) && st.st_uid==0 && st.st_gid==0);
    CHECK(3,st.st_size>32 && (unsigned long)st.st_size<=GZ_CAP);
    long fd=gc(openat,AT_FDCWD_,"/proc/config.gz",O_RDONLY|O_CLOEXEC,0);
    CHECK(4,fd>=0);
    size_t got=0;
    for(;;) {
        long k=gc(read,fd,gz+got,GZ_CAP-got,0);
        if(k==-EINTR_) continue;
        if(k<=0) break;
        got+=(size_t)k;
        if(got>=GZ_CAP) break;
    }
    gc(close,fd,0,0,0);
    seen("read",(long)got);
    CHECK(5,got==(size_t)st.st_size);
    CHECK(6,gz[0]==0x1f && gz[1]==0x8b && gz[2]==8);
    /* A second read from an offset: the same bytes (pread through the node). */
    fd=gc(openat,AT_FDCWD_,"/proc/config.gz",O_RDONLY|O_CLOEXEC,0);
    CHECK(7,fd>=0);
    unsigned char tail[16];
    long k=guest_call(__NR_pread64,fd,(long)tail,sizeof(tail),(long)(got-sizeof(tail)),0,0);
    gc(close,fd,0,0,0);
    CHECK(8,k==(long)sizeof(tail) && same(tail,gz+got-sizeof(tail),sizeof(tail)));
    long w=gc(openat,AT_FDCWD_,"/proc/config.gz",O_WRONLY|O_CLOEXEC,0);
    seen("open_write",w);
    if(w>=0) gc(close,w,0,0,0);
    CHECK(9,w==-EACCES);
    int code=-1;
    long n=zcat(gz,got,&code);
    seen("zcat_code",code);seen("text",n);
    if(n>0) seen_text(text,(size_t)n);
    CHECK(12,n>0 && code==0);
    /* The kernel's config is ASCII text of thousands of lines, not a fragment. */
    CHECK(15,!on_x86() ? n>100000 : n>64);
    CHECK(13,has_line(text,(size_t)n,"# Linux/arm64 6.1.23 Kernel Configuration",8));
    CHECK(14,has_line(text,(size_t)n,"CONFIG_ADVISE_SYSCALLS=y",0));
    return 0;
}
