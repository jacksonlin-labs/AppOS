/* M3-13: getpeercon (SO_PEERSEC) gives the peer's guest context. Two guest processes
 * under the production filters with contexts of their own, each end of a unix stream
 * and seqpacket connection asks, and the answer must be the other's
 * /proc/<pid>/attr/current, NUL and all, as read through the guest. A socketpair's
 * peer is its creator on both ends, also in a child that has since changed context.
 * Sockets the kernel gives no peer label (dgram, listening, unconnected) and too short
 * a buffer answer as the kernel does. Protocol and state on x86_64; on a device the
 * host's answer would be the App's own domain, which is what this replaces. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WTERMSIG(s) ((s)&127)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define DIE_UNLESS(n,cond) do { if(!(cond)) die(n); } while(0)
#define SOL_SOCKET_ 1
#define SO_PEERSEC_ 31
#define STREAM_ 1
#define DGRAM_ 2
#define SEQPACKET_ 5
#define PARENT_CTX "u:r:m313p:s0"
#define CHILD_CTX "u:r:m313c:s0"

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static int stubs_load(void) {
    char *p=anon(PAGE); if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start); memcpy(p,stub_start,n); arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    return 0;
}
static int setup(void) {
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_image()) return 93;
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 94;
    return 0;
}

static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0; long r;
    do r=gc(wait4,pid,&status,0,0); while(r==-EINTR);
    if(r!=pid) return 200;
    return WIFEXITED(status)?(int)WEXITSTATUS(status):210+WTERMSIG(status);
}
static int same(const void *a, const void *b, size_t n) {
    const unsigned char *x=a,*y=b; for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0; return 1;
}
static char *num(char *o, long v) {
    char d[24]; int k=0; do { d[k++]=(char)('0'+v%10); v/=10; } while(v);
    while(k) *o++=d[--k]; *o=0; return o;
}
static char *cat(char *o, const char *s) { while(*s) *o++=*s++; *o=0; return o; }

static int set_ctx(const char *ctx) {
    long f=gc(openat,AT_FDCWD_,"/proc/self/attr/current",O_WRONLY|O_CLOEXEC,0); if(f<0) return 0;
    long n=gc(write,f,ctx,slen(ctx),0); gc(close,f,0,0,0); return n==(long)slen(ctx);
}
/* What getpidcon reads: /proc/<pid>/attr/current, with its NUL. */
static long pidcon(long pid, char *out, size_t cap) {
    char path[64]; char *o=cat(path,"/proc/"); o=num(o,pid); cat(o,"/attr/current");
    long f=gc(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0); if(f<0) return f;
    long n=gc(read,f,out,cap,0); gc(close,f,0,0,0); return n;
}
static long peersec(long fd, char *out, int *len) { return gc6(getsockopt,fd,SOL_SOCKET_,SO_PEERSEC_,out,len,0); }
/* SO_PEERSEC on fd is exactly pid's context. */
static int peer_is(long fd, long pid) {
    char want[256], got[256]; long n=pidcon(pid,want,sizeof(want));
    int len=sizeof(got);
    return n>1 && !peersec(fd,got,&len) && len==n && same(got,want,(size_t)n) && got[n-1]==0;
}
static int peer_is_ctx(long fd, const char *ctx) {
    char got[256]; int len=sizeof(got); size_t n=slen(ctx)+1;
    return !peersec(fd,got,&len) && len==(int)n && same(got,ctx,n);
}

struct sun { unsigned short family; char path[108]; };
/* An abstract name of this run's own: no file system in the way. */
static unsigned sun_name(struct sun *a, long tag, int kind) {
    memset(a,0,sizeof(*a)); a->family=1;
    char *o=cat(a->path+1,"appos-m3-13-"); o=num(o,tag); *o++='-'; o=num(o,kind);
    return (unsigned)(2+(o-a->path));
}

/* A connection between two processes with different contexts: each end's peer is the
 * other process. The child listens, the parent connects. */
static int connected(int kind) {
    int r=setup(); if(r) return r;
    CHECK(1,set_ctx(PARENT_CTX));
    int up[2], down[2]; CHECK(2,!gc(pipe2,up,O_CLOEXEC,0,0) && !gc(pipe2,down,O_CLOEXEC,0,0));
    long me=gc(getpid,0,0,0,0);
    struct sun a; unsigned alen=sun_name(&a,me,kind);
    long pid=gfork(); CHECK(3,pid>=0);
    if(!pid) {
        DIE_UNLESS(1,set_ctx(CHILD_CTX));
        long s=gc(socket,1,kind|SOCK_CLOEXEC_,0,0); DIE_UNLESS(2,s>=0);
        DIE_UNLESS(3,!gc(bind,s,&a,alen,0) && !gc(listen,s,1,0,0));
        char none[64]; int len=sizeof(none);
        DIE_UNLESS(4,peersec(s,none,&len)==-ENOPROTOOPT);
        DIE_UNLESS(5,gc(write,up[1],"r",1,0)==1);
        long c=gc(accept4,s,0,0,SOCK_CLOEXEC_); DIE_UNLESS(6,c>=0);
        DIE_UNLESS(7,peer_is(c,gc(getppid,0,0,0,0)) && peer_is_ctx(c,PARENT_CTX));
        char go; DIE_UNLESS(8,gc(read,down[0],&go,1,0)==1);
        die(0);
    }
    char ready; if(gc(read,up[0],&ready,1,0)!=1) return 100+child_code(pid);
    long c=gc(socket,1,kind|SOCK_CLOEXEC_,0,0); CHECK(4,c>=0);
    char none[64]; int len=sizeof(none);
    CHECK(5,peersec(c,none,&len)==-ENOPROTOOPT);              /* not connected yet */
    CHECK(6,!gc(connect,c,&a,alen,0));
    CHECK(7,peer_is(c,pid) && peer_is_ctx(c,CHILD_CTX));
    /* Too short: ERANGE and the length it needs. */
    char small[4]; len=sizeof(small);
    CHECK(8,peersec(c,small,&len)==-ERANGE && len==(int)sizeof(CHILD_CTX));
    len=-1; CHECK(9,peersec(c,small,&len)==-EINVAL);
    CHECK(10,gc(write,down[1],"g",1,0)==1);
    CHECK(11,child_code(pid)==0);
    gc(close,c,0,0,0);
    return 0;
}
CASE(m3_13_peersec_stream) { return connected(STREAM_); }
CASE(m3_13_peersec_seqpacket) { return connected(SEQPACKET_); }

/* socketpair: both ends' peer is the process that made it, in a child too, and after
 * the child moved to a context of its own. A dgram pair has no peer label. */
CASE(m3_13_peersec_pair) {
    int r=setup(); if(r) return r;
    CHECK(1,set_ctx(PARENT_CTX));
    int st[2], sp[2], dg[2];
    CHECK(2,!gc(socketpair,1,STREAM_|SOCK_CLOEXEC_,0,st) && !gc(socketpair,1,SEQPACKET_|SOCK_CLOEXEC_,0,sp));
    CHECK(3,!gc(socketpair,1,DGRAM_|SOCK_CLOEXEC_,0,dg));
    long me=gc(getpid,0,0,0,0);
    CHECK(4,peer_is(st[0],me) && peer_is(st[1],me) && peer_is_ctx(st[0],PARENT_CTX));
    CHECK(5,peer_is(sp[0],me) && peer_is(sp[1],me));
    char none[64]; int len=sizeof(none);
    CHECK(6,peersec(dg[0],none,&len)==-ENOPROTOOPT);
    long pid=gfork(); CHECK(7,pid>=0);
    if(!pid) {
        DIE_UNLESS(1,set_ctx(CHILD_CTX));
        DIE_UNLESS(2,peer_is_ctx(st[1],PARENT_CTX) && peer_is_ctx(sp[1],PARENT_CTX));
        die(0);
    }
    CHECK(8,child_code(pid)==0);
    /* Not a socket at all. */
    int p[2]; CHECK(9,!gc(pipe2,p,O_CLOEXEC,0,0));
    len=sizeof(none); CHECK(10,peersec(p[0],none,&len)==-ENOTSOCK);
    return 0;
}
