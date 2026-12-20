/* M3-03: tracefs's trace_marker, as zygote's fork checks it.
 *   m3_03_tracefs   libcutils' atrace opens /sys/kernel/tracing/trace_marker O_WRONLY
 *                   in every process, so zygote64 holds it when it forks system_server.
 *                   The fork walks /proc/self/fd and needs, for each fd: fstat, the
 *                   /proc/self/fd link (checked against its allowlist), F_GETFD,
 *                   F_GETFL and lseek(SEEK_CUR); the child reopens the path with those
 *                   flags and dup3s it over the old number. On the host the App may write
 *                   the kernel's file but not getattr it, so the first fstat failed
 *                   ("Unable to stat 4") and zygote aborted; the guest's file is now the
 *                   service's. Every step is read back through the next call. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define DIE_UNLESS(n,cond) do { if(!(cond)) die(n); } while(0)

#define MARKER "/sys/kernel/tracing/trace_marker"
#define AID_READTRACEFS 3012U
#define SEEK_CUR_ 1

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
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
static long fd_link(long fd,char *out,size_t cap) {
    char path[32]="/proc/self/fd/";char *p=path+14;
    char d[12];unsigned n=0;unsigned long v=(unsigned long)fd;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    *p=0;
    long r=gc(readlinkat,AT_FDCWD_,path,out,cap-1);
    if(r>=0) out[r]=0;
    return r;
}
/* What fd_utils' FileDescriptorInfo::CreateFromFd asks of a regular file. */
static int checked(long fd,long want_fl) {
    struct stat st;
    if(gc(fstat,fd,&st,0,0)) return 1;
    if(!S_ISREG(st.st_mode) || (st.st_mode&07777)!=0222 || st.st_uid!=0 || st.st_gid!=AID_READTRACEFS) return 2;
    char link[128];
    if(fd_link(fd,link,sizeof(link))!=(long)sizeof(MARKER)-1 || !same(link,MARKER,sizeof(MARKER))) return 3;
    if(gc(fcntl,fd,F_GETFD,0,0)!=FD_CLOEXEC) return 4;
    if((gc(fcntl,fd,F_GETFL,0,0)&O_ACCMODE)!=want_fl) return 5;
    if(gc(lseek,fd,0,SEEK_CUR_,0)!=0) return 6;
    return 0;
}

CASE(m3_03_tracefs) {
    int r=setup(); if(r) return r;
    long fd=gc(openat,AT_FDCWD_,MARKER,O_WRONLY|O_CLOEXEC,0);
    CHECK(1,fd>=0);
    r=checked(fd,O_WRONLY);
    CHECK(10+r,!r);
    /* atrace's write: taken whole, and the offset does not move. */
    CHECK(20,gc(write,fd,"B|1|m3_03",9,0)==9);
    CHECK(21,gc(write,fd,"E|1",3,0)==3);
    CHECK(22,gc(lseek,fd,0,SEEK_CUR_,0)==0);
    /* Nothing to read back: the file is a sink. */
    long rd=gc(openat,AT_FDCWD_,MARKER,O_RDONLY|O_CLOEXEC,0);
    CHECK(23,rd>=0);
    char b[8];
    CHECK(24,gc(read,rd,b,sizeof(b),0)==-EINVAL);
    gc(close,rd,0,0,0);
    /* stat by path says the same as fstat. */
    struct stat st;
    CHECK(25,gc(newfstatat,AT_FDCWD_,MARKER,&st,0)==0 && (st.st_mode&07777)==0222 && st.st_gid==AID_READTRACEFS);
    /* The fork child's ReopenOrDetach: open the path with the same flags, dup3 it over
     * the old number, and the fd passes the same checks under that number. */
    long pid=gfork();
    CHECK(30,pid>=0);
    if(!pid) {
        long again=gc(openat,AT_FDCWD_,MARKER,O_WRONLY|O_CLOEXEC,0);
        DIE_UNLESS(1,again>=0);
        DIE_UNLESS(2,guest_call(__NR_dup3,again,fd,O_CLOEXEC,0,0,0)==fd);
        DIE_UNLESS(3,gc(close,again,0,0,0)==0);
        int c=checked(fd,O_WRONLY);
        DIE_UNLESS(10+c,!c);
        DIE_UNLESS(4,gc(write,fd,"C|1|x|1",7,0)==7);
        die(0);
    }
    CHECK(31,child_code(pid)==0);
    /* The parent's fd is untouched by the child's dup3. */
    r=checked(fd,O_WRONLY);
    CHECK(40+r,!r);
    CHECK(50,gc(close,fd,0,0,0)==0);
    CHECK(51,gc(fstat,fd,&st,0,0)==-EBADF);
    return 0;
}

/* m3_03_dirfd: the kernel reads a *at call's dirfd as an int. A caller that loads
 * AT_FDCWD with `mov w0, #-100` leaves the upper half of x0 zero (0x00000000ffffff9c),
 * and that is still AT_FDCWD; zygote64 and init make such calls with relative paths.
 * The walk took it for fd 4294967196 and answered -EBADF. */
#define FDCWD_ZX 0xffffff9cL
CASE(m3_03_dirfd) {
    int r=setup(); if(r) return r;
    CHECK(1,gc(chdir,"/proc/self",0,0,0)==0);
    struct stat st;
    CHECK(2,gc(newfstatat,FDCWD_ZX,".",&st,0)==0 && S_ISDIR(st.st_mode));
    long fd=gc(openat,FDCWD_ZX,"status",O_RDONLY|O_CLOEXEC,0);
    CHECK(3,fd>=0);
    char b[64];
    CHECK(4,gc(read,fd,b,sizeof(b),0)>0 && same(b,"Name:",5));
    gc(close,fd,0,0,0);
    CHECK(5,gc(openat,FDCWD_ZX,"no-such-file",O_RDONLY|O_CLOEXEC,0)==-ENOENT);
    CHECK(6,gc(newfstatat,FDCWD_ZX,"no-such-file",&st,0)==-ENOENT);
    CHECK(7,gc(readlinkat,FDCWD_ZX,"exe",b,sizeof(b))>0);
    /* A real fd number with garbage above 32 bits is that fd, as the kernel truncates. */
    long dir=gc(openat,AT_FDCWD_,"/",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    CHECK(8,dir>=0);
    CHECK(9,gc(newfstatat,dir,"proc/self/status",&st,0)==0);
    CHECK(11,gc(newfstatat,dir|(1L<<32),"proc/self/status",&st,0)==0);
    CHECK(12,gc(newfstatat,dir|(1L<<32),"no-such-file",&st,0)==-ENOENT);
    gc(close,dir,0,0,0);
    CHECK(10,gc(chdir,"/",0,0,0)==0);
    return 0;
}
