/* Linux UAPI only: no bionic, CRT, TLS, allocator or errno dependency. */
#ifndef APPOS_SYS_H
#define APPOS_SYS_H
#include <stddef.h>
#include <stdint.h>
#include <asm/unistd.h>
#include <asm/signal.h>
#include <asm/siginfo.h>
#include <asm/sigcontext.h>
#include <asm/ucontext.h>
#include <asm/stat.h>
#include <asm/ptrace.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/prctl.h>
#include <linux/sched.h>
#include <linux/mman.h>
#include <linux/fcntl.h>
#include <linux/futex.h>
#include <linux/ptrace.h>
#include <linux/elf.h>
#include <linux/auxvec.h>
#include <linux/eventpoll.h>
#include <linux/memfd.h>
#include <linux/openat2.h>
#include <linux/resource.h>
#include <linux/time.h>
#include <linux/utsname.h>

#define PAGE 4096UL
#define AT_FDCWD_ (-100)
#define AT_EMPTY_PATH_ 0x1000
#define TAG 0x0a05
#define MAGIC 0x1234
#define THREAD_FLAGS (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM)
_Static_assert(sizeof(struct __kernel_sigaction)==32, "64-bit kernel sigaction ABI");
_Static_assert(offsetof(siginfo_t,si_syscall)==24, "SIGSYS siginfo ABI");
_Static_assert(offsetof(struct seccomp_data,nr)==0 && offsetof(struct seccomp_data,arch)==4 &&
               offsetof(struct seccomp_data,instruction_pointer)==8, "seccomp BPF offsets");

#if defined(__aarch64__)
#include "arch/aarch64.h"
#elif defined(__x86_64__)
#include "arch/x86_64.h"
#else
#error "AppOS loader supports only aarch64 and x86_64"
#endif
#define s0(n) sc(__NR_##n,0,0,0,0,0,0)
#define s1(n,a) sc(__NR_##n,(long)(a),0,0,0,0,0)
#define s2(n,a,b) sc(__NR_##n,(long)(a),(long)(b),0,0,0,0)
#define s3(n,a,b,c) sc(__NR_##n,(long)(a),(long)(b),(long)(c),0,0,0)
#define s4(n,a,b,c,d) sc(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define s5(n,a,b,c,d,e) sc(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),0)
#define s6(n,a,b,c,d,e,f) sc(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
static __attribute__((noreturn)) void die(int code) {
    s1(exit_group, code);
    for (;;) {}
}
void *memset(void *, int, size_t);
void *memcpy(void *, const void *, size_t);
#ifdef APPOS_ENTRY
/* Clang can emit these even with -ffreestanding; keep them inside each ELF. */
void *memset(void *p, int v, size_t n) {
    unsigned char *d=p; while (n--) *d++=(unsigned char)v; return p;
}
void *memcpy(void *p, const void *q, size_t n) {
    unsigned char *d=p; const unsigned char *s=q; while (n--) *d++=*s++; return p;
}
#endif
static size_t slen(const char *s) { size_t n=0; while(s[n]) n++; return n; }
static int equal(const char *a, const char *b) {
    while (*a && *a==*b) { a++; b++; } return *a==*b;
}
static int bad(long n) { return (unsigned long)n >= (unsigned long)-4095; }
static long writeall(int fd, const void *buf, size_t n) {
    const char *p=buf; size_t done=0;
    while (done<n) {
        long r=s3(write,fd,p+done,n-done);
        if(r==-4) continue;
        if(r<=0) return r ? r : -5;
        done+=(size_t)r;
    }
    return (long)done;
}
static long readall(int fd, void *buf, size_t n) {
    char *p=buf; size_t done=0;
    while(done<n) {
        long r=s3(read,fd,p+done,n-done);
        if(r==-4) continue;
        if(r<=0) return r ? r : -5;
        done+=(size_t)r;
    }
    return (long)done;
}
static long openfile(const char *p, int flags, int mode) { return s4(openat,AT_FDCWD_,p,flags,mode); }
static long readfile(const char *p, char *b, size_t cap) {
    long fd=openfile(p,O_RDONLY|O_CLOEXEC,0); if(fd<0) return fd;
    size_t n=0;
    while(n+1<cap) {
        long r=s3(read,fd,b+n,cap-1-n);
        if(r==-4) continue;
        if(r<0) { s1(close,fd); return r; }
        if(!r) break;
        n+=(size_t)r;
    }
    s1(close,fd); b[n]=0; return (long)n;
}
static long forkproc(void) { return s5(clone,SIGCHLD,0,0,0,0); }
static long waitfor(long pid, int *status, int flags) { return s4(wait4,pid,status,flags,0); }
static uint64_t now(void) {
    struct timespec t={0};
    if(s2(clock_gettime,CLOCK_MONOTONIC,&t)<0) die(120);
    return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;
}
static void pause_ns(uint64_t n) {
    struct timespec t={(long)(n/1000000000ULL),(long)(n%1000000000ULL)}, rem;
    while(s2(nanosleep,&t,&rem)==-4) t=rem;
}
static void *mapmem(size_t n, int prot, int flags, int fd) {
    return (void *)s6(mmap,0,n,prot,flags,fd,0);
}
static void *anon(size_t n) { return mapmem(n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1); }

/* Execute syscalls from outside the fixed image's exempt text range. */
typedef long (*foreign_fn)(long,long,long);
static foreign_fn foreign_page(void) {
    void *p=anon(PAGE); if(bad((long)p)) return 0;
    memcpy(p,foreign_svc_stub,FOREIGN_SVC_STUB_LEN); arch_icache_sync(p,FOREIGN_SVC_STUB_LEN);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)<0) { s2(munmap,p,PAGE); return 0; }
    return (foreign_fn)p;
}

/* Kernel socket ABI; deliberately avoid libc's socket/signal type wrappers. */
struct iov { void *base; unsigned long len; };
struct msg { void *name; unsigned int namelen; struct iov *iov; unsigned long iovlen;
             void *control; unsigned long controllen; unsigned int flags; };
struct cmsg { unsigned long len; int level, type; };
_Static_assert(sizeof(struct iov)==16 && sizeof(struct msg)==56 && sizeof(struct cmsg)==16, "64-bit SCM_RIGHTS ABI");
#define AF_UNIX_ 1
#define SEQPACKET_ 5
#define STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
static long pair(int p[2], int kind) { return s4(socketpair,AF_UNIX_,kind|SOCK_CLOEXEC_,0,p); }
static long sendfd(int sock, int fd) {
    union { unsigned long align; char bytes[24]; } c={0};
    struct cmsg *h=(struct cmsg *)c.bytes; h->len=20; h->level=1; h->type=1;
    memcpy(c.bytes+16,&fd,4);
    char b='F'; struct iov i={&b,1}; struct msg m={0};
    m.iov=&i; m.iovlen=1; m.control=&c; m.controllen=24;
    return s3(sendmsg,sock,&m,0);
}
static long recvfd(int sock) {
    union { unsigned long align; char bytes[24]; } c={0};
    char b; struct iov i={&b,1}; struct msg m={0};
    m.iov=&i; m.iovlen=1; m.control=&c; m.controllen=24;
    long r=s3(recvmsg,sock,&m,0); if(r<0) return r;
    struct cmsg *h=(struct cmsg *)c.bytes;
    if(r!=1 || (m.flags&8) || m.controllen<20 || h->len!=20 || h->level!=1 || h->type!=1) return -74;
    int fd; memcpy(&fd,c.bytes+16,4); return fd;
}
#endif
