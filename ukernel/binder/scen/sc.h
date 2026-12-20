#ifndef BINDER_SC_H
#define BINDER_SC_H
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <asm/unistd.h>
#include <asm/signal.h>
#include <asm/stat.h>
#include <linux/sched.h>
#include <linux/mman.h>
#include <linux/fcntl.h>
#include <linux/futex.h>
#include <linux/time.h>
#include <linux/eventpoll.h>
#include <linux/errno.h>

#if defined(__x86_64__)
static inline long sys(long n,long a,long b,long c,long d,long e,long f) {
    register long r10 __asm__("r10")=d, r8 __asm__("r8")=e, r9 __asm__("r9")=f;
    __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory","cc");
    return n;
}
#elif defined(__aarch64__)
static inline long sys(long n,long a,long b,long c,long d,long e,long f) {
    register long x8 __asm__("x8")=n, x0 __asm__("x0")=a, x1 __asm__("x1")=b;
    register long x2 __asm__("x2")=c, x3 __asm__("x3")=d, x4 __asm__("x4")=e, x5 __asm__("x5")=f;
    __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory","cc");
    return x0;
}
#else
#error unsupported architecture
#endif
#define s0(n) sys(__NR_##n,0,0,0,0,0,0)
#define s1(n,a) sys(__NR_##n,(long)(a),0,0,0,0,0)
#define s2(n,a,b) sys(__NR_##n,(long)(a),(long)(b),0,0,0,0)
#define s3(n,a,b,c) sys(__NR_##n,(long)(a),(long)(b),(long)(c),0,0,0)
#define s4(n,a,b,c,d) sys(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define s5(n,a,b,c,d,e) sys(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),0)
#define s6(n,a,b,c,d,e,f) sys(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define PAGE 4096UL
#define SC_ACTORS 40
#define SC_LOG_CAP (128*1024)
#define SC_TEXT_CAP (SC_ACTORS*SC_LOG_CAP)
typedef void (*sc_fn)(void *);
struct sc_actor {
    char name[32];
    int pid, tid, child_tid, done, thread, sig, status, fsig, fcode;
    void *stack;
    sc_fn fn;
    void *arg;
    unsigned len, nh, nb, ne;
    uint32_t handles[512];
    uint32_t errors[512];
    uint64_t buffers[1024];
    char log[SC_LOG_CAP];
};
struct sc_shared {
    int count, failed, finished, pgid;
    int steps[2048];
    unsigned long values[128];
    char device[300];
    struct sc_actor actors[SC_ACTORS];
};
extern struct sc_shared *sc_shared;
void *memcpy(void *,const void *,size_t);
void *memset(void *,int,size_t);
size_t sc_len(const char *);
int sc_eq(const char *,const char *);
int sc_fmt(char *,size_t,const char *,...);
void sc_log(const char *,...);
const char *sc_err(long);
long sc_open(const char *,int);
void *sc_map(size_t,int,int,int);
void sc_write(const char *,size_t);
__attribute__((noreturn)) void sc_exit(int);
__attribute__((noreturn)) void sc_fail(const char *);
struct sc_actor *sc_self(void);
const char *sc_pid(int);
int sc_fork(const char *,sc_fn,void *);
int sc_thread(const char *,sc_fn,void *);
void sc_join(int);
void sc_post(unsigned);
int sc_wait_ms(unsigned,unsigned);
void sc_wait(unsigned);
void sc_sleep_ms(unsigned);
uint64_t sc_now(void);
void sc_signal(int restart);
void sc_kill_actor(int,int);
int sc_private(unsigned);
/* Catch SIGSEGV and SIGBUS around sc_touch, for this process and its children. */
void sc_guard(void);
/* Load or store one byte. 0, or signal<<8|si_code if that faulted. */
long sc_touch(void *,int store);
struct scenario { const char *name; sc_fn run; };
extern const struct scenario scenarios[];
int sc_main(long *);
__attribute__((noreturn)) void sc_run(const struct scenario *,int,int);
#endif
