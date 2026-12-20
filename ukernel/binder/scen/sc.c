#include "sc.h"
#include <linux/android/binderfs.h>

struct sc_shared *sc_shared;
void *memcpy(void *d,const void *s,size_t n) { char *p=d; const char *q=s; while(n--) *p++=*q++; return d; }
void *memset(void *d,int v,size_t n) { unsigned char *p=d; while(n--) *p++=v; return d; }
size_t sc_len(const char *s) { size_t n=0; while(s[n]) n++; return n; }
int sc_eq(const char *a,const char *b) { while(*a && *a==*b) a++,b++; return *a==*b; }
static void put(char *b,size_t cap,size_t *n,char c) { if(*n+1<cap) b[*n]=c; (*n)++; }
static int vfmt(char *b,size_t cap,const char *f,va_list ap) {
    size_t n=0;
    while(*f) {
        if(*f!='%') { put(b,cap,&n,*f++); continue; }
        f++; int wide=0; if(*f=='l') wide=1,f++;
        char c=*f++; const char *s; char tmp[32]; unsigned k=0; unsigned long v;
        if(c=='s') { s=va_arg(ap,const char *); if(!s) s="(null)"; while(*s) put(b,cap,&n,*s++); continue; }
        if(c=='%') { put(b,cap,&n,'%'); continue; }
        if(c=='d') { long x=wide?va_arg(ap,long):va_arg(ap,int); if(x<0) put(b,cap,&n,'-'); v=x<0?0UL-(unsigned long)x:(unsigned long)x; }
        else v=wide?va_arg(ap,unsigned long):va_arg(ap,unsigned);
        unsigned base=c=='x'?16:10;
        do { tmp[k++]="0123456789abcdef"[v%base]; v/=base; } while(v);
        while(k) put(b,cap,&n,tmp[--k]);
    }
    if(cap) b[n<cap?n:cap-1]=0;
    return (int)n;
}
int sc_fmt(char *b,size_t n,const char *f,...) { va_list ap; va_start(ap,f); int r=vfmt(b,n,f,ap); va_end(ap); return r; }
struct sc_actor *sc_self(void) {
    int tid=s0(gettid);
    for(int i=0;i<sc_shared->count;i++) if(sc_shared->actors[i].tid==tid) return &sc_shared->actors[i];
    sc_exit(4);
}
void sc_log(const char *f,...) {
    struct sc_actor *a=sc_self(); va_list ap; va_start(ap,f);
    int n=vfmt(a->log+a->len,SC_LOG_CAP-a->len,f,ap); va_end(ap);
    if(n<0 || (unsigned)n+2>=SC_LOG_CAP-a->len) { __atomic_store_n(&sc_shared->failed,4,__ATOMIC_RELEASE); sc_exit(4); }
    a->len+=n; a->log[a->len++]='\n'; a->log[a->len]=0;
}
const char *sc_err(long r) {
    switch(r) {
    case 0:return "0";
#define E(x) case -x:return "-" #x
    E(EPERM); E(ENOENT); E(ESRCH); E(EINTR); E(EIO); E(ENXIO); E(E2BIG); E(EBADF);
    E(EAGAIN); E(ENOMEM); E(EACCES); E(EFAULT); E(EBUSY); E(EEXIST); E(ENODEV);
    E(EINVAL); E(ENFILE); E(EMFILE); E(ENOSPC); E(ESPIPE); E(EROFS); E(EPIPE);
    E(ENOSYS); E(ENOTTY); E(EOVERFLOW); E(ETIMEDOUT); E(ECONNREFUSED); E(EDEADLK);
#undef E
    default: { static char numbers[SC_ACTORS][32];
        unsigned i=sc_self()-sc_shared->actors; sc_fmt(numbers[i],32,"%ld",r); return numbers[i]; }
    }
}
long sc_open(const char *p,int flags) { return s4(openat,-100,p,flags,0); }
void *sc_map(size_t n,int prot,int flags,int fd) { return (void *)s6(mmap,0,n,prot,flags,fd,0); }
void sc_write(const char *s,size_t n) { while(n) { long r=s3(write,1,s,n); if(r==-EINTR) continue; if(r<=0) sc_exit(4); n-=r; s+=r; } }
__attribute__((noreturn)) void sc_exit(int c) { s1(exit_group,c); for(;;) {} }
__attribute__((noreturn)) void sc_fail(const char *why) {
    sc_log("FRAMEWORK-ERROR %s",why); __atomic_store_n(&sc_shared->failed,4,__ATOMIC_RELEASE); sc_exit(4);
}
uint64_t sc_now(void) { struct timespec t={0}; s2(clock_gettime,CLOCK_MONOTONIC,&t); return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec; }
void sc_sleep_ms(unsigned ms) { struct timespec t={ms/1000,(ms%1000)*1000000L},rem;
    while(s2(nanosleep,&t,&rem)==-EINTR) t=rem; }
static void wake(int *p) { s6(futex,p,FUTEX_WAKE,0x7fffffff,0,0,0); }
void sc_post(unsigned step) { if(step>=2048) sc_fail("step overflow"); __atomic_store_n(&sc_shared->steps[step],1,__ATOMIC_RELEASE); wake(&sc_shared->steps[step]); }
int sc_wait_ms(unsigned step,unsigned ms) {
    if(step>=2048) sc_fail("step overflow");
    uint64_t end=sc_now()+(uint64_t)ms*1000000;
    while(!__atomic_load_n(&sc_shared->steps[step],__ATOMIC_ACQUIRE)) {
        uint64_t now=sc_now(); if(now>=end) return 0;
        uint64_t left=end-now; struct timespec t={left/1000000000,left%1000000000};
        s6(futex,&sc_shared->steps[step],FUTEX_WAIT,0,&t,0,0);
    }
    return 1;
}
void sc_wait(unsigned step) { if(!sc_wait_ms(step,10000)) { sc_log("SYNC-TIMEOUT step=%u",step); __atomic_store_n(&sc_shared->failed,4,__ATOMIC_RELEASE); sc_exit(4); } }
const char *sc_pid(int pid) {
    if(!pid) return "0";
    for(int i=1;i<sc_shared->count;i++) if(sc_shared->actors[i].pid==pid && !sc_shared->actors[i].thread) return sc_shared->actors[i].name;
    if(sc_shared->actors[0].pid==pid) return sc_shared->actors[0].name;
    return "?";
}
long sc_clone_thread(long,void *,int *,sc_fn,void *);
#if defined(__x86_64__)
__asm__(".text\n.global sc_clone_thread\n.type sc_clone_thread,@function\n"
"sc_clone_thread:\n push %r12\n push %r13\n mov %rcx,%r12\n mov %r8,%r13\n mov %rdx,%r10\n xor %edx,%edx\n xor %r8d,%r8d\n mov $56,%eax\n syscall\n test %rax,%rax\n jnz 1f\n xor %ebp,%ebp\n mov %r13,%rdi\n call *%r12\n ud2\n1: pop %r13\n pop %r12\n ret\n"
".global _start\n.type _start,@function\n_start:\n mov %rsp,%rdi\n and $-16,%rsp\n xor %ebp,%ebp\n call sc_main\n ud2\n"
".global sc_restorer\nsc_restorer:\n mov $15,%eax\n syscall\n ud2\n");
#else
__asm__(".text\n.global sc_clone_thread\n.type sc_clone_thread,%function\n"
"sc_clone_thread:\n stp x19,x20,[sp,#-16]!\n mov x19,x3\n mov x20,x4\n mov x4,x2\n mov x2,xzr\n mov x3,xzr\n mov x8,#220\n svc #0\n cbnz x0,1f\n mov x0,x20\n blr x19\n brk #0\n1: ldp x19,x20,[sp],#16\n ret\n"
".global _start\n.type _start,%function\n_start:\n mov x0,sp\n bl sc_main\n brk #0\n"
".global sc_restorer\nsc_restorer:\n mov x8,#139\n svc #0\n brk #0\n");
#endif
static void actor_entry(void *p) {
    struct sc_actor *a=p; a->pid=s0(getpid); __atomic_store_n(&a->tid,(int)s0(gettid),__ATOMIC_RELEASE);
    __atomic_store_n(&a->child_tid,a->tid,__ATOMIC_RELEASE); wake(&a->child_tid);
    a->fn(a->arg);
    __atomic_store_n(&a->done,1,__ATOMIC_RELEASE); wake(&a->done);
    if(a->thread) { s1(exit,0); for(;;) {} }
    sc_exit(0);
}
static int spawn(const char *name,sc_fn fn,void *arg,int thread) {
    int i=__atomic_fetch_add(&sc_shared->count,1,__ATOMIC_SEQ_CST);
    if(i>=SC_ACTORS) sc_fail("actor overflow");
    struct sc_actor *a=&sc_shared->actors[i]; sc_fmt(a->name,sizeof(a->name),"%s",name);
    a->fn=fn; a->arg=arg; a->thread=thread;
    long r;
    if(thread) {
        a->stack=sc_map(256*1024,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_STACK,-1);
        if((long)a->stack<0) sc_fail("thread mmap");
        r=sc_clone_thread(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_CHILD_CLEARTID,
            (char *)a->stack+256*1024,&a->child_tid,actor_entry,a);
    } else { r=s5(clone,SIGCHLD,0,0,0,0); if(!r) actor_entry(a); }
    if(r<0) sc_fail("clone");
    uint64_t end=sc_now()+10000000000ULL;
    while(!__atomic_load_n(&a->tid,__ATOMIC_ACQUIRE)) {
        struct timespec t={0,10000000}; s6(futex,&a->child_tid,FUTEX_WAIT,0,&t,0,0);
        if(sc_now()>end) sc_fail("actor start");
    }
    return i;
}
int sc_fork(const char *n,sc_fn f,void *a) { return spawn(n,f,a,0); }
int sc_thread(const char *n,sc_fn f,void *a) { return spawn(n,f,a,1); }
void sc_join(int i) {
    struct sc_actor *a=&sc_shared->actors[i]; uint64_t end=sc_now()+10000000000ULL;
    if(!a->thread) {
        int status=0; long r;
        do { r=s4(wait4,a->pid,&status,0,0); } while(r==-EINTR);
        a->status=status; if(r<0 || status) sc_fail("actor exit"); return;
    }
    while(__atomic_load_n(&a->child_tid,__ATOMIC_ACQUIRE)) {
        int v=__atomic_load_n(&a->child_tid,__ATOMIC_ACQUIRE);
        struct timespec t={0,10000000}; s6(futex,&a->child_tid,FUTEX_WAIT,v,&t,0,0);
        if(sc_now()>end) sc_fail("thread join");
    }
    s2(munmap,a->stack,256*1024);
}
static void sigusr(int sig) { (void)sig; sc_self()->sig=1; }
extern void sc_restorer(void);
void sc_signal(int restart) {
    struct { void (*handler)(int); unsigned long flags; void (*restorer)(void); unsigned long mask; } a={sigusr,0,sc_restorer,0};
    if(restart) a.flags|=0x10000000;
#if defined(__x86_64__)
    a.flags|=0x04000000;
#endif
    if(s4(rt_sigaction,SIGUSR1,&a,0,8)<0) sc_fail("sigaction");
}
/* One instruction each, so a fault's pc says which, and the handler resumes past it. */
extern char sc_load[],sc_load_end[],sc_store[],sc_store_end[];
#if defined(__x86_64__)
__asm__(".text\nsc_load:\n movb (%rdi),%al\nsc_load_end:\n ret\nsc_store:\n movb $0,(%rdi)\nsc_store_end:\n ret\n");
#define PC_WORD 21 /* ucontext: flags, link, three of stack, then sigcontext.rip at r8+16 */
#else
__asm__(".text\nsc_load:\n ldrb w0,[x0]\nsc_load_end:\n ret\nsc_store:\n strb wzr,[x0]\nsc_store_end:\n ret\n");
#define PC_WORD 55 /* ucontext: 176 bytes to sigcontext, then fault_address, 31 regs, sp */
#endif
static void fault(int sig,void *si,void *uc) {
    unsigned long *pc=(unsigned long *)uc+PC_WORD; struct sc_actor *a=sc_self();
    if(*pc!=(unsigned long)sc_load && *pc!=(unsigned long)sc_store) s1(exit_group,99);
    a->fsig=sig; a->fcode=((int *)si)[2];
    *pc=*pc==(unsigned long)sc_load?(unsigned long)sc_load_end:(unsigned long)sc_store_end;
}
void sc_guard(void) {
    struct { void (*handler)(int,void *,void *); unsigned long flags; void (*restorer)(void); unsigned long mask; } a={fault,4,sc_restorer,0}; /* SA_SIGINFO */
#if defined(__x86_64__)
    a.flags|=0x04000000;
#endif
    if(s4(rt_sigaction,SIGSEGV,&a,0,8)<0 || s4(rt_sigaction,SIGBUS,&a,0,8)<0) sc_fail("sigaction");
}
long sc_touch(void *p,int store) {
    struct sc_actor *a=sc_self(); a->fsig=0; a->fcode=0;
    ((void (*)(void *))(store?sc_store:sc_load))(p);
    return a->fsig?(long)a->fsig<<8|a->fcode:0;
}
void sc_kill_actor(int i,int sig) { struct sc_actor *a=&sc_shared->actors[i]; s3(tgkill,a->pid,a->tid,sig); }
int sc_private(unsigned iter) {
    int fd=sc_open("/dev/binderfs/binder-control",O_RDWR|O_CLOEXEC); if(fd<0) sc_fail("binder-control open");
    struct binderfs_device d={0}; sc_fmt(d.name,sizeof(d.name),"sc%di%u",(int)s0(getpid),iter);
    long r=s3(ioctl,fd,BINDER_CTL_ADD,&d); s1(close,fd); if(r<0) sc_fail("BINDER_CTL_ADD");
    sc_fmt(sc_shared->device,sizeof(sc_shared->device),"/dev/binderfs/%s",d.name);
    /* Real binderfs makes it 0600. The clean-room node is not a host file, and is 0666. */
    long m=s3(fchmodat,-100,sc_shared->device,0666); if(m<0 && m!=-2) sc_fail("device chmod");
    return 0;
}
static size_t transcript(char *out,const char *name) {
    size_t n=sc_fmt(out,SC_TEXT_CAP,"# scenario %s\n",name);
    for(int i=0;i<sc_shared->count;i++) {
        struct sc_actor *a=&sc_shared->actors[i]; n+=sc_fmt(out+n,SC_TEXT_CAP-n,"@%s\n",a->name);
        if(n+a->len+8>=SC_TEXT_CAP) sc_exit(4);
        memcpy(out+n,a->log,a->len); n+=a->len;
    }
    memcpy(out+n,"# end\n",6); return n+6;
}
__attribute__((noreturn)) void sc_run(const struct scenario *which,int loop,int loop_mode) {
    sc_shared=sc_map(sizeof(*sc_shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1);
    char *first=sc_map(SC_TEXT_CAP,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    char *next=sc_map(SC_TEXT_CAP,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    if((long)sc_shared<0 || (long)first<0 || (long)next<0) sc_exit(4);
    size_t firstn=0;
    for(int iter=1;iter<=loop;iter++) {
        memset(sc_shared,0,sizeof(*sc_shared)); sc_shared->count=1;
        sc_fmt(sc_shared->actors[0].name,32,"main");
        long pid=s5(clone,SIGCHLD,0,0,0,0); if(pid<0) sc_exit(4);
        if(!pid) {
            s2(setpgid,0,0); sc_shared->pgid=s0(getpid);
            sc_shared->actors[0].pid=s0(getpid); sc_shared->actors[0].tid=s0(gettid);
            sc_private(iter); which->run(0); sc_exit(0);
        }
        s2(setpgid,pid,pid);
        int status=0,watch=0; uint64_t end=sc_now()+30000000000ULL;
        for(;;) {
            long r=s4(wait4,pid,&status,1,0); if(r==pid) break;
            if(sc_shared->failed) { s2(kill,-pid,SIGKILL); s4(wait4,pid,&status,0,0); break; }
            if(sc_now()>=end) { watch=1; s2(kill,-pid,SIGKILL); s4(wait4,pid,&status,0,0); break; }
            struct timespec t={0,10000000}; s2(nanosleep,&t,0);
        }
        s2(kill,-pid,SIGKILL);
        if(sc_shared->device[0]) s3(unlinkat,-100,sc_shared->device,0);
        size_t n=transcript(next,which->name);
        if(iter==1) { memcpy(first,next,n); firstn=n; sc_write(first,firstn); }
        if(watch) { sc_write("# WATCHDOG\n",11); sc_exit(3); }
        if(status || sc_shared->failed) sc_exit(4);
        size_t at=0; while(at<n && at<firstn && next[at]==first[at]) at++;
        if(at<n || at<firstn) {
            unsigned line=1; size_t start=0; for(size_t j=0;j<at;j++) if(first[j]=='\n') line++,start=j+1;
            char b[128]; int z=sc_fmt(b,sizeof(b),"# LOOP-DIFF iter=%d line=%u\n",iter,line); sc_write(b,z);
            size_t e=start; while(e<firstn && first[e]!='\n') e++; sc_write(first+start,e-start); sc_write("\n",1);
            e=start; while(e<n && next[e]!='\n') e++; sc_write(next+start,e-start); sc_write("\n",1); sc_exit(5);
        }
    }
    if(loop_mode) { char b[64]; int n=sc_fmt(b,sizeof(b),"# LOOP-OK %d\n",loop); sc_write(b,n); }
    sc_exit(0);
}
