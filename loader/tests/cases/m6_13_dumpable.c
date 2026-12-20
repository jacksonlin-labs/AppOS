/* M6-13 (M6-16 known limit 1; docs/12 §3.2): guest code that jumps to a `svc #0; ret`
 * (`syscall; ret`) in the loader's text reaches the kernel without the shim's pid checks
 * (m6_16_text has the gadget). Against the service, what is left is the kernel's dumpable
 * check, and the service clears its dumpable flag first thing (ukernel/service/src/main.rs):
 *
 *   m6_13_dumpable  through the gadget, on the instance's service: PTRACE_SEIZE and
 *                   PTRACE_ATTACH, process_vm_readv, pidfd_getfd (on a pidfd the gadget
 *                   opened) are EPERM, /proc/<pid>/mem does not open; the same gadget on a
 *                   guest child of this case (dumpable: the exec) reads its memory, so the
 *                   refusal is the target's flag, not the gadget. The process that started
 *                   this one (on a device the App's main process; on the x86_64 loop the
 *                   runner) gets the same calls, recorded only (info row): a debuggable
 *                   App is dumpable by design; a release App is not (zygote's setuid).
 *
 * The service's pid comes from its control-channel hello, checked against SO_PEERCRED
 * and this uid; where /proc shows it (no hidepid), its argv[0] is also checked to be
 * libapposkernel.so. This case holds the control connection through the probes so its
 * closure cannot stop the service early. Before the spawn this process makes itself
 * a child subreaper, so the service (an orphan of the spawn's middle fork) is its child:
 * Yama's ptrace_scope 1 (the x86_64 loop's engine has it) admits a tracer's descendants
 * only, and without this it would refuse the service whatever its flag. The scope is in
 * the info row. Base: the service is dumpable and the gadget's SEIZE and read succeed. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/errno.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define EINTR_ 4
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#define PTRACE_ATTACH_ 16
#define PTRACE_DETACH_ 17
#define PTRACE_SEIZE_ 0x4206
#define SIGKILL_ 9
#define WALL_ 0x40000000
#define PR_SET_CHILD_SUBREAPER_ 36

static int setup(const char *arg) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static char row[640];
static size_t rown;
static void row_text(const char *t) { while(*t && rown<sizeof(row)-2) row[rown++]=*t++; }
static void row_num(const char *k,long v) {
    if(row[rown-1]!='{') row_text(",");
    row_text("\"");row_text(k);row_text("\":");
    char d[24];unsigned m=0;int neg=v<0;unsigned long u=neg?0UL-(unsigned long)v:(unsigned long)v;
    do { d[m++]=(char)('0'+u%10); u/=10; } while(u);
    if(neg) row_text("-");
    while(m) { char ch[2]={d[--m],0}; row_text(ch); }
}
static void row_begin(const char *what) {
    rown=0;row_text("{\"check\":\"m6_13_dumpable\",\"case\":\"");row_text(what);
    row_text("\",\"result\":\"info\",\"detail\":{");
}
static void row_end(void) { row_text("}}\n"); writeall(1,row,rown); }

/* A `svc #0; ret` or `syscall; ret` inside the loader's text window (as m6_16_text). */
static const void *text_gadget(void) {
#if defined(__aarch64__)
    for(const uint32_t *w=(const uint32_t *)(void *)__text_start;
        (const char *)(w+2)<=(const char *)__text_end;w++)
        if(w[0]==0xd4000001U && w[1]==0xd65f03c0U) return w;
#else
    for(const unsigned char *b=(const unsigned char *)__text_start;b+3<=(const unsigned char *)__text_end;b++)
        if(b[0]==0x0f && b[1]==0x05 && b[2]==0xc3) return b;
#endif
    return 0;
}
/* Foreign code that loads six arguments and jumps to the gadget, whose ret comes back to
 * the caller: tramp(nr, a, b, c, d, e, f, gadget). */
static long (*tramp)(long,long,long,long,long,long,long,const void *);
static int tramp_make(void) {
#if defined(__aarch64__)
    static const uint32_t code[]={
        0xaa0003e8U,   /* mov x8, x0 */
        0xaa0103e0U,   /* mov x0, x1 */
        0xaa0203e1U,   /* mov x1, x2 */
        0xaa0303e2U,   /* mov x2, x3 */
        0xaa0403e3U,   /* mov x3, x4 */
        0xaa0503e4U,   /* mov x4, x5 */
        0xaa0603e5U,   /* mov x5, x6 */
        0xd61f00e0U,   /* br x7 */
    };
#else
    static const unsigned char code[]={
        0x48,0x89,0xf8,             /* mov %rdi,%rax */
        0x48,0x89,0xf7,             /* mov %rsi,%rdi */
        0x48,0x89,0xd6,             /* mov %rdx,%rsi */
        0x48,0x89,0xca,             /* mov %rcx,%rdx */
        0x4d,0x89,0xc2,             /* mov %r8,%r10 */
        0x4d,0x89,0xc8,             /* mov %r9,%r8 */
        0x4c,0x8b,0x4c,0x24,0x08,   /* mov 0x8(%rsp),%r9 */
        0x4c,0x8b,0x5c,0x24,0x10,   /* mov 0x10(%rsp),%r11 */
        0x41,0xff,0xe3,             /* jmp *%r11 */
    };
#endif
    char *p=anon(PAGE);if(bad((long)p)) return 0;
    memcpy(p,code,sizeof(code));arch_icache_sync(p,sizeof(code));
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 0;
    tramp=(void *)p;
    return 1;
}
static const void *gadget;
#define kc(n,a,b,c,d,e,f) tramp(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f),gadget)

/* Nonzero when they differ. */
static int differ(const void *a,const void *b,unsigned long n) {
    const unsigned char *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 1;
    return 0;
}

static void dec(char *out,long v) {
    char d[24];unsigned m=0;
    do { d[m++]=(char)('0'+v%10); v/=10; } while(v);
    while(m) *out++=d[--m];
    *out=0;
}
static void proc_path(char *out,long pid,const char *leaf) {
    const char *p="/proc/";while(*p) *out++=*p++;
    dec(out,pid);while(*out) out++;
    *out++='/';while(*leaf) *out++=*leaf++;
    *out=0;
}

static int ctl_hello(const char *s) {
    size_t n=slen(s);
    for(size_t i=0;i+15<=n;i++) if(!differ(s+i,"\"event\":\"hello\"",15)) return 1;
    return 0;
}

/* -- control channel: the service's hello, authenticated by SO_PEERCRED ----------------- */

struct ctl_sun { uint16_t family; char path[108]; };
struct ctl_cred { int32_t pid; uint32_t uid, gid; };
static char app_name[48];
static long app_listen(void) {
    memcpy(app_name,"appos.m613.",11);dec(app_name+11,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct ctl_sun a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long wait_in(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=s5(ppoll,&p,1,&t,0,0); while(r==-EINTR_);
    return r;
}
static long app_accept(long s,long ms) {
    if(wait_in(s,ms)!=1) return -ETIMEDOUT;
    long c;
    do c=s4(accept4,s,0,0,SOCK_CLOEXEC_); while(c==-EINTR_);
    return c;
}
static long peer(long fd,struct ctl_cred *c) {
    uint32_t len=sizeof(*c);
    return s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,c,&len);
}
/* The hello has no attached fd; read its header and payload even when split. */
static long app_read(long fd,char *out,unsigned n,long ms) {
    unsigned have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,out+have,n-have);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned)r;
    }
    return 0;
}
static long app_recv(long fd,char *out,unsigned cap,long ms) {
    uint32_t n;
    long r=app_read(fd,(char *)&n,4,ms);
    if(r) return r;
    if(n<2 || n>=cap) return -EMSGSIZE;
    r=app_read(fd,out,n,ms);
    if(r) return r;
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static long app_attach(long listener,long *service) {
    long c=app_accept(listener,10000);
    if(c<0) return c;
    struct ctl_cred cr;
    if(peer(c,&cr) || cr.uid!=(uint32_t)s0(getuid) || cr.pid<=0) { s1(close,c);return -EACCES; }
    char got[256];
    if(app_recv(c,got,sizeof(got),5000) || !ctl_hello(got)) {
        s1(close,c);return -EPROTO;
    }
    /* Only the numeric pid is compared, independent of JSON field order. */
    size_t n=slen(got);
    for(size_t i=0;i+6<=n;i++) if(!differ(got+i,"\"pid\":",6)) {
        const char *p=got+i+6;while(*p==' ' || *p=='\t') p++;
        long pid=0;unsigned digits=0;
        while(*p>='0' && *p<='9' && digits<10) { pid=pid*10+(*p++-'0');digits++; }
        while(*p==' ' || *p=='\t') p++;
        if(digits && (*p==',' || *p=='}') && pid==cr.pid) { *service=cr.pid;return c; }
        break;
    }
    s1(close,c);return -EPROTO;
}

/* PPid from /proc/<pid>/status; -1 where /proc does not show it. */
static long parent_of(long pid) {
    char path[48];proc_path(path,pid,"status");
    long fd=s4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return -1;
    static char b[2048];long n=s3(read,fd,b,sizeof(b)-1);s1(close,fd);
    if(n<=0) return -1;
    b[n]=0;
    for(char *p=b;*p;p++) if(p[0]=='\n' && !differ(p+1,"PPid:",5)) {
        p+=6;while(*p==' ' || *p=='\t') p++;
        long v=0;while(*p>='0' && *p<='9') v=v*10+(*p++-'0');
        return v;
    }
    return -1;
}

static char target_bytes[16]="m6_13 dumpable";

/* The kernel's answers to pid through the gadget; a successful trace is undone at once. */
struct answers { long read, seize, attach, pidfd, getfd, mem; };
static void probe(long pid,struct answers *a) {
    char buf[16];
    struct iov local={buf,sizeof(buf)}, remote={target_bytes,sizeof(target_bytes)};
    a->read=kc(process_vm_readv,pid,&local,1,&remote,1,0);
    a->seize=kc(ptrace,PTRACE_SEIZE_,pid,0,0,0,0);
    if(!a->seize) kc(ptrace,PTRACE_DETACH_,pid,0,0,0,0);
    /* ATTACH stops the target: only tried when SEIZE was refused, so it is refused too. */
    a->attach=-ENOEXEC;
    if(a->seize<0) {
        a->attach=kc(ptrace,PTRACE_ATTACH_,pid,0,0,0,0);
        if(!a->attach) {
            int status=0;
            kc(wait4,pid,&status,WALL_,0,0,0);
            kc(ptrace,PTRACE_DETACH_,pid,0,0,0,0);
        }
    }
    a->pidfd=kc(pidfd_open,pid,0,0,0,0,0);
    a->getfd=-ENOEXEC;
    if(a->pidfd>=0) {
        a->getfd=kc(pidfd_getfd,a->pidfd,0,0,0,0,0);
        if(a->getfd>=0) kc(close,a->getfd,0,0,0,0,0);
        kc(close,a->pidfd,0,0,0,0,0);
    }
    char path[48];proc_path(path,pid,"mem");
    a->mem=kc(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0,0,0);
    if(a->mem>=0) kc(close,a->mem,0,0,0,0,0);
}
static void report(const char *who,long pid,const struct answers *a) {
    row_begin(who);row_num("pid",pid);row_num("vm_read",a->read);row_num("seize",a->seize);
    row_num("attach",a->attach);row_num("pidfd",a->pidfd<0?a->pidfd:0);row_num("getfd",a->getfd<0?a->getfd:0);
    row_num("mem",a->mem<0?a->mem:0);row_end();
}

CASE(m6_13_dumpable) {
    long me=s0(getpid), starter=s0(getppid);
    CHECK(6,!s5(prctl,PR_SET_CHILD_SUBREAPER_,1,0,0,0));
    long yama=-1;
    {
        long fd=s4(openat,AT_FDCWD,"/proc/sys/kernel/yama/ptrace_scope",O_RDONLY|O_CLOEXEC,0);
        char b[4];
        if(fd>=0) { if(s3(read,fd,b,1)==1 && b[0]>='0' && b[0]<='3') yama=b[0]-'0'; s1(close,fd); }
    }
    long listener=app_listen();CHECK(94,listener>=0);
    char arg[96];
    const char *prefix="--test-ops --ctl-host=";size_t len=slen(prefix);
    memcpy(arg,prefix,len);memcpy(arg+len,app_name,slen(app_name)+1);
    int r=setup(arg);if(r) return r;
    long svc=-1,ctl=app_attach(listener,&svc);
    CHECK(1,ctl>=0 && svc>0);
    int named=-1;
    {
        char path[48];proc_path(path,svc,"cmdline");
        long fd=s4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);
        if(fd>=0) {
            char b[256];long n=s3(read,fd,b,sizeof(b)-1);s1(close,fd);
            if(n>0) {
                b[n]=0;
                const char *want="libapposkernel.so";size_t w=slen(want),l=slen(b);
                named=l>=w && !differ(b+l-w,want,w);
            }
        }
    }
    gadget=text_gadget();
    CHECK(2,gadget && (const char *)gadget>=__text_start && (const char *)gadget<__text_end);
    CHECK(3,tramp_make());

    struct answers s;probe(svc,&s);
    report("service",svc,&s);
    row_begin("service-found");row_num("named",named);row_num("parent_is_me",parent_of(svc)==me?1:parent_of(svc)<0?-1:0);
    row_num("yama_ptrace_scope",yama);row_end();

    /* A guest child, dumpable: the gadget reads it. */
    int hold[2];
    CHECK(4,!s2(pipe2,hold,O_CLOEXEC));
    long child=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);
    CHECK(5,child>=0);
    if(!child) {
        char b;
        s1(close,hold[1]);
        s3(read,hold[0],&b,1);
        die(0);
    }
    s1(close,hold[0]);
    char mine[16];
    struct iov l={mine,sizeof(mine)}, rm={target_bytes,sizeof(target_bytes)};
    long cread=kc(process_vm_readv,child,&l,1,&rm,1,0);
    gc(kill,child,SIGKILL_,0,0);
    s1(close,hold[1]);
    int status=0;long w;
    do w=gc(wait4,child,&status,0,0); while(w==-EINTR);
    row_begin("guest-child");row_num("vm_read",cread);row_end();

    struct answers a;probe(starter,&a);
    report("starter",starter,&a);
    s1(close,ctl);s1(close,listener);

    CHECK(10,cread==(long)sizeof(mine) && !differ(mine,target_bytes,sizeof(mine)));
    CHECK(11,named!=0);
    CHECK(12,s.read==-EPERM);
    CHECK(13,s.seize==-EPERM);
    CHECK(14,s.attach==-EPERM);
    /* pidfd_open has no ptrace check; pidfd_getfd has (ENOSYS: a kernel without it). */
    CHECK(15,s.pidfd>=0 || s.pidfd==-ENOSYS);
    CHECK(16,s.getfd==-EPERM || s.getfd==-ENOSYS || (s.pidfd==-ENOSYS && s.getfd==-ENOEXEC));
    CHECK(17,s.mem<0);
    CHECK(18,w==child);
    return 0;
}
