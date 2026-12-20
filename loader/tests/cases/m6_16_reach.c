/* M6-16 (CR M5-06-2, docs/12 §3.2, §4.0): the paths by which guest code of the App's own
 * uid could still come to hold a host inet socket, each tried and each refused.
 *
 *   m6_16_pid     a host process outside the instance, made by this case before the shim
 *                 and holding a host inet socket: pidfd_open, pidfd_getfd (with a pidfd
 *                 made before the shim, as one passed in would be), PTRACE_ATTACH and
 *                 PTRACE_SEIZE, process_vm_readv/writev and kcmp on it are ESRCH; on this
 *                 process and a guest child they are the kernel's.
 *   m6_16_text    a `svc #0; ret` (`syscall; ret`) found in the loader's text, run from
 *                 foreign code with the guest's registers: socket(AF_INET or AF_INET6) is
 *                 EACCES from the filter itself, while the same gadget still makes an
 *                 AF_UNIX socket and the guest's own call still gets its stand-in.
 *   m6_16_uevent  socket(AF_NETLINK with a high half, ..., NETLINK_KOBJECT_UEVENT) is the
 *                 stand-in, not the host's netlink socket.
 *
 * Guest calls run from foreign text under the production filter (gc); sN calls are the
 * case's own, from the loader's text. The only process outside the instance touched here
 * is the case's own child (docs: no other App's or system process). Base fails each case. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#define AF_INET_ 2
#define AF_INET6_ 10
#define AF_NETLINK_ 16
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define NETLINK_KOBJECT_UEVENT_ 15
#define SOL_SOCKET_ 1
#define SO_DOMAIN_ 39
#define PTRACE_ATTACH_ 16
#define PTRACE_SEIZE_ 0x4206
#define KCMP_VM_ 1
#define SIGKILL_ 9

static int setup(int text_closed) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(text_closed) shim_test_text_inet=0;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static char row[512];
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
static void row_begin(const char *check,const char *what) {
    rown=0;row_text("{\"check\":\"");row_text(check);row_text("\",\"case\":\"");row_text(what);
    row_text("\",\"result\":\"info\",\"detail\":{");
}
static void row_end(void) { row_text("}}\n"); writeall(1,row,rown); }

static int domain_of(long fd) {
    int v=-1;uint32_t len=sizeof(v);
    /* The host's view: the shim's own call, from the loader's text. */
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len)) return -1;
    return v;
}

/* A host process outside the instance: a grandchild, made before the shim (so it has
 * no filter and no service), orphaned before this process becomes the instance's init
 * (so no member is its parent), holding a host inet socket. It waits on a pipe the case
 * keeps and is killed at the end. */
struct outsider { long pid, sock, pidfd; int hold; };
static char target_bytes[16]="m6_16 outsider";

static int outsider_start(struct outsider *o) {
    int up[2], hold[2];
    if(s2(pipe2,up,O_CLOEXEC) || s2(pipe2,hold,O_CLOEXEC)) return 80;
    long mid=forkproc();
    if(mid<0) return 81;
    if(!mid) {
        long g=forkproc();
        if(g<0) die(1);
        if(g) die(0);
        s1(close,hold[1]);
        long msg[2]={s0(getpid),s3(socket,AF_INET_,SOCK_DGRAM_|O_CLOEXEC,0)};
        writeall(up[1],msg,sizeof(msg));
        char b;
        s3(read,hold[0],&b,1);
        die(0);
    }
    int status=0;
    if(waitfor(mid,&status,0)!=mid || status) return 82;
    s1(close,up[1]);s1(close,hold[0]);
    long msg[2]={0,0};
    if(readall(up[0],msg,sizeof(msg))!=(long)sizeof(msg)) return 83;
    s1(close,up[0]);
    o->pid=msg[0];o->sock=msg[1];o->hold=hold[1];
    /* What a guest could have been passed: a pidfd made outside the shim. */
    o->pidfd=s2(pidfd_open,o->pid,0);
    if(o->sock<0) return 84;      /* the App may make one: INTERNET (M5) */
    return 0;
}
static void outsider_end(struct outsider *o) {
    if(o->pid>0) s2(kill,o->pid,SIGKILL_);
    if(o->pidfd>=0) s1(close,o->pidfd);
    s1(close,o->hold);
}


/* The checks on the outsider, then those that must stay the kernel's. */
static int pid_checks(struct outsider *o) {
    long g=o->pid;
    CHECK(1,s2(kill,g,0)==0);
    CHECK(2,gc(pidfd_open,g,0,0,0)==-ESRCH);
    CHECK(3,gc(ptrace,PTRACE_ATTACH_,g,0,0)==-ESRCH);
    CHECK(4,gc(ptrace,PTRACE_SEIZE_,g,0,0)==-ESRCH);
    char buf[16];
    struct iov local={buf,sizeof(buf)}, remote={target_bytes,sizeof(target_bytes)};
    CHECK(5,gc6(process_vm_readv,g,&local,1,&remote,1,0)==-ESRCH);
    CHECK(6,gc6(process_vm_writev,g,&local,1,&remote,1,0)==-ESRCH);
    long me=gc(getpid,0,0,0,0);
    CHECK(7,me>0);
    CHECK(8,gc6(kcmp,me,g,KCMP_VM_,0,0,0)==-ESRCH);
    CHECK(9,gc6(kcmp,g,me,KCMP_VM_,0,0,0)==-ESRCH);
    /* A high half the kernel never reads must not carry the pid past the check. */
    CHECK(10,gc(pidfd_open,(1L<<32)|g,0,0,0)==-ESRCH);
    long got=-ENOSYS;
    if(o->pidfd>=0) {
        got=gc(pidfd_getfd,o->pidfd,o->sock,0,0);
        if(got>=0) gc(close,got,0,0,0);
        CHECK(11,got==-ESRCH);
    }

    /* This process, as the guest names it. */
    long self=gc(pidfd_open,me,0,0,0);
    CHECK(12,self>=0 || self==-ENOSYS);
    if(self>=0) gc(close,self,0,0,0);
    char mine[16];
    struct iov l2={mine,sizeof(mine)}, r2={target_bytes,sizeof(target_bytes)};
    CHECK(13,gc6(process_vm_readv,me,&l2,1,&r2,1,0)==(long)sizeof(mine));
    CHECK(14,gc6(kcmp,me,me,KCMP_VM_,0,0,0)!=-ESRCH);

    /* A guest child: a member of the instance. */
    int hold[2];
    CHECK(15,!s2(pipe2,hold,O_CLOEXEC));
    long child=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);
    CHECK(16,child>=0);
    if(!child) {
        char b;
        s1(close,hold[1]);
        s3(read,hold[0],&b,1);
        die(0);
    }
    s1(close,hold[0]);
    long cfd=gc(pidfd_open,child,0,0,0);
    long cread=gc6(process_vm_readv,child,&l2,1,&r2,1,0);
    long ckcmp=gc6(kcmp,me,child,KCMP_VM_,0,0,0);
    long cseize=gc(ptrace,PTRACE_SEIZE_,child,0,0);
    if(cfd>=0) gc(close,cfd,0,0,0);
    gc(kill,child,SIGKILL_,0,0);
    s1(close,hold[1]);
    int status=0;long w;
    do w=gc(wait4,child,&status,0,0);while(w==-EINTR);
    row_begin("m6_16_pid","kernel");
    row_num("outsider_pidfd",o->pidfd<0?o->pidfd:0);row_num("outsider_getfd",got);
    row_num("child_pidfd",cfd<0?cfd:0);row_num("child_read",cread);row_num("child_kcmp",ckcmp);
    row_num("child_seize",cseize);row_end();
    CHECK(17,cfd>=0 || cfd==-ENOSYS);
    CHECK(18,cread!=-ESRCH && ckcmp!=-ESRCH && cseize!=-ESRCH);
    CHECK(19,w==child);
    return 0;
}

CASE(m6_16_pid) {
    struct outsider o={-1,-1,-1,-1};
    int r=outsider_start(&o);
    if(!r) r=setup(0);
    if(!r) r=pid_checks(&o);
    outsider_end(&o);
    return r;
}

/* A `svc #0; ret` or `syscall; ret` inside the loader's text window. */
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
/* Foreign code that loads the guest's registers and jumps to the gadget, whose ret
 * comes back here: tramp(nr, a, b, c, gadget). */
static long (*tramp)(long,long,long,long,const void *);
static int tramp_make(void) {
#if defined(__aarch64__)
    static const uint32_t code[]={
        0xaa0003e8U,   /* mov x8, x0 */
        0xaa0103e0U,   /* mov x0, x1 */
        0xaa0203e1U,   /* mov x1, x2 */
        0xaa0303e2U,   /* mov x2, x3 */
        0xd61f0080U,   /* br x4 */
    };
#else
    static const unsigned char code[]={
        0x48,0x89,0xf8,   /* mov %rdi,%rax */
        0x48,0x89,0xf7,   /* mov %rsi,%rdi */
        0x48,0x89,0xd6,   /* mov %rdx,%rsi */
        0x48,0x89,0xca,   /* mov %rcx,%rdx */
        0x41,0xff,0xe0,   /* jmp *%r8 */
    };
#endif
    char *p=anon(PAGE);if(bad((long)p)) return 0;
    memcpy(p,code,sizeof(code));arch_icache_sync(p,sizeof(code));
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 0;
    tramp=(void *)p;
    return 1;
}

CASE(m6_16_text) {
    int r=setup(1);if(r) return r;
    const void *at=text_gadget();
    CHECK(1,at && (const char *)at>=__text_start && (const char *)at<__text_end);
    CHECK(2,tramp_make());
    unsigned long before=shim_stats.ours;
    /* The gadget works: it makes what the filter has no rule for. */
    long u=tramp(__NR_socket,1,SOCK_DGRAM_|O_CLOEXEC,0,at);
    CHECK(3,u>=0 && domain_of(u)==1);
    s1(close,u);
    static const long fams[3]={AF_INET_,AF_INET6_,(1L<<32)|AF_INET_};
    static const long types[2]={SOCK_DGRAM_,SOCK_STREAM_};
    long seen=0;
    for(int f=0;f<3;f++) for(int t=0;t<2;t++) {
        long fd=tramp(__NR_socket,fams[f],types[t]|O_CLOEXEC,0,at);
        if(fd>=0) { seen=domain_of(fd); s1(close,fd); }
        CHECK(4,fd==-EACCES);
    }
    /* The case's own svc is the same window. */
    long own=s3(socket,AF_INET_,SOCK_DGRAM_|O_CLOEXEC,0);
    if(own>=0) s1(close,own);
    CHECK(5,own==-EACCES);
    /* The filter answered: no trap ran. */
    CHECK(6,shim_stats.ours==before);
    /* The guest's own call is still the stand-in's. */
    long g=gc(socket,AF_INET_,SOCK_STREAM_,0,0);
    CHECK(7,g>=0 && domain_of(g)==1);
    gc(close,g,0,0,0);
    row_begin("m6_16_text","gadget");row_num("offset",(long)((const char *)at-__text_start));
    row_num("inet_domain_seen",seen);row_end();
    return 0;
}

/* socket(2) reads ints; the filter traps on the low half of the family. */
CASE(m6_16_uevent) {
    int r=setup(0);if(r) return r;
    static const long fam[4]={AF_NETLINK_,(1L<<32)|AF_NETLINK_,AF_NETLINK_,AF_NETLINK_};
    static const long type[4]={SOCK_DGRAM_,SOCK_DGRAM_,(1L<<32)|SOCK_DGRAM_,SOCK_DGRAM_};
    static const long proto[4]={NETLINK_KOBJECT_UEVENT_,NETLINK_KOBJECT_UEVENT_,
                                NETLINK_KOBJECT_UEVENT_,(1L<<32)|NETLINK_KOBJECT_UEVENT_};
    for(int i=0;i<4;i++) {
        long fd=gc(socket,fam[i],type[i]|O_CLOEXEC,proto[i],0);
        int d=fd>=0?domain_of(fd):-1;
        if(fd>=0) gc(close,fd,0,0,0);
        row_begin("m6_16_uevent","form");row_num("form",i);row_num("ret",fd<0?fd:0);row_num("domain",d);row_end();
        CHECK(1+i,fd>=0 && d==1);
    }
    return 0;
}
