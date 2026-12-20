/* Virtual fds and what the reserved range looks like, from guest stubs under the
 * production filter, against the real service with its test nodes (--test-ops).
 * Only device runs under enforcing count as fence evidence. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MS 1000000ULL
#define THREAD_STACK_SIZE (128*1024UL)
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define STREAM "/dev/appos_stream"
#define EVENT "/dev/appos_event"
#define VALUE "/sys/appos/value"
#define MEM "/dev/appos_mem"
#define FIONREAD_ 0x541bL
#define TCGETS_ 0x5401L
#define FIOCLEX_ 0x5451L
#define EFD_NONBLOCK_ 04000
#define R_OK_W_OK 6
#define SEEK_SET_ 0
#define SEEK_CUR_ 1
#define SEEK_END_ 2
#define RDEV(major,minor) (((major)<<8)|(minor))

extern const char stub_start[], stub_call6[], stub_clone[], stub_vfork[],
                  stub_restorer[], stub_fault[], stub_end[];
static struct {
    long (*call)(long,long,long,long,long,long,long);
    long (*clone)(long,long,long,long,long,void (*)(void *),void *);
} guest;
#define gc(nr,a,b,c,d) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(nr,a,b,c,d,e,f) guest.call(__NR_##nr,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
#define STUB(name) ((unsigned long)page+(unsigned long)(name-stub_start))
    guest.call=(void *)STUB(stub_call6);
    guest.clone=(void *)STUB(stub_clone);
    return 0;
}

static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config test_config;
static int setup(void) {
    unsigned n=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,n*sizeof(test_nrs[0]));
    test_nrs[n++]=(unsigned)APPOS_NR_TEST;
    test_config.trap_nrs=test_nrs;
    test_config.trap_count=n;
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&test_config)) return 92;
    if(shim_service_attach()) return 93;
    return 0;
}

static long op(long which, long a, long b, long c) {
    return guest.call(APPOS_NR_TEST,which,a,b,c,0,0);
}
static long vstat(long ref, long which) { return op(APPOS_TEST_VSTAT,ref,which,0); }
static long vopen(const char *path, long flags) { return gc(openat,AT_FDCWD_,path,flags,0); }
static long gfork(void) { return guest.call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long echo(long fd, uint64_t value) {
    uint64_t v=value;
    long r=gc(ioctl,fd,APPOS_TDEV_ECHO,&v,0);
    return r?r:(v==value+1?0:-EIO);
}

static int child_ok(long pid) {
    int status=0;
    long r;
    do r=waitfor(pid,&status,0); while(r==-EINTR);
    return r==pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

/* Last close is noticed by another thread of the service. */
static int until_dead(long ref) {
    uint64_t deadline=now()+5000*MS;
    while(vstat(ref,APPOS_VSTAT_ALIVE)==1) {
        if(now()>deadline) return 1;
        pause_ns(MS/2);
    }
    return 0;
}

static unsigned band_fds(void) {
    unsigned n=0;
    for(unsigned fd=SHIM_FD_DYNAMIC;fd<=SHIM_FD_TOP;fd++) if(s3(fcntl,fd,F_GETFD,0)>=0) n++;
    return n;
}

struct thread { char *stack; int ptid; int ctid; };
static long thread_start(struct thread *t, void (*fn)(void *), void *arg) {
    t->stack=anon(THREAD_STACK_SIZE);
    if(bad((long)t->stack)) return -ENOMEM;
    t->ptid=0; t->ctid=-1;
    long flags=THREAD_FLAGS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS;
    return guest.clone(flags,(long)t->stack+THREAD_STACK_SIZE,(long)&t->ptid,
                       ARCH_CLONE_ARGS(arch_read_tls(),&t->ctid),fn,arg);
}
static int thread_join(struct thread *t) {
    uint64_t deadline=now()+25000*MS;
    while(__atomic_load_n(&t->ctid,__ATOMIC_ACQUIRE)) {
        if(now()>deadline) return -1;
        pause_ns(MS/5);
    }
    return (int)s2(munmap,t->stack,THREAD_STACK_SIZE);
}

CASE(m2_15_open_identity) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR), b=vopen(STREAM,O_RDWR);
    if(a<0 || b<0) return 1;
    long ra=shim_vfd_ref(a), rb=shim_vfd_ref(b);
    if(!ra || !rb || ra==rb) return 2;
    /* Two opens of one node: one (dev,ino) to the guest, as a device has. */
    struct stat sa, sb;
    if(gc(fstat,a,&sa,0,0) || gc(fstat,b,&sb,0,0)) return 3;
    if(sa.st_ino!=sb.st_ino || sa.st_dev!=sb.st_dev) return 4;
    if(echo(a,41) || echo(b,99)) return 5;
    if(gc(write,a,"xx",2,0)!=2) return 6;
    if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=2 || gc(ioctl,b,APPOS_TDEV_SEEN,0,0)!=0) return 7;
    return 0;
}

CASE(m2_15_dup_same) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR);
    if(a<0) return 1;
    long ref=shim_vfd_ref(a);
    long c=gc(dup,a,0,0,0), d=gc(dup3,a,a+50,O_CLOEXEC,0), e=gc(fcntl,a,F_DUPFD_CLOEXEC,10,0);
    if(c<0 || d!=a+50 || e<10) return 2;
    if(shim_vfd_ref(c)!=ref || shim_vfd_ref(d)!=ref || shim_vfd_ref(e)!=ref) return 3;
    if(gc(write,c,"abc",3,0)!=3) return 4;
    if(gc(ioctl,d,APPOS_TDEV_SEEN,0,0)!=3) return 5;
    /* F_GETFD is per descriptor, the rest of the file is shared. */
    if(s3(fcntl,a,F_GETFD,0)!=0 || s3(fcntl,d,F_GETFD,0)!=FD_CLOEXEC) return 6;
    if(gc(close,a,0,0,0) || gc(close,c,0,0,0) || gc(close,e,0,0,0)) return 7;
    if(echo(d,1) || vstat(ref,APPOS_VSTAT_ALIVE)!=1) return 8;
    return 0;
}

CASE(m2_15_fork_same) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR);
    if(a<0) return 1;
    long ref=shim_vfd_ref(a);
    long pid=gfork();
    if(pid<0) return 2;
    if(!pid) {
        if(shim_vfd_ref(a)!=ref) die(10);
        if(echo(a,7)) die(11);
        if(gc(write,a,"four",4,0)!=4) die(12);
        if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=4) die(13);
        die(0);
    }
    if(!child_ok(pid)) return 3;
    if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=4) return 4;
    char reply[4];
    if(gc(read,a,reply,4,0)!=4 || reply[0]!='F' || reply[3]!='R') return 5;
    return 0;
}

CASE(m2_15_scm_rights_same) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR);
    int p[2];
    if(a<0 || pair(p,SEQPACKET_)) return 1;
    long ref=shim_vfd_ref(a);
    long pid=gfork();
    if(pid<0) return 2;
    if(!pid) {
        s1(close,a);
        long fd=recvfd(p[1]);
        if(fd<0) die(10);
        if(shim_vfd_ref(fd)!=ref) die(11);
        if(gc(write,fd,"z",1,0)!=1) die(12);
        if(echo(fd,3)) die(13);
        die(0);
    }
    if(sendfd(p[0],(int)a)<0) return 3;
    if(!child_ok(pid)) return 4;
    if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=1) return 5;
    /* In flight, a socket queue holds the file open by itself. */
    if(sendfd(p[0],(int)a)<0 || gc(close,a,0,0,0)) return 6;
    pause_ns(20*MS);
    if(vstat(ref,APPOS_VSTAT_ALIVE)!=1) return 7;
    long fd=recvfd(p[1]);
    if(fd<0 || shim_vfd_ref(fd)!=ref) return 8;
    if(gc(close,fd,0,0,0)) return 9;
    if(until_dead(ref)) return 10;
    return vstat(ref,APPOS_VSTAT_CLOSES)==1?0:11;
}

/* O_ASYNC can stop a guest call, so it must sit on a socket that carries nothing:
 * a datagram's POLL_IN can arrive after the datagram was read. */
CASE(m2_15_watch_carries_nothing) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    for(unsigned round=0;round<2;round++) {
        long pid=round?gfork():0;
        if(pid<0) return 90;
        if(pid) return child_ok(pid)?0:1;
        long fl=s3(fcntl,SHIM_FD_WATCH,F_GETFL,0);
        if(fl<0 || !(fl&FASYNC)) die(2);
        if(s3(fcntl,SHIM_FD_WATCH,F_GETOWN,0)!=s0(getpid)) die(3);
        if(s3(fcntl,SHIM_FD_WATCH,F_GETSIG,0)!=SIGSYS) die(4);
        char c;
        if(s6(recvfrom,SHIM_FD_WATCH,&c,1,0x42,0,0)!=-EAGAIN) die(5);  /* MSG_PEEK|MSG_DONTWAIT */
        for(unsigned fd=SHIM_FD_DYNAMIC;fd<=SHIM_FD_TOP;fd++) {
            long other=s3(fcntl,fd,F_GETFL,0);
            if(other>=0 && (other&FASYNC)) die(6);
        }
        if(round) die(0);
    }
    return 7;
}

CASE(m2_15_eventfds) {
    int r=setup(); if(r) return r;
    /* Real ones: M0-09's collision. Ordinary fds, and not one another. */
    long a=gc(eventfd2,0,EFD_NONBLOCK_,0,0), b=gc(eventfd2,0,EFD_NONBLOCK_,0,0);
    if(a<0 || b<0) return 1;
    struct stat sa, sb;
    if(gc(fstat,a,&sa,0,0) || gc(fstat,b,&sb,0,0)) return 2;
    if(sa.st_ino!=sb.st_ino || sa.st_dev!=sb.st_dev) return 3;
    if(shim_vfd_ref(a) || shim_vfd_ref(b)) return 4;
    uint64_t v=5, got=0;
    if(gc(write,a,&v,8,0)!=8) return 5;
    if(gc(read,b,&got,8,0)!=-EAGAIN) return 6;
    if(gc(read,a,&got,8,0)!=8 || got!=5) return 7;

    /* Virtual ones: same collision on the guest's side, kept apart by their socket. */
    long x=vopen(EVENT,O_RDWR|O_NONBLOCK), y=vopen(EVENT,O_RDWR|O_NONBLOCK);
    if(x<0 || y<0) return 8;
    long rx=shim_vfd_ref(x), ry=shim_vfd_ref(y);
    if(!rx || !ry || rx==ry) return 9;
    struct stat vx, vy;
    if(gc(fstat,x,&vx,0,0) || gc(fstat,y,&vy,0,0)) return 10;
    if(vx.st_ino!=vy.st_ino || vx.st_dev!=vy.st_dev || (vx.st_mode&S_IFMT) || (vx.st_mode&0777)!=0600) return 11;
    if(gc(write,x,"q",1,0)!=1) return 12;
    if(gc(ioctl,x,APPOS_TDEV_SEEN,0,0)!=1 || gc(ioctl,y,APPOS_TDEV_SEEN,0,0)!=0) return 13;
    char byte=0;
    if(gc(read,y,&byte,1,0)!=-EAGAIN) return 14;
    char link[64];
    char self[32]="/proc/self/fd/";
    char *p=self+14;
    long n=x, div=1;
    while(n/div>=10) div*=10;
    for(;div;div/=10) *p++=(char)('0'+(n/div)%10);
    *p=0;
    long len=gc(readlinkat,AT_FDCWD_,self,link,sizeof(link));
    if(len!=20 || link[0]!='a' || link[19]!=']') return 15;
    return 0;
}

/* The object outlives the parent's close while a fork child holds it, and ends
 * when the child lets go, once. */
static int hold_by_child(void) {
    long start=vstat(0,APPOS_VSTAT_CLOSES_ALL);
    long a=vopen(STREAM,O_RDWR);
    if(a<0) return 1;
    long ref=shim_vfd_ref(a), b=gc(dup,a,0,0,0);
    int gate[2];
    if(b<0 || pair(gate,SEQPACKET_)) return 2;
    long pid=gfork();
    if(pid<0) return 3;
    if(!pid) {
        char c;
        long n=s3(read,gate[1],&c,1);
        /* -EINTR here once came from the service's own signalling (SUMMARY). */
        if(n!=1) die(10+(int)(-n&31));
        die(gc(close,a,0,0,0) || gc(close,b,0,0,0)?9:0);
    }
    if(gc(close,a,0,0,0) || gc(close,b,0,0,0)) return 4;
    pause_ns(10*MS);
    int status=0;
    if(waitfor(pid,&status,WNOHANG)==pid) return 30+(int)WEXITSTATUS(status);
    if(vstat(ref,APPOS_VSTAT_ALIVE)!=1) return 5;
    if(vstat(ref,APPOS_VSTAT_CLOSES)) return 20;
    if(s3(write,gate[0],"g",1)!=1 || !child_ok(pid)) return 6;
    if(until_dead(ref)) return 7;
    pause_ns(MS);
    if(vstat(ref,APPOS_VSTAT_CLOSES)!=1) return 8;
    if(vstat(0,APPOS_VSTAT_CLOSES_ALL)!=start+1) return 9;
    s1(close,gate[0]);
    s1(close,gate[1]);
    return 0;
}

CASE(m2_15_last_close_once) {
    int r=setup(); if(r) return r;
    long a, ref, pid;
    for(unsigned i=0;i<300;i++) {
        r=hold_by_child();
        if(r) return r;
    }
    long start;

    /* A killed holder closes too. */
    a=vopen(STREAM,O_RDWR);
    ref=shim_vfd_ref(a);
    pid=gfork();
    if(pid<0) return 10;
    if(!pid) { for(;;) pause_ns(1000*MS); }
    if(gc(close,a,0,0,0)) return 11;
    pause_ns(10*MS);
    if(vstat(ref,APPOS_VSTAT_ALIVE)!=1) return 12;
    if(s2(kill,pid,SIGKILL)) return 13;
    int status;
    waitfor(pid,&status,0);
    if(until_dead(ref)) return 14;
    if(vstat(ref,APPOS_VSTAT_CLOSES)!=1) return 15;

    start=vstat(0,APPOS_VSTAT_CLOSES_ALL);
    for(unsigned i=0;i<300;i++) {
        long fd=vopen(STREAM,O_RDWR);
        if(fd<0) return 16;
        long copy=gc(dup,fd,0,0,0);
        if(copy<0 || gc(close,fd,0,0,0) || gc(close,copy,0,0,0)) return 17;
    }
    uint64_t deadline=now()+5000*MS;
    while(vstat(0,APPOS_VSTAT_OBJECTS)) {
        if(now()>deadline) return 18;
        pause_ns(MS);
    }
    return vstat(0,APPOS_VSTAT_CLOSES_ALL)==start+300?0:19;
}

/* The key is what the kernel can hand out again; a test can't force a socket's
 * inode back, but a file's name keeps its inode, and adopting it twice is the same
 * event to the service. */
CASE(m2_15_inode_reuse) {
    int r=setup(); if(r) return r;
    const char name[]="m2_15_reuse.tmp";
    long fd=gc(openat,AT_FDCWD_,name,O_RDWR|O_CREAT|O_TRUNC,0600);
    if(fd<0) return 90;
    gc(unlinkat,AT_FDCWD_,name,0,0);
    fd=gc(openat,AT_FDCWD_,name,O_RDWR|O_CREAT,0600);
    if(fd<0) return 90;
    if(shim_vfd_ref(fd)) return 1;
    /* Whatever the host says: Pixel 7's policy refuses this cmd on app files. */
    long host=s3(ioctl,fd,APPOS_TDEV_SEEN,0);
    if(host>=0 || gc(ioctl,fd,APPOS_TDEV_SEEN,0,0)!=host) return 2;

    long one=op(APPOS_TEST_VADOPT,(long)name,sizeof(name)-1,0);
    if(one<=0) return 3;
    if(shim_vfd_ref(fd)!=one) return 4;
    if(gc(ioctl,fd,APPOS_TDEV_SEEN,0,0)!=0) return 5;

    /* The same key while the first object still lives: its inode is back, so it is dead. */
    long two=op(APPOS_TEST_VADOPT,(long)name,sizeof(name)-1,0);
    if(two<=0 || two==one) return 6;
    if(shim_vfd_ref(fd)!=two) return 7;
    if(vstat(one,APPOS_VSTAT_ALIVE)!=0 || vstat(one,APPOS_VSTAT_CLOSES)!=1) return 8;
    if(vstat(two,APPOS_VSTAT_ALIVE)!=1 || vstat(two,APPOS_VSTAT_CLOSES)) return 9;
    if(op(APPOS_TEST_VWAKE,one,0,0)!=-ESTALE) return 10;

    /* Dropping the old ref again must not take the new one with it. */
    if(op(APPOS_TEST_VDROP,one,0,0)!=0) return 11;
    if(shim_vfd_ref(fd)!=two) return 12;

    if(op(APPOS_TEST_VDROP,two,0,0)!=1) return 13;
    if(shim_vfd_ref(fd)) return 14;
    if(gc(ioctl,fd,APPOS_TDEV_SEEN,0,0)!=host) return 15;

    /* Back on the same id: only the generation tells them apart. */
    long three=op(APPOS_TEST_VADOPT,(long)name,sizeof(name)-1,0);
    gc(unlinkat,AT_FDCWD_,name,0,0);
    if(three<=0 || (three>>32)!=(two>>32) || (uint32_t)three==(uint32_t)two) return 16;
    if(vstat(two,APPOS_VSTAT_ALIVE)!=0 || vstat(three,APPOS_VSTAT_ALIVE)!=1) return 17;
    return 0;
}

static long epoll_ready(long ep, long ms) {
    struct epoll_event ev;
    return gc6(epoll_pwait,ep,&ev,1,ms,0,0);
}

CASE(m2_15_epoll) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR|O_NONBLOCK), ep=gc(epoll_create1,0,0,0,0);
    if(a<0 || ep<0) return 1;
    long ref=shim_vfd_ref(a);
    struct epoll_event ev={.events=EPOLLIN,.data={.u64=(uint64_t)a}};
    if(gc(epoll_ctl,ep,EPOLL_CTL_ADD,a,&ev)) return 2;
    if(epoll_ready(ep,0)!=0) return 3;
    /* A byte from the object is data the guest reads. */
    if(op(APPOS_TEST_VWAKE,ref,1,0)!=1) return 4;
    if(gc6(epoll_pwait,ep,&ev,1,1000,0,0)!=1 || !(ev.events&EPOLLIN) || ev.data.u64!=(uint64_t)a) return 5;
    char c;
    if(gc(read,a,&c,1,0)!=1 || c!='w') return 6;
    if(epoll_ready(ep,0)!=0) return 7;
    /* A level from the object comes down by a call, not a read. */
    if(op(APPOS_TEST_VWAKE,ref,0,0)!=0 || op(APPOS_TEST_VWAKE,ref,0,0)!=0) return 8;
    if(epoll_ready(ep,1000)!=1) return 9;
    if(gc(ioctl,a,APPOS_TDEV_LOWER,0,0)) return 10;
    if(epoll_ready(ep,0)!=0) return 11;
    if(gc(read,a,&c,1,0)!=-EAGAIN) return 12;
    /* Raised again after coming down, so the state did not stick. */
    if(op(APPOS_TEST_VWAKE,ref,0,0)!=0 || epoll_ready(ep,1000)!=1) return 13;
    if(gc(ioctl,a,APPOS_TDEV_LOWER,0,0) || epoll_ready(ep,0)!=0) return 14;
    return 0;
}

static struct { long ref; uint64_t delay; volatile int stop; } waker;
static void waker_body(void *arg) {
    (void)arg;
    while(!waker.stop) {
        pause_ns(waker.delay);
        if(guest.call(APPOS_NR_TEST,APPOS_TEST_VWAKE,waker.ref,1,0,0,0)<0) return;
    }
}

CASE(m2_15_epoll_blocked) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR), ep=gc(epoll_create1,0,0,0,0);
    if(a<0 || ep<0) return 1;
    struct epoll_event ev={.events=EPOLLIN,.data={.u64=1}};
    if(gc(epoll_ctl,ep,EPOLL_CTL_ADD,a,&ev)) return 2;
    waker.ref=shim_vfd_ref(a);
    waker.delay=MS/5;
    struct thread t;
    if(thread_start(&t,waker_body,0)<=0) return 90;
    for(unsigned i=0;i<2000;i++) {
        if(gc6(epoll_pwait,ep,&ev,1,5000,0,0)!=1) { waker.stop=1; return 3; }
        char sink[64];
        if(gc(read,a,sink,sizeof(sink),0)<=0) { waker.stop=1; return 4; }
    }
    waker.stop=1;
    return thread_join(&t)?5:0;
}

CASE(m2_15_stat_view) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR);
    if(a<0) return 1;
    struct stat st;
    if(gc(fstat,a,&st,0,0)) return 2;
    if(!S_ISCHR(st.st_mode) || st.st_rdev!=RDEV(10,201) || st.st_nlink!=1 || st.st_size) return 3;
    if(gc(fstat,a,0,0,0)!=-EFAULT) return 4;
    struct stat by;
    if(gc(newfstatat,AT_FDCWD_,STREAM,&by,0)) return 5;
    if(!S_ISCHR(by.st_mode) || by.st_rdev!=st.st_rdev || by.st_ino!=st.st_ino) return 6;
    if(gc(newfstatat,a,"",&by,AT_EMPTY_PATH_)) return 7;
    if(by.st_rdev!=st.st_rdev) return 8;
    if(gc(newfstatat,AT_FDCWD_,"/dev/../dev//./appos_stream",&by,0) || by.st_rdev!=st.st_rdev) return 9;
    struct statx x;
    if(gc6(statx,AT_FDCWD_,STREAM,0,STATX_BASIC_STATS,&x,0)) return 10;
    if(!S_ISCHR(x.stx_mode) || x.stx_rdev_major!=10 || x.stx_rdev_minor!=201) return 11;
    if(gc6(statx,a,"",AT_EMPTY_PATH_,STATX_BASIC_STATS,&x,0) || x.stx_rdev_minor!=201) return 12;
    if(gc(faccessat,AT_FDCWD_,STREAM,R_OK_W_OK,0)) return 13;

    /* Misses fall through to the host. */
    if(gc(faccessat,AT_FDCWD_,"/dev/appos_nope",0,0)!=-ENOENT) return 14;
    if(vopen("/dev/appos_nope",O_RDONLY)!=-ENOENT) return 15;
    if(gc(newfstatat,AT_FDCWD_,"/dev/appos_nope",&by,0)!=-ENOENT) return 16;
    if(gc(newfstatat,AT_FDCWD_,"/",&by,0) || !S_ISDIR(by.st_mode)) return 17;
    long plain=vopen("/dev/null",O_RDWR);
    if(plain<0 || shim_vfd_ref(plain)) return 18;
    if(gc(fstat,plain,&by,0,0) || !S_ISCHR(by.st_mode) || by.st_rdev!=RDEV(1,3)) return 19;

    if(vopen(STREAM,O_RDWR|O_CREAT|O_EXCL)!=-EEXIST) return 20;
    if(vopen(STREAM,O_RDONLY|O_DIRECTORY)!=-ENOTDIR) return 21;
    char link[32];
    if(gc(readlinkat,AT_FDCWD_,STREAM,link,sizeof(link))!=-EINVAL) return 22;

    /* What a descriptor and an open file each keep. */
    long ro=vopen(STREAM,O_RDONLY|O_CLOEXEC), wo=vopen(STREAM,O_WRONLY|O_NONBLOCK);
    if(ro<0 || wo<0) return 23;
    if((gc(fcntl,ro,F_GETFL,0,0)&O_ACCMODE)!=O_RDONLY) return 24;
    long fl=gc(fcntl,wo,F_GETFL,0,0);
    if((fl&O_ACCMODE)!=O_WRONLY || !(fl&O_NONBLOCK)) return 25;
    if(gc(fcntl,ro,F_GETFD,0,0)!=FD_CLOEXEC || gc(fcntl,wo,F_GETFD,0,0)!=0) return 26;
    if(gc(fcntl,wo,F_SETFL,0,0) || (gc(fcntl,wo,F_GETFL,0,0)&O_NONBLOCK)) return 27;

    /* The lowest free number, as open promises. */
    long hole=gc(dup,a,0,0,0), above=gc(dup,a,0,0,0);
    if(hole<0 || above<0 || gc(close,hole,0,0,0)) return 28;
    long lowest=vopen(STREAM,O_RDWR);
    return lowest==hole?0:29;
}

static volatile long sink_value;

CASE(m2_15_plain_fds) {
    int r=setup(); if(r) return r;
    int p[2];
    if(gc(pipe2,p,0,0,0)) return 1;
    if(gc(write,p[1],"abc",3,0)!=3) return 2;
    unsigned long traps=shim_stats.traps, vfd=shim_stats.service_vfd;
    int n=0;
    if(gc(ioctl,p[0],FIONREAD_,&n,0) || n!=3) return 3;
    if(shim_stats.traps!=traps+1) return 4;          /* trapped, answered where it trapped */
    if(gc(ioctl,p[0],TCGETS_,&n,0)!=-ENOTTY) return 5;
    if(gc(ioctl,p[0],FIONREAD_,1,0)!=-EFAULT) return 6;
    long closed=gc(dup,p[0],0,0,0);
    if(closed<0 || gc(close,closed,0,0,0)) return 7;
    if(gc(ioctl,closed,FIONREAD_,&n,0)!=-EBADF) return 8;
    if(gc(ioctl,p[0],FIOCLEX_,0,0) || s3(fcntl,p[0],F_GETFD,0)!=FD_CLOEXEC) return 9;
    struct stat a, b;
    if(gc(fstat,p[0],&a,0,0) || s2(fstat,p[0],&b) || a.st_ino!=b.st_ino || !S_ISFIFO(a.st_mode)) return 10;
    if(gc(fstat,closed,&a,0,0)!=-EBADF) return 11;
    if(gc(fstat,p[0],1,0,0)!=-EFAULT) return 12;
    if(gc(fcntl,p[0],F_GETFL,0,0)!=(long)O_RDONLY) return 13;
    if(gc(close_range,closed,closed,0,0)) return 14;

    /* A real file mapped through the same trap. */
    long self=vopen("/proc/self/exe",O_RDONLY);
    if(self<0) return 15;
    char *m=(char *)gc6(mmap,0,PAGE,PROT_READ,MAP_PRIVATE,self,0);
    if(bad((long)m) || m[1]!='E' || m[2]!='L') return 16;
    char *zero=(char *)gc6(mmap,0,PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(bad((long)zero)) return 17;
    sink_value=zero[0];

    /* Reads and writes of an ordinary fd never trap. */
    traps=shim_stats.traps;
    char buf[3];
    if(gc(read,p[0],buf,3,0)!=3 || gc(write,p[1],"x",1,0)!=1) return 18;
    if(gc(lseek,self,4,0,0)!=4) return 19;
    if(gc(pread64,self,buf,1,1)!=1 || buf[0]!='E') return 20;
    if(shim_stats.traps!=traps) return 21;
    if(shim_stats.service_vfd!=vfd) return 22;
    return 0;
}

static int names_clean(long dir, unsigned *entries, int *has_reserved, int via_guest) {
    char buf[4096];
    if(gc(lseek,dir,0,0,0)) return 1;
    for(;;) {
        long n=via_guest?gc(getdents64,dir,buf,sizeof(buf),0):s3(getdents64,dir,buf,sizeof(buf));
        if(n<0) return 2;
        if(!n) return 0;
        for(long at=0;at<n;) {
            struct { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[1]; }
                __attribute__((packed)) *d=(void *)(buf+at);
            long v=0;
            const char *s=d->name;
            int digits=*s>='0' && *s<='9';
            for(;*s;s++) v=v*10+(*s-'0');
            if(digits) (*entries)++;
            if(digits && v>=(long)SHIM_FD_BASE && v<=(long)SHIM_FD_TOP) *has_reserved=1;
            at+=d->reclen;
        }
    }
}

CASE(m2_15_proc_fd_list) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    long a=vopen(STREAM,O_RDWR), v=vopen(VALUE,O_RDONLY);
    if(a<0 || v<0) return 1;
    for(unsigned k=0;k<2;k++) {
        long dir=vopen(k?"/proc/self/fdinfo":"/proc/self/fd",O_RDONLY|O_DIRECTORY);
        if(dir<0) return 2;
        unsigned raw=0, seen=0;
        int host=0, guest_view=0;
        if(names_clean(dir,&raw,&host,0)) return 3;
        if(!host) return 4;                         /* what is being hidden is there */
        if(names_clean(dir,&seen,&guest_view,1)) return 5;
        if(guest_view) return 6;
        if(seen>=raw || !seen) return 7;
        if(gc(close,dir,0,0,0)) return 8;
    }
    char link[32];
    if(gc(readlinkat,AT_FDCWD_,"/proc/self/fd/28672",link,sizeof(link))!=-ENOENT) return 9;
    /* An ordinary directory lists as before, reserved-looking names included. */
    long dir=vopen("/proc",O_RDONLY|O_DIRECTORY);
    unsigned seen=0;
    int ignored=0;
    if(dir<0 || names_clean(dir,&seen,&ignored,1) || !seen) return 10;
    return 0;
}

CASE(m2_15_reserved_view) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    long chan=-1;
    for(unsigned fd=SHIM_FD_TOP;fd>=SHIM_FD_DYNAMIC;fd--) if(s3(fcntl,fd,F_GETFD,0)>=0) { chan=fd; break; }
    if(chan<0) return 90;
    char c;
    long list[]={SHIM_FD_INSTANCE,chan};
    for(unsigned i=0;i<2;i++) {
        long fd=list[i];
        struct stat st;
        if(gc(read,fd,&c,1,0)!=-EBADF) return 1;
        if(gc(write,fd,&c,1,0)!=-EBADF) return 2;
        if(gc(ioctl,fd,FIONREAD_,&c,0)!=-EBADF) return 3;
        if(gc(lseek,fd,0,0,0)!=-EBADF) return 4;
        if(gc(pread64,fd,&c,1,0)!=-EBADF) return 5;
        if(gc(fstat,fd,&st,0,0)!=-EBADF) return 6;
        if(gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,fd,0)!=-EBADF) return 7;
        if(gc(fcntl,fd,F_DUPFD,0,0)!=-EBADF) return 8;
    }

    unsigned long lim[2], real[2], next[2]={64,128};
    if(gc(prlimit64,0,RLIMIT_NOFILE,0,lim) || lim[0]!=1024 || lim[1]!=4096) return 9;
    if(gc(prlimit64,0,RLIMIT_NOFILE,next,0)) return 10;
    if(gc(prlimit64,0,RLIMIT_NOFILE,0,lim) || lim[0]!=64 || lim[1]!=128) return 11;
    if(s4(prlimit64,0,RLIMIT_NOFILE,0,real) || real[0]<=SHIM_FD_TOP) return 12;
    next[0]=256;
    if(gc(prlimit64,0,RLIMIT_NOFILE,next,0)!=-EINVAL) return 13;
    if(gc(prlimit64,0,RLIMIT_NOFILE,0,1)!=-EFAULT) return 14;
    long fd=vopen("/dev/null",O_RDONLY);
    if(fd<0) return 15;
    if(gc(fcntl,fd,F_DUPFD,63,0)<0 || gc(fcntl,fd,F_DUPFD,64,0)!=-EINVAL) return 16;
    if(gc(fcntl,fd,F_DUPFD,SHIM_FD_BASE,0)!=-EINVAL) return 17;
    if(gc(fcntl,fd,F_DUPFD_CLOEXEC,SHIM_FD_TOP,0)!=-EINVAL) return 18;
    /* A new thread still gets its channel with the guest's limit down. */
    long copy=gc(fcntl,fd,F_DUPFD_CLOEXEC,3,0);
    if(copy<0 || copy>=(long)SHIM_FD_BASE) return 19;
#ifdef __NR_getrlimit
    if(gc(getrlimit,RLIMIT_NOFILE,lim,0,0) || lim[0]!=64) return 20;
#endif
    long pid=gfork();
    if(pid<0) return 21;
    if(!pid) die(!gc(prlimit64,0,RLIMIT_NOFILE,0,lim) && lim[0]==64?0:1);
    if(!child_ok(pid)) return 22;

    /* close_range below the range is the guest's on every kernel, 4.19 too. */
    long d1=gc(fcntl,fd,F_DUPFD,40,0), d2=gc(fcntl,fd,F_DUPFD,41,0);
    if(d1!=40 || d2!=41) return 23;
    if(gc(close_range,40,41,0,0)) return 24;
    if(s3(fcntl,40,F_GETFD,0)!=-EBADF || s3(fcntl,41,F_GETFD,0)!=-EBADF) return 25;
    d1=gc(fcntl,fd,F_DUPFD,40,0);
    if(gc(close_range,d1,d1,4,0) || s3(fcntl,d1,F_GETFD,0)!=FD_CLOEXEC) return 26;
    if(gc(close_range,5,4,0,0)!=-EINVAL) return 27;
    if(op(APPOS_TEST_ECHO,2,0,0)!=2) return 28;
    return 0;
}

CASE(m2_15_sync_file) {
    int r=setup(); if(r) return r;
    long a=vopen(VALUE,O_RDWR);
    if(a<(long)SHIM_VFD_BAND || a>=(long)SHIM_FD_BASE) return 1;
    char buf[32];
    if(gc(read,a,buf,3,0)!=3 || buf[0]!='i' || buf[2]!='i') return 2;
    long b=gc(dup,a,0,0,0);
    if(b<(long)SHIM_VFD_BAND || shim_vfd_ref(b)!=shim_vfd_ref(a)) return 3;
    if(gc(read,b,buf,1,0)!=1 || buf[0]!='t') return 4;        /* the offset is the open file's */
    if(gc(lseek,a,0,SEEK_CUR_,0)!=4) return 5;
    long c=vopen(VALUE,O_RDONLY);
    if(c<0 || gc(read,c,buf,1,0)!=1 || buf[0]!='i') return 6;  /* another open, its own */
    if(gc(pread64,a,buf,2,1)!=2 || buf[0]!='n' || gc(lseek,a,0,SEEK_CUR_,0)!=4) return 7;
    if(gc(read,a,buf,sizeof(buf),0)!=3) return 8;              /* short at the end */
    if(gc(read,a,buf,sizeof(buf),0)!=0) return 9;
    if(gc(lseek,a,0,SEEK_END_,0)!=7 || gc(lseek,a,-8,SEEK_END_,0)!=-EINVAL) return 10;
    if(gc(lseek,a,0,9,0)!=-EINVAL) return 11;

    /* A write answers, and the next read shows it. */
    if(gc(lseek,a,0,SEEK_SET_,0)) return 12;
    if(gc(write,a,"bad",3,0)!=-EINVAL) return 13;
    if(gc(pread64,c,buf,7,0)!=7 || buf[0]!='i') return 14;
    if(gc(write,a,"written!",8,0)!=8) return 15;
    if(gc(pread64,c,buf,8,0)!=8 || buf[0]!='w' || buf[7]!='!') return 16;
    struct stat st;
    if(gc(fstat,c,&st,0,0) || st.st_size!=8 || !S_ISREG(st.st_mode)) return 17;
    if(gc(pwrite64,a,"W",1,0)!=1 || gc(lseek,a,0,SEEK_CUR_,0)!=8) return 18;

    if(gc(write,c,"x",1,0)!=-EBADF) return 19;
    long w=vopen(VALUE,O_WRONLY);
    if(w<0 || gc(read,w,buf,1,0)!=-EBADF) return 20;
    if(gc(read,a,1,1,0)!=0) return 21;                         /* at the end: nothing to fault on */
    if(gc(pread64,a,1,1,0)!=-EFAULT) return 22;
    if(gc(write,a,1,1,0)!=-EFAULT) return 23;

    struct iov io[2]={{buf,3},{buf+8,5}};
    if(gc(lseek,a,0,SEEK_SET_,0)) return 24;
    if(gc(readv,a,io,2,0)!=8 || buf[0]!='W' || buf[12]!='!') return 25;
    if(gc(writev,a,io,1,0)!=3) return 26;
    if(gc(readv,a,io,-1,0)!=-EINVAL) return 27;
    if(gc(pread64,a,buf,1,-1)!=-EINVAL) return 28;

    /* Always ready, the way a regular file is. */
    long ep=gc(epoll_create1,0,0,0,0);
    struct epoll_event ev={.events=EPOLLIN,.data={.u64=1}};
    if(ep<0 || gc(epoll_ctl,ep,EPOLL_CTL_ADD,c,&ev)) return 29;
    if(gc6(epoll_pwait,ep,&ev,1,0,0,0)!=1) return 30;

    /* Fork shares the offset as well. */
    if(gc(lseek,a,0,SEEK_SET_,0)) return 31;
    long pid=gfork();
    if(pid<0) return 32;
    if(!pid) die(gc(read,a,buf,2,0)==2?0:1);
    if(!child_ok(pid)) return 33;
    return gc(lseek,a,0,SEEK_CUR_,0)==2?0:34;
}

CASE(m2_15_stream_file) {
    int r=setup(); if(r) return r;
    long a=vopen(STREAM,O_RDWR);
    if(a<0 || a>=(long)SHIM_VFD_BAND) return 1;
    unsigned long traps=shim_stats.traps;
    char buf[16];
    if(gc(write,a,"hello",5,0)!=5) return 2;
    long got=0;
    while(got<5) {
        long n=gc(read,a,buf+got,(unsigned long)(5-got),0);
        if(n<=0) return 3;
        got+=n;
    }
    if(buf[0]!='H' || buf[4]!='O') return 4;
    if(shim_stats.traps!=traps) return 5;                     /* the data path never traps */
    if(gc(ioctl,a,0x7f00,0,0)!=-ENOTTY) return 6;
    /* A call sees every byte written before it. */
    long seen=5;
    for(unsigned i=0;i<2000;i++) {
        if(gc(write,a,"y",1,0)!=1) return 7;
        if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=++seen) return 8;
        if(gc(read,a,buf,1,0)!=1 || buf[0]!='Y') return 9;
    }
    if(gc(fcntl,a,F_SETFL,O_NONBLOCK,0)) return 10;
    return gc(read,a,buf,1,0)==-EAGAIN?0:11;
}

CASE(m2_15_mmap) {
    int r=setup(); if(r) return r;
    if(op(APPOS_TEST_ECHO,1,0,0)!=1) return 90;
    unsigned band=band_fds();
    long a=vopen(MEM,O_RDWR);
    if(a<0) return 1;
    long ref=shim_vfd_ref(a);
    volatile uint64_t *m=(void *)gc6(mmap,0,2*PAGE,PROT_READ|PROT_WRITE,MAP_SHARED,a,0);
    if(bad((long)m)) return 2;
    if(((volatile char *)m)[0]!='a' || ((volatile char *)m)[7]!='m') return 3;
    m[1]=0x1234;
    if(gc(ioctl,a,APPOS_TDEV_SEEN,0,0)!=0x1234) return 4;
    long pid=gfork();
    if(pid<0) return 5;
    if(!pid) { m[1]=0x5678; die(0); }
    if(!child_ok(pid)) return 6;
    if(m[1]!=0x5678) return 7;
    /* The object decides what a mapping may be, as binder does. */
    if(gc6(mmap,0,PAGE,PROT_READ|PROT_EXEC,MAP_PRIVATE,a,0)!=-EPERM) return 8;
    if(gc6(mmap,0,3*PAGE,PROT_READ,MAP_SHARED,a,0)!=-EINVAL) return 9;
    if(gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,a,1)!=-EINVAL) return 10;
    long ro=vopen(MEM,O_RDONLY), wo=vopen(MEM,O_WRONLY);
    if(ro<0 || wo<0) return 11;
    if(gc6(mmap,0,PAGE,PROT_READ|PROT_WRITE,MAP_SHARED,ro,0)!=-EACCES) return 12;
    if(gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,wo,0)!=-EACCES) return 13;
    volatile char *p=(void *)gc6(mmap,0,PAGE,PROT_READ,MAP_PRIVATE,ro,0);
    if(bad((long)p) || p[0]!='a') return 14;
    long stream=vopen(STREAM,O_RDWR);
    if(gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,stream,0)!=-ENODEV) return 15;
    if(band_fds()!=band) return 16;                  /* the memfd did not stay behind */
    /* Memory outlives the fd, as with any file. */
    if(gc(close,a,0,0,0)) return 17;
    if(until_dead(ref)) return 18;
    m[1]=9;
    return m[1]==9?0:19;
}

static volatile int stress_failed;
static volatile unsigned stress_opens;
static void stress_body(void *arg) {
    (void)arg;
    int p[2];
    if(gc(pipe2,p,O_CLOEXEC,0,0)) { stress_failed=1; return; }
    for(unsigned i=0;i<1500 && !stress_failed;i++) {
        long fd=vopen(STREAM,O_RDWR|O_CLOEXEC);
        if(fd<0) { stress_failed=2; return; }
        __atomic_add_fetch(&stress_opens,1,__ATOMIC_RELAXED);
        long copy=gc(dup,fd,0,0,0);
        if(echo(fd,i) || echo(copy,i)) stress_failed=3;
        /* Whatever else is happening, an ordinary fd stays ordinary. */
        int n=-1;
        if(gc(ioctl,p[0],FIONREAD_,&n,0) || n) stress_failed=4;
        if(gc(close,fd,0,0,0) || gc(close,copy,0,0,0)) stress_failed=5;
    }
}

CASE(m2_15_stress) {
    int r=setup(); if(r) return r;
    long before=vstat(0,APPOS_VSTAT_CLOSES_ALL);
    struct thread t[4];
    for(unsigned i=0;i<4;i++) if(thread_start(&t[i],stress_body,0)<=0) return 90;
    /* Forks land in the middle of opens: a half-made pair must not leak into a child. */
    unsigned forks=0;
    while(__atomic_load_n(&t[0].ctid,__ATOMIC_ACQUIRE) && forks<300) {
        long pid=gfork();
        if(pid<0) return 2;
        if(!pid) die(0);
        if(!child_ok(pid)) return 3;
        forks++;
    }
    for(unsigned i=0;i<4;i++) if(thread_join(&t[i])) return 4;
    if(stress_failed) return 10+stress_failed;
    uint64_t deadline=now()+10000*MS;
    while(vstat(0,APPOS_VSTAT_OBJECTS)) {
        if(now()>deadline) return 5;
        pause_ns(MS);
    }
    return vstat(0,APPOS_VSTAT_CLOSES_ALL)==before+(long)stress_opens?0:6;
}

static void metric(const char *key, uint64_t ns) {
    char line[160], *p=line, digits[24];
    const char *parts[]={"{\"check\":\"m2_15_perf\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"",key,"_ns\":"};
    for(unsigned i=0;i<3;i++) for(const char *s=parts[i];*s;s++) *p++=*s;
    unsigned n=0;
    do { digits[n++]=(char)('0'+ns%10); ns/=10; } while(ns);
    while(n) *p++=digits[--n];
    *p++='}'; *p++='}'; *p++='\n';
    writeall(1,line,(size_t)(p-line));
}

#define PERF_ROUNDS 20000U
#define PERF(key,expr) do { \
    uint64_t t0=now(); \
    for(unsigned i=0;i<PERF_ROUNDS;i++) { expr; } \
    metric(key,(now()-t0)/PERF_ROUNDS); } while(0)

/* Means, clock included. Not a verdict: research/m2/SUMMARY.md reads these. */
CASE(m2_15_perf) {
    int r=setup(); if(r) return r;
    int p[2];
    struct stat st;
    int n;
    uint64_t v=1;
    char c;
    if(gc(pipe2,p,0,0,0) || gc(write,p[1],"abc",3,0)!=3) return 90;
    long stream=vopen(STREAM,O_RDWR), value=vopen(VALUE,O_RDONLY);
    if(stream<0 || value<0) return 90;
    PERF("baseline_getppid",guest.call(__NR_getppid,0,0,0,0,0,0));
    PERF("plain_lseek_untrapped",guest.call(__NR_lseek,p[0],0,0,0,0,0));
    PERF("plain_ioctl",gc(ioctl,p[0],FIONREAD_,&n,0));
    PERF("plain_fstat",gc(fstat,p[0],&st,0,0));
    PERF("plain_openat_miss",{ long fd=vopen("/dev/null",O_RDONLY); gc(close,fd,0,0,0); });
    PERF("virtual_fstat",gc(fstat,stream,&st,0,0));
    PERF("virtual_ioctl",gc(ioctl,stream,APPOS_TDEV_ECHO,&v,0));
    PERF("sync_pread",gc(pread64,value,&c,1,0));
    PERF("stream_write_read",{ gc(write,stream,"y",1,0); gc(read,stream,&c,1,0); });
    PERF("virtual_open_close",{ long fd=vopen(STREAM,O_RDWR); gc(close,fd,0,0,0); });
    return 0;
}
