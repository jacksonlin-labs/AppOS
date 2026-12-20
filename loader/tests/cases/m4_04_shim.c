/* M4-04: pin 184236f's shim fixes without booting Android. Bluetooth's btu_task
 * needs guest RT policy/priority even when the host refuses it; crash_dump must
 * see its pseudothread's clone event, not the shim's SIGSYS delivery stops; and
 * tombstoned must give an O_TMPFILE inode a name without losing guest metadata.
 * Under the production filters, x86_64 and devices alike. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define WIFEXITED(s) (((s)&127)==0)
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WIFSTOPPED(s) (((s)&255)==127)
#define WSTOPSIG(s) (((s)>>8)&255)
#define CAP_VERSION_3 0x20080522U
#define CAP_SYS_NICE_ 23
#define SCHED_RESET_ON_FORK_ 0x40000000L
#define O_TMPFILE_ (020000000|O_DIRECTORY)
#define AT_SYMLINK_FOLLOW_ 0x400
#define AT_REMOVEDIR_ 0x200
#define WALL_ 0x40000000L
#define WCLONE_ 0x80000000L

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static int stubs_load(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(page+(stub_call6-stub_start));
    return 0;
}
static int setup(void) {
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_image()) return 93;
    if(!shim_view_on()) return 94;
    /* Device children inherit ART's signal mask. */
    const unsigned long none=0;
    if(gc(rt_sigprocmask,SIG_SETMASK,&none,0,8)) return 95;
    return 0;
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }

/* WNOHANG bounds even a missing ptrace event. Share the budget across all the
 * tracer's waits, including continued stops, rather than restarting on each stop. */
struct wait_budget { unsigned left; uint64_t deadline; };
static struct wait_budget budget(void) {
    return (struct wait_budget){1000,now()+10000000000ULL};
}
static long wait_bounded(long pid, int *status, long flags, struct wait_budget *b) {
    while(b->left && now()<b->deadline) {
        b->left--;
        long r=gc(wait4,pid,status,flags|WNOHANG,0);
        if(r && r!=-EINTR) return r;
        pause_ns(5000000);
    }
    return -ETIMEDOUT;
}
static int child_code(long pid) {
    int status=0;
    struct wait_budget b=budget();
    if(wait_bounded(pid,&status,0,&b)!=pid) return 200;
    return WIFEXITED(status)?(int)WEXITSTATUS(status):210+(status&127);
}

struct cap_header { uint32_t version; int pid; };
struct cap_data { uint32_t effective, permitted, inheritable; };
/* The original, 48-byte sched_attr ABI, supported on both device kernels. */
struct rt_attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
};
_Static_assert(sizeof(struct rt_attr)==48,"sched_attr v0 ABI");

CASE(m4_04_rtsched) {
    int r=setup(); if(r) return r;
    const uint64_t lim[2]={0,0};
    CHECK(1,!s4(prlimit64,0,14,&lim,0)); /* RLIMIT_RTPRIO */
    struct cap_header h={CAP_VERSION_3,0};
    struct cap_data caps[2];
    CHECK(2,!s2(capget,&h,caps));
    if((caps[0].effective|caps[0].permitted)&(1U<<CAP_SYS_NICE_)) {
        caps[0].effective&=~(1U<<CAP_SYS_NICE_);
        caps[0].permitted&=~(1U<<CAP_SYS_NICE_);
        CHECK(3,!s2(capset,&h,caps));
    }
    int p=10, got=0;
    CHECK(4,s3(sched_setscheduler,0,SCHED_FIFO,&p)==-EPERM); /* Environment must refuse RT. */
    CHECK(5,s1(sched_getscheduler,0)==SCHED_NORMAL);
    CHECK(6,!gc(sched_setscheduler,0,SCHED_FIFO,&p,0));
    CHECK(7,gc(sched_getscheduler,0,0,0,0)==SCHED_FIFO);
    CHECK(8,!gc(sched_getparam,0,&got,0,0) && got==10);
    CHECK(9,s1(sched_getscheduler,0)==SCHED_NORMAL);
    p=20;
    CHECK(10,!gc(sched_setparam,0,&p,0,0));
    CHECK(11,!gc(sched_getparam,0,&got,0,0) && got==20);
    struct rt_attr attr={0};
    CHECK(12,!gc(sched_getattr,0,&attr,sizeof(attr),0) && attr.policy==SCHED_FIFO
             && attr.priority==20 && attr.nice==0 && !(attr.flags&1));
    CHECK(13,s1(sched_getscheduler,0)==SCHED_NORMAL);
    p=0;
    CHECK(14,gc(sched_setparam,0,&p,0,0)==-EINVAL);
    CHECK(15,gc(sched_setscheduler,0,SCHED_FIFO,&p,0)==-EINVAL);
    CHECK(16,s1(sched_getscheduler,0)==SCHED_NORMAL);
    attr=(struct rt_attr){.size=48,.policy=SCHED_RR,.priority=5};
    CHECK(17,!gc(sched_setattr,0,&attr,0,0));
    CHECK(18,gc(sched_getscheduler,0,0,0,0)==SCHED_RR);
    CHECK(19,!gc(sched_getparam,0,&got,0,0) && got==5);
    CHECK(20,s1(sched_getscheduler,0)==SCHED_NORMAL);
    p=3;
    CHECK(21,!gc(sched_setscheduler,0,SCHED_FIFO|SCHED_RESET_ON_FORK_,&p,0));
    CHECK(22,gc(sched_getscheduler,0,0,0,0)==(SCHED_FIFO|SCHED_RESET_ON_FORK_));
    attr=(struct rt_attr){0};
    CHECK(23,!gc(sched_getattr,0,&attr,sizeof(attr),0) && attr.policy==SCHED_FIFO
             && attr.priority==3 && attr.nice==0 && (attr.flags&1));
    CHECK(24,s1(sched_getscheduler,0)==SCHED_NORMAL);
    p=0;
    CHECK(25,!gc(sched_setscheduler,0,SCHED_NORMAL,&p,0));
    CHECK(26,gc(sched_getscheduler,0,0,0,0)==SCHED_NORMAL);
    CHECK(27,!gc(sched_getparam,0,&got,0,0) && got==0);
    CHECK(28,s1(sched_getscheduler,0)==SCHED_NORMAL);
    long pid=gfork();
    CHECK(29,pid>=0);
    if(!pid) {
        struct cap_data none[2]={{0},{0}};
        if(gc(capset,&h,none,0,0)) die(60);
        p=10;
        if(gc(sched_setscheduler,0,SCHED_FIFO,&p,0)!=-EPERM) die(61);
        if(s1(sched_getscheduler,0)!=SCHED_NORMAL) die(62);
        die(0);
    }
    CHECK(30,child_code(pid)==0);
    return 0;
}

/* M4-04: the alarm clocks need CAP_WAKE_ALARM, which an App never has and the guest's
 * Bluetooth does (its RepeatingAlarm asserted "fd_ != -1"). The guest's holder gets a
 * working timer on the matching clock; without the capability it is EPERM. */
#define CLOCK_REALTIME_ALARM_ 8
#define CLOCK_BOOTTIME_ALARM_ 9
CASE(m4_04_alarmclock) {
    int r=setup(); if(r) return r;
    long fd=gc(timerfd_create,CLOCK_BOOTTIME_ALARM_,0,0,0);
    CHECK(1,fd>=0);
    struct { long isec, insec, sec, nsec; } spec={0,0,0,1000000}, old;
    CHECK(2,!gc(timerfd_settime,fd,0,&spec,&old));
    uint64_t ticks=0;
    CHECK(3,gc(read,fd,&ticks,8,0)==8 && ticks>=1);
    CHECK(4,!gc(close,fd,0,0,0));
    long rt=gc(timerfd_create,CLOCK_REALTIME_ALARM_,0,0,0);
    CHECK(5,rt>=0 && !gc(close,rt,0,0,0));
    long pid=gfork();
    CHECK(6,pid>=0);
    if(!pid) {
        struct cap_data none[2]={{0},{0}};
        struct cap_header h={CAP_VERSION_3,0};
        if(gc(capset,&h,none,0,0)) die(60);
        if(gc(timerfd_create,CLOCK_BOOTTIME_ALARM_,0,0,0)!=-EPERM) die(61);
        die(0);
    }
    CHECK(7,child_code(pid)==0);
    return 0;
}

static int trapstop_test(long children[3]) {
    int pipe[2], status=0;
    CHECK(1,!gc(pipe2,pipe,0,0,0));
    long a=gfork();
    CHECK(2,a>=0);
    if(!a) {
        char byte;
        if(gc(read,pipe[0],&byte,1,0)!=1) die(60);
        for(unsigned i=0;i<3;i++) {
            if(gc(getuid,0,0,0,0)!=0) die(61);
            if(gc(getpid,0,0,0,0)<=0) die(62);
        }
        /* No SIGCHLD: debuggerd's pseudothread is a clone child, not a fork. */
        long b=guest_call(__NR_clone,CLONE_FILES,0,0,0,0,0);
        if(b<0) die(63);
        if(!b) die(0);
        struct wait_budget w=budget();
        if(wait_bounded(b,&status,WCLONE_,&w)!=b) die(64);
        if(!WIFEXITED(status) || WEXITSTATUS(status)) die(65);
        die(0);
    }
    children[0]=a;
    CHECK(3,!gc(ptrace,PTRACE_SEIZE,a,0,PTRACE_O_TRACECLONE));
    CHECK(4,gc(write,pipe[1],"x",1,0)==1);
    struct wait_budget w=budget();
    CHECK(5,wait_bounded(a,&status,WALL_,&w)==a);
    CHECK(6,WIFSTOPPED(status) && (status>>8)==(SIGTRAP|(PTRACE_EVENT_CLONE<<8)));
    unsigned long msg=0;
    CHECK(7,!gc(ptrace,PTRACE_GETEVENTMSG,a,0,&msg) && msg>0);
    long b=(long)msg;
    children[1]=b;
    CHECK(8,wait_bounded(b,&status,WALL_,&w)==b);
    CHECK(9,WIFSTOPPED(status) && ((status>>16)==PTRACE_EVENT_STOP || WSTOPSIG(status)==SIGSTOP));
    CHECK(10,!gc(ptrace,PTRACE_DETACH,b,0,0));
    CHECK(11,!gc(ptrace,PTRACE_CONT,a,0,0));
    for(;;) {
        CHECK(12,wait_bounded(a,&status,WALL_,&w)==a);
        if(!WIFSTOPPED(status)) break;
        CHECK(13,WSTOPSIG(status)!=SIGSYS);
        CHECK(14,!gc(ptrace,PTRACE_CONT,a,0,0));
    }
    CHECK(15,WIFEXITED(status) && !WEXITSTATUS(status));
    children[0]=children[1]=0;
    CHECK(16,!gc(close,pipe[0],0,0,0));
    CHECK(17,!gc(close,pipe[1],0,0,0));

    /* A user-sent SIGSYS must remain visible, even among the shim's own stops. */
    CHECK(18,!gc(pipe2,pipe,0,0,0));
    long c=gfork();
    CHECK(19,c>=0);
    if(!c) {
        char byte;
        long n;
        for(unsigned i=0;i<1000;i++) {
            n=gc(read,pipe[0],&byte,1,0);
            if(n==-EINTR) continue;
            if(n!=1) die(70);
            for(unsigned j=0;j<3;j++) if(gc(getuid,0,0,0,0)!=0) die(71);
            die(0);
        }
        die(72);
    }
    children[2]=c;
    CHECK(20,!gc(ptrace,PTRACE_SEIZE,c,0,0));
    CHECK(21,!gc(kill,c,SIGSYS,0,0));
    CHECK(22,wait_bounded(c,&status,WALL_,&w)==c);
    CHECK(23,WIFSTOPPED(status) && (status>>8)==SIGSYS);
    CHECK(24,!gc(ptrace,PTRACE_CONT,c,0,0)); /* Suppress the guest's signal. */
    CHECK(25,gc(write,pipe[1],"x",1,0)==1);
    for(;;) {
        CHECK(26,wait_bounded(c,&status,WALL_,&w)==c);
        if(!WIFSTOPPED(status)) break;
        CHECK(27,WSTOPSIG(status)!=SIGSYS);
        CHECK(28,!gc(ptrace,PTRACE_CONT,c,0,0));
    }
    CHECK(29,WIFEXITED(status) && !WEXITSTATUS(status));
    children[2]=0;
    CHECK(30,!gc(close,pipe[0],0,0,0));
    CHECK(31,!gc(close,pipe[1],0,0,0));
    return 0;
}
CASE(m4_04_trapstop) {
    int r=setup(); if(r) return r;
    long children[3]={0};
    r=trapstop_test(children);
    /* A failed assertion must not leave a tracee blocked on its gate pipe. */
    if(r) for(unsigned i=0;i<3;i++) if(children[i]>0) gc(kill,children[i],SIGKILL,0,0);
    return r;
}

static void fd_path(char out[40], long fd) {
    memcpy(out,"/proc/self/fd/",14);
    char digits[24]; unsigned n=0, k=14;
    do { digits[n++]=(char)('0'+fd%10); fd/=10; } while(fd);
    while(n) out[k++]=digits[--n];
    out[k]=0;
}
/* Keep the failing step, but expose the errno needed to distinguish a shim
 * regression from a host filesystem that cannot create unnamed inodes. */
static void tmpfile_failure(long result) {
    const char prefix[]="{\"check\":\"m4_04_tmplink\",\"case\":\"open_tmpfile\",\"result\":\"info\",\"detail\":{\"errno\":";
    char line[160], digits[24];
    size_t k=sizeof(prefix)-1;
    memcpy(line,prefix,k);
    unsigned long error=(unsigned long)-result;
    unsigned n=0;
    do { digits[n++]=(char)('0'+error%10); error/=10; } while(error);
    while(n) line[k++]=digits[--n];
    memcpy(line+k,"}}\n",3);
    writeall(1,line,k+3);
}
CASE(m4_04_tmplink) {
    int r=setup(); if(r) return r;
    CHECK(1,!gc(mount,"tmpfs","/mnt","tmpfs",0));
    CHECK(2,gc(umask,022,0,0,0)>=0);
    long fd=gc(openat,AT_FDCWD_,"/mnt",O_TMPFILE_|O_WRONLY,0640);
    if(fd<0) tmpfile_failure(fd);
    /* The x86 container's guest tmpfs is a directory on overlayfs, which has no
     * O_TMPFILE before Linux 6.6: the host's answer, not the shim's. Devices must. */
    if(fd==-EOPNOTSUPP && s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0) {
        CHECK(26,!gc(umount2,"/mnt",0,0,0));
        return 0;
    }
    CHECK(3,fd>=0);
    CHECK(4,gc(write,fd,"tomb",4,0)==4);
    struct stat st;
    CHECK(5,!gc(fstat,fd,&st,0,0) && st.st_mode==(S_IFREG|0640) && st.st_uid==0 && st.st_gid==0);
    char path[40]; fd_path(path,fd);
    CHECK(6,!gc6(linkat,AT_FDCWD_,path,AT_FDCWD_,"/mnt/t0",AT_SYMLINK_FOLLOW_,0));
    CHECK(7,!gc(newfstatat,AT_FDCWD_,"/mnt/t0",&st,0) && st.st_mode==(S_IFREG|0640)
            && st.st_nlink==1 && st.st_uid==0 && st.st_gid==0);
    long rd=gc(openat,AT_FDCWD_,"/mnt/t0",O_RDONLY,0);
    CHECK(8,rd>=0);
    char text[4];
    CHECK(9,gc(read,rd,text,sizeof(text),0)==4 && text[0]=='t' && text[1]=='o' && text[2]=='m' && text[3]=='b');
    CHECK(10,!gc(close,rd,0,0,0));
    CHECK(11,gc6(linkat,AT_FDCWD_,path,AT_FDCWD_,"/mnt/t0",AT_SYMLINK_FOLLOW_,0)==-EEXIST);
    CHECK(12,gc(openat,AT_FDCWD_,"/mnt",O_TMPFILE_|O_RDONLY,0600)==-EINVAL);
    CHECK(13,!gc(mkdirat,AT_FDCWD_,"/mnt/ro",0555,0));
    CHECK(14,!gc6(fchownat,AT_FDCWD_,"/mnt/ro",0,0,0,0));
    CHECK(15,!gc(mkdirat,AT_FDCWD_,"/mnt/rw",0777,0));
    CHECK(16,!gc(fchmodat,AT_FDCWD_,"/mnt/rw",0777,0)); /* Undo mkdir's 022 mask. */
    long pid=gfork();
    CHECK(17,pid>=0);
    if(!pid) {
        if(gc(setresuid,1000,1000,1000,0)) die(60);
        if(gc(openat,AT_FDCWD_,"/mnt/ro",O_TMPFILE_|O_WRONLY,0600)!=-EACCES) die(61);
        long own=gc(openat,AT_FDCWD_,"/mnt/rw",O_TMPFILE_|O_WRONLY,0666);
        if(own<0) die(62);
        if(gc(fstat,own,&st,0,0) || st.st_uid!=1000 || st.st_mode!=(S_IFREG|0644)) die(63);
        fd_path(path,own);
        if(gc6(linkat,AT_FDCWD_,path,AT_FDCWD_,"/mnt/rw/t1",AT_SYMLINK_FOLLOW_,0)) die(64);
        if(gc(newfstatat,AT_FDCWD_,"/mnt/rw/t1",&st,0) || st.st_uid!=1000
           || st.st_mode!=(S_IFREG|0644) || st.st_nlink!=1) die(65);
        if(gc(close,own,0,0,0)) die(66);
        die(0);
    }
    CHECK(18,child_code(pid)==0);
    CHECK(19,!gc(newfstatat,AT_FDCWD_,"/mnt/rw/t1",&st,0) && st.st_uid==1000 && st.st_mode==(S_IFREG|0644));
    CHECK(20,!gc(close,fd,0,0,0));
    CHECK(21,!gc(unlinkat,AT_FDCWD_,"/mnt/t0",0,0));
    CHECK(22,!gc(unlinkat,AT_FDCWD_,"/mnt/rw/t1",0,0));
    CHECK(23,!gc(unlinkat,AT_FDCWD_,"/mnt/ro",AT_REMOVEDIR_,0));
    CHECK(24,!gc(unlinkat,AT_FDCWD_,"/mnt/rw",AT_REMOVEDIR_,0));
    CHECK(25,!gc(umount2,"/mnt",0,0,0));
    return 0;
}
