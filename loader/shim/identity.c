/* Who the guest is: pids, credentials, and every call that names them. proto.h has
 * the model. A guest id is its host id, except that init's host pid and 1 trade places,
 * so most of what is here is the kernel's own answer with that one swap applied, and
 * the kernel keeps doing what it does for process groups, sessions, parents and
 * reparenting. Credentials are the opposite: nothing about them reaches the kernel. A
 * thread reads its own snapshot from its shim block, and every change is the service's.
 *
 * Nothing here exists until shim_id_attach. The traps are a filter of their own, stacked
 * on the default one when a process first attaches, so a shim without a service keeps
 * the host's identity and the host's answers. recvmsg gets a third filter, in the
 * processes that ask for SO_PASSCRED, since nothing else has to pay for it.
 *
 * Blocking calls run in the handler like everything else, so they wait through the
 * mask-carrying paths: wait4 and waitid poll the kernel with WNOHANG and sleep in the
 * service, which is woken by a process's end; recvmsg sleeps in ppoll.
 */
#include "shim/internal.h"

#define SOL_SOCKET_ 1
#define SO_PASSCRED_ 16
#define SO_PEERCRED_ 17
#define SO_RCVTIMEO_ 20
#define SO_PEERSEC_ 31
#define SO_ACCEPTCONN_ 30
#define SO_TYPE_ 3
#define SO_DOMAIN_ 39
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_SEQPACKET_ 5
#define PEERSEC_CAP 256U
#define SCM_CREDENTIALS_ 2
#define MSG_DONTWAIT_ 0x40
#define POLLIN_ 1
#define WNOHANG_ 1
#define WUNTRACED_ 2
#define WCONTINUED_ 8
#define P_PID_ 1
#define P_PGID_ 2
#define PRIO_PROCESS_ 0
#define PRIO_PGRP_ 1
#define RUSAGE_SIZE 144
#define SIGNALS_MAX 64L
#define NO_ID 0x3fffffffL             /* above PID_MAX_LIMIT: the kernel answers ESRCH */
#define OVERFLOW_ID 65534U            /* what a peer outside the instance reads as */
#define EXIT_POLL_MS 1000UL           /* a child's end wakes the service: this is a fallback */
#define STOP_POLL_MS 20UL             /* a stop or continue does not */
#define KILL_ALL_CAP 2048U
#define CONTROL_CAP 512U

static int id_on;
static long init_host;
static uint32_t host_uid, host_gid;
static int passcred_filtered;

int shim_id_on(void) { return id_on; }
long shim_id_h2g(long host) { return id_on && host==init_host?1:host; }
long shim_id_g2h(long guest) {
    if(!id_on) return guest;
    if(guest==1) return init_host;
    return guest==init_host?NO_ID:guest;
}
long shim_id_init_host(void) { return init_host; }

/* The sign says what the id is: a pgid passed as -pgid, or 0 for the caller's. */
static long signed_g2h(long id) { return id>0?shim_id_g2h(id):id<0?-shim_id_g2h(-id):0; }

static long query_as(struct shim_call *c, long host, long peer, unsigned long *uids, unsigned long *gids) {
    long args[6]={host,0,0,peer,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=c?shim_service_request(c,APPOS_NR_ID_QUERY,args,&reply)
            :shim_service_closed(APPOS_NR_ID_QUERY,args,&reply);
    *uids=(unsigned long)reply.args[0];
    *gids=(unsigned long)reply.args[1];
    return r;
}
static long query(struct shim_call *c, long host, unsigned long *uids, unsigned long *gids) {
    return query_as(c,host,0,uids,gids);
}

/* Getters. */
static long sys_getpid(struct shim_call *c) { (void)c; return shim_id_h2g(s0(getpid)); }
static long sys_gettid(struct shim_call *c) { (void)c; return shim_id_h2g(s0(gettid)); }
/* The kernel reparents, and init's parent is outside the instance. */
static long sys_getppid(struct shim_call *c) {
    (void)c;
    return s0(getpid)==init_host?0:shim_id_h2g(s0(getppid));
}
static const struct appos_cred *mine(void) { return &shim_current()->cred; }
static long sys_getuid(struct shim_call *c) { (void)c; return mine()->uid; }
static long sys_geteuid(struct shim_call *c) { (void)c; return mine()->euid; }
static long sys_getgid(struct shim_call *c) { (void)c; return mine()->gid; }
static long sys_getegid(struct shim_call *c) { (void)c; return mine()->egid; }

static long put3(const struct shim_call *c, uint32_t a, uint32_t b, uint32_t d) {
    if(shim_guest_write(c->args[0],&a,4) || shim_guest_write(c->args[1],&b,4) ||
       shim_guest_write(c->args[2],&d,4)) return -EFAULT;
    return 0;
}
static long sys_getresuid(struct shim_call *c) {
    const struct appos_cred *m=mine();
    return put3(c,m->uid,m->euid,m->suid);
}
static long sys_getresgid(struct shim_call *c) {
    const struct appos_cred *m=mine();
    return put3(c,m->gid,m->egid,m->sgid);
}

static long cred_call(struct shim_call *c, long op, long a, long b, long d, long e) {
    long args[6]={op,a,b,d,e,(long)&shim_current()->cred};
    return shim_service_call(c,APPOS_NR_CRED,args);
}
static long sys_cred(struct shim_call *c) {
    return cred_call(c,c->nr,c->args[0],c->args[1],c->args[2],c->args[3]);
}

static long sys_getgroups(struct shim_call *c) {
    const struct appos_cred *m=mine();
    long size=(int)c->args[0];
    long n=m->ngroups;
    if(size<0) return -EINVAL;
    if(!size) return n;
    if(size<n) return -EINVAL;
    if(n>APPOS_CRED_GROUPS) return sys_cred(c);
    return shim_guest_write(c->args[1],m->groups,(size_t)n*4)?-EFAULT:n;
}

/* What the guest set, not what the shim needs: PR_GET_SECCOMP and PR_SET_NO_NEW_PRIVS
 * both have a real value here that belongs to the shim. */
static long sys_prctl(struct shim_call *c) {
    const struct appos_cred *m=mine();
    long option=(int)c->args[0], a=c->args[1];
    switch(option) {
    case PR_CAPBSET_READ:
        if((unsigned long)a>40) return -EINVAL;
        return (long)((m->cap_bnd>>a)&1);
    case PR_GET_KEEPCAPS: return (m->securebits>>4)&1;
    case PR_GET_SECUREBITS: return m->securebits;
    case PR_GET_NO_NEW_PRIVS:
        if(a|c->args[2]|c->args[3]|c->args[4]) return -EINVAL;
        return m->flags&APPOS_CRED_F_NNP?1:0;
    case PR_SET_KEEPCAPS: case PR_CAPBSET_DROP: case PR_SET_SECUREBITS:
    case PR_SET_NO_NEW_PRIVS: case PR_CAP_AMBIENT:
        return cred_call(c,__NR_prctl,option,a,c->args[2],c->args[3]|c->args[4]);
    default:
        return shim_sys_prctl(c);
    }
}

void shim_id_seccomp(struct shim_call *c, long mode) {
    if(id_on) cred_call(c,APPOS_CRED_SECCOMP,mode,0,0,0);
}

/* Signals. A signal to this very process is the common case and needs no permission. */
static long may_signal(struct shim_call *c, long kind, long host, long sig) {
    long args[6]={kind,host,sig,0,0,0};
    return shim_service_call(c,APPOS_NR_ID_SIGNAL,args);
}

static long kill_all(struct shim_call *c, long sig) {
    int pids[KILL_ALL_CAP];
    long args[6]={(long)pids,KILL_ALL_CAP,sig,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long n=shim_service_request(c,APPOS_NR_ID_LIST,args,&reply);
    if(n<0) return n;
    long sent=0;
    for(long i=0;i<n;i++) if(!s2(kill,pids[i],sig)) sent++;
    if(sent) return 0;
    /* Those we could not reach may have ended before the service heard. */
    return reply.args[0]>n?-EPERM:-ESRCH;
}

static long sys_kill(struct shim_call *c) {
    long pid=(int)c->args[0], sig=(int)c->args[1];
    if(sig<0 || sig>SIGNALS_MAX) return -EINVAL;
    if(!pid) return s2(kill,0,sig);
    if(pid==-1) return kill_all(c,sig);
    long me=s0(getpid), target=shim_id_g2h(pid>0?pid:-pid);
    if(pid<0) {
        long r=may_signal(c,APPOS_SIGNAL_GROUP,target,sig);
        return r?r:s2(kill,-target,sig);
    }
    if(target!=me) {
        long r=may_signal(c,APPOS_SIGNAL_PROCESS,target,sig);
        if(r) return r;
    }
    return s2(kill,target,sig);
}

static long sys_tgkill(struct shim_call *c) {
    long tgid=(int)c->args[0], tid=(int)c->args[1], sig=(int)c->args[2];
    if(tgid<=0 || tid<=0) return -EINVAL;
    tgid=shim_id_g2h(tgid);
    tid=shim_id_g2h(tid);
    if(tgid!=s0(getpid)) {
        long r=may_signal(c,APPOS_SIGNAL_PROCESS,tgid,sig);
        if(r) return r;
    }
    return s3(tgkill,tgid,tid,sig);
}

static long sys_tkill(struct shim_call *c) {
    long tid=(int)c->args[0], sig=(int)c->args[1];
    if(tid<=0) return -EINVAL;
    tid=shim_id_g2h(tid);
    if(tid!=s0(gettid)) {
        long r=may_signal(c,APPOS_SIGNAL_THREAD,tid,sig);
        if(r) return r;
    }
    return s2(tkill,tid,sig);
}

/* The sender goes in as the kernel would have it: shim_id_siginfo reads it back out at
 * the receiver, which is the only place that knows what to show. */
static long queue_info(long guest, siginfo_t *info) {
    if(shim_guest_read(info,guest,sizeof(*info))) return -EFAULT;
    info->si_pid=(int)s0(getpid);
    info->si_uid=host_uid;
    return 0;
}
static long sys_rt_sigqueueinfo(struct shim_call *c) {
    long pid=shim_id_g2h((int)c->args[0]), sig=(int)c->args[1];
    siginfo_t info;
    long r=queue_info(c->args[2],&info);
    if(!r && pid!=s0(getpid)) r=may_signal(c,APPOS_SIGNAL_PROCESS,pid,sig);
    return r?r:s3(rt_sigqueueinfo,pid,sig,&info);
}
static long sys_rt_tgsigqueueinfo(struct shim_call *c) {
    long tgid=shim_id_g2h((int)c->args[0]), tid=shim_id_g2h((int)c->args[1]), sig=(int)c->args[2];
    siginfo_t info;
    long r=queue_info(c->args[3],&info);
    if(!r && tgid!=s0(getpid)) r=may_signal(c,APPOS_SIGNAL_PROCESS,tgid,sig);
    return r?r:s4(rt_tgsigqueueinfo,tgid,tid,sig,&info);
}

void shim_id_siginfo(struct shim_thread *self, siginfo_t *si) {
    if(!id_on) return;
    int code=si->si_code;
    int child=si->si_signo==SIGCHLD && code>=CLD_EXITED && code<=CLD_CONTINUED;
    if(!child && code!=SI_USER && code!=SI_QUEUE && code!=SI_TKILL && code!=SI_MESGQ) return;
    long host=si->si_pid;
    if(!host) return;                  /* from the kernel */
    if(host==s0(getpid)) {
        si->si_pid=(int)shim_id_h2g(host);
        si->si_uid=self->cred.uid;
        return;
    }
    unsigned long uids=0, gids=0;
    /* A kill(SIGSYS) in this wait must defer: this is no place for a guest frame. */
    self->depth++;
    long r=query(0,host,&uids,&gids);
    self->depth--;
    if(!r) {
        si->si_pid=(int)shim_id_h2g(host);
        si->si_uid=(uint32_t)uids;
    } else if(child) {
        /* A vfork child that never made a call. */
        si->si_pid=(int)shim_id_h2g(host);
        si->si_uid=self->cred.uid;
    } else {
        si->si_pid=0;
        si->si_uid=0;
    }
}

/* wait4 and waitid. */
struct wait_call {
    long type, id;                     /* waitid only; id is the host pid for wait4 */
    long options;
    int status;
    siginfo_t info;
    char usage[RUSAGE_SIZE];
};
/* M4-04: a traced guest thread that makes a trapped call stops in signal-delivery-stop
 * for our SIGSYS before the handler runs (crash_dump's "process didn't stop due to
 * PTRACE_O_TRACECLONE (status = 8063)": 0x1f7f). That stop is the shim's, not the
 * guest's: a kernel without a filter would not have it. The tracer's wait passes it on,
 * as a debugger would, and waits for the next. A guest's own SIGSYS (kill, or a filter
 * the guest installed) carries another si_code or another si_errno, and stays. */
#define SIGSYS_ 31
#define SYS_SECCOMP_ 1
#define PTRACE_CONT_ 7
#define PTRACE_GETSIGINFO_ 0x4202
#define CLD_TRAPPED_ 4
static int shim_trap_stop(long host) {
    siginfo_t si;
    if(host<=0 || s4(ptrace,PTRACE_GETSIGINFO_,host,0,&si)) return 0;
    if(si.si_signo!=SIGSYS_ || si.si_code!=SYS_SECCOMP_ || (unsigned)si.si_errno!=SHIM_TRAP_DATA) return 0;
    return !s4(ptrace,PTRACE_CONT_,host,0,SIGSYS_);
}
static long wait4_try(struct wait_call *w) {
    for(;;) {
        long r=s4(wait4,w->id,&w->status,w->options|WNOHANG_,w->usage);
        if(r<=0 || (w->status&0xffff)!=((SIGSYS_<<8)|0x7f) || !shim_trap_stop(r)) return r;
    }
}
static long waitid_try(struct wait_call *w) {
    for(;;) {
        long r=s5(waitid,w->type,w->id,&w->info,w->options|WNOHANG_,w->usage);
        if(r) return r;
        if(w->info.si_code!=CLD_TRAPPED_ || w->info.si_status!=SIGSYS_ || !shim_trap_stop(w->info.si_pid))
            return (long)w->info.si_pid;
        memset(&w->info,0,sizeof(w->info));
    }
}
/* __WALL and __WCLONE: a tracer's waits (crash_dump), whose stops wake nobody. */
#define WCLONE_ALL_ 0xc0000000L
static long wait_block(struct shim_call *c, struct wait_call *w, long (*attempt)(struct wait_call *)) {
    long seq=-1;
    unsigned long ms=1, cap=w->options&(WUNTRACED_|WCONTINUED_|WCLONE_ALL_)?STOP_POLL_MS:EXIT_POLL_MS;
    for(;;) {
        long r=attempt(w);
        if(r || (w->options&WNOHANG_)) return r;
        long args[6]={seq,(long)ms,0,0,0,0};
        long next=shim_service_call(c,APPOS_NR_ID_WAIT,args);
        if(next<0) return next;
        if(next!=seq) { seq=next; ms=1; }
        else if((ms*=2)>cap) ms=cap;
    }
}

static long sys_wait4(struct shim_call *c) {
    struct wait_call w;
    long pid=(int)c->args[0];
    w.id=pid==-1?-1:signed_g2h(pid);
    w.options=(int)c->args[2];
    w.status=0;
    long r=wait_block(c,&w,wait4_try);
    if(r<=0) return r;
    if(c->args[1] && shim_guest_write(c->args[1],&w.status,sizeof(w.status))) return -EFAULT;
    if(c->args[3] && shim_guest_write(c->args[3],w.usage,RUSAGE_SIZE)) return -EFAULT;
    return shim_id_h2g(r);
}

static long sys_waitid(struct shim_call *c) {
    struct wait_call w;
    w.type=(int)c->args[0];
    w.id=(int)c->args[1];
    w.options=(int)c->args[3];
    if(w.type==P_PID_ || w.type==P_PGID_) w.id=shim_id_g2h(w.id);
    memset(&w.info,0,sizeof(w.info));
    long r=wait_block(c,&w,waitid_try);
    if(r<0) return r;
    if(w.info.si_pid) {
        long host=w.info.si_pid;
        unsigned long uids=0, gids=0;
        w.info.si_pid=(int)shim_id_h2g(host);
        w.info.si_uid=query(c,host,&uids,&gids)?mine()->uid:(uint32_t)uids;
    }
    if(c->args[2] && shim_guest_write(c->args[2],&w.info,sizeof(w.info))) return -EFAULT;
    if(c->args[4] && shim_guest_write(c->args[4],w.usage,RUSAGE_SIZE)) return -EFAULT;
    return 0;
}

/* Groups and sessions stay the kernel's. */
static long sys_getpgid(struct shim_call *c) {
    long r=s1(getpgid,signed_g2h((int)c->args[0]));
    return r<0?r:shim_id_h2g(r);
}
static long sys_getsid(struct shim_call *c) {
    long r=s1(getsid,signed_g2h((int)c->args[0]));
    return r<0?r:shim_id_h2g(r);
}
static long sys_setpgid(struct shim_call *c) {
    return s2(setpgid,signed_g2h((int)c->args[0]),signed_g2h((int)c->args[1]));
}
static long sys_setsid(struct shim_call *c) {
    (void)c;
    long r=s0(setsid);
    return r<0?r:shim_id_h2g(r);
}
#ifdef __NR_getpgrp
static long sys_getpgrp(struct shim_call *c) { (void)c; return shim_id_h2g(s0(getpgrp)); }
#endif

/* Calls that take a pid and answer like the kernel: only 1 means anything else. The
 * filter traps them for that value alone. */
static const struct { unsigned nr; unsigned arg; } pid_args[]={
    {__NR_sched_setaffinity,0},{__NR_sched_getaffinity,0},
    {__NR_sched_setscheduler,0},{__NR_sched_getscheduler,0},
    {__NR_sched_setparam,0},{__NR_sched_getparam,0},
    {__NR_sched_rr_get_interval,0},{__NR_sched_setattr,0},{__NR_sched_getattr,0},
    {__NR_prlimit64,0},{__NR_process_vm_readv,0},{__NR_process_vm_writev,0},
    {__NR_get_robust_list,0},{__NR_kcmp,0},{__NR_kcmp,1},{__NR_pidfd_open,0},
    {__NR_migrate_pages,0},{__NR_move_pages,0},{__NR_ptrace,1},{__NR_perf_event_open,1},
    {__NR_ioprio_get,1},{__NR_ioprio_set,1},
};

long shim_sys_pid_args(struct shim_call *c) {
    long a[6];
    for(unsigned i=0;i<6;i++) a[i]=c->args[i];
    for(unsigned i=0;i<sizeof(pid_args)/sizeof(pid_args[0]);i++)
        if((long)pid_args[i].nr==c->nr) a[pid_args[i].arg]=shim_id_g2h((int)a[pid_args[i].arg]);
    return sc(c->nr,a[0],a[1],a[2],a[3],a[4],a[5]);
}

/* M6-16 (CR M5-06-2): the calls that reach into another process, its memory, its files or
 * its execution (pidfd_open and pidfd_getfd, ptrace, process_vm_readv/writev, kcmp) reach
 * only the instance's own. The shell App and the service share the guest's uid, and with
 * it the kernel's same-uid permission; one holds the App's downloads' sockets, the other
 * the relay's (M6-04), and a guest that took either would hold a host inet socket. So
 * these trap for every pid, and a target outside the instance (the service's process
 * table, as ID_QUERY has it) reads as ESRCH: from inside, no such process exists, as
 * kill(2) already answers (identity.rs) and /proc shows. This process and its own
 * threads need no question. Not a sandbox (docs/12 §3.2): a guest that runs the loader's
 * own svc skips every trap here; research/m6/m6-16/design.md has what remains. */
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#define PTRACE_TRACEME_ 0
#define PTRACE_ATTACH_ 16
#define PTRACE_SEIZE_ 0x4206
#define FDINFO_CAP 512U

static long reach(struct shim_call *c, long host) {
    if(host<=0 || host>=NO_ID) return 0;           /* the kernel's own answer */
    long me=s0(getpid);
    if(host==me || !s3(tgkill,me,host,0)) return 0;
    return shim_id_is_guest(c,host)?0:-ESRCH;
}

static long sys_reach(struct shim_call *c) {
    /* Any other request needs a tracee, which only an attach or the tracee's own
     * TRACEME (to its guest parent) makes: those two are the ones to check. */
    if(c->nr==__NR_ptrace && c->args[0]!=PTRACE_ATTACH_ && c->args[0]!=PTRACE_SEIZE_)
        return c->args[0]==PTRACE_TRACEME_?shim_real(c):shim_sys_pid_args(c);
    for(unsigned i=0;i<sizeof(pid_args)/sizeof(pid_args[0]);i++) {
        if((long)pid_args[i].nr!=c->nr) continue;
        long r=reach(c,shim_id_g2h((int)c->args[pid_args[i].arg]));
        if(r) return r;
    }
    return shim_sys_pid_args(c);
}

static char *put_dec(char *p, unsigned long v) {
    char d[24];
    unsigned n=0;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=d[--n];
    return p;
}

/* What a pidfd names, on its fdinfo "Pid:" line: *pid is the host pid, 0 when the fd is
 * no pidfd and -1 when its process has ended (the kernel answers both). 0 or -errno. */
static long pidfd_target(long fd, long *pid) {
    char path[48]="/proc/self/fdinfo/", buf[FDINFO_CAP+1];
    *put_dec(path+18,(unsigned long)fd)=0;
    long f=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    if(f<0) return f;
    long n=s3(read,f,buf,FDINFO_CAP);
    s1(close,f);
    if(n<0) return n;
    buf[n]=0;
    *pid=0;
    for(long i=0;i+5<=n;i++) {
        if((i && buf[i-1]!='\n') || buf[i]!='P' || buf[i+1]!='i' || buf[i+2]!='d' || buf[i+3]!=':' ||
           buf[i+4]!='\t') continue;
        long at=i+5, v=0;
        if(buf[at]=='-') { *pid=-1; return 0; }
        if(buf[at]<'0' || buf[at]>'9') return -EINVAL;
        while(buf[at]>='0' && buf[at]<='9' && v<NO_ID) v=v*10+(buf[at++]-'0');
        *pid=v;
        return 0;
    }
    return 0;
}

/* The pidfd is the guest's fd number: what it names is read from a private copy, which a
 * dup2 in another thread cannot swap between the look and the call. */
static long sys_pidfd_getfd(struct shim_call *c) {
    long fd=(int)c->args[0];
    if(shim_fd_reserved(fd)) return -EBADF;
    long own=s3(fcntl,fd,F_DUPFD_CLOEXEC,SHIM_FD_DYNAMIC);
    if(own<0) return own;
    if((unsigned long)own>SHIM_FD_TOP) { s1(close,own); return -EMFILE; }
    long host=0, r=pidfd_target(own,&host);
    if(!r && host>0) r=reach(c,host);
    if(!r) r=sc(__NR_pidfd_getfd,own,c->args[1],c->args[2],0,0,0);
    s1(close,own);
    return r;
}

/* M4-04: real-time policies. The host refuses SCHED_FIFO/SCHED_RR to an untrusted App
 * (EPERM), where the guest's caller may hold CAP_SYS_NICE (Bluetooth's btu_task: "unable
 * to enable real time scheduling" is a LOG(FATAL), so it crashed in a loop). Such a set
 * succeeds and is remembered; the thread keeps running at the host's normal policy, and
 * this process's gets read back what it set. Kept per process, by host tid, without a
 * lock a fork could copy held: a slot is claimed once and its value replaced whole. */
#define SCHED_FIFO_ 1
#define SCHED_RR_ 2
#define SCHED_RESET_ON_FORK_ 0x40000000L
#define SCHED_FLAG_RESET_ON_FORK_ 1UL
#define CAP_SYS_NICE_ 23
#define RT_SLOTS 128U
static struct { int tid; unsigned value; } rt_slots[RT_SLOTS];  /* value: policy<<8|prio, 0 none */

static long sched_target(long pid) { return pid?shim_id_g2h(pid):s0(gettid); }
static unsigned rt_get(long tid) {
    for(unsigned i=0;i<RT_SLOTS;i++)
        if(__atomic_load_n(&rt_slots[i].tid,__ATOMIC_ACQUIRE)==(int)tid)
            return __atomic_load_n(&rt_slots[i].value,__ATOMIC_ACQUIRE);
    return 0;
}
static void rt_put(long tid, unsigned value) {
    for(unsigned i=0;i<RT_SLOTS;i++) {
        int have=__atomic_load_n(&rt_slots[i].tid,__ATOMIC_ACQUIRE);
        if(have==(int)tid) { __atomic_store_n(&rt_slots[i].value,value,__ATOMIC_RELEASE); return; }
    }
    if(!value) return;
    /* A slot whose thread is gone or back to normal is free to take. */
    for(unsigned i=0;i<RT_SLOTS;i++) {
        int have=__atomic_load_n(&rt_slots[i].tid,__ATOMIC_ACQUIRE);
        if(have && __atomic_load_n(&rt_slots[i].value,__ATOMIC_ACQUIRE) && s3(tgkill,s0(getpid),have,0)!=-ESRCH)
            continue;
        if(__atomic_compare_exchange_n(&rt_slots[i].tid,&have,(int)tid,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
            __atomic_store_n(&rt_slots[i].value,value,__ATOMIC_RELEASE);
            return;
        }
    }
}
static int rt_policy(long policy) { policy&=~SCHED_RESET_ON_FORK_; return policy==SCHED_FIFO_ || policy==SCHED_RR_; }
/* What the kernel's own check would grant: CAP_SYS_NICE. */
static int rt_allowed(void) { return (mine()->cap_eff>>CAP_SYS_NICE_)&1; }
static long sys_sched(struct shim_call *c) {
    long tid=sched_target((int)c->args[0]);
    unsigned have=rt_get(tid);
    int prio;
    switch(c->nr) {
    case __NR_sched_setscheduler: {
        long policy=(int)c->args[1];
        long r=shim_sys_pid_args(c);
        if(!r) { if(have) rt_put(tid,0); return 0; }
        if(r!=-EPERM || !rt_policy(policy) || !rt_allowed()) return r;
        if(shim_guest_read(&prio,c->args[2],sizeof(prio))) return -EFAULT;
        if(prio<1 || prio>99) return -EINVAL;
        rt_put(tid,(unsigned)(((policy&~SCHED_RESET_ON_FORK_)<<8)|(unsigned long)prio|((policy&SCHED_RESET_ON_FORK_)?0x10000UL:0)));
        return 0;
    }
    case __NR_sched_setparam:
        if(!have) return shim_sys_pid_args(c);
        if(shim_guest_read(&prio,c->args[1],sizeof(prio))) return -EFAULT;
        if(prio<1 || prio>99) return -EINVAL;
        rt_put(tid,(have&~0xffU)|(unsigned)prio);
        return 0;
    case __NR_sched_getscheduler:
        if(!have) return shim_sys_pid_args(c);
        return (long)((have>>8)&0xff)|((have&0x10000U)?SCHED_RESET_ON_FORK_:0);
    case __NR_sched_getparam:
        if(!have) return shim_sys_pid_args(c);
        prio=(int)(have&0xff);
        return shim_guest_write(c->args[1],&prio,sizeof(prio))?-EFAULT:0;
    case __NR_sched_setattr: {
        uint32_t head[2];            /* size, sched_policy */
        uint64_t flags;
        uint32_t aprio;
        long r=shim_sys_pid_args(c);
        if(!r) { if(have) rt_put(tid,0); return 0; }
        if(r!=-EPERM || shim_guest_read(head,c->args[1],sizeof(head)) || !rt_policy(head[1]) || !rt_allowed()) return r;
        if(shim_guest_read(&flags,c->args[1]+8,8) || shim_guest_read(&aprio,c->args[1]+20,4)) return -EFAULT;
        if(aprio<1 || aprio>99) return -EINVAL;
        rt_put(tid,(head[1]<<8)|aprio|((flags&SCHED_FLAG_RESET_ON_FORK_)?0x10000U:0));
        return 0;
    }
    case __NR_sched_getattr: {
        long r=shim_sys_pid_args(c);
        if(r || !have) return r;
        uint32_t policy=(have>>8)&0xff, aprio=have&0xff;
        uint64_t flags;
        if(shim_guest_read(&flags,c->args[1]+8,8)) return -EFAULT;
        flags=(flags&~SCHED_FLAG_RESET_ON_FORK_)|((have&0x10000U)?SCHED_FLAG_RESET_ON_FORK_:0);
        int32_t nice=0;
        if(shim_guest_write(c->args[1]+4,&policy,4) || shim_guest_write(c->args[1]+8,&flags,8) ||
           shim_guest_write(c->args[1]+16,&nice,4) || shim_guest_write(c->args[1]+20,&aprio,4)) return -EFAULT;
        return 0;
    }
    default: return shim_sys_pid_args(c);
    }
}

/* M4-04: the alarm clocks. timerfd_create and timer_create take CLOCK_REALTIME_ALARM (8)
 * or CLOCK_BOOTTIME_ALARM (9) only with CAP_WAKE_ALARM (alarm_clock_supported/
 * alarmtimer's capable(CAP_WAKE_ALARM)), which an untrusted App never has and the guest's
 * Bluetooth does (zygote grants it): btu's RepeatingAlarm asserted "fd_ != -1" and the
 * process crashed in a loop. The guest's holder gets the clock the alarm one runs on;
 * the difference, waking a suspended device, is the host's business here. */
#define CLOCK_REALTIME_ 0
#define CLOCK_BOOTTIME_ 7
#define CLOCK_REALTIME_ALARM_ 8
#define CLOCK_BOOTTIME_ALARM_ 9
#define CAP_WAKE_ALARM_ 35
static long sys_alarm_clock(struct shim_call *c) {
    long clock=(int)c->args[0];
    if(clock==CLOCK_REALTIME_ALARM_ || clock==CLOCK_BOOTTIME_ALARM_) {
        if(!((mine()->cap_eff>>CAP_WAKE_ALARM_)&1)) return -EPERM;
        clock=clock==CLOCK_REALTIME_ALARM_?CLOCK_REALTIME_:CLOCK_BOOTTIME_;
    }
    return sc(c->nr,clock,c->args[1],c->args[2],c->args[3],c->args[4],c->args[5]);
}

/* PRIO_USER names a uid, which the kernel has never heard of here. */
static long sys_priority(struct shim_call *c) {
    long which=(int)c->args[0], who=(int)c->args[1];
    if(which==PRIO_PROCESS_ || which==PRIO_PGRP_) who=shim_id_g2h(who);
    return sc(c->nr,which,who,c->args[2],0,0,0);
}

/* Sockets. The kernel fills in host ids; these are what the guest should read. */
struct ucred_ { int pid; uint32_t uid, gid; };
_Static_assert(sizeof(struct ucred_)==12, "struct ucred");

/* Credentials of a peer as they are now, not as they were at connect: the kernel's copy
 * holds only host ids. A process that left the table reads as outside the instance. */
static void peer_view(struct shim_call *c, struct ucred_ *u, int effective) {
    const struct appos_cred *m=mine();
    long host=u->pid;
    if(!host) return;
    if(host==s0(getpid)) {
        u->uid=effective?m->euid:m->uid;
        u->gid=effective?m->egid:m->gid;
        u->pid=(int)shim_id_h2g(host);
        return;
    }
    unsigned long uids=0, gids=0;
    if(query_as(c,host,APPOS_ID_PEER,&uids,&gids)) {
        *u=(struct ucred_){0,OVERFLOW_ID,OVERFLOW_ID};
        return;
    }
    u->pid=(int)shim_id_h2g(host);
    u->uid=(uint32_t)(effective?uids>>32:uids);
    u->gid=(uint32_t)(effective?gids>>32:gids);
}

/* getpeercon: the peer's guest context, its /proc/<pid>/attr/current, not the App's
 * domain that the kernel has on both ends (and no label at all where the host has no
 * SELinux). The kernel labels the peer of a unix stream or seqpacket socket, connected
 * or from socketpair, and SO_PEERCRED names that peer; any other unix socket, and one
 * listening or not connected, has none: ENOPROTOOPT. So does a peer outside the
 * instance. Other families keep the kernel's answer. The length counts the NUL; too
 * short a buffer is ERANGE with the length needed. */
static long peersec(struct shim_call *c, long fd, long optval, long optlen) {
    if(shim_fd_reserved(fd)) return -EBADF;
    int v=0;
    unsigned size=sizeof(v);
    long r=s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&size);
    if(r) return r;
    if(v!=AF_UNIX_) return sc(c->nr,fd,SOL_SOCKET_,SO_PEERSEC_,optval,optlen,0);
    int len;
    if(shim_guest_read(&len,optlen,sizeof(len))) return -EFAULT;
    if(len<0) return -EINVAL;
    size=sizeof(v);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_TYPE_,&v,&size) || (v!=SOCK_STREAM_ && v!=SOCK_SEQPACKET_))
        return -ENOPROTOOPT;
    size=sizeof(v);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_ACCEPTCONN_,&v,&size) || v) return -ENOPROTOOPT;
    struct ucred_ u;
    size=sizeof(u);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,&u,&size) || u.pid<=0) return -ENOPROTOOPT;
    char ctx[PEERSEC_CAP];
    long args[6]={u.pid,(long)ctx,sizeof(ctx),APPOS_ID_PEER,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    if(shim_service_request(c,APPOS_NR_ID_QUERY,args,&reply)) return -ENOPROTOOPT;
    unsigned long need=(unsigned long)reply.args[2];
    if(!need || need>sizeof(ctx)) return -ENOPROTOOPT;
    int n=(int)need;
    if((unsigned long)len<need) return shim_guest_write(optlen,&n,sizeof(n))?-EFAULT:-ERANGE;
    if(shim_guest_write(optval,ctx,need) || shim_guest_write(optlen,&n,sizeof(n))) return -EFAULT;
    return 0;
}

static long sys_getsockopt(struct shim_call *c) {
    long fd=c->args[0], optval=c->args[3], optlen=c->args[4], net;
    if(shim_net_sockopt(c,0,&net)) return net;
    if(c->args[1]==SOL_SOCKET_ && c->args[2]==SO_PEERSEC_) return peersec(c,fd,optval,optlen);
    if(c->args[1]!=SOL_SOCKET_ || c->args[2]!=SO_PEERCRED_)
        return sc(c->nr,fd,c->args[1],c->args[2],optval,optlen,0);
    if(shim_fd_reserved(fd)) return -EBADF;
    int len;
    if(shim_guest_read(&len,optlen,sizeof(len))) return -EFAULT;
    if(len<0) return -EINVAL;
    struct ucred_ u;
    unsigned size=sizeof(u);
    long r=s5(getsockopt,fd,SOL_SOCKET_,SO_PEERCRED_,&u,&size);
    if(r) return r;
    peer_view(c,&u,1);
    if((unsigned long)len>size) len=(int)size;
    if(shim_guest_write(optval,&u,(size_t)len) || shim_guest_write(optlen,&len,sizeof(len)))
        return -EFAULT;
    return 0;
}

static void passcred_arm(void) {
    static const unsigned nrs[]={__NR_recvmsg};
    static const struct shim_config cfg={nrs,1};
    if(__atomic_exchange_n(&passcred_filtered,1,__ATOMIC_RELAXED)) return;
    shim_install_filter(&cfg);
}

static long sys_setsockopt(struct shim_call *c) {
    long net;
    if(shim_net_sockopt(c,1,&net)) return net;
    if(c->args[1]==SOL_SOCKET_ && c->args[2]==33) return shim_sys_rcvbufforce(c);   /* SO_RCVBUFFORCE */
    long r=sc(c->nr,c->args[0],c->args[1],c->args[2],c->args[3],c->args[4],0);
    int on=0;
    if(!r && c->args[1]==SOL_SOCKET_ && !shim_guest_read(&on,c->args[3],sizeof(on)) && on) passcred_arm();
    return r;
}

/* SO_RCVTIMEO still has to end the wait. */
long shim_recv_wait(struct shim_call *c, long fd) {
    struct shim_thread *self=shim_current();
    struct { long sec, usec; } tv={0,0};
    unsigned size=sizeof(tv);
    struct timespec limit={0,0};
    int timed=!s5(getsockopt,fd,SOL_SOCKET_,SO_RCVTIMEO_,&tv,&size) && (tv.sec || tv.usec);
    limit.tv_sec=tv.sec;
    limit.tv_nsec=tv.usec*1000;
    unsigned long mask=SIGSET_WORD(c->uc->uc_sigmask)&~SHIM_SIGSYS_BIT;
    for(;;) {
        struct { int fd; short events, revents; } p={(int)fd,POLLIN_,0};
        long r=s5(ppoll,&p,1,timed?&limit:0,&mask,8);
        if(r>0) return 0;
        if(!r) return -EAGAIN;
        if(r!=-EINTR) return r;
        if(shim_signal_interrupts(self)) return shim_signal_restart(self,-APPOS_ERESTARTSYS);
    }
}

static void creds_rewrite(struct shim_call *c, long guest_msg) {
    struct msg m;
    char control[CONTROL_CAP];
    if(shim_guest_read(&m,guest_msg,sizeof(m)) || !m.control || m.controllen<sizeof(struct cmsg)+12) return;
    unsigned long size=m.controllen<sizeof(control)?m.controllen:sizeof(control);
    if(shim_guest_read(control,(long)m.control,size)) return;
    for(unsigned long at=0;at+sizeof(struct cmsg)<=size;) {
        struct cmsg h;
        memcpy(&h,control+at,sizeof(h));
        if(h.len<sizeof(h)) return;
        if(h.level==SOL_SOCKET_ && h.type==SCM_CREDENTIALS_ && h.len>=sizeof(h)+sizeof(struct ucred_) &&
           at+sizeof(h)+sizeof(struct ucred_)<=size) {
            struct ucred_ u;
            memcpy(&u,control+at+sizeof(h),sizeof(u));
            peer_view(c,&u,0);
            shim_guest_write((long)m.control+(long)(at+sizeof(h)),&u,sizeof(u));
        }
        at+=(h.len+7)&~7UL;
    }
}

/* A uevent from the service, as the kernel's would read (fsops.c): from nl_pid 0 to
 * group 1, alloc_uevent_skb's credentials. The name is what the guest's buffer holds
 * of a sockaddr_nl, and the length the whole of one, as netlink_recvmsg has it. Any other
 * netlink stand-in's (net.c) is a unicast from the kernel: group 0. */
static void from_kernel(long guest_msg, long name, uint32_t namecap, uint32_t groups) {
    struct msg m;
    if(shim_guest_read(&m,guest_msg,sizeof(m))) return;
    if(name) {
        struct { uint16_t family, pad; uint32_t pid, groups; } nl={16,0,0,groups};
        uint32_t len=sizeof(nl);
        if(!shim_guest_write(name,&nl,namecap<len?namecap:len))
            shim_guest_write(guest_msg+(long)__builtin_offsetof(struct msg,namelen),&len,sizeof(len));
    }
    char control[CONTROL_CAP];
    if(!m.control || m.controllen<sizeof(struct cmsg)+sizeof(struct ucred_)) return;
    unsigned long size=m.controllen<sizeof(control)?m.controllen:sizeof(control);
    if(shim_guest_read(control,(long)m.control,size)) return;
    for(unsigned long at=0;at+sizeof(struct cmsg)<=size;) {
        struct cmsg h;
        memcpy(&h,control+at,sizeof(h));
        if(h.len<sizeof(h)) return;
        if(h.level==SOL_SOCKET_ && h.type==SCM_CREDENTIALS_ && h.len>=sizeof(h)+sizeof(struct ucred_) &&
           at+sizeof(h)+sizeof(struct ucred_)<=size) {
            struct ucred_ u={0,0,0};
            shim_guest_write((long)m.control+(long)(at+sizeof(h)),&u,sizeof(u));
        }
        at+=(h.len+7)&~7UL;
    }
}

static long sys_recvmsg(struct shim_call *c) {
    long fd=c->args[0], msg=c->args[1], flags=(int)c->args[2];
    if(shim_fd_reserved(fd)) return -EBADF;
    int uevent=shim_uevent_fd(fd), nl=!uevent && shim_nl_fd(fd);
    long name=0;
    uint32_t namecap=0;
    struct msg m;
    uint8_t address[128]={0};
    if(shim_guest_read(&m,msg,sizeof(m))) return -EFAULT;
    name=(long)m.name;
    namecap=m.namelen;
    int rewrite=name && !uevent && !nl;
    if(rewrite && (int)namecap<0) return -EINVAL;
    if(rewrite) { m.name=address; m.namelen=sizeof(address); }
    long r;
    for(;;) {
        r=s3(recvmsg,fd,rewrite?(long)&m:msg,flags|MSG_DONTWAIT_);
        if(r!=-EAGAIN || (flags&MSG_DONTWAIT_) || (s3(fcntl,fd,F_GETFL,0)&O_NONBLOCK)) break;
        long w=shim_recv_wait(c,fd);
        if(w) return w;
    }
    if(r>=0) {
        if(uevent || nl) from_kernel(msg,name,namecap,uevent?1:0);
        else {
            if(rewrite) {
                if(shim_abstract_copy(name,msg+(long)__builtin_offsetof(struct msg,namelen),
                                      namecap,address,(uint32_t)m.namelen) ||
                   shim_guest_write(msg+(long)__builtin_offsetof(struct msg,controllen),&m.controllen,sizeof(m.controllen)) ||
                   shim_guest_write(msg+(long)__builtin_offsetof(struct msg,flags),&m.flags,sizeof(m.flags)))
                    return -EFAULT;
            }
            creds_rewrite(c,msg);
        }
    }
    return r;
}

/* Files the App owns, as the guest sees them. target is the host pid behind a /proc
 * path, which is owned by that process's effective ids; anything else looks like it
 * was made by the caller, until M2-05 keeps real ownership. */
int shim_id_is_guest(struct shim_call *c, long host) {
    unsigned long uids, gids;
    return !query(c,host,&uids,&gids);
}

void shim_id_owner(struct shim_call *c, uint32_t *uid, uint32_t *gid, long target) {
    if(*uid!=host_uid && *gid!=host_gid) return;
    const struct appos_cred *m=mine();
    uint32_t u=m->fsuid, g=m->fsgid;
    if(target==s0(getpid)) { u=m->euid; g=m->egid; }
    else if(target) {
        unsigned long uids=0, gids=0;
        if(!query(c,target,&uids,&gids)) { u=(uint32_t)(uids>>32); g=(uint32_t)(gids>>32); }
    }
    if(*uid==host_uid) *uid=u;
    if(*gid==host_gid) *gid=g;
}

/* Signals stay closed: nothing that arrives now may end this call. It stays pending
 * and meets the new image, or the guest if the exec fails. */
long shim_id_exec_prepare(struct shim_call *c, const struct shim_exec_file *file) {
    uint32_t uid=file->uid, gid=file->gid;
    if(!file->viewed) shim_id_owner(c,&uid,&gid,0);
    long mode=file->mode;
    if(file->has_caps) mode|=1L<<32;
    if(file->caps_effective) mode|=1L<<33;
    /* The label first: ID_EXEC takes it, and an empty one clears an earlier try's. */
    long label[6]={(long)file->label,file->label_len,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_closed(APPOS_NR_SEC_EXEC,label,&reply);
    if(r) return r;
    long args[6]={(long)mine()->id,mode,uid,gid,(long)file->caps_prm,(long)file->caps_inh};
    reply=(struct shim_reply){.send_fd=-1,.recv_fd=-1};
    return shim_service_closed(APPOS_NR_ID_EXEC,args,&reply);
}

int shim_id_passcred(void) { return passcred_filtered; }
void shim_id_passcred_set(int on) { passcred_filtered=on; }

/* Ordered with the calls that block or run often first. */
static const unsigned id_nrs[]={
    __NR_getpid,__NR_gettid,__NR_getppid,
    __NR_getuid,__NR_geteuid,__NR_getgid,__NR_getegid,
    __NR_getresuid,__NR_getresgid,__NR_getgroups,
    __NR_setuid,__NR_setgid,__NR_setreuid,__NR_setregid,__NR_setresuid,__NR_setresgid,
    __NR_setgroups,__NR_setfsuid,__NR_setfsgid,__NR_capget,__NR_capset,
    __NR_kill,__NR_tgkill,__NR_tkill,__NR_rt_sigqueueinfo,__NR_rt_tgsigqueueinfo,
    __NR_wait4,__NR_waitid,__NR_getpgid,__NR_getsid,__NR_setpgid,__NR_setsid,
#ifdef __NR_getpgrp
    __NR_getpgrp,
#endif
    SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_SET_KEEPCAPS),SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_GET_KEEPCAPS),
    SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_CAPBSET_READ),SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_CAPBSET_DROP),
    SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_SET_SECUREBITS),SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_GET_SECUREBITS),
    SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_CAP_AMBIENT),
    SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_SET_NO_NEW_PRIVS),SHIM_TRAP_IF_EQ(__NR_prctl,0,PR_GET_NO_NEW_PRIVS),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,SO_PEERCRED_),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,SO_PEERSEC_),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,SO_PASSCRED_),
    SHIM_TRAP_IF_EQ(__NR_fcntl,1,F_SETOWN),SHIM_TRAP_IF_EQ(__NR_fcntl,1,F_GETOWN),
    SHIM_TRAP_IF_EQ(__NR_getpriority,1,1),SHIM_TRAP_IF_EQ(__NR_setpriority,1,1),
    SHIM_TRAP_IF_EQ(__NR_sched_setaffinity,0,1),SHIM_TRAP_IF_EQ(__NR_sched_getaffinity,0,1),
    /* M4-04: every pid, for the real-time policies (sys_sched). Rare calls. */
    __NR_sched_setscheduler,__NR_sched_getscheduler,__NR_sched_setparam,__NR_sched_getparam,
    __NR_sched_setattr,__NR_sched_getattr,
    SHIM_TRAP_IF_EQ(__NR_sched_rr_get_interval,0,1),SHIM_TRAP_IF_EQ(__NR_prlimit64,0,1),
    /* M6-16: every pid, for the instance's bounds (sys_reach). */
    __NR_process_vm_readv,__NR_process_vm_writev,__NR_kcmp,__NR_pidfd_open,__NR_pidfd_getfd,__NR_ptrace,
    SHIM_TRAP_IF_EQ(__NR_get_robust_list,0,1),
    SHIM_TRAP_IF_EQ(__NR_migrate_pages,0,1),SHIM_TRAP_IF_EQ(__NR_move_pages,0,1),
    SHIM_TRAP_IF_EQ(__NR_perf_event_open,1,1),
    SHIM_TRAP_IF_EQ(__NR_ioprio_get,1,1),SHIM_TRAP_IF_EQ(__NR_ioprio_set,1,1),
    SHIM_TRAP_IF_EQ(__NR_timerfd_create,0,CLOCK_REALTIME_ALARM_),SHIM_TRAP_IF_EQ(__NR_timerfd_create,0,CLOCK_BOOTTIME_ALARM_),
    SHIM_TRAP_IF_EQ(__NR_timer_create,0,CLOCK_REALTIME_ALARM_),SHIM_TRAP_IF_EQ(__NR_timer_create,0,CLOCK_BOOTTIME_ALARM_),
};
static const struct shim_config id_config={id_nrs,sizeof(id_nrs)/sizeof(id_nrs[0])};

static const struct { long nr; shim_fast_fn fn; } handlers[]={
    {__NR_getpid,sys_getpid},{__NR_gettid,sys_gettid},{__NR_getppid,sys_getppid},
    {__NR_getuid,sys_getuid},{__NR_geteuid,sys_geteuid},
    {__NR_getgid,sys_getgid},{__NR_getegid,sys_getegid},
    {__NR_getresuid,sys_getresuid},{__NR_getresgid,sys_getresgid},{__NR_getgroups,sys_getgroups},
    {__NR_setuid,sys_cred},{__NR_setgid,sys_cred},{__NR_setreuid,sys_cred},{__NR_setregid,sys_cred},
    {__NR_setresuid,sys_cred},{__NR_setresgid,sys_cred},{__NR_setgroups,sys_cred},
    {__NR_setfsuid,sys_cred},{__NR_setfsgid,sys_cred},{__NR_capget,sys_cred},{__NR_capset,sys_cred},
    {__NR_prctl,sys_prctl},
    {__NR_kill,sys_kill},{__NR_tgkill,sys_tgkill},{__NR_tkill,sys_tkill},
    {__NR_rt_sigqueueinfo,sys_rt_sigqueueinfo},{__NR_rt_tgsigqueueinfo,sys_rt_tgsigqueueinfo},
    {__NR_wait4,sys_wait4},{__NR_waitid,sys_waitid},
    {__NR_getpgid,sys_getpgid},{__NR_getsid,sys_getsid},
    {__NR_setpgid,sys_setpgid},{__NR_setsid,sys_setsid},
#ifdef __NR_getpgrp
    {__NR_getpgrp,sys_getpgrp},
#endif
    {__NR_getsockopt,sys_getsockopt},{__NR_setsockopt,sys_setsockopt},{__NR_recvmsg,sys_recvmsg},
    {__NR_getpriority,sys_priority},{__NR_setpriority,sys_priority},
    {__NR_sched_setscheduler,sys_sched},{__NR_sched_getscheduler,sys_sched},
    {__NR_sched_setparam,sys_sched},{__NR_sched_getparam,sys_sched},
    {__NR_sched_setattr,sys_sched},{__NR_sched_getattr,sys_sched},
    {__NR_timerfd_create,sys_alarm_clock},{__NR_timer_create,sys_alarm_clock},
    {__NR_pidfd_open,sys_reach},{__NR_ptrace,sys_reach},{__NR_kcmp,sys_reach},
    {__NR_process_vm_readv,sys_reach},{__NR_process_vm_writev,sys_reach},{__NR_pidfd_getfd,sys_pidfd_getfd},
};

long shim_id_attach(const struct appos_msg *ack) {
    long me=s0(getpid);
    init_host=ack->args[0];
    host_uid=(uint32_t)s0(getuid);
    host_gid=(uint32_t)s0(getgid);
    shim_vfd_nofile((unsigned long)ack->args[1],(unsigned long)ack->args[2]);
    for(unsigned i=0;i<sizeof(pid_args)/sizeof(pid_args[0]);i++)
        if(pid_args[i].nr!=__NR_prlimit64) shim_set_fast(pid_args[i].nr,shim_sys_pid_args);
    for(unsigned i=0;i<sizeof(handlers)/sizeof(handlers[0]);i++)
        shim_set_fast((unsigned)handlers[i].nr,handlers[i].fn);
    __atomic_store_n(&id_on,1,__ATOMIC_RELEASE);
    /* An exec keeps the filter, which is how a process stays known. */
    if(ack->flags&APPOS_ACK_KNOWN) return 0;
    if(me==init_host) {
        /* pgid and sid of init read as 1 because they are its own host pid. A leader
         * already has that and fails here, harmlessly. Orphans come to it (01 §9.5). */
        s0(setsid);
        s5(prctl,PR_SET_CHILD_SUBREAPER,1,0,0,0);
    }
    return shim_install_filter(&id_config);
}
