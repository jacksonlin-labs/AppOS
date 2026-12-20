#include "shim/shim.h"
#include "boot.h"

/* chroot exercises the forwarding path. The rest are answered by signal.c and
 * thread.c, so none reaches the guest as -ENOSYS except clone3, which libc
 * falls back from (and 4.19 lacks anyway). */
static const unsigned default_nrs[]={
    __NR_chroot,
    __NR_init_module,__NR_finit_module,__NR_delete_module,__NR_reboot,
    __NR_add_key,__NR_keyctl,__NR_request_key,
    __NR_rt_sigaction,__NR_rt_sigprocmask,__NR_sigaltstack,
    __NR_rt_sigsuspend,__NR_rt_sigreturn,
    /* ppoll with fds and the epoll waits trap with no mask as well: pollpri.c (M3-15).
     * A ppoll of no fds is a sleep, and stays out unless it has a mask. */
    SHIM_TRAP_IF_ARG(__NR_ppoll,1),SHIM_TRAP_IF_ARG(__NR_ppoll,3),
    SHIM_TRAP_IF_ARG(__NR_pselect6,5),
    __NR_epoll_pwait,__NR_epoll_pwait2,
#ifdef __NR_poll
    SHIM_TRAP_IF_ARG(__NR_poll,1),
#endif
#ifdef __NR_epoll_wait
    __NR_epoll_wait,
#endif
    SHIM_TRAP_IF_FD_BAND(__NR_epoll_ctl,2),
    __NR_seccomp,SHIM_TRAP_PRCTL_SECCOMP,
    __NR_clone,__NR_clone3,__NR_exit,__NR_execve,__NR_execveat,
    ARCH_FORK_TRAP_NRS
    SHIM_TRAP_IF_FD(__NR_close,0),
    SHIM_TRAP_IF_FD_BAND(__NR_dup,0),
    SHIM_TRAP_IF_FD(__NR_dup3,0),SHIM_TRAP_IF_FD(__NR_dup3,1),
    SHIM_TRAP_IF_FD(__NR_fcntl,0),
    SHIM_TRAP_IF_EQ(__NR_fcntl,1,F_DUPFD),SHIM_TRAP_IF_EQ(__NR_fcntl,1,F_DUPFD_CLOEXEC),
    SHIM_TRAP_IF_EQ(__NR_fcntl,1,F_GETFL),
    /* Always, not by range: 4.19 has none, and the guest's kernel reports 6.1. */
    __NR_close_range,
    ARCH_FD_TRAP_NRS
    /* vfd.c says why each of these traps. */
    __NR_mount,__NR_umount2,
    __NR_bpf,                                   /* bpf.c: the instance's maps and programs */
    __NR_quotactl,__NR_swapon,__NR_swapoff,__NR_acct,__NR_ftruncate,
    __NR_openat,__NR_fstat,__NR_newfstatat,__NR_statx,
    __NR_faccessat,__NR_faccessat2,__NR_readlinkat,__NR_getdents64,
    __NR_ioctl,SHIM_TRAP_IF_FD_SET(__NR_mmap,4),
    /* fsops.c: every other call that names a path, and what depends on the cwd. */
    __NR_mkdirat,__NR_mknodat,__NR_unlinkat,__NR_symlinkat,__NR_linkat,
    __NR_renameat,__NR_renameat2,__NR_fchmodat,__NR_fchownat,__NR_fchmod,__NR_fchown,
    __NR_truncate,__NR_utimensat,__NR_statfs,__NR_inotify_add_watch,
    __NR_getxattr,__NR_lgetxattr,__NR_fgetxattr,__NR_listxattr,__NR_llistxattr,__NR_flistxattr,
    __NR_setxattr,__NR_lsetxattr,__NR_fsetxattr,__NR_removexattr,__NR_lremovexattr,__NR_fremovexattr,
    __NR_chdir,__NR_fchdir,__NR_getcwd,__NR_umask,__NR_unshare,__NR_setns,
    __NR_bind,__NR_connect,__NR_getsockname,__NR_getpeername,
    __NR_listen,                                /* net.c: a stand-in's port (M6-03) */
    SHIM_TRAP_IF_EQ(__NR_socket,0,16),          /* AF_NETLINK: fsops.c */
    SHIM_TRAP_IF_EQ(__NR_socket,0,40),          /* AF_VSOCK: net.c */
    /* net.c: no guest holds a host inet socket (M6-02: AF_INET and AF_INET6 are AF_UNIX
     * stand-ins, AF_PACKET is EACCES), and the tables behind an inet socket's options. */
    SHIM_TRAP_IF_EQ(__NR_socket,0,2),SHIM_TRAP_IF_EQ(__NR_socket,0,10),SHIM_TRAP_IF_EQ(__NR_socket,0,17),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,64),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,65),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,66),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,67),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,68),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,69),   /* IP6T_SO_GET_REVISION_* */
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,64),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,65),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,1,270),SHIM_TRAP_IF_EQ(__NR_setsockopt,1,270),   /* SOL_NETLINK */
    /* M6-05 (docs/12 §4.6, sockopt.c): a stand-in's options at the inet levels (SOL_IP, SOL_TCP,
     * SOL_UDP, SOL_IPV6), and at SOL_SOCKET what an AF_UNIX socket answers otherwise:
     * SO_ERROR (a non-blocking connect's dial), SO_PROTOCOL, SO_DOMAIN; SO_MARK,
     * SO_BINDTODEVICE, SO_BINDTOIFINDEX, SO_REUSEPORT (recorded, never the host's);
     * SO_KEEPALIVE set (the relay's host socket). By optname at every level: the handler
     * passes the rest on. */
    SHIM_TRAP_IF_EQ(__NR_getsockopt,1,0),SHIM_TRAP_IF_EQ(__NR_getsockopt,1,6),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,1,17),SHIM_TRAP_IF_EQ(__NR_getsockopt,1,41),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,1,0),SHIM_TRAP_IF_EQ(__NR_setsockopt,1,6),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,1,17),SHIM_TRAP_IF_EQ(__NR_setsockopt,1,41),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,4),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,15),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,25),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,36),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,38),SHIM_TRAP_IF_EQ(__NR_getsockopt,2,39),
    SHIM_TRAP_IF_EQ(__NR_getsockopt,2,62),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,9),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,15),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,25),SHIM_TRAP_IF_EQ(__NR_setsockopt,2,36),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,62),
    /* Conditional entries fall through: fd band OR a non-NULL address. */
    SHIM_TRAP_IF_ARG(__NR_sendto,4),SHIM_TRAP_IF_ARG(__NR_recvfrom,4),
    SHIM_TRAP_IF_ARG(__NR_accept,1),SHIM_TRAP_IF_ARG(__NR_accept4,1),
    SHIM_TRAP_IF_FD_BAND(__NR_sendto,0),SHIM_TRAP_IF_FD_BAND(__NR_sendmsg,0),
    SHIM_TRAP_IF_FD_BAND(__NR_recvfrom,0),SHIM_TRAP_IF_FD_BAND(__NR_recvmsg,0),
    SHIM_TRAP_IF_EQ(__NR_setsockopt,2,33),      /* SO_RCVBUFFORCE */
    __NR_openat2,__NR_open_tree,__NR_move_mount,__NR_fsopen,__NR_fsconfig,__NR_fsmount,__NR_fspick,
    __NR_mount_setattr,__NR_name_to_handle_at,__NR_open_by_handle_at,
    SHIM_TRAP_IF_FD_BAND(__NR_read,0),SHIM_TRAP_IF_FD_BAND(__NR_write,0),
    SHIM_TRAP_IF_FD_BAND(__NR_pread64,0),SHIM_TRAP_IF_FD_BAND(__NR_pwrite64,0),
    SHIM_TRAP_IF_FD_BAND(__NR_readv,0),SHIM_TRAP_IF_FD_BAND(__NR_writev,0),
    SHIM_TRAP_IF_FD_BAND(__NR_preadv,0),SHIM_TRAP_IF_FD_BAND(__NR_pwritev,0),
    SHIM_TRAP_IF_FD_BAND(__NR_preadv2,0),SHIM_TRAP_IF_FD_BAND(__NR_pwritev2,0),
    SHIM_TRAP_IF_FD_BAND(__NR_lseek,0),
    SHIM_TRAP_IF_FD_BAND(__NR_fsync,0),SHIM_TRAP_IF_FD_BAND(__NR_fdatasync,0),
    /* vfd.c: a SYNC node's bytes are not in its socket, so nothing may splice from it. */
    SHIM_TRAP_IF_FD_BAND(__NR_sendfile,0),SHIM_TRAP_IF_FD_BAND(__NR_sendfile,1),
    SHIM_TRAP_IF_FD_BAND(__NR_splice,0),SHIM_TRAP_IF_FD_BAND(__NR_splice,2),
    SHIM_TRAP_IF_FD_BAND(__NR_copy_file_range,0),SHIM_TRAP_IF_FD_BAND(__NR_copy_file_range,2),
    SHIM_TRAP_IF_EQ(__NR_prlimit64,1,RLIMIT_NOFILE),
    /* vfd.c: limits init raises for services past the App's hard limit. */
    SHIM_TRAP_IF_EQ(__NR_prlimit64,1,8),SHIM_TRAP_IF_EQ(__NR_prlimit64,1,13),SHIM_TRAP_IF_EQ(__NR_prlimit64,1,14),
#ifdef __NR_getrlimit
    SHIM_TRAP_IF_EQ(__NR_getrlimit,0,RLIMIT_NOFILE),SHIM_TRAP_IF_EQ(__NR_setrlimit,0,RLIMIT_NOFILE),
    SHIM_TRAP_IF_EQ(__NR_setrlimit,0,8),SHIM_TRAP_IF_EQ(__NR_setrlimit,0,13),SHIM_TRAP_IF_EQ(__NR_setrlimit,0,14),
#endif
    ARCH_VFD_TRAP_NRS
};
const struct shim_config shim_default_config={default_nrs,sizeof(default_nrs)/sizeof(default_nrs[0])};

static shim_fast_fn fast[SHIM_NR_LIMIT];
static shim_forward_fn forward;

/* net.c (M6-03): a UDP stand-in's recvmsg names an inet source. It comes before the
 * handler identity.c sets for recvmsg, which knows nothing of stand-ins. */
int shim_net_recvmsg(struct shim_call *c, long *out);
/* net.c (M6-05): a stand-in's getsockname and getpeername name inet addresses. They come
 * before fsops.c's, which knows AF_UNIX and netlink names. */
int shim_net_sockname(struct shim_call *c, long *out);

/* Guest module loading pretends success; no host syscall is issued. */
static const struct { unsigned nr; long ret; } host_fallback[]={
    {__NR_init_module,0},
    {__NR_finit_module,0},
    {__NR_delete_module,0},
    {__NR_setfsuid,0},
    {__NR_setfsgid,0},
};

long shim_set_fast(unsigned nr, shim_fast_fn fn) {
    if(nr>=SHIM_NR_LIMIT) return -EINVAL;
    __atomic_store_n(&fast[nr],fn,__ATOMIC_RELEASE);
    return 0;
}

void shim_set_forward(shim_forward_fn fn) {
    __atomic_store_n(&forward,fn,__ATOMIC_RELEASE);
}

enum shim_source shim_classify(const struct shim_call *call) {
    /* si_call_addr points after svc, so include the end of shim text. */
    if(call->call_addr>=(unsigned long)__text_start &&
       call->call_addr<=(unsigned long)__text_end) return SHIM_SRC_SELF;
    if(call->data==SHIM_TRAP_DATA) return SHIM_SRC_OURS;
    if(call->data==0) return SHIM_SRC_HOST;
    return SHIM_SRC_UNKNOWN;
}

long shim_dispatch(struct shim_call *call) {
    enum shim_source source=shim_classify(call);
    switch(source) {
    case SHIM_SRC_SELF:
        __atomic_add_fetch(&shim_stats.self,1,__ATOMIC_RELAXED);
        return -ENOSYS;
    case SHIM_SRC_UNKNOWN:
        __atomic_add_fetch(&shim_stats.unknown,1,__ATOMIC_RELAXED);
        return -ENOSYS;
    case SHIM_SRC_OURS:
        __atomic_add_fetch(&shim_stats.ours,1,__ATOMIC_RELAXED);
        break;
    case SHIM_SRC_HOST:
        __atomic_add_fetch(&shim_stats.host,1,__ATOMIC_RELAXED);
        break;
    }
    if(call->nr==__NR_recvmsg) {
        long r;
        if(shim_net_recvmsg(call,&r)) return r;
    }
    if(call->nr==__NR_getsockname || call->nr==__NR_getpeername) {
        long r;
        if(shim_net_sockname(call,&r)) return r;
    }
    if((unsigned long)call->nr<SHIM_NR_LIMIT) {
        shim_fast_fn fn=__atomic_load_n(&fast[call->nr],__ATOMIC_ACQUIRE);
        if(fn) return fn(call);
    }
    if(source==SHIM_SRC_OURS) {
        shim_forward_fn fn=__atomic_load_n(&forward,__ATOMIC_ACQUIRE);
        if(fn) {
            __atomic_add_fetch(&shim_stats.forwarded,1,__ATOMIC_RELAXED);
            return fn(call);
        }
    } else {
        for(unsigned i=0;i<sizeof(host_fallback)/sizeof(host_fallback[0]);i++)
            if(call->nr==host_fallback[i].nr) return host_fallback[i].ret;
    }
    return -ENOSYS;
}
