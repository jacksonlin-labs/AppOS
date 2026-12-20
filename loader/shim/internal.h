/* Shared by the shim's own files: per-thread state and the signal layer. */
#ifndef APPOS_SHIM_INTERNAL_H
#define APPOS_SHIM_INTERNAL_H
#include "shim/shim.h"
#include "boot.h"

#define SS_ONSTACK_ 1
#define SS_DISABLE_ 2
#define SHIM_SIGNALS 64
#define SHIM_SIG_BIT(sig) (1UL<<((sig)-1))
#define SHIM_SIGSYS_BIT SHIM_SIG_BIT(SIGSYS)

/* Guest sigactions: shared under CLONE_SIGHAND, copied otherwise, like the
 * kernel's sighand. Taken with every signal blocked, never across a fault. */
struct shim_sigtable {
    int lock;
    struct __kernel_sigaction act[SHIM_SIGNALS];
};
extern struct shim_sigtable shim_main_table;

/* A guest process as the service knows it. A vfork child is another process that
 * still shares this memory, so it keeps its own in its thread block. */
struct shim_proc {
    int ctl;                          /* control fd, -1 until registered */
    uint32_t gen;                     /* proc_gen */
    uint32_t ns;                      /* slot of its mount namespace */
    int fs_owned;                     /* a vfork child's own copy of fs, freed by the parent */
    struct shim_fs *fs;               /* 0 is the process's own: fs_struct, as threads share it */
};
extern struct shim_proc shim_main_proc;

/* The guest's cwd is text. An image directory has no host directory to chdir to, so the
 * host's cwd says nothing, and nothing relative ever reaches the host. */
struct shim_fs {
    int lock;
    unsigned umask;
    char cwd[SHIM_EXEC_PATH];
};

/* One block per thread, aligned so a handler finds it from its own sp; there
 * is no TLS to use, since TPIDR_EL0/FS belong to the guest.
 *   [struct shim_thread page][guard page][SHIM_ALTSTACK_SIZE altstack]
 * Fields are written only by the owning thread, inside a handler. */
struct shim_thread {
    int state;                        /* 1 owned, 0 free; exit clears it last */
    int vfork_child;                  /* block belongs to the suspended parent */
    struct shim_thread *next;
    struct shim_sigtable *table;
    stack_t guest_stack;              /* guest view; the real altstack is the block's */
    unsigned long guest_sigsys;       /* guest mask bit for SIGSYS, never real */
    unsigned long guest_seccomp;      /* what PR_GET_SECCOMP shows */
    unsigned depth;                   /* trap handlers active on this thread */
    int deferred_sig;                 /* arrived during dispatch: delivered on leave */
    siginfo_t deferred_info;
    int pending_sigsys;               /* guest-blocked kill(SIGSYS) */
    unsigned long resume_sp;          /* clone child: frame to rt_sigreturn into */
    int chan;                         /* service channel, -1 until the first forward */
    uint32_t chan_gen;                /* proc_gen and guest tid the channel is bound to */
    uint32_t tid;
    uint64_t seq;                     /* last SYSCALL sent on chan */
    long stat_nr;                     /* M4-03: the trapped call service requests count under */
    struct shim_proc *proc;           /* &shim_main_proc, or &own_proc in a vfork child */
    struct shim_proc own_proc;
    void *exec_table;                 /* argv of an exec in progress; a vfork parent frees it */
    size_t exec_table_size;
    struct appos_cred cred;           /* what the service last said this thread is */
    struct shim_sigtable own_table;
};
_Static_assert(sizeof(struct shim_thread)<=PAGE, "shim block layout");
#define SHIM_BLOCK_ALIGN (128*1024UL)
#define SHIM_BLOCK_SIZE (2*PAGE+SHIM_ALTSTACK_SIZE)
_Static_assert(SHIM_BLOCK_SIZE<=SHIM_BLOCK_ALIGN, "shim block fits its alignment");

/* Valid only on a thread's altstack, which every shim handler runs on. */
static inline struct shim_thread *shim_current(void) {
    volatile char marker;
    return (struct shim_thread *)((unsigned long)&marker&~(SHIM_BLOCK_ALIGN-1));
}
static inline char *shim_stack_base(struct shim_thread *t) { return (char *)t+2*PAGE; }
static inline stack_t shim_real_stack(struct shim_thread *t) {
    return (stack_t){.ss_sp=shim_stack_base(t),.ss_flags=0,.ss_size=SHIM_ALTSTACK_SIZE};
}

long shim_thread_arm(void);           /* give the calling thread a block and altstack */
struct shim_thread *shim_thread_self(void);   /* from any stack, once armed */
long shim_signal_arm(void);
void shim_signal_spurious(struct shim_thread *self, struct ucontext *uc, const siginfo_t *si);
void shim_signal_leave(struct shim_thread *self, struct ucontext *uc);
void shim_table_lock(struct shim_sigtable *t);
void shim_table_unlock(struct shim_sigtable *t);
long shim_sys_execve(struct shim_call *call);
long shim_sys_clone(struct shim_call *call);
long shim_sys_clone3(struct shim_call *call);
long shim_sys_exit(struct shim_call *call);
long shim_sys_fd_guard(struct shim_call *call);
long shim_sys_prctl(struct shim_call *call);
long shim_sys_pid_args(struct shim_call *call);
/* Wait for fd readable with mask open. -EINTR with deferred_sig set if a signal came. */
long shim_poll_masked(int fd, unsigned long mask);
/* After -EINTR from a wait: must a guest handler run? Settles a SIGSYS nobody takes. */
int shim_signal_interrupts(struct shim_thread *self);
/* A kernel restart code from the service: SHIM_RESTART or -EINTR, by the deferred signal. */
long shim_signal_restart(struct shim_thread *self, long code);
void shim_fd_lock(void);              /* keeps a fork from copying half-made socket pairs */
void shim_fd_unlock(void);
long shim_fd_park(long fd);           /* move into the dynamic band, CLOEXEC; closes fd */
long shim_nofile_ensure(void);        /* the real limit reaches past the reserved range */
static inline int shim_fd_reserved(long fd) {
    return (unsigned)fd>=SHIM_FD_BASE && (unsigned)fd<=SHIM_FD_TOP;
}
long shim_guest_read(void *local, long guest, size_t n);    /* 0 or -EFAULT */
long shim_guest_write(long guest, const void *local, size_t n);
long shim_vfd_map(long fd);           /* map the shared region; fd stays open */
long shim_vfd_install(long parked);   /* a parked fd, as the guest's next fd; closes it */
void shim_vfd_arm(void);
void shim_vfd_nofile(unsigned long cur, unsigned long max);
void shim_service_forked(struct shim_thread *self, unsigned long clone_flags);
void shim_service_thread_init(struct shim_thread *t, struct shim_thread *parent, unsigned long flags);
void shim_service_thread_exit(struct shim_thread *self);
int shim_service_sigio(const siginfo_t *si);   /* 1 if this SIGSYS was the control fd's */
/* shim_service_request with every signal closed but SIGSYS, for when no guest call is
 * in progress on this thread. Needs depth raised. */
long shim_service_closed(long nr, const long args[6], struct shim_reply *reply);
long shim_service_closed_any(long nr, const long args[6], struct shim_reply *reply); /* off the altstack */
long shim_id_attach(const struct appos_msg *ack);   /* attach continues here */
extern const struct appos_shm_header *shim_shm;
/* The writer never sleeps inside, but it can be descheduled. */
static inline uint64_t shim_seq_begin(const uint64_t *seq) {
    for(;;) {
        uint64_t s=__atomic_load_n(seq,__ATOMIC_ACQUIRE);
        if(!(s&1)) return s;
        s0(sched_yield);
    }
}
static inline int shim_seq_changed(const uint64_t *seq, uint64_t s) {
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return __atomic_load_n(seq,__ATOMIC_RELAXED)!=s;
}

/* What a walk needs of its caller. me 0: nothing is checked, nobody to check. */
struct view_ctx {
    const struct appos_cred *me;
    struct shim_proc *proc;
};
#define VIEW_BACK 512U
#define VIEW_TEXT (SHIM_EXEC_PATH+VIEW_BACK)
#define VIEW_FOLLOW 1U                /* follow a link at the end */
#define VIEW_PARENT 2U                /* stop at the directory holding the last name */
#define VIEW_SKIP 1L                  /* the host's business, as the guest wrote it */
struct view_row {
    uint32_t id, kind, flags, dev, target_len, back_len;
    char back[VIEW_BACK];
};
enum { VP_PASS, VP_HOST, VP_TREE, VP_NODE, VP_NODES };
struct view_path {
    long node;                        /* a node, -1 if none */
    const struct appos_ientry *entry; /* in a tree */
    const char *name;                 /* VIEW_PARENT: the last name, in rest */
    size_t name_len, guest_len, text_len;
    int exists, dir, must_dir;
    int is_link;                      /* ends on a link not followed, text in link */
    int followed;                     /* some link took it elsewhere than the guest wrote */
    int node_link;                    /* that link is a node, in vn */
    struct view_row row;
    struct appos_vnode vn;
    char guest[SHIM_EXEC_PATH];       /* canonical */
    char text[VIEW_TEXT];             /* tree key, or host path */
    char rest[SHIM_EXEC_PATH];
    char link[SHIM_EXEC_PATH];
};
int shim_view_on(void);               /* the root is the image */
long shim_view_walk(const struct view_ctx *x, long dirfd, unsigned how, struct view_path *v);
long shim_view_begin(struct shim_call *c, long dirfd, long addr, unsigned how, struct view_path *v);
int shim_view_kind(const struct view_path *v);
/* What the host should be asked for a walk that ended on ROW_PASS. 0: what the guest
 * wrote, which with no image is the host's own, down to a trailing slash or "..". */
const char *shim_view_host_text(const struct view_path *v);
long shim_view_child(struct view_path *v);
int shim_view_is_mountpoint(const struct view_ctx *x, const struct view_path *v);
long shim_view_guest_of(struct shim_proc *p, long fd, uint64_t ino, const char *host, char *out);
long shim_view_reverse(struct shim_proc *p, const char *host, char *out);
long shim_view_reverse_rel(struct shim_proc *p, const char *rel, char *out);
int shim_view_allows(const struct appos_cred *me, uint32_t uid, uint32_t gid, uint32_t mode, unsigned want);
int shim_view_allows_real(const struct appos_cred *me, uint32_t uid, uint32_t gid, uint32_t mode, unsigned want);
/* M7-07 (proto.h, Shared storage): a walk that ended on a FUSE row; its owner view over a
 * lower file's meta (by path, by a host fd opened through such a row); a change to tell. */
int shim_view_fuse(const struct view_path *v);
void shim_view_fuse_meta(const struct view_path *v, struct appos_meta *m);
void shim_view_fuse_new(const struct view_path *v, struct appos_meta *m);
void shim_view_fd_fuse_meta(struct shim_proc *p, long fd, uint64_t ino, struct appos_meta *m);
void shim_view_media_note(struct shim_call *c, const struct view_path *v);
int shim_cred_in_group(const struct appos_cred *me, uint32_t gid);
const struct appos_ientry *shim_index_find(const char *key, size_t len);
const char *shim_ientry_key(const struct appos_ientry *e);
const char *shim_ientry_target(const struct appos_ientry *e);
long shim_ientry_xattr(const struct appos_ientry *e, const char *name, const char **value);
long shim_ientry_xattrs(const struct appos_ientry *e, char *out, size_t cap);
long shim_blob_path(const struct appos_ientry *e, char *out);
long shim_meta_path(const char *host, struct appos_meta *m);
long shim_meta_fd(long fd, struct appos_meta *m);
void shim_fd_note(long fd, const struct appos_ientry *e, uint32_t row, uint64_t ino);
const struct appos_ientry *shim_fd_entry(long fd, uint64_t ino, const char *link, uint32_t *row);
uint32_t shim_view_row_dev(struct shim_proc *p, uint32_t row);
uint64_t shim_ns_inode(unsigned slot);
struct shim_fs *shim_fs_of(struct shim_proc *p);
size_t shim_cwd_get(struct shim_proc *p, char *out);
long shim_cwd_set(struct shim_proc *p, const char *path);
long shim_umask_swap(struct shim_proc *p, unsigned mask);
unsigned shim_umask_get(struct shim_proc *p);
void shim_fs_seed(const char *cwd, unsigned mask);
void shim_fs_fork_lock(void);
void shim_fs_fork_unlock(void);
long shim_path_copy(char *out, long addr);
void shim_fsops_arm(void);
/* bpf (M3-01): bpf.c traps the call, fsops.c walks OBJ_PIN's and OBJ_GET's paths. */
void shim_bpf_arm(void);
long shim_fs_bpf_pin(struct shim_call *c, long addr, struct view_path *v, struct appos_meta *m);
long shim_fs_bpf_get(struct shim_call *c, long addr, unsigned want, struct view_path *v);
long shim_sys_rcvbufforce(struct shim_call *c);   /* fsops.c: SO_RCVBUFFORCE, for identity.c's setsockopt */
int shim_uevent_fd(long fd);                       /* fsops.c: a uevent socket of this process */
/* net.c (M3-02): the instance's netlink sockets and iptables tables. */
/* M6-06: sockaddr buffers here hold a full kernel address (128 bytes). */
struct sun_;
const char *abstract_id(void);                 /* cached appos.<id>. prefix, NULL if inactive */
long abstract_in(const struct sun_ *in, long len, struct sun_ *out, long *out_len);
void abstract_out(void *address, uint32_t *len);
long shim_abstract_copy(long addr, long lenp, uint32_t have, void *address, uint32_t len);
void shim_net_arm(void);
int shim_net_socket(struct shim_call *c, long *out);
int shim_vsock_connect(struct shim_call *c, long *out); /* connect(2) to an AF_VSOCK address */
int shim_net_inet_addr(struct shim_call *c, int connect, long *out); /* an inet stand-in's bind, connect */
long shim_net_query(long fd, long out[3]);         /* tests: family, type, protocol of a stand-in's record */
long shim_net_addr(long fd, int peer, void *buf, unsigned size); /* tests: a record's address (M6-03) */
long shim_net_dir(char *out, unsigned size);       /* tests: the port directory (M6-03) */
int shim_net_recvmsg(struct shim_call *c, long *out); /* dispatch.c: a UDP stand-in's recvmsg */
int shim_net_sockopt(struct shim_call *c, int set, long *out);
int shim_net_ioctl(struct shim_call *c, long *out);  /* M7-03: SIOCGIF* and the rest, the instance's links */
/* M6-05 (docs/12 §4.6): what a fd is in the guest's eyes. 1 when it is an inet stand-in,
 * with its record's family, type and resolved protocol (net.c: a table by fd number while
 * the inode is the one seen, else the service's record, which a socket accept(2) gave a
 * listening stand-in gets on the way). */
struct shim_standin { int family, type, proto; uint64_t dev, ino; };
int shim_standin(struct shim_call *c, long fd, struct shim_standin *out);
/* A SOCK request about a stand-in (proto.h); send_fd -1 sends none. */
long shim_standin_call(struct shim_call *c, long op, long send_fd, const struct shim_standin *s,
                       long a3, long a4, long a5, long out[3]);
int shim_net_sockname(struct shim_call *c, long *out);   /* dispatch.c: getsockname, getpeername */
int shim_sockopt(struct shim_call *c, int set, long *out); /* sockopt.c: a stand-in's options */
int shim_nf_sockopt(int level, int optname, int set);       /* sockopt.c: the tables' optnames */
int shim_nl_fd(long fd);                           /* a netlink stand-in */
int shim_net_standin(long fd);                     /* netlink or raw IP: stays in the band */
/* M6-03 (netaddr.c, docs/12 §4.3): an inet address as a stand-in's calls name it. */
struct shim_inet {
    uint16_t family;            /* AF_INET or AF_INET6, after normalization */
    uint16_t port;              /* host order */
    uint32_t flowinfo, scope_id;/* AF_INET6 only, as given (raw bytes, native order) */
    uint8_t ip[16];             /* AF_INET: ip[0..3] */
};
enum { SHIM_INET_UNSPEC, SHIM_INET_LOCAL, SHIM_INET_GATEWAY, SHIM_INET_DNS, SHIM_INET_MULTICAST, SHIM_INET_EXTERNAL };
#define SHIM_INET_V4_ON_V6 1U      /* an AF_INET6 socket takes an AF_INET address (datagram connect, sendto) */
#define SHIM_INET_UNSPEC_AS_V4 2U  /* an AF_INET socket reads AF_UNSPEC as AF_INET (udp_sendmsg, inet_bind with INADDR_ANY) */
long shim_inet_parse(const void *raw, unsigned long len, long sock_family, unsigned flags, struct shim_inet *out);
int shim_inet_class(const struct shim_inet *a);
long shim_inet_encode(const struct shim_inet *a, long sock_family, void *out);
int shim_inet_port_name(const char *name, unsigned long len, char *proto, uint16_t *port);
long shim_nl_bind(struct shim_call *c, int connect);
long shim_nl_name(struct shim_call *c, int peer);
long shim_nl_write(struct shim_call *c);           /* write, writev */
long shim_recv_wait(struct shim_call *c, long fd); /* identity.c: a receive's wait */
long shim_ns_child(void);             /* clone(CLONE_NEWNS), in the child */

/* What vfd.c knows and the walk asks. */
long shim_vfd_node_find(const char *path, size_t len);
int shim_vfd_node_copy(unsigned id, struct appos_vnode *out);
long shim_vfd_dir_text(long fd, struct shim_proc *p, char *out);
long shim_vfd_node_of(long fd);       /* the node behind a virtual fd, -1 for any other */
int shim_vfd_pri(long fd, uint64_t *dev, uint64_t *ino);   /* M3-15: a node with APPOS_NODE_F_POLL_PRI */
/* pollpri.c: the waits, through the guest's mask (signal.c computed it). */
long shim_pri_ppoll(struct shim_call *c, unsigned long *mask);
long shim_pri_epoll_wait(struct shim_call *c, unsigned long *mask);
long shim_pri_epoll_ctl(struct shim_call *c);
long shim_vfd_guest_text(long fd, struct shim_proc *p, char *out, int inner);
int shim_vfd_proc_fd_host(const char *guest, char *out);
long shim_vfd_open(struct shim_call *c, long id, const struct appos_vnode *node, long flags);
long shim_vfd_host_call(struct shim_call *c, int path_arg, const char *path, int buf_arg, void *buf);
static inline long shim_real(struct shim_call *c) {
    return sc(c->nr,c->args[0],c->args[1],c->args[2],c->args[3],c->args[4],c->args[5]);
}
int shim_id_on(void);
long shim_id_h2g(long host);          /* what the guest calls a host pid or tid */
long shim_id_g2h(long guest);         /* and back */
long shim_id_init_host(void);
void shim_id_siginfo(struct shim_thread *self, siginfo_t *si);
void shim_id_seccomp(struct shim_call *c, long mode);
void shim_id_owner(struct shim_call *c, uint32_t *uid, uint32_t *gid, long target);
/* Credentials an exec is about to run under, and the file as the guest sees it. */
#define SHIM_LABEL 256
struct shim_exec_file {
    uint32_t mode, uid, gid;
    int viewed;                       /* the above came from the view, not the host */
    int has_caps, caps_effective;
    uint64_t caps_prm, caps_inh;
    char label[SHIM_LABEL];           /* security.selinux as the guest sees it, or "" */
    long label_len;
};
long shim_id_exec_prepare(struct shim_call *c, const struct shim_exec_file *file);
int shim_id_is_guest(struct shim_call *c, long host);
int shim_id_passcred(void);
void shim_id_passcred_set(int on);
/* What /proc/self/exe stands for right now. 1 with host path in out, 0 not that path. */
long shim_vfd_exe_alias(const char *path, char *out);
const char *shim_exec_guest_exe(void);
const char *shim_exec_host_exe(void);
const unsigned long *shim_exec_auxv(size_t *size);
long shim_exec_auxv_open(long flags);
void shim_exec_forked(void);
/* Mutable metadata for service nodes (op 0 get, 1 chmod, 2 chown). */
long shim_vfd_meta(struct shim_call *c, long node, long op, long value, long group, struct appos_vnode *out);
/* sigsys.c: one trapped call, from the kernel's frame or direct.c's. */
void shim_sigsys_enter(siginfo_t *si, struct ucontext *uc, int direct);
/* direct.c (M4-03): rewrite the known libc's svc stubs in a mapping the guest just made. */
#define SHIM_BUILD_ID_MAX 20U
struct shim_patch_site { uint32_t off, nr; };   /* file offset of the svc (syscall on x86_64) */
struct shim_known_lib {
    const char *name;
    uint64_t size;                    /* st_size: only a file this long is read for its id */
    uint32_t id_len;
    unsigned char id[SHIM_BUILD_ID_MAX];
    const struct shim_patch_site *sites;   /* by offset */
    uint32_t n;
};
extern const struct shim_known_lib *shim_patch_extra;   /* tests: one more library */
extern unsigned shim_patch_force_nr;                     /* tests: one more number to rewrite */
struct shim_patch_report { unsigned long addr, slots; unsigned patched, skipped; };
extern struct shim_patch_report shim_patch_last;          /* the last known mapping's */
void shim_patch_mapped(long fd, unsigned long addr, unsigned long len, long prot, long off);
/* trace.c (M3-03 debugging): a failed call on the console when the service has --trace. */
#ifdef APPOS_DEBUG
void shim_trace_result(struct shim_call *c, long r);
#else
#define shim_trace_result(c,r) ((void)0)
#endif

#endif
