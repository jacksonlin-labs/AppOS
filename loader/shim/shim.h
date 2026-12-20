/* Shim public interface: interception inside every guest process.
 *
 * Setup order is fixed by docs/01 §4.3 and must not be reordered:
 *   PR_SET_NO_NEW_PRIVS -> seccomp filter -> sigaltstack -> SIGSYS handler.
 * shim_install() does all four. A process that inherited the filter (exec,
 * M1-03) needs only shim_arm(): the filter survives exec, the handler and
 * altstack do not. New threads never reach shim_arm: clone is trapped, and
 * the child owns a shim block before its first guest instruction (thread.c).
 * All code here runs from the fixed image's text, so its own syscalls are
 * IP-exempt from our filter; host filters can still trap them, which the
 * dispatcher rejects as SELF.
 *
 * Signals (M1-05): the real signal state belongs to the shim. Guest actions,
 * the guest altstack and the guest's SIGSYS mask bit are virtual, and every
 * guest handler is entered through shim_guest_signal (signal.c). Handlers run
 * with every other signal blocked, so a guest signal never lands inside
 * dispatch: fast paths and forward callbacks that block must wait through a
 * mask-carrying call the way signal.c does, or they delay guest signals.
 *
 * Service (M2-16): appos-kernel is a separate process, spawned before the filter
 * exists so that it never inherits it. Every thread reaches it over its own
 * channel; proto.h has the wire protocol and the socket hierarchy. Order for a
 * first process: shim_service_spawn -> shim_install -> shim_service_attach. A
 * fork child re-registers by itself with a new proc_gen before it returns to the
 * guest; threads and vfork children register on their first forward.
 *
 * Internal fds live in [SHIM_FD_BASE,SHIM_FD_TOP]. The filter traps fd-destroying
 * calls only when they name that range, so ordinary close/dup3 stay out of the
 * signal path, and the guest sees -EBADF as if the range were past RLIMIT_NOFILE.
 * vfd.c keeps the range out of everything else the guest can look at.
 *
 * Virtual fds (M2-15): the guest holds a socket per open file, the service the
 * object. proto.h has the model, vfd.c what is trapped and why.
 *
 * Identity (M2-14): identity.c. exec.c calls shim_id_exec_prepare first; the new
 * image's attach finds the process again, keeps its identity and RLIMIT_NOFILE view,
 * and applies exec's credential rules.
 *
 * Views (M2-05): view.c walks every guest path against the shared region, fsops.c answers
 * the path calls that change something. proto.h has the model.
 *
 * Exec (M2-13): exec.c. Every guest image starts the same way, the first one too: a
 * checked target, a real exec of the loader, shim_exec_take and shim_exec_resume at the
 * top of the new image, then the target mapped from the fds the check left open.
 */
#ifndef APPOS_SHIM_H
#define APPOS_SHIM_H
#include "sys.h"
#include "shim/proto.h"
#include <asm/errno.h>
struct stat;

#define SHIM_TRAP_DATA TAG            /* si_errno of our TRAPs; host TRAPs carry 0 */
#define SHIM_MAX_TRAP_NRS 1024U       /* shim_install_filter also enforces BPF_MAXINSNS */
#define SHIM_NR_LIMIT 512U            /* fast-path table size, above both ABIs' numbers */
#define SHIM_ALTSTACK_SIZE (96*1024UL)
#define SHIM_ARMED_ENV "APPOS_SHIM_ARMED=1"
/* M3-06: the shell App's graphics backend socket; the service gets it as --gfx-host=. */
#define SHIM_GFX_HOST_ENV "APPOS_GFX_HOST="
/* M3-07 debugging: the service gets --host-root (the App's side reads as root). */
#ifdef APPOS_DEBUG
#define SHIM_HOST_ROOT_ENV "APPOS_HOST_ROOT="
/* M3-03 debugging: the service gets --trace (failed calls on the console, trace.c). */
#define SHIM_TRACE_ENV "APPOS_TRACE="
#endif

/* trap_nrs entries: a plain syscall number traps always. These forms trap only
 * when the argument demands it, which keeps hot calls such as a mask-less
 * pselect6, a ppoll of no fds, or prctl(PR_SET_VMA) out of the signal path (ppoll
 * with fds and the epoll waits trap always since M3-15: pollpri.c). */
#define SHIM_TRAP_IF_ARG(nr,arg) ((unsigned)(nr)|(((arg)+1U)<<16))   /* arg != 0 */
#define SHIM_TRAP_PRCTL_SECCOMP ((unsigned)__NR_prctl|(15U<<16))     /* PR_{GET,SET}_SECCOMP */
#define SHIM_TRAP_IF_FD(nr,arg) ((unsigned)(nr)|(((arg)+0x10U)<<16))   /* arg in the reserved range */
#define SHIM_TRAP_IF_FD_BAND(nr,arg) ((unsigned)(nr)|(((arg)+0x20U)<<16)) /* arg in the band or that range */
#define SHIM_TRAP_IF_FD_SET(nr,arg) ((unsigned)(nr)|(((arg)+0x30U)<<16))  /* arg is not -1 */
#define SHIM_TRAP_IF_EQ(nr,arg,val) ((unsigned)(nr)|0x80000000U|((unsigned)(arg)<<28)|((unsigned)(val)<<16))

/* Reserved fds. Pixel 5 apps run with a hard RLIMIT_NOFILE of 32768, so the top of
 * the range is the last fd every target can hold. The fixed slots keep their
 * numbers across fork and exec; the dynamic band is per process and a fork child
 * sweeps it. The exec slots live only from a commit to the new image's first steps. */
#define SHIM_VFD_BAND 0x6000U                /* placeholders whose reads and writes trap, guest-visible */
#define SHIM_FD_BASE 0x7000U
#define SHIM_FD_TOP 0x7fffU
#define SHIM_FD_INSTANCE SHIM_FD_BASE        /* client end of the instance socket, not CLOEXEC */
#define SHIM_FD_EXEC_STATE (SHIM_FD_BASE+1)  /* struct shim_exec_state, across a real exec */
#define SHIM_FD_WATCH (SHIM_FD_BASE+2)       /* this process's end of the watch socket, CLOEXEC */
#define SHIM_FD_EXEC_FILE (SHIM_FD_BASE+3)   /* the checked target */
#define SHIM_FD_EXEC_INTERP (SHIM_FD_BASE+4) /* and its interpreter */
#define SHIM_FD_DYNAMIC (SHIM_FD_BASE+0x10)  /* control and channel fds, always CLOEXEC */

#define SHIM_FD_STATS (SHIM_FD_BASE+5)       /* M4-03 debugging: the counters below, never CLOEXEC */

#define SHIM_EXIT_SERVICE_LOST 126           /* exit_group code when the service is gone */
#define SHIM_RESTART (-APPOS_ERESTARTNOINTR) /* dispatch result: rewind and rerun the svc */

struct shim_config {
    const unsigned *trap_nrs;         /* entries that TRAP outside shim text */
    unsigned trap_count;
};

/* One trapped call, snapshotted from siginfo/ucontext before any rewrite. */
struct shim_call {
    long nr;                          /* si_syscall: authoritative */
    long reg_nr;                      /* UC_NR, read first: x86_64 shares it with UC_RET */
    long args[6];
    unsigned data;                    /* si_errno: SHIM_TRAP_DATA (ours), 0 (host) */
    unsigned arch;                    /* si_arch */
    unsigned long call_addr;          /* si_call_addr: PC after the svc, not the svc */
    struct ucontext *uc;
};

enum shim_source { SHIM_SRC_OURS, SHIM_SRC_HOST, SHIM_SRC_UNKNOWN, SHIM_SRC_SELF };

/* In-process fast path: answer without leaving the guest process (M0-05). */
typedef long (*shim_fast_fn)(struct shim_call *);
typedef long (*shim_forward_fn)(struct shim_call *);

struct shim_stats {
    unsigned long traps;              /* seccomp TRAPs dispatched */
    unsigned long spurious;           /* SIGSYS not from seccomp; registers untouched */
    unsigned long ours;
    unsigned long host;
    unsigned long unknown;
    unsigned long self;
    unsigned long forwarded;          /* calls delivered to a forward callback */
    unsigned long guest_signals;      /* frames built for guest handlers */
    unsigned long guest_sigreturns;   /* guest rt_sigreturn calls completed */
    unsigned long blocks;             /* shim blocks mapped, never unmapped */
    unsigned long service_stale;      /* replies refused for generation, tid or seq */
    unsigned long service_cancels;    /* CANCELs sent */
    unsigned long service_restarts;   /* calls rewound for a signal */
    unsigned long service_mem;        /* MEM_READ/MEM_WRITE served */
    unsigned long service_vfd;        /* virtual-fd calls sent to the service */
    unsigned long service_fd;         /* FD_GET/FD_PUT/FD_CLOSE served */
    unsigned long service_calls;      /* every request sent to the service */
    unsigned long direct;             /* M4-03: calls from rewritten libc stubs, not traps */
};
extern struct shim_stats shim_stats;

/* M4-03 debugging: what every process of an instance spends where, by syscall number.
 * Off unless whoever started the loader left a memfd of SHIM_STATS_SIZE at SHIM_FD_STATS,
 * header filled in (only test cases do; an App's boot never has the fd, and a guest cannot
 * put one in the reserved range). Each image maps it in shim_exec_resume and takes the
 * row of its execfn's basename; fork children keep both. Counts are relaxed atomic adds.
 *   traps/ticks      seccomp TRAPs of nr and the time in the handler, nested ones included
 *   svc/svc_ticks    requests to the service made while handling nr, and their round trips;
 *                    SHIM_STATS_OUTSIDE holds those made outside any trapped call
 *   direct/...       calls that arrived through a rewritten libc stub instead of a trap
 * Ticks are shim_ticks(): the counter register, freq per second in the header, which the
 * creator writes. APPOS_SYSCALL_STATS=0 compiles all of it out. */
#ifndef APPOS_SYSCALL_STATS
#define APPOS_SYSCALL_STATS 1
#endif
#define SHIM_STATS_MAGIC 0x54534f41U
#define SHIM_STATS_VERSION 2U
#define SHIM_STATS_REQS 768U            /* request numbers: a guest nr, or 512+private-APPOS_NR_PRIVATE */
#define SHIM_STATS_PROCS 128U
#define SHIM_STATS_OUTSIDE (SHIM_NR_LIMIT-1)
#define SHIM_STATS_F_NO_REWRITE 1U     /* measure without direct.c's rewriting: the "before" */
struct shim_stat_cell {
    uint64_t traps, ticks, svc, svc_ticks, direct, direct_ticks, pad[2];
};
struct shim_stat_proc {
    uint32_t state, pad;              /* 0 free, 1 being named, 2 named */
    uint64_t images;                  /* execs that took this row */
    char name[48];
};
struct shim_stats_map {
    uint32_t magic, version;
    uint64_t freq;                    /* shim_ticks per second */
    uint64_t overflow;                /* images that found no free row: they use the last */
    uint64_t flags;                   /* SHIM_STATS_F_*, the creator's */
    uint64_t prop_opens;              /* opens under /dev/__properties__: bionic's lazy maps */
    uint64_t pad[3];
    struct shim_stat_proc proc[SHIM_STATS_PROCS];
    struct shim_stat_cell cell[SHIM_STATS_PROCS][SHIM_NR_LIMIT];
    struct { uint64_t count, ticks; } req[SHIM_STATS_REQS];   /* every request, by what it asked */
};
#define SHIM_STATS_SIZE ((sizeof(struct shim_stats_map)+4095UL)&~4095UL)
extern struct shim_stats_map *shim_syscall_stats;
static inline uint64_t shim_ticks(void) {
#if defined(__aarch64__)
    uint64_t v; __asm__ volatile("mrs %0, cntvct_el0":"=r"(v)); return v;
#else
    uint32_t lo,hi; __asm__ volatile("rdtsc":"=a"(lo),"=d"(hi)); return (uint64_t)hi<<32|lo;
#endif
}
/* Map fd's counters for this process: 0, or -errno and stats stay off. */
long shim_stats_attach(long fd);
/* The row this process counts in from now on. */
void shim_stats_image(const char *name);
void shim_stats_add(unsigned nr, unsigned what, uint64_t ticks);   /* what: 0 trap, 1 svc, 2 direct */
void shim_stats_req(long req, uint64_t ticks);

extern const struct shim_config shim_default_config;

/* Each returns 0 or -errno. shim_install is once per process tree; shim_arm
 * keeps the calling thread's shim block when it already has one. */
long shim_install(const struct shim_config *cfg);
long shim_install_filter(const struct shim_config *cfg);
long shim_arm(void);
#ifdef APPOS_TEST
/* M6-16 (filter.c): 0 closes inet socket(2) from the loader's text in filters installed
 * from then on, as a release or debug loader always has it. */
extern int shim_test_text_inet;
#endif

/* Remove all private exec markers from envp; rearm if found, otherwise install.
 * Returns 0 or -errno, before the guest receives envp. */
long shim_boot(const struct shim_config *cfg, char **envp);
/* Copy envp and append the private marker once; cap includes the final NULL.
 * Returns the entry count or -E2BIG. */
long shim_build_exec_env(char **out, unsigned cap, char *const *envp);

long shim_set_fast(unsigned nr, shim_fast_fn fn);
void shim_set_forward(shim_forward_fn fn);
enum shim_source shim_classify(const struct shim_call *call);
/* Reject SELF/UNKNOWN first; OURS/HOST try fast paths, then forward (OURS)
 * or host fallback (HOST). Callbacks must be signal-safe, without locks/allocation. */
long shim_dispatch(struct shim_call *call);   /* return value becomes the syscall's */

/* Start appos-kernel from the file beside this executable and leave the instance
 * socket at SHIM_FD_INSTANCE. arg is one optional flag for the service. Must run
 * before the filter exists: the service would inherit it and die on its first
 * trap. Returns 0 or -errno. */
long shim_service_spawn(const char *arg);
/* 1 if this process inherited or spawned an instance socket. */
int shim_service_present(void);
/* Register this process and route forwards to the service. Needs the handler
 * installed. Returns 0 or -errno. M2-13's exec path calls this for the new image. */
long shim_service_attach(void);
/* The same for an image that replaces proc_gen, which finds its record exactly. */
long shim_service_attach_exec(uint32_t proc_gen);
/* The first guest of an instance whose root is the image, not the host's. */
long shim_service_attach_image(void);
long shim_service_attach_boot(void);   /* image plus first_stage's work: M2-09 */
/* Guest memory to send ahead with a request (proto.h, Preload). local, when set, is the
 * shim's own copy of the range, which must live until the request is sent; otherwise
 * the kernel reads the guest's, and a range it cannot read is dropped. */
struct shim_preload {
    long addr;
    unsigned long len;
    const void *local;
};
/* Service reply beyond the return value. Set send_fd to pass an fd with the request,
 * and recv_fd to -2 to take one with the reply, which lands there parked in the
 * reserved range; -1 refuses both. args are RESULT args[1..3]. npre ranges of pre go
 * with the request when it carries no fd. */
struct shim_reply {
    int send_fd;
    int recv_fd;
    unsigned flags;
    long args[3];
    unsigned npre;
    struct shim_preload pre[APPOS_PRELOAD_SEGS];
};
long shim_service_request(struct shim_call *c, long nr, const long args[6], struct shim_reply *reply);
/* Forward callback: trapped call -> service -> result. */
long shim_service_forward(struct shim_call *call);
/* The same trip for a fast path that needs the service, with its own nr (a guest
 * number, or >= APPOS_NR_PRIVATE for a shim-originated request) and arguments.
 * Runs in the trap handler, with c->uc valid. A signal during the wait cancels
 * the request. Signal-safe; ends the process if the service is gone. */
long shim_service_call(struct shim_call *c, long nr, const long args[6]);
/* The object behind fd as id<<32|gen, 0 if it is an ordinary fd. */
long shim_vfd_ref(long fd);
/* What a guest exec hands to the image it starts: the kernel carries the rest. */
#define SHIM_EXEC_MAGIC 0x41505845U
#define SHIM_EXEC_PATH 4096U
#define SHIM_EXEC_F_INTERP 1U         /* SHIM_FD_EXEC_INTERP is open */
#define SHIM_EXEC_F_SIGSYS_IGN 2U     /* the guest ignores SIGSYS; the kernel sees our handler */
#define SHIM_EXEC_F_PENDING_SIGSYS 4U /* a kill(SIGSYS) the guest had blocked */
#define SHIM_EXEC_F_PASSCRED 8U       /* the recvmsg filter is already on */
#define SHIM_EXEC_F_SELF 16U          /* tests: the target is this binary */
struct shim_exec_state {
    uint32_t magic, size;
    uint32_t pid;                     /* a slot that is not ours must not look like it */
    uint32_t proc_gen;                /* the image this replaces, 0 for the first guest */
    uint64_t mask;                    /* the guest's view, with its virtual SIGSYS bit */
    uint64_t seccomp;                 /* PR_GET_SECCOMP */
    uint32_t flags, pad;
    char root[SHIM_EXEC_PATH];        /* instance root, canonical */
    char host_exe[SHIM_EXEC_PATH];    /* the file, canonical */
    char guest_exe[SHIM_EXEC_PATH];   /* /proc/self/exe */
    char execfn[SHIM_EXEC_PATH];      /* AT_EXECFN; its basename is comm */
    char cwd[SHIM_EXEC_PATH];         /* the guest's: fs_struct crosses exec */
    uint32_t umask, pad2;
};
/* Start the first guest: load nothing here, come back through a real exec. Returns only
 * on failure, with -errno. Needs the filter installed; the service attaches on arrival. */
long shim_exec_boot(const char *root, const char *path, char *const *argv, char *const *envp);
/* The state of the exec that started this image, 0 if none. Must run before anything
 * else does: nothing here is armed yet. */
const struct shim_exec_state *shim_exec_take(void);
/* Handler, altstack, service, guest signal state, comm, and last the real mask. */
long shim_exec_resume(const struct shim_exec_state *st);
/* After the guest's stack is built, before its first instruction. */
void shim_exec_ready(unsigned long sp);
__attribute__((noreturn)) void shim_exec_abort(void);
/* A guest path with no image and no mount in the way. 0 or -errno; out holds SHIM_EXEC_PATH. */
long shim_resolve(const char *guest, char *out);
#endif
