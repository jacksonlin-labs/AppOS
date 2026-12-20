/* A mount table's readiness (M3-15), as fs/proc_namespace.c's mounts_poll gives it:
 * EPOLLIN|EPOLLRDNORM always, and EPOLLERR|EPOLLPRI once per change of the opener's
 * mount namespace, consumed by the poll that reports it (m->poll_event = event).
 *
 * No host fd we can make shows EPOLLPRI (4.19 AF_UNIX has no MSG_OOB), so the bits are
 * written here. A node with APPOS_NODE_F_POLL_PRI keeps its placeholder idle, nothing to
 * read and nothing shut down; the service sends one byte per change. A pending byte is
 * the event, and reporting it drains it. The kernel's always-ready EPOLLIN is the
 * socket's always-on POLLOUT.
 *
 *   ppoll, poll         when a band fd is one of these, the call runs on a copy in
 *                       which it is polled for POLLIN, and its revents are written here.
 *   epoll_ctl           (traps for a band fd) one of these goes in with EPOLLIN, EPOLLOUT
 *                       for a guest's EPOLLIN, and data pointing at an entry here that
 *                       keeps the guest's events and data.
 *   epoll_pwait family  results whose data is an entry are rewritten, or dropped when
 *                       nothing is left to report, and the wait goes on.
 *
 * The waits trap always: which epoll set or pollfd array holds such a fd is not in the
 * registers. A process with no entry and a pollfd array with no band fd costs the trap
 * and nothing else. Waits run in the handler through the guest's mask (signal.c).
 * select is left as it was: nothing selects on a mount table.
 */
#include "shim/internal.h"

#define POLLIN_ 0x001
#define POLLPRI_ 0x002
#define POLLOUT_ 0x004
#define POLLERR_ 0x008
#define POLLHUP_ 0x010
#define POLLNVAL_ 0x020
#define POLLRDNORM_ 0x040
#define EPOLL_CTL_ADD_ 1
#define EPOLL_CTL_DEL_ 2
#define EPOLL_CTL_MOD_ 3
#define EPOLLONESHOT_ (1U<<30)
#define EPOLLET_ (1U<<31)
#define EPOLLWAKEUP_ (1U<<29)
#define EPOLLEXCLUSIVE_ (1U<<28)
#define MSG_DONTWAIT_ 0x40
#define CLOCK_MONOTONIC_ 1
#define PRI_ENTRIES 64U
#define PRI_POLL_COPY 256U            /* pollfds copied; a larger array is not rewritten */
#define PRI_POLL_FDS 16U

struct pollfd_ { int fd; short events, revents; };
/* The UAPI layout: packed on x86_64 only. */
struct ev_ {
    uint32_t events;
    uint64_t data;
}
#ifdef __x86_64__
__attribute__((packed))
#endif
;

/* One registration of such a fd in an epoll set. Written under the lock, read by the
 * waits without it: `used` is set last and cleared first. */
struct pri_entry {
    int used;
    int epfd, fd;
    uint32_t events;                  /* the guest's */
    uint64_t data;                    /* the guest's */
    uint64_t dev, ino;                /* the placeholder's */
};
static struct pri_entry entries[PRI_ENTRIES];
static int entries_lock;
static int entries_live;

static void lock(void) { while(__atomic_exchange_n(&entries_lock,1,__ATOMIC_ACQUIRE)) s0(sched_yield); }
static void unlock(void) { __atomic_store_n(&entries_lock,0,__ATOMIC_RELEASE); }

static struct pri_entry *entry_of(uint64_t data) {
    uint64_t base=(uint64_t)(uintptr_t)entries;
    if(data<base || data>=base+sizeof(entries) || (data-base)%sizeof(entries[0])) return 0;
    struct pri_entry *e=&entries[(data-base)/sizeof(entries[0])];
    return __atomic_load_n(&e->used,__ATOMIC_ACQUIRE)?e:0;
}

static int same_file(long fd, uint64_t dev, uint64_t ino) {
    struct stat st;
    return !s2(fstat,fd,&st) && st.st_dev==dev && st.st_ino==ino;
}

/* The event, taken: what the kernel's poll does to m->poll_event. */
static int take(long fd) {
    char sink[64];
    int got=0;
    for(;;) {
        long r=s6(recvfrom,fd,sink,sizeof(sink),MSG_DONTWAIT_,0,0);
        if(r<=0) return got;
        got=1;
    }
}

static void entry_free(struct pri_entry *e) {
    if(__atomic_exchange_n(&e->used,0,__ATOMIC_ACQ_REL)) __atomic_sub_fetch(&entries_live,1,__ATOMIC_RELAXED);
}

/* Under the lock. The kernel drops a registration with the file's last close, which
 * nothing here sees: an entry whose fd is no longer its file is taken back. */
static struct pri_entry *entry_alloc(void) {
    for(int pass=0;pass<2;pass++) {
        for(unsigned i=0;i<PRI_ENTRIES;i++) {
            struct pri_entry *e=&entries[i];
            if(!e->used) return e;
            if(pass && !same_file(e->fd,e->dev,e->ino)) { entry_free(e); return e; }
        }
    }
    return 0;
}

static struct pri_entry *entry_find(long epfd, long fd) {
    for(unsigned i=0;i<PRI_ENTRIES;i++)
        if(entries[i].used && entries[i].epfd==(int)epfd && entries[i].fd==(int)fd) return &entries[i];
    return 0;
}

static uint32_t host_events(uint32_t guest) {
    uint32_t h=EPOLLIN|(guest&(EPOLLET_|EPOLLONESHOT_|EPOLLWAKEUP_|EPOLLEXCLUSIVE_));
    if(guest&(EPOLLIN|EPOLLRDNORM)) h|=EPOLLOUT;
    return h;
}

long shim_pri_epoll_ctl(struct shim_call *c) {
    long epfd=c->args[0], op=c->args[1], fd=c->args[2];
    uint64_t dev, ino;
    if(!shim_vfd_pri(fd,&dev,&ino)) return shim_real(c);
    if(op==EPOLL_CTL_DEL_) {
        long r=shim_real(c);
        lock();
        struct pri_entry *e=entry_find(epfd,fd);
        if(e) entry_free(e);
        unlock();
        return r;
    }
    if(op!=EPOLL_CTL_ADD_ && op!=EPOLL_CTL_MOD_) return shim_real(c);
    struct ev_ guest;
    if(shim_guest_read(&guest,c->args[3],sizeof(guest))) return -EFAULT;
    lock();
    struct pri_entry *old=entry_find(epfd,fd);
    struct pri_entry *e=old;
    /* An ADD is a new registration: the kernel's answer says whether an old entry for
     * these numbers still stood (EEXIST) or went with its file. A MOD of one this process
     * did not add (it came with the epoll fd) gets an entry too. */
    if(op==EPOLL_CTL_ADD_ || !e) {
        e=entry_alloc();
        if(!e) { unlock(); return shim_real(c); }
    }
    int fresh=e!=old;
    struct pri_entry was=*e;
    e->epfd=(int)epfd; e->fd=(int)fd;
    e->events=guest.events; e->data=guest.data;
    e->dev=dev; e->ino=ino;
    if(fresh) {
        __atomic_store_n(&e->used,1,__ATOMIC_RELEASE);
        __atomic_add_fetch(&entries_live,1,__ATOMIC_RELAXED);
    }
    struct ev_ host={host_events(guest.events),(uint64_t)(uintptr_t)e};
    long r=s4(epoll_ctl,epfd,op,fd,&host);
    if(r) {
        if(fresh) entry_free(e);
        else *e=was;
    } else if(fresh && old) {
        entry_free(old);
    }
    unlock();
    return r;
}

/* What the guest sees of one result on an entry; 0 when nothing. */
static uint32_t rewrite(struct pri_entry *e, uint32_t host) {
    uint32_t out=0;
    if((host&EPOLLIN) && same_file(e->fd,e->dev,e->ino) && take(e->fd))
        out|=EPOLLERR|(e->events&EPOLLPRI);
    if(host&EPOLLOUT) out|=e->events&(EPOLLIN|EPOLLRDNORM);
    /* The service is gone: the end of the instance, not a mount table's event. */
    out|=host&(EPOLLERR|EPOLLHUP);
    return out;
}

static uint64_t now_ns(void) {
    struct __kernel_timespec ts;
    s2(clock_gettime,CLOCK_MONOTONIC_,&ts);
    return (uint64_t)ts.tv_sec*1000000000ULL+(uint64_t)ts.tv_nsec;
}

/* epoll_pwait(epfd, events, max, timeout_ms, mask, size) and epoll_pwait2 with a
 * timespec. x86_64's epoll_wait comes here as epoll_pwait. */
long shim_pri_epoll_wait(struct shim_call *c, unsigned long *mask) {
    long a[6];
    for(unsigned i=0;i<6;i++) a[i]=c->args[i];
    long nr=c->nr;
#ifdef __NR_epoll_wait
    if(nr==__NR_epoll_wait) nr=__NR_epoll_pwait;
#endif
    /* The guest's size for the guest's mask, so a wrong one is still EINVAL. */
    a[5]=a[4]?a[5]:8;
#ifdef __NR_epoll_wait
    if(c->nr==__NR_epoll_wait) a[5]=8;
#endif
    a[4]=(long)mask;
    if(!__atomic_load_n(&entries_live,__ATOMIC_RELAXED)) return sc(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    int pwait2=nr==__NR_epoll_pwait2;
    struct __kernel_timespec limit;
    long timed=0;                     /* the wait has an end */
    uint64_t deadline=0;
    if(pwait2) {
        if(a[3]) {
            if(shim_guest_read(&limit,a[3],sizeof(limit))) return -EFAULT;
            timed=1;
            deadline=now_ns()+(uint64_t)limit.tv_sec*1000000000ULL+(uint64_t)limit.tv_nsec;
            a[3]=(long)&limit;
        }
    } else if((int)a[3]>=0) {
        timed=1;
        deadline=now_ns()+(uint64_t)(int)a[3]*1000000ULL;
    }
    for(;;) {
        long r=sc(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
        if(r<=0) return r;
        struct ev_ *ev=(struct ev_ *)a[1];
        long n=0;
        for(long i=0;i<r;i++) {
            struct ev_ one=ev[i];
            struct pri_entry *e=entry_of(one.data);
            if(e) {
                uint32_t out=rewrite(e,one.events);
                if(!out) {
                    /* A one-shot registration the host just disarmed for nothing. */
                    if(e->events&EPOLLONESHOT_) {
                        struct ev_ host={host_events(e->events),one.data};
                        s4(epoll_ctl,a[0],EPOLL_CTL_MOD_,e->fd,&host);
                    }
                    continue;
                }
                one.events=out;
                one.data=e->data;
            }
            ev[n++]=one;
        }
        if(n) return n;
        if(timed) {
            uint64_t t=now_ns();
            if(t>=deadline) return 0;
            uint64_t left=deadline-t;
            if(pwait2) {
                limit.tv_sec=(long long)(left/1000000000ULL);
                limit.tv_nsec=(long long)(left%1000000000ULL);
            } else {
                a[3]=(long)((left+999999ULL)/1000000ULL);
            }
        }
    }
}

/* ppoll(fds, nfds, timespec, mask, size); x86_64's poll(fds, nfds, ms) comes here too
 * and goes out as ppoll. */
long shim_pri_ppoll(struct shim_call *c, unsigned long *mask) {
    long fds=c->args[0];
    unsigned long nfds=(unsigned long)c->args[1];
    long guest_ts=c->args[2];         /* written back, as ppoll does */
    struct __kernel_timespec ts, zero={0,0};
    long tsp=guest_ts;
    long size=c->args[3]?c->args[4]:8;   /* the guest's, for the guest's mask */
#ifdef __NR_poll
    if(c->nr==__NR_poll) {
        int ms=(int)c->args[2];
        guest_ts=0;
        tsp=0;
        size=8;
        if(ms>=0) {
            ts.tv_sec=ms/1000; ts.tv_nsec=(long long)(ms%1000)*1000000;
            tsp=(long)&ts;
        }
    }
#endif
    struct pollfd_ local[PRI_POLL_COPY];
    unsigned idx[PRI_POLL_FDS];
    short want[PRI_POLL_FDS];
    unsigned found=0;
    if(fds && nfds && nfds<=PRI_POLL_COPY && !shim_guest_read(local,fds,nfds*sizeof(local[0]))) {
        for(unsigned i=0;i<nfds && found<PRI_POLL_FDS;i++) {
            long fd=local[i].fd;
            if(fd>=(long)SHIM_VFD_BAND && fd<(long)SHIM_FD_BASE && shim_vfd_pri(fd,0,0)) idx[found++]=i;
        }
    }
    if(!found) return sc(__NR_ppoll,fds,(long)nfds,tsp,(long)mask,size,0);
    if(guest_ts) {
        if(shim_guest_read(&ts,guest_ts,sizeof(ts))) return -EFAULT;
        tsp=(long)&ts;
    }
    int ready=0;                      /* the kernel's file is always readable */
    for(unsigned k=0;k<found;k++) {
        want[k]=local[idx[k]].events;
        local[idx[k]].events=POLLIN_;
        if(want[k]&(POLLIN_|POLLRDNORM_)) ready=1;
    }
    long count;
    for(;;) {
        long r=sc(__NR_ppoll,(long)local,(long)nfds,ready?(long)&zero:tsp,(long)mask,size,0);
        if(r<0) return r;
        count=0;
        unsigned k=0;
        for(unsigned i=0;i<nfds;i++) {
            if(k<found && idx[k]==i) {
                short h=local[i].revents, out=0;
                if((h&POLLIN_) && take(local[i].fd)) out|=POLLERR_|(want[k]&POLLPRI_);
                out|=want[k]&(POLLIN_|POLLRDNORM_);
                out|=h&(POLLERR_|POLLHUP_|POLLNVAL_);
                local[i].revents=out;
                k++;
            }
            if(local[i].revents) count++;
        }
        /* Woken only by a byte another poll took first: the kernel would sleep on. */
        if(count || !r) break;
    }
    for(unsigned k=0;k<found;k++) local[idx[k]].events=want[k];
    if(shim_guest_write(fds,local,nfds*sizeof(local[0]))) return -EFAULT;
    if(guest_ts && !ready) shim_guest_write(guest_ts,&ts,sizeof(ts));
    return count;
}
