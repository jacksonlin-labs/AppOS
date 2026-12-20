/* The guest side of appos-kernel: start it, register with it, forward to it.
 * proto.h has the protocol and the socket hierarchy; shim.h has the public order.
 *
 * Everything after spawn runs in a trap handler or before the first guest
 * instruction, so it has no allocation, no TLS and no libc. Its syscalls come
 * from exempt text. Waiting goes through shim_poll_masked: the handler's mask
 * would otherwise keep guest signals out for as long as a call blocks.
 *
 * A signal during a call does not abandon it. deferred_sig is set, CANCEL goes
 * out, and the wait goes on with every signal closed until the service answers,
 * since the handler must run with the final result in place and a second signal
 * must stay pending in the kernel. That answer is a real result or a restart code.
 *
 * The socketpair in pair_parked briefly holds two low fds. They are moved into the
 * dynamic band under shim_fd_lock, which clone_copied_vm also takes, so a fork
 * child never inherits one that its sweep cannot see.
 */
#include "shim/internal.h"

#define MSG_DONTWAIT_ 0x40
#define MSG_NOSIGNAL_ 0x4000
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define O_PATH_ 010000000
#define PATH_CAP 512U

struct shim_proc shim_main_proc={.ctl=-1,.gen=0};
static int service_on;                /* forwards go to the service */
static uint32_t instance_gen;
static int fd_lock;

void shim_fd_lock(void) { while(__atomic_exchange_n(&fd_lock,1,__ATOMIC_ACQUIRE)) s0(sched_yield); }
void shim_fd_unlock(void) { __atomic_store_n(&fd_lock,0,__ATOMIC_RELEASE); }

static __attribute__((noreturn)) void service_lost(void) { die(SHIM_EXIT_SERVICE_LOST); }

/* The lowest free number in the band, in whichever fd table this process has. */
long shim_fd_park(long fd) {
    long high=s3(fcntl,fd,F_DUPFD_CLOEXEC,SHIM_FD_DYNAMIC);
    s1(close,fd);
    if(high<0) return high;
    if((unsigned long)high>SHIM_FD_TOP) { s1(close,high); return -EMFILE; }
    return high;
}

static long pair_parked(int out[2]) {
    int p[2];
    shim_fd_lock();
    long r=pair(p,SEQPACKET_);
    if(r) { shim_fd_unlock(); return r; }
    long a=shim_fd_park(p[0]);
    long b=shim_fd_park(p[1]);
    shim_fd_unlock();
    if(a<0 || b<0) {
        if(a>=0) s1(close,a);
        if(b>=0) s1(close,b);
        return a<0?a:b;
    }
    out[0]=(int)a; out[1]=(int)b;
    return 0;
}

static struct appos_msg msg_new(unsigned kind, uint32_t proc_gen, uint32_t tid, uint64_t seq) {
    struct appos_msg m={0};
    m.magic=APPOS_PROTO_MAGIC;
    m.version=APPOS_PROTO_VERSION;
    m.kind=(uint16_t)kind;
    m.instance_gen=instance_gen;
    m.proc_gen=proc_gen;
    m.guest_tid=tid;
    m.seq=seq;
    return m;
}

static long send_fd(int sock, const struct appos_msg *m, int fd) {
    union { unsigned long align; char bytes[24]; } c={0};
    struct cmsg *h=(struct cmsg *)c.bytes;
    h->len=20; h->level=1; h->type=1;          /* SOL_SOCKET, SCM_RIGHTS */
    memcpy(c.bytes+16,&fd,4);
    struct iov io={(void *)m,sizeof(*m)};
    struct msg mh={0};
    mh.iov=&io; mh.iovlen=1; mh.control=&c; mh.controllen=24;
    long r=s3(sendmsg,sock,&mh,MSG_NOSIGNAL_);
    return r<0?r:0;
}
/* The one fd of a datagram, -1 if it has none. */
static long recv_with_fd(int sock, struct appos_msg *m, long *fd) {
    union { unsigned long align; char bytes[24]; } c={0};
    struct iov io={m,sizeof(*m)};
    struct msg mh={0};
    mh.iov=&io; mh.iovlen=1; mh.control=&c; mh.controllen=24;
    *fd=-1;
    long r=s3(recvmsg,sock,&mh,MSG_CMSG_CLOEXEC_);
    if(r>0 && mh.controllen>=20) {
        const struct cmsg *h=(const struct cmsg *)c.bytes;
        int value;
        memcpy(&value,c.bytes+16,4);
        if(h->level==1 && h->type==1) *fd=value;
    }
    return r;
}

static void chan_send(struct shim_thread *self, const struct appos_msg *m) {
    long r=s6(sendto,self->chan,m,sizeof(*m),MSG_NOSIGNAL_,0,0);
    if(r!=(long)sizeof(*m)) service_lost();
}

static int control_hung(long fd) {
    struct { int fd; short events, revents; } p={(int)fd,0,0};
    struct timespec zero={0,0};
    s5(ppoll,&p,1,&zero,0,8);
    return p.revents&(0x8|0x10)?1:0;           /* POLLERR, POLLHUP */
}

/* The service's death must reach a process that never talks to it: a guest asleep
 * in a host call. SIGSYS is the one signal already ours and never really blocked.
 * That signal stops any guest call it lands on, so the socket it comes from must
 * never carry a byte: proto.h, watch.
 *
 * A fork with CLONE_FILES shares this table with its parent, and the fixed slot is
 * the parent's, so its watch stays in the dynamic band. */
static long process_watch(struct shim_proc *p, unsigned long clone_flags) {
    int fds[2];
    long r=pair_parked(fds);
    if(r) return r;
    struct appos_msg m=msg_new(APPOS_KIND_REG_WATCH,p->gen,0,0);
    r=send_fd(p->ctl,&m,fds[1]);
    s1(close,fds[1]);
    if(r) service_lost();
    long fd=fds[0];
    if(!(clone_flags&CLONE_FILES)) {
        fd=s3(dup3,fds[0],SHIM_FD_WATCH,O_CLOEXEC);
        s1(close,fds[0]);
        if(fd<0) return fd;
    }
    r=s3(fcntl,fd,F_SETSIG,SIGSYS);
    if(!r) r=s3(fcntl,fd,F_SETOWN,s0(getpid));
    if(!r) r=s3(fcntl,fd,F_SETFL,FASYNC);
    if(r) return r;
    /* It may have died before the socket could signal. */
    if(control_hung(fd)) service_lost();
    return 0;
}

int shim_service_sigio(const siginfo_t *si) {
    if(si->si_code!=SI_SIGIO && si->si_code!=POLL_HUP) return 0;
    if((unsigned)si->si_fd<SHIM_FD_WATCH || (unsigned)si->si_fd>SHIM_FD_TOP) return 0;
    if(control_hung(si->si_fd)) service_lost();
    return 1;
}

/* Blocking is safe here: the peer end travels inside the instance socket, so the
 * service's death closes it and the read returns 0. */
static long proc_open(struct shim_proc *p, uint32_t parent, unsigned flags, uint64_t cred,
                      uint32_t replaces, long *shm_fd, struct appos_cred *self_cred,
                      struct appos_msg *ack_out) {
    int fds[2];
    long r=pair_parked(fds);
    if(r) return r;
    struct appos_msg m=msg_new(APPOS_KIND_REG_PROCESS,0,0,0);
    m.flags=flags;
    m.args[0]=s0(getpid);
    m.args[1]=parent;
    m.args[2]=(long)cred;
    m.args[3]=s0(getppid);
    m.args[4]=replaces;
    r=send_fd(SHIM_FD_INSTANCE,&m,fds[1]);
    s1(close,fds[1]);
    if(r) service_lost();
    struct appos_msg ack;
    long fd=-1;
    do r=recv_with_fd(fds[0],&ack,&fd); while(r==-EINTR);
    if(r!=(long)sizeof(ack) || ack.magic!=APPOS_PROTO_MAGIC || ack.version!=APPOS_PROTO_VERSION ||
       ack.kind!=APPOS_KIND_ACK_PROCESS || !ack.instance_gen || !ack.proc_gen) service_lost();
    if(shm_fd) *shm_fd=fd;
    else if(fd>=0) s1(close,fd);
    if(self_cred) {
        do r=s6(recvfrom,fds[0],self_cred,sizeof(*self_cred),0,0,0); while(r==-EINTR);
        if(r!=(long)sizeof(*self_cred)) service_lost();
    }
    if(ack_out) *ack_out=ack;
    instance_gen=ack.instance_gen;     /* one value for the whole instance, so vfork may write it */
    p->ctl=fds[0];
    p->gen=ack.proc_gen;
    return 0;
}

static long chan_open(struct shim_thread *self) {
    struct shim_proc *p=self->proc;
    long r;
    if(p->ctl<0) {
        /* Only a vfork child gets here: everything else registers up front. */
        r=proc_open(p,shim_main_proc.gen,APPOS_REG_VFORK,self->cred.id,0,0,0,0);
        if(r) return r;
    }
    int fds[2];
    r=pair_parked(fds);
    if(r) return r;
    long host=s0(gettid);
    uint32_t tid=(uint32_t)shim_id_h2g(host);
    struct appos_msg m=msg_new(APPOS_KIND_REG_THREAD,p->gen,tid,0);
    m.args[0]=host;
    m.args[1]=(long)self->cred.id;
    r=send_fd(p->ctl,&m,fds[1]);
    s1(close,fds[1]);
    if(r) service_lost();
    self->chan=fds[0];
    self->chan_gen=p->gen;
    self->tid=tid;
    self->seq=0;
    return 0;
}

static struct appos_msg chan_msg(struct shim_thread *self, unsigned kind, uint64_t seq) {
    return msg_new(kind,self->chan_gen,self->tid,seq);
}

static int reply_ok(const struct shim_thread *self, const struct appos_msg *m, uint64_t seq) {
    return m->magic==APPOS_PROTO_MAGIC && m->version==APPOS_PROTO_VERSION &&
           m->instance_gen==instance_gen && m->proc_gen==self->chan_gen &&
           m->guest_tid==self->tid && m->seq==seq;
}

/* The kernel does the reading, so a bad address is its -EFAULT and nothing faults
 * here. A failed send queues nothing, so the status can follow on its own. */
static void mem_read(struct shim_thread *self, uint64_t seq, long addr, long len) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_DATA,seq);
    struct iov io[2]={{&a,sizeof(a)},{(void *)addr,(unsigned long)len}};
    struct msg mh={0};
    mh.iov=io; mh.iovlen=2;
    long r=-EINVAL;
    if(len>0 && (unsigned long)len<=APPOS_MEM_CHUNK) r=s3(sendmsg,self->chan,&mh,MSG_NOSIGNAL_);
    if(r>=0) return;
    if(r!=-EFAULT && r!=-EINVAL) service_lost();
    a.args[0]=r;
    mh.iovlen=1;
    if(s3(sendmsg,self->chan,&mh,MSG_NOSIGNAL_)<0) service_lost();
}

/* The ranges of a MEM_READV or MEM_WRITEV as an iov, empty ones left out. 0 for a
 * request no well-behaved service sends: a range or a sum past MEM_CHUNK. */
static unsigned mem_ranges(const struct appos_msg *m, struct iov io[APPOS_MEM_RANGES]) {
    unsigned n=0;
    unsigned long total=0;
    for(unsigned i=0;i<APPOS_MEM_RANGES;i++) {
        unsigned long len=(unsigned long)m->args[2*i+1];
        if(!len) continue;
        if(len>APPOS_MEM_CHUNK) return 0;
        total+=len;
        io[n++]=(struct iov){(void *)m->args[2*i],len};
    }
    return total<=APPOS_MEM_CHUNK?n:0;
}

/* MEM_READ's, for several ranges: one sendmsg, the header and then each range. */
static void mem_readv(struct shim_thread *self, uint64_t seq, const struct appos_msg *req) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_DATA,seq);
    struct iov io[1+APPOS_MEM_RANGES]={{&a,sizeof(a)}};
    unsigned n=mem_ranges(req,io+1);
    struct msg mh={0};
    mh.iov=io; mh.iovlen=1+n;
    long r=-EINVAL;
    if(n) r=s3(sendmsg,self->chan,&mh,MSG_NOSIGNAL_);
    if(r>=0) return;
    if(r!=-EFAULT && r!=-EINVAL) service_lost();
    a.args[0]=r;
    mh.iovlen=1;
    if(s3(sendmsg,self->chan,&mh,MSG_NOSIGNAL_)<0) service_lost();
}

static void mem_write(struct shim_thread *self, uint64_t seq, long addr, long len) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_STATUS,seq);
    /* The bytes are a datagram of their own and may still be on their way, while a
     * bad address fails without waiting for them. Signals stay closed: this is
     * one short step of the call, not its wait. */
    long r=shim_poll_masked(self->chan,~SHIM_SIGSYS_BIT);
    if(r<0 && r!=-EINTR) service_lost();
    r=s6(recvfrom,self->chan,(void *)addr,(unsigned long)len,0,0,0);
    if(r==-EFAULT) {
        /* A range check fails before the datagram is taken, a failed copy after.
         * It is queued by now and nothing follows until our status, so this takes
         * it or finds the queue empty. */
        char sink;
        s6(recvfrom,self->chan,&sink,1,MSG_DONTWAIT_,0,0);
        a.args[0]=-EFAULT;
    } else if(r<=0) service_lost();
    chan_send(self,&a);
}

/* MEM_WRITE's, for several ranges: the kernel scatters the one datagram over them in
 * order and stops at the first bad byte, which is what proto.h promises. */
static void mem_writev(struct shim_thread *self, uint64_t seq, const struct appos_msg *req) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_STATUS,seq);
    struct iov io[APPOS_MEM_RANGES];
    unsigned n=mem_ranges(req,io);
    long r=shim_poll_masked(self->chan,~SHIM_SIGSYS_BIT);
    if(r<0 && r!=-EINTR) service_lost();
    struct msg mh={0};
    mh.iov=io; mh.iovlen=n;
    r=n?s3(recvmsg,self->chan,&mh,0):-EFAULT;
    if(r==-EFAULT) {
        /* As in mem_write: the datagram is queued, and this takes it or finds it gone. */
        char sink;
        s6(recvfrom,self->chan,&sink,1,MSG_DONTWAIT_,0,0);
        a.args[0]=-EFAULT;
    } else if(r<=0) service_lost();
    chan_send(self,&a);
}

/* A file for the service. What fget refuses is refused here, so the object can fail. */
static void fd_get(struct shim_thread *self, uint64_t seq, long fd) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_FD_DATA,seq);
    long flags=shim_fd_reserved(fd)?-EBADF:s3(fcntl,fd,F_GETFL,0);
    if(flags>=0 && (flags&O_PATH_)) flags=-EBADF;
    if(flags<0) {
        a.args[0]=flags;
        chan_send(self,&a);
    } else if(send_fd(self->chan,&a,(int)fd)) service_lost();
}

/* A fork between the receive and the park would copy the fd where its sweep misses it. */
static void fd_put(struct shim_thread *self, uint64_t seq) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_STATUS,seq), m;
    long fd, r=shim_poll_masked(self->chan,~SHIM_SIGSYS_BIT);
    if(r<0 && r!=-EINTR) service_lost();
    shim_fd_lock();
    do r=recv_with_fd(self->chan,&m,&fd); while(r==-EINTR);
    if(fd>=0) fd=shim_fd_park(fd);
    shim_fd_unlock();
    if(r<=0) service_lost();
    a.args[0]=fd>=0?shim_vfd_install(fd):-EIO;
    chan_send(self,&a);
}

static void fd_close(struct shim_thread *self, uint64_t seq, long fd) {
    struct appos_msg a=chan_msg(self,APPOS_KIND_MEM_STATUS,seq);
    a.args[0]=shim_fd_reserved(fd)?-EBADF:s1(close,fd);
    chan_send(self,&a);
}


static long await_result(struct shim_thread *self, unsigned long mask, uint64_t seq,
                         struct shim_reply *out) {
    int cancelled=0;
    for(;;) {
        long r=shim_poll_masked(self->chan,mask);
        if(r==-EINTR) {
            if(!cancelled && shim_signal_interrupts(self)) {
                struct appos_msg m=chan_msg(self,APPOS_KIND_CANCEL,seq);
                chan_send(self,&m);
                __atomic_add_fetch(&shim_stats.service_cancels,1,__ATOMIC_RELAXED);
                cancelled=1;
                mask=~SHIM_SIGSYS_BIT;
            }
            continue;
        }
        if(r<0) service_lost();
        struct appos_msg m;
        long fd;
        /* A fork between these two calls would copy the fd where its sweep misses it. */
        int wanted=out->recv_fd==-2;
        if(wanted) shim_fd_lock();
        r=recv_with_fd(self->chan,&m,&fd);
        if(fd>=0 && wanted) fd=shim_fd_park(fd);
        if(wanted) shim_fd_unlock();
        if(fd>=0 && !wanted) { s1(close,fd); fd=-1; }
        if(r==-EINTR) continue;
        if(r<=0) service_lost();
        if(r!=(long)sizeof(m) || !reply_ok(self,&m,seq)) {
            if(fd>=0) s1(close,fd);
            __atomic_add_fetch(&shim_stats.service_stale,1,__ATOMIC_RELAXED);
            continue;
        }
        switch(m.kind) {
        case APPOS_KIND_RESULT:
            r=m.args[0];
            out->flags=m.flags;
            for(unsigned i=0;i<3;i++) out->args[i]=m.args[i+1];
            if(fd>=0) out->recv_fd=(int)fd;
            if(r==-APPOS_ERESTARTSYS || r==-APPOS_ERESTARTNOINTR ||
               r==-APPOS_ERESTARTNOHAND || r==-APPOS_ERESTART_RESTARTBLOCK)
                return shim_signal_restart(self,r);
            return r;
        case APPOS_KIND_MEM_READ:
            __atomic_add_fetch(&shim_stats.service_mem,1,__ATOMIC_RELAXED);
            mem_read(self,seq,m.args[0],m.args[1]);
            break;
        case APPOS_KIND_MEM_WRITE:
            __atomic_add_fetch(&shim_stats.service_mem,1,__ATOMIC_RELAXED);
            mem_write(self,seq,m.args[0],m.args[1]);
            break;
        case APPOS_KIND_MEM_READV:
            __atomic_add_fetch(&shim_stats.service_mem,1,__ATOMIC_RELAXED);
            mem_readv(self,seq,&m);
            break;
        case APPOS_KIND_MEM_WRITEV:
            __atomic_add_fetch(&shim_stats.service_mem,1,__ATOMIC_RELAXED);
            mem_writev(self,seq,&m);
            break;
        case APPOS_KIND_FD_GET:
            __atomic_add_fetch(&shim_stats.service_fd,1,__ATOMIC_RELAXED);
            fd_get(self,seq,m.args[0]);
            break;
        case APPOS_KIND_FD_PUT:
            __atomic_add_fetch(&shim_stats.service_fd,1,__ATOMIC_RELAXED);
            fd_put(self,seq);
            break;
        case APPOS_KIND_FD_CLOSE:
            __atomic_add_fetch(&shim_stats.service_fd,1,__ATOMIC_RELAXED);
            fd_close(self,seq,m.args[0]);
            break;
        default:
            __atomic_add_fetch(&shim_stats.service_stale,1,__ATOMIC_RELAXED);
        }
    }
}

/* The request with its preloaded ranges after it (proto.h, Preload). A range the kernel
 * cannot read fails the whole sendmsg and nothing is queued, so it goes again without
 * the guest's ranges, and without any if even that fails. */
static void send_preloaded(struct shim_thread *self, struct appos_msg *m, const struct shim_reply *reply) {
    struct { uint64_t count; struct appos_preload r[APPOS_PRELOAD_SEGS]; } head;
    struct iov io[2+APPOS_PRELOAD_SEGS];
    for(int with_guest=1;with_guest>=0;with_guest--) {
        unsigned n=0;
        unsigned long total=0;
        for(unsigned i=0;i<reply->npre && i<APPOS_PRELOAD_SEGS;i++) {
            const struct shim_preload *p=&reply->pre[i];
            if(!p->len || (!p->local && !with_guest)) continue;
            if(p->len>APPOS_PRELOAD_CAP-total) break;
            total+=p->len;
            head.r[n]=(struct appos_preload){(uint64_t)p->addr,p->len};
            io[2+n]=(struct iov){p->local?(void *)p->local:(void *)p->addr,p->len};
            n++;
        }
        if(!n) break;
        head.count=n;
        m->flags|=APPOS_CALL_PRELOAD;
        io[0]=(struct iov){m,sizeof(*m)};
        io[1]=(struct iov){&head,8+n*sizeof(head.r[0])};
        struct msg mh={0};
        mh.iov=io; mh.iovlen=2+n;
        long r=s3(sendmsg,self->chan,&mh,MSG_NOSIGNAL_);
        if(r>=0) return;
        if(r!=-EFAULT) service_lost();
    }
    m->flags&=~APPOS_CALL_PRELOAD;
    chan_send(self,m);
}

static long roundtrip(struct shim_thread *self, unsigned long mask, long nr, const long args[6],
                      struct shim_reply *reply) {
    if(self->chan<0) {
        long r=chan_open(self);
        if(r) return r;
    }
    if(nr>=APPOS_NR_PRIVATE && nr!=APPOS_NR_TRACE) __atomic_add_fetch(&shim_stats.service_vfd,1,__ATOMIC_RELAXED);
    __atomic_add_fetch(&shim_stats.service_calls,1,__ATOMIC_RELAXED);
#if APPOS_SYSCALL_STATS
    uint64_t t0=shim_syscall_stats?shim_ticks():0;
#endif
    struct appos_msg m=chan_msg(self,APPOS_KIND_SYSCALL,++self->seq);
    m.nr=nr;
    for(unsigned i=0;i<6;i++) m.args[i]=args[i];
    if(reply->send_fd<0 && reply->npre) send_preloaded(self,&m,reply);
    else if(reply->send_fd<0) chan_send(self,&m);
    else if(send_fd(self->chan,&m,reply->send_fd)) service_lost();
#if APPOS_SYSCALL_STATS
    if(shim_syscall_stats) {
        long r=await_result(self,mask,m.seq,reply);
        uint64_t dt=shim_ticks()-t0;
        shim_stats_add(self->depth?(unsigned)self->stat_nr:SHIM_STATS_OUTSIDE,1,dt);
        shim_stats_req(nr,dt);
        return r;
    }
#endif
    return await_result(self,mask,m.seq,reply);
}

long shim_service_request(struct shim_call *c, long nr, const long args[6], struct shim_reply *reply) {
    return roundtrip(shim_current(),SIGSET_WORD(c->uc->uc_sigmask)&~SHIM_SIGSYS_BIT,nr,args,reply);
}

long shim_service_closed(long nr, const long args[6], struct shim_reply *reply) {
    return roundtrip(shim_current(),~SHIM_SIGSYS_BIT,nr,args,reply);
}

/* The same off the altstack, where shim_current() means nothing: for tests that ask the
 * service from the guest's own stack (M6-02's record queries). */
long shim_service_closed_any(long nr, const long args[6], struct shim_reply *reply) {
    struct shim_thread *t=shim_thread_self();
    if(!t) return -ESRCH;
    return roundtrip(t,~SHIM_SIGSYS_BIT,nr,args,reply);
}

long shim_service_call(struct shim_call *c, long nr, const long args[6]) {
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,nr,args,&reply);
}

long shim_service_forward(struct shim_call *c) { return shim_service_call(c,c->nr,c->args); }

void shim_service_thread_init(struct shim_thread *t, struct shim_thread *parent, unsigned long flags) {
    t->chan=-1;
    t->chan_gen=0;
    t->tid=0;
    t->seq=0;
    t->own_proc=(struct shim_proc){.ctl=-1,.gen=0};
    if(!parent) t->proc=&shim_main_proc;
    else {
        t->proc=flags&CLONE_VFORK?&t->own_proc:parent->proc;
        t->cred=parent->cred;
        t->own_proc.ns=parent->proc->ns;
        t->own_proc.fs=shim_fs_of(parent->proc);
    }
}

void shim_service_thread_exit(struct shim_thread *self) {
    if(self->chan>=0) s1(close,self->chan);
    self->chan=-1;
}

/* The child resumes on its private copy of the trap frame. Inherited sockets still
 * name the parent's process, so none of them may be used. */
void shim_service_forked(struct shim_thread *self, unsigned long clone_flags) {
    if(!service_on) return;
    uint32_t parent=self->proc->gen;
    if(!(clone_flags&CLONE_FILES)) {
        long r=s3(close_range,SHIM_FD_DYNAMIC,SHIM_FD_TOP,0);
        if(r) for(unsigned fd=SHIM_FD_DYNAMIC;fd<=SHIM_FD_TOP;fd++) s1(close,fd);
    }
    self->chan=-1;
    struct shim_proc was=*self->proc;
    self->proc=&shim_main_proc;
    shim_main_proc=(struct shim_proc){.ctl=-1,.gen=0,.ns=was.ns,.fs=was.fs};
    long r=proc_open(&shim_main_proc,parent,0,self->cred.id,0,0,0,0);
    if(!r) r=process_watch(&shim_main_proc,clone_flags);
    if(r) service_lost();
}

int shim_service_present(void) { return s3(fcntl,SHIM_FD_INSTANCE,F_GETFD,0)>=0; }

static long attach(uint32_t proc_gen, unsigned flags) {
    if(!shim_service_present()) return -EBADF;
    struct shim_thread *self=shim_thread_self();
    if(!self) return -EINVAL;
    long shm=-1;
    struct appos_msg ack;
    long r=proc_open(&shim_main_proc,0,APPOS_REG_WANT_SHM|flags,0,proc_gen,&shm,&self->cred,&ack);
    if(!r && (ack.flags&APPOS_ACK_NO_IMAGE)) r=-ENOENT;
    if(!r) shim_main_proc.ns=(uint32_t)ack.args[3];
    if(!r) r=shm<0?-EPROTO:shim_vfd_map(shm);
    if(shm>=0) s1(close,shm);
    if(!r) r=process_watch(&shim_main_proc,0);
    if(!r) r=shim_id_attach(&ack);
    if(r) return r;
    self->guest_seccomp=self->cred.seccomp_mode;   /* a thread block starts empty after exec */
    __atomic_store_n(&service_on,1,__ATOMIC_RELEASE);
    shim_set_forward(shim_service_forward);
    return 0;
}

long shim_service_attach_exec(uint32_t proc_gen) { return attach(proc_gen,0); }
long shim_service_attach(void) { return attach(0,0); }
long shim_service_attach_image(void) { return attach(0,APPOS_REG_IMAGE); }
long shim_service_attach_boot(void) { return attach(0,APPOS_REG_IMAGE|APPOS_REG_BOOT); }

/* The guest sees -EBADF, what a descriptor past RLIMIT_NOFILE gets. */
static long close_range_guarded(unsigned first, unsigned last, unsigned flags) {
    if(first>last) return -EINVAL;
    if(flags&~6U) return -EINVAL;              /* CLOSE_RANGE_UNSHARE, _CLOEXEC */
    if(first>=SHIM_FD_BASE) return 0;
    unsigned top=SHIM_FD_BASE-1;
    long r=s3(close_range,first,top,flags);
    if(r!=-ENOSYS) return r;
    /* 4.19 has no close_range. */
    if(flags&2U) { r=s1(unshare,CLONE_FILES); if(r) return r; }
    for(unsigned fd=first;fd<=top;fd++) {
        if(flags&4U) s3(fcntl,fd,F_SETFD,FD_CLOEXEC);
        else s1(close,fd);
    }
    return 0;
}

static int fd_reserved(long fd) {
    return (unsigned)fd>=SHIM_FD_BASE && (unsigned)fd<=SHIM_FD_TOP;
}

long shim_sys_fd_guard(struct shim_call *c) {
    if(c->nr==__NR_close_range)
        return close_range_guarded((unsigned)c->args[0],(unsigned)c->args[1],(unsigned)c->args[2]);
    if(fd_reserved(c->args[0])) return -EBADF;
    if((c->nr==__NR_dup3 || c->nr==ARCH_DUP2_NR) && fd_reserved(c->args[1])) return -EBADF;
    return sc(c->nr,c->args[0],c->args[1],c->args[2],c->args[3],c->args[4],c->args[5]);
}

/* The dup into SHIM_FD_INSTANCE and the service's fds need the limit above the top. */
long shim_nofile_ensure(void) {
    struct { unsigned long cur, max; } lim;
    long r=s4(prlimit64,0,RLIMIT_NOFILE,0,&lim);
    if(r) return r;
    if(lim.cur>SHIM_FD_TOP) return 0;
    if(lim.max<=SHIM_FD_TOP) return -EMFILE;
    lim.cur=SHIM_FD_TOP+1UL;
    return s4(prlimit64,0,RLIMIT_NOFILE,&lim,0);
}

static long service_path(char *out) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,PATH_CAP-1);
    if(n<0) return n;
    while(n>0 && out[n-1]!='/') n--;
    const char name[]="libapposkernel.so";
    if(!n || (unsigned long)n+sizeof(name)>PATH_CAP) return -ENAMETOOLONG;
    memcpy(out+n,name,sizeof(name));
    return 0;
}

/* The service must not outlive being reaped by anyone the guest can see: it is
 * orphaned at once, so no guest wait() ever finds it. stdin and stdout go to
 * /dev/null, since a pipe held open here would keep the App's reader waiting.
 * stderr stays, it is the service's only log. */
/* M3-06: "--gfx-host=NAME" when the loader's own environment has APPOS_GFX_HOST=NAME
 * and NAME is 1..64 of [A-Za-z0-9._-]; 0 otherwise. M3-07: "--host-root" when it has
 * APPOS_HOST_ROOT=1 (debugging: the App's side reads guest logd as root). M3-03: "--trace"
 * when it has APPOS_TRACE=1 (debugging: trace.c). Read from
 * /proc/self/environ, so it needs no envp: the loader's, before the guest's exec
 * replaces it. */
static int env_key(const char *e, unsigned long len, const char *key, unsigned long k) {
    if(len<k) return 0;
    for(unsigned long j=0;j<k;j++) if(e[j]!=key[j]) return 0;
    return 1;
}
/* M6-04 (docs/12 §4.0): "--outbound-open" when the loader's environment has
 * APPOS_OUTBOUND_OPEN=1, for a booting instance. The App sets it only in its
 * --outbound-open test build or for a debug test run that asked; the gate is the
 * instance's launch parameter, fixed for its life. A test service's gate is its own arg's
 * ("--test-ops --outbound-open"), so a case that needs it shut has it shut.
 * M7-06 (docs/12 §5.6): APPOS_GUEST_NET=1 is the same gate opened by the App's setting
 * 客户机联网 (NetConsent.ENV) for a resident boot; the service sees one parameter. */
#define OUTBOUND_ENV "APPOS_OUTBOUND_OPEN="
#define GUEST_NET_ENV "APPOS_GUEST_NET="
static void loader_env_args(const char **gfx, const char **outbound
#ifdef APPOS_DEBUG
                            , const char **root, const char **trace
#endif
                            ) {
    static char env[8192];
    static char arg[16+64+1]="--gfx-host=";
    *gfx=0;
    *outbound=0;
#ifdef APPOS_DEBUG
    *root=0;*trace=0;
#endif
    long fd=openfile("/proc/self/environ",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return;
    long n=0;
    while(n<(long)sizeof(env)-1) {
        long r=s3(read,fd,env+n,sizeof(env)-1-(unsigned long)n);
        if(r==-EINTR) continue;
        if(r<=0) break;
        n+=r;
    }
    s1(close,fd);
    env[n]=0;
    const char key[]=SHIM_GFX_HOST_ENV;
#ifdef APPOS_DEBUG
    const char rkey[]=SHIM_HOST_ROOT_ENV, tkey[]=SHIM_TRACE_ENV;
#endif
    for(long i=0;i<n;) {
        const char *e=env+i;
        unsigned long len=slen(e);
        i+=(long)len+1;
#ifdef APPOS_DEBUG
        if(env_key(e,len,tkey,sizeof(tkey)-1)) {
            if(len==sizeof(tkey) && e[len-1]=='1') *trace="--trace";
            continue;
        }
        if(env_key(e,len,rkey,sizeof(rkey)-1)) {
            if(len==sizeof(rkey) && e[len-1]=='1') *root="--host-root";
            continue;
        }
#endif
        if(env_key(e,len,OUTBOUND_ENV,sizeof(OUTBOUND_ENV)-1)) {
            if(len==sizeof(OUTBOUND_ENV) && e[len-1]=='1') *outbound="--outbound-open";
            continue;
        }
        if(env_key(e,len,GUEST_NET_ENV,sizeof(GUEST_NET_ENV)-1)) {
            if(len==sizeof(GUEST_NET_ENV) && e[len-1]=='1') *outbound="--outbound-open";
            continue;
        }
        if(*gfx || !env_key(e,len,key,sizeof(key)-1)) continue;
        const char *v=e+sizeof(key)-1;
        unsigned long k=len-(sizeof(key)-1);
        if(!k || k>64) continue;
        int ok=1;
        for(unsigned long j=0;ok && j<k;j++) {
            char c=v[j];
            ok=(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-';
        }
        if(!ok) continue;
        memcpy(arg+11,v,k);
        arg[11+k]=0;
        *gfx=arg;
    }
}

/* M6-07 (docs/12 §6.2): "--ctl-host=NAME" when the loader's own environment has
 * APPOS_CTL_HOST=NAME, NAME as loader_env_args checks a gfx name (1..64 of
 * [A-Za-z0-9._-]); 0 otherwise. The shell App's control socket: the service connects to
 * it before the guest runs and ends the machine when it closes. Read from
 * /proc/self/environ like the others; a separate pass keeps this card's change apart. */
#ifndef SHIM_CTL_HOST_ENV
#define SHIM_CTL_HOST_ENV "APPOS_CTL_HOST="
#endif
static const char *ctl_host_arg(void) {
    static char env[8192];
    static char arg[16+64+1]="--ctl-host=";
    const char key[]=SHIM_CTL_HOST_ENV;
    long fd=openfile("/proc/self/environ",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    long n=0;
    while(n<(long)sizeof(env)-1) {
        long r=s3(read,fd,env+n,sizeof(env)-1-(unsigned long)n);
        if(r==-EINTR) continue;
        if(r<=0) break;
        n+=r;
    }
    s1(close,fd);
    env[n]=0;
    for(long i=0;i<n;) {
        const char *e=env+i;
        unsigned long len=slen(e);
        i+=(long)len+1;
        if(!env_key(e,len,key,sizeof(key)-1)) continue;
        const char *v=e+sizeof(key)-1;
        unsigned long k=len-(sizeof(key)-1);
        if(!k || k>64) return 0;
        for(unsigned long j=0;j<k;j++) {
            char c=v[j];
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-')) return 0;
        }
        memcpy(arg+11,v,k);
        arg[11+k]=0;
        return arg;
    }
    return 0;
}

/* M4-02: "--app-pid=N", the process that started the loader, the shell App: the
 * service ends the machine when it is gone (01 §9.5; PR_SET_PDEATHSIG is no use, M0-07). */
static const char *app_pid_arg(long pid) {
    static char arg[16+24]="--app-pid=";
    char digits[24];
    unsigned n=0;
    unsigned long v=(unsigned long)pid;
    if(pid<=1) return 0;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    unsigned k=10;
    while(n) arg[k++]=digits[--n];
    arg[k]=0;
    return arg;
}

/* M9-04 (docs/iterations/01-镜像库主界面/01-方案.md D4, §3.2): forward the loader's
 * APPOS_GUEST_DIR and optional storecheck expectation variables (APPOS_EXPECT_BUILD,
 * APPOS_EXPECT_KERNEL_SHA256) to libapposkernel.so via envp, for both booting and
 * test instances. Oversized values abort with exit 2 rather than silently falling back
 * to "guest" or skipping verification; full validation runs in libapposkernel.so. */
#define GUEST_DIR_ENV "APPOS_GUEST_DIR="
#define EXPECT_BUILD_ENV "APPOS_EXPECT_BUILD="
#define EXPECT_KERNEL_SHA256_ENV "APPOS_EXPECT_KERNEL_SHA256="
static void service_envp(char *out[4]) {
    static char env[16384];
    char *slots[3]={0,0,0};
    out[0]=0;
    long fd=openfile("/proc/self/environ",O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return;
    long n=0;
    while(n<(long)sizeof(env)-1) {
        long r=s3(read,fd,env+n,sizeof(env)-1-(unsigned long)n);
        if(r==-EINTR) continue;
        if(r<=0) break;
        n+=r;
    }
    s1(close,fd);
    env[n]=0;
    for(long i=0;i<n;) {
        char *e=env+i;
        unsigned long len=slen(e);
        i+=(long)len+1;
        if(env_key(e,len,GUEST_DIR_ENV,sizeof(GUEST_DIR_ENV)-1)) {
            if(len>256) die(2);
            slots[0]=e;
        } else if(env_key(e,len,EXPECT_BUILD_ENV,sizeof(EXPECT_BUILD_ENV)-1)) {
            if(len>256) die(2);
            slots[1]=e;
        } else if(env_key(e,len,EXPECT_KERNEL_SHA256_ENV,sizeof(EXPECT_KERNEL_SHA256_ENV)-1)) {
            if(len>128) die(2);
            slots[2]=e;
        }
    }
    unsigned k=0;
    for(unsigned j=0;j<3;j++) if(slots[j]) out[k++]=slots[j];
    out[k]=0;
}

static __attribute__((noreturn)) void service_child(int sock, const char *path, const char *arg, long app) {
    s1(close,SHIM_FD_INSTANCE);
    s1(close,SHIM_FD_STATS);
    if(forkproc()) die(0);
    const unsigned long none=0;
    s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
    long null=openfile("/dev/null",O_RDWR,0);
    if(null>=0) { s3(dup3,null,0,0); s3(dup3,null,1,0); }
    /* A dup clears CLOEXEC, also when sock is already 3. */
    long fd=s3(fcntl,sock,F_DUPFD,16);
    if(fd<0 || s3(dup3,fd,3,0)<0) die(127);
    s1(close,fd);
    /* A test service keeps the stubs it drives; only a booting instance gets the App. */
    const char *gfx=0, *owner=0, *outbound=0, *ctl=0;
#ifdef APPOS_DEBUG
    const char *root=0, *trace=0;
    char *argv[13]={(char *)path,"--instance-fd=3",0,0,0,0,0,0,0,0,0,0,0};
#else
    char *argv[11]={(char *)path,"--instance-fd=3",0,0,0,0,0,0,0,0,0};
#endif
    loader_env_args(&gfx,&outbound
#ifdef APPOS_DEBUG
                    ,&root,&trace
#endif
                    );
    if(!arg) { owner=app_pid_arg(app); ctl=ctl_host_arg(); }
    else {
        gfx=0;outbound=0;
#ifdef APPOS_DEBUG
        root=0;trace=0;
#endif
    }
    unsigned k=2;
    /* A test's arg may name several, one space apart ("--test-ops --outbound-open"). */
    static char args[128];
    if(arg) {
        unsigned long n=slen(arg);
        if(n>=sizeof(args)) die(127);
        memcpy(args,arg,n+1);
        for(char *a=args;*a && k<4+2;) {
            argv[k++]=a;
            while(*a && *a!=' ') a++;
            if(*a) *a++=0;
        }
    }
    if(outbound) argv[k++]=(char *)outbound;
    if(owner) argv[k++]=(char *)owner;
    if(gfx) argv[k++]=(char *)gfx;
    if(ctl) argv[k++]=(char *)ctl;
#ifdef APPOS_DEBUG
    if(root) argv[k++]=(char *)root;
    if(trace) argv[k++]=(char *)trace;
 #endif
    char *envp[4];
    service_envp(envp);
    s3(execve,path,argv,envp);
    die(127);
}

long shim_service_spawn(const char *arg) {
    char path[PATH_CAP];
    long r=service_path(path);
    if(!r) r=s3(faccessat,AT_FDCWD_,path,1);   /* X_OK */
    if(!r) r=shim_nofile_ensure();
    if(r) return r;
    int p[2];
    r=pair(p,SEQPACKET_);
    if(r) return r;
    r=s3(dup3,p[0],SHIM_FD_INSTANCE,0);
    s1(close,p[0]);
    if(r<0) { s1(close,p[1]); return r; }
    long app=s0(getppid);
    long pid=forkproc();
    if(!pid) service_child(p[1],path,arg,app);
    s1(close,p[1]);
    if(pid<0) { s1(close,SHIM_FD_INSTANCE); return pid; }
    int status=0;
    do r=waitfor(pid,&status,0); while(r==-EINTR);
    return r<0?r:0;
}
