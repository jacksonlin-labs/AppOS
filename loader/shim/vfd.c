/* What the guest sees of fds: virtual ones, and the reserved range it must not see.
 * proto.h has the object model. A virtual fd is a socket end, so the kernel keeps its
 * identity through dup, fork, SCM_RIGHTS and exec, and close stays out of the signal
 * path. What a socket cannot look like is answered here, from the shared region:
 * the handler asks fstat which socket this is and needs no round trip to learn that
 * a fd is ordinary, which is the common case on every call trapped below.
 *
 * What traps, and why it can:
 *   ioctl, fstat, *stat, statx   always. A fd number says nothing, a virtual fd can
 *                                be any number after dup or SCM_RIGHTS.
 *   mmap                         only with a fd.
 *   openat, access, readlink     always, for the path: view.c walks it here.
 *   getdents64                   always, to hide the reserved range in /proc/self/fd
 *                                and for virtual directories.
 *   mount, umount2               always: there is no host mount for a guest to reach.
 *   read, write, lseek family    only for fds in [SHIM_VFD_BAND,SHIM_FD_TOP]. They are
 *                                too hot to trap for every fd. A node with
 *                                APPOS_NODE_F_SYNC opens in the band so its writes can
 *                                answer; any other node's placeholder is its data path,
 *                                with no trap at all.
 *   fcntl                        only F_DUPFD*, F_GETFL.
 *   getrlimit family             only RLIMIT_NOFILE.
 *
 * Host calls run in the handler with signals closed. None of these can sleep for
 * long except two a guest has no reason to make: open of a FIFO, and an ioctl that
 * drains a host tty.
 *
 * /proc/<pid>/status and stat are matched by shape and come back as an ordinary fd
 * holding the guest's text (proto.h, ID_PROC). With a service, a file the App owns is
 * shown as the guest's: shim_id_owner.
 */
#include "shim/internal.h"
#include <linux/stat.h>

#define FIONBIO_ 0x5421L
#define FIONCLEX_ 0x5450L
#define FIOCLEX_ 0x5451L
#define FIOASYNC_ 0x5452L
#define FIONREAD_ 0x541bL
#define FIGETBSZ_ 2L
#define MSG_DONTWAIT_ 0x40
#define SOCK_STREAM_ 1
#define NOFILE_CUR 1024UL                /* what a kernel gives init */
#define NOFILE_MAX 4096UL
#define DENTS_CHUNK 8192U
#define LINK_CAP 256U
#define O_PATH_ 010000000
#define MADV_DONTFORK_ 10
#define XATTR_REPLACE_ 2
#define AT_SYMLINK_NOFOLLOW_ 0x100

_Static_assert(APPOS_SHM_SLOT_CAP==1U<<16, "slot hash shift");

const struct appos_shm_header *shim_shm;
#define shm shim_shm
static unsigned long nofile[2]={NOFILE_CUR,NOFILE_MAX};
static uint64_t socket_dev;

struct vfd {
    struct appos_vslot slot;
    long ref;
};

static const volatile struct appos_vslot *slot_at(unsigned i) {
    return (const void *)((const char *)shm+APPOS_SHM_SLOT_OFFSET+i*APPOS_SHM_SLOT_SIZE);
}
static const volatile struct appos_vnode *node_at(unsigned i) {
    return (const void *)((const char *)shm+APPOS_SHM_NODE_OFFSET+i*APPOS_SHM_NODE_SIZE);
}

#define seq_begin shim_seq_begin
#define seq_changed shim_seq_changed

static int slot_find(uint64_t dev, uint64_t ino, struct appos_vslot *out) {
    uint64_t mixed=(ino^((dev<<32)|(dev>>32)))*(uint64_t)APPOS_SHM_SLOT_MUL;
    unsigned start=(unsigned)(mixed>>48);
    for(;;) {
        uint64_t s=seq_begin(&shm->slot_seq);
        int found=0;
        unsigned i=start;
        for(unsigned n=0;n<APPOS_SHM_SLOT_CAP;n++,i=(i+1)&(APPOS_SHM_SLOT_CAP-1)) {
            const volatile struct appos_vslot *p=slot_at(i);
            uint64_t key=p->ino;
            if(!key) break;
            if(key!=ino || p->dev!=dev) continue;
            out->dev=dev; out->ino=ino;
            out->id=p->id; out->gen=p->gen; out->node=p->node; out->flags=p->flags;
            found=1;
            break;
        }
        if(!seq_changed(&shm->slot_seq,s)) return found;
    }
}

static int node_copy(unsigned id, struct appos_vnode *out) {
    if(id>=APPOS_SHM_NODE_CAP) return 0;
    const volatile uint64_t *from=(const volatile uint64_t *)node_at(id);
    uint64_t *to=(uint64_t *)out;
    for(;;) {
        uint64_t s=seq_begin(&shm->node_seq);
        for(unsigned i=0;i<APPOS_SHM_NODE_SIZE/8;i++) to[i]=from[i];
        if(!seq_changed(&shm->node_seq,s)) return out->state==APPOS_NODE_LIVE;
    }
}

static int same_bytes(const char *a, const volatile char *b, size_t n) {
    for(size_t i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}

static long node_find(const char *path, size_t len) {
    uint32_t hash=APPOS_SHM_FNV_OFFSET;
    for(size_t i=0;i<len;i++) hash=(hash^(unsigned char)path[i])*APPOS_SHM_FNV_PRIME;
    for(;;) {
        uint64_t s=seq_begin(&shm->node_seq);
        long found=-1;
        unsigned i=hash&(APPOS_SHM_NODE_CAP-1);
        for(unsigned n=0;n<APPOS_SHM_NODE_CAP;n++,i=(i+1)&(APPOS_SHM_NODE_CAP-1)) {
            const volatile struct appos_vnode *p=node_at(i);
            uint32_t state=p->state;
            if(state==APPOS_NODE_EMPTY) break;
            if(state!=APPOS_NODE_LIVE || p->hash!=hash || p->path_len!=len) continue;
            if(same_bytes(path,p->path,len)) { found=i; break; }
        }
        if(!seq_changed(&shm->node_seq,s)) return found;
    }
}

static int shm_nodes(void) {
    return shm && __atomic_load_n(&shm->node_count,__ATOMIC_RELAXED);
}

long shim_vfd_node_find(const char *path, size_t len) {
    return shm_nodes() && len<APPOS_SHM_NODE_PATH?node_find(path,len):-1;
}
int shim_vfd_node_copy(unsigned id, struct appos_vnode *out) { return node_copy(id,out); }

static int shm_slots(void) {
    return shm && __atomic_load_n(&shm->slot_count,__ATOMIC_RELAXED);
}

static int vfd_of_key(uint64_t dev, uint64_t ino, struct vfd *v) {
    if(!shm_slots() || !slot_find(dev,ino,&v->slot)) return 0;
    v->ref=(long)(((uint64_t)v->slot.id<<32)|v->slot.gen);
    return 1;
}

/* anon_inode fds share one key and can never be objects, so they stop here. */
static int vfd_of_fd(long fd, struct stat *st, struct vfd *v) {
    if(!shm_slots() || s2(fstat,fd,st) || !(st->st_mode&S_IFMT)) return 0;
    return vfd_of_key(st->st_dev,st->st_ino,v);
}

long shim_vfd_ref(long fd) {
    struct stat st;
    struct vfd v;
    return vfd_of_fd(fd,&st,&v)?v.ref:0;
}

long shim_vfd_node_of(long fd) {
    struct stat st;
    struct vfd v;
    return vfd_of_fd(fd,&st,&v)?(long)v.slot.node:-1;
}

/* pollpri.c: 1 when fd is a placeholder whose node reports EPOLLPRI (M3-15), with the
 * socket's key so a later use can tell it is still the same file. Only the band holds
 * one: a SYNC node never opens below it. */
int shim_vfd_pri(long fd, uint64_t *dev, uint64_t *ino) {
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(fd<(long)SHIM_VFD_BAND || fd>=(long)SHIM_FD_BASE) return 0;
    if(!vfd_of_fd(fd,&st,&v) || !node_copy(v.slot.node,&node) || !(node.flags&APPOS_NODE_F_POLL_PRI)) return 0;
    if(dev) *dev=st.st_dev;
    if(ino) *ino=st.st_ino;
    return 1;
}

#define real shim_real

/* A slot can outlive its object by the moment EOF takes to reach the service, and the
 * kernel may hand out the inode again in that moment. The service answers -ESTALE
 * and this is an ordinary fd after all. */
static long stale_or(struct shim_call *c, long r) { return r==-ESTALE?real(c):r; }

/* stat family with the buffer kept here, and the path replaced when path is set. */
static long host_call(struct shim_call *c, int path_arg, const char *path, int buf_arg, void *buf) {
    long a[6];
    for(unsigned i=0;i<6;i++) a[i]=c->args[i];
    if(path) a[path_arg]=(long)path;
    if(buf) a[buf_arg]=(long)buf;
    return sc(c->nr,a[0],a[1],a[2],a[3],a[4],a[5]);
}
long shim_vfd_host_call(struct shim_call *c, int path_arg, const char *path, int buf_arg, void *buf) {
    return host_call(c,path_arg,path,buf_arg,buf);
}

long shim_vfd_map(long fd) {
    const struct appos_shm_header *h=
        (const void *)s6(mmap,0,APPOS_SHM_SIZE,PROT_READ,MAP_SHARED,fd,0);
    if(bad((long)h)) return (long)h;
    if(h->magic!=APPOS_SHM_MAGIC || h->version!=APPOS_SHM_VERSION) {
        s2(munmap,h,APPOS_SHM_SIZE);
        return -EPROTO;
    }
    struct stat st;
    long r=s2(fstat,SHIM_FD_INSTANCE,&st);
    if(r) { s2(munmap,h,APPOS_SHM_SIZE); return r; }
    socket_dev=st.st_dev;
    shm=h;
    return 0;
}

/* The filesystem blobs and guest trees are on: only its files can be ours. */
static uint64_t store_dev(void) {
    static uint64_t dev;
    if(dev || !shm || !__atomic_load_n(&shm->index_ready,__ATOMIC_ACQUIRE)) return dev;
    struct stat st;
    if(!s4(newfstatat,AT_FDCWD_,shm->store,&st,0)) dev=st.st_dev;
    return dev;
}

/* Runs under the fd lock: a fork in between must not copy the service's end, its
 * sweep covers only the reserved range. The guest's end keeps the number the kernel
 * chose, the lowest free one, as open promises, unless the node wants the band. */
static long placeholder_make(long flags, int sync, int *peer) {
    int type=SOCK_STREAM_;
    if(flags&O_CLOEXEC) type|=SOCK_CLOEXEC_;
    if(flags&O_NONBLOCK) type|=O_NONBLOCK;
    int p[2];
    shim_fd_lock();
    long r=s4(socketpair,AF_UNIX_,type,0,p);
    if(r) { shim_fd_unlock(); return r; }
    long end=shim_fd_park(p[1]);
    long fd=p[0];
    if(end>=0 && sync) {
        /* A full band only costs the object its write errors, see proto.h. */
        long high=s3(fcntl,fd,flags&O_CLOEXEC?F_DUPFD_CLOEXEC:F_DUPFD,SHIM_VFD_BAND);
        if(high>=0 && (unsigned long)high<SHIM_FD_BASE) { s1(close,fd); fd=high; }
        else if(high>=0) s1(close,high);
    }
    shim_fd_unlock();
    if(end<0) { s1(close,fd); return end; }
    *peer=(int)end;
    return fd;
}

long shim_vfd_open(struct shim_call *c, long id, const struct appos_vnode *node, long flags) {
    if((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) return -EEXIST;
    if((flags&O_DIRECTORY) && (node->mode&S_IFMT)!=S_IFDIR) return -ENOTDIR;
    int peer=-1;
    long fd=placeholder_make(flags,node->flags&APPOS_NODE_F_SYNC?1:0,&peer);
    if(fd<0) return fd;
    struct stat st;
    long r=s2(fstat,fd,&st);
    if(!r) {
        long args[6]={id,flags,(long)st.st_dev,(long)st.st_ino,0,0};
        struct shim_reply reply={.send_fd=peer,.recv_fd=-1};
        r=shim_service_request(c,APPOS_NR_VFD_OPEN,args,&reply);
    }
    s1(close,peer);
    if(r<0) { s1(close,fd); return r; }
    return fd;
}

static int starts_with(const char *s, const char *prefix) {
    while(*prefix) if(*s++!=*prefix++) return 0;
    return 1;
}

static int number(const char *s, unsigned long *out) {
    unsigned long v=0;
    if(!*s) return 0;
    for(;*s;s++) {
        if(*s<'0' || *s>'9' || v>0xffffffffUL) return 0;
        v=v*10+(unsigned long)(*s-'0');
    }
    *out=v;
    return 1;
}

/* One path segment as a number, whatever follows it. */
static const char *segment_number(const char *s, unsigned long *out) {
    unsigned long v=0;
    const char *p=s;
    for(;*p>='0' && *p<='9' && v<=0xffffffffUL;p++) v=v*10+(unsigned long)(*p-'0');
    if(p==s || (*p && *p!='/')) return 0;
    *out=v;
    return p;
}

/* /proc/{self,thread-self,<pid>}[/task/<tid>][/rest], in host ids. */
struct proc_path { long pid, tid; const char *rest; };
static int proc_path_parse(const char *p, struct proc_path *out) {
    unsigned long v;
    const char *s;
    if(!starts_with(p,"/proc/")) return 0;
    p+=6;
    out->pid=s0(getpid);
    out->tid=0;
    if(starts_with(p,"thread-self") && (!p[11] || p[11]=='/')) { out->tid=s0(gettid); s=p+11; }
    else if(starts_with(p,"self") && (!p[4] || p[4]=='/')) s=p+4;
    else if((s=segment_number(p,&v))) out->pid=shim_id_g2h((long)v);
    else return 0;
    if(starts_with(s,"/task/")) {
        const char *t=segment_number(s+6,&v);
        if(!t) return 0;
        out->tid=shim_id_g2h((long)v);
        s=t;
    }
    out->rest=*s?s+1:s;
    return 1;
}

/* Init is /proc/<host pid> to the kernel and /proc/1 to the guest. Everyone else's
 * path is already right. Returns 1 with out set, 0 to leave the path alone. */
static long proc_alias(const char *p, char *out) {
    unsigned long v;
    if(!shim_id_on() || !starts_with(p,"/proc/")) return 0;
    if(shim_vfd_exe_alias(p,out)) return 1;
    const char *tail=segment_number(p+6,&v);
    if(!tail) return 0;
    long host=shim_id_g2h((long)v);
    if((unsigned long)host==v) return 0;
    if(host!=shim_id_init_host()) return -ENOENT;
    char digits[24];
    unsigned n=0;
    do { digits[n++]=(char)('0'+(unsigned long)host%10); host/=10; } while(host);
    char *o=out;
    for(const char *s="/proc/";*s;) *o++=*s++;
    while(n) *o++=digits[--n];
    while((*o++=*tail++)) {}
    return 1;
}
#define ALIAS_CAP SHIM_EXEC_PATH

/* With no image a stat of the host's tree goes as the guest wrote it, /proc apart. */
static int proc_path_shape(const char *p) { return starts_with(p,"/proc/"); }

/* attr/<name>: one of APPOS_SEC_ATTR_*, or -1. */
static long attr_of(const char *rest) {
    static const char *const names[]={"current","prev","exec","fscreate","keycreate","sockcreate"};
    if(!starts_with(rest,"attr/")) return -1;
    for(long i=0;i<6;i++) if(equal(rest+5,names[i])) return i;
    return -1;
}

static long open_proc(struct shim_call *c, const char *path, long flags) {
    struct proc_path p;
    long kind;
    if(!shim_id_on() || (flags&O_PATH_)) return -ENOTTY;
    /* Written, an attr file is a node: the write must answer, and it changes the cred. */
    if((flags&O_ACCMODE)!=O_RDONLY) {
        long which;
        if(!proc_path_parse(path,&p) || (which=attr_of(p.rest))<0) return -ENOTTY;
        long args[6]={p.pid,p.tid,which,0,0,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        long r=shim_service_request(c,APPOS_NR_SEC_ATTR,args,&reply);
        if(r) return r;
        struct appos_vnode node;
        long id=reply.args[0];
        return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags&~(long)(O_CREAT|O_EXCL|O_TRUNC)):-ENOENT;
    }
    if(equal(path,"/proc/mounts")) {
        p.pid=0; p.tid=0; p.rest="mounts";
    } else if(equal(path,"/proc/filesystems")) {
        p.pid=0; p.tid=0; p.rest="filesystems";
    } else if(equal(path,"/proc/cgroups") && shim_view_on()) {
        p.pid=0; p.tid=0; p.rest="cgroups";
    } else if(!proc_path_parse(path,&p)) return -ENOTTY;
    if(equal(p.rest,"auxv") && p.pid==s0(getpid)) {
        long r=shim_exec_auxv_open(flags);
        return r?r:-ENOTTY;
    }
    if(equal(p.rest,"ns/mnt")) {
        long args[6]={p.pid,0,0,0,0,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        long r=shim_service_request(c,APPOS_NR_NS_OPEN,args,&reply);
        if(r) return r;
        struct appos_vnode node;
        long id=reply.args[0];
        return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags):-ENOENT;
    }
    if(equal(p.rest,"status")) kind=APPOS_PROC_STATUS;
    else if(equal(p.rest,"stat")) kind=APPOS_PROC_STAT;
    else if(equal(p.rest,"mounts")) kind=APPOS_PROC_MOUNTS;
    else if(equal(p.rest,"mountinfo")) kind=APPOS_PROC_MOUNTINFO;
    else if(equal(p.rest,"maps")) kind=APPOS_PROC_MAPS;
    else if(equal(p.rest,"filesystems") && !p.pid) kind=APPOS_PROC_FILESYSTEMS;
    /* M3-08: the guest's cgroups, on the image. With the host's root they are the host's. */
    else if(equal(p.rest,"cgroups") && !p.pid && shim_view_on()) kind=APPOS_PROC_CGROUPS;
    else if(equal(p.rest,"cgroup") && p.pid && shim_view_on()) kind=APPOS_PROC_CGROUP;
    else if(attr_of(p.rest)>=0) kind=APPOS_PROC_ATTR+attr_of(p.rest);
    else return -ENOTTY;
    long args[6]={p.pid,p.tid,kind,0,0,0};
    /* The caller's own status: the service reads the host's text while this thread still
     * holds the handler's mask (before the wait opens the guest's), so it is told the
     * guest's mask for SigBlk. */
    if(kind==APPOS_PROC_STATUS && p.pid==s0(getpid)) {
        long me=s0(gettid);
        if(p.tid==me || (!p.tid && me==p.pid)) {
            args[3]=1;
            args[4]=(long)((SIGSET_WORD(c->uc->uc_sigmask)|shim_current()->guest_sigsys)
                           &~(SHIM_SIG_BIT(SIGKILL)|SHIM_SIG_BIT(SIGSTOP)));
        }
    }
    struct shim_reply reply={.send_fd=-1,.recv_fd=-2};
    long r=shim_service_request(c,APPOS_NR_ID_PROC,args,&reply);
    /* The mount tables come as a node: they must be pollable. */
    if(!r && reply.recv_fd<0 && (kind==APPOS_PROC_MOUNTS || kind==APPOS_PROC_MOUNTINFO)) {
        struct appos_vnode node;
        long id=reply.args[0];
        return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags):-ENOENT;
    }
    if(r<0 || reply.recv_fd<0) {
        if(reply.recv_fd>=0) s1(close,reply.recv_fd);
        return r<0?r:-EIO;
    }
    /* Parked in the reserved range; the guest gets what open promises. */
    long fd=s3(fcntl,reply.recv_fd,flags&O_CLOEXEC?F_DUPFD_CLOEXEC:F_DUPFD,0);
    s1(close,reply.recv_fd);
    return fd;
}

static long proc_host(struct shim_call *c, int arg, const struct view_path *v) {
    char alias[ALIAS_CAP];
    long r=proc_alias(v->text,alias);
    if(r<0) return r;
    if(r) return host_call(c,arg,alias,0,0);
    const char *text=shim_view_host_text(v);
    return text?host_call(c,arg,text,0,0):real(c);
}

/* The image's files are blobs on the host, opened right here: this is the hot case, and
 * no question for the service. A directory is the service's: it has no host file. */
static long tree_open(struct shim_call *c, struct view_path *v, long flags) {
    const struct appos_ientry *e=v->entry;
    if(!e) return flags&O_CREAT?-EROFS:-ENOENT;
    if((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) return -EEXIST;
    if(S_ISLNK(e->mode)) return -ELOOP;
    long access=flags&O_ACCMODE;
    int writes=access!=O_RDONLY || (flags&O_TRUNC);
    int path_only=(flags&O_PATH_)!=0;
    const struct appos_cred *me=shim_id_on()?&shim_current()->cred:0;
    if(S_ISDIR(e->mode)) {
        if(writes && !path_only) return -EISDIR;
    } else {
        if(flags&O_DIRECTORY) return -ENOTDIR;
        if(writes && !path_only) return -EROFS;
    }
    if(!path_only && !shim_view_allows(me,e->uid,e->gid,e->mode,4)) return -EACCES;
    if(S_ISDIR(e->mode)) {
        long args[6]={(long)v->text,(long)v->text_len,(long)v->guest,(long)v->guest_len,v->row.id,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        long r=shim_service_request(c,APPOS_NR_VIEW_DIR,args,&reply);
        if(r) return r;
        struct appos_vnode node;
        long id=reply.args[0];
        return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags&~(long)O_CREAT):-ENOENT;
    }
    char blob[SHIM_EXEC_PATH];
    long r=shim_blob_path(e,blob);
    if(r) return r;
    long fd=s4(openat,AT_FDCWD_,blob,(flags&(O_PATH_|O_NONBLOCK|O_CLOEXEC))|O_RDONLY,0);
    if(fd<0) return fd==-ENOENT?-EIO:fd;
    struct stat st;
    if(!s2(fstat,fd,&st)) shim_fd_note(fd,e,v->row.id,st.st_ino);
    return fd;
}

static long meta_put(const char *path, const struct appos_meta *m) {
    return s5(lsetxattr,path,APPOS_META_XATTR,m,sizeof(*m),0);
}

/* /dev/ptmx is the host's (proto.h, devpts): the pty it makes is a host pty, and the
 * service hears its number for the devpts listing. Not hearing is a listing short of
 * one, never a failed open. */
static long ptmx_open(struct shim_call *c, long flags) {
    long fd=s4(openat,AT_FDCWD_,"/dev/ptmx",flags&~(long)(O_CREAT|O_EXCL|O_TRUNC),0);
    unsigned n;
    if(fd>=0 && !s3(ioctl,fd,0x80045430UL,&n)) {   /* TIOCGPTN */
        long args[6]={(long)n,0,0,0,0,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        shim_service_request(c,APPOS_NR_PTS_NOTE,args,&reply);
    }
    return fd;
}

/* The root of a devpts mount, listed by the service: proto.h, devpts. */
static long pts_dir_open(struct shim_call *c, const struct view_path *v, long flags) {
    if((flags&O_ACCMODE)!=O_RDONLY) return -EISDIR;
    long args[6]={(long)v->guest,(long)v->guest_len,v->row.id,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_PTS_DIR,args,&reply);
    if(r) return r;
    struct appos_vnode node;
    long id=reply.args[0];
    return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags&~(long)O_CREAT):-ENOENT;
}

/* A character device in a guest tree: a host file that says what it is. */
static long device_open(struct shim_call *c, const struct appos_meta *m, long flags) {
    if(m->rdev==0x502) return ptmx_open(c,flags);
    static const struct { uint32_t rdev; const char *path; } plain[]={
        {0x103,"/dev/null"},{0x105,"/dev/zero"},{0x107,"/dev/full"},
        {0x108,"/dev/random"},{0x109,"/dev/urandom"},{0x500,"/dev/tty"},
    };
    for(unsigned i=0;i<sizeof(plain)/sizeof(plain[0]);i++)
        if(plain[i].rdev==m->rdev)
            return s4(openat,AT_FDCWD_,plain[i].path,flags&~(long)(O_CREAT|O_EXCL|O_TRUNC),0);
    long args[6]={m->rdev,0,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_VIEW_DEVICE,args,&reply);
    if(r) return r;
    struct appos_vnode node;
    long id=reply.args[0];
    return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags):-ENXIO;
}

/* A control file of a cgroup tree: one node per open, proto.h cgroupfs. */
static long cg_open(struct shim_call *c, const struct view_path *v, const struct appos_meta *m, long flags) {
    long args[6]={(long)v->text,(long)v->text_len,flags,m->mode,m->uid,m->gid};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_CG_OPEN,args,&reply);
    if(r) return r;
    struct appos_vnode node;
    long id=reply.args[0];
    return node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,flags&~(long)(O_CREAT|O_EXCL|O_TRUNC)):-ENOENT;
}

/* Two steps a crash can part: a file with no meta reads as root's, which is what a
 * file of an interrupted create may as well be. */
static long host_create(struct view_path *v, long flags, long mode) {
    struct shim_thread *self=shim_current();
    const struct appos_cred *me=shim_id_on()?&self->cred:0;
    char *slash=v->text+v->text_len;
    while(slash>v->text && slash[-1]!='/') slash--;
    char keep=*slash;
    *slash=0;
    struct appos_meta dir;
    long d=shim_meta_path(v->text,&dir);
    *slash=keep;
    if(me && !d && !shim_view_fuse(v) && !shim_view_allows(me,dir.uid,dir.gid,dir.mode,3)) return -EACCES;
    long fd=s4(openat,AT_FDCWD_,v->text,(flags&~(long)O_ACCMODE)|O_RDWR|O_CREAT|O_EXCL,0600);
    if(fd<0) return fd;
    struct appos_meta m={.mode=(uint32_t)S_IFREG|((uint32_t)mode&07777&~shim_umask_get(self->proc)),
                         .uid=me?me->fsuid:0,.gid=me?me->fsgid:0,.rdev=0,
                         .flags=d?0:(dir.flags&APPOS_META_F_ENCRYPTED)};
    if(!d && (dir.mode&S_ISGID)) m.gid=dir.gid;
    shim_view_fuse_new(v,&m);
    s5(fsetxattr,fd,APPOS_META_XATTR,&m,sizeof(m),0);
    return fd;
}

/* M4-04: O_TMPFILE in a guest directory (tombstoned's, then linkat through
 * /proc/self/fd, fsops.c do_link). The kernel's rules: the directory must be writable;
 * the new inode takes mode less the umask and the caller's fs ids. Without the meta it
 * would read as root's, and with the host's mode 0 nobody could open it by name. */
#define O_TMPFILE_BIT_ 020000000L
static long host_tmpfile(struct view_path *v, long flags, long mode) {
    struct shim_thread *self=shim_current();
    const struct appos_cred *me=shim_id_on()?&self->cred:0;
    if(!v->dir) return -ENOTDIR;
    if((flags&O_ACCMODE)==O_RDONLY) return -EINVAL;
    if(v->row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    if(v->row.flags&(APPOS_ROW_F_CGROUP|APPOS_ROW_F_CGROUP2)) return -EOPNOTSUPP;
    struct appos_meta dir;
    long d=shim_meta_path(v->text,&dir);
    if(me && !d && !shim_view_fuse(v) && !shim_view_allows(me,dir.uid,dir.gid,dir.mode,3)) return -EACCES;
    long fd=s4(openat,AT_FDCWD_,v->text,flags,0600);
    if(fd<0) return fd;
    struct appos_meta m={.mode=(uint32_t)S_IFREG|((uint32_t)mode&07777&~shim_umask_get(self->proc)),
                         .uid=me?me->fsuid:0,.gid=me?me->fsgid:0,.rdev=0,
                         .flags=d?0:(dir.flags&APPOS_META_F_ENCRYPTED)};
    if(!d && (dir.mode&S_ISGID)) m.gid=dir.gid;
    shim_view_fuse_new(v,&m);
    s5(fsetxattr,fd,APPOS_META_XATTR,&m,sizeof(m),0);
    return fd;
}

/* A host fd remembers the row it was opened through: /proc/self/fd/N names that mount
 * (view.c, NOTE_HOST). */
static long host_noted(long fd, const struct view_path *v) {
    struct stat st;
    if(fd>=0 && !s2(fstat,fd,&st)) shim_fd_note(fd,0,v->row.id,st.st_ino);
    return fd;
}

static long host_open(struct shim_call *c, struct view_path *v, long flags, long mode) {
    if(!v->exists) {
        if(!(flags&O_CREAT)) return -ENOENT;
        if(v->must_dir) return -EISDIR;
        if(v->row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
        if(v->row.flags&(APPOS_ROW_F_CGROUP|APPOS_ROW_F_CGROUP2)) return -EACCES;   /* kernfs: no ->create */
        long fd=host_create(v,flags,mode);
        if(fd>=0) shim_view_media_note(c,v);
        if(fd!=-EEXIST) return host_noted(fd,v);
    }
    if(flags&O_TMPFILE_BIT_) return host_tmpfile(v,flags,mode);
    if((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) return -EEXIST;
    if(v->is_link) return -ELOOP;
    long access=flags&O_ACCMODE;
    int writes=access!=O_RDONLY || (flags&O_TRUNC);
    if(writes && (v->row.flags&APPOS_ROW_F_RDONLY)) return -EROFS;
    struct appos_meta m;
    long r=shim_meta_path(v->text,&m);
    if(!r) {
        if(writes && (m.flags&APPOS_META_F_VERITY)) return -EPERM;
        const struct appos_cred *me=shim_id_on()?&shim_current()->cred:0;
        unsigned want=(access==O_RDWR?6U:access==O_WRONLY?2U:4U);
        if(flags&O_TRUNC) want|=2;
        /* M7-07: on a FUSE row the daemon decides, and lets anyone (proto.h, Shared storage). */
        if(!(flags&O_PATH_) && !shim_view_fuse(v) && !shim_view_allows(me,m.uid,m.gid,m.mode,want)) return -EACCES;
        if(S_ISCHR(m.mode) || S_ISBLK(m.mode)) {
            if(flags&O_PATH_) return s4(openat,AT_FDCWD_,v->text,flags,0);
            if(v->row.flags&APPOS_ROW_F_NODEV) return -EACCES;
            return device_open(c,&m,flags);
        }
        if((v->row.flags&(APPOS_ROW_F_CGROUP|APPOS_ROW_F_CGROUP2)) && S_ISREG(m.mode) && !(flags&O_PATH_))
            return cg_open(c,v,&m,flags);
    }
    long fd=host_noted(s4(openat,AT_FDCWD_,v->text,flags&~(long)(O_CREAT|O_EXCL),0),v);
    if(fd>=0 && writes && !(flags&O_PATH_)) shim_view_media_note(c,v);
    return fd;
}

static long pass_open(struct shim_call *c, int arg, struct view_path *v, long flags) {
    if((v->row.flags&APPOS_ROW_F_DEVPTS) && v->guest_len==v->row.target_len && !(flags&O_PATH_))
        return pts_dir_open(c,v,flags);
    long r=open_proc(c,v->guest,flags);
    return r!=-ENOTTY?r:proc_host(c,arg,v);
}

static long open_path(struct shim_call *c, long dirfd, int arg, long flags) {
    struct view_path v;
    long mode=c->nr==__NR_openat?c->args[3]:c->args[2];
    long r=shim_view_begin(c,dirfd,c->args[arg],flags&O_NOFOLLOW?0:VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return real(c);
    if(r) return r;
#if APPOS_SYSCALL_STATS
    /* M4-03: a property read is a load from these maps; only mapping them opens. */
    if(shim_syscall_stats && v.guest_len>=19 && same_bytes("/dev/__properties__",v.guest,19))
        __atomic_add_fetch(&shim_syscall_stats->prop_opens,1,__ATOMIC_RELAXED);
#endif
    switch(shim_view_kind(&v)) {
    case VP_NODE: return shim_vfd_open(c,v.node,&v.vn,flags);
    case VP_TREE: return tree_open(c,&v,flags);
    case VP_HOST: return host_open(c,&v,flags,mode);
    /* An absent row's own path is not there at all: proc_sys_lookup says ENOENT before any create. */
    case VP_NODES: return flags&O_CREAT && !(v.row.flags&APPOS_ROW_F_ABSENT)?-EROFS:-ENOENT;
    default: return pass_open(c,arg,&v,flags);
    }
}
static long sys_openat(struct shim_call *c) { return open_path(c,c->args[0],1,c->args[2]); }

long shim_vfd_meta(struct shim_call *c, long node, long op, long value, long group, struct appos_vnode *out) {
    long args[6]={node,op,value,group,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_VFD_META,args,&reply);
    if(!r && out) { out->mode=(uint32_t)reply.args[0]; out->uid=(uint32_t)reply.args[1]; out->gid=(uint32_t)reply.args[2]; }
    return r;
}
static long node_refresh(struct shim_call *c, long id, struct appos_vnode *n) {
    return n->flags&APPOS_NODE_F_META?shim_vfd_meta(c,id,0,0,0,n):0;
}

static void stat_fill(struct stat *st, const struct appos_vnode *n) {
    st->st_dev=n->dev;
    st->st_ino=n->ino;
    st->st_mode=n->mode;
    st->st_nlink=1;
    st->st_uid=n->uid;
    st->st_gid=n->gid;
    st->st_rdev=n->rdev;
    st->st_size=(long)n->size;
    st->st_blksize=4096;
    st->st_blocks=0;
}

static long stat_put(struct shim_call *c, long id, struct stat *st, struct appos_vnode *n, long guest) {
    long r=node_refresh(c,id,n); if(r) return r;
    stat_fill(st,n);
    return shim_guest_write(guest,st,sizeof(*st));
}

/* Who a stat of this guest path shows as owner: the host pid behind /proc/<pid>. */
static long path_target(const char *p) {
    struct proc_path t;
    return proc_path_parse(p,&t)?t.pid:0;
}

static long host_stat(struct shim_call *c, int path_arg, const char *text, int buf_arg) {
    if(!shim_id_on()) return text?host_call(c,path_arg,text,0,0):real(c);
    char alias[ALIAS_CAP];
    long a=text?proc_alias(text,alias):0;
    if(a<0) return a;
    struct stat st;
    long r=host_call(c,path_arg,a?alias:text,buf_arg,&st);
    if(r) return r;
    shim_id_owner(c,(uint32_t *)&st.st_uid,(uint32_t *)&st.st_gid,text?path_target(text):0);
    return shim_guest_write(c->args[buf_arg],&st,sizeof(st));
}

static void entry_stat(struct stat *st, const struct appos_ientry *e, uint32_t dev) {
    memset(st,0,sizeof(*st));
    st->st_dev=dev;
    st->st_ino=e->ino;
    st->st_mode=e->mode;
    st->st_nlink=S_ISDIR(e->mode)?2:1;
    st->st_uid=e->uid;
    st->st_gid=e->gid;
    st->st_size=S_ISLNK(e->mode)?(long)e->target_len:(long)e->size;
    st->st_blksize=4096;
    st->st_blocks=(long)(((uint64_t)st->st_size+4095)/4096*8);
}

static void meta_stat(struct stat *st, const struct appos_meta *m) {
    st->st_mode=m->mode;
    st->st_uid=m->uid;
    st->st_gid=m->gid;
    st->st_rdev=m->rdev;
}

/* Everything a stat of a walked path can be, but the host's own tree. */
static long view_stat(struct shim_call *c, struct view_path *v, struct stat *st, int nofollow) {
    if(v->is_link && v->node_link) {
        memset(st,0,sizeof(*st));
        stat_fill(st,&v->vn);
        st->st_size=(long)slen(v->link);
        return 0;
    }
    switch(shim_view_kind(v)) {
    case VP_NODE: {
        long r=node_refresh(c,v->node,&v->vn); if(r) return r;
        memset(st,0,sizeof(*st));
        stat_fill(st,&v->vn);
        return 0;
    }
    case VP_TREE:
        if(!v->entry) return -ENOENT;
        entry_stat(st,v->entry,v->row.dev);
        return 0;
    case VP_HOST: {
        if(!v->exists) return -ENOENT;
        long r=s4(newfstatat,AT_FDCWD_,v->text,st,nofollow?AT_SYMLINK_NOFOLLOW_:0);
        if(r) return r;
        struct appos_meta m;
        if(!shim_meta_path(v->text,&m)) { shim_view_fuse_meta(v,&m); meta_stat(st,&m); }
        else { st->st_uid=0; st->st_gid=0; }
        return 0;
    }
    case VP_NODES:
        if(!v->exists) return -ENOENT;
        memset(st,0,sizeof(*st));
        st->st_dev=v->row.dev;
        st->st_ino=v->row.id;
        st->st_mode=S_IFDIR|0755;
        st->st_nlink=2;
        st->st_blksize=4096;
        return 0;
    default:
        return 1;
    }
}

/* A host fd as the guest sees it. 1 if there is nothing to add. */
static long fd_stat(long fd, struct stat *st) {
    long r=s2(fstat,fd,st);
    if(r) return r;
    uint64_t dev=store_dev();
    if(!dev || st->st_dev!=dev) return 1;
    uint32_t row=0;
    const struct appos_ientry *e=shim_fd_entry(fd,st->st_ino,0,&row);
    if(!e) {
        char self[32], link[SHIM_EXEC_PATH];
        char *o=self;
        for(const char *t="/proc/self/fd/";*t;) *o++=*t++;
        unsigned long v=(unsigned long)fd;
        char d[12]; unsigned n=0;
        do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
        while(n) *o++=d[--n];
        *o=0;
        long len=s4(readlinkat,AT_FDCWD_,self,link,sizeof(link)-1);
        if(len>0) { link[len]=0; e=shim_fd_entry(-1,0,link,&row); }
    }
    if(e) {
        entry_stat(st,e,shim_view_row_dev(shim_current()->proc,row));
        return 0;
    }
    struct appos_meta m;
    if(shim_meta_fd(fd,&m)) return 1;
    shim_view_fd_fuse_meta(shim_current()->proc,fd,st->st_ino,&m);
    meta_stat(st,&m);
    return 0;
}

static long fstat_common(struct shim_call *c, long fd, int buf_arg) {
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(shim_fd_reserved(fd)) return -EBADF;
    if(vfd_of_fd(fd,&st,&v) && node_copy(v.slot.node,&node)) return stat_put(c,v.slot.node,&st,&node,c->args[buf_arg]);
    long r=fd_stat(fd,&st);
    if(r<0) return r;
    if(!r) return shim_guest_write(c->args[buf_arg],&st,sizeof(st));
    return host_stat(c,-1,0,buf_arg);
}

static long sys_fstat(struct shim_call *c) { return fstat_common(c,c->args[0],1); }

static int path_is_empty(long addr) {
    char first=1;
    return addr && !shim_guest_read(&first,addr,1) && !first;
}

static long stat_path(struct shim_call *c, long dirfd, int path_arg, int buf_arg, int nofollow) {
    struct view_path v;
    long r=shim_view_begin(c,dirfd,c->args[path_arg],nofollow?0:VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return host_stat(c,0,0,buf_arg);
    if(r) return r;
    struct stat st;
    r=view_stat(c,&v,&st,nofollow);
    if(r<0) return r;
    if(!r) return shim_guest_write(c->args[buf_arg],&st,sizeof(st));
    return host_stat(c,path_arg,proc_path_shape(v.text)?v.text:shim_view_host_text(&v),buf_arg);
}

static long sys_newfstatat(struct shim_call *c) {
    if((c->args[3]&AT_EMPTY_PATH_) && path_is_empty(c->args[1]))
        return fstat_common(c,c->args[0],2);
    return stat_path(c,c->args[0],1,2,(c->args[3]&AT_SYMLINK_NOFOLLOW_)!=0);
}

static long statx_put(const struct stat *st, long guest, uint32_t meta_flags) {
    struct statx x={0};
    x.stx_mask=STATX_BASIC_STATS;
    if(shim_view_on()) {
        x.stx_attributes_mask|=0x800UL|0x100000UL; /* ENCRYPTED, VERITY */
        if(meta_flags&APPOS_META_F_ENCRYPTED) x.stx_attributes|=0x800UL;
        if(meta_flags&APPOS_META_F_VERITY) x.stx_attributes|=0x100000UL;
    }
    x.stx_blksize=(uint32_t)st->st_blksize;
    x.stx_nlink=(uint32_t)st->st_nlink;
    x.stx_uid=(uint32_t)st->st_uid;
    x.stx_gid=(uint32_t)st->st_gid;
    x.stx_mode=(uint16_t)st->st_mode;
    x.stx_ino=st->st_ino;
    x.stx_size=(uint64_t)st->st_size;
    x.stx_blocks=(uint64_t)st->st_blocks;
    x.stx_rdev_major=(uint32_t)((st->st_rdev>>8)&0xfff);
    x.stx_rdev_minor=(uint32_t)((st->st_rdev&0xff)|((st->st_rdev>>12)&0xfff00));
    x.stx_dev_major=(uint32_t)((st->st_dev>>8)&0xfff);
    x.stx_dev_minor=(uint32_t)((st->st_dev&0xff)|((st->st_dev>>12)&0xfff00));
    x.stx_atime.tv_sec=(long)st->st_atime;
    x.stx_mtime.tv_sec=(long)st->st_mtime;
    x.stx_ctime.tv_sec=(long)st->st_ctime;
    return shim_guest_write(guest,&x,sizeof(x));
}

static long statx_host(struct shim_call *c, const char *text) {
    if(!shim_id_on()) return text?host_call(c,1,text,0,0):real(c);
    char alias[ALIAS_CAP];
    long a=text?proc_alias(text,alias):0;
    if(a<0) return a;
    struct statx x;
    long r=host_call(c,1,a?alias:text,4,&x);
    if(r) return r;
    shim_id_owner(c,&x.stx_uid,&x.stx_gid,text?path_target(text):0);
    return shim_guest_write(c->args[4],&x,sizeof(x));
}

static long sys_statx(struct shim_call *c) {
    long fd=c->args[0], path=c->args[1], flags=c->args[2], buf=c->args[4];
    struct stat st;
    if((flags&AT_EMPTY_PATH_) && path_is_empty(path)) {
        struct vfd v;
        struct appos_vnode node;
        if(shim_fd_reserved(fd)) return -EBADF;
        if(vfd_of_fd(fd,&st,&v) && node_copy(v.slot.node,&node)) {
            long r=node_refresh(c,v.slot.node,&node); if(r) return r;
            struct stat view;
            memset(&view,0,sizeof(view));
            stat_fill(&view,&node);
            view.st_atime=st.st_atime; view.st_mtime=st.st_mtime; view.st_ctime=st.st_ctime;
            return statx_put(&view,buf,0);
        }
        long r=fd_stat(fd,&st);
        if(r<0) return r;
        struct appos_meta m;
        uint32_t mf=shim_view_on() && !shim_meta_fd(fd,&m)?m.flags:0;
        return r?statx_host(c,0):statx_put(&st,buf,mf);
    }
    struct view_path v;
    long nofollow=flags&AT_SYMLINK_NOFOLLOW_;
    long r=shim_view_begin(c,fd,path,nofollow?0:VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return statx_host(c,0);
    if(r) return r;
    r=view_stat(c,&v,&st,nofollow!=0);
    if(r<0) return r;
    if(!r) {
        struct appos_meta m;
        uint32_t mf=shim_view_kind(&v)==VP_HOST && !shim_meta_path(v.text,&m)?m.flags:0;
        return statx_put(&st,buf,mf);
    }
    return statx_host(c,proc_path_shape(v.text)?v.text:shim_view_host_text(&v));
}

/* The real ids' question, as access asks it. */
static long access_path(struct shim_call *c, long dirfd, int arg, long mode, long flags) {
    struct view_path v;
    if(mode&~7L) return -EINVAL;
    long r=shim_view_begin(c,dirfd,c->args[arg],flags&AT_SYMLINK_NOFOLLOW_?0:VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return real(c);
    if(r) return r;
    const struct appos_cred *me=shim_id_on()?&shim_current()->cred:0;
    int effective=(flags&0x200)!=0;   /* AT_EACCESS */
    uint32_t uid, gid, fmode;
    switch(shim_view_kind(&v)) {
    case VP_NODE: {
        if(!shim_id_on()) return 0;
        long args[6]={v.node,mode,flags,0,0,0};
        return shim_service_call(c,APPOS_NR_VFD_ACCESS,args);
    }
    case VP_TREE:
        if(!v.entry) return -ENOENT;
        if(mode&2) return -EROFS;
        uid=v.entry->uid; gid=v.entry->gid; fmode=v.entry->mode;
        break;
    case VP_HOST: {
        if(!v.exists) return -ENOENT;
        if((mode&2) && (v.row.flags&APPOS_ROW_F_RDONLY)) return -EROFS;
        struct appos_meta m;
        r=shim_meta_path(v.text,&m);
        if(r) {
            if(r==-ENOENT) return r;
            struct stat st;
            r=s4(newfstatat,AT_FDCWD_,v.text,&st,AT_SYMLINK_NOFOLLOW_);
            if(r) return r;
            m.mode=st.st_mode; m.uid=0; m.gid=0;
        }
        uid=m.uid; gid=m.gid; fmode=m.mode;
        /* M7-07: FUSE without default_permissions asks the daemon, which lets anyone; only
         * exec of a file with no x bit is refused first (fuse_permission). */
        if(shim_view_fuse(&v)) return (mode&1) && !S_ISDIR(fmode) && !(fmode&0111)?-EACCES:0;
        break;
    }
    case VP_NODES:
        return v.exists?0:-ENOENT;
    default: {
        char alias[ALIAS_CAP];
        long a=proc_alias(v.text,alias);
        if(a<0) return a;
        if(a) return host_call(c,arg,alias,0,0);
        const char *text=shim_view_host_text(&v);
        return text?host_call(c,arg,text,0,0):real(c);
    }
    }
    if(!mode) return 0;
    int ok=effective?shim_view_allows(me,uid,gid,fmode,(unsigned)mode):shim_view_allows_real(me,uid,gid,fmode,(unsigned)mode);
    return ok?0:-EACCES;
}
static long sys_faccessat(struct shim_call *c) {
    return access_path(c,c->args[0],1,c->args[2],c->nr==__NR_faccessat2?c->args[3]:0);
}

/* /proc/<anything>/fd/<n>. */
static int proc_fd_number(const char *path, unsigned long *n) {
    const char *last=0;
    for(const char *p=path;*p;p++) if(starts_with(p,"/fd/")) last=p+4;
    return last && number(last,n);
}

/* Another process's fd is reachable only through its link text. "socket:[ino]" is
 * enough: every placeholder is on the one socket filesystem. */
static long link_put(const char *text, long buf, long size) {
    size_t out=slen(text);
    if(size<=0) return -EINVAL;
    if(out>(unsigned long)size) out=(unsigned long)size;
    long r=shim_guest_write(buf,text,out);
    return r?r:(long)out;
}

static char *digits_put(char *o, unsigned long v) {
    char d[24];
    unsigned n=0;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;
    return o;
}

/* The two links that spell the caller's own pid. */
static long self_link(const char *path, long buf, long size) {
    char text[64];
    char *o=digits_put(text,(unsigned long)shim_id_h2g(s0(getpid)));
    if(equal(path,"/proc/self")) return link_put(text,buf,size);
    for(const char *s="/task/";*s;) *o++=*s++;
    digits_put(o,(unsigned long)shim_id_h2g(s0(gettid)));
    return link_put(text,buf,size);
}

static int is_exe(const char *path) {
    struct proc_path p;
    return proc_path_parse(path,&p) && p.pid==s0(getpid) && equal(p.rest,"exe");
}

/* Every image but the very first has a guest name. */
long shim_vfd_exe_alias(const char *path, char *out) {
    const char *host=shim_exec_host_exe();
    size_t n=slen(host);
    if(!n || !is_exe(path)) return 0;
    memcpy(out,host,n+1);
    return 1;
}

/* A fd as a guest path, for a walk that starts there or goes through it. */
static long fd_link_text(long fd, char *out) {
    char self[32];
    char *o=self;
    for(const char *t="/proc/self/fd/";*t;) *o++=*t++;
    digits_put(o,(unsigned long)fd);
    long n=s4(readlinkat,AT_FDCWD_,self,out,SHIM_EXEC_PATH-1);
    if(n>=0) out[n]=0;
    return n;
}

long shim_vfd_dir_text(long fd, struct shim_proc *p, char *out) {
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(shim_fd_reserved(fd)) return -EBADF;
    if(vfd_of_fd(fd,&st,&v)) {
        if(!node_copy(v.slot.node,&node)) return -EBADF;
        if(!S_ISDIR(node.mode)) return -ENOTDIR;
        const char *text=node.path+node.link_off;
        size_t n=slen(text);
        memcpy(out,text,n+1);
        return (long)n;
    }
    long r=s2(fstat,fd,&st);
    if(r) return r;
    if(!S_ISDIR(st.st_mode)) return -ENOTDIR;
    char host[SHIM_EXEC_PATH];
    r=fd_link_text(fd,host);
    if(r<0) return r;
    r=shim_view_reverse(p,host,out);
    return r<0?-ENOENT:r;
}

/* /proc/self/fd/N in the middle of a path, or naming what has no host file. */
/* chmod or chown of /proc/<self>/fd/N: the kernel follows the link to the file, so for
 * a host file of a guest tree the change is its meta's (linkerconfig's fchmodat with
 * AT_SYMLINK_NOFOLLOW, which bionic does through an O_PATH fd and this path). 1 with
 * the file's host path in out; 0 for any other path, or an fd of ours or virtual. */
int shim_vfd_proc_fd_host(const char *guest, char *out) {
    struct proc_path p;
    unsigned long n;
    if(!proc_path_parse(guest,&p) || p.pid!=s0(getpid) || !starts_with(p.rest,"fd/")
       || !number(p.rest+3,&n) || shim_fd_reserved((long)n)) return 0;
    struct stat st;
    struct vfd v;
    if(vfd_of_fd((long)n,&st,&v)) return 0;
    char link[32]="/proc/self/fd/";
    char *o=digits_put(link+14,n);
    *o=0;
    long len=s4(readlinkat,AT_FDCWD_,link,out,SHIM_EXEC_PATH-1);
    if(len<=0 || out[0]!='/') return 0;
    out[len]=0;
    return 1;
}

long shim_vfd_guest_text(long fd, struct shim_proc *p, char *out, int last) {
    struct stat st;
    struct vfd v;
    if(shim_fd_reserved(fd)) return 0;
    int virt=vfd_of_fd(fd,&st,&v);
    if(last && !virt) return 0;
    long r=shim_vfd_dir_text(fd,p,out);
    return r<0?0:1;
}

/* What readlink of a host link says, once the guest may see it. */
static long link_view(long addr, long size, long fd, uint64_t ino, const char *host) {
    char text[SHIM_EXEC_PATH];
    shim_view_guest_of(shim_current()->proc,fd,ino,host,text);
    return link_put(text,addr,size);
}

static long proc_link(struct shim_call *c, int arg, struct view_path *v, long buf, long size) {
    const char *path=v->guest;
    unsigned long n;
    if(proc_fd_number(path,&n) && shim_fd_reserved((long)n)) return -ENOENT;
    if(is_exe(path) && shim_exec_guest_exe()[0]) return link_put(shim_exec_guest_exe(),buf,size);
    if(shim_id_on() && (equal(path,"/proc/self") || equal(path,"/proc/thread-self")))
        return self_link(path,buf,size);
    struct proc_path p;
    if(proc_path_parse(path,&p) && equal(p.rest,"ns/mnt")) {
        char text[64]="mnt:[";
        long ino;
        if(p.pid==s0(getpid)) ino=(long)shim_ns_inode(shim_current()->proc->ns);
        else {
            long args[6]={p.pid,1,0,0,0,0};
            ino=shim_service_call(c,APPOS_NR_NS_OPEN,args);
            if(ino<0) return ino;
        }
        char *o=digits_put(text+5,(unsigned long)ino);
        *o++=']';
        *o=0;
        return link_put(text,buf,size);
    }
    char alias[ALIAS_CAP];
    long a=proc_alias(v->text,alias);
    if(a<0) return a;
    char link[SHIM_EXEC_PATH];
    long len=s4(readlinkat,AT_FDCWD_,a?alias:v->text,link,sizeof(link)-1);
    if(len<=0) return a?host_call(c,arg,alias,0,0):shim_view_on()?host_call(c,arg,v->text,0,0):real(c);
    link[len]=0;
    struct vfd vf;
    struct appos_vnode node;
    unsigned long ino;
    const char *text=link+8;
    if(starts_with(link,"socket:[") && link[len-1]==']') {
        link[len-1]=0;
        if(number(text,&ino) && vfd_of_key(socket_dev,ino,&vf) && node_copy(vf.slot.node,&node))
            return link_put(node.path+node.link_off,buf,size);
        link[len-1]=']';
        return link_put(link,buf,size);
    }
    if(link[0]!='/') return link_put(link,buf,size);
    long fd=proc_fd_number(path,&n) && p.pid==s0(getpid)?(long)n:-1;
    struct stat st;
    uint64_t file=fd>=0 && !s2(fstat,fd,&st)?st.st_ino:0;
    return link_view(buf,size,fd,file,link);
}

static long readlink_common(struct shim_call *c, long dirfd, int arg, long buf, long size) {
    struct view_path v;
    long r=shim_view_begin(c,dirfd,c->args[arg],0,&v);
    if(r==VIEW_SKIP) return real(c);
    if(r) return r;
    if(size<=0) return -EINVAL;
    if(v.is_link) return link_put(v.link,buf,size);
    int kind=shim_view_kind(&v);
    if(kind==VP_PASS) {
        if(starts_with(v.text,"/proc/")) return proc_link(c,arg,&v,buf,size);
        const char *text=shim_view_host_text(&v);
        return text?host_call(c,arg,text,0,0):real(c);
    }
    if(kind==VP_NODE) return -EINVAL;
    return v.exists?-EINVAL:-ENOENT;
}
static long sys_readlinkat(struct shim_call *c) {
    return readlink_common(c,c->args[0],1,c->args[2],c->args[3]);
}

struct dirent64 {
    uint64_t ino;
    int64_t off;
    uint16_t reclen;
    uint8_t type;
    char name[];
} __attribute__((packed));

static int name_reserved(const char *name) {
    unsigned long v;
    return number(name,&v) && shim_fd_reserved((long)v);
}

static int ends_with(const char *s, size_t n, const char *suffix) {
    size_t k=slen(suffix);
    return n>=k && equal(s+n-k,suffix);
}

/* Only a listing that shows a number pays for finding out what it lists. */
enum { LISTS_OTHER, LISTS_FDS, LISTS_PIDS, LISTS_TIDS };
static int listing_kind(long fd) {
    char self[32]="/proc/self/fd/", *p=self+14, digits[12];
    unsigned n=0;
    unsigned long v=(unsigned long)fd;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=digits[--n];
    *p=0;
    char link[LINK_CAP];
    long len=s4(readlinkat,AT_FDCWD_,self,link,sizeof(link)-1);
    if(len<=0) return LISTS_OTHER;
    link[len]=0;
    if(equal(link,"/proc")) return LISTS_PIDS;
    if(!starts_with(link,"/proc/")) return LISTS_OTHER;
    if(ends_with(link,(size_t)len,"/task")) return LISTS_TIDS;
    return ends_with(link,(size_t)len,"/fd") || ends_with(link,(size_t)len,"/fdinfo")?LISTS_FDS:LISTS_OTHER;
}

/* Whether a listing keeps this entry. A shorter name fits in its record. */
static int dent_view(struct shim_call *c, struct dirent64 *d, int kind) {
    unsigned long v;
    if(!number(d->name,&v)) return 1;
    if(kind==LISTS_FDS) return !shim_fd_reserved((long)v);
    if(!shim_id_on()) return 1;
    if((long)v==shim_id_init_host()) {
        d->name[0]='1';
        d->name[1]=0;
        return 1;
    }
    return kind==LISTS_TIDS || shim_id_is_guest(c,(long)v);
}

static long dents_filter(struct shim_call *c, long fd, char *buf, long len) {
    int reserved=0, numbers=0;
    unsigned long v;
    for(long at=0;at<len;at+=((struct dirent64 *)(buf+at))->reclen) {
        reserved|=name_reserved(((struct dirent64 *)(buf+at))->name);
        numbers|=number(((struct dirent64 *)(buf+at))->name,&v);
    }
    if(!numbers) return len;
    int kind=listing_kind(fd);
    if(kind==LISTS_OTHER || (kind==LISTS_FDS && !reserved)) return len;
    long kept=0;
    for(long at=0;at<len;) {
        struct dirent64 *d=(struct dirent64 *)(buf+at);
        size_t size=d->reclen;
        if(dent_view(c,d,kind)) {
            for(size_t i=0;i<size;i++) buf[(size_t)kept+i]=buf[(size_t)at+i];
            kept+=(long)size;
        }
        at+=(long)size;
    }
    return kept;
}

/* The kernel fills a buffer here: the walk reads what it wrote, and another thread
 * cannot unmap this one. Fewer entries than fit is a legal answer. */
static long sys_getdents64(struct shim_call *c) {
    if(!shm) return real(c);
    char buf[DENTS_CHUNK];
    long fd=c->args[0];
    struct stat st;
    struct vfd v;
    if(vfd_of_fd(fd,&st,&v)) {
        long args[6]={v.ref,c->args[1],(long)((unsigned long)c->args[2]&0xffffffffUL),0,0,0};
        return stale_or(c,shim_service_call(c,APPOS_NR_VFD_GETDENTS,args));
    }
    unsigned long size=(unsigned long)c->args[2]&0xffffffffUL;
    if(size>sizeof(buf)) size=sizeof(buf);
    for(;;) {
        long n=s3(getdents64,fd,buf,size);
        if(n<=0) return n;
        n=dents_filter(c,fd,buf,n);
        if(!n) continue;              /* every entry was ours: 0 would read as the end */
        long r=shim_guest_write(c->args[1],buf,(size_t)n);
        return r?r:n;
    }
}

static long dup_min(long fd, long min, long cmd) {
    struct stat st;
    struct vfd v;
    if((unsigned long)min>=nofile[0] || (unsigned long)min>=SHIM_FD_BASE) return -EINVAL;
    if(vfd_of_fd(fd,&st,&v)) {
        struct appos_vnode node;
        if(node_copy(v.slot.node,&node) && (node.flags&APPOS_NODE_F_SYNC) && min<SHIM_VFD_BAND)
            min=SHIM_VFD_BAND;
    } else if(min<SHIM_VFD_BAND && shim_net_standin(fd)) min=SHIM_VFD_BAND;
    long r=s3(fcntl,fd,cmd,min);
    if(r>=0 && (unsigned long)r>=SHIM_FD_BASE) { s1(close,r); return -EMFILE; }
    return r;
}

static long sys_fcntl(struct shim_call *c) {
    long fd=c->args[0], cmd=c->args[1];
    struct stat st;
    struct vfd v;
    if(shim_fd_reserved(fd)) return -EBADF;
    if(cmd==F_DUPFD || cmd==F_DUPFD_CLOEXEC) return dup_min(fd,c->args[2],cmd);
    if(cmd==F_SETOWN) {
        long owner=(int)c->args[2];
        return s3(fcntl,fd,cmd,owner<0?-shim_id_g2h(-owner):shim_id_g2h(owner));
    }
    long r=real(c);
    if(cmd==F_GETOWN) return r<0?r>-4096?r:-shim_id_h2g(-r):shim_id_h2g(r);
    if(cmd==F_GETFL && r>=0 && vfd_of_fd(fd,&st,&v)) r=(r&~(long)O_ACCMODE)|v.slot.flags;
    return r;
}

static long sys_dup(struct shim_call *c) {
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    return dup_min(c->args[0],0,F_DUPFD);
}

static long drain(long fd, long n) {
    char sink[64];
    while(n>0) {
        long r=s6(recvfrom,fd,sink,(unsigned long)n<sizeof(sink)?(unsigned long)n:sizeof(sink),
                  MSG_DONTWAIT_,0,0);
        if(r<=0) return r;
        n-=r;
    }
    return 0;
}

/* Exact 64-bit UAPI values: do not admit a driver's entire ioctl namespace. */
static int fs_ioctl(long cmd) {
    switch((unsigned long)cmd) {
    case 0xc0506617UL: case 0xc0406618UL: case 0xc0406619UL: case 0xc080661aUL:
    case 0x800c6613UL: case 0x400c6615UL: case 0xc0096616UL: case 0x8010661bUL:
    case 0x40806685UL: case 0xc0046686UL: case 0xc0286687UL:
    case 0x80086601UL: case 0x40086602UL: case 0x801c581fUL: case 0x401c5820UL:
    case 0xc0185879UL: case 0xc020660bUL: case 0x8004587dUL: return 1;
    default: return 0;
    }
}

/* No host module syscall is ever issued. Keep the old success answer without an
 * image/identity/service; on the image the service owns the observable state. */
static long sys_module(struct shim_call *c) {
    if(!shim_id_on() || !shim_service_present() || !shim_view_on()) return 0;
    /* As in may_init_module(), permission precedes even a bad finit fd. The
     * service checks it again against the authoritative thread credential. */
    if(!(shim_current()->cred.cap_eff&(1UL<<16))) return -EPERM;
    long args[6]={0,0,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    if(c->nr==__NR_delete_module) {
        args[0]=c->args[0];args[1]=c->args[1];
        return shim_service_request(c,APPOS_NR_MOD_DELETE,args,&reply);
    }
    if(c->nr==__NR_finit_module) {
        long fd=c->args[0];
        if(shim_fd_reserved(fd)) return -EBADF;
        long fl=s3(fcntl,fd,F_GETFL,0);
        if(fl<0) return fl;
        if(fl&O_PATH_) return -EBADF;
        args[3]=c->args[1];args[4]=c->args[2];reply.send_fd=(int)fd;
    } else {
        args[0]=1;args[1]=c->args[0];args[2]=c->args[1];args[3]=c->args[2];
    }
    return shim_service_request(c,APPOS_NR_MOD_LOAD,args,&reply);
}

/* A SYNC node answers read and write, and its socket holds none of its bytes: the
 * kernel would splice from the socket, which reads as an empty file (busybox cat of
 * /proc/mounts). -EINVAL is what a file without splice support gives, /proc's own on
 * 4.19, and every copier falls back to read and write on it. */
static long sys_splice_family(struct shim_call *c) {
    int a=0, b=1;
    if(c->nr!=__NR_sendfile) b=2;
    long fds[2]={c->args[a],c->args[b]};
    for(int i=0;i<2;i++) if(shim_fd_reserved(fds[i])) return -EBADF;
    for(int i=0;i<2;i++) if((unsigned long)fds[i]>=SHIM_VFD_BAND && (unsigned long)fds[i]<SHIM_FD_BASE) return -EINVAL;
    return real(c);
}

/* The guest's keys are the instance's (proto.h, Keys). Without one, the host's. */
static long sys_keys(struct shim_call *c) {
    if(!shim_id_on() || !shim_service_present() || !shim_view_on()) return real(c);
    long nr=c->nr==__NR_add_key?APPOS_NR_KEY_ADD:c->nr==__NR_keyctl?APPOS_NR_KEY_CTL:APPOS_NR_KEY_REQUEST;
    long args[6]={c->args[0],c->args[1],c->args[2],c->args[3],c->args[4],0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,nr,args,&reply);
}

/* The instance is the machine. Without it, the host answers as it always did. */
static long sys_reboot(struct shim_call *c) {
    if(!shim_id_on() || !shim_service_present() || !shim_view_on()) return real(c);
    long args[6]={c->args[0],c->args[1],c->args[2],c->args[3],0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,APPOS_NR_REBOOT,args,&reply);
}

/* M3-16. BINDER_WRITE_READ starts by reading its struct binder_write_read and then the
 * write buffer it names: both go with the request (proto.h, Preload), so a call costs
 * no MEM_READ for them. bwr is the caller's, and holds the copy until the request is
 * sent. An unreadable argument preloads nothing and the service finds the fault. */
#define BINDER_WRITE_READ_ 0xc0306201U
static void binder_preload(struct shim_reply *reply, uint32_t cmd, long arg, uint64_t bwr[6]) {
    if(cmd!=BINDER_WRITE_READ_ || shim_guest_read(bwr,arg,6*sizeof(bwr[0]))) return;
    reply->pre[0]=(struct shim_preload){arg,6*sizeof(bwr[0]),bwr};
    reply->npre=1;
    uint64_t size=bwr[0], consumed=bwr[1], buffer=bwr[2];
    if(consumed>=size) return;
    uint64_t n=size-consumed, room=APPOS_PRELOAD_CAP-6*sizeof(bwr[0]);
    reply->pre[1]=(struct shim_preload){(long)(buffer+consumed),n<room?n:room,0};
    reply->npre=2;
}

static long sys_ioctl(struct shim_call *c) {
    long fd=c->args[0], cmd=c->args[1];
    struct stat st;
    struct vfd v;
    if(shim_fd_reserved(fd)) return -EBADF;
    /* The kernel answers these for every file before any driver sees them. */
    if(cmd==FIOCLEX_ || cmd==FIONCLEX_ || cmd==FIONBIO_ || cmd==FIOASYNC_) return real(c);
    if(!vfd_of_fd(fd,&st,&v)) {
        long net;
        if(shim_net_ioctl(c,&net)) return net;
        if(!shim_view_on()) return real(c);
        if(fs_ioctl(cmd)) {
            long fl=s3(fcntl,fd,F_GETFL,0);
            if(fl<0) return fl;
            if(fl&O_PATH_) return -EBADF;
            long args[6]={cmd,c->args[2],fl,0,0,0};
            struct shim_reply reply={.send_fd=(int)fd,.recv_fd=-1};
            return shim_service_request(c,APPOS_NR_FS_IOCTL,args,&reply);
        }
        /* A file or directory here is the host's f2fs, which the guest sees as ext4, tmpfs
         * or the image: the host's own answers (f2fs ioctls, xperm's -EACCES) are none of
         * these. Only what every regular file answers reaches it. */
        if(!s2(fstat,fd,&st) && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)))
            return cmd==FIONREAD_ || cmd==FIGETBSZ_?real(c):-ENOTTY;
        return real(c);
    }
    long args[6]={v.ref,cmd,c->args[2],s3(fcntl,fd,F_GETFL,0),0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    uint64_t bwr[6];
    binder_preload(&reply,(uint32_t)cmd,c->args[2],bwr);
    long r=shim_service_request(c,APPOS_NR_VFD_IOCTL,args,&reply);
    if(reply.flags&APPOS_RESULT_DRAIN) drain(fd,reply.args[0]);
    return stale_or(c,r);
}

/* A parked fd, as the next fd the guest has: what a kernel's fd install gives it. */
long shim_vfd_install(long parked) {
    long fd=s3(fcntl,parked,F_DUPFD_CLOEXEC,0);
    s1(close,parked);
    if(fd<0) return fd;
    if((unsigned long)fd<nofile[0]) return fd;
    s1(close,fd);
    return -EMFILE;
}

static long sys_mmap(struct shim_call *c) {
    long flags=c->args[3], fd=c->args[4];
    struct stat st;
    struct vfd v;
    if(flags&MAP_ANONYMOUS) return real(c);
    if(shim_fd_reserved(fd)) return -EBADF;
    if(!vfd_of_fd(fd,&st,&v)) {
        long r=real(c);
        if(!bad(r)) shim_patch_mapped(fd,(unsigned long)r,(unsigned long)c->args[1],c->args[2],c->args[5]);
        return r;
    }
    long args[6]={v.ref,c->args[1],c->args[2],flags,c->args[5],0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-2};
    long r=shim_service_request(c,APPOS_NR_VFD_MMAP,args,&reply);
    if(r<0 || reply.recv_fd<0) {
        if(reply.recv_fd>=0) s1(close,reply.recv_fd);
        return stale_or(c,r<0?r:-EIO);
    }
    r=s6(mmap,c->args[0],c->args[1],reply.args[1],reply.args[2],reply.recv_fd,reply.args[0]);
    s1(close,reply.recv_fd);
    if(!bad(r) && (reply.flags&APPOS_RESULT_DONTFORK)) {
        long d=s3(madvise,r,c->args[1],MADV_DONTFORK_);
        if(d) { s2(munmap,r,c->args[1]); return d; }
    }
    if(!bad(r) && (reply.flags&APPOS_RESULT_NOTIFY)) {
        long note[6]={v.ref,r,0,0,0,0};
        struct shim_reply none={.send_fd=-1,.recv_fd=-1};
        shim_service_request(c,APPOS_NR_VFD_MAPPED,note,&none);
    }
    return r;
}

/* Reached only for fds in the band. A guest may park an ordinary fd there itself. */
static long sys_rw(struct shim_call *c) {
    long fd=c->args[0], nr=c->nr, kind, pos=-1;
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(shim_fd_reserved(fd)) return -EBADF;
    if(!vfd_of_fd(fd,&st,&v) || !node_copy(v.slot.node,&node) ||
       !(node.flags&APPOS_NODE_F_SYNC)) {
        if((nr==__NR_write || nr==__NR_writev) && shim_view_on() && shim_nl_fd(fd)) return shim_nl_write(c);
        return real(c);
    }
    if(nr==__NR_read) kind=APPOS_NR_VFD_READ;
    else if(nr==__NR_write) kind=APPOS_NR_VFD_WRITE;
    else if(nr==__NR_pread64) { kind=APPOS_NR_VFD_READ; pos=c->args[3]; }
    else if(nr==__NR_pwrite64) { kind=APPOS_NR_VFD_WRITE; pos=c->args[3]; }
    else if(nr==__NR_readv) kind=APPOS_NR_VFD_READV;
    else if(nr==__NR_writev) kind=APPOS_NR_VFD_WRITEV;
    else if(nr==__NR_preadv || nr==__NR_preadv2) { kind=APPOS_NR_VFD_READV; pos=c->args[3]; }
    else { kind=APPOS_NR_VFD_WRITEV; pos=c->args[3]; }
    /* preadv2 alone may name the file offset; the rest must not go below zero. */
    if(pos<0 && nr!=__NR_read && nr!=__NR_write && nr!=__NR_readv && nr!=__NR_writev &&
       !((nr==__NR_preadv2 || nr==__NR_pwritev2) && pos==-1)) return -EINVAL;
    /* args[5]: a write that changes who the caller is stores it there (SEC_ATTR). */
    long args[6]={v.ref,c->args[1],c->args[2],pos,0,(long)&shim_current()->cred};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,kind,args,&reply);
    /* M4-01: a read can take a level down as an ioctl can (evdev's emptied queue). */
    if(reply.flags&APPOS_RESULT_DRAIN) drain(fd,reply.args[0]);
    return stale_or(c,r);
}

static long sys_lseek(struct shim_call *c) {
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(!vfd_of_fd(c->args[0],&st,&v) || !node_copy(v.slot.node,&node) ||
       !(node.flags&APPOS_NODE_F_SYNC)) return real(c);
    long args[6]={v.ref,c->args[1],c->args[2],0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return stale_or(c,shim_service_request(c,APPOS_NR_VFD_LSEEK,args,&reply));
}

/* A synced node's placeholder is no file to sync, and fsync of it says EINVAL. The
 * kernel's block devices sync (blkdev_fsync): vold's encrypt_inplace ends on one. Other
 * devices answer as theirs without an fsync do. */
static long sys_fsync(struct shim_call *c) {
    struct stat st;
    struct vfd v;
    struct appos_vnode node;
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(!vfd_of_fd(c->args[0],&st,&v) || !node_copy(v.slot.node,&node) ||
       !(node.flags&APPOS_NODE_F_SYNC)) return real(c);
    return S_ISBLK(node.mode)?0:-EINVAL;
}

/* The real limit stays above the reserved range: lowering it would stop the shim's
 * own dups into the band. So the guest's limit is a number it reads back, with the
 * one effect that matters kept, F_DUPFD above it fails. The real limit also keeps
 * a guest from reaching it by opening files, which nothing depends on. */
static long nofile_swap(struct shim_call *c, long pid, long next, long old) {
    unsigned long value[2]={0,0}, was[2]={nofile[0],nofile[1]};
    if(next) {
        if(shim_guest_read(value,next,sizeof(value))) return -EFAULT;
        if(value[0]>value[1]) return -EINVAL;
    }
    long me=s0(getpid), host=pid?shim_id_g2h(pid):me;
    /* The service holds every process's view, so it crosses exec, and another process
     * can read it. A write from outside reaches this process's own F_DUPFD check at
     * its next call here. */
    if(shim_id_on()) {
        long args[6]={host==me?0:host,next!=0,(long)value[0],(long)value[1],0,0};
        struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
        long r=shim_service_request(c,APPOS_NR_ID_NOFILE,args,&reply);
        if(r) return r;
        was[0]=(unsigned long)reply.args[0];
        was[1]=(unsigned long)reply.args[1];
    }
    if(old && shim_guest_write(old,was,sizeof(was))) return -EFAULT;
    if(host==me) {
        nofile[0]=next?value[0]:was[0];
        nofile[1]=next?value[1]:was[1];
    }
    return 0;
}
void shim_vfd_nofile(unsigned long cur, unsigned long max) { nofile[0]=cur; nofile[1]=max; }

/* RLIMIT_MEMLOCK, RLIMIT_NICE, RLIMIT_RTPRIO: init raises them for services (bpfloader's
 * memlock of 1 GiB, rtprio for audio), which the guest's root may and the App may not
 * past the host's hard limit. Raised past it with CAP_SYS_RESOURCE, the limit goes as
 * far as the host allows and the call succeeds; what reads back is the host's.
 * Everything else is the host's answer. */
#define RLIMIT_MEMLOCK_ 8
#define RLIMIT_NICE_ 13
#define RLIMIT_RTPRIO_ 14
#define CAP_SYS_RESOURCE_ 24
static long raise_rlimit(long host, long res, long next, long old) {
    long r=sc(__NR_prlimit64,host,res,next,old,0,0);
    if(r!=-EPERM || !next || !shim_id_on() || !(shim_current()->cred.cap_eff&(1UL<<CAP_SYS_RESOURCE_)))
        return r;
    unsigned long want[2], have[2];
    if(shim_guest_read(want,next,sizeof(want))) return -EFAULT;
    long g=s4(prlimit64,host,res,0,have);
    if(g) return g;
    if(want[1]>have[1]) want[1]=have[1];
    if(want[0]>want[1]) want[0]=want[1];
    unsigned long was[2];
    r=s4(prlimit64,host,res,want,was);
    if(r) return r;
    if(old && shim_guest_write(old,was,sizeof(was))) return -EFAULT;
    return 0;
}
static int raised(long res) { return res==RLIMIT_MEMLOCK_ || res==RLIMIT_NICE_ || res==RLIMIT_RTPRIO_; }

/* Other resources get here only for pid 1, by the identity filter. */
static long sys_prlimit64(struct shim_call *c) {
    long res=(int)c->args[1];
    if(raised(res)) return raise_rlimit(c->args[0]?shim_id_g2h((int)c->args[0]):0,res,c->args[2],c->args[3]);
    if(res!=RLIMIT_NOFILE) return shim_sys_pid_args(c);
    return nofile_swap(c,(int)c->args[0],c->args[2],c->args[3]);
}
#ifdef __NR_getrlimit
static long sys_getrlimit(struct shim_call *c) { return nofile_swap(c,0,0,c->args[1]); }
static long sys_setrlimit(struct shim_call *c) {
    if(raised((int)c->args[0])) return raise_rlimit(0,(int)c->args[0],c->args[1],0);
    return nofile_swap(c,0,c->args[1],0);
}
#endif

/* The service gets walked paths: a link or a cwd is the guest's, and only here is that
 * known. A target that does not exist counts only on the image: with no image, the
 * host's tree has no say in what a guest may mount on. */
static long sys_mount(struct shim_call *c) {
    if(!shim_id_on()) return -EPERM;
    long flags=c->args[3];
    if((flags&0xffff0000L)==0xc0ed0000L) flags&=~0xffff0000L;
    static const long PATH_SOURCE=4096|8192;   /* MS_BIND, MS_MOVE */
    struct view_path v;
    char text[2*SHIM_EXEC_PATH];
    long r=shim_view_begin(c,AT_FDCWD_,c->args[1],VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return -EINVAL;
    if(r) return r;
    if(shim_view_on() && !v.exists) return -ENOENT;
    size_t n=v.guest_len;
    memcpy(text,v.guest,n+1);
    size_t size=n+1;
    long source=c->args[0];
    text[size]=0;
    if(source && (flags&PATH_SOURCE)) {
        r=shim_view_begin(c,AT_FDCWD_,source,VIEW_FOLLOW,&v);
        if(r==VIEW_SKIP) return -EINVAL;
        if(r) return r;
        if(shim_view_on() && !v.exists) return -ENOENT;
        memcpy(text+size,v.guest,v.guest_len+1);
        size+=v.guest_len;
    } else if(source) {
        /* A device, by whatever name. Its text may also be no path at all. */
        r=shim_view_begin(c,AT_FDCWD_,source,VIEW_FOLLOW,&v);
        if(r==0) {
            memcpy(text+size,v.guest,v.guest_len+1);
            size+=v.guest_len;
        }
    }
    size++;
    long args[6]={(long)text,(long)size,source,c->args[2],flags,c->args[4]};
    return shim_service_call(c,APPOS_NR_MNT_MOUNT,args);
}

static long sys_umount2(struct shim_call *c) {
    if(!shim_id_on()) return -EPERM;
    struct view_path v;
    long flags=c->args[1];
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],flags&8?0:VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return -EINVAL;
    if(r) return r;
    long args[6]={(long)v.guest,(long)v.guest_len,flags,0,0,0};
    return shim_service_call(c,APPOS_NR_MNT_UMOUNT,args);
}

#ifdef __NR_open
static long sys_open(struct shim_call *c) { return open_path(c,AT_FDCWD_,0,c->args[1]); }
static long sys_stat(struct shim_call *c) { return stat_path(c,AT_FDCWD_,0,1,c->nr==__NR_lstat); }
static long sys_access(struct shim_call *c) { return access_path(c,AT_FDCWD_,0,c->args[1],0); }
static long sys_readlink(struct shim_call *c) { return readlink_common(c,AT_FDCWD_,0,c->args[1],c->args[2]); }
#endif

static const struct { long nr; shim_fast_fn fn; } handlers[]={
    {__NR_openat,sys_openat},
    {__NR_fstat,sys_fstat},
    {__NR_fsync,sys_fsync},{__NR_fdatasync,sys_fsync},
    {__NR_newfstatat,sys_newfstatat},
    {__NR_statx,sys_statx},
    {__NR_faccessat,sys_faccessat},
    {__NR_faccessat2,sys_faccessat},
    {__NR_readlinkat,sys_readlinkat},
    {__NR_getdents64,sys_getdents64},
    {__NR_ioctl,sys_ioctl},
    {__NR_init_module,sys_module},
    {__NR_finit_module,sys_module},
    {__NR_delete_module,sys_module},
    {__NR_reboot,sys_reboot},
    {__NR_add_key,sys_keys},{__NR_keyctl,sys_keys},{__NR_request_key,sys_keys},
    {__NR_sendfile,sys_splice_family},
    {__NR_splice,sys_splice_family},
    {__NR_copy_file_range,sys_splice_family},
    {__NR_mmap,sys_mmap},
    {__NR_fcntl,sys_fcntl},
    {__NR_dup,sys_dup},
    {__NR_read,sys_rw},
    {__NR_write,sys_rw},
    {__NR_pread64,sys_rw},
    {__NR_pwrite64,sys_rw},
    {__NR_readv,sys_rw},
    {__NR_writev,sys_rw},
    {__NR_preadv,sys_rw},
    {__NR_pwritev,sys_rw},
    {__NR_preadv2,sys_rw},
    {__NR_pwritev2,sys_rw},
    {__NR_lseek,sys_lseek},
    {__NR_prlimit64,sys_prlimit64},
    {__NR_mount,sys_mount},
    {__NR_umount2,sys_umount2},
#ifdef __NR_getrlimit
    {__NR_getrlimit,sys_getrlimit},
    {__NR_setrlimit,sys_setrlimit},
#endif
#ifdef __NR_open
    {__NR_open,sys_open},
    {__NR_stat,sys_stat},
    {__NR_lstat,sys_stat},
    {__NR_access,sys_access},
    {__NR_readlink,sys_readlink},
#endif
};

void shim_vfd_arm(void) {
    for(unsigned i=0;i<sizeof(handlers)/sizeof(handlers[0]);i++)
        shim_set_fast((unsigned)handlers[i].nr,handlers[i].fn);
    shim_fsops_arm();
    shim_bpf_arm();
    shim_net_arm();
}
