/* The guest's execve.
 *
 * Only the loader is ever exec'd for real. A real exec of the target would leave the
 * shim behind, so the target is checked here, the real execve runs on the loader, and
 * the new image maps the target itself (main.c). That gives two halves around one
 * commit point, the real execve:
 *
 *   Before it, in the trap handler: everything that can fail. Path, permissions,
 *   script lines, ELF headers, the interpreter. Each failure returns to the guest with
 *   nothing changed. Temporary fds stay in the reserved range, so the guest's table
 *   never shows them. The kernel does what is left: argv and envp are its to read, in
 *   this order of guest pointers, which makes -EFAULT and -E2BIG exact and free.
 *
 *   After it, in the new image: nothing may fail but what cannot be foreseen, and that
 *   ends the process the way the kernel ends one, with SIGSEGV.
 *
 * Why the real exec carries the guest's own argv and envp: /proc/self/cmdline and
 * environ then need no projection, and the guest's table reaches the kernel's limits
 * instead of a copy of them.
 *
 * What the kernel cannot carry goes in a memfd at SHIM_FD_EXEC_STATE, and the checked
 * files stay open at SHIM_FD_EXEC_FILE and SHIM_FD_EXEC_INTERP, so what the guest named
 * is what gets mapped, whatever happens to its path meanwhile. Environment variables
 * would be the guest's to see and its to lose.
 *
 * Signals. The real mask is all-ones across the commit, and the new image opens it to
 * the guest's view as its last step before the guest. Nothing the guest could see runs
 * between: a signal sent during exec stays pending, and meets the guest's mask and
 * default dispositions, as it would in the kernel. A SIGSYS in the gap would meet no
 * handler at all. What the guest can see of the mask at the trap is uc_sigmask, not the
 * handler's blocked set, so exec from a guest handler carries that handler's mask, and
 * never the shim's.
 *
 * Two threads may exec at once, and the slots are per fd table. exec_lock is held from
 * the first check to the end of a failed commit. A vfork child has its own table, so
 * it stays out of a lock its parent's other threads may hold, and that it could never
 * release once it stops sharing memory. A fork copies the lock: exec_forked.
 *
 * Credentials are not in the memfd: the service is their only source, and it hands them
 * to the new image at attach. Asking it here (shim_id_exec_prepare) is also what
 * registers a vfork child in time.
 */
#include "shim/internal.h"
#include "elfload/elfload.h"
#include <linux/stat.h>

#define O_PATH_ 010000000
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define MFD_CLOEXEC_ 1U
#define MFD_ALLOW_SEALING_ 2U
#define F_ADD_SEALS_ 1033
#define SEALS_ALL 0xf                 /* seal, shrink, grow, write */
#define PR_SET_NAME_ 15
#define SCRIPT_BUF 256U               /* what the kernel reads of a file's head */
#define SCRIPT_DEPTH 6U               /* files a chain may read before -ELOOP */
#define ARGV_CAP (1UL<<20)            /* past any argv the kernel would take */
#define AUX_WORDS 128U

_Static_assert(sizeof(struct shim_exec_state)<SHIM_ALTSTACK_SIZE/3, "exec job fits the altstack");

static char root_dir[SHIM_EXEC_PATH];
static char host_exe[SHIM_EXEC_PATH];
static char guest_exe[SHIM_EXEC_PATH];
static unsigned long saved_aux[AUX_WORDS];
static size_t saved_aux_size;
static int exec_lock;
static struct shim_exec_state arrived;

static int has_prefix(const char *s, const char *prefix) {
    while(*prefix) if(*s++!=*prefix++) return 0;
    return 1;
}
static long text_put(char *out, const char *s) {
    size_t n=slen(s);
    if(n>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    memcpy(out,s,n+1);
    return 0;
}
static char *digits_put(char *o, unsigned long v) {
    char d[24];
    unsigned n=0;
    do { d[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;
    return o;
}
static void fd_path(char *out, long fd) {
    memcpy(out,"/proc/self/fd/",14);
    digits_put(out+14,(unsigned long)fd);
}
static long fd_link(long fd, char *out) {
    char path[40];
    fd_path(path,fd);
    long n=s4(readlinkat,AT_FDCWD_,path,out,SHIM_EXEC_PATH-1);
    if(n<0) return n;
    out[n]=0;
    return 0;
}

const char *shim_exec_guest_exe(void) { return guest_exe; }
const char *shim_exec_host_exe(void) { return host_exe; }
const unsigned long *shim_exec_auxv(size_t *size) { *size=saved_aux_size; return saved_aux; }

/* With no image and no mount in the way: an absolute path is under the instance root,
 * except the one tree the guest shares with the host. A relative path follows a cwd
 * that is already a host directory. Everything else is the walk's. */
long shim_resolve(const char *guest, char *out) {
    if(guest[0]!='/' || !root_dir[0]) return text_put(out,guest);
    if(has_prefix(guest,"/proc/")) return text_put(out,guest);
    size_t a=slen(root_dir), b=slen(guest);
    if(a+b>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    memcpy(out,root_dir,a);
    memcpy(out+a,guest,b+1);
    return 0;
}

/* Relative roots stop meaning anything once the guest calls chdir. */
static long root_set(const char *root) {
    root_dir[0]=0;
    if(!root[0]) return 0;
    long fd=openfile(root,O_PATH_|O_DIRECTORY|O_CLOEXEC,0);
    if(fd<0) return fd;
    long r=fd_link(fd,root_dir);
    s1(close,fd);
    return r;
}

struct exec_job {
    struct shim_exec_state st;
    long fd, interp;
    struct stat file;
    struct shim_exec_file seen;           /* the target, as the guest sees it */
    const char *head[2*SCRIPT_DEPTH+1];   /* what scripts put before the guest's argv */
    unsigned heads;
    char script[SCRIPT_DEPTH][SCRIPT_BUF];
    char *const *argv;
    char *empty[2];
    unsigned long *table;
    size_t table_size;
};

static void job_init(struct exec_job *j) {
    j->fd=j->interp=-1;
    j->heads=0;
    j->table=0;
    j->table_size=0;
}
static void job_end(struct exec_job *j, struct shim_thread *self) {
    if(j->fd>=0) s1(close,j->fd);
    if(j->interp>=0) s1(close,j->interp);
    if(j->table) s2(munmap,j->table,j->table_size);
    if(self) self->exec_table=0;
}

#define CAP_REVISION_MASK 0xff000000U
#define CAP_EFFECTIVE 1U
#define CAP_XATTR "security.capability"
#define LABEL_XATTR "security.selinux"

static uint32_t le32(const char *p) {
    const unsigned char *u=(const unsigned char *)p;
    return (uint32_t)u[0]|(uint32_t)u[1]<<8|(uint32_t)u[2]<<16|(uint32_t)u[3]<<24;
}

/* vfs_cap_data: magic_etc, then (permitted, inheritable) for each 32 bits of the set. */
static void caps_parse(struct shim_exec_file *f, const char *value, long n) {
    if(n<12) return;
    uint32_t magic=le32(value);
    if(magic&CAP_REVISION_MASK && (magic&CAP_REVISION_MASK)!=0x02000000U &&
       (magic&CAP_REVISION_MASK)!=0x01000000U && (magic&CAP_REVISION_MASK)!=0x03000000U) return;
    f->has_caps=1;
    f->caps_effective=(magic&CAP_EFFECTIVE)!=0;
    f->caps_prm=le32(value+4);
    f->caps_inh=le32(value+8);
    if(n>=20) {
        f->caps_prm|=(uint64_t)le32(value+12)<<32;
        f->caps_inh|=(uint64_t)le32(value+16)<<32;
    }
}

static long host_park(const char *path, long extra) {
    shim_fd_lock();
    long fd=s4(openat,AT_FDCWD_,path,O_RDONLY|O_NONBLOCK|O_NOCTTY|O_CLOEXEC|extra,0);
    if(fd>=0) fd=shim_fd_park(fd);
    shim_fd_unlock();
    return fd;
}

/* The walked way. VIEW_SKIP: the path stays on the host's own root. */
static long open_view(const struct view_ctx *x, long dirfd, const char *path, long at_flags,
                      struct shim_exec_file *f, char *guest) {
    static const unsigned how[2]={VIEW_FOLLOW,0};
    if(!shim_shm || (path[0]!='/' && !shim_view_on())) return VIEW_SKIP;
    struct view_path v;
    size_t n=slen(path);
    memcpy(v.rest,path,n+1);
    long r=shim_view_walk(x,dirfd,how[(at_flags&AT_SYMLINK_NOFOLLOW_)!=0],&v);
    if(r) return r;
    int kind=shim_view_kind(&v);
    if(kind==VP_PASS) return VIEW_SKIP;
    if(kind==VP_NODES) return -ENOENT;
    if(kind==VP_NODE) return -EACCES;
    if(!v.exists) return -ENOENT;
    if(v.is_link) return -ELOOP;
    if(v.row.flags&APPOS_ROW_F_NOEXEC) return -EACCES;
    long fd;
    f->viewed=1;
    if(kind==VP_TREE) {
        const struct appos_ientry *e=v.entry;
        char blob[SHIM_EXEC_PATH];
        if(S_ISDIR(e->mode)) return -EACCES;
        f->mode=e->mode; f->uid=e->uid; f->gid=e->gid;
        const char *value;
        long len=shim_ientry_xattr(e,CAP_XATTR,&value);
        if(len>0) caps_parse(f,value,len);
        len=shim_ientry_xattr(e,LABEL_XATTR,&value);
        if(len>0 && len<=SHIM_LABEL) { memcpy(f->label,value,(size_t)len); f->label_len=len; }
        r=shim_blob_path(e,blob);
        if(r) return r;
        fd=host_park(blob,0);
        if(fd==-ENOENT) fd=-EIO;
    } else {
        struct appos_meta m;
        char caps[32];
        r=shim_meta_path(v.text,&m);
        fd=host_park(v.text,0);
        if(fd<0) return fd==-ENXIO?-EACCES:fd;
        if(!r) { f->mode=m.mode; f->uid=m.uid; f->gid=m.gid; }
        else {
            struct stat st;
            if(!s2(fstat,fd,&st)) { f->mode=st.st_mode; f->uid=0; f->gid=0; }
        }
        long len=s4(fgetxattr,fd,APPOS_XATTR_PREFIX CAP_XATTR,caps,sizeof(caps));
        if(len>0) caps_parse(f,caps,len);
        len=s4(fgetxattr,fd,APPOS_XATTR_PREFIX LABEL_XATTR,f->label,SHIM_LABEL);
        if(len>0) f->label_len=len;
    }
    if(v.row.flags&APPOS_ROW_F_NOSUID) { f->mode&=~(uint32_t)(S_ISUID|S_ISGID); f->has_caps=0; }
    if(fd>=0 && guest) memcpy(guest,v.guest,v.guest_len+1);
    return fd;
}

static long open_target(const struct view_ctx *x, long dirfd, const char *path, long at_flags,
                        struct shim_exec_file *f, char *guest) {
    char host[SHIM_EXEC_PATH];
    const char *name=host;
    long base=dirfd, extra=at_flags&AT_SYMLINK_NOFOLLOW_?O_NOFOLLOW:0, r;
    if(path[0]!='/' && dirfd!=AT_FDCWD_ && shim_fd_reserved(dirfd)) return -EBADF;
    *f=(struct shim_exec_file){0};
    if(path[0]) {
        r=shim_vfd_exe_alias(path,host);
        if(!r) {
            r=open_view(x,dirfd,path,at_flags,f,guest);
            if(r!=VIEW_SKIP) return r;
            r=0;
        }
    }
    if(!path[0]) {
        /* Through /proc for an O_PATH or write-only fd, which pread would refuse. */
        r=s3(fcntl,dirfd,F_GETFD,0);
        if(r<0) return r;
        fd_path(host,dirfd);
        base=AT_FDCWD_;
        extra=0;
    } else {
        r=shim_vfd_exe_alias(path,host);
        if(!r) r=shim_resolve(path,host);
        else r=r>0?0:r;
        if(r) return r;
        if(path[0]=='/') base=AT_FDCWD_;
    }
    /* O_NONBLOCK: a FIFO is refused below, it must not stop the handler first. */
    shim_fd_lock();
    long fd=s4(openat,base,name,O_RDONLY|O_NONBLOCK|O_NOCTTY|O_CLOEXEC|extra,0);
    if(fd>=0) fd=shim_fd_park(fd);
    shim_fd_unlock();
    return fd==-ENXIO?-EACCES:fd;     /* a socket, which exec refuses by type */
}

/* The mode bits are the guest's question, its groups and capabilities too. On the host's
 * own root the host answers path search as the App, and files the App owns read as the
 * caller's, so its class is usually the owner's. */
static long file_check(struct shim_call *c, long fd, struct stat *st, const struct appos_cred *me,
                       struct shim_exec_file *f) {
    long r=s2(fstat,fd,st);
    if(r) return r;
    if(f->viewed) {
        st->st_mode=f->mode;
        st->st_uid=f->uid;
        st->st_gid=f->gid;
    } else {
        f->mode=st->st_mode;
        f->uid=(uint32_t)st->st_uid;
        f->gid=(uint32_t)st->st_gid;
    }
    if((st->st_mode&S_IFMT)!=S_IFREG || !(st->st_mode&0111)) return -EACCES;
    if(!me) return 0;
    uint32_t uid=f->uid, gid=f->gid;
    if(!f->viewed) shim_id_owner(c,&uid,&gid,0);
    return shim_view_allows(me,uid,gid,st->st_mode,1)?0:-EACCES;
}

static int blank(char c) { return c==' ' || c=='\t'; }

/* buf is SCRIPT_BUF bytes, NUL-padded. A path the buffer may have cut must not run, so
 * without a newline the name has to end before the buffer does. */
static long script_parse(char *buf, char **name, char **arg) {
    char *end=buf+SCRIPT_BUF-1, *line=buf;
    while(line<end+1 && *line!='\n') line++;
    if(line==end+1) {
        char *p=buf+2;
        while(p<end && blank(*p)) p++;
        while(p<end && *p && !blank(*p)) p++;
        if(p>=end) return -ENOEXEC;
        line=end;
    }
    while(line>buf+2 && blank(line[-1])) line--;
    char *p=buf+2;
    while(p<line && blank(*p)) p++;
    if(p>=line || !*p) return -ENOEXEC;
    *name=p;
    *arg=0;
    while(p<line && *p && !blank(*p)) p++;
    if(p<line && *p) {
        char *a=p+1;
        while(a<line && blank(*a)) a++;
        if(a<line) *arg=a;
    }
    *p=0;
    *line=0;
    return 0;
}

/* The script's interpreter, its one argument, and the script's own name replace argv[0]
 * of whatever came before. The strings stay where they are until the kernel copies. */
static void head_push(struct exec_job *j, const char *name, const char *arg, const char *self) {
    unsigned add=arg?3:2, keep=j->heads?j->heads-1:0;
    for(unsigned i=keep;i;i--) j->head[add+i-1]=j->head[i];
    j->head[0]=name;
    if(arg) j->head[1]=arg;
    j->head[add-1]=self;
    j->heads=add+keep;
}

/* The kernel adds an empty argv[0] where the guest gave none; 4.19 would not. */
static long table_build(struct exec_job *j, struct shim_thread *self, long guest) {
    unsigned long first=0;
    if(guest && shim_guest_read(&first,guest,8)) return -EFAULT;
    if(!j->heads) {
        j->empty[0]="";
        j->empty[1]=0;
        j->argv=first?(char *const *)guest:j->empty;
        return 0;
    }
    unsigned long rest=0;
    while(first && rest<ARGV_CAP) {
        unsigned long batch[64];
        size_t n=64-(((unsigned long)guest+8*(rest+1))>>3&63);
        if(shim_guest_read(batch,guest+8*(long)(rest+1),n*8)) return -EFAULT;
        unsigned long i=0;
        while(i<n && batch[i]) i++;
        rest+=i;
        if(i<n) break;
    }
    if(rest>=ARGV_CAP) return -E2BIG;
    size_t size=((j->heads+rest+1)*8+PAGE-1)&~(PAGE-1);
    unsigned long *t=mapmem(size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    if(bad((long)t)) return (long)t;
    j->table=t;
    j->table_size=size;
    /* A vfork child's image ends with the parent keeping this mapping. */
    if(self) { self->exec_table=t; self->exec_table_size=size; }
    for(unsigned i=0;i<j->heads;i++) t[i]=(unsigned long)j->head[i];
    if(rest && shim_guest_read(t+j->heads,guest+8,rest*8)) return -EFAULT;
    j->argv=(char *const *)t;
    return 0;
}

static long elf_prepare(struct exec_job *j, struct shim_call *c, const struct view_ctx *x) {
    struct elf_check check;
    long r=elf_check_exe(j->fd,&check);
    if(r || !check.interp[0]) return r;
    struct shim_exec_file f;
    j->interp=open_target(x,AT_FDCWD_,check.interp,0,&f,0);
    if(j->interp<0) return j->interp;
    struct stat st;
    r=file_check(c,j->interp,&st,x->me,&f);
    if(r) return r;
    r=elf_check_interp(j->interp,&check);
    if(!r) j->st.flags|=SHIM_EXEC_F_INTERP;
    return r;
}

#ifdef APPOS_TEST
/* The test binary execs itself to run the next stage: a loader cannot load a loader,
 * and there is nothing to load. Every other step of the path is the real one. */
static int target_is_self(const struct stat *st) {
    struct stat me;
    if(s4(newfstatat,AT_FDCWD_,"/proc/self/exe",&me,0)) return 0;
    return me.st_dev==st->st_dev && me.st_ino==st->st_ino;
}
#endif

/* Everything that can fail. path is the text of the guest's call. */
static long exec_prepare(struct exec_job *j, struct shim_call *c, const struct view_ctx *x,
                         long dirfd, const char *path, long at_flags, long guest_argv,
                         struct shim_thread *self) {
    const struct appos_cred *me=x->me;
    long base=dirfd, flags=at_flags, r=me?0:shim_nofile_ensure();  /* no service raised it */
    const char *name=path, *current=j->st.execfn;
    int cloexec=0;
    char guest[SHIM_EXEC_PATH], label[SHIM_LABEL];
    long label_len=0;
    guest[0]=0;
    if(r) return r;
    if(!path[0] || (path[0]!='/' && dirfd!=AT_FDCWD_))
        cloexec=s3(fcntl,dirfd,F_GETFD,0)>0;
    for(unsigned depth=0;;depth++) {
        if(depth>=SCRIPT_DEPTH) return -ELOOP;
        j->fd=open_target(x,base,name,flags,&j->seen,guest);
        if(j->fd<0) return j->fd;
        r=file_check(c,j->fd,&j->file,me,&j->seen);
        if(r) return r;
        /* The domain comes from what was named, a script too: bprm_creds_for_exec runs
         * once, before any binfmt. The ids and capabilities come from what runs. */
        if(!depth) { memcpy(label,j->seen.label,SHIM_LABEL); label_len=j->seen.label_len; }
        char *buf=j->script[depth];
        long n=s4(pread64,j->fd,buf,SCRIPT_BUF,0);
        if(n<0) return n;
        if((size_t)n<SCRIPT_BUF) memset(buf+n,0,SCRIPT_BUF-(size_t)n);
        if(n<2 || buf[0]!='#' || buf[1]!='!') break;
        /* The interpreter would find the script at /dev/fd/N, closed by then. */
        if(cloexec) return -ENOENT;
        char *line, *arg;
        r=script_parse(buf,&line,&arg);
        if(r) return r;
        head_push(j,line,arg,current);
        current=line;
        s1(close,j->fd);
        j->fd=-1;
        base=AT_FDCWD_;
        name=line;
        flags=0;
    }
    memcpy(j->seen.label,label,SHIM_LABEL);
    j->seen.label_len=label_len;
    r=table_build(j,self,guest_argv);
    if(r) return r;
#ifdef APPOS_TEST
    if(target_is_self(&j->file)) { j->st.flags|=SHIM_EXEC_F_SELF; r=0; }
    else
#endif
    r=elf_prepare(j,c,x);
    if(r) return r;
    r=fd_link(j->fd,j->st.host_exe);
    if(r) return r;
    if(j->seen.viewed) return text_put(j->st.guest_exe,guest);
    size_t n=slen(root_dir);
    const char *view=j->st.host_exe;
    if(n && has_prefix(view,root_dir) && view[n]=='/') view+=n;
    return text_put(j->st.guest_exe,view);
}

/* From here the guest's image is gone, or nothing happened. */
static long exec_commit(struct exec_job *j, char *const *envp) {
    long fd=s2(memfd_create,"appos-exec",0);
    if(fd<0) return fd;
    long r=writeall((int)fd,&j->st,sizeof(j->st));
    if(r>=0) r=s3(dup3,fd,SHIM_FD_EXEC_STATE,0);
    s1(close,fd);
    if(r>=0) r=s3(dup3,j->fd,SHIM_FD_EXEC_FILE,0);
    if(r>=0 && j->interp>=0) r=s3(dup3,j->interp,SHIM_FD_EXEC_INTERP,0);
    if(r>=0) {
        unsigned long all=~0UL, old;
        s4(rt_sigprocmask,SIG_SETMASK,&all,&old,8);
        r=s3(execve,"/proc/self/exe",j->argv,envp);
        s4(rt_sigprocmask,SIG_SETMASK,&old,0,8);
    }
    s1(close,SHIM_FD_EXEC_STATE);
    s1(close,SHIM_FD_EXEC_FILE);
    s1(close,SHIM_FD_EXEC_INTERP);
    return r<0?r:-EIO;
}

/* A guest string of at most SHIM_EXEC_PATH, or -EFAULT, or -ENAMETOOLONG. */
long shim_path_copy(char *out, long addr) {
    size_t n=0;
    while(n<SHIM_EXEC_PATH) {
        size_t chunk=PAGE-((unsigned long)(addr+(long)n)&(PAGE-1));
        if(chunk>SHIM_EXEC_PATH-n) chunk=SHIM_EXEC_PATH-n;
        if(shim_guest_read(out+n,addr+(long)n,chunk)) return -EFAULT;
        for(size_t i=0;i<chunk;i++) if(!out[n+i]) return (long)(n+i);
        n+=chunk;
    }
    return -ENAMETOOLONG;
}

/* The name the new image is told: what the guest said, or how it reached an fd. */
static long execfn_set(char *out, const char *path, long dirfd) {
    if(path[0]=='/' || dirfd==AT_FDCWD_) return text_put(out,path);
    char *o=out;
    memcpy(o,"/dev/fd/",8);
    o=digits_put(o+8,(unsigned long)dirfd);
    if(!path[0]) return 0;
    size_t n=slen(path);
    if((size_t)(o-out)+n+1>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    *o++='/';
    memcpy(o,path,n+1);
    return 0;
}

static void exec_lock_take(void) { while(__atomic_exchange_n(&exec_lock,1,__ATOMIC_ACQUIRE)) s0(sched_yield); }
static void exec_lock_drop(void) { __atomic_store_n(&exec_lock,0,__ATOMIC_RELEASE); }

long shim_sys_execve(struct shim_call *c) {
    int at=c->nr==__NR_execveat;
    long dirfd=at?(long)(int)c->args[0]:AT_FDCWD_, flags=at?c->args[4]:0;   /* an int, as the kernel reads it */
    long guest_path=c->args[at?1:0], guest_argv=c->args[at?2:1], guest_envp=c->args[at?3:2];
    if(flags&~(long)(AT_EMPTY_PATH_|AT_SYMLINK_NOFOLLOW_)) return -EINVAL;
    char path[SHIM_EXEC_PATH];
    long r=shim_path_copy(path,guest_path);
    if(r<0) return r;
    if(!r && !(flags&AT_EMPTY_PATH_)) return -ENOENT;
    struct shim_thread *self=shim_current();
    int locked=!self->vfork_child;
    if(locked) exec_lock_take();
    struct exec_job j;
    job_init(&j);
    j.st=(struct shim_exec_state){.magic=SHIM_EXEC_MAGIC,.size=sizeof(j.st)};
    j.st.pid=(uint32_t)s0(getpid);
    j.st.proc_gen=self->proc->gen;
    j.st.mask=SIGSET_WORD(c->uc->uc_sigmask)|self->guest_sigsys;
    j.st.seccomp=self->guest_seccomp;
    if(self->pending_sigsys) j.st.flags|=SHIM_EXEC_F_PENDING_SIGSYS;
    if(shim_id_passcred()) j.st.flags|=SHIM_EXEC_F_PASSCRED;
    shim_table_lock(self->table);
    if(self->table->act[SIGSYS-1].sa_handler==SIG_IGN) j.st.flags|=SHIM_EXEC_F_SIGSYS_IGN;
    shim_table_unlock(self->table);
    r=text_put(j.st.root,root_dir);
    if(!r) r=execfn_set(j.st.execfn,path,dirfd);
    const struct appos_cred *me=shim_id_on()?&self->cred:0;
    struct view_ctx x={me,self->proc};
    j.st.umask=shim_umask_get(self->proc);
    if(shim_view_on()) shim_cwd_get(self->proc,j.st.cwd);
    if(!r) r=exec_prepare(&j,c,&x,dirfd,path,flags,guest_argv,self);
    if(!r && me) r=shim_id_exec_prepare(c,&j.seen);
    if(!r) r=exec_commit(&j,(char *const *)guest_envp);
    job_end(&j,self);
    if(locked) exec_lock_drop();
    return r;
}

long shim_exec_boot(const char *root, const char *path, char *const *argv, char *const *envp) {
    long r=root_set(root);
    if(r) return r;
    static struct exec_job j;
    job_init(&j);
    j.st=(struct shim_exec_state){.magic=SHIM_EXEC_MAGIC,.size=sizeof(j.st),.flags=0};
    j.st.pid=(uint32_t)s0(getpid);
    unsigned long mask=0;
    s4(rt_sigprocmask,SIG_SETMASK,0,&mask,8);
    j.st.mask=mask;
    j.st.proc_gen=shim_main_proc.gen;
    r=text_put(j.st.root,root_dir);
    if(!r) r=text_put(j.st.execfn,path);
    struct view_ctx x={0,&shim_main_proc};
    if(!r) r=exec_prepare(&j,0,&x,AT_FDCWD_,path,0,(long)argv,0);
    if(!r) r=exec_commit(&j,envp);
    job_end(&j,0);
    return r;
}

/* After a commit there is no caller left to tell. */
__attribute__((noreturn)) void shim_exec_abort(void) {
    const struct __kernel_sigaction dfl={0};
    s4(rt_sigaction,SIGSEGV,&dfl,0,8);
    unsigned long segv=SHIM_SIG_BIT(SIGSEGV);
    s4(rt_sigprocmask,SIG_UNBLOCK,&segv,0,8);
    s3(tgkill,s0(getpid),s0(gettid),SIGSEGV);
    die(139);
}

/* M6-15: the same end, said first in a debug build. fd 2 is the guest's by now, and the
 * process is going anyway. */
__attribute__((noreturn)) void boot_fail(int stage, long err) {
#ifdef APPOS_DEBUG
    char line[96], *o=line;
    memcpy(o,"appos-abort stage=",18);
    o=digits_put(o+18,(unsigned long)stage);
    memcpy(o," err=",5);
    o+=5;
    if(err<0) { *o++='-'; err=-err; }
    o=digits_put(o,(unsigned long)err);
    *o++='\n';
    writeall(2,line,(size_t)(o-line));
#else
    (void)stage; (void)err;
#endif
    shim_exec_abort();
}

const struct shim_exec_state *shim_exec_take(void) {
    long r=s4(pread64,SHIM_FD_EXEC_STATE,&arrived,sizeof(arrived),0);
    if(r==-EBADF) return 0;
    s1(close,SHIM_FD_EXEC_STATE);
    if(r<0) boot_fail(BOOT_STAGE_TAKE,r);
    if(r!=(long)sizeof(arrived) || arrived.magic!=SHIM_EXEC_MAGIC ||
       arrived.size!=sizeof(arrived) || arrived.pid!=(uint32_t)s0(getpid)) boot_fail(BOOT_STAGE_TAKE,-EPROTO);
    return &arrived;
}

/* The last thing done to the real mask is opening it, so a signal held since the commit
 * lands on the finished process. */
long shim_exec_resume(const struct shim_exec_state *st) {
    long r=shim_arm();
    if(r) return r;
    memcpy(root_dir,st->root,sizeof(root_dir));
    memcpy(host_exe,st->host_exe,sizeof(host_exe));
    memcpy(guest_exe,st->guest_exe,sizeof(guest_exe));
    shim_fs_seed(st->cwd,st->umask);
    struct shim_thread *self=shim_thread_self();
    if(!self) return -EINVAL;
    if(shim_service_present()) {
        r=shim_service_attach_exec(st->proc_gen);
        if(r) return r;
        shim_id_passcred_set(st->flags&SHIM_EXEC_F_PASSCRED);
    }
    self->guest_sigsys=st->mask&SHIM_SIGSYS_BIT;
    self->guest_seccomp=st->seccomp;
    self->pending_sigsys=!!(st->flags&SHIM_EXEC_F_PENDING_SIGSYS);
    if(st->flags&SHIM_EXEC_F_SIGSYS_IGN) shim_main_table.act[SIGSYS-1].sa_handler=SIG_IGN;
    const char *name=st->execfn;
    for(const char *p=name;*p;p++) if(*p=='/') name=p+1;
    s5(prctl,PR_SET_NAME_,name,0,0,0);
#if APPOS_SYSCALL_STATS
    if(!shim_stats_attach(SHIM_FD_STATS)) shim_stats_image(name);
#endif
    unsigned long real=st->mask&~SHIM_SIGSYS_BIT;
    return s4(rt_sigprocmask,SIG_SETMASK,&real,0,8);
}

/* The kernel described the loader. What it says about a thread is host state too: the
 * rest of the vector belongs to the machine. /proc/self/auxv reads this copy. */
void shim_exec_ready(unsigned long sp) {
    unsigned long *w=(unsigned long *)sp;
    w+=w[0]+2;
    while(*w++) {}
    struct shim_thread *self=shim_thread_self();
    const struct appos_cred *me=self && shim_id_on()?&self->cred:0;
    size_t n=0;
    for(;;w+=2) {
        if(me) switch(w[0]) {
        case AT_UID: w[1]=me->uid; break;
        case AT_EUID: w[1]=me->euid; break;
        case AT_GID: w[1]=me->gid; break;
        case AT_EGID: w[1]=me->egid; break;
        case AT_SECURE: w[1]=me->euid!=me->uid || me->egid!=me->gid; break;
        }
        if(n+2<=AUX_WORDS) { saved_aux[n++]=w[0]; saved_aux[n++]=w[1]; }
        if(!w[0]) break;
    }
    saved_aux_size=n*sizeof(saved_aux[0]);
}

/* /proc/self/auxv as an ordinary read-only file. 0 when the kernel's answer stands. */
long shim_exec_auxv_open(long flags) {
    if(!saved_aux_size) return 0;
    long fd=s2(memfd_create,"appos-proc",(flags&O_CLOEXEC?MFD_CLOEXEC_:0U)|MFD_ALLOW_SEALING_);
    if(fd<0) return fd;
    long r=writeall((int)fd,saved_aux,saved_aux_size);
    if(r>=0) r=s3(lseek,fd,0,0);
    if(r>=0) r=s3(fcntl,fd,F_ADD_SEALS_,SEALS_ALL);
    if(r<0) { s1(close,fd); return r; }
    return fd;
}

/* A fork made while another thread was in exec_commit. The kernel copies the fd table
 * before the memory, so the slots can be here with the lock already seen free: only
 * closing them always is enough. */
void shim_exec_forked(void) {
    exec_lock_drop();
    s1(close,SHIM_FD_EXEC_STATE);
    s1(close,SHIM_FD_EXEC_FILE);
    s1(close,SHIM_FD_EXEC_INTERP);
}
