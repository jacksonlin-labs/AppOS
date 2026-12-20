/* The path calls that change something, or that ask what vfd.c does not. Each one walks
 * (view.c), and then what it means depends on where the walk ended:
 *
 *   ROW_PASS   the host's, as far as the host goes. With no image the guest's own text,
 *              so tests and everything else that runs on the host's root stay as they were.
 *   ROW_TREE   the image is read-only. Names that exist say so before the ro does, the
 *              order filename_create has.
 *   ROW_NODES  nothing here but what the service made.
 *   ROW_HOST   a host call on the walked path, plus the guest's metadata as an xattr.
 *              The host's modes are the App's: permission is checked here, as the guest.
 *
 * Sticky directories and the clearing of set-id bits on write are not modelled.
 */
#include "shim/internal.h"
#include <linux/stat.h>

#define AT_REMOVEDIR_ 0x200
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_SYMLINK_FOLLOW_ 0x400
#define O_PATH_ 010000000
#define AF_UNIX_FAMILY 1
#define SUN_PATH 108U
#define CAP_CHOWN_ (1UL<<0)
#define CAP_FOWNER_ (1UL<<3)
#define CAP_SYS_ADMIN_ (1UL<<21)
#define CAP_MKNOD_ (1UL<<27)
#define XATTR_NAME_MAX_ 255U
#define XATTR_LIST_CAP 4096U
#define ST_RDONLY_ 1L
#define EXT4_MAGIC_ 0xef53L
#define TMPFS_MAGIC_ 0x01021994L
#define SELINUX_MAGIC_ 0xf97cff8cL
#define CGROUP_MAGIC_ 0x27e0ebL
#define CGROUP2_MAGIC_ 0x63677270L
#define BPF_FS_MAGIC_ 0xcafe4a11L
#define FUSE_SUPER_MAGIC_ 0x65735546L

static const struct appos_cred *mine(void) {
    return shim_id_on()?&shim_current()->cred:0;
}
static struct view_ctx ctx(void) {
    return (struct view_ctx){mine(),shim_current()->proc};
}
static int capable(const struct appos_cred *me, unsigned long cap) {
    return !me || (me->cap_eff&cap);
}

/* A cgroup tree (proto.h, cgroupfs): its directories and files are the service's. */
static int cg_row(const struct view_path *v) {
    return v->row.kind==APPOS_ROW_HOST && (v->row.flags&(APPOS_ROW_F_CGROUP|APPOS_ROW_F_CGROUP2));
}
static long cg_request(struct shim_call *c, long nr, const struct view_path *v, long a, long b, long d) {
    long args[6]={(long)v->text,(long)v->text_len,a,b,d,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,nr,args,&reply);
}

static long pass(struct shim_call *c, int arg, const struct view_path *v) {
    const char *text=shim_view_host_text(v);
    return text?shim_vfd_host_call(c,arg,text,0,0):shim_real(c);
}

/* The directory a name is made or removed in. dir has its metadata if have is set. */
static long parent_check(const struct view_path *v, struct appos_meta *dir, int *have) {
    *have=0;
    if(v->row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    if(shim_view_kind(v)!=VP_HOST) return -EROFS;
    if(!shim_meta_path(v->text,dir)) {
        *have=1;
        /* M7-07: on a FUSE row the daemon decides, and lets anyone (proto.h, Shared storage). */
        if(!shim_view_fuse(v) && !shim_view_allows(mine(),dir->uid,dir->gid,dir->mode,3)) return -EACCES;
    }
    return 0;
}

static void meta_new(struct appos_meta *m, uint32_t kind, long mode, const struct appos_meta *dir,
                     int have, uint32_t rdev) {
    const struct appos_cred *me=mine();
    struct shim_proc *p=shim_current()->proc;
    m->mode=kind|((uint32_t)mode&07777&~shim_umask_get(p));
    m->uid=me?me->fsuid:0;
    m->gid=me?me->fsgid:0;
    m->rdev=rdev;
    m->flags=have?(dir->flags&APPOS_META_F_ENCRYPTED):0;
    if(have && (dir->mode&S_ISGID)) {
        m->gid=dir->gid;
        if(S_ISDIR(m->mode)) m->mode|=S_ISGID;
    }
}

static long meta_write(const char *path, const struct appos_meta *m) {
    return s5(lsetxattr,path,APPOS_META_XATTR,m,sizeof(*m),0);
}

/* After a VIEW_PARENT walk, when a new name is to appear. Linux's order (filename_create,
 * then may_create): the parent's search permission was the walk's; then an existing name
 * is EEXIST, before EROFS and before the parent's write permission (M6-10's CR: adbd's
 * secure_mkdirs and mkdir -p stopped at an existing directory they could not write). */
static long make_begin(struct shim_call *c, int arg, struct view_path *v, struct appos_meta *dir,
                       int *have, long *done) {
    if(!v->name_len) { *done=-EEXIST; return 1; }
    int kind=shim_view_kind(v);
    long r=parent_check(v,dir,have);
    if(kind==VP_PASS || kind==VP_TREE) {
        long e=shim_view_child(v);
        if(e) { *done=e; return 1; }
        if(kind==VP_PASS) *done=pass(c,arg,v);
        else *done=shim_index_find(v->text,v->text_len)?-EEXIST:-EROFS;
        return 1;
    }
    long e=shim_view_child(v);
    if(e) { *done=e; return 1; }
    if(shim_vfd_node_find(v->guest,v->guest_len)>=0) { *done=-EEXIST; return 1; }
    struct stat st;
    if(kind==VP_HOST && !s4(newfstatat,AT_FDCWD_,v->text,&st,AT_SYMLINK_NOFOLLOW_)) { *done=-EEXIST; return 1; }
    if(r) { *done=r; return 1; }
    return 0;
}

static long do_mkdir(struct shim_call *c, long dirfd, int arg, long mode) {
    struct view_path v;
    struct appos_meta dir, m;
    int have;
    long done;
    long r=shim_view_begin(c,dirfd,c->args[arg],VIEW_PARENT,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(make_begin(c,arg,&v,&dir,&have,&done)) return done;
    if(cg_row(&v)) {
        meta_new(&m,S_IFDIR,mode,&dir,have,0);
        return cg_request(c,APPOS_NR_CG_MKDIR,&v,m.mode&07777,m.uid,m.gid);
    }
    r=s3(mkdirat,AT_FDCWD_,v.text,0700);
    if(r) return r;
    meta_new(&m,S_IFDIR,mode,&dir,have,0);
    shim_view_fuse_new(&v,&m);
    meta_write(v.text,&m);
    return 0;
}

/* bpf (M3-01, proto.h bpf): a bpf mount is a ROW_HOST tree flagged ROW_F_BPF. */
static int bpf_row(const struct view_path *v) {
    return shim_view_kind(v)==VP_HOST && (v->row.flags&APPOS_ROW_F_BPF);
}

/* OBJ_PIN's new name, as bpf_obj_do_pin finds it: user_path_create (the walk, then EEXIST,
 * then EROFS), a directory not of bpffs EPERM, then vfs_mkobj's may_create EACCES. 0 with
 * v->text the host path and m the new file's meta: S_IFREG, 0600 less the umask. */
long shim_fs_bpf_pin(struct shim_call *c, long addr, struct view_path *v, struct appos_meta *m) {
    struct appos_meta dir;
    int have=0;
    long r=shim_view_begin(c,AT_FDCWD_,addr,VIEW_PARENT,v);
    if(r==VIEW_SKIP) return -EPERM;
    if(r) return r;
    if(!v->name_len) return -EEXIST;
    int bpf=bpf_row(v);
    long allowed=bpf?parent_check(v,&dir,&have):0;
    r=shim_view_child(v);
    if(r) return r;
    struct stat st;
    int kind=shim_view_kind(v);
    if((kind==VP_HOST && !s4(newfstatat,AT_FDCWD_,v->text,&st,AT_SYMLINK_NOFOLLOW_)) ||
       (kind==VP_TREE && shim_index_find(v->text,v->text_len)) ||
       shim_vfd_node_find(v->guest,v->guest_len)>=0) return -EEXIST;
    if(v->row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    if(!bpf) return -EPERM;
    if(allowed) return allowed;
    meta_new(m,S_IFREG,0600,&dir,have,0);
    return 0;
}

/* OBJ_GET's file, as bpf_obj_do_get finds it: the walk, inode_permission for the access
 * file_flags ask (want, as shim_view_allows takes it), then anything not a bpffs file is
 * EACCES, as bpf_inode_type has it. Whether the file is a pin is the service's to say. */
long shim_fs_bpf_get(struct shim_call *c, long addr, unsigned want, struct view_path *v) {
    long r=shim_view_begin(c,AT_FDCWD_,addr,VIEW_FOLLOW,v);
    if(r==VIEW_SKIP) return -EACCES;
    if(r) return r;
    if(!v->exists) return -ENOENT;
    if(!bpf_row(v)) return -EACCES;
    struct appos_meta m;
    if(!shim_meta_path(v->text,&m) && !shim_view_allows(mine(),m.uid,m.gid,m.mode,want)) return -EACCES;
    return 0;
}

static long do_mknod(struct shim_call *c, long dirfd, int arg, long mode, long dev) {
    struct view_path v;
    struct appos_meta dir, m;
    int have;
    long done;
    uint32_t kind=(uint32_t)mode&S_IFMT;
    if(!kind) kind=S_IFREG;
    long r=shim_view_begin(c,dirfd,c->args[arg],VIEW_PARENT,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(kind==S_IFCHR || kind==S_IFBLK) {
        if(!capable(mine(),CAP_MKNOD_)) return -EPERM;
    } else if(kind!=S_IFREG && kind!=S_IFIFO && kind!=S_IFSOCK) return -EINVAL;
    if(make_begin(c,arg,&v,&dir,&have,&done)) return done;
    if(cg_row(&v)) return -EPERM;
    if(kind==S_IFIFO) return s4(mknodat,AT_FDCWD_,v.text,S_IFIFO|0600,0);
    if(kind==S_IFSOCK) return -EOPNOTSUPP;
    long fd=s4(openat,AT_FDCWD_,v.text,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if(fd<0) return fd;
    meta_new(&m,kind,mode,&dir,have,kind==S_IFREG?0:(uint32_t)dev);
    shim_view_fuse_new(&v,&m);
    r=s5(fsetxattr,fd,APPOS_META_XATTR,&m,sizeof(m),0);
    s1(close,fd);
    if(kind==S_IFREG) shim_view_media_note(c,&v);
    return kind==S_IFREG?0:r;
}

/* Removing or replacing: the name must exist. 1 with done set if this ends here. */
static long remove_begin(struct shim_call *c, int arg, struct view_path *v, long *done) {
    struct appos_meta dir;
    int have;
    if(!v->name_len) { *done=-EINVAL; return 1; }
    int kind=shim_view_kind(v);
    long r=shim_view_child(v);
    if(r) { *done=r; return 1; }
    if(kind==VP_PASS) { *done=pass(c,arg,v); return 1; }
    if(kind==VP_TREE) {
        *done=shim_index_find(v->text,v->text_len)?-EROFS:-ENOENT;
        return 1;
    }
    if(shim_vfd_node_find(v->guest,v->guest_len)>=0) { *done=-EPERM; return 1; }
    struct view_ctx x=ctx();
    if(shim_view_is_mountpoint(&x,v)) { *done=-EBUSY; return 1; }
    /* parent_check wants the parent in text: cut the child off for it. */
    size_t keep=v->text_len-v->name_len-1;
    char was=v->text[keep?keep:1];
    v->text[keep?keep:1]=0;
    r=parent_check(v,&dir,&have);
    v->text[keep?keep:1]=was;
    if(r) { *done=r; return 1; }
    return 0;
}

static long do_unlink(struct shim_call *c, long dirfd, int arg, long flags) {
    struct view_path v;
    long done;
    if(flags&~(long)AT_REMOVEDIR_) return -EINVAL;
    long r=shim_view_begin(c,dirfd,c->args[arg],VIEW_PARENT,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(remove_begin(c,arg,&v,&done)) return done;
    if(cg_row(&v)) return flags&AT_REMOVEDIR_?cg_request(c,APPOS_NR_CG_RMDIR,&v,0,0,0):-EPERM;
    r=s3(unlinkat,AT_FDCWD_,v.text,flags);
    if(!r) shim_view_media_note(c,&v);
    return r;
}

static long do_symlink(struct shim_call *c, long target, long dirfd, int arg) {
    struct view_path v;
    struct appos_meta dir;
    int have;
    long done;
    char text[SHIM_EXEC_PATH];
    long n=shim_path_copy(text,target);
    if(n<0) return n;
    if(!n) return -ENOENT;
    long r=shim_view_begin(c,dirfd,c->args[arg],VIEW_PARENT,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(make_begin(c,arg,&v,&dir,&have,&done)) return done;
    if(cg_row(&v)) return -EPERM;
    return s3(symlinkat,text,AT_FDCWD_,v.text);
}

/* Both ends of a call that names two paths are in one host filesystem, but a guest's
 * mount is a boundary all the same. */
static long pair_check(const struct view_path *a, const struct view_path *b) {
    if(shim_view_kind(a)!=VP_HOST || shim_view_kind(b)!=VP_HOST || a->row.id!=b->row.id) return -EXDEV;
    return 0;
}

/* M4-04: the name an O_TMPFILE file gets, without a hard link. Its bytes and its
 * user.* xattrs (the guest's meta and labels) go to a hidden name in the target's
 * directory, which then takes the target's name or fails EEXIST, atomically. The
 * O_TMPFILE pattern writes first and names last (open(2)), and that is what this
 * keeps; a write through the old fd after the naming does not reach the name. */
#define RENAME_NOREPLACE_ 1
static long tmpfile_name(const char *self, const struct stat *st, const char *target) {
    char tmp[VIEW_TEXT+40];
    size_t tl=slen(target);
    if(tl+40>sizeof(tmp)) return -ENAMETOOLONG;
    /* Hidden, beside the target: a directory watcher (NativeTombstoneManager) sees a
     * name it ignores, then the rename. */
    size_t dl=tl;
    while(dl && target[dl-1]!='/') dl--;
    memcpy(tmp,target,dl);
    char *o=tmp+dl;
    static const char tag[]=".appos-link.";
    memcpy(o,tag,sizeof(tag)-1);o+=sizeof(tag)-1;
    unsigned long v=(unsigned long)s0(gettid);
    char d[24];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
    while(dn) *o++=d[--dn];
    *o=0;
    /* tombstoned's is O_WRONLY|O_APPEND: read it through a reopen, which the kernel
     * allows an O_TMPFILE file opened without O_EXCL. */
    long fd=s4(openat,AT_FDCWD_,self,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    long out=s4(openat,AT_FDCWD_,tmp,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if(out<0) { s1(close,fd);return out; }
    long r=0;
    char buf[4096];
    for(long off=0;off<st->st_size;) {
        long n=s4(pread64,fd,buf,sizeof(buf),off);
        if(n<0) { r=n;break; }
        if(!n) break;
        for(long w=0;w<n;) {
            long k=s3(write,out,buf+w,(size_t)(n-w));
            if(k<=0) { r=k?k:-EIO;break; }
            w+=k;
        }
        if(r) break;
        off+=n;
    }
    if(!r) {
        char names[1024], value[512];
        long len=s3(flistxattr,fd,names,sizeof(names));
        for(long i=0;len>0 && i<len;) {
            const char *name=names+i;
            i+=(long)slen(name)+1;
            if(name[0]!='u' || name[1]!='s' || name[2]!='e' || name[3]!='r' || name[4]!='.') continue;
            long vl=s4(fgetxattr,fd,name,value,sizeof(value));
            if(vl>=0) s5(fsetxattr,out,name,value,(size_t)vl,0);
        }
    }
    s1(close,out);
    s1(close,fd);
    if(!r) {
        r=s5(renameat2,AT_FDCWD_,tmp,AT_FDCWD_,target,RENAME_NOREPLACE_);
        if(r==-EINVAL || r==-ENOSYS) {
            struct stat have;
            r=s4(newfstatat,AT_FDCWD_,target,&have,AT_SYMLINK_NOFOLLOW_)?s4(renameat,AT_FDCWD_,tmp,AT_FDCWD_,target):-EEXIST;
        }
    }
    if(r) s3(unlinkat,AT_FDCWD_,tmp,0);
    return r;
}

static long do_link(struct shim_call *c, long olddir, int oldarg, long newdir, int newarg, long flags) {
    struct view_path a, b;
    struct appos_meta dir;
    int have;
    long done;
    if(flags&~(long)(AT_SYMLINK_FOLLOW_|AT_EMPTY_PATH_)) return -EINVAL;
    if(flags&AT_EMPTY_PATH_) return shim_real(c);
    long r=shim_view_begin(c,olddir,c->args[oldarg],flags&AT_SYMLINK_FOLLOW_?VIEW_FOLLOW:0,&a);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    r=shim_view_begin(c,newdir,c->args[newarg],VIEW_PARENT,&b);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(shim_view_kind(&a)==VP_PASS && shim_view_kind(&b)==VP_PASS) {
        if(!shim_view_on()) return shim_real(c);
        if(shim_view_child(&b)) return -ENAMETOOLONG;
        return s5(linkat,AT_FDCWD_,a.text,AT_FDCWD_,b.text,flags);
    }
    /* M4-04: /proc/self/fd/N followed names the open file itself, an O_TMPFILE one too
     * (tombstoned: "failed to link tombstone ... Cross-device link"). The host's own
     * magic link gives it a name, except that an Android host denies the App domain
     * the link permission on its own files (avc: denied { link } ... app_data_file),
     * so an unnamed file (nlink 0, O_TMPFILE's) is named as tmpfile_name does it. */
    char host[SHIM_EXEC_PATH];
    if(shim_view_kind(&a)==VP_PASS && shim_view_kind(&b)==VP_HOST && (flags&AT_SYMLINK_FOLLOW_) &&
       shim_vfd_proc_fd_host(a.guest,host)) {
        const char *n=a.guest+slen(a.guest);
        while(n>a.guest && n[-1]!='/') n--;
        char self[40]="/proc/self/fd/";
        size_t k=slen(n);
        if(!k || k>12) return -ENOENT;
        memcpy(self+14,n,k+1);
        if(make_begin(c,newarg,&b,&dir,&have,&done)) return done;
        if(cg_row(&b)) return -EPERM;
        struct stat st;
        if(s4(newfstatat,AT_FDCWD_,self,&st,0)) return -ENOENT;
        if(!st.st_nlink && S_ISREG(st.st_mode)) return tmpfile_name(self,&st,b.text);
        return s5(linkat,AT_FDCWD_,self,AT_FDCWD_,b.text,AT_SYMLINK_FOLLOW_);
    }
    if(!a.exists) return -ENOENT;
    r=pair_check(&a,&b);
    if(r) return r;
    if(make_begin(c,newarg,&b,&dir,&have,&done)) return done;
    if(cg_row(&b)) return -EPERM;
    r=s5(linkat,AT_FDCWD_,a.text,AT_FDCWD_,b.text,0);
    if(!r) shim_view_media_note(c,&b);
    return r;
}

static long do_rename(struct shim_call *c, long olddir, int oldarg, long newdir, int newarg, long flags) {
    struct view_path a, b;
    long done;
    long r=shim_view_begin(c,olddir,c->args[oldarg],VIEW_PARENT,&a);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    r=shim_view_begin(c,newdir,c->args[newarg],VIEW_PARENT,&b);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(shim_view_kind(&a)==VP_PASS && shim_view_kind(&b)==VP_PASS) {
        if(!shim_view_on()) return shim_real(c);
        if(shim_view_child(&a) || shim_view_child(&b)) return -ENAMETOOLONG;
        return s5(renameat2,AT_FDCWD_,a.text,AT_FDCWD_,b.text,flags);
    }
    if(shim_view_kind(&a)==VP_TREE) return remove_begin(c,oldarg,&a,&done)?done:-EROFS;
    r=pair_check(&a,&b);
    if(r) return r;
    if(remove_begin(c,oldarg,&a,&done)) return done;
    if(cg_row(&a)) return -EPERM;               /* cgroup1_rename is not modelled */
    if(!b.name_len) return -EBUSY;
    struct appos_meta dir;
    int have;
    r=parent_check(&b,&dir,&have);
    if(r) return r;
    r=shim_view_child(&b);
    if(r) return r;
    struct view_ctx x=ctx();
    if(shim_view_is_mountpoint(&x,&b)) return -EBUSY;
    r=s5(renameat2,AT_FDCWD_,a.text,AT_FDCWD_,b.text,flags);
    if(!r) { shim_view_media_note(c,&a); shim_view_media_note(c,&b); }
    return r;
}

/* Who may change a file's metadata. */
static long meta_owned(const struct appos_meta *m) {
    const struct appos_cred *me=mine();
    return !me || me->fsuid==m->uid || (me->cap_eff&CAP_FOWNER_)?0:-EPERM;
}

static long meta_read(const char *text, struct appos_meta *m) {
    long r=shim_meta_path(text,m);
    if(r!=-ENODATA) return r;
    struct stat st;
    r=s4(newfstatat,AT_FDCWD_,text,&st,AT_SYMLINK_NOFOLLOW_);
    if(r) return r;
    *m=(struct appos_meta){.mode=st.st_mode,.uid=0,.gid=0,.rdev=0};
    return 0;
}

static long chmod_meta(struct appos_meta *m, long mode) {
    long r=meta_owned(m);
    if(r) return r;
    m->mode=(m->mode&S_IFMT)|((uint32_t)mode&07777);
    return 0;
}

static long chown_meta(struct appos_meta *m, long uid, long gid) {
    const struct appos_cred *me=mine();
    uint32_t u=(uint32_t)uid, g=(uint32_t)gid;
    int any=capable(me,CAP_CHOWN_);
    if(u!=0xffffffffU && u!=m->uid && !any) return -EPERM;
    if(g!=0xffffffffU && g!=m->gid && !any) {
        if(!me || me->fsuid!=m->uid || !shim_cred_in_group(me,g)) return -EPERM;
    }
    if(u!=0xffffffffU) m->uid=u;
    if(g!=0xffffffffU) m->gid=g;
    return 0;
}

/* A link, a FIFO or a socket has nowhere to keep this, proto.h: it succeeds and shows
 * nothing, which is better than an init that dies on a chown of its own socket. */
static long meta_store(const char *text, const struct appos_meta *m) {
    long r=meta_write(text,m);
    return r==-EPERM || r==-EOPNOTSUPP?0:r;
}

static long do_chmod(struct shim_call *c, long dirfd, int arg, long mode, long follow) {
    struct view_path v;
    long r=shim_view_begin(c,dirfd,c->args[arg],follow?VIEW_FOLLOW:0,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    struct appos_meta m;
    char host[SHIM_EXEC_PATH];
    switch(shim_view_kind(&v)) {
    case VP_PASS:
        if(!shim_vfd_proc_fd_host(v.guest,host) || shim_meta_path(host,&m)) return pass(c,arg,&v);
        r=chmod_meta(&m,mode);
        return r?r:meta_store(host,&m);
    case VP_TREE: return v.entry?-EROFS:-ENOENT;
    case VP_NODE: return v.vn.flags&APPOS_NODE_F_META?shim_vfd_meta(c,v.node,1,mode,0,0):0;
    case VP_NODES: return -EPERM;
    default: break;
    }
    if(!v.exists) return -ENOENT;
    if(v.row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    r=meta_read(v.text,&m);
    if(!r) r=chmod_meta(&m,mode);
    return r?r:meta_store(v.text,&m);
}

static long do_chown(struct shim_call *c, long dirfd, int arg, long uid, long gid, long follow) {
    struct view_path v;
    long r=shim_view_begin(c,dirfd,c->args[arg],follow?VIEW_FOLLOW:0,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    struct appos_meta m;
    char host[SHIM_EXEC_PATH];
    switch(shim_view_kind(&v)) {
    case VP_PASS:
        if(!shim_vfd_proc_fd_host(v.guest,host) || shim_meta_path(host,&m)) return pass(c,arg,&v);
        r=chown_meta(&m,uid,gid);
        return r?r:meta_store(host,&m);
    case VP_TREE: return v.entry?-EROFS:-ENOENT;
    case VP_NODE: return v.vn.flags&APPOS_NODE_F_META?shim_vfd_meta(c,v.node,2,uid,gid,0):0;
    case VP_NODES: return -EPERM;
    default: break;
    }
    if(!v.exists) return -ENOENT;
    if(v.row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    r=meta_read(v.text,&m);
    if(!r) r=chown_meta(&m,uid,gid);
    return r?r:meta_store(v.text,&m);
}

/* A blob fd is the image: it has no writer. The rest with no meta is the host's. */
static long fd_meta(long fd, struct appos_meta *m) {
    if(shim_fd_reserved(fd)) return -EBADF;
    if(shim_vfd_ref(fd)) return 1;
    struct stat st;
    long r=s2(fstat,fd,&st);
    if(r) return r;
    uint32_t row;
    if(shim_fd_entry(fd,st.st_ino,0,&row)) return -EROFS;
    r=shim_meta_fd(fd,m);
    return r==-ENODATA || r==-EOPNOTSUPP || r==-EPERM?1:r;
}

static long node_fd_meta(struct shim_call *c, long op, long value, long group) {
    long id=shim_vfd_node_of(c->args[0]);
    struct appos_vnode n;
    if(id<0 || !shim_vfd_node_copy((unsigned)id,&n) || !(n.flags&APPOS_NODE_F_META)) return 1;
    return shim_vfd_meta(c,id,op,value,group,0);
}
static long sys_fchmod(struct shim_call *c) {
    long node=node_fd_meta(c,1,c->args[1],0); if(node!=1) return node;
    struct appos_meta m;
    long r=fd_meta(c->args[0],&m);
    if(r<0) return r;
    if(r) return shim_view_on()?0:shim_real(c);
    r=chmod_meta(&m,c->args[1]);
    return r?r:s5(fsetxattr,c->args[0],APPOS_META_XATTR,&m,sizeof(m),0);
}

static long sys_fchown(struct shim_call *c) {
    long node=node_fd_meta(c,2,c->args[1],c->args[2]); if(node!=1) return node;
    struct appos_meta m;
    long r=fd_meta(c->args[0],&m);
    if(r<0) return r;
    if(r) return shim_view_on()?0:shim_real(c);
    r=chown_meta(&m,c->args[1],c->args[2]);
    return r?r:s5(fsetxattr,c->args[0],APPOS_META_XATTR,&m,sizeof(m),0);
}

/* What is written with these goes to the host untouched. */
static long host_write_path(struct shim_call *c, long dirfd, int arg, unsigned how) {
    struct view_path v;
    long r=shim_view_begin(c,dirfd,c->args[arg],how,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    switch(shim_view_kind(&v)) {
    case VP_PASS: return pass(c,arg,&v);
    case VP_TREE: return v.entry?-EROFS:-ENOENT;
    case VP_NODE: return 0;
    case VP_NODES: return -EPERM;
    default: break;
    }
    if(!v.exists) return -ENOENT;
    if(v.row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    if(c->nr==__NR_truncate) {
        struct appos_meta m;
        if(!shim_meta_path(v.text,&m) && (m.flags&APPOS_META_F_VERITY)) return -EPERM;
    }
    r=shim_vfd_host_call(c,arg,v.text,0,0);
    if(!r && c->nr==__NR_truncate) shim_view_media_note(c,&v);
    return r;
}

static long sys_truncate(struct shim_call *c) { return host_write_path(c,AT_FDCWD_,0,VIEW_FOLLOW); }
static long sys_ftruncate(struct shim_call *c) {
    if(shim_view_on()) {
        struct appos_meta m;
        if(!shim_meta_fd(c->args[0],&m) && (m.flags&APPOS_META_F_VERITY)) return -EPERM;
    }
    return shim_real(c);
}

static long fs_request(struct shim_call *c, int quota, int off) {
    struct view_path v;
    int arg=quota?1:0;
    long r=shim_view_begin(c,AT_FDCWD_,c->args[arg],VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(!shim_view_on()) return shim_real(c);
    long args[6]={quota?c->args[0]:off,(long)v.guest,0,quota?c->args[2]:c->args[1],quota?c->args[3]:0,0};
    args[2]=(long)slen(v.guest);
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    return shim_service_request(c,quota?APPOS_NR_FS_QUOTA:APPOS_NR_FS_SWAP,args,&reply);
}
static long sys_quotactl(struct shim_call *c) { return fs_request(c,1,0); }
static long sys_swapon(struct shim_call *c) { return fs_request(c,0,0); }
static long sys_swapoff(struct shim_call *c) { return fs_request(c,0,1); }
static long sys_acct(struct shim_call *c) {
    if(!shim_view_on()) return shim_real(c);
    return mine() && !(mine()->cap_eff&(1UL<<20))?-EPERM:0;
}

static long sys_utimensat(struct shim_call *c) {
    if(!c->args[1]) return shim_real(c);
    long flags=c->args[3];
    if((int)c->args[0]!=AT_FDCWD_ && (flags&AT_EMPTY_PATH_)) return shim_real(c);
    return host_write_path(c,c->args[0],1,flags&AT_SYMLINK_NOFOLLOW_?0:VIEW_FOLLOW);
}

struct kstatfs_ {
    long type, bsize;
    uint64_t blocks, bfree, bavail, files, ffree;
    int fsid[2];
    long namelen, frsize, flags;
    long spare[4];
};

static long sys_statfs(struct shim_call *c) {
    struct view_path v;
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    int kind=shim_view_kind(&v);
    int selinuxfs=(v.row.flags&APPOS_ROW_F_SELINUXFS)!=0;
    int cgroup=(v.row.flags&APPOS_ROW_F_CGROUP)!=0, cgroup2=(v.row.flags&APPOS_ROW_F_CGROUP2)!=0;
    int bpf=(v.row.flags&APPOS_ROW_F_BPF)!=0;
    if(kind==VP_PASS) return pass(c,0,&v);
    /* M7-07: a FUSE view's numbers are its lower's; its type is fuse's. */
    if(kind==VP_HOST && (v.row.flags&APPOS_ROW_F_FUSE)) {
        if(!v.exists) return -ENOENT;
        struct kstatfs_ f;
        r=s2(statfs,v.text,&f);
        if(r) return r;
        f.type=FUSE_SUPER_MAGIC_;
        return shim_guest_write(c->args[1],&f,sizeof(f));
    }
    if(kind==VP_HOST && !selinuxfs && !cgroup && !cgroup2 && !bpf) return v.exists?shim_vfd_host_call(c,0,v.text,0,0):-ENOENT;
    if(!v.exists) return -ENOENT;
    struct kstatfs_ s={0};
    s.type=selinuxfs?SELINUX_MAGIC_:cgroup?CGROUP_MAGIC_:cgroup2?CGROUP2_MAGIC_:bpf?BPF_FS_MAGIC_:
           kind==VP_TREE?EXT4_MAGIC_:TMPFS_MAGIC_;
    s.bsize=4096;
    s.frsize=4096;
    s.namelen=255;
    s.flags=v.row.flags&APPOS_ROW_F_RDONLY?ST_RDONLY_:0;
    return shim_guest_write(c->args[1],&s,sizeof(s));
}

/* A watch on what cannot change: the blob, or the store for a directory. */
static long sys_inotify_add_watch(struct shim_call *c) {
    struct view_path v;
    long r=shim_view_begin(c,AT_FDCWD_,c->args[1],VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    switch(shim_view_kind(&v)) {
    case VP_PASS: return pass(c,1,&v);
    case VP_HOST: return v.exists?shim_vfd_host_call(c,1,v.text,0,0):-ENOENT;
    case VP_TREE: {
        if(!v.entry) return -ENOENT;
        char blob[SHIM_EXEC_PATH];
        if(S_ISDIR(v.entry->mode)) return shim_vfd_host_call(c,1,shim_shm->store,0,0);
        r=shim_blob_path(v.entry,blob);
        return r?r:shim_vfd_host_call(c,1,blob,0,0);
    }
    default: return -ENOENT;
    }
}

/* -- xattrs ----------------------------------------------------------------------- */

static long xattr_name(long addr, char *out) {
    char raw[XATTR_NAME_MAX_+2];
    size_t n=0;
    for(;;n++) {
        if(n>XATTR_NAME_MAX_) return -ERANGE;
        if(shim_guest_read(raw+n,addr+(long)n,1)) return -EFAULT;
        if(!raw[n]) break;
    }
    if(!n) return -ERANGE;
    size_t p=slen(APPOS_XATTR_PREFIX);
    memcpy(out,APPOS_XATTR_PREFIX,p);
    memcpy(out+p,raw,n+1);
    return (long)p;
}

static long entry_get(const struct appos_ientry *e, const char *name, long buf, long size) {
    const char *value;
    long n=shim_ientry_xattr(e,name,&value);
    if(n<0) return n;
    if(!size) return n;
    if(size<n) return -ERANGE;
    long r=shim_guest_write(buf,value,(size_t)n);
    return r?r:n;
}

static long entry_list(const struct appos_ientry *e, long buf, long size) {
    char list[XATTR_LIST_CAP];
    long n=shim_ientry_xattrs(e,list,sizeof(list));
    if(n<0 || !size) return n;
    if(size<n) return -ERANGE;
    long r=shim_guest_write(buf,list,(size_t)n);
    return r?r:n;
}

/* Only our prefix is the guest's, and only without it. */
static long host_list(long r, const char *list, long buf, long size) {
    char out[XATTR_LIST_CAP];
    size_t o=0, p=slen(APPOS_XATTR_PREFIX);
    if(r<0) return r;
    for(long at=0;at<r;) {
        size_t n=slen(list+at);
        int mine_=n>p;
        for(size_t i=0;mine_ && i<p;i++) if(list[at+(long)i]!=APPOS_XATTR_PREFIX[i]) mine_=0;
        if(mine_) { memcpy(out+o,list+at+(long)p,n-p+1); o+=n-p+1; }
        at+=(long)n+1;
    }
    if(!size) return (long)o;
    if((size_t)size<o) return -ERANGE;
    long w=shim_guest_write(buf,out,o);
    return w?w:(long)o;
}

/* Every inode of a labeled filesystem has security.selinux: one made with no label of
 * its own here (none was set, or the host made it) has what the kernel's inode_init would
 * give it with no type transition, its directory's, up to the mount's root; past that,
 * unlabeled. vold_prepare_subdirs reads a directory's label right after making it. */
static const char LABEL_NAME[]=APPOS_XATTR_PREFIX "security.selinux";
static const char UNLABELED[]="u:object_r:unlabeled:s0";
static long label_inherited(const char *host, size_t root_len, long buf, long size) {
    char at[VIEW_TEXT], value[256];
    size_t n=slen(host);
    if(n>=sizeof(at)) return -ENODATA;
    memcpy(at,host,n+1);
    long r=-ENODATA;
    while(n>root_len) {
        while(n>root_len && at[n-1]!='/') n--;
        while(n>root_len && n>1 && at[n-1]=='/') n--;
        at[n]=0;
        r=s4(lgetxattr,at,LABEL_NAME,value,sizeof(value));
        if(r>0) break;
    }
    const char *label=value;
    if(r<=0) { label=UNLABELED; r=(long)sizeof(UNLABELED); }
    if(!size) return r;
    if(size<r) return -ERANGE;
    long w=shim_guest_write(buf,label,(size_t)r);
    return w?w:r;
}
/* bpf is a genfs filesystem: an inode's label is genfscon's for its path from the
 * mount's root, whenever it was made (M3-04: jniClatCoordinator checks /sys/fs/bpf and
 * net_shared/ are fs_bpf and fs_bpf_net_shared). proto.h, SEC_GENFS. */
static long label_genfs(struct shim_call *c, const char *rel, long buf, long size) {
    const char *path=*rel?rel:"/";
    long args[6]={APPOS_GENFS_BPF,(long)path,(long)slen(path),buf,size,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_SEC_GENFS,args,&reply);
    if(r!=-ENODATA) return r;
    r=(long)sizeof(UNLABELED);
    if(!size) return r;
    if(size<r) return -ERANGE;
    long w=shim_guest_write(buf,UNLABELED,(size_t)r);
    return w?w:r;
}
static int is_label(const char *name) {
    const char *a=name, *b=LABEL_NAME;
    while(*a && *a==*b) { a++; b++; }
    return !*a && !*b;
}

static long do_getxattr(struct shim_call *c, unsigned how) {
    struct view_path v;
    char name[XATTR_NAME_MAX_+32];
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],how,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    long p=xattr_name(c->args[1],name);
    if(p<0) return p;
    switch(shim_view_kind(&v)) {
    case VP_PASS: return pass(c,0,&v);
    case VP_TREE: return v.entry?entry_get(v.entry,name+p,c->args[2],c->args[3]):-ENOENT;
    case VP_HOST: {
        if(!v.exists) return -ENOENT;
        long g=s4(lgetxattr,v.text,name,c->args[2],c->args[3]);
        if(g!=-ENODATA || !is_label(name)) return g;
        size_t root=v.row.back_len;
        while(root>1 && v.row.back[root-1]=='/') root--;
        if(v.row.flags&APPOS_ROW_F_BPF) return label_genfs(c,v.text+root,c->args[2],c->args[3]);
        return label_inherited(v.text,root,c->args[2],c->args[3]);
    }
    /* A node's label is the service's: proto.h, VFD_META. */
    case VP_NODE: return is_label(name)?shim_vfd_meta(c,v.node,3,c->args[2],c->args[3],0):-ENODATA;
    default: return v.exists?-ENODATA:-ENOENT;
    }
}

static long do_listxattr(struct shim_call *c, unsigned how) {
    struct view_path v;
    char list[XATTR_LIST_CAP];
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],how,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    switch(shim_view_kind(&v)) {
    case VP_PASS: return pass(c,0,&v);
    case VP_TREE: return v.entry?entry_list(v.entry,c->args[1],c->args[2]):-ENOENT;
    case VP_HOST:
        if(!v.exists) return -ENOENT;
        return host_list(s3(llistxattr,v.text,list,sizeof(list)),list,c->args[1],c->args[2]);
    default: return v.exists?0:-ENOENT;
    }
}

/* user.*: an xattr Linux itself refuses on a link. */
static int is_user_xattr(const char *guest) {
    const char *t="user.";
    while(*t && *guest==*t) { guest++; t++; }
    return !*t;
}

static long do_setxattr(struct shim_call *c, unsigned how, int remove) {
    struct view_path v;
    char name[XATTR_NAME_MAX_+32];
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],how,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    long p=xattr_name(c->args[1],name);
    if(p<0) return p;
    switch(shim_view_kind(&v)) {
    case VP_PASS: return pass(c,0,&v);
    case VP_TREE: return v.entry?-EROFS:-ENOENT;
    case VP_HOST: break;
    case VP_NODE:
        if(!is_label(name)) return -EPERM;
        return remove?-EPERM:shim_vfd_meta(c,v.node,4,c->args[2],c->args[3],0);
    default: return v.exists?-EPERM:-ENOENT;
    }
    if(!v.exists) return -ENOENT;
    if(v.row.flags&APPOS_ROW_F_RDONLY) return -EROFS;
    r=remove?s2(lremovexattr,v.text,name):s5(lsetxattr,v.text,name,c->args[2],c->args[3],c->args[4]);
    /* proto.h: the host allows user xattrs only on files and directories, so a link has
     * nowhere to keep a guest's. A guest's own user.* is EPERM on a link in Linux too; its
     * label succeeds and shows nothing, as a chown does (meta_store). M4-05: zygote's
     * isolateAppData labels its /data/user/0 -> /data/data link in the App's tmpfs. */
    if(r==-EPERM && !is_user_xattr(name+p)) {
        struct stat st;
        if(!s4(newfstatat,AT_FDCWD_,v.text,&st,AT_SYMLINK_NOFOLLOW_) && S_ISLNK(st.st_mode)) return 0;
    }
    return r;
}

static long sys_getxattr(struct shim_call *c) { return do_getxattr(c,VIEW_FOLLOW); }
static long sys_lgetxattr(struct shim_call *c) { return do_getxattr(c,0); }
static long sys_listxattr(struct shim_call *c) { return do_listxattr(c,VIEW_FOLLOW); }
static long sys_llistxattr(struct shim_call *c) { return do_listxattr(c,0); }
static long sys_setxattr(struct shim_call *c) { return do_setxattr(c,VIEW_FOLLOW,0); }
static long sys_lsetxattr(struct shim_call *c) { return do_setxattr(c,0,0); }
static long sys_removexattr(struct shim_call *c) { return do_setxattr(c,VIEW_FOLLOW,1); }
static long sys_lremovexattr(struct shim_call *c) { return do_setxattr(c,0,1); }

/* The fd forms: an image file's xattrs are in the index, a host file's carry the prefix. */
static const struct appos_ientry *fd_image(long fd) {
    struct stat st;
    uint32_t row;
    if(s2(fstat,fd,&st)) return 0;
    return shim_fd_entry(fd,st.st_ino,0,&row);
}

static long sys_fgetxattr(struct shim_call *c) {
    char name[XATTR_NAME_MAX_+32];
    if(!shim_shm) return shim_real(c);
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(shim_vfd_ref(c->args[0])) return -ENODATA;
    long p=xattr_name(c->args[1],name);
    if(p<0) return p;
    const struct appos_ientry *e=fd_image(c->args[0]);
    if(e) return entry_get(e,name+p,c->args[2],c->args[3]);
    if(!shim_view_on()) return shim_real(c);
    return s4(fgetxattr,c->args[0],name,c->args[2],c->args[3]);
}

static long sys_flistxattr(struct shim_call *c) {
    char list[XATTR_LIST_CAP];
    if(!shim_shm) return shim_real(c);
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(shim_vfd_ref(c->args[0])) return 0;
    const struct appos_ientry *e=fd_image(c->args[0]);
    if(e) return entry_list(e,c->args[1],c->args[2]);
    if(!shim_view_on()) return shim_real(c);
    return host_list(s3(flistxattr,c->args[0],list,sizeof(list)),list,c->args[1],c->args[2]);
}

static long sys_fsetxattr(struct shim_call *c) {
    char name[XATTR_NAME_MAX_+32];
    if(!shim_shm) return shim_real(c);
    if(shim_fd_reserved(c->args[0])) return -EBADF;
    if(fd_image(c->args[0])) return -EROFS;
    if(!shim_view_on()) return shim_real(c);
    long p=xattr_name(c->args[1],name);
    if(p<0) return p;
    if(c->nr==__NR_fremovexattr) return s2(fremovexattr,c->args[0],name);
    return s5(fsetxattr,c->args[0],name,c->args[2],c->args[3],c->args[4]);
}

/* -- cwd -------------------------------------------------------------------------- */

static long sys_chdir(struct shim_call *c) {
    struct view_path v;
    long r=shim_view_begin(c,AT_FDCWD_,c->args[0],VIEW_FOLLOW,&v);
    if(r==VIEW_SKIP) return shim_real(c);
    if(r) return r;
    if(!shim_view_on()) return shim_real(c);
    switch(shim_view_kind(&v)) {
    case VP_TREE:
        if(!v.entry) return -ENOENT;
        if(!S_ISDIR(v.entry->mode)) return -ENOTDIR;
        if(!shim_view_allows(mine(),v.entry->uid,v.entry->gid,v.entry->mode,1)) return -EACCES;
        break;
    case VP_HOST: {
        struct stat st;
        struct appos_meta m;
        r=s4(newfstatat,AT_FDCWD_,v.text,&st,0);
        if(r) return r;
        if(!S_ISDIR(st.st_mode)) return -ENOTDIR;
        if(!shim_meta_path(v.text,&m) && !shim_view_allows(mine(),m.uid,m.gid,m.mode,1)) return -EACCES;
        break;
    }
    case VP_PASS: {
        struct stat st;
        r=s4(newfstatat,AT_FDCWD_,v.text,&st,0);
        if(r) return r;
        if(!S_ISDIR(st.st_mode)) return -ENOTDIR;
        break;
    }
    case VP_NODE:
        if(!S_ISDIR(v.vn.mode)) return -ENOTDIR;
        break;
    default:
        if(!v.exists) return -ENOENT;
    }
    return shim_cwd_set(shim_current()->proc,v.guest);
}

static long sys_fchdir(struct shim_call *c) {
    if(!shim_view_on()) return shim_real(c);
    char path[SHIM_EXEC_PATH];
    struct shim_proc *p=shim_current()->proc;
    long n=shim_vfd_dir_text(c->args[0],p,path);
    return n<0?n:shim_cwd_set(p,path);
}

static long sys_getcwd(struct shim_call *c) {
    if(!shim_view_on()) return shim_real(c);
    char path[SHIM_EXEC_PATH];
    size_t n=shim_cwd_get(shim_current()->proc,path)+1;
    if((unsigned long)c->args[1]<n) return -ERANGE;
    long r=shim_guest_write(c->args[0],path,n);
    return r?r:(long)n;
}

static long sys_umask(struct shim_call *c) {
    if(!shim_view_on()) return shim_real(c);
    return shim_umask_swap(shim_current()->proc,(unsigned)c->args[0]);
}

/* -- namespaces ------------------------------------------------------------------- */

static long sys_unshare(struct shim_call *c) {
    long flags=c->args[0];
    if(!(flags&CLONE_NEWNS) || !shim_id_on()) return shim_real(c);
    /* What the kernel would do for us first, and undoes on failure. */
    if(!capable(mine(),CAP_SYS_ADMIN_)) return -EPERM;
    long rest=flags&~(long)CLONE_NEWNS;
    if(rest) {
        long r=s1(unshare,rest);
        if(r) return r;
    }
    long args[6]={0,0,0,0,0,0};
    long r=shim_service_call(c,APPOS_NR_NS_UNSHARE,args);
    if(r<0) return r;
    shim_current()->proc->ns=(uint32_t)r;
    return 0;
}

long shim_ns_child(void) {
    long args[6]={0,0,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_closed(APPOS_NR_NS_UNSHARE,args,&reply);
    if(r<0) return r;
    shim_current()->proc->ns=(uint32_t)r;
    return 0;
}

static long sys_setns(struct shim_call *c) {
    long fd=c->args[0], type=c->args[1];
    if(!shim_id_on() || (type && type!=CLONE_NEWNS)) return shim_real(c);
    long node=shim_vfd_node_of(fd);
    if(node<0) return type?-EINVAL:shim_real(c);
    long args[6]={node,0,0,0,0,0};
    long r=shim_service_call(c,APPOS_NR_NS_SET,args);
    if(r<0) return r;
    shim_current()->proc->ns=(uint32_t)r;
    return 0;
}

/* -- unix sockets ----------------------------------------------------------------- */

struct sun_ {
    uint16_t family;
    char path[SUN_PATH];
};

static long sun_host(struct shim_call *c, const struct view_path *v) {
    const char *path=v->text;
    struct sun_ a={.family=AF_UNIX_FAMILY};
    size_t n=slen(path);
    if(n<SUN_PATH) {
        memcpy(a.path,path,n+1);
        return sc(c->nr,c->args[0],(long)&a,(long)(2+n+1),0,0,0);
    }
    /* The kernel takes a relative name, and with an image nothing else reads the host's
     * cwd. Prefer splitting at the mount backing's parent ("<back_base>/<subpath>") or the
     * backing itself ("<subpath>") so getsockname/getpeername can reverse it back to the
     * full guest path via shim_view_reverse_rel; fall back to the leaf's parent otherwise. */
    size_t splits[3];
    unsigned nsplits=0;
    size_t blen=v->row.back_len;
    while(blen>1 && v->row.back[blen-1]=='/') blen--;
    if(blen>1 && n>blen && path[blen]=='/') {
        size_t i=0;
        while(i<blen && path[i]==v->row.back[i]) i++;
        if(i==blen) {
            size_t parent=blen;
            while(parent>0 && path[parent-1]!='/') parent--;
            if(parent>1 && n-parent<SUN_PATH) splits[nsplits++]=parent-1;
            if(n-(blen+1)<SUN_PATH) splits[nsplits++]=blen;
        }
    }
    size_t leaf=n;
    while(leaf>0 && path[leaf-1]!='/') leaf--;
    if(n-leaf>=SUN_PATH) return -ENAMETOOLONG;
    size_t leaf_slash=leaf?leaf-1:0;
    if(!nsplits || splits[nsplits-1]!=leaf_slash) splits[nsplits++]=leaf_slash;

    char dir[VIEW_TEXT];
    shim_fd_lock();
    long r=-ENAMETOOLONG;
    for(unsigned i=0;i<nsplits;i++) {
        size_t s=splits[i];
        size_t d=s?s:1;
        memcpy(dir,path,d);
        dir[d]=0;
        const char *rel=path+(s?s+1:(path[0]=='/'?1:0));
        size_t m=slen(rel);
        if(!m || m>=SUN_PATH) continue;
        r=s1(chdir,dir);
        if(!r) {
            memcpy(a.path,rel,m+1);
            r=sc(c->nr,c->args[0],(long)&a,(long)(2+m+1),0,0,0);
            break;
        }
    }
    shim_fd_unlock();
    return r;
}

static long sun_call(struct shim_call *c, int makes) {
    long addr=c->args[1], len=c->args[2];
    if(!shim_shm || !addr || len<=2 || len>(long)sizeof(struct sun_)) return shim_real(c);
    struct sun_ a;
    memset(&a,0,sizeof(a));
    if(shim_guest_read(&a,addr,(size_t)len)) return -EFAULT;
    if(a.family!=AF_UNIX_FAMILY) return shim_real(c);
    if(!a.path[0]) {
        struct sun_ dest;
        long newlen;
        long r=abstract_in(&a,len,&dest,&newlen);
        if(r) return r;
        if(newlen==len) return shim_real(c);
        return sc(c->nr,c->args[0],(long)&dest,newlen,c->args[3],c->args[4],c->args[5]);
    }
    struct view_path v;
    size_t n=0;
    while(n<SUN_PATH && a.path[n]) n++;
    if(n==SUN_PATH) return -EINVAL;
    memcpy(v.rest,a.path,n+1);
    if(v.rest[0]!='/' && !shim_view_on()) return shim_real(c);
    struct view_ctx x=ctx();
    long r=shim_view_walk(&x,AT_FDCWD_,makes?VIEW_PARENT:VIEW_FOLLOW,&v);
    if(r) return r;
    int kind=shim_view_kind(&v);
    if(makes) {
        struct appos_meta dir;
        int have;
        if(!v.name_len) return -EADDRINUSE;
        if(kind==VP_PASS) {
            if(!shim_view_on()) return shim_real(c);
            r=shim_view_child(&v);
            return r?r:sun_host(c,&v);
        }
        if(kind==VP_TREE) {
            r=shim_view_child(&v);
            if(r) return r;
            return shim_index_find(v.text,v.text_len)?-EADDRINUSE:-EROFS;
        }
        r=parent_check(&v,&dir,&have);
        if(r) return r;
        r=shim_view_child(&v);
        return r?r:sun_host(c,&v);
    }
    switch(kind) {
    case VP_PASS: return shim_view_on()?sun_host(c,&v):shim_real(c);
    case VP_HOST: return v.exists?sun_host(c,&v):-ENOENT;
    case VP_TREE: return v.entry?-ECONNREFUSED:-ENOENT;
    case VP_NODE: return -ECONNREFUSED;
    default: return -ENOENT;
    }
}
/* The kernel's uevent multicast, NETLINK_KOBJECT_UEVENT, which an App may not open:
 * an AF_UNIX datagram socket stands in. It polls, takes SO_RCVBUF and SO_PASSCRED and
 * binds to the multicast groups (M2-09); its peer is the service's, which sends every
 * event of the instance to every such socket (M3-14, proto.h uevents). What arrives
 * comes from the service's pid and from no address, so recvmsg (identity.c) makes it
 * the kernel's: nl_pid 0, group 1, credentials 0. A process knows its sockets by inode,
 * which dup, fork and SCM_RIGHTS keep; the table is the process's own, and an exec
 * starts it empty. NETLINK_ROUTE and NETLINK_NETFILTER are net.c's; other netlink is the
 * host's, as it was. */
#define AF_NETLINK_ 16
#define NETLINK_KOBJECT_UEVENT_ 15
#define SOCK_DGRAM_ 2
#define SOCK_RAW_ 3
#define SOL_SOCKET_ 1
#define SO_TYPE_ 3
#define SO_RCVBUF_ 8
#define SO_RCVBUFFORCE_ 33
#define SO_DOMAIN_ 39
#define CAP_NET_ADMIN_ 12
#define UEVENT_INOS 32U

/* Oldest first out when full: a process with this many open is not one we know. */
static uint64_t uevent_inos[UEVENT_INOS];
static unsigned uevent_used;
static void uevent_note(uint64_t ino) {
    unsigned at=__atomic_fetch_add(&uevent_used,1,__ATOMIC_ACQ_REL);
    __atomic_store_n(&uevent_inos[at%UEVENT_INOS],ino,__ATOMIC_RELEASE);
}

static long sys_socket(struct shim_call *c) {
    /* ints, as the kernel and the filter read them (M6-16): AF_NETLINK with its high half
     * set traps on the low half, and must not slip past to the host as another family. */
    long family=(int)c->args[0], type=(int)c->args[1], proto=(int)c->args[2];
    long net;
    if(shim_net_socket(c,&net)) return net;
    if(family!=AF_NETLINK_ || proto!=NETLINK_KOBJECT_UEVENT_ || !shim_view_on()) return shim_real(c);
    long base=type&0xf;
    if(type&~(0xfL|O_CLOEXEC|O_NONBLOCK)) return -EINVAL;
    if(base!=SOCK_DGRAM_ && base!=SOCK_RAW_) return -ESOCKTNOSUPPORT;
    int sv[2];
    long r=s4(socketpair,AF_UNIX_,SOCK_DGRAM_|(type&(O_CLOEXEC|O_NONBLOCK)),0,sv);
    if(r) return r;
    struct stat st;
    if(!s2(fstat,sv[0],&st)) uevent_note((uint64_t)st.st_ino);
    /* A service that will not take it leaves the socket as M2-09 had it: quiet. */
    long args[6]={0,0,0,0,0,0};
    struct shim_reply reply={.send_fd=sv[1],.recv_fd=-1};
    shim_service_request(c,APPOS_NR_UEVENT_OPEN,args,&reply);
    s1(close,sv[1]);
    return sv[0];
}

int shim_uevent_fd(long fd) {
    if(!__atomic_load_n(&uevent_used,__ATOMIC_ACQUIRE)) return 0;
    struct stat st;
    if(s2(fstat,fd,&st) || !S_ISSOCK(st.st_mode)) return 0;
    for(unsigned i=0;i<UEVENT_INOS;i++)
        if(__atomic_load_n(&uevent_inos[i],__ATOMIC_RELAXED)==(uint64_t)st.st_ino) return 1;
    return 0;
}

/* A stand-in uevent socket: an AF_UNIX datagram socket, which the kernel would have
 * refused a netlink address. */
static int uevent_standin(long fd) {
    int v=0;
    uint32_t len=sizeof(v);
    if(s5(getsockopt,fd,SOL_SOCKET_,SO_DOMAIN_,&v,&len) || v!=AF_UNIX_) return 0;
    len=sizeof(v);
    return !s5(getsockopt,fd,SOL_SOCKET_,SO_TYPE_,&v,&len) && v==SOCK_DGRAM_;
}

/* sock_setsockopt: SO_RCVBUFFORCE is SO_RCVBUF past rmem_max, for CAP_NET_ADMIN. The
 * host's limit stands; the guest's permission is the guest's. */
long shim_sys_rcvbufforce(struct shim_call *c) {
    if(c->args[1]!=SOL_SOCKET_ || c->args[2]!=SO_RCVBUFFORCE_ || !shim_id_on()) return shim_real(c);
    if(!(shim_current()->cred.cap_eff&(1UL<<CAP_NET_ADMIN_))) return -EPERM;
    return s5(setsockopt,c->args[0],SOL_SOCKET_,SO_RCVBUF_,c->args[3],c->args[4]);
}

static long sys_bind(struct shim_call *c) {
    uint16_t family=0;
    long inet;
    if(shim_view_on() && shim_nl_fd(c->args[0])) return shim_nl_bind(c,0);
    if(shim_net_inet_addr(c,0,&inet)) return inet;
    if(shim_view_on() && c->args[1] && c->args[2]>=12 && !shim_guest_read(&family,c->args[1],2) &&
       family==AF_NETLINK_ && uevent_standin(c->args[0]))
        return 0;
    return sun_call(c,1);
}
static long sys_connect(struct shim_call *c) {
    if(shim_view_on() && shim_nl_fd(c->args[0])) return shim_nl_bind(c,1);
    long vsock, inet;
    if(shim_vsock_connect(c,&vsock)) return vsock;
    if(shim_net_inet_addr(c,1,&inet)) return inet;
    return sun_call(c,0);
}

/* The kernel kept the host's path: the guest asked for its own. */
static long sys_sockname(struct shim_call *c) {
    if(!shim_shm) return shim_real(c);
    if(shim_view_on() && shim_nl_fd(c->args[0])) return shim_nl_name(c,c->nr==__NR_getpeername);
    /* Linux can append a pathname terminator past sockaddr_un's 110 bytes. */
    union { struct sun_ a; uint8_t full[128]; } storage={0};
    struct sun_ a;
    uint32_t have=0, len=sizeof(storage);
    if(!c->args[1] || !c->args[2]) return shim_real(c);
    if(shim_guest_read(&have,c->args[2],4)) return -EFAULT;
    if((int)have<0) return -EINVAL;
    long r=sc(c->nr,c->args[0],(long)&storage,(long)&len,0,0,0);
    if(r) return r;
    a=storage.a;
    if(a.family==AF_UNIX_FAMILY && len>2 && a.path[0]) {
        char host[SUN_PATH+1], guest[SHIM_EXEC_PATH];
        size_t n=len-2<SUN_PATH?len-2:SUN_PATH;
        memcpy(host,a.path,n);
        host[n]=0;
        long g=host[0]=='/'?shim_view_reverse(shim_current()->proc,host,guest)
                           :shim_view_reverse_rel(shim_current()->proc,host,guest);
        if(g>=0 && (size_t)g<SUN_PATH) {
            memcpy(a.path,guest,(size_t)g+1);
            len=2+(uint32_t)g+1;
        }
    }
    storage.a=a;
    return shim_abstract_copy(c->args[1],c->args[2],have,&storage,len);
}

/* The guest's kernel has these, and libc falls back from all of them. Each would take a
 * path or a mount past the walk. */
static long sys_no_walk(struct shim_call *c) { return shim_view_on()?-ENOSYS:shim_real(c); }

/* -- the table -------------------------------------------------------------------- */

static long sys_mkdirat(struct shim_call *c) { return do_mkdir(c,c->args[0],1,c->args[2]); }
static long sys_mknodat(struct shim_call *c) { return do_mknod(c,c->args[0],1,c->args[2],c->args[3]); }
static long sys_unlinkat(struct shim_call *c) { return do_unlink(c,c->args[0],1,c->args[2]); }
static long sys_symlinkat(struct shim_call *c) { return do_symlink(c,c->args[0],c->args[1],2); }
static long sys_linkat(struct shim_call *c) { return do_link(c,c->args[0],1,c->args[2],3,c->args[4]); }
static long sys_renameat2(struct shim_call *c) { return do_rename(c,c->args[0],1,c->args[2],3,c->args[4]); }
static long sys_renameat(struct shim_call *c) { return do_rename(c,c->args[0],1,c->args[2],3,0); }
static long sys_fchmodat(struct shim_call *c) { return do_chmod(c,c->args[0],1,c->args[2],1); }
static long sys_fchownat(struct shim_call *c) {
    return do_chown(c,c->args[0],1,c->args[2],c->args[3],!(c->args[4]&AT_SYMLINK_NOFOLLOW_));
}
#ifdef __NR_mkdir
static long sys_mkdir(struct shim_call *c) { return do_mkdir(c,AT_FDCWD_,0,c->args[1]); }
static long sys_rmdir(struct shim_call *c) { return do_unlink(c,AT_FDCWD_,0,AT_REMOVEDIR_); }
static long sys_unlink(struct shim_call *c) { return do_unlink(c,AT_FDCWD_,0,0); }
static long sys_rename(struct shim_call *c) { return do_rename(c,AT_FDCWD_,0,AT_FDCWD_,1,0); }
static long sys_link(struct shim_call *c) { return do_link(c,AT_FDCWD_,0,AT_FDCWD_,1,0); }
static long sys_symlink(struct shim_call *c) { return do_symlink(c,c->args[0],AT_FDCWD_,1); }
static long sys_chmod(struct shim_call *c) { return do_chmod(c,AT_FDCWD_,0,c->args[1],1); }
static long sys_chown(struct shim_call *c) { return do_chown(c,AT_FDCWD_,0,c->args[1],c->args[2],1); }
static long sys_lchown(struct shim_call *c) { return do_chown(c,AT_FDCWD_,0,c->args[1],c->args[2],0); }
static long sys_mknod(struct shim_call *c) { return do_mknod(c,AT_FDCWD_,0,c->args[1],c->args[2]); }
#endif

static const struct { long nr; shim_fast_fn fn; } handlers[]={
    {__NR_mkdirat,sys_mkdirat},
    {__NR_mknodat,sys_mknodat},
    {__NR_unlinkat,sys_unlinkat},
    {__NR_symlinkat,sys_symlinkat},
    {__NR_linkat,sys_linkat},
    {__NR_renameat,sys_renameat},
    {__NR_renameat2,sys_renameat2},
    {__NR_fchmodat,sys_fchmodat},
    {__NR_fchownat,sys_fchownat},
    {__NR_fchmod,sys_fchmod},
    {__NR_fchown,sys_fchown},
    {__NR_truncate,sys_truncate},
    {__NR_ftruncate,sys_ftruncate},
    {__NR_quotactl,sys_quotactl},
    {__NR_swapon,sys_swapon},
    {__NR_swapoff,sys_swapoff},
    {__NR_acct,sys_acct},
    {__NR_utimensat,sys_utimensat},
    {__NR_statfs,sys_statfs},
    {__NR_inotify_add_watch,sys_inotify_add_watch},
    {__NR_getxattr,sys_getxattr},
    {__NR_lgetxattr,sys_lgetxattr},
    {__NR_fgetxattr,sys_fgetxattr},
    {__NR_listxattr,sys_listxattr},
    {__NR_llistxattr,sys_llistxattr},
    {__NR_flistxattr,sys_flistxattr},
    {__NR_setxattr,sys_setxattr},
    {__NR_lsetxattr,sys_lsetxattr},
    {__NR_fsetxattr,sys_fsetxattr},
    {__NR_removexattr,sys_removexattr},
    {__NR_lremovexattr,sys_lremovexattr},
    {__NR_fremovexattr,sys_fsetxattr},
    {__NR_chdir,sys_chdir},
    {__NR_fchdir,sys_fchdir},
    {__NR_getcwd,sys_getcwd},
    {__NR_umask,sys_umask},
    {__NR_unshare,sys_unshare},
    {__NR_setns,sys_setns},
    {__NR_bind,sys_bind},
    {__NR_socket,sys_socket},
    {__NR_connect,sys_connect},
    {__NR_getsockname,sys_sockname},
    {__NR_getpeername,sys_sockname},
    {__NR_openat2,sys_no_walk},
    {__NR_open_tree,sys_no_walk},
    {__NR_move_mount,sys_no_walk},
    {__NR_fsopen,sys_no_walk},
    {__NR_fsconfig,sys_no_walk},
    {__NR_fsmount,sys_no_walk},
    {__NR_fspick,sys_no_walk},
    {__NR_mount_setattr,sys_no_walk},
    {__NR_name_to_handle_at,sys_no_walk},
    {__NR_open_by_handle_at,sys_no_walk},
#ifdef __NR_mkdir
    {__NR_mkdir,sys_mkdir},
    {__NR_rmdir,sys_rmdir},
    {__NR_unlink,sys_unlink},
    {__NR_rename,sys_rename},
    {__NR_link,sys_link},
    {__NR_symlink,sys_symlink},
    {__NR_chmod,sys_chmod},
    {__NR_chown,sys_chown},
    {__NR_lchown,sys_lchown},
    {__NR_mknod,sys_mknod},
#endif
};

void shim_fsops_arm(void) {
    for(unsigned i=0;i<sizeof(handlers)/sizeof(handlers[0]);i++)
        shim_set_fast((unsigned)handlers[i].nr,handlers[i].fn);
}
