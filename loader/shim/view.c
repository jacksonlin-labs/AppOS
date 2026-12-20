/* Where a guest path leads. proto.h, Views, has the model.
 *
 * A boot makes hundreds of thousands of path calls and a trip to the service costs about
 * 100 us on the slower device, so the walk happens here, in the trap handler, against
 * tables the service publishes: the mount rows of this process's namespace, the image
 * index, the node table. The service hears about a path only when the view itself
 * changes, or when an image directory is opened.
 *
 * The walk is the kernel's: one component at a time, with v->guest always the canonical
 * path so far, so ".." is a matter of text and can never climb past "/". Nothing a guest
 * names reaches the host unwalked: a link's text is the guest's and restarts the walk
 * in the guest's tree, whatever the backing, so no link leads to the host's root.
 *
 * Rows that hide others are not published, so "is there a mount here" is one hash probe
 * per component. A ROW_HOST component costs one readlinkat.
 *
 * With no image the root row is ROW_PASS with an empty prefix. Absolute paths are walked
 * so that mounts and nodes are found, and what falls out of the walk still on that row is
 * left to the host as the guest wrote it. Relative paths are the host's: VIEW_SKIP.
 *
 * Nothing here may block for long or take a lock across a host call that can fail
 * in a way that leaves it held. The cwd lock is the only one, held for a copy.
 */
#include "shim/internal.h"
#include <linux/stat.h>

#define MAX_LINKS 40U                /* the kernel's MAXSYMLINKS */
#define NAME_MAX_ 255U
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define CAP_DAC_OVERRIDE_ (1UL<<1)
#define CAP_DAC_READ_SEARCH_ (1UL<<2)
#define FD_NOTES 4096U

_Static_assert(sizeof(struct view_path)<SHIM_ALTSTACK_SIZE/4, "two paths fit the altstack");

static struct shim_fs main_fs;

/* Which entry a blob fd was opened as. Many paths share a blob, and their owners differ,
 * so the blob alone cannot say. fstat, /proc/self/fd/N and exec's guest name read this.
 * ino is what tells a reused number or a dup2 target: a miss falls back to the blob table.
 * A host fd's note has entry NOTE_HOST and the row it was opened through (M7-02): several
 * mounts can show one host directory (a FUSE view of /data/media, its pass_through bind,
 * /storage's binds of either), and /proc/self/fd/N names the one the open went through,
 * as d_path does with the file's vfsmount. */
struct fd_note { uint32_t entry; uint32_t row; uint64_t ino; };
static struct fd_note notes[FD_NOTES];
#define NOTE_HOST 0xffffffffU

int shim_view_on(void) {
    return shim_shm && __atomic_load_n(&shim_shm->image_root,__ATOMIC_RELAXED);
}

static int prefix_is(const char *s, const char *prefix) {
    while(*prefix) if(*s++!=*prefix++) return 0;
    return 1;
}

static uint32_t fnv(const char *s, size_t n) {
    uint32_t hash=APPOS_SHM_FNV_OFFSET;
    for(size_t i=0;i<n;i++) hash=(hash^(unsigned char)s[i])*APPOS_SHM_FNV_PRIME;
    return hash;
}

/* -- cwd and umask ---------------------------------------------------------------- */

struct shim_fs *shim_fs_of(struct shim_proc *p) { return p->fs?p->fs:&main_fs; }
static void fs_lock(struct shim_fs *f) {
    while(__atomic_exchange_n(&f->lock,1,__ATOMIC_ACQUIRE)) s0(sched_yield);
}
static void fs_unlock(struct shim_fs *f) { __atomic_store_n(&f->lock,0,__ATOMIC_RELEASE); }
void shim_fs_fork_lock(void) { fs_lock(&main_fs); }
void shim_fs_fork_unlock(void) { fs_unlock(&main_fs); }

size_t shim_cwd_get(struct shim_proc *p, char *out) {
    struct shim_fs *f=shim_fs_of(p);
    fs_lock(f);
    size_t n=slen(f->cwd);
    if(!n) { out[0]='/'; out[1]=0; n=1; }
    else memcpy(out,f->cwd,n+1);
    fs_unlock(f);
    return n;
}

/* A vfork child shares memory but not fs_struct, so it may not write its parent's. */
static struct shim_fs *fs_writable(struct shim_proc *p) {
    struct shim_thread *self=shim_current();
    if(!self->vfork_child || p->fs_owned) return shim_fs_of(p);
    struct shim_fs *copy=mapmem(sizeof(*copy),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    if(bad((long)copy)) return 0;
    struct shim_fs *from=shim_fs_of(p);
    fs_lock(from);
    memcpy(copy->cwd,from->cwd,sizeof(copy->cwd));
    copy->umask=from->umask;
    fs_unlock(from);
    p->fs=copy;
    p->fs_owned=1;
    return copy;
}

long shim_cwd_set(struct shim_proc *p, const char *path) {
    struct shim_fs *f=fs_writable(p);
    if(!f) return -ENOMEM;
    size_t n=slen(path);
    fs_lock(f);
    memcpy(f->cwd,path,n+1);
    fs_unlock(f);
    return 0;
}

long shim_umask_swap(struct shim_proc *p, unsigned mask) {
    struct shim_fs *f=fs_writable(p);
    if(!f) return -ENOMEM;
    unsigned old=f->umask;
    f->umask=mask&0777;
    return old;
}
unsigned shim_umask_get(struct shim_proc *p) { return shim_fs_of(p)->umask; }

void shim_fs_seed(const char *cwd, unsigned mask) {
    size_t n=slen(cwd);
    if(n<sizeof(main_fs.cwd)) memcpy(main_fs.cwd,cwd,n+1);
    main_fs.umask=mask;
}

/* -- the index -------------------------------------------------------------------- */

static const struct appos_index_header *index_header(void) {
    if(!shim_shm || !__atomic_load_n(&shim_shm->index_ready,__ATOMIC_ACQUIRE)) return 0;
    return (const void *)((const char *)shim_shm+APPOS_SHM_INDEX_OFFSET);
}
static const char *index_at(uint32_t off) {
    return (const char *)shim_shm+APPOS_SHM_INDEX_OFFSET+off;
}
const char *shim_ientry_key(const struct appos_ientry *e) { return index_at(e->key_off); }
const char *shim_ientry_target(const struct appos_ientry *e) { return index_at(e->target_off); }

const struct appos_ientry *shim_index_find(const char *key, size_t len) {
    const struct appos_index_header *h=index_header();
    if(!h) return 0;
    const uint32_t *table=(const void *)index_at(h->hash_off);
    const struct appos_ientry *entries=(const void *)index_at(h->entries_off);
    uint32_t hash=fnv(key,len);
    for(uint32_t i=hash&(h->hash_cap-1);;i=(i+1)&(h->hash_cap-1)) {
        uint32_t v=table[i];
        if(!v) return 0;
        const struct appos_ientry *e=&entries[v-1];
        if(e->hash!=hash || e->key_len!=len) continue;
        const char *k=index_at(e->key_off);
        size_t n=0;
        while(n<len && k[n]==key[n]) n++;
        if(n==len) return e;
    }
}

static int hex_value(char c) {
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    return -1;
}

/* The first entry with this content, from a blob's file name. */
static const struct appos_ientry *index_of_blob(const char *hex) {
    const struct appos_index_header *h=index_header();
    if(!h) return 0;
    uint8_t want[32];
    for(unsigned i=0;i<32;i++) {
        int a=hex_value(hex[2*i]), b=a<0?-1:hex_value(hex[2*i+1]);
        if(b<0) return 0;
        want[i]=(uint8_t)(a<<4|b);
    }
    if(hex[64]) return 0;
    const uint32_t *table=(const void *)index_at(h->blob_off);
    const struct appos_ientry *entries=(const void *)index_at(h->entries_off);
    uint32_t key=want[0]|(uint32_t)want[1]<<8|(uint32_t)want[2]<<16|(uint32_t)want[3]<<24;
    for(uint32_t i=key&(h->blob_cap-1);;i=(i+1)&(h->blob_cap-1)) {
        uint32_t v=table[i];
        if(!v) return 0;
        const struct appos_ientry *e=&entries[v-1];
        unsigned n=0;
        while(n<32 && e->blob[n]==want[n]) n++;
        if(n==32) return e;
    }
}

long shim_blob_path(const struct appos_ientry *e, char *out) {
    size_t n=slen(shim_shm->store);
    if(n+80>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    memcpy(out,shim_shm->store,n);
    char *o=out+n;
    for(const char *s="/blobs/";*s;) *o++=*s++;
    static const char digits[]="0123456789abcdef";
    *o++=digits[e->blob[0]>>4];
    *o++=digits[e->blob[0]&15];
    *o++='/';
    for(unsigned i=0;i<32;i++) { *o++=digits[e->blob[i]>>4]; *o++=digits[e->blob[i]&15]; }
    *o=0;
    return 0;
}

/* One of a file's own xattrs in the index. The value's length, or -ENODATA. */
long shim_ientry_xattr(const struct appos_ientry *e, const char *name, const char **value) {
    const char *p=index_at(e->xattr_off), *end=p+e->xattr_len;
    size_t want=slen(name);
    while(e->xattr_len && p+4<=end) {
        unsigned nlen=(unsigned char)p[0]|(unsigned)(unsigned char)p[1]<<8;
        unsigned vlen=(unsigned char)p[2]|(unsigned)(unsigned char)p[3]<<8;
        const char *n=p+4;
        if(nlen==want) {
            size_t i=0;
            while(i<want && n[i]==name[i]) i++;
            if(i==want) { *value=n+nlen; return vlen; }
        }
        p=n+nlen+vlen;
    }
    return -ENODATA;
}

/* The names, each NUL-terminated, as listxattr gives them. */
long shim_ientry_xattrs(const struct appos_ientry *e, char *out, size_t cap) {
    const char *p=index_at(e->xattr_off), *end=p+e->xattr_len;
    size_t o=0;
    while(e->xattr_len && p+4<=end) {
        unsigned nlen=(unsigned char)p[0]|(unsigned)(unsigned char)p[1]<<8;
        unsigned vlen=(unsigned char)p[2]|(unsigned)(unsigned char)p[3]<<8;
        if(o+nlen+1>cap) return -ERANGE;
        memcpy(out+o,p+4,nlen);
        o+=nlen;
        out[o++]=0;
        p+=4+nlen+vlen;
    }
    return (long)o;
}

/* -- the namespace ---------------------------------------------------------------- */

static const char *ns_at(unsigned slot) {
    return (const char *)shim_shm+APPOS_SHM_NS_OFFSET+slot*APPOS_SHM_NS_SIZE;
}
static const uint64_t *ns_seq(const char *ns) { return (const uint64_t *)ns; }
static const volatile struct appos_ns_row *ns_row(const char *ns, unsigned i) {
    return (const void *)(ns+APPOS_NS_ROWS_OFFSET+i*APPOS_NS_ROW_SIZE);
}

uint64_t shim_ns_inode(unsigned slot) {
    return ((const struct appos_ns_header *)ns_at(slot))->inode;
}

static void row_copy(const char *ns, const volatile struct appos_ns_row *r, struct view_row *out) {
    out->id=r->id;
    out->kind=r->kind;
    out->flags=r->flags;
    out->dev=r->dev;
    out->target_len=r->target_len;
    size_t n=r->back_len;
    if(n>=sizeof(out->back)) n=sizeof(out->back)-1;
    out->back_len=(uint32_t)n;
    const volatile char *text=ns+APPOS_NS_TEXT_OFFSET+r->back_off;
    for(size_t i=0;i<n;i++) out->back[i]=text[i];
    out->back[n]=0;
}

static int row_is(const char *ns, const volatile struct appos_ns_row *r, uint32_t hash,
                  const char *path, size_t len) {
    if(r->hash!=hash || r->target_len!=len) return 0;
    const volatile char *text=ns+APPOS_NS_TEXT_OFFSET+r->target_off;
    for(size_t i=0;i<len;i++) if(text[i]!=path[i]) return 0;
    return 1;
}

static int row_find(unsigned slot, const char *path, size_t len, struct view_row *out) {
    const char *ns=ns_at(slot);
    const volatile uint16_t *hash=(const void *)(ns+APPOS_NS_HASH_OFFSET);
    uint32_t h=fnv(path,len);
    for(;;) {
        uint64_t s=shim_seq_begin(ns_seq(ns));
        int found=0;
        unsigned i=h&(APPOS_NS_HASH-1);
        for(unsigned n=0;n<APPOS_NS_HASH;n++,i=(i+1)&(APPOS_NS_HASH-1)) {
            unsigned v=hash[i];
            if(!v) break;
            if(v>APPOS_NS_ROWS) break;   /* torn: the seqlock below sends this round again */
            const volatile struct appos_ns_row *r=ns_row(ns,v-1);
            if(!row_is(ns,r,h,path,len)) continue;
            row_copy(ns,r,out);
            found=1;
            break;
        }
        if(!shim_seq_changed(ns_seq(ns),s)) return found;
    }
}

/* The row a canonical path is on: its longest prefix with a mount on it. */
static int row_of(unsigned slot, const char *path, size_t len, struct view_row *out) {
    for(size_t n=len;n>1;n--)
        if((n==len || path[n]=='/') && row_find(slot,path,n,out)) return 1;
    return row_find(slot,"/",1,out);
}

static int row_by_id(unsigned slot, uint32_t id, struct view_row *out, char *target) {
    const char *ns=ns_at(slot);
    for(;;) {
        uint64_t s=shim_seq_begin(ns_seq(ns));
        int found=0;
        unsigned rows=((const struct appos_ns_header *)ns)->rows;
        for(unsigned i=0;i<rows && i<APPOS_NS_ROWS;i++) {
            const volatile struct appos_ns_row *r=ns_row(ns,i);
            if(r->id!=id) continue;
            row_copy(ns,r,out);
            size_t n=r->target_len;
            const volatile char *text=ns+APPOS_NS_TEXT_OFFSET+r->target_off;
            for(size_t k=0;k<n && k<SHIM_EXEC_PATH-1;k++) target[k]=text[k];
            target[n<SHIM_EXEC_PATH?n:SHIM_EXEC_PATH-1]=0;
            found=1;
            break;
        }
        if(!shim_seq_changed(ns_seq(ns),s)) return found;
    }
}

/* -- permissions ------------------------------------------------------------------ */

int shim_cred_in_group(const struct appos_cred *me, uint32_t gid) {
    if(me->fsgid==gid) return 1;
    uint32_t n=me->ngroups<APPOS_CRED_GROUPS?me->ngroups:APPOS_CRED_GROUPS;
    for(uint32_t i=0;i<n;i++) if(me->groups[i]==gid) return 1;
    return 0;
}

/* generic_permission and capable_wrt_inode_uidgid, for a caller described by uid and
 * caps. want is rwx as 421. */
static int perm_for(const struct appos_cred *me, uint32_t uid, uint64_t caps, uint32_t file_uid,
                    uint32_t file_gid, uint32_t mode, unsigned want) {
    unsigned bits=uid==file_uid?(mode>>6)&7:shim_cred_in_group(me,file_gid)?(mode>>3)&7:mode&7;
    if((bits&want)==want) return 1;
    int dir=S_ISDIR(mode);
    if(caps&CAP_DAC_OVERRIDE_) {
        if(!(want&1) || dir || (mode&0111)) return 1;
    }
    if((caps&CAP_DAC_READ_SEARCH_) && !(want&2) && (dir || !(want&1))) return 1;
    return 0;
}

int shim_view_allows(const struct appos_cred *me, uint32_t uid, uint32_t gid, uint32_t mode, unsigned want) {
    return !me || perm_for(me,me->fsuid,me->cap_eff,uid,gid,mode,want);
}

/* access(2) asks as the real ids. Root's caps count only for a root caller. */
int shim_view_allows_real(const struct appos_cred *me, uint32_t uid, uint32_t gid, uint32_t mode, unsigned want) {
    if(!me) return 1;
    uint64_t caps=me->uid?0:me->cap_prm;
    return perm_for(me,me->uid,caps,uid,gid,mode,want);
}

/* What the host has on a file, for a guest. */
long shim_meta_path(const char *host, struct appos_meta *m) {
    m->flags=0;
    long r=s4(lgetxattr,host,APPOS_META_XATTR,m,sizeof(*m));
    if(r==16 || r==(long)sizeof(*m)) return 0;
    return r<0?r:-ENODATA;
}
long shim_meta_fd(long fd, struct appos_meta *m) {
    m->flags=0;
    long r=s4(fgetxattr,fd,APPOS_META_XATTR,m,sizeof(*m));
    if(r==16 || r==(long)sizeof(*m)) return 0;
    return r<0?r:-ENODATA;
}

static long search_ok(const struct view_ctx *x, struct view_path *v) {
    const struct appos_cred *me=x->me;
    if(!me || (me->cap_eff&(CAP_DAC_OVERRIDE_|CAP_DAC_READ_SEARCH_))) return 0;
    if(v->row.kind==APPOS_ROW_TREE) {
        const struct appos_ientry *e=v->entry?v->entry:shim_index_find(v->text,v->text_len);
        return e && !shim_view_allows(me,e->uid,e->gid,e->mode,1)?-EACCES:0;
    }
    if(v->row.kind==APPOS_ROW_HOST) {
        struct appos_meta m;
        if(v->row.flags&APPOS_ROW_F_FUSE) return 0;     /* the daemon's to decide: anyone */
        if(shim_meta_path(v->text,&m)) return 0;
        return shim_view_allows(me,m.uid,m.gid,m.mode,1)?0:-EACCES;
    }
    return 0;
}

/* -- the walk --------------------------------------------------------------------- */

static void text_rebuild(struct view_path *v) {
    size_t n=v->row.back_len, skip=v->row.target_len>1?v->row.target_len:0;
    size_t r=v->guest_len-skip;
    const char *rel=v->guest+skip;
    if(r==1 && rel[0]=='/') r=0;
    memcpy(v->text,v->row.back,n);
    memcpy(v->text+n,rel,r);
    n+=r;
    if(!n) v->text[n++]='/';
    v->text[n]=0;
    v->text_len=n;
}

static void guest_pop(struct view_path *v) {
    size_t n=v->guest_len;
    while(n>1 && v->guest[n-1]!='/') n--;
    if(n>1) n--;
    v->guest[n]=0;
    v->guest_len=n;
}

static void place(const struct view_ctx *x, struct view_path *v) {
    row_of(x->proc->ns,v->guest,v->guest_len,&v->row);
    text_rebuild(v);
    v->entry=0;
    v->dir=1;
}

/* A number in a path, whatever follows. */
static const char *number_at(const char *s, unsigned long *out) {
    unsigned long n=0;
    const char *p=s;
    for(;*p>='0' && *p<='9' && n<=0xffffffffUL;p++) n=n*10+(unsigned long)(*p-'0');
    if(p==s) return 0;
    *out=n;
    return p;
}

/* Three names under /proc/<self> lead out of /proc, and the kernel's answer would be the
 * host's. 1 if the path so far is one of those, with where it leads in v->link. */
static long proc_magic(const struct view_ctx *x, struct view_path *v, int last) {
    const char *s=v->guest+6, *t;
    unsigned long n;
    if(!prefix_is(v->guest,"/proc/")) return 0;
    if(prefix_is(s,"self/")) t=s+4;
    else if(prefix_is(s,"thread-self/")) t=s+11;
    else if((t=number_at(s,&n)) && *t=='/' && shim_id_g2h((long)n)==s0(getpid)) {}
    else return 0;
    if(equal(t,"/root")) { v->link[0]='/'; v->link[1]=0; return 1; }
    if(equal(t,"/cwd")) { shim_cwd_get(x->proc,v->link); return 1; }
    const char *f=0;
    if(prefix_is(t,"/fd/")) f=number_at(t+4,&n);
    if(f && !*f) return shim_vfd_guest_text((long)n,x->proc,v->link,last);
    return 0;
}

static long step(const struct view_ctx *x, struct view_path *v, int last) {
    v->entry=0;
    v->exists=1;
    v->dir=1;
    switch(v->row.kind) {
    case APPOS_ROW_TREE: {
        const struct appos_ientry *e=shim_index_find(v->text,v->text_len);
        if(e && !(e->flags&APPOS_IENTRY_F_PAYLOAD)!=!(v->row.flags&APPOS_ROW_F_PAYLOAD)) e=0;
        if(!e) { v->exists=0; v->dir=0; return 0; }
        v->entry=e;
        v->dir=S_ISDIR(e->mode);
        if(!S_ISLNK(e->mode)) return 0;
        size_t n=e->target_len;
        if(n>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
        memcpy(v->link,shim_ientry_target(e),n);
        v->link[n]=0;
        return 1;
    }
    case APPOS_ROW_HOST: {
        long n=s4(readlinkat,AT_FDCWD_,v->text,v->link,SHIM_EXEC_PATH-1);
        if(n>=0) { v->link[n]=0; v->dir=0; return 1; }
        if(n==-EINVAL) return 0;
        if(n==-ENOENT) { v->exists=0; v->dir=0; return 0; }
        return n;
    }
    case APPOS_ROW_PASS:
        return shim_view_on()?proc_magic(x,v,last):0;
    default:
        return 0;
    }
}

/* A node shadows whatever else the path is. */
static long node_here(struct view_path *v) {
    long id=shim_vfd_node_find(v->guest,v->guest_len);
    if(id<0 || !shim_vfd_node_copy((unsigned)id,&v->vn)) return 0;
    v->node=id;
    v->exists=1;
    v->entry=0;
    v->dir=S_ISDIR(v->vn.mode);
    if(!S_ISLNK(v->vn.mode)) return 0;
    const char *text=v->vn.path+v->vn.link_off;
    size_t n=slen(text);
    memcpy(v->link,text,n+1);
    v->node=-1;
    v->node_link=1;
    return 1;
}

/* Where a walk starts. */
static long base_set(const struct view_ctx *x, long dirfd, struct view_path *v) {
    if(v->rest[0]=='/') {
        v->guest[0]='/';
        v->guest[1]=0;
        v->guest_len=1;
    } else if(dirfd==AT_FDCWD_) {
        v->guest_len=shim_cwd_get(x->proc,v->guest);
    } else {
        long n=shim_vfd_dir_text(dirfd,x->proc,v->guest);
        if(n<0) return n;
        v->guest_len=(size_t)n;
    }
    return 0;
}

/* v->rest holds the guest's path. Returns 0 with v filled, or -errno. */
long shim_view_walk(const struct view_ctx *x, long dirfd, unsigned how, struct view_path *v) {
    /* The kernel reads dirfd as an int: a caller's `mov w0, #-100` leaves the upper half
     * of the register zero, and that is still AT_FDCWD (M3-03). */
    dirfd=(int)dirfd;
    size_t rest_len=slen(v->rest), at=0;
    unsigned links=0;
    int gone=0;
    v->node=-1;
    v->entry=0;
    v->exists=1;
    v->is_link=0;
    v->followed=0;
    v->node_link=0;
    v->name=0;
    v->name_len=0;
    v->must_dir=rest_len>1 && v->rest[rest_len-1]=='/';
    long r=base_set(x,dirfd,v);
    if(r) return r;
    place(x,v);
    for(;;) {
        while(v->rest[at]=='/') at++;
        if(!v->rest[at]) break;
        size_t len=0;
        while(v->rest[at+len] && v->rest[at+len]!='/') len++;
        size_t after=at+len;
        while(v->rest[after]=='/') after++;
        int last=!v->rest[after];
        const char *name=v->rest+at;
        if(!gone) {
            if(!v->dir) return -ENOTDIR;
            r=search_ok(x,v);
            if(r) return r;
        }
        if(len==1 && name[0]=='.') {
            if(gone) return -ENOENT;
            at=after;
            if(last) break;
            continue;
        }
        if(len==2 && name[0]=='.' && name[1]=='.') {
            if(gone) return -ENOENT;
            guest_pop(v);
            place(x,v);
            at=after;
            if(last) break;
            continue;
        }
        if(len>NAME_MAX_) return -ENAMETOOLONG;
        if((how&VIEW_PARENT) && last) {
            v->name=name;
            v->name_len=len;
            v->rest[at+len]=0;
            return gone?-ENOENT:0;
        }
        if(v->guest_len+len+2>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
        if(v->guest_len>1) v->guest[v->guest_len++]='/';
        memcpy(v->guest+v->guest_len,name,len);
        v->guest_len+=len;
        v->guest[v->guest_len]=0;
        at=after;
        v->node=-1;
        if(row_find(x->proc->ns,v->guest,v->guest_len,&v->row)) {
            text_rebuild(v);
            gone=0;
        } else {
            if(v->text_len+len+2>=VIEW_TEXT) return -ENAMETOOLONG;
            if(v->text[v->text_len-1]!='/') v->text[v->text_len++]='/';
            memcpy(v->text+v->text_len,name,len);
            v->text_len+=len;
            v->text[v->text_len]=0;
        }
        long kind=gone?0:step(x,v,last);
        if(kind<0) return kind;
        if(!kind && (last || v->row.kind==APPOS_ROW_NODES)) {
            kind=node_here(v);
            if(!kind && v->node<0 && v->row.kind==APPOS_ROW_NODES) {
                int root=v->guest_len==v->row.target_len && !(v->row.flags&APPOS_ROW_F_ABSENT);
                v->exists=root;
                v->dir=root;
            }
        }
        if(kind) {
            if(last && !(how&VIEW_FOLLOW) && !v->must_dir) {
                v->is_link=1;
                v->dir=0;
                /* A link node is there whatever its directory is: in a nodes row
                 * the directories are only the nodes' paths (/dev/block/by-name). */
                if(v->node_link) gone=0;
                at=after;
                continue;
            }
            if(++links>MAX_LINKS) return -ELOOP;
            v->followed=1;
            v->node_link=0;
            size_t a=slen(v->link), b=slen(v->rest+at);
            if(a+b+2>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
            /* v->link and the rest of v->rest become the new rest. */
            size_t total=a;
            if(b) {
                v->link[a]='/';
                memcpy(v->link+a+1,v->rest+at,b);
                total+=b+1;
            }
            v->link[total]=0;
            memcpy(v->rest,v->link,total+1);
            at=0;
            if(v->rest[0]=='/') { v->guest[0]='/'; v->guest[1]=0; v->guest_len=1; }
            else guest_pop(v);
            place(x,v);
            gone=0;
            v->node=-1;
            continue;
        }
        if(!v->exists && !last && v->node<0) gone=1;
    }
    if(gone && v->node<0) return -ENOENT;
    /* A walk that ended on "." or "..", or never took a step. */
    if(v->row.kind==APPOS_ROW_TREE && !v->entry && v->exists && v->node<0) {
        long kind=step(x,v,1);
        if(kind<0) return kind;
        if(kind) { v->is_link=1; v->dir=0; }
    }
    if(v->row.kind==APPOS_ROW_NODES && v->node<0 && v->guest_len==v->row.target_len) {
        v->exists=!(v->row.flags&APPOS_ROW_F_ABSENT);
        v->dir=v->exists;
    }
    if(v->must_dir) {
        if(v->exists && !v->dir && v->row.kind!=APPOS_ROW_PASS) return -ENOTDIR;
        if(v->row.kind==APPOS_ROW_HOST || v->row.kind==APPOS_ROW_PASS) {
            if(v->text_len+1<VIEW_TEXT && v->text[v->text_len-1]!='/') {
                v->text[v->text_len++]='/';
                v->text[v->text_len]=0;
            }
        }
    }
    return 0;
}

/* A trapped call's path. VIEW_SKIP: the host's, as the guest wrote it. */
long shim_view_begin(struct shim_call *c, long dirfd, long addr, unsigned how, struct view_path *v) {
    if(!shim_shm) return VIEW_SKIP;
    long n=shim_path_copy(v->rest,addr);
    if(n<0) return n;
    if(!n) return -ENOENT;
    (void)c;
    if(v->rest[0]!='/' && !shim_view_on()) return VIEW_SKIP;
    struct shim_thread *self=shim_current();
    struct view_ctx x={shim_id_on()?&self->cred:0,self->proc};
    return shim_view_walk(&x,dirfd,how,v);
}

const char *shim_view_host_text(const struct view_path *v) {
    return shim_view_on() || v->followed?v->text:0;
}

int shim_view_kind(const struct view_path *v) {
    if(v->node>=0) return VP_NODE;
    switch(v->row.kind) {
    case APPOS_ROW_TREE: return VP_TREE;
    case APPOS_ROW_HOST: return VP_HOST;
    case APPOS_ROW_NODES: return VP_NODES;
    default: return VP_PASS;
    }
}

/* Under a VIEW_PARENT walk: the child named, in text and guest. */
long shim_view_child(struct view_path *v) {
    size_t n=v->name_len;
    if(v->text_len+n+2>=VIEW_TEXT || v->guest_len+n+2>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    if(v->text[v->text_len-1]!='/') v->text[v->text_len++]='/';
    memcpy(v->text+v->text_len,v->name,n);
    v->text_len+=n;
    v->text[v->text_len]=0;
    if(v->guest_len>1) v->guest[v->guest_len++]='/';
    memcpy(v->guest+v->guest_len,v->name,n);
    v->guest_len+=n;
    v->guest[v->guest_len]=0;
    return 0;
}

int shim_view_is_mountpoint(const struct view_ctx *x, const struct view_path *v) {
    struct view_row r;
    return row_find(x->proc->ns,v->guest,v->guest_len,&r);
}

/* -- host paths back to guest paths ----------------------------------------------- */

static int under(const char *path, const char *dir, size_t n) {
    for(size_t i=0;i<n;i++) if(path[i]!=dir[i]) return 0;
    return !path[n] || path[n]=='/' || (n && dir[n-1]=='/');
}

static long guest_join(char *out, const char *target, size_t tlen, const char *rest) {
    size_t r=slen(rest);
    if(tlen==1) tlen=r?0:1;          /* "/" plus "/x" */
    if(tlen+r>=SHIM_EXEC_PATH) return -ENAMETOOLONG;
    for(size_t i=0;i<tlen;i++) out[i]=target[i];
    memcpy(out+tlen,rest,r+1);
    return (long)(tlen+r);
}

/* The best row for a host path or a tree key: the longest backing that holds it. */
static long reverse_rows(unsigned slot, const char *text, int tree, int payload, char *out) {
    const char *ns=ns_at(slot);
    char target[SHIM_EXEC_PATH];
    for(;;) {
        uint64_t s=shim_seq_begin(ns_seq(ns));
        long best=-1, skip=0;
        size_t tlen=0;
        unsigned rows=((const struct appos_ns_header *)ns)->rows;
        for(unsigned i=0;i<rows && i<APPOS_NS_ROWS;i++) {
            const volatile struct appos_ns_row *r=ns_row(ns,i);
            uint32_t kind=r->kind;
            if(tree?kind!=APPOS_ROW_TREE:kind!=APPOS_ROW_HOST && kind!=APPOS_ROW_PASS) continue;
            if(tree && !(r->flags&APPOS_ROW_F_PAYLOAD)!=!payload) continue;
            size_t n=r->back_len;
            if(n>=VIEW_BACK) continue;
            char back[VIEW_BACK];
            const volatile char *t=ns+APPOS_NS_TEXT_OFFSET+r->back_off;
            for(size_t k=0;k<n;k++) back[k]=t[k];
            back[n]=0;
            if(!under(text,back,n)) continue;
            if(best>=0 && (long)n<=skip) continue;
            best=i;
            skip=(long)n;
            tlen=r->target_len;
            const volatile char *g=ns+APPOS_NS_TEXT_OFFSET+r->target_off;
            for(size_t k=0;k<tlen && k<SHIM_EXEC_PATH-1;k++) target[k]=g[k];
        }
        if(shim_seq_changed(ns_seq(ns),s)) continue;
        if(best<0) return -ENOENT;
        return guest_join(out,target,tlen,text+skip);
    }
}

static long entry_guest(unsigned slot, const struct appos_ientry *e, uint32_t row, char *out) {
    const char *key=shim_ientry_key(e);
    if(row) {
        struct view_row r;
        char target[SHIM_EXEC_PATH];
        if(row_by_id(slot,row,&r,target) && r.kind==APPOS_ROW_TREE && under(key,r.back,r.back_len))
            return guest_join(out,target,r.target_len,key+r.back_len);
    }
    return reverse_rows(slot,key,1,!!(e->flags&APPOS_IENTRY_F_PAYLOAD),out);
}

/* e 0: a host fd, opened through row (NOTE_HOST). */
void shim_fd_note(long fd, const struct appos_ientry *e, uint32_t row, uint64_t ino) {
    if((unsigned long)fd>=FD_NOTES) return;
    const struct appos_index_header *h=index_header();
    if(!h && e) return;
    const struct appos_ientry *entries=h?(const void *)index_at(h->entries_off):0;
    __atomic_store_n(&notes[fd].ino,0,__ATOMIC_RELAXED);
    notes[fd].entry=e?(uint32_t)(e-entries):NOTE_HOST;
    notes[fd].row=row;
    __atomic_store_n(&notes[fd].ino,ino,__ATOMIC_RELEASE);
}

/* The entry behind a host fd of the store. link is its /proc/self/fd text, or 0. */
const struct appos_ientry *shim_fd_entry(long fd, uint64_t ino, const char *link, uint32_t *row) {
    const struct appos_index_header *h=index_header();
    if(!h) return 0;
    *row=0;
    if((unsigned long)fd<FD_NOTES && __atomic_load_n(&notes[fd].ino,__ATOMIC_ACQUIRE)==ino
       && notes[fd].entry!=NOTE_HOST) {
        const struct appos_ientry *entries=(const void *)index_at(h->entries_off);
        *row=notes[fd].row;
        return &entries[notes[fd].entry];
    }
    if(!link) return 0;
    size_t n=slen(shim_shm->store);
    const char *s=link;
    for(size_t i=0;i<n;i++) if(s[i]!=shim_shm->store[i]) return 0;
    s+=n;
    if(!prefix_is(s,"/blobs/")) return 0;
    s+=7;
    if(slen(s)!=67 || s[2]!='/') return 0;
    return index_of_blob(s+3);
}

/* st_dev of a mount, which a stat of its paths shows. */
uint32_t shim_view_row_dev(struct shim_proc *p, uint32_t row) {
    struct view_row r;
    char target[SHIM_EXEC_PATH];
    if(row && row_by_id(p->ns,row,&r,target)) return r.dev;
    return row_find(p->ns,"/",1,&r)?r.dev:0;
}

/* A host path as the guest knows it: unchanged if it has no name there. */
long shim_view_guest_of(struct shim_proc *p, long fd, uint64_t ino, const char *host, char *out) {
    uint32_t row=0;
    if(fd>=0 && (unsigned long)fd<FD_NOTES && ino && __atomic_load_n(&notes[fd].ino,__ATOMIC_ACQUIRE)==ino
       && notes[fd].entry==NOTE_HOST) {
        struct view_row r;
        char target[SHIM_EXEC_PATH];
        if(row_by_id(p->ns,notes[fd].row,&r,target) && r.kind==APPOS_ROW_HOST && under(host,r.back,r.back_len))
            return guest_join(out,target,r.target_len,host+r.back_len);
    }
    if(index_header()) {
        const struct appos_ientry *e=shim_fd_entry(fd,ino,host,&row);
        if(e) {
            long n=entry_guest(p->ns,e,row,out);
            if(n>=0) return n;
        }
    }
    long n=reverse_rows(p->ns,host,0,0,out);
    if(n>=0) return n;
    n=(long)slen(host);
    memcpy(out,host,(size_t)n+1);
    return n;
}

/* Where a file sits as the guest names it, for a host path in no blob. */
long shim_view_reverse(struct shim_proc *p, const char *host, char *out) {
    return reverse_rows(p->ns,host,0,0,out);
}

static int rel_safe(const char *s, size_t n) {
    if(!n || s[0]=='/' || s[n-1]=='/') return 0;
    const char *p=s;
    while(*p) {
        const char *q=p;
        while(*q && *q!='/') q++;
        size_t len=(size_t)(q-p);
        if(!len || (len==1 && p[0]=='.') || (len==2 && p[0]=='.' && p[1]=='.')) return 0;
        p=*q?q+1:q;
    }
    return 1;
}

static int is_host_sock(const char *path) {
    struct stat st;
    return !s4(newfstatat,AT_FDCWD_,path,&st,AT_SYMLINK_NOFOLLOW_) && S_ISSOCK(st.st_mode);
}

/* Snapshot row i's kind and host backing under seqlock. Returns 1 if valid, 0 if i>=rows,
 * -1 if the namespace generation changed from *gen (caller restarts the scan). */
static int row_back_snap(const char *ns, unsigned i, uint64_t *gen, int have_gen,
                         uint32_t *kind, char *back, size_t *blen) {
    for(;;) {
        uint64_t s=shim_seq_begin(ns_seq(ns));
        if(have_gen && s!=*gen) { *gen=s; return -1; }
        unsigned rows=((const struct appos_ns_header *)ns)->rows;
        if(i>=rows || i>=APPOS_NS_ROWS) {
            if(shim_seq_changed(ns_seq(ns),s)) continue;
            *gen=s;
            return 0;
        }
        const volatile struct appos_ns_row *r=ns_row(ns,i);
        uint32_t k=r->kind;
        size_t n=r->back_len;
        if(n>=VIEW_BACK) n=VIEW_BACK-1;
        const volatile char *t=ns+APPOS_NS_TEXT_OFFSET+r->back_off;
        for(size_t j=0;j<n;j++) back[j]=t[j];
        back[n]=0;
        if(shim_seq_changed(ns_seq(ns),s)) continue;
        *gen=s;
        *kind=k;
        *blen=n;
        return 1;
    }
}

/* Snapshot row i's guest target path if the namespace generation still matches gen. */
static int row_target_snap(const char *ns, unsigned i, uint64_t gen, char *target, size_t *tlen) {
    uint64_t s=shim_seq_begin(ns_seq(ns));
    if(s!=gen) return 0;
    unsigned rows=((const struct appos_ns_header *)ns)->rows;
    if(i>=rows || i>=APPOS_NS_ROWS) return 0;
    const volatile struct appos_ns_row *r=ns_row(ns,i);
    size_t n=r->target_len;
    if(n>=SHIM_EXEC_PATH) n=SHIM_EXEC_PATH-1;
    const volatile char *g=ns+APPOS_NS_TEXT_OFFSET+r->target_off;
    for(size_t j=0;j<n;j++) target[j]=g[j];
    target[n]=0;
    if(shim_seq_changed(ns_seq(ns),s)) return 0;
    *tlen=n;
    return 1;
}

/* Reverse a relative AF_UNIX sun_path written by sun_host when the full host path exceeded
 * SUN_PATH: either "<back_base>/<subpath>" (preferred, chdir to backing's parent) or
 * "<subpath>" (chdir to backing). Verifies lstat S_ISSOCK outside the seqlock; if the
 * socket was unlinked after bind, accepts a unique "<back_base>/<subpath>" match. */
long shim_view_reverse_rel(struct shim_proc *p, const char *rel, char *out) {
    size_t rlen=slen(rel);
    if(rlen>=128 || !rel_safe(rel,rlen)) return -ENOENT;
    const char *ns=ns_at(p->ns);
    char back[VIEW_BACK], cand[VIEW_BACK+132], target[SHIM_EXEC_PATH];
    for(;;) {
        uint64_t gen=0;
        int have_gen=0, restarted=0;
        int best1=-1, best2=-1, uniq=-1;
        size_t best1_len=0, best2_len=0, best1_off=0, uniq_off=0;
        unsigned prefix_hits=0;
        for(unsigned i=0;i<APPOS_NS_ROWS;i++) {
            uint32_t kind=0;
            size_t blen=0;
            int got=row_back_snap(ns,i,&gen,have_gen,&kind,back,&blen);
            have_gen=1;
            if(got<0) { restarted=1; break; }
            if(!got) break;
            if(kind!=APPOS_ROW_HOST && kind!=APPOS_ROW_PASS) continue;
            while(blen>1 && back[blen-1]=='/') blen--;
            if(!blen) continue;

            /* Mode 1: rel starts with "<last_component_of_back>/". */
            if(blen>1) {
                size_t slash=blen;
                while(slash>0 && back[slash-1]!='/') slash--;
                size_t base_len=blen-slash;
                if(base_len>0 && rlen>base_len && rel[base_len]=='/') {
                    size_t k=0;
                    while(k<base_len && rel[k]==back[slash+k]) k++;
                    if(k==base_len) {
                        const char *tail=rel+base_len;   /* begins with '/' */
                        size_t tlen=rlen-base_len;
                        if(blen+tlen<sizeof(cand)) {
                            memcpy(cand,back,blen);
                            memcpy(cand+blen,tail,tlen+1);
                            if(is_host_sock(cand)) {
                                if(best1<0 || blen>best1_len) {
                                    best1=(int)i;
                                    best1_len=blen;
                                    best1_off=base_len;
                                }
                            } else {
                                prefix_hits++;
                                if(prefix_hits==1) { uniq=(int)i; uniq_off=base_len; }
                            }
                        }
                    }
                }
            }

            /* Mode 2: rel is relative to back itself ("<subpath>"). */
            size_t need=blen+(back[blen-1]=='/'?0:1)+rlen;
            if(need<sizeof(cand)) {
                size_t pos=blen;
                memcpy(cand,back,blen);
                if(cand[pos-1]!='/') cand[pos++]='/';
                memcpy(cand+pos,rel,rlen+1);
                if(is_host_sock(cand) && (best2<0 || blen>best2_len)) {
                    best2=(int)i;
                    best2_len=blen;
                }
            }
        }
        if(restarted) continue;

        int pick=-1;
        const char *rest=0;
        char slash_rel[130];
        if(best1>=0) { pick=best1; rest=rel+best1_off; }
        else if(best2>=0) {
            pick=best2;
            slash_rel[0]='/';
            memcpy(slash_rel+1,rel,rlen+1);
            rest=slash_rel;
        } else if(prefix_hits==1 && uniq>=0) {
            pick=uniq;
            rest=rel+uniq_off;
        }
        if(pick<0) return -ENOENT;
        size_t tlen=0;
        if(!row_target_snap(ns,(unsigned)pick,gen,target,&tlen)) continue;
        return guest_join(out,target,tlen,rest);
    }
}

/* -- shared storage (M7-07, proto.h Shared storage) -------------------------------- */

static int fuse_row(const struct view_row *r) {
    return r->kind==APPOS_ROW_HOST && (r->flags&APPOS_ROW_F_FUSE);
}

int shim_view_fuse(const struct view_path *v) { return fuse_row(&v->row); }

static int word_is(const char *p, const char *w, const char **end) {
    while(*w) if(*p++!=*w++) return 0;
    if(*p && *p!='/') return 0;
    *end=p;
    return 1;
}

/* <user>/Android/data and <user>/Android/obb, and what is below them: vold's, by package. */
static int fuse_private(const char *rel) {
    const char *p=rel;
    while(*p && *p!='/') p++;
    if(p==rel || *p!='/') return 0;
    if(!word_is(p+1,"Android",&p) || *p!='/') return 0;
    return word_is(p+1,"data",&p) || word_is(p+1,"obb",&p);
}

/* The owner view of a file below a FUSE row (docs/12 §8.2 4): host is its host path. */
static void fuse_meta(const struct view_row *r, const char *host, struct appos_meta *m) {
    if(!fuse_row(r) || !under(host,r->back,r->back_len)) return;
    const char *rel=host+r->back_len;
    while(*rel=='/') rel++;
    if(fuse_private(rel)) return;
    m->gid=APPOS_AID_MEDIA_RW;
    if(S_ISDIR(m->mode)) m->mode=(m->mode&S_IFMT)|02770;
    else if(S_ISREG(m->mode)) m->mode=(m->mode&S_IFMT)|0660;
}

void shim_view_fuse_meta(const struct view_path *v, struct appos_meta *m) { fuse_meta(&v->row,v->text,m); }

/* A file made through a FUSE row is the daemon's on the lower, as FuseDaemon makes it there
 * as MediaProvider: media_rw's, its group rwx, so that MediaProvider (in media_rw), whose own
 * view is the lower's, can scan what an app made (§8.2 item 4: "written as media_rw"). Below
 * <user>/Android/data and obb the maker's ids stay, as there. */
void shim_view_fuse_new(const struct view_path *v, struct appos_meta *m) {
    if(!fuse_row(&v->row) || !under(v->text,v->row.back,v->row.back_len)) return;
    const char *rel=v->text+v->row.back_len;
    while(*rel=='/') rel++;
    if(fuse_private(rel)) return;
    m->uid=APPOS_AID_MEDIA_RW;
    m->gid=APPOS_AID_MEDIA_RW;
    if(S_ISDIR(m->mode)) m->mode=(m->mode&S_IFMT)|02770;
    else if(S_ISREG(m->mode)) m->mode=(m->mode&S_IFMT)|0660;
}

/* fstat of a host fd that was opened through a FUSE row: the same view. */
void shim_view_fd_fuse_meta(struct shim_proc *p, long fd, uint64_t ino, struct appos_meta *m) {
    if(fd<0 || (unsigned long)fd>=FD_NOTES || !ino || __atomic_load_n(&notes[fd].ino,__ATOMIC_ACQUIRE)!=ino
       || notes[fd].entry!=NOTE_HOST) return;
    struct view_row r;
    char target[SHIM_EXEC_PATH];
    if(!row_by_id(p->ns,notes[fd].row,&r,target) || !fuse_row(&r)) return;
    char self[32], link[SHIM_EXEC_PATH], *o=self, d[12];
    for(const char *t="/proc/self/fd/";*t;) *o++=*t++;
    unsigned long n=(unsigned long)fd; unsigned k=0;
    do { d[k++]=(char)('0'+n%10); n/=10; } while(n);
    while(k) *o++=d[--k];
    *o=0;
    long len=s4(readlinkat,AT_FDCWD_,self,link,sizeof(link)-1);
    if(len<=0) return;
    link[len]=0;
    fuse_meta(&r,link,m);
}

/* A file below a FUSE row was written, made, renamed or removed: the service debounces it
 * and has the guest agent scan it. Nothing waits on the answer. */
void shim_view_media_note(struct shim_call *c, const struct view_path *v) {
    if(!fuse_row(&v->row) || !v->text_len) return;
    long args[6]={(long)v->text,(long)v->text_len,0,0,0,0};
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    shim_service_request(c,APPOS_NR_MEDIA_NOTE,args,&reply);
}
