#include "bd.h"

static const char *cmdname(unsigned c) {
#define C(x) case x:return #x
    switch(c) {
    C(BC_TRANSACTION); C(BC_REPLY); C(BC_ACQUIRE_RESULT); C(BC_FREE_BUFFER);
    C(BC_INCREFS); C(BC_ACQUIRE); C(BC_RELEASE); C(BC_DECREFS); C(BC_INCREFS_DONE);
    C(BC_ACQUIRE_DONE); C(BC_REGISTER_LOOPER); C(BC_ENTER_LOOPER); C(BC_EXIT_LOOPER);
    C(BC_REQUEST_DEATH_NOTIFICATION); C(BC_CLEAR_DEATH_NOTIFICATION); C(BC_DEAD_BINDER_DONE);
    C(BC_TRANSACTION_SG); C(BC_REPLY_SG); C(BC_ATTEMPT_ACQUIRE);
    C(BR_ERROR); C(BR_OK); C(BR_TRANSACTION); C(BR_TRANSACTION_SEC_CTX); C(BR_REPLY);
    C(BR_ACQUIRE_RESULT); C(BR_DEAD_REPLY); C(BR_TRANSACTION_COMPLETE); C(BR_INCREFS);
    C(BR_ACQUIRE); C(BR_RELEASE); C(BR_DECREFS); C(BR_ATTEMPT_ACQUIRE); C(BR_NOOP);
    C(BR_SPAWN_LOOPER); C(BR_FINISHED); C(BR_DEAD_BINDER); C(BR_CLEAR_DEATH_NOTIFICATION_DONE);
    C(BR_FAILED_REPLY); C(BR_FROZEN_REPLY); C(BR_ONEWAY_SPAM_SUSPECT); C(BR_TRANSACTION_PENDING_FROZEN);
    C(BR_FROZEN_BINDER); C(BR_CLEAR_FREEZE_NOTIFICATION_DONE);
    default:return 0;
    }
#undef C
}
const char *bd_handle(uint32_t h) {
    if(!h) return "0";
    struct sc_actor *a=sc_self(); unsigned i;
    for(i=0;i<a->nh;i++) if(a->handles[i]==h) break;
    if(i==a->nh) { if(i==512) sc_fail("handle overflow"); a->handles[a->nh++]=h; }
    static char names[SC_ACTORS][32]; char *s=names[a-sc_shared->actors]; sc_fmt(s,32,"h#%u",i+1); return s;
}
int bd_inside(struct bd *b,uint64_t p,size_t n) {
    uint64_t base=(uint64_t)b->map; return b->map && p>=base && p-base<=b->size && n<=b->size-(p-base);
}
const char *bd_buffer(struct bd *b,uint64_t p) {
    if(!bd_inside(b,p,1)) return "OUTSIDE";
    struct sc_actor *a=sc_self(); unsigned i;
    for(i=0;i<a->nb;i++) if(a->buffers[i]==p) break;
    if(i==a->nb) { if(i==1024) sc_fail("buffer overflow"); a->buffers[a->nb++]=p; }
    static char names[SC_ACTORS][32]; char *s=names[a-sc_shared->actors]; sc_fmt(s,32,"b#%u",i+1); return s;
}
void bd_open(struct bd *b,int flags) {
    memset(b,0,sizeof(*b)); b->fd=sc_open(sc_shared->device,O_RDWR|O_CLOEXEC|flags);
    sc_log("open private -> %s",b->fd<0?sc_err(b->fd):"ok");
    if(b->fd<0) sc_fail("private open");
}
long bd_mmap(struct bd *b,size_t size,int prot) {
    if(!size) size=1024*1024-2*PAGE;
    void *p=sc_map(size,prot,MAP_PRIVATE|MAP_NORESERVE,b->fd);
    sc_log("mmap size=%lu prot=%x -> %s",(unsigned long)size,(unsigned)prot,(long)p<0?sc_err((long)p):"ok");
    if((long)p>=0 && !b->map) b->map=p,b->size=size;
    else if((long)p>=0) s2(munmap,p,size);
    return (long)p<0?(long)p:0;
}
long bd_ioctl(struct bd *b,unsigned c,void *p) {
    const char *name="UNKNOWN";
#define N(x) if(c==x) name=#x
    N(BINDER_VERSION); N(BINDER_SET_MAX_THREADS); N(BINDER_ENABLE_ONEWAY_SPAM_DETECTION);
    N(BINDER_SET_CONTEXT_MGR_EXT); N(BINDER_SET_CONTEXT_MGR); N(BINDER_SET_IDLE_TIMEOUT);
    N(BINDER_SET_IDLE_PRIORITY); N(BINDER_GET_EXTENDED_ERROR); N(BINDER_GET_NODE_DEBUG_INFO);
    N(BINDER_GET_NODE_INFO_FOR_REF); N(BINDER_THREAD_EXIT); N(BINDER_WRITE_READ);
    N(BINDER_FREEZE); N(BINDER_GET_FROZEN_INFO);
#undef N
    long r=s3(ioctl,b->fd,c,p); char tail[256]={0};
    if(c==BINDER_VERSION) sc_fmt(tail,sizeof(tail)," version=%d",((struct binder_version *)p)->protocol_version);
    if(c==BINDER_GET_EXTENDED_ERROR) {
        struct binder_extended_error *e=p; const char *n=cmdname(e->command);
        /* Preserve ID equality without exposing the global transaction counter. */
        char id[32]; sc_fmt(id,sizeof(id),"0");
        if(e->id) {
            struct sc_actor *a=sc_self(); unsigned i;
            for(i=0;i<a->ne;i++) if(a->errors[i]==e->id) break;
            if(i==a->ne) { if(i==512) sc_fail("error ID overflow"); a->errors[a->ne++]=e->id; }
            sc_fmt(id,sizeof(id),"e#%u",i+1);
        }
        sc_fmt(tail,sizeof(tail)," id=%s command=%s param=%s",id,n?n:"0",sc_err(e->param));
        if(e->command && !n) sc_fmt(tail,sizeof(tail)," id=%s command=%x param=%s",id,e->command,sc_err(e->param));
    }
    if(c==BINDER_GET_NODE_DEBUG_INFO) { struct binder_node_debug_info *d=p;
        sc_fmt(tail,sizeof(tail)," ptr=%lx cookie=%lx strong=%u weak=%u",(unsigned long)d->ptr,(unsigned long)d->cookie,d->has_strong_ref,d->has_weak_ref); }
    if(c==BINDER_GET_NODE_INFO_FOR_REF) { struct binder_node_info_for_ref *d=p;
        sc_fmt(tail,sizeof(tail)," handle=%s strong=%u weak=%u reserved=%u,%u,%u",bd_handle(d->handle),d->strong_count,d->weak_count,d->reserved1,d->reserved2,d->reserved3); }
    if(c==BINDER_FREEZE) { struct binder_freeze_info *d=p;
        sc_fmt(tail,sizeof(tail)," pid=%s enable=%u timeout_ms=%u",sc_pid(d->pid),d->enable,d->timeout_ms); }
    if(c==BINDER_GET_FROZEN_INFO) { struct binder_frozen_status_info *d=p;
        sc_fmt(tail,sizeof(tail)," pid=%s sync_recv=%x async_recv=%x",sc_pid(d->pid),d->sync_recv,d->async_recv); }
    if(!b->quiet) sc_log("ioctl %s -> %s%s",name,sc_err(r),tail);
    return r;
}
void bd_cmd(struct bd *b,unsigned c,const void *p) {
    size_t n=_IOC_SIZE(c); if(b->wn+4+n>sizeof(b->write)) sc_fail("BC overflow");
    memcpy(b->write+b->wn,&c,4); b->wn+=4; if(n) memcpy(b->write+b->wn,p,n); b->wn+=n;
}
void bd_u32(struct bd *b,unsigned c,uint32_t v) { bd_cmd(b,c,&v); }
void bd_ptr(struct bd *b,unsigned c,uint64_t v) { bd_cmd(b,c,&v); }
void bd_pc(struct bd *b,unsigned c,uint64_t p,uint64_t k) { struct binder_ptr_cookie v={p,k}; bd_cmd(b,c,&v); }
void bd_hc(struct bd *b,unsigned c,uint32_t h,uint64_t k) { struct binder_handle_cookie v={h,k}; bd_cmd(b,c,&v); }
void bd_tx(struct bd *b,unsigned c,uint32_t h,uint32_t code,uint32_t flags,const void *data,size_t n,const binder_size_t *off,size_t noff) {
    struct binder_transaction_data t={0}; t.target.handle=h; t.code=code; t.flags=flags;
    t.data_size=n; t.offsets_size=noff; t.data.ptr.buffer=(uint64_t)data; t.data.ptr.offsets=(uint64_t)off; bd_cmd(b,c,&t);
}
void bd_tx_sg(struct bd *b,unsigned c,uint32_t h,uint32_t code,uint32_t flags,const void *data,size_t n,const binder_size_t *off,size_t noff,size_t extra) {
    struct binder_transaction_data_sg t={{0},extra}; t.transaction_data.target.handle=h; t.transaction_data.code=code; t.transaction_data.flags=flags;
    t.transaction_data.data_size=n; t.transaction_data.offsets_size=noff;
    t.transaction_data.data.ptr.buffer=(uint64_t)data; t.transaction_data.data.ptr.offsets=(uint64_t)off; bd_cmd(b,c,&t);
}
void bd_send(struct bd *b,unsigned c,uint32_t h,uint32_t code,uint32_t flags,uint64_t word) {
    /* The payload must outlive the queued BC command until ioctl copies it. */
    static uint64_t words[SC_ACTORS]; uint64_t *p=&words[sc_self()-sc_shared->actors]; *p=word;
    bd_tx(b,c,h,code,flags,p,8,0,0);
}
static void bc_text(struct bd *b,char *out,size_t cap) {
    size_t at=0,n=0;
    if(b->bwr.write_size && b->bwr.write_buffer!=(uint64_t)b->write) { sc_fmt(out,cap,"INVALID"); return; }
    while(at+4<=b->bwr.write_size && at+4<=sizeof(b->write)) {
        unsigned c; memcpy(&c,b->write+at,4); at+=4; unsigned size=_IOC_SIZE(c);
        const char *name=cmdname(c); if(n) n+=sc_fmt(out+n,cap-n," ");
        n+=name?sc_fmt(out+n,cap-n,"%s",name):sc_fmt(out+n,cap-n,"BC?%x",c);
        if(at+size>b->bwr.write_size) { sc_fmt(out+n,cap-n," truncated"); break; }
        void *p=b->write+at;
        if(c==BC_TRANSACTION || c==BC_REPLY) { struct binder_transaction_data t; memcpy(&t,p,sizeof(t));
            n+=sc_fmt(out+n,cap-n,"(h=%s code=%u flags=%x data=%lu offsets=%lu)",bd_handle(t.target.handle),t.code,t.flags,(unsigned long)t.data_size,(unsigned long)t.offsets_size); }
        else if(c==BC_TRANSACTION_SG || c==BC_REPLY_SG) { struct binder_transaction_data_sg t; memcpy(&t,p,sizeof(t));
            n+=sc_fmt(out+n,cap-n,"(h=%s code=%u flags=%x data=%lu offsets=%lu buffers=%lu)",bd_handle(t.transaction_data.target.handle),t.transaction_data.code,t.transaction_data.flags,(unsigned long)t.transaction_data.data_size,(unsigned long)t.transaction_data.offsets_size,(unsigned long)t.buffers_size); }
        else if(c==BC_FREE_BUFFER) { uint64_t v; memcpy(&v,p,8); n+=sc_fmt(out+n,cap-n,"(%s)",bd_buffer(b,v)); }
        else if(c==BC_INCREFS || c==BC_ACQUIRE || c==BC_RELEASE || c==BC_DECREFS) { uint32_t v; memcpy(&v,p,4); n+=sc_fmt(out+n,cap-n,"(%s)",bd_handle(v)); }
        else if(c==BC_INCREFS_DONE || c==BC_ACQUIRE_DONE) { struct binder_ptr_cookie v; memcpy(&v,p,sizeof(v)); n+=sc_fmt(out+n,cap-n,"(ptr=%lx cookie=%lx)",(unsigned long)v.ptr,(unsigned long)v.cookie); }
        else if(c==BC_REQUEST_DEATH_NOTIFICATION || c==BC_CLEAR_DEATH_NOTIFICATION) { struct binder_handle_cookie v; memcpy(&v,p,sizeof(v)); n+=sc_fmt(out+n,cap-n,"(%s cookie=%lx)",bd_handle(v.handle),(unsigned long)v.cookie); }
        else if(c==BC_DEAD_BINDER_DONE) { uint64_t v; memcpy(&v,p,8); n+=sc_fmt(out+n,cap-n,"(cookie=%lx)",(unsigned long)v); }
        at+=size; if(n+256>=cap) sc_fail("BC text overflow");
    }
    if(!n) out[0]=0;
}
static const char *objname(unsigned t) {
    switch(t) { case BINDER_TYPE_BINDER:return "BINDER"; case BINDER_TYPE_WEAK_BINDER:return "WEAK_BINDER";
    case BINDER_TYPE_HANDLE:return "HANDLE"; case BINDER_TYPE_WEAK_HANDLE:return "WEAK_HANDLE";
    case BINDER_TYPE_FD:return "FD"; case BINDER_TYPE_PTR:return "PTR"; case BINDER_TYPE_FDA:return "FDA"; default:return "UNKNOWN"; }
}
static size_t objsize(unsigned t) {
    if(t==BINDER_TYPE_PTR) return sizeof(struct binder_buffer_object);
    if(t==BINDER_TYPE_FDA) return sizeof(struct binder_fd_array_object);
    return sizeof(struct flat_binder_object);
}
static void transaction(struct bd *b,unsigned c,const void *p) {
    struct binder_transaction_data t; memcpy(&t,p,sizeof(t)); b->tx=t; b->txcmd=c;
    char off[64]; uint64_t delta=t.data.ptr.offsets-t.data.ptr.buffer;
    if(delta==((t.data_size+7)&~7ULL)) sc_fmt(off,sizeof(off),"inline"); else sc_fmt(off,sizeof(off),"%lu",(unsigned long)delta);
    sc_log("  %s target.ptr=%lx cookie=%lx code=%u flags=%x pid=%s euid=%u data_size=%lu offsets_size=%lu buf=%s off=+%s",
        cmdname(c),(unsigned long)t.target.ptr,(unsigned long)t.cookie,t.code,t.flags,sc_pid(t.sender_pid),t.sender_euid,
        (unsigned long)t.data_size,(unsigned long)t.offsets_size,bd_buffer(b,t.data.ptr.buffer),off);
    if(c==BR_TRANSACTION_SEC_CTX) {
        uint64_t ctx; memcpy(&ctx,(const char *)p+sizeof(t),8); int inside=bd_inside(b,ctx,1),nonempty=0;
        if(inside) nonempty=*(const char *)ctx!=0;
        sc_log("    secctx=in-map:%s length>0:%s",inside?"yes":"no",nonempty?"yes":"no");
    }
    if(!bd_inside(b,t.data.ptr.buffer,t.data_size) || !bd_inside(b,t.data.ptr.offsets,t.offsets_size)) { sc_log("    data=OUTSIDE"); return; }
    const unsigned char *data=(const void *)t.data.ptr.buffer; const binder_size_t *offsets=(const void *)t.data.ptr.offsets;
    size_t no=t.offsets_size/8,limit=t.data_size<64?t.data_size:64; char hex[256]; size_t z=0;
    for(size_t j=0;j<limit;j++) {
        int object=0;
        for(size_t i=0;i<no;i++) { uint64_t o=offsets[i]; if(o+4<=t.data_size && j>=o && j<o+objsize(*(const unsigned *)(data+o))) object=1; }
        /* Object bytes contain handles and pointers; their decoded form follows. */
        if(object) hex[z++]='_',hex[z++]='_'; else hex[z++]="0123456789abcdef"[data[j]>>4],hex[z++]="0123456789abcdef"[data[j]&15];
    }
    hex[z]=0; sc_log("    data=%s%s",hex,t.data_size>64?"...":"");
    for(size_t i=0;i<no;i++) {
        uint64_t o=offsets[i]; if(o+4>t.data_size) { sc_log("    obj[%u] OUTSIDE",(unsigned)i); break; }
        unsigned type; memcpy(&type,data+o,4); if(objsize(type)>t.data_size-o) { sc_log("    obj[%u] truncated",(unsigned)i); break; }
        if(type==BINDER_TYPE_PTR) { struct binder_buffer_object v; memcpy(&v,data+o,sizeof(v));
            sc_log("    obj[%u] type=PTR flags=%x buffer=%s length=%lu parent=%lu parent_offset=%lu",(unsigned)i,v.flags,bd_inside(b,v.buffer,v.length)?"in-map":"OUTSIDE",(unsigned long)v.length,(unsigned long)v.parent,(unsigned long)v.parent_offset); }
        else if(type==BINDER_TYPE_FDA) { struct binder_fd_array_object v; memcpy(&v,data+o,sizeof(v));
            sc_log("    obj[%u] type=FDA flags=%x num_fds=%lu parent=%lu parent_offset=%lu",(unsigned)i,v.pad,(unsigned long)v.num_fds,(unsigned long)v.parent,(unsigned long)v.parent_offset); }
        else { struct flat_binder_object v; memcpy(&v,data+o,sizeof(v));
            if(type==BINDER_TYPE_HANDLE || type==BINDER_TYPE_WEAK_HANDLE) sc_log("    obj[%u] type=%s flags=%x handle=%s cookie=%lx",(unsigned)i,objname(type),v.flags,bd_handle(v.handle),(unsigned long)v.cookie);
            else if(type==BINDER_TYPE_FD) sc_log("    obj[%u] type=FD flags=%x fd=present cookie=%lx",(unsigned)i,v.flags,(unsigned long)v.cookie);
            else sc_log("    obj[%u] type=%s flags=%x binder=%lx cookie=%lx",(unsigned)i,objname(type),v.flags,(unsigned long)v.binder,(unsigned long)v.cookie);
        }
    }
}
static void decode(struct bd *b) {
    b->nc=0; b->txcmd=0; b->refs=0; size_t at=0,rc=b->bwr.read_consumed;
    if(rc>sizeof(b->read)) { sc_log("  read=OUTSIDE"); return; }
    while(at+4<=rc) {
        unsigned c; memcpy(&c,b->read+at,4); at+=4; unsigned size=_IOC_SIZE(c); const char *name=cmdname(c);
        if(!name) { if(!b->quiet) sc_log("  BR?%x",c); break; }
        if(at+size>rc) { if(!b->quiet) sc_log("  %s truncated",name); break; }
        if(b->nc<64) b->codes[b->nc++]=c;
        const void *p=b->read+at;
        if(c==BR_TRANSACTION || c==BR_TRANSACTION_SEC_CTX || c==BR_REPLY) { if(!b->quiet) transaction(b,c,p); else { memcpy(&b->tx,p,sizeof(b->tx)); b->txcmd=c; } }
        else if(c==BR_INCREFS || c==BR_ACQUIRE || c==BR_RELEASE || c==BR_DECREFS) {
            struct binder_ptr_cookie v; memcpy(&v,p,sizeof(v)); if(!b->quiet) sc_log("  %s ptr=%lx cookie=%lx",name,(unsigned long)v.ptr,(unsigned long)v.cookie);
            if((c==BR_INCREFS || c==BR_ACQUIRE) && b->refs<32) b->refcmd[b->refs]=c,b->ref[b->refs++]=v;
        }
        else if(c==BR_DEAD_BINDER || c==BR_CLEAR_DEATH_NOTIFICATION_DONE || c==BR_CLEAR_FREEZE_NOTIFICATION_DONE) { uint64_t v; memcpy(&v,p,8); if(!b->quiet) sc_log("  %s cookie=%lx",name,(unsigned long)v); }
        else if(c==BR_ERROR || c==BR_ACQUIRE_RESULT) { int v; memcpy(&v,p,4); if(!b->quiet) sc_log("  %s value=%s",name,sc_err(v)); }
        else if(c==BR_ATTEMPT_ACQUIRE) { struct binder_pri_ptr_cookie v; memcpy(&v,p,sizeof(v)); if(!b->quiet) sc_log("  %s priority=%d ptr=%lx cookie=%lx",name,v.priority,(unsigned long)v.ptr,(unsigned long)v.cookie); }
        else if(c==BR_FROZEN_BINDER) { struct binder_frozen_state_info v; memcpy(&v,p,sizeof(v)); if(!b->quiet) sc_log("  %s cookie=%lx frozen=%u reserved=%u",name,(unsigned long)v.cookie,v.is_frozen,v.reserved); }
        else if(!b->quiet) sc_log("  %s",name);
        at+=size;
    }
    if(at<rc && at+4>rc && !b->quiet) sc_log("  trailing=%lu",(unsigned long)(rc-at));
}
long bd_repeat(struct bd *b) {
    char text[4096]; bc_text(b,text,sizeof(text));
    long r=s3(ioctl,b->fd,BINDER_WRITE_READ,&b->bwr);
    if(!b->quiet) sc_log("bwr w=[%s] r=%lu -> %s wc=%lu rc=%lu",text,(unsigned long)b->bwr.read_size,sc_err(r),(unsigned long)b->bwr.write_consumed,(unsigned long)b->bwr.read_consumed);
    decode(b); return r;
}
long bd_rw(struct bd *b,size_t n) {
    memset(b->read,0,sizeof(b->read)); b->bwr=(struct binder_write_read){b->wn,0,(uint64_t)b->write,n,0,(uint64_t)b->read}; b->wn=0;
    return bd_repeat(b);
}
void bd_ack(struct bd *b) {
    unsigned txcmd=b->txcmd,nc=b->nc,codes[64]; struct binder_transaction_data tx=b->tx;
    memcpy(codes,b->codes,sizeof(codes));
    for(unsigned i=0;i<b->refs;i++) bd_cmd(b,b->refcmd[i]==BR_INCREFS?BC_INCREFS_DONE:BC_ACQUIRE_DONE,&b->ref[i]);
    b->refs=0; if(b->wn) bd_rw(b,0);
    b->txcmd=txcmd; b->tx=tx; b->nc=nc; memcpy(b->codes,codes,sizeof(codes));
}
void bd_free(struct bd *b,uint64_t p) { bd_ptr(b,BC_FREE_BUFFER,p); bd_rw(b,0); }
int bd_has(struct bd *b,unsigned c) { for(unsigned i=0;i<b->nc;i++) if(b->codes[i]==c) return 1; return 0; }
int bd_recv(struct bd *b) {
    for(unsigned i=0;i<16;i++) { long r=bd_rw(b,256); bd_ack(b); if(b->txcmd) return 1;
        if(r<0 || bd_has(b,BR_DEAD_REPLY) || bd_has(b,BR_FAILED_REPLY) || bd_has(b,BR_FROZEN_REPLY)) return 0; }
    sc_log("receive-limit"); return 0;
}
void bd_manager(struct bd *b,unsigned flags) { struct flat_binder_object o={0}; o.flags=flags; bd_ioctl(b,BINDER_SET_CONTEXT_MGR_EXT,&o); }
void bd_init(struct bd *b,int flags,int manager) {
    bd_open(b,flags); bd_mmap(b,0,PROT_READ); uint32_t n=0; bd_ioctl(b,BINDER_SET_MAX_THREADS,&n);
    if(manager) bd_manager(b,FLAT_BINDER_FLAG_ACCEPTS_FDS);
    bd_cmd(b,BC_ENTER_LOOPER,0); bd_rw(b,0);
}
void bd_reply(struct bd *b,uint64_t word) {
    uint64_t p=b->tx.data.ptr.buffer; bd_send(b,BC_REPLY,0,0,TF_ACCEPT_FDS,word); bd_ptr(b,BC_FREE_BUFFER,p); bd_rw(b,0);
    /* A rejected reply can leave FREE_BUFFER unconsumed behind thread work. */
    for(unsigned i=0;i<4 && b->bwr.write_consumed<b->bwr.write_size;i++) {
        b->bwr.read_size=256; b->bwr.read_consumed=0; bd_repeat(b); bd_ack(b);
    }
}
void bd_close(struct bd *b) { if(b->map) s2(munmap,b->map,b->size); s1(close,b->fd); }
