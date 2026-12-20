#include "bd.h"

#define V(n) (sc_shared->values[n])
#define WORD 0x8877665544332211UL
static void ext(struct bd *b) { struct binder_extended_error e={0}; bd_ioctl(b,BINDER_GET_EXTENDED_ERROR,&e); }
static void send_word(struct bd *b,uint32_t h,unsigned code,unsigned flags) { bd_send(b,BC_TRANSACTION,h,code,flags,WORD); bd_rw(b,0); }
static void done_tx(struct bd *b) { if(b->txcmd) bd_free(b,b->tx.data.ptr.buffer); }
static uint32_t object_handle(struct bd *b,unsigned i) {
    uint64_t p=b->tx.data.ptr.buffer+8+i*sizeof(struct flat_binder_object);
    if(!b->txcmd || !bd_inside(b,p,sizeof(struct flat_binder_object))) return 0;
    struct flat_binder_object o; memcpy(&o,(void *)p,sizeof(o));
    if(o.hdr.type!=BINDER_TYPE_HANDLE && o.hdr.type!=BINDER_TYPE_WEAK_HANDLE) return 0;
    /* Keep the imported reference after freeing the containing transaction. */
    struct bd refs=*b; refs.wn=0; bd_u32(&refs,BC_INCREFS,o.handle);
    if(o.hdr.type==BINDER_TYPE_HANDLE) bd_u32(&refs,BC_ACQUIRE,o.handle);
    bd_rw(&refs,0); return o.handle;
}
static struct flat_binder_object node(uint64_t p,unsigned flags,int weak) {
    struct flat_binder_object o={0}; o.hdr.type=weak?BINDER_TYPE_WEAK_BINDER:BINDER_TYPE_BINDER;
    o.flags=flags; o.binder=p; o.cookie=p+0x1000; return o;
}
static struct flat_binder_object handle(uint32_t h) {
    struct flat_binder_object o={0}; o.hdr.type=BINDER_TYPE_HANDLE; o.handle=h; return o;
}
static void objects(struct bd *b,unsigned cmd,uint32_t h,unsigned code,unsigned flags,struct flat_binder_object *o,unsigned count) {
    struct bd_payload p={WORD,{{0}}}; binder_size_t off[3];
    for(unsigned i=0;i<count;i++) { p.obj[i]=o[i]; off[i]=8+i*sizeof(*o); }
    bd_tx(b,cmd,h,code,flags,&p,8+count*sizeof(*o),off,count*8); bd_rw(b,0);
}
static void reply_objects(struct bd *b,struct flat_binder_object *o,unsigned count) {
    uint64_t p=b->tx.data.ptr.buffer; objects(b,BC_REPLY,0,0,TF_ACCEPT_FDS,o,count); bd_free(b,p);
}
static void drain(struct bd *b) {
    long old=s3(fcntl,b->fd,F_GETFL,0); s3(fcntl,b->fd,F_SETFL,old|O_NONBLOCK);
    for(unsigned i=0;i<12;i++) { long r=bd_rw(b,256); bd_ack(b); if(r<0) break; if(b->txcmd) done_tx(b); }
    s3(fcntl,b->fd,F_SETFL,old);
}
static void boot(void *unused) {
    (void)unused; struct bd b; bd_open(&b,0); struct binder_version v={0}; bd_ioctl(&b,BINDER_VERSION,&v);
    uint32_t n=15; bd_ioctl(&b,BINDER_SET_MAX_THREADS,&n); n=1; bd_ioctl(&b,BINDER_ENABLE_ONEWAY_SPAM_DETECTION,&n);
    bd_mmap(&b,0,PROT_READ); bd_manager(&b,FLAT_BINDER_FLAG_TXN_SECURITY_CTX);
    bd_manager(&b,FLAT_BINDER_FLAG_TXN_SECURITY_CTX); int z=0; bd_ioctl(&b,BINDER_SET_CONTEXT_MGR,&z);
    int64_t timeout=1000000; bd_ioctl(&b,BINDER_SET_IDLE_TIMEOUT,&timeout); bd_ioctl(&b,BINDER_SET_IDLE_PRIORITY,&z);
    bd_ioctl(&b,_IOW('b',99,int),&z); ext(&b); bd_ioctl(&b,BINDER_WRITE_READ,(void *)0x10);
    struct binder_node_debug_info d={0}; bd_ioctl(&b,BINDER_GET_NODE_DEBUG_INFO,&d); bd_mmap(&b,0,PROT_READ);
    struct bd second; bd_open(&second,0); bd_mmap(&second,0,PROT_READ|PROT_WRITE); bd_mmap(&second,8*1024*1024,PROT_READ); bd_close(&second);
    const char *features[]={"extended_error","oneway_spam_detection","freeze_notification"}; unsigned exists=0;
    for(unsigned i=0;i<3;i++) {
        char path[128],s[64]={0}; sc_fmt(path,sizeof(path),"/dev/binderfs/features/%s",features[i]); long fd=sc_open(path,O_RDONLY|O_CLOEXEC);
        sc_log("open feature %s -> %s",features[i],fd<0?sc_err(fd):"ok");
        if(fd>=0) { exists++; long r=s3(read,fd,s,63); if(r>=0) { s[r]=0; for(long j=0;j<r;j++) if(s[j]=='\n'||s[j]=='\r') s[j]=0; }
            sc_log("read feature %s -> %s content=%s",features[i],sc_err(r),s); s1(close,fd); }
    }
    sc_log("features=%u",exists);
    const char *paths[]={"/dev/binder","/dev/hwbinder","/dev/vndbinder","/dev/binderfs/binder","/dev/binderfs/hwbinder","/dev/binderfs/vndbinder"};
    struct stat ctl={0}; long cfd=sc_open("/dev/binderfs/binder-control",O_RDONLY|O_CLOEXEC); s2(fstat,cfd,&ctl); s1(close,cfd);
    for(unsigned i=0;i<6;i++) {
        struct bd p={0}; p.fd=sc_open(paths[i],O_RDWR|O_CLOEXEC); sc_log("open %s -> %s",paths[i],p.fd<0?sc_err(p.fd):"ok");
        if(p.fd>=0) { struct stat st={0}; long r=s2(fstat,p.fd,&st);
            unsigned long mask=0xfffff000000fff00UL;
            sc_log("fstat -> %s char=%s major=same-control:%s",sc_err(r),(st.st_mode&0170000)==0020000?"yes":"no",(st.st_rdev&mask)==(ctl.st_rdev&mask)?"yes":"no");
            v.protocol_version=0; bd_ioctl(&p,BINDER_VERSION,&v); s1(close,p.fd); }
    }
    bd_close(&b);
}

struct pair_arg { struct bd base; unsigned slot; };
static void b1_st(void *arg) {
    struct pair_arg *a=arg; struct bd b=a->base; unsigned i=a->slot;
    bd_cmd(&b,i==1?BC_ENTER_LOOPER:BC_REGISTER_LOOPER,0); bd_rw(&b,0);
    sc_post(i==1?2:5); bd_recv(&b); sc_post(i==1?4:7);
    sc_wait(i==1?11:8); bd_reply(&b,i==1?0x1111:0x2222); sc_post(i==1?12:9);
    sc_wait(14);
}
static void b1_s(void *unused) {
    (void)unused; struct pair_arg a[2]; bd_open(&a[0].base,0); bd_mmap(&a[0].base,0,PROT_READ); bd_manager(&a[0].base,0);
    uint32_t n=0; bd_ioctl(&a[0].base,BINDER_SET_MAX_THREADS,&n); a[0].slot=1; a[1]=a[0]; a[1].slot=2;
    int t1=sc_thread("S.t1",b1_st,&a[0]); sc_wait(4); int t2=sc_thread("S.t2",b1_st,&a[1]);
    sc_post(6); sc_wait(13); sc_post(14); sc_join(t1); sc_join(t2); bd_close(&a[0].base);
}
static void b1_ct(void *arg) {
    struct pair_arg *a=arg; struct bd b=a->base; unsigned i=a->slot;
    sc_wait(i==1?2:5); send_word(&b,0,i,TF_ACCEPT_FDS); sc_post(i==1?3:8);
    sc_wait(i==1?12:9); bd_recv(&b); done_tx(&b); sc_post(i==1?13:11);
}
static void b1_c(void *unused) {
    (void)unused; struct pair_arg a[2]; bd_open(&a[0].base,0); bd_mmap(&a[0].base,0,PROT_READ); a[0].slot=1; a[1]=a[0]; a[1].slot=2;
    int t1=sc_thread("C.T1",b1_ct,&a[0]); sc_wait(6); int t2=sc_thread("C.T2",b1_ct,&a[1]); sc_join(t2); sc_join(t1); bd_close(&a[0].base);
}
static void b1(void *unused) { (void)unused; int s=sc_fork("S",b1_s,0); sc_wait(2); int c=sc_fork("C",b1_c,0); sc_join(c); sc_join(s); }

static void b2_cm(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); sc_post(1); sc_wait(2); bd_recv(&b); uint32_t h=object_handle(&b,0); bd_reply(&b,1); sc_post(3);
    sc_wait(4); bd_recv(&b); struct flat_binder_object o=handle(h); reply_objects(&b,&o,1); sc_post(5); sc_wait(30); drain(&b); bd_close(&b);
}
static void b2_at1(void *arg) {
    struct bd b=*(struct bd *)arg; bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); sc_post(12);
    bd_recv(&b); sc_log("A.t1 received code=%u",b.tx.code); done_tx(&b); sc_post(24);
}
static void b2_a(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); struct flat_binder_object o=node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,&o,1); sc_post(2); sc_wait(3); bd_recv(&b); done_tx(&b); sc_post(6);
    sc_wait(8); bd_recv(&b); uint32_t h=object_handle(&b,0); bd_reply(&b,2); sc_post(9);
    /* Step 10: B has freed its last buffer, so this call lands on a known address. */
    int t=sc_thread("A.t1",b2_at1,&b); sc_wait(12); sc_wait(10); sc_log("A.t1 before call returned=%u",(unsigned)sc_shared->steps[24]);
    send_word(&b,h,10,TF_ACCEPT_FDS); sc_post(13); sc_wait(15); bd_recv(&b);
    sc_log("nested receiver=A.t0"); bd_reply(&b,0xa); sc_post(16); sc_wait(19); bd_recv(&b); done_tx(&b);
    sc_log("A.t1 after nested returned=%u",(unsigned)sc_shared->steps[24]); sc_post(20);
    sc_join(t); sc_post(30); bd_close(&b);
}
static void b2_b(void *unused) {
    (void)unused; sc_log("setresuid -> %s",sc_err(s3(setresuid,2000,2000,2000))); struct bd b; bd_init(&b,0,0);
    send_word(&b,0,2,TF_ACCEPT_FDS); sc_post(4); sc_wait(5); bd_recv(&b); uint32_t a=object_handle(&b,0); done_tx(&b);
    struct flat_binder_object o=node(0x3000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); objects(&b,BC_TRANSACTION,a,3,TF_ACCEPT_FDS,&o,1);
    sc_post(8); sc_wait(9); bd_recv(&b); done_tx(&b); sc_post(10); sc_wait(13); bd_recv(&b);
    uint64_t outer=b.tx.data.ptr.buffer; send_word(&b,a,11,TF_ACCEPT_FDS); sc_post(15); sc_wait(16); bd_recv(&b); done_tx(&b);
    bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,0xb); bd_ptr(&b,BC_FREE_BUFFER,outer); bd_rw(&b,0); sc_post(19);
    sc_wait(20); send_word(&b,a,12,TF_ACCEPT_FDS|TF_ONE_WAY); sc_wait(24); bd_close(&b);
}
static void b2(void *unused) {
    (void)unused; int cm=sc_fork("CM",b2_cm,0); sc_wait(1); int a=sc_fork("A",b2_a,0); sc_wait(6); int b=sc_fork("B",b2_b,0);
    sc_join(b); sc_join(a); sc_join(cm);
}

static void b3_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); bd_recv(&b);
    struct flat_binder_object o[2]={node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0),node(0x3000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0)};
    reply_objects(&b,o,2); sc_post(3); sc_wait(4);
    bd_recv(&b); uint64_t first=b.tx.data.ptr.buffer; sc_log("first code=%u",b.tx.code);
    bd_rw(&b,256); bd_ack(&b); if(b.txcmd) { sc_log("while-held code=%u",b.tx.code); done_tx(&b); }
    bd_rw(&b,256); bd_ack(&b); bd_free(&b,first);
    bd_recv(&b); sc_log("after-free code=%u",b.tx.code); done_tx(&b);
    bd_recv(&b); sc_log("after-free code=%u",b.tx.code); done_tx(&b); sc_post(5); sc_wait(6); drain(&b); sc_post(7); bd_close(&b);
}
static void b3_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,0,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b);
    uint32_t n1=object_handle(&b,0),n2=object_handle(&b,1); done_tx(&b);
    for(unsigned i=1;i<=3;i++) send_word(&b,n1,i,TF_ACCEPT_FDS|TF_ONE_WAY);
    send_word(&b,n2,4,TF_ACCEPT_FDS|TF_ONE_WAY); sc_post(4); sc_wait(5); drain(&b);
    bd_u32(&b,BC_RELEASE,n1); bd_u32(&b,BC_DECREFS,n1); bd_u32(&b,BC_RELEASE,n2); bd_u32(&b,BC_DECREFS,n2); bd_rw(&b,0);
    sc_post(6); sc_wait(7); bd_close(&b);
}
static void b3(void *unused) { (void)unused; int s=sc_fork("S",b3_s,0); sc_wait(1); int c=sc_fork("C",b3_c,0); sc_join(c); sc_join(s); }

struct read_arg { struct bd b; unsigned ready,finish,mode; uint64_t freebuf; };
static void b4_reader(void *arg) {
    struct read_arg *a=arg; struct bd b=a->b;
    bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0);
    if(a->freebuf) bd_ptr(&b,BC_FREE_BUFFER,a->freebuf);
    sc_post(a->ready);
    long r;
    do { r=bd_rw(&b,256); } while(r==0 && b.nc==1 && bd_has(&b,BR_NOOP));
    sc_log("signal-flag=%d",sc_self()->sig); sc_post(a->finish);
    if(a->mode==1) { sc_wait(60); bd_repeat(&b); sc_log("retry signal-flag=%d",sc_self()->sig); }
    if(b.txcmd) { V(1)=b.tx.data.ptr.buffer; if(a->mode!=2) done_tx(&b); }
}
static void b4_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); sc_post(2);
    const unsigned requests[]={10,30,50,70};
    for(unsigned i=0;i<4;i++) { sc_wait(requests[i]); send_word(&b,0,i+1,TF_ACCEPT_FDS|TF_ONE_WAY); sc_post(requests[i]+1); }
    sc_wait(79); drain(&b); bd_close(&b);
}
static void b4_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); bd_rw(&b,256); s3(fcntl,b.fd,F_SETFL,O_RDWR); sc_post(1); sc_wait(2);
    struct read_arg a={b,3,4,0,0}; int t=sc_thread("S.wake",b4_reader,&a); sc_wait(3); sc_sleep_ms(50);
    sc_log("empty-read returned=%u",(unsigned)sc_shared->steps[4]); sc_post(10); sc_wait(11); sc_join(t);
    sc_signal(0); a=(struct read_arg){b,20,21,0,0}; t=sc_thread("S.signal",b4_reader,&a); sc_wait(20); sc_sleep_ms(50); sc_kill_actor(t,SIGUSR1); sc_join(t);
    sc_signal(1); a=(struct read_arg){b,22,23,2,0}; t=sc_thread("S.restart",b4_reader,&a); sc_wait(22); sc_sleep_ms(50); sc_kill_actor(t,SIGUSR1); sc_sleep_ms(50);
    unsigned returned=sc_shared->steps[23]; sc_log("restart returned=%u",returned); sc_post(30); sc_wait(31); sc_join(t);
    /* This kernel returns EINTR even with SA_RESTART; retain a fresh buffer. */
    if(returned) { bd_recv(&b); if(b.txcmd) V(1)=b.tx.data.ptr.buffer; }
    /* A restarted read retained this buffer for the consumed-field experiment. */
    sc_signal(0); a=(struct read_arg){b,40,41,1,V(1)}; t=sc_thread("S.consumed",b4_reader,&a); sc_wait(40); sc_sleep_ms(50); sc_kill_actor(t,SIGUSR1); sc_wait(41);
    sc_post(50); sc_wait(51); sc_post(60); sc_join(t);
    int ep=s1(epoll_create1,O_CLOEXEC); struct epoll_event ev={.events=EPOLLIN}; ev.data.u64=1;
    sc_log("epoll_ctl -> %s",sc_err(s4(epoll_ctl,ep,1,b.fd,&ev))); struct epoll_event events[4]={0};
    long r=s6(epoll_pwait,ep,events,4,0,0,8); sc_log("epoll_wait empty -> %s",sc_err(r)); sc_post(70); sc_wait(71);
    r=s6(epoll_pwait,ep,events,4,1000,0,8); sc_log("epoll_wait ready -> %s EPOLLIN=%s",sc_err(r),r>0&&(events[0].events&EPOLLIN)?"yes":"no");
    bd_recv(&b); done_tx(&b); r=s6(epoll_pwait,ep,events,4,0,0,8); sc_log("epoll_wait drained -> %s",sc_err(r)); s1(close,ep); sc_post(79);
    a=(struct read_arg){b,80,81,0,0}; t=sc_thread("S.close",b4_reader,&a); sc_wait(80); sc_sleep_ms(50);
    sc_log("before close returned=%u",(unsigned)sc_shared->steps[81]); sc_log("close -> %s",sc_err(s1(close,b.fd)));
    if(!sc_wait_ms(81,10000)) { sc_log("close-did-not-wake"); sc_kill_actor(t,SIGUSR1); }
    sc_join(t); bd_rw(&b,256); s2(munmap,b.map,b.size);
}
static void b4(void *unused) { (void)unused; int s=sc_fork("S",b4_s,0); sc_wait(1); int c=sc_fork("C",b4_c,0); sc_join(s); sc_join(c); }

static void b6_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0);
    struct flat_binder_object o=node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS|0x7f,0);
    objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,&o,1); sc_post(2); sc_wait(3); bd_recv(&b); if(b.txcmd==BR_REPLY) done_tx(&b); else bd_recv(&b),done_tx(&b);
    drain(&b); sc_post(4); sc_wait(10); bd_recv(&b); bd_reply(&b,1); sc_post(11);
    sc_wait(12); bd_recv(&b); bd_reply(&b,2); sc_post(13);
    sc_wait(20); drain(&b); sc_post(21); sc_wait(24);
    o=node(0x3000,0,1); objects(&b,BC_TRANSACTION,0,3,TF_ACCEPT_FDS,&o,1); sc_post(25); sc_wait(26);
    bd_recv(&b); if(b.txcmd==BR_REPLY) done_tx(&b); drain(&b); sc_post(27); sc_wait(30); drain(&b); bd_close(&b);
}
static void b6_cm(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); bd_recv(&b); uint32_t h=object_handle(&b,0); bd_reply(&b,1); sc_post(3);
    sc_wait(6); bd_recv(&b); struct flat_binder_object o=handle(h); reply_objects(&b,&o,1); sc_post(7);
    sc_wait(14); struct binder_node_info_for_ref info={.handle=h}; bd_ioctl(&b,BINDER_GET_NODE_INFO_FOR_REF,&info); sc_post(15);
    sc_wait(18); bd_u32(&b,BC_RELEASE,h); bd_u32(&b,BC_DECREFS,h); bd_rw(&b,0); sc_post(20);
    sc_wait(25); bd_recv(&b); uint32_t wh=object_handle(&b,0); bd_reply(&b,3); sc_post(26); sc_wait(27);
    bd_u32(&b,BC_ACQUIRE,wh); bd_rw(&b,256); ext(&b); sc_post(28); sc_wait(29);
    bd_u32(&b,BC_RELEASE,wh); bd_u32(&b,BC_DECREFS,wh); bd_rw(&b,0); sc_post(30); bd_close(&b);
}
static void b6_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,2,TF_ACCEPT_FDS); sc_post(6); sc_wait(7); bd_recv(&b); uint32_t h=object_handle(&b,0); done_tx(&b);
    send_word(&b,h,10,TF_ACCEPT_FDS); sc_post(10); sc_wait(11); bd_recv(&b); done_tx(&b);
    struct flat_binder_object o=handle(h); objects(&b,BC_TRANSACTION,h,11,TF_ACCEPT_FDS,&o,1); sc_post(12); sc_wait(13); bd_recv(&b); done_tx(&b);
    bd_u32(&b,BC_ACQUIRE,h); bd_u32(&b,BC_INCREFS,h); bd_rw(&b,0); sc_post(14); sc_wait(15);
    struct binder_node_info_for_ref info={.handle=h}; bd_ioctl(&b,BINDER_GET_NODE_INFO_FOR_REF,&info);
    for(unsigned i=0;i<2;i++) { bd_u32(&b,BC_RELEASE,h); bd_u32(&b,BC_DECREFS,h); } bd_rw(&b,0); sc_post(18); sc_wait(21);
    bd_u32(&b,BC_ACQUIRE,h); bd_rw(&b,0); send_word(&b,h,12,TF_ACCEPT_FDS); bd_recv(&b); ext(&b); sc_post(24); sc_wait(28); sc_post(29); bd_close(&b);
}
static void b6(void *unused) {
    (void)unused; int cm=sc_fork("CM",b6_cm,0); sc_wait(1); int s=sc_fork("S",b6_s,0); sc_wait(4); int c=sc_fork("C",b6_c,0); sc_join(c); sc_join(s); sc_join(cm);
}

static void sender_s(void *arg) {
    unsigned sec=(unsigned)(uintptr_t)arg; struct bd b; bd_init(&b,0,0); bd_manager(&b,sec?FLAT_BINDER_FLAG_TXN_SECURITY_CTX:0); sc_post(1);
    for(unsigned i=0;i<3;i++) { sc_wait(10+i*3); bd_recv(&b); bd_reply(&b,1); sc_post(11+i*3); }
    sc_wait(30); bd_close(&b);
}
struct sender_arg { unsigned n; struct bd *inherited; };
static void sender_c(void *arg) {
    struct sender_arg *a=arg; struct bd b;
    if(a->n==0) { bd_init(&b,0,0); sc_log("setresuid -> %s",sc_err(s3(setresuid,1000,1000,1000))); }
    else if(a->n==1) { sc_log("setresuid -> %s",sc_err(s3(setresuid,1000,1000,1000))); bd_init(&b,0,0); }
    else {
        /* Binder's mapping is not inherited across fork; never dereference it. */
        b=*a->inherited; b.map=0; b.size=0; bd_mmap(&b,0,PROT_READ);
    }
    send_word(&b,0,a->n+1,TF_ACCEPT_FDS); sc_post(10+a->n*3); sc_wait(11+a->n*3); bd_recv(&b); done_tx(&b); sc_post(12+a->n*3); bd_close(&b);
}
static void sender_parent(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); struct sender_arg a={2,&b}; int c=sc_fork("C3.child",sender_c,&a); sc_join(c); bd_close(&b);
}
static void sender(void *unused) {
    (void)unused; int s=sc_fork("S",sender_s,0); sc_wait(1);
    struct sender_arg a={0,0}; int c=sc_fork("C",sender_c,&a); sc_join(c); a.n=1; c=sc_fork("C2",sender_c,&a); sc_join(c);
    c=sc_fork("C3",sender_parent,0); sc_join(c); sc_post(30); sc_join(s);
}

static void secctx_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); bd_manager(&b,FLAT_BINDER_FLAG_TXN_SECURITY_CTX); sc_post(1);
    sc_wait(2); bd_recv(&b); struct flat_binder_object o=node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); reply_objects(&b,&o,1); sc_post(3);
    sc_wait(4); bd_recv(&b); bd_reply(&b,2); sc_post(5);
    sc_wait(6); bd_recv(&b); done_tx(&b); sc_post(7); sc_wait(8); bd_close(&b);
}
static void secctx_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,1,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b); uint32_t h=object_handle(&b,0); done_tx(&b);
    send_word(&b,h,2,TF_ACCEPT_FDS); sc_post(4); sc_wait(5); bd_recv(&b); done_tx(&b);
    send_word(&b,0,3,TF_ACCEPT_FDS|TF_ONE_WAY); sc_post(6); sc_wait(7); drain(&b); sc_post(8); bd_close(&b);
}
static void secctx(void *unused) { (void)unused; int s=sc_fork("CM",secctx_s,0); sc_wait(1); int c=sc_fork("C",secctx_c,0); sc_join(c); sc_join(s); }

static void flags_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); sc_post(1); sc_wait(2); bd_recv(&b);
    uint64_t buf=b.tx.data.ptr.buffer; int32_t status=-123;
    bd_tx(&b,BC_REPLY,0,0,TF_STATUS_CODE,&status,4,0,0); bd_ptr(&b,BC_FREE_BUFFER,buf); bd_rw(&b,0); sc_post(3);
    sc_wait(4); bd_recv(&b); struct flat_binder_object o=node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS|0x7f,0); reply_objects(&b,&o,1); sc_post(5);
    sc_wait(6); bd_recv(&b); bd_reply(&b,1); sc_post(7); sc_wait(8); bd_recv(&b); bd_reply(&b,2); sc_post(9);
    sc_wait(10); bd_close(&b);
}
static void flags_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,1,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b); done_tx(&b);
    send_word(&b,0,2,TF_ACCEPT_FDS|TF_CLEAR_BUF); sc_post(4); sc_wait(5); bd_recv(&b); uint32_t h=object_handle(&b,0); done_tx(&b);
    send_word(&b,h,3,TF_ACCEPT_FDS); sc_post(6); sc_wait(7); bd_recv(&b); done_tx(&b);
    send_word(&b,h,4,TF_ACCEPT_FDS|TF_ROOT_OBJECT); sc_post(8); sc_wait(9); bd_recv(&b); done_tx(&b); sc_post(10); bd_close(&b);
}
static void flags(void *unused) { (void)unused; int s=sc_fork("S",flags_s,0); sc_wait(1); int c=sc_fork("C",flags_c,0); sc_join(c); sc_join(s); }

/* arg: 0 the sender asks for detection, 1 the receiver does. */
static void spam_s(void *arg) {
    struct bd b; bd_open(&b,0); bd_mmap(&b,64*1024,PROT_READ);
    if(arg) { uint32_t n=1; bd_ioctl(&b,BINDER_ENABLE_ONEWAY_SPAM_DETECTION,&n); }
    bd_manager(&b,0); sc_post(1); sc_wait(2); bd_close(&b);
}
static void spam_c(void *arg) {
    struct bd b; bd_init(&b,O_NONBLOCK,0); uint32_t n=1;
    if(!arg) bd_ioctl(&b,BINDER_ENABLE_ONEWAY_SPAM_DETECTION,&n);
    unsigned first=0,total=0; const char *kind="none"; long ret=0; b.quiet=1;
    for(unsigned i=1;i<=400;i++) {
        bd_send(&b,BC_TRANSACTION,0,i,TF_ACCEPT_FDS|TF_ONE_WAY,WORD); ret=bd_rw(&b,256); total=i;
        if(bd_has(&b,BR_ONEWAY_SPAM_SUSPECT)||bd_has(&b,BR_FAILED_REPLY)||ret==-ENOSPC) {
            first=i; kind=bd_has(&b,BR_ONEWAY_SPAM_SUSPECT)?"BR_ONEWAY_SPAM_SUSPECT":bd_has(&b,BR_FAILED_REPLY)?"BR_FAILED_REPLY":"ENOSPC"; break;
        }
    }
    b.quiet=0; sc_log("first=%u event=%s ret=%s total=%u",first,kind,sc_err(ret),total); sc_post(2); bd_close(&b);
}
static void spam(void *unused) { (void)unused; int s=sc_fork("S",spam_s,0); sc_wait(1); int c=sc_fork("C",spam_c,0); sc_join(c); sc_join(s); }
static void spamt(void *unused) { (void)unused; int s=sc_fork("S",spam_s,(void *)1); sc_wait(1); int c=sc_fork("C",spam_c,(void *)1); sc_join(c); sc_join(s); }

static void b8_service(void *arg) {
    unsigned i=(unsigned)(uintptr_t)arg; struct bd b; bd_init(&b,O_NONBLOCK,0);
    struct flat_binder_object o=node(0x1000+i*0x2000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,i,TF_ACCEPT_FDS,&o,1); sc_post(100+i); sc_wait(110+i); bd_recv(&b); done_tx(&b); drain(&b); sc_post(120+i);
    if(i==0) { sc_wait(40); sc_log("service exits"); return; }
    if(i==1) { sc_wait(50); bd_recv(&b); sc_log("exit without reply"); sc_post(51); return; }
    sc_wait(60); bd_recv(&b); sc_post(61); sc_wait(62); bd_reply(&b,1); ext(&b); drain(&b); sc_post(63); sc_wait(64); bd_close(&b);
}
static void b8_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); send_word(&b,0,9,TF_ACCEPT_FDS); sc_post(200); sc_wait(201); bd_recv(&b);
    uint32_t h1=object_handle(&b,0),h2=object_handle(&b,1),h3=object_handle(&b,2); done_tx(&b);
    bd_hc(&b,BC_REQUEST_DEATH_NOTIFICATION,h1,0x5000); bd_hc(&b,BC_REQUEST_DEATH_NOTIFICATION,h2,0x6000);
    bd_hc(&b,BC_CLEAR_DEATH_NOTIFICATION,h2,0x6000); bd_rw(&b,256); sc_post(30); sc_wait(41);
    for(unsigned i=0;i<8;i++) { bd_rw(&b,256); if(bd_has(&b,BR_DEAD_BINDER)) break; }
    bd_ptr(&b,BC_DEAD_BINDER_DONE,0x5000); bd_rw(&b,256);
    send_word(&b,h1,10,TF_ACCEPT_FDS); bd_recv(&b); ext(&b);
    send_word(&b,h1,11,TF_ACCEPT_FDS|TF_ONE_WAY); bd_recv(&b); ext(&b);
    send_word(&b,h2,12,TF_ACCEPT_FDS); sc_post(50); sc_wait(52); bd_recv(&b); ext(&b); sc_post(53);
    /* CM is still alive; use it to transfer S3 to a new process. */
    struct flat_binder_object self=node(0x9000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,20,TF_ACCEPT_FDS,&self,1); sc_post(54); sc_wait(55); bd_recv(&b); done_tx(&b); sc_post(58);
    sc_wait(56); bd_recv(&b); struct flat_binder_object service=handle(h3); reply_objects(&b,&service,1); sc_post(57);
    sc_wait(63); sc_post(64); sc_post(69); sc_wait(71);
    send_word(&b,0,30,TF_ACCEPT_FDS); bd_recv(&b); ext(&b); sc_post(72); sc_wait(73);
    send_word(&b,0,31,TF_ACCEPT_FDS); sc_post(74); sc_wait(75); bd_recv(&b); done_tx(&b); sc_post(76); bd_close(&b);
}
static void b8_cm_bridge(void *unused) {
    /* This CM also brokers C's temporary node for the killed-caller probe. */
    (void)unused; struct bd b; bd_init(&b,0,1); sc_post(1); uint32_t h[3];
    for(unsigned i=0;i<3;i++) { sc_wait(100+i); bd_recv(&b); h[i]=object_handle(&b,0); bd_reply(&b,i); sc_post(110+i); }
    sc_wait(200); bd_recv(&b); struct flat_binder_object o[3]={handle(h[0]),handle(h[1]),handle(h[2])}; reply_objects(&b,o,3); sc_post(201);
    sc_wait(54); bd_recv(&b); uint32_t c=object_handle(&b,0); bd_reply(&b,20); sc_post(55);
    sc_wait(59); bd_recv(&b); struct flat_binder_object owner=handle(c); reply_objects(&b,&owner,1); sc_post(66);
    sc_wait(70); sc_log("context owner exits");
}
static void b8_c2_bridge(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,21,TF_ACCEPT_FDS); sc_post(59); sc_wait(66); bd_recv(&b);
    uint32_t c=object_handle(&b,0); done_tx(&b); send_word(&b,c,22,TF_ACCEPT_FDS); sc_post(56); sc_wait(57); bd_recv(&b);
    uint32_t h=object_handle(&b,0); done_tx(&b); send_word(&b,h,99,TF_ACCEPT_FDS); sc_post(60); sc_wait(65);
}
static void b8_cm2(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); sc_post(73); sc_wait(74); bd_recv(&b); bd_reply(&b,31); sc_post(75); sc_wait(76); bd_close(&b);
}
static void b8(void *unused) {
    (void)unused; int cm=sc_fork("CM",b8_cm_bridge,0); sc_wait(1);
    int s=sc_fork("S",b8_service,(void *)0); sc_wait(120); int s2=sc_fork("S2",b8_service,(void *)1); sc_wait(121);
    int s3=sc_fork("S3",b8_service,(void *)2); sc_wait(122); int c=sc_fork("C",b8_c,0); sc_wait(30);
    /* Release after a death is asynchronous on a real kernel too: give it time. */
    sc_post(40); sc_join(s); sc_sleep_ms(100); sc_post(41); sc_wait(51); sc_join(s2); sc_sleep_ms(100); sc_post(52); sc_wait(58);
    int c2=sc_fork("C2",b8_c2_bridge,0); sc_wait(61); sc_kill_actor(c2,SIGKILL);
    int status=0; s4(wait4,sc_shared->actors[c2].pid,&status,0,0); sc_log("C2 killed=%s",(status&127)==SIGKILL?"yes":"no"); sc_sleep_ms(100); sc_post(62);
    sc_wait(69); sc_join(s3); sc_post(70); sc_join(cm); sc_sleep_ms(100); sc_post(71); sc_wait(72);
    int cm2=sc_fork("CM2",b8_cm2,0); sc_join(c); sc_join(cm2);
}

struct pool_arg { struct bd base; unsigned n; };
static void pool_worker(void *arg) {
    struct pool_arg *a=arg; struct bd b=a->base; unsigned i=a->n;
    bd_cmd(&b,BC_REGISTER_LOOPER,0); bd_rw(&b,0); sc_post(100+i*4); sc_wait(101+i*4); bd_recv(&b);
    sc_log("spawn=%s",bd_has(&b,BR_SPAWN_LOOPER)?"yes":"no"); V(i)=bd_has(&b,BR_SPAWN_LOOPER); bd_reply(&b,i); sc_post(102+i*4); sc_wait(103+i*4);
}
static void thread_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); uint32_t max=2; bd_ioctl(&b,BINDER_SET_MAX_THREADS,&max); sc_post(1);
    sc_wait(2); bd_recv(&b); unsigned spawn=bd_has(&b,BR_SPAWN_LOOPER); sc_log("spawn=%s",spawn?"yes":"no"); bd_reply(&b,0); sc_post(3); sc_wait(4);
    struct pool_arg a[8]; int t[8]; char names[8][32]; unsigned count=0;
    for(unsigned i=0;i<=8;i++) {
        V(20)=spawn && i<8; sc_post(300+i); if(!V(20)) break;
        a[i]=(struct pool_arg){b,i}; sc_fmt(names[i],32,"S.pool%u",i+1); t[i]=sc_thread(names[i],pool_worker,&a[i]);
        count++; sc_wait(100+i*4); sc_post(200+i); sc_wait(102+i*4); sc_wait(400+i); spawn=V(i);
    }
    sc_log("registered=%u last-spawn=%s",count,spawn?"yes":"no");
    bd_cmd(&b,BC_REGISTER_LOOPER,0); bd_rw(&b,0); bd_cmd(&b,BC_EXIT_LOOPER,0); bd_rw(&b,0);
    s3(fcntl,b.fd,F_SETFL,O_RDWR|O_NONBLOCK); bd_rw(&b,256); int z=0; bd_ioctl(&b,BINDER_THREAD_EXIT,&z); bd_rw(&b,256);
    bd_cmd(&b,BC_ENTER_LOOPER,0); bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,256);
    for(unsigned i=0;i<count;i++) { sc_post(103+i*4); sc_join(t[i]); } sc_post(30); sc_wait(31); bd_close(&b);
}
static void thread_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,1,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b); done_tx(&b); sc_post(4);
    for(unsigned i=0;i<=8;i++) {
        sc_wait(300+i); if(!V(20)) break; sc_wait(200+i); send_word(&b,0,2+i,TF_ACCEPT_FDS);
        sc_post(101+i*4); sc_wait(102+i*4); bd_recv(&b); done_tx(&b); sc_post(400+i);
    }
    sc_wait(30); sc_post(31); bd_close(&b);
}
static void thread(void *unused) { (void)unused; int s=sc_fork("S",thread_s,0); sc_wait(1); int c=sc_fork("C",thread_c,0); sc_join(c); sc_join(s); }

static void err_t(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); struct flat_binder_object o=node(0x7000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,200,TF_ACCEPT_FDS|TF_ONE_WAY,&o,1); sc_post(2); sc_wait(91);
    bd_recv(&b); if(b.txcmd) bd_reply(&b,200); sc_post(92); sc_wait(99); bd_close(&b);
}
static void err_nm(void *unused) {
    (void)unused; struct bd b; bd_open(&b,O_NONBLOCK); bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0);
    struct flat_binder_object o=node(0x5000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,100,TF_ACCEPT_FDS|TF_ONE_WAY,&o,1); sc_post(100); sc_wait(101);
    send_word(&b,0,101,TF_ACCEPT_FDS); sc_post(102); sc_wait(103); bd_recv(&b); ext(&b); sc_post(104); sc_wait(105); bd_rw(&b,256); sc_post(106); bd_close(&b);
}
static void err_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); bd_recv(&b); uint32_t third=object_handle(&b,0); done_tx(&b); sc_post(3);
    sc_wait(10); bd_recv(&b); uint32_t client=object_handle(&b,0); struct flat_binder_object o=node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); reply_objects(&b,&o,1); sc_post(11);
    sc_wait(20); send_word(&b,client,2,TF_ACCEPT_FDS|TF_ONE_WAY); sc_post(21);
    sc_wait(22); send_word(&b,client,3,TF_ACCEPT_FDS|TF_ONE_WAY); sc_post(23);
    sc_wait(90); bd_recv(&b); uint64_t outer=b.tx.data.ptr.buffer;
    send_word(&b,third,201,TF_ACCEPT_FDS); bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,WORD); bd_rw(&b,256); sc_post(91);
    sc_wait(92); bd_recv(&b); if(b.txcmd) done_tx(&b);
    bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,WORD); bd_ptr(&b,BC_FREE_BUFFER,outer); bd_rw(&b,256); sc_post(93); sc_wait(94); drain(&b); sc_post(95);
    sc_wait(100); bd_recv(&b); uint32_t nm=object_handle(&b,0); done_tx(&b); sc_post(101);
    sc_wait(102); bd_recv(&b); if(b.txcmd) { bd_reply(&b,100); ext(&b); } sc_post(103); sc_wait(104); drain(&b);
    send_word(&b,nm,102,TF_ACCEPT_FDS); bd_recv(&b); ext(&b); sc_post(105); sc_wait(106); sc_post(99); bd_close(&b);
}
static void bad_transaction(struct bd *b,uint32_t h,unsigned mode) {
    uint64_t word=WORD; struct flat_binder_object o=node(0x3000,0,0), two[2]={o,o}; binder_size_t off=0, offs[2]={0,8};
    const void *data=&word; size_t size=8,noff=0; const binder_size_t *offsets=0;
    if(mode==0) data=(void *)0x10;
    if(mode==1) offsets=&off,noff=7;
    if(mode==2) offsets=&off,noff=8,off=4096;
    if(mode==3) data=&o,size=sizeof(o),offsets=&off,noff=8,o.hdr.type=0x12345678;
    if(mode==4) data=two,size=sizeof(two),offsets=&off,noff=8,off=2;         /* misaligned */
    if(mode==5) data=two,size=sizeof(two),offsets=offs,noff=16;              /* overlapping */
    if(mode==6) data=&o,size=16,offsets=&off,noff=8;                         /* cut off by the data */
    if(mode==7) data=&o,size=sizeof(o),offsets=&off,noff=8,o.hdr.type=BINDER_TYPE_HANDLE,o.handle=999;
    if(mode==8) data=&o,size=sizeof(o),offsets=&off,noff=8,o.binder=0x3000,o.cookie=0x9999; /* wrong cookie */
    sc_log("malformed=%u",mode); bd_tx(b,BC_TRANSACTION,h,20+mode,TF_ACCEPT_FDS|TF_ONE_WAY,data,size,offsets,noff); bd_rw(b,256); ext(b);
}
static void err_c(void *unused) {
    (void)unused; struct bd b; bd_open(&b,O_NONBLOCK); bd_mmap(&b,0,PROT_READ);
    struct flat_binder_object self=node(0x3000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,&self,1);
    sc_post(10); sc_wait(11); bd_recv(&b); uint32_t service=object_handle(&b,0); done_tx(&b);
    send_word(&b,77,3,TF_ACCEPT_FDS); bd_recv(&b); ext(&b); ext(&b);
    bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,WORD); bd_rw(&b,256);
    bd_cmd(&b,_IO('c',99),0); bd_rw(&b,0);
    b.bwr=(struct binder_write_read){4,0,0x10,0,0,(uint64_t)b.read}; bd_repeat(&b);
    sc_post(20); sc_wait(21); b.bwr=(struct binder_write_read){0,0,(uint64_t)b.write,256,0,0x10}; bd_repeat(&b);
    sc_log("read after bad destination, without ENTER_LOOPER"); bd_recv(&b); if(b.txcmd) done_tx(&b);
    sc_post(22); sc_wait(23); sc_log("fresh work without ENTER_LOOPER"); bd_recv(&b);
    /* Unregistered reads return EAGAIN here; enter to observe the queued work. */
    bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); bd_rw(&b,2);
    /* A short read can still report a transaction; keep its buffer observable. */
    if(!b.txcmd) bd_recv(&b); uint64_t buffer=b.txcmd?b.tx.data.ptr.buffer:0;
    for(unsigned i=0;i<9;i++) bad_transaction(&b,service,i);
    bd_ptr(&b,BC_FREE_BUFFER,0x10); bd_rw(&b,256);
    if(buffer) { bd_free(&b,buffer); bd_free(&b,buffer); } drain(&b);
    send_word(&b,service,90,TF_ACCEPT_FDS); sc_post(90); sc_wait(93); bd_recv(&b); if(b.txcmd) done_tx(&b);
    bd_u32(&b,BC_RELEASE,service); bd_u32(&b,BC_DECREFS,service); bd_rw(&b,0); sc_post(94); sc_wait(95); bd_close(&b);
}
static void err(void *unused) {
    (void)unused; int s=sc_fork("S",err_s,0); sc_wait(1); int t=sc_fork("T",err_t,0); sc_wait(3);
    int c=sc_fork("C",err_c,0); sc_join(c); int nm=sc_fork("NM",err_nm,0); sc_join(nm); sc_join(t); sc_join(s);
}

/* Whose euid a transaction carries, where opener, leader and calling thread differ.
 * Threads call setresuid raw, so each changes only itself. */
static void sender2_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); bd_manager(&b,0); sc_post(300);
    for(unsigned i=0;i<5;i++) { sc_wait(310+i*3); bd_recv(&b); bd_reply(&b,1); sc_post(311+i*3); }
    sc_wait(305); bd_close(&b);
}
static void sender2_call(struct bd *b, unsigned n) {
    send_word(b,0,n+1,TF_ACCEPT_FDS); sc_post(310+n*3); sc_wait(311+n*3); bd_recv(b); done_tx(b); sc_post(312+n*3);
}
static void setuid_to(unsigned uid) { sc_log("setresuid -> %s",sc_err(s3(setresuid,uid,uid,uid))); }
static void s2_child(void *arg) {
    struct bd b=*(struct bd *)arg; b.map=0; b.size=0; setuid_to(1001); sender2_call(&b,0);
}
static void s2_c4(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); int c=sc_fork("C4.child",s2_child,&b); sc_join(c); bd_close(&b);
}
static void s2_t5(void *arg) { setuid_to(1002); sender2_call(arg,1); }
static void s2_c5(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); int t=sc_thread("C5.T",s2_t5,&b); sc_join(t); bd_close(&b);
}
static void s2_t6(void *arg) { sc_wait(340); sender2_call(arg,2); }
static void s2_c6(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); int t=sc_thread("C6.T",s2_t6,&b); setuid_to(1003); sc_post(340); sc_join(t); bd_close(&b);
}
static void s2_t7(void *arg) { setuid_to(1004); bd_init(arg,0,0); sender2_call(arg,3); }
static void s2_c7(void *unused) {
    (void)unused; struct bd b; int t=sc_thread("C7.T",s2_t7,&b); sc_join(t); sender2_call(&b,4); bd_close(&b);
}
static void sender2(void *unused) {
    (void)unused; int s=sc_fork("S",sender2_s,0); sc_wait(300);
    int c=sc_fork("C4",s2_c4,0); sc_join(c); c=sc_fork("C5",s2_c5,0); sc_join(c);
    c=sc_fork("C6",s2_c6,0); sc_join(c); c=sc_fork("C7",s2_c7,0); sc_join(c);
    sc_post(305); sc_join(s);
}

/* Real concurrency: threads race for process work with signals landing throughout, so
 * no order is fixed and only the sums go in the transcript. Every call must come back
 * to its own thread with its own answer, and every reply must survive being
 * interrupted on the way. */
#define PILE_SERVERS 4
#define PILE_CLIENTS 3
#define PILE_ROUNDS 300
#define V_PILE_STOP 20
#define V_PILE_CALLS 21
#define V_PILE_BAD 22
#define V_PILE_ONEWAY 23
static const char *const pile_names[]={"t0","t1","t2","t3","t4","t5"};
struct pile { struct bd *b; unsigned n; };
struct pile_noise { int actors[8]; unsigned count; };
static void pile_noise(void *arg) {
    struct pile_noise *n=arg;
    for(unsigned i=0;!__atomic_load_n(&V(V_PILE_STOP),__ATOMIC_ACQUIRE);i++) {
        sc_kill_actor(n->actors[i%n->count],SIGUSR1); sc_sleep_ms(1);
    }
}
static void pile_server(void *arg) {
    struct pile *p=arg; struct bd b=*p->b; b.quiet=1;
    bd_cmd(&b,p->n?BC_REGISTER_LOOPER:BC_ENTER_LOOPER,0); bd_rw(&b,0);
    for(;;) {
        if(!bd_recv(&b)) continue;
        uint64_t v=*(volatile uint64_t *)b.tx.data.ptr.buffer; uint32_t code=b.tx.code;
        if(code==1) { bd_reply(&b,v+1); continue; }
        __atomic_fetch_add(&V(V_PILE_ONEWAY),1,__ATOMIC_RELAXED); done_tx(&b);
        if(code==0) break;
    }
}
static void pile_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); sc_signal(0);
    struct pile a[PILE_SERVERS]; struct pile_noise noise={.count=PILE_SERVERS}; int t[PILE_SERVERS];
    for(unsigned i=0;i<PILE_SERVERS;i++) { a[i]=(struct pile){&b,i}; t[i]=sc_thread(pile_names[i],pile_server,&a[i]); noise.actors[i]=t[i]; }
    int n=sc_thread("noise",pile_noise,&noise); sc_post(1);
    for(unsigned i=0;i<PILE_SERVERS;i++) sc_join(t[i]);
    sc_join(n); bd_close(&b);
}
static void pile_client(void *arg) {
    struct pile *p=arg; struct bd b=*p->b; b.quiet=1;
    for(unsigned i=1;i<=PILE_ROUNDS;i++) {
        uint64_t v=((uint64_t)(p->n+1)<<32)|i;
        if(i%8==0) { bd_send(&b,BC_TRANSACTION,0,2,TF_ONE_WAY,v); bd_rw(&b,0); continue; }
        bd_send(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,v); bd_rw(&b,0);
        int got=0;
        while(!(got=bd_recv(&b))) if(bd_has(&b,BR_DEAD_REPLY)||bd_has(&b,BR_FAILED_REPLY)) break;
        uint64_t have=got?*(volatile uint64_t *)b.tx.data.ptr.buffer:0;
        if(!got || b.txcmd!=BR_REPLY || have!=v+1) __atomic_fetch_add(&V(V_PILE_BAD),1,__ATOMIC_RELAXED);
        __atomic_fetch_add(&V(V_PILE_CALLS),1,__ATOMIC_RELAXED); done_tx(&b);
    }
}
static void pile_c(void *arg) {
    unsigned base=(unsigned)(uintptr_t)arg; struct bd b; bd_init(&b,0,0); sc_signal(0);
    struct pile a[PILE_CLIENTS]; struct pile_noise noise={.count=PILE_CLIENTS}; int t[PILE_CLIENTS];
    for(unsigned i=0;i<PILE_CLIENTS;i++) { a[i]=(struct pile){&b,base+i}; t[i]=sc_thread(pile_names[base+i],pile_client,&a[i]); noise.actors[i]=t[i]; }
    /* Noise of its own: one thread between the two processes would need their pids. */
    int n=sc_thread("noise",pile_noise,&noise);
    sc_post(20+base);
    for(unsigned i=0;i<PILE_CLIENTS;i++) sc_join(t[i]);
    sc_post(10+base); sc_join(n); bd_close(&b);
}
static void pile_stop(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); b.quiet=1;
    for(unsigned i=0;i<PILE_SERVERS;i++) { bd_send(&b,BC_TRANSACTION,0,0,TF_ONE_WAY,0); bd_rw(&b,0); }
    bd_close(&b);
}
static void pile(void *unused) {
    (void)unused; int s=sc_fork("S",pile_s,0); sc_wait(1);
    /* One after the other: the transcript lists actors in order of creation. */
    int c0=sc_fork("C0",pile_c,(void *)0); sc_wait(20); int c1=sc_fork("C1",pile_c,(void *)3);
    sc_wait(10); sc_wait(13);
    __atomic_store_n(&V(V_PILE_STOP),1,__ATOMIC_RELEASE);
    sc_join(c0); sc_join(c1);
    int st=sc_fork("stop",pile_stop,0); sc_join(st); sc_join(s);
    sc_log("calls=%lu bad=%lu oneway=%lu",V(V_PILE_CALLS),V(V_PILE_BAD),V(V_PILE_ONEWAY));
}

/* What a guest can see of its receive area. A page no transaction has touched is left
 * alone: a kernel faults it in only for a buffer, and that difference is not ours to
 * calibrate here, see the README. */
#define MIB (1024*1024UL)
static void touched(const char *what,void *p,int store) {
    long r=sc_touch(p,store); if(!r) { sc_log("%s -> ok",what); return; }
    sc_log("%s -> %s code=%d",what,(r>>8)==SIGSEGV?"SIGSEGV":(r>>8)==SIGBUS?"SIGBUS":"?",(int)(r&255));
}
static void protect(const char *what,void *p,size_t n,int prot) { sc_log("mprotect %s prot=%x -> %s",what,(unsigned)prot,sc_err(s3(mprotect,p,n,prot))); }
static int map_failed(long r) { return r<0 && r>-4096; }
static void raw_map(const char *what,size_t n,int prot,int flags,unsigned long off) {
    struct bd b; bd_open(&b,0); long r=s6(mmap,0,n,prot,flags,b.fd,off);
    sc_log("mmap %s -> %s",what,map_failed(r)?sc_err(r):"ok"); if(!map_failed(r)) s2(munmap,r,n); s1(close,b.fd);
}
static void dump(const char *what,uint64_t p,size_t n) {
    char hex[140]; size_t z=0; const volatile unsigned char *d=(void *)p; if(n>64) n=64;
    for(size_t i=0;i<n;i++) { hex[z++]="0123456789abcdef"[d[i]>>4]; hex[z++]="0123456789abcdef"[d[i]&15]; }
    hex[z]=0; sc_log("%s=%s",what,hex);
}
static void area_child(void *arg) { touched("child load",arg,0); touched("child store",arg,1); }
static void area_thread(void *arg) { touched("thread load",arg,0); touched("thread store",arg,1); }
struct cap_case { size_t map; size_t sizes[2]; };
static void cap_s(void *arg) {
    struct cap_case *c=arg; struct bd b; bd_open(&b,O_NONBLOCK); bd_mmap(&b,c->map,PROT_READ); bd_manager(&b,FLAT_BINDER_FLAG_ACCEPTS_FDS);
    bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); sc_post(1); sc_wait(2);
    bd_recv(&b); if(b.txcmd) { touched("last byte",(char *)b.tx.data.ptr.buffer+b.tx.data_size-1,0);
        if(c->map>4*MIB) touched("past 4 MiB",b.map+4*MIB,0); bd_reply(&b,1); } sc_post(3); sc_wait(4);
    if(bd_recv(&b)) bd_reply(&b,2); sc_post(5); sc_wait(6); drain(&b); bd_close(&b);
}
static void cap_c(void *arg) {
    struct cap_case *c=arg; struct bd b; bd_init(&b,O_NONBLOCK,0);
    unsigned char *d=sc_map(4*MIB+PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1); if((long)d<0) sc_fail("payload");
    for(unsigned i=0;i<2;i++) {
        d[c->sizes[i]-1]=0xa5; bd_tx(&b,BC_TRANSACTION,0,i+1,TF_ACCEPT_FDS,d,c->sizes[i],0,0); bd_rw(&b,256); ext(&b);
        sc_post(2+i*2); sc_wait(3+i*2); if(bd_recv(&b)) done_tx(&b);
    }
    sc_post(6); bd_close(&b);
}
static void area_s(void *unused) {
    (void)unused; struct bd b; bd_open(&b,0); bd_mmap(&b,64*PAGE,PROT_READ); bd_manager(&b,FLAT_BINDER_FLAG_ACCEPTS_FDS);
    bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); sc_post(1); sc_wait(2); bd_recv(&b);
    char *p=(char *)b.tx.data.ptr.buffer, *page=(char *)((uint64_t)p&~(PAGE-1));
    touched("load",p,0); touched("store",p,1); touched("store untouched page",b.map+8*PAGE,1);
    protect("page",page,PAGE,PROT_READ|PROT_WRITE); protect("area",b.map,b.size,PROT_READ|PROT_WRITE);
    protect("tail",b.map+b.size-PAGE,PAGE,PROT_WRITE); protect("read",page,PAGE,PROT_READ);
    long pkey=s4(pkey_mprotect,page,PAGE,PROT_READ|PROT_WRITE,-1);
#ifdef __aarch64__
    /* arm64 has no pkeys, guest kernel included, so this is -ENOSYS where the x86_64
     * golden says -EACCES. Either way nothing became writable. */
    if(pkey==-ENOSYS) pkey=-EACCES;
#endif
    sc_log("pkey_mprotect -> %s",sc_err(pkey));
    protect("none",page,PAGE,PROT_NONE); touched("load none",p,0); protect("back",page,PAGE,PROT_READ); touched("load back",p,0);
    int fds[2]; s2(pipe2,fds,O_CLOEXEC); s3(write,fds[1],"12345678",8); sc_log("read into area -> %s",sc_err(s3(read,fds[0],p,8)));
    s1(close,fds[0]); s1(close,fds[1]);
    struct bd probe=b; probe.bwr=(struct binder_write_read){0,0,0,256,0,(uint64_t)p}; bd_repeat(&probe);
    int c=sc_fork("S.child",area_child,p); sc_join(c); int t=sc_thread("S.thread",area_thread,p); sc_join(t);
    /* Read-only is no obstacle to sending from it. */
    bd_tx(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,p,8,0,0); bd_ptr(&b,BC_FREE_BUFFER,(uint64_t)p); bd_rw(&b,0); sc_post(3); sc_wait(4);
    /* An ordinary mapping where the area was is an ordinary mapping. */
    sc_log("munmap -> %s",sc_err(s2(munmap,b.map,b.size)));
    long anon=s6(mmap,b.map,PAGE,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0); sc_log("anon where it was -> %s",map_failed(anon)?sc_err(anon):"ok");
    protect("anon",b.map,PAGE,PROT_READ|PROT_WRITE); touched("anon store",b.map,1); s2(munmap,b.map,PAGE); s1(close,b.fd);
}
static void area_c(void *unused) { (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,1,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b); done_tx(&b); sc_post(4); bd_close(&b); }
static void area(void *unused) {
    (void)unused; sc_guard();
    raw_map("len=0",0,PROT_READ,MAP_PRIVATE,0); raw_map("rw",PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE,0); raw_map("w",PAGE,PROT_WRITE,MAP_PRIVATE,0);
    raw_map("none",PAGE,PROT_NONE,MAP_PRIVATE,0); raw_map("shared",PAGE,PROT_READ,MAP_SHARED,0); raw_map("shared rw",PAGE,PROT_READ|PROT_WRITE,MAP_SHARED,0);
    raw_map("offset=page",PAGE,PROT_READ,MAP_PRIVATE,PAGE); raw_map("offset=odd",PAGE,PROT_READ,MAP_PRIVATE,123);
    /* Over a mapping already there: only MAP_FIXED lands here, a mere hint would move. */
    { struct bd f; bd_open(&f,0); long held=s6(mmap,0,2*PAGE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
      long r=s6(mmap,held,PAGE,PROT_READ,MAP_PRIVATE|MAP_FIXED,f.fd,0); sc_log("mmap fixed over a mapping -> %s same=%s",map_failed(r)?sc_err(r):"ok",r==held?"yes":"no");
      if(r!=held && !map_failed(r)) s2(munmap,r,PAGE);
      s2(munmap,held,2*PAGE); s1(close,f.fd); }
    int s=sc_fork("S",area_s,0); sc_wait(1); int c=sc_fork("C",area_c,0); sc_join(c); sc_join(s);
    static struct cap_case cases[]={{8*MIB,{4*MIB,4*MIB+8}},{1,{PAGE,PAGE+8}},{PAGE+1,{2*PAGE,2*PAGE+8}}};
    for(unsigned i=0;i<3;i++) {
        for(unsigned j=1;j<=6;j++) __atomic_store_n(&sc_shared->steps[j],0,__ATOMIC_RELEASE);
        char sn[8],cn[8]; sc_fmt(sn,8,"S%u",i+1); sc_fmt(cn,8,"C%u",i+1);
        s=sc_fork(sn,cap_s,&cases[i]); sc_wait(1); c=sc_fork(cn,cap_c,&cases[i]); sc_join(c); sc_join(s); sc_sleep_ms(100);
    }
}

/* B5: each transaction's buffer stands alone until it is freed. */
static void send_fill(struct bd *b,uint32_t h,unsigned code,unsigned flags,unsigned char c,size_t n) {
    static unsigned char fill[SC_ACTORS][4096]; unsigned char *p=fill[sc_self()-sc_shared->actors];
    memset(p,c,n); bd_tx(b,BC_TRANSACTION,h,code,flags,p,n,0,0); bd_rw(b,0);
}
static void b5_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); bd_recv(&b);
    struct flat_binder_object o[2]={node(0x1000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0),node(0x3000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0)};
    reply_objects(&b,o,2); sc_post(3); sc_wait(4);
    bd_recv(&b); uint64_t x=b.tx.data.ptr.buffer; bd_recv(&b); uint64_t y=b.tx.data.ptr.buffer;
    dump("x",x,32); dump("y",y,48); bd_free(&b,x); dump("y after freeing x",y,48); sc_post(5); sc_wait(6);
    bd_recv(&b); uint64_t z=b.tx.data.ptr.buffer; dump("z",z,16); bd_free(&b,y); dump("z after freeing y",z,16);
    bd_free(&b,y); dump("z after freeing y again",z,16); bd_free(&b,z); sc_post(7); sc_wait(8);
    bd_recv(&b); uint64_t u=b.tx.data.ptr.buffer; bd_free(&b,u); dump("after free, TF_CLEAR_BUF",u,16); sc_post(9); sc_wait(10);
    bd_recv(&b); uint64_t v=b.tx.data.ptr.buffer; bd_free(&b,v); dump("after free, plain",v,16); sc_post(11); sc_wait(12);
    bd_recv(&b); uint64_t held=b.tx.data.ptr.buffer; bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,1); bd_rw(&b,0); sc_post(13); sc_wait(14);
    bd_recv(&b); bd_reply(&b,2); dump("held across a reply",held,8); bd_free(&b,held); sc_post(15); sc_wait(16); drain(&b); bd_close(&b);
}
static void b5_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); send_word(&b,0,0,TF_ACCEPT_FDS); sc_post(2); sc_wait(3); bd_recv(&b);
    uint32_t n1=object_handle(&b,0),n2=object_handle(&b,1); done_tx(&b); unsigned ow=TF_ACCEPT_FDS|TF_ONE_WAY;
    send_fill(&b,n1,1,ow,0xaa,32); send_fill(&b,n2,2,ow,0xbb,48); sc_post(4); sc_wait(5);
    send_fill(&b,n1,3,ow,0xcc,16); sc_post(6); sc_wait(7);
    send_fill(&b,n1,4,ow|TF_CLEAR_BUF,0xdd,96); sc_post(8); sc_wait(9);
    send_fill(&b,n1,5,ow,0xee,96); sc_post(10); sc_wait(11);
    send_word(&b,n1,6,TF_ACCEPT_FDS); sc_post(12); sc_wait(13); bd_recv(&b); done_tx(&b);
    send_word(&b,n2,7,TF_ACCEPT_FDS); sc_post(14); sc_wait(15); bd_recv(&b); done_tx(&b);
    bd_u32(&b,BC_RELEASE,n1); bd_u32(&b,BC_DECREFS,n1); bd_u32(&b,BC_RELEASE,n2); bd_u32(&b,BC_DECREFS,n2); bd_rw(&b,0); sc_post(16); bd_close(&b);
}
static void b5(void *unused) { (void)unused; int s=sc_fork("S",b5_s,0); sc_wait(1); int c=sc_fork("C",b5_c,0); sc_join(c); sc_join(s); }

/* B7: fd objects, and a failed transaction taking back all it had done. */
#define S_IFMT_ 0170000
static struct flat_binder_object fdobj(int fd,unsigned flags,uint64_t cookie) {
    struct flat_binder_object o={0}; o.hdr.type=BINDER_TYPE_FD; o.flags=flags; o.handle=fd; o.cookie=cookie; return o;
}
static int got_fd(struct bd *b,unsigned i) {
    uint64_t p=b->tx.data.ptr.buffer+8+i*sizeof(struct flat_binder_object);
    if(!b->txcmd || !bd_inside(b,p,sizeof(struct flat_binder_object))) return -1;
    struct flat_binder_object o; memcpy(&o,(void *)p,sizeof(o)); return o.hdr.type==BINDER_TYPE_FD?(int)o.handle:-1;
}
static void fd_info(const char *what,int fd) {
    long cl=s3(fcntl,fd,F_GETFD,0); struct stat st; memset(&st,0,sizeof(st)); long r=s2(fstat,fd,&st); unsigned kind=st.st_mode&S_IFMT_;
    sc_log("%s getfd=%s fstat=%s kind=%s",what,cl<0?sc_err(cl):cl?"cloexec":"0",sc_err(r),kind==0010000?"fifo":kind==0020000?"chr":kind==0100000?"reg":"?");
}
static void pipe_read(const char *what,int fd,size_t n) {
    char s[32]={0}; long r=s3(read,fd,s,n); if(r>0) s[r]=0; sc_log("%s read -> %s text=%s",what,r>=0?"ok":sc_err(r),s); if(r==0) sc_log("%s eof",what);
}
/* The fd table is full, so the receiver has nowhere to put what comes in. */
static void no_room(struct bd *b) {
    int probe[2]; s2(pipe2,probe,O_CLOEXEC); s1(close,probe[0]); s1(close,probe[1]); struct { unsigned long cur,max; } l={(unsigned long)probe[0],4096},was;
    sc_log("prlimit -> %s",sc_err(s4(prlimit64,0,7,&l,&was)));
    long r=bd_rw(b,256); bd_ack(b); sc_log("receive with no room -> %s txcmd=%s",sc_err(r),b->txcmd?"yes":"no"); ext(b);
    r=bd_rw(b,256); bd_ack(b); sc_log("again -> %s txcmd=%s",sc_err(r),b->txcmd?"yes":"no"); s4(prlimit64,0,7,&was,0);
    if(b->txcmd) { int f=got_fd(b,0); if(f>=0) s1(close,f); done_tx(b); }
}
static void b7_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1);
    sc_wait(10); bd_recv(&b); int f=got_fd(&b,0); fd_info("single",f); pipe_read("single",f,5); bd_reply(&b,1); fd_info("single after free",f); s1(close,f); sc_post(11);
    sc_wait(12); bd_recv(&b); f=got_fd(&b,1); fd_info("mixed",f); s1(close,f); uint32_t ch=object_handle(&b,0); bd_reply(&b,2); sc_post(13);
    sc_wait(14); drain(&b); sc_post(15);
    sc_wait(16); bd_recv(&b); struct flat_binder_object o=node(0x3000,0,0); reply_objects(&b,&o,1); sc_post(17);
    sc_wait(20); drain(&b); sc_post(21);
    sc_wait(22); bd_recv(&b); { int fds[2]; s2(pipe2,fds,O_CLOEXEC|O_NONBLOCK); o=fdobj(fds[0],0,0x22); reply_objects(&b,&o,1); ext(&b); bd_rw(&b,256); bd_ack(&b); ext(&b); s1(close,fds[1]); pipe_read("refused reply",fds[0],4); s1(close,fds[0]); } sc_post(23);
    sc_wait(24); bd_recv(&b); { int fds[2]; s2(pipe2,fds,O_CLOEXEC); s3(write,fds[1],"back",4); o=fdobj(fds[0],0,0x24); reply_objects(&b,&o,1); s1(close,fds[0]); s1(close,fds[1]); } sc_post(25);
    sc_wait(26); bd_recv(&b); f=got_fd(&b,0); fd_info("device",f); { struct bd t; memset(&t,0,sizeof(t)); t.fd=f; struct binder_version v={0}; bd_ioctl(&t,BINDER_VERSION,&v); } s1(close,f); bd_reply(&b,3); sc_post(27);
    sc_wait(28); no_room(&b); sc_post(29); sc_wait(30); no_room(&b); sc_post(31);
    sc_wait(32); (void)ch; drain(&b); sc_post(33);
    /* The other way: the caller has no room for the fd in its reply. */
    sc_wait(35); bd_recv(&b); { int fds[2]; s2(pipe2,fds,O_CLOEXEC|O_NONBLOCK); o=fdobj(fds[1],0,0x3c); reply_objects(&b,&o,1); s1(close,fds[1]); sc_post(36); sc_wait(37); pipe_read("no room in the caller",fds[0],1); s1(close,fds[0]); }
    drain(&b); sc_post(38); sc_wait(34); bd_close(&b);
}
static void b7_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); int p[2],q[2]; struct flat_binder_object o[3];
    s2(pipe2,p,O_CLOEXEC); s3(write,p[1],"hello!",6); o[0]=fdobj(p[0],0x7f,0x1234);
    objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,o,1); sc_post(10); sc_wait(11); bd_recv(&b); done_tx(&b); pipe_read("sender's copy",p[0],1);
    o[0]=node(0x5000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); o[1]=fdobj(p[0],0,0x35); o[2]=handle(0);
    objects(&b,BC_TRANSACTION,0,2,TF_ACCEPT_FDS,o,2); sc_post(12); sc_wait(13); bd_recv(&b); done_tx(&b);
    /* An object that fails after an fd and a node have gone through. */
    s2(pipe2,q,O_CLOEXEC|O_NONBLOCK); o[0]=node(0x7000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0); o[1]=fdobj(q[1],0,0x36); o[2]=fdobj(9999,0,0x37);
    objects(&b,BC_TRANSACTION,0,3,TF_ACCEPT_FDS,o,3); bd_rw(&b,256); bd_ack(&b); ext(&b);
    s1(close,q[1]); pipe_read("after rollback",q[0],1); s1(close,q[0]);
    struct binder_node_debug_info d={0}; bd_ioctl(&b,BINDER_GET_NODE_DEBUG_INFO,&d); d.ptr=0x5000; bd_ioctl(&b,BINDER_GET_NODE_DEBUG_INFO,&d); sc_post(14); sc_wait(15);
    send_word(&b,0,4,TF_ACCEPT_FDS); sc_post(16); sc_wait(17); bd_recv(&b); uint32_t h=object_handle(&b,0); done_tx(&b);
    /* A node that takes no fds, with a reference in the same transaction. */
    s2(pipe2,q,O_CLOEXEC|O_NONBLOCK); o[0]=handle(h); o[1]=fdobj(q[0],0,0x38);
    objects(&b,BC_TRANSACTION,h,5,TF_ACCEPT_FDS,o,2); bd_rw(&b,256); bd_ack(&b); ext(&b);
    /* O_PATH: not a file a transaction can carry. */
    long path=sc_open("/",0x200000|O_CLOEXEC); o[0]=fdobj(path,0,0x39); objects(&b,BC_TRANSACTION,0,6,TF_ACCEPT_FDS,o,1); bd_rw(&b,256); bd_ack(&b); ext(&b); s1(close,path);
    sc_post(20); sc_wait(21);
    send_word(&b,0,7,0); sc_post(22); sc_wait(23); bd_recv(&b); ext(&b); drain(&b);
    send_word(&b,0,8,TF_ACCEPT_FDS); sc_post(24); sc_wait(25); bd_recv(&b); int f=got_fd(&b,0); fd_info("from a reply",f); pipe_read("from a reply",f,4); s1(close,f); done_tx(&b);
    struct bd dev; bd_open(&dev,0); o[0]=fdobj(dev.fd,0,0x3a); objects(&b,BC_TRANSACTION,0,9,TF_ACCEPT_FDS,o,1); sc_post(26); sc_wait(27); bd_recv(&b); done_tx(&b); s1(close,dev.fd);
    /* Failing fd installation in the receiver, while the caller waits. */
    for(unsigned i=0;i<2;i++) {
        int fds[2]; s2(pipe2,fds,O_CLOEXEC|O_NONBLOCK); o[0]=fdobj(fds[1],0,0x3b);
        objects(&b,BC_TRANSACTION,0,10+i,i?TF_ACCEPT_FDS|TF_ONE_WAY:TF_ACCEPT_FDS,o,1); s1(close,fds[1]); sc_post(28+i*2); sc_wait(29+i*2);
        bd_rw(&b,256); bd_ack(&b); ext(&b); pipe_read("no room",fds[0],1); s1(close,fds[0]); drain(&b);
    }
    bd_u32(&b,BC_RELEASE,h); bd_u32(&b,BC_DECREFS,h); bd_rw(&b,0); sc_post(32); sc_wait(33);
    send_word(&b,0,12,TF_ACCEPT_FDS); sc_post(35); sc_wait(36); no_room(&b); sc_post(37); sc_wait(38); s1(close,p[0]); s1(close,p[1]); s1(close,q[0]); s1(close,q[1]); sc_post(34); bd_close(&b);
}
static void b7(void *unused) { (void)unused; int s=sc_fork("S",b7_s,0); sc_wait(1); int c=sc_fork("C",b7_c,0); sc_join(c); sc_join(s); }

/* An fd in a transaction nobody read: it lasts as long as the transaction does. */
static void fdgone_s(void *unused) { (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); sc_log("exits with it unread"); }
static void fdgone_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); int p[2]; s2(pipe2,p,O_CLOEXEC|O_NONBLOCK); struct flat_binder_object o=fdobj(p[1],0,0x41);
    objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS|TF_ONE_WAY,&o,1); s1(close,p[1]); pipe_read("queued",p[0],1); sc_post(2); sc_wait(3); pipe_read("receiver gone",p[0],1); s1(close,p[0]); drain(&b); bd_close(&b);
}
static void fdgone(void *unused) { (void)unused; int s=sc_fork("S",fdgone_s,0); sc_wait(1); int c=sc_fork("C",fdgone_c,0); sc_wait(2); sc_join(s); sc_sleep_ms(100); sc_post(3); sc_join(c); }

/* Buffers and fd arrays. mode 0 is well formed, the rest are not: see `sg_case`. */
struct sg_blob { uint64_t word; struct binder_buffer_object root,child; struct binder_fd_array_object fda; };
static struct binder_buffer_object bufobj(const void *p,size_t n,unsigned flags,size_t parent,size_t at) {
    struct binder_buffer_object o; memset(&o,0,sizeof(o)); o.hdr.type=BINDER_TYPE_PTR; o.flags=flags; o.buffer=(uint64_t)p; o.length=n; o.parent=parent; o.parent_offset=at; return o;
}
static struct binder_fd_array_object fda(size_t count,size_t parent,size_t at) {
    struct binder_fd_array_object o; memset(&o,0,sizeof(o)); o.hdr.type=BINDER_TYPE_FDA; o.num_fds=count; o.parent=parent; o.parent_offset=at; return o;
}
struct sg_mem { uint64_t tag; uint64_t next; uint64_t tail; };
struct sg_kid { uint64_t tag; int fds[2]; uint64_t tail; };
static const binder_size_t sg_off[3]={8,48,88};
static void sg_case(struct bd *b,unsigned cmd,unsigned mode,uint32_t h,unsigned flags,int a,int c) {
    static struct sg_mem root; static struct sg_kid kid; root=(struct sg_mem){0x1111,0,0x1212}; kid=(struct sg_kid){0x2222,{a,c},0x2323};
    struct sg_blob d; size_t rootn=sizeof(root),kidn=sizeof(kid),extra=rootn+kidn,at=8,fat=8,parent=0,fparent=1,count=2,objs=3; unsigned hp=BINDER_BUFFER_FLAG_HAS_PARENT; const void *src=&kid;
    static binder_size_t off[3]; memcpy(off,sg_off,sizeof(off));
    if(mode==1) extra-=8;
    if(mode==2) parent=1;
    if(mode==3) parent=5;
    if(mode==4) at=rootn;
    if(mode==5) at=4;
    if(mode==6) fat=7;
    if(mode==7) count=1UL<<40;
    if(mode==8) kid.fds[1]=9999;
    if(mode==9) src=(void *)0x10;
    if(mode==10) kidn=20,extra=rootn+24;
    if(mode==11) count=0;
    if(mode==12) extra+=1;
    if(mode==13) fparent=0,fat=0;
    if(mode==14) hp=0;
    if(mode==15) fparent=2;
    if(mode==18) objs=2,src=(void *)0x10;
    d.root=bufobj(&root,rootn,0,0,0); d.child=bufobj(src,kidn,hp,parent,at); d.fda=fda(count,fparent,fat);
    if(mode==16) objs=2;
    const char *data=(const char *)&d; size_t size=sizeof(d); d.word=WORD;
    /* The first object at the very start of the data. */
    if(mode==17) { data+=8; size-=8; for(unsigned i=0;i<3;i++) off[i]-=8; }
    sc_log("sg mode=%u",mode); bd_tx_sg(b,cmd,h,mode,flags,data,size,off,objs*8,extra); bd_rw(b,256); bd_ack(b); ext(b);
}
/* Three or four buffers, each fixing a pointer into an earlier one. Which orders are
 * allowed is what this asks. parent[i]<0 means no parent. */
static void sg_chain(struct bd *b,unsigned code,unsigned n,const int *parent,const unsigned *at) {
    static uint64_t mem[4][4]; static struct { uint64_t word; struct binder_buffer_object o[4]; } d; static binder_size_t off[4];
    d.word=WORD;
    for(unsigned i=0;i<n;i++) { mem[i][0]=i+1; off[i]=8+i*sizeof(d.o[0]); d.o[i]=bufobj(mem[i],32,parent[i]<0?0:BINDER_BUFFER_FLAG_HAS_PARENT,parent[i]<0?0:parent[i],at[i]); }
    sc_log("sg chain=%u",code); bd_tx_sg(b,BC_TRANSACTION_SG,0,code,TF_ACCEPT_FDS|TF_ONE_WAY,&d,8+n*sizeof(d.o[0]),off,n*8,n*32); bd_rw(b,256); bd_ack(b); ext(b);
}
static void sg_show(struct bd *b) {
    const struct sg_blob *d=(void *)b->tx.data.ptr.buffer; const struct sg_mem *r=(void *)d->root.buffer; const struct sg_kid *k=(void *)d->child.buffer;
    sc_log("root tag=%lx fixed=%s tail=%lx",(unsigned long)r->tag,r->next==d->child.buffer?"yes":"no",(unsigned long)r->tail);
    sc_log("kid in-map=%s tag=%lx tail=%lx align=%lu after-root=%lu offsets-to-root=%lu",bd_inside(b,d->child.buffer,d->child.length)?"yes":"no",(unsigned long)k->tag,(unsigned long)k->tail,(unsigned long)(d->child.buffer&7),(unsigned long)(d->child.buffer-d->root.buffer),(unsigned long)(d->root.buffer-b->tx.data.ptr.offsets));
}
static void sg_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); sc_post(1); sc_wait(2); bd_recv(&b); sg_show(&b);
    const struct sg_blob *d=(void *)b.tx.data.ptr.buffer; const struct sg_kid *k=(void *)d->child.buffer; int f0=k->fds[0],f1=k->fds[1];
    fd_info("fda[0]",f0); fd_info("fda[1]",f1); pipe_read("fda[0]",f0,2); bd_reply(&b,1); fd_info("fda[0] after free",f0); fd_info("fda[1] after free",f1); sc_post(3);
    sc_wait(4); for(unsigned i=0;i<16;i++) { long r=bd_rw(&b,256); bd_ack(&b); if(r<0) break; if(b.txcmd) { if(b.tx.code==10) sg_show(&b); done_tx(&b); } } sc_post(6);
    /* The same objects going the other way. */
    sc_wait(8); bd_recv(&b); uint64_t in=b.tx.data.ptr.buffer; int p[2]; s2(pipe2,p,O_CLOEXEC|O_NONBLOCK); sg_case(&b,BC_REPLY_SG,0,0,TF_ACCEPT_FDS,p[0],p[1]); bd_free(&b,in); bd_rw(&b,256); bd_ack(&b); sc_post(9);
    sc_wait(10); bd_recv(&b); in=b.tx.data.ptr.buffer; s3(write,p[1],"rr",2); sg_case(&b,BC_REPLY_SG,0,0,TF_ACCEPT_FDS,p[0],p[1]); bd_free(&b,in); s1(close,p[0]); s1(close,p[1]); sc_post(11);
    sc_wait(7); bd_close(&b);
}
static void sg_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); int p[2],q[2]; s2(pipe2,p,O_CLOEXEC); s2(pipe2,q,O_CLOEXEC|O_NONBLOCK); s3(write,p[1],"kk",2);
    sg_case(&b,BC_TRANSACTION_SG,0,0,TF_ACCEPT_FDS,p[0],q[1]); sc_post(2); sc_wait(3); bd_recv(&b); done_tx(&b);
    unsigned ow=TF_ACCEPT_FDS|TF_ONE_WAY;
    for(unsigned m=1;m<19;m++) sg_case(&b,BC_TRANSACTION_SG,m,0,ow,p[0],q[1]);
    static const struct { unsigned n; int parent[4]; unsigned at[4]; } chains[]={
        {3,{-1,0,0},{0,16,8}},         /* backwards in one buffer */
        {3,{-1,0,0},{0,8,16}},         /* forwards in one buffer */
        {3,{-1,0,0},{0,8,8}},          /* the same place twice */
        {4,{-1,0,1,0},{0,8,0,16}},     /* down a level and back up */
        {4,{-1,0,1,0},{0,8,0,8}},      /* back up to a place already passed */
        {4,{-1,0,0,1},{0,8,16,0}},     /* into a sibling's child after moving on */
        {3,{-1,-1,0},{0,0,8}},         /* into the root past a buffer with no parent */
    };
    for(unsigned i=0;i<7;i++) sg_chain(&b,40+i,chains[i].n,chains[i].parent,chains[i].at);
    sc_post(4); sc_wait(6); s1(close,q[1]); pipe_read("all copies gone",q[0],1); drain(&b);
    send_word(&b,0,30,0); sc_post(8); sc_wait(9); bd_recv(&b); ext(&b); drain(&b);
    send_word(&b,0,31,TF_ACCEPT_FDS); sc_post(10); sc_wait(11); bd_recv(&b); sg_show(&b);
    { const struct sg_blob *d=(void *)b.tx.data.ptr.buffer; const struct sg_kid *k=(void *)d->child.buffer; int f0=k->fds[0],f1=k->fds[1]; fd_info("reply fda[0]",f0); pipe_read("reply fda[0]",f0,2); done_tx(&b); fd_info("reply fda[0] after free",f0); fd_info("reply fda[1] after free",f1); }
    sc_post(7); bd_close(&b);
}
static void sg(void *unused) { (void)unused; int s=sc_fork("S",sg_s,0); sc_wait(1); int c=sc_fork("C",sg_c,0); sc_join(c); sc_join(s); }

/* B8's second half: what a buffer address is worth once its owner has gone. An address
 * is the only name a lease has, so the second tenant maps where the first one did. */
#define V_BASE 30
#define V_FIRST 31
#define V_SECOND 32
#define V_SIZE 33
static long at_fixed(struct bd *b,unsigned long base,size_t n) {
    long r=s6(mmap,base,n,PROT_READ,MAP_PRIVATE|MAP_FIXED,b->fd,0); sc_log("mmap fixed -> %s same=%s",map_failed(r)?sc_err(r):"ok",(unsigned long)r==base?"yes":"no");
    if(!map_failed(r)) b->map=(void *)r,b->size=n;
    return r;
}
static void lease_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,1); V(V_BASE)=(uint64_t)b.map; V(V_SIZE)=b.size; sc_post(1); sc_wait(2);
    bd_recv(&b); V(V_FIRST)=b.tx.data.ptr.buffer; bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,1); bd_rw(&b,0); sc_post(3); sc_wait(4);
    bd_recv(&b); V(V_SECOND)=b.tx.data.ptr.buffer; bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,2); bd_rw(&b,0); sc_post(5); sc_wait(6); sc_log("exits with both leases held");
}
static void lease_next(void *unused) {
    (void)unused; struct bd b; bd_open(&b,O_NONBLOCK); at_fixed(&b,V(V_BASE),V(V_SIZE)); bd_manager(&b,FLAT_BINDER_FLAG_ACCEPTS_FDS); bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); sc_post(8);
    sc_wait(9); bd_recv(&b); uint64_t x=b.tx.data.ptr.buffer; sc_log("first buffer same-as-old=%s",x==V(V_FIRST)?"yes":"no");
    bd_rw(&b,256); bd_ack(&b); sc_log("while held, next=%s",b.txcmd?"yes":"no");
    bd_free(&b,V(V_SECOND)); bd_rw(&b,256); bd_ack(&b); sc_log("old lease freed, next=%s",b.txcmd?"yes":"no");
    bd_free(&b,x+8); bd_rw(&b,256); bd_ack(&b); sc_log("queued buffer freed, next=%s",b.txcmd?"yes":"no");
    bd_free(&b,x+2); bd_free(&b,x-8); bd_free(&b,V(V_BASE)+V(V_SIZE)+PAGE); bd_rw(&b,256); bd_ack(&b); sc_log("stray addresses freed, next=%s",b.txcmd?"yes":"no");
    bd_free(&b,x); bd_recv(&b); uint64_t y=b.tx.data.ptr.buffer; sc_log("after true free, next-at+8=%s",y==x+8?"yes":"no"); done_tx(&b); sc_post(10); sc_wait(11);
    bd_recv(&b); uint64_t held=b.tx.data.ptr.buffer; bd_send(&b,BC_REPLY,0,0,TF_ACCEPT_FDS,3); bd_rw(&b,0); bd_close(&b); sc_sleep_ms(100);
    /* The same process again, the same address, a new open. */
    bd_open(&b,O_NONBLOCK); at_fixed(&b,V(V_BASE),V(V_SIZE)); bd_manager(&b,FLAT_BINDER_FLAG_ACCEPTS_FDS); bd_cmd(&b,BC_ENTER_LOOPER,0); bd_rw(&b,0); bd_free(&b,held); sc_post(12); sc_wait(13);
    bd_recv(&b); sc_log("reopened, new buffer same-as-held=%s",b.tx.data.ptr.buffer==held?"yes":"no"); bd_reply(&b,4); sc_post(14); sc_wait(15); drain(&b); bd_close(&b);
}
static void lease_c(void *unused) {
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); struct flat_binder_object o=node(0x7000,FLAT_BINDER_FLAG_ACCEPTS_FDS,0);
    objects(&b,BC_TRANSACTION,0,1,TF_ACCEPT_FDS,&o,1); sc_post(2); sc_wait(3); bd_recv(&b); uint64_t reply=b.tx.data.ptr.buffer; dump("reply",reply,8);
    send_word(&b,0,2,TF_ACCEPT_FDS); sc_post(4); sc_wait(5); bd_recv(&b); done_tx(&b); sc_post(6); sc_wait(7);
    /* The reply is ours: it outlives its sender, and frees like any other. */
    drain(&b); dump("reply after sender died",reply,8); bd_free(&b,reply); send_word(&b,0,3,TF_ACCEPT_FDS); bd_recv(&b); ext(&b); drain(&b); sc_wait(8);
    unsigned ow=TF_ACCEPT_FDS|TF_ONE_WAY; send_word(&b,0,4,ow); send_word(&b,0,5,ow); send_word(&b,0,6,ow); sc_post(9); sc_wait(10); drain(&b);
    send_word(&b,0,7,TF_ACCEPT_FDS); sc_post(11); sc_wait(12); bd_recv(&b); ext(&b); drain(&b); send_word(&b,0,8,TF_ACCEPT_FDS); sc_post(13); sc_wait(14); bd_recv(&b); done_tx(&b); sc_post(15); bd_close(&b);
}
static void lease(void *unused) {
    (void)unused; int s=sc_fork("S",lease_s,0); sc_wait(1); int c=sc_fork("C",lease_c,0); sc_join(s); sc_sleep_ms(100); sc_post(7);
    sc_sleep_ms(100); int n=sc_fork("S2",lease_next,0); sc_join(n); sc_join(c);
}

static void freeze_set(struct bd *b,unsigned pid,unsigned enable,unsigned timeout) {
    struct binder_freeze_info f={.pid=pid,.enable=enable,.timeout_ms=timeout}; bd_ioctl(b,BINDER_FREEZE,&f);
}
static void freeze_info(struct bd *b,unsigned pid) {
    struct binder_frozen_status_info f={.pid=pid}; bd_ioctl(b,BINDER_GET_FROZEN_INFO,&f);
}
static void freeze_n(void *unused) { (void)unused; V(1)=s0(getpid); }
static void freeze_s(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,1); V(0)=s0(getpid); sc_post(1);
    /* Stay outside Binder until F has thawed us and sampled the status. */
    sc_wait(7); sc_log("phase 4: drain after thaw"); drain(&b); sc_post(8);
    sc_wait(9); sc_log("phase 5: reply after thaw"); bd_recv(&b); bd_reply(&b,3); sc_post(10);
    sc_wait(12); sc_log("phase 6: hold unfinished transaction"); bd_recv(&b); sc_post(13);
    sc_wait(14); sc_log("phase 6: reply after freeze attempts"); bd_reply(&b,4); sc_post(15);
    sc_wait(17); sc_log("phase 7: complete during freeze wait"); bd_recv(&b); sc_post(18);
    sc_sleep_ms(50); bd_reply(&b,5); sc_post(19);
    sc_wait(23); sc_log("phase 8: reply to frozen caller"); bd_recv(&b); bd_reply(&b,6); sc_post(24);
    sc_wait(27); sc_log("cleanup"); drain(&b); bd_close(&b);
}
static void freeze_c(void *unused) {
    /* bd_init enters the looper, so nonblocking reads can take process work. */
    (void)unused; struct bd b; bd_init(&b,O_NONBLOCK,0); V(2)=s0(getpid); sc_post(2);
    sc_wait(3); sc_log("phase 2: sync to frozen server"); send_word(&b,0,1,TF_ACCEPT_FDS);
    bd_rw(&b,256); ext(&b); sc_post(4);
    sc_wait(5); sc_log("phase 3: oneway to frozen server"); send_word(&b,0,2,TF_ACCEPT_FDS|TF_ONE_WAY);
    bd_rw(&b,256); sc_post(6);
    sc_wait(8); sc_log("phase 5: sync after thaw"); send_word(&b,0,3,TF_ACCEPT_FDS); sc_post(9);
    sc_wait(10); bd_recv(&b); done_tx(&b); sc_post(11);
    sc_log("phase 6: sync held without reply"); send_word(&b,0,4,TF_ACCEPT_FDS); sc_post(12);
    sc_wait(15); bd_recv(&b); done_tx(&b); sc_post(16);
    sc_log("phase 7: sync completed during freeze wait"); send_word(&b,0,5,TF_ACCEPT_FDS); sc_post(17);
    sc_wait(19); sc_wait(20); bd_recv(&b); done_tx(&b); sc_post(21);
    sc_wait(22); sc_log("phase 8: frozen caller sends sync"); send_word(&b,0,6,TF_ACCEPT_FDS); sc_post(23);
    sc_wait(24); bd_recv(&b); done_tx(&b); sc_post(25);
    sc_wait(26); sc_log("cleanup"); drain(&b); bd_close(&b);
}
static void freeze_f(void *unused) {
    (void)unused; struct bd b; bd_init(&b,0,0); unsigned s=V(0),n=V(1),c=V(2);
    sc_log("phase 0: pid without binder and initial server status"); freeze_info(&b,n); freeze_set(&b,n,1,0); freeze_info(&b,s);
    sc_log("phase 1: idle freeze"); freeze_set(&b,s,1,0); freeze_info(&b,s); freeze_set(&b,s,1,0); sc_post(3);
    sc_wait(4); sc_log("phase 2: status after sync"); freeze_info(&b,s); sc_post(5);
    sc_wait(6); sc_log("phase 3: status after oneway"); freeze_info(&b,s);
    sc_log("phase 4: thaw server"); freeze_set(&b,s,0,0); freeze_info(&b,s); sc_post(7);
    sc_wait(11); sc_wait(13); sc_log("phase 6: freeze with unfinished transaction"); freeze_info(&b,s);
    freeze_set(&b,s,1,100); freeze_info(&b,s); freeze_set(&b,s,1,0); freeze_info(&b,s); sc_post(14);
    sc_wait(16); sc_wait(18); sc_log("phase 7: freeze while reply completes"); freeze_set(&b,s,1,2000); freeze_info(&b,s); sc_post(20);
    sc_wait(21); sc_log("phase 7: thaw server"); freeze_set(&b,s,0,0); freeze_info(&b,s);
    sc_log("phase 8: freeze caller"); freeze_set(&b,c,1,0); freeze_info(&b,c); sc_post(22);
    sc_wait(25); sc_log("phase 8: thaw caller"); freeze_set(&b,c,0,0);
    sc_log("cleanup"); drain(&b); bd_close(&b);
}
static void freeze(void *unused) {
    (void)unused; int s=sc_fork("S",freeze_s,0); sc_wait(1); int c=sc_fork("C",freeze_c,0); sc_wait(2);
    int n=sc_fork("N",freeze_n,0); sc_join(n); int f=sc_fork("F",freeze_f,0);
    sc_join(f); sc_post(26); sc_join(c); sc_post(27); sc_join(s);
}

const struct scenario scenarios[]={
    {"boot",boot},{"b1",b1},{"b2",b2},{"b3",b3},{"b4",b4},{"b6",b6},
    {"b8",b8},{"err",err},{"thread",thread},{"spam",spam},{"sender",sender},{"secctx",secctx},{"flags",flags},{"spamt",spamt},{"sender2",sender2},{"pile",pile},
    {"area",area},{"b5",b5},{"b7",b7},{"fdgone",fdgone},{"sg",sg},{"lease",lease},{"freeze",freeze},{0,0}
};

static int number(const char *s) {
    int n=0; if(!*s) return 0;
    while(*s) { if(*s<'0'||*s>'9'||n>100000) return 0; n=n*10+*s++-'0'; } return n;
}
int sc_main(long *sp) {
    int argc=*sp; char **argv=(char **)(sp+1); int loop=1; const struct scenario *which=0;
    if(argc==2 && sc_eq(argv[1],"list")) {
        for(unsigned i=0;scenarios[i].name;i++) { sc_write(scenarios[i].name,sc_len(scenarios[i].name)); sc_write("\n",1); }
        sc_exit(0);
    }
    if(argc==4) { if(!sc_eq(argv[2],"--loop")) goto usage; loop=number(argv[3]); }
    if((argc!=2 && argc!=4)||!loop) goto usage;
    for(unsigned i=0;scenarios[i].name;i++) if(sc_eq(argv[1],scenarios[i].name)) which=&scenarios[i];
    if(!which) goto usage;
    sc_run(which,loop,argc==4);
usage: { const char *s="usage: binder-scen list | <scenario> [--loop N]\n"; sc_write(s,sc_len(s)); sc_exit(2); }
}
