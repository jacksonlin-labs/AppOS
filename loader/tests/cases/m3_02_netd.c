/* M3-02: what netd needs of the network namespace before it registers, as guest calls under
 * the production filter on an @boot instance, every success read back through another call
 * or another process:
 *   m3_02_xtables, _xtables6  iptables' sockopts on a raw socket: a table replaced with a
 *                             user chain reads back the same, counters move, revisions;
 *   m3_02_rtnl                NETLINK_ROUTE: the instance's links and addresses dumped, a
 *                             route added and dumped back, by send, write and sendmsg;
 *   m3_02_nflog               NETLINK_NETFILTER: bound, NFLOG groups bound and released;
 *   m3_02_boot                the real init (device only: the x86_64 fixture has no image)
 *                             until netd has registered with servicemanager, which its pid
 *                             file says: netd writes /data/misc/net/netd_pid only after
 *                             addService("netd") and addService("mdns") returned OK. The
 *                             run goes on GRACE_NS past it; what counts against netd is its
 *                             own "exited with status". init may still SIGKILL it: the
 *                             image's surfaceflinger exits until the graphics cards land,
 *                             init restarts zygote, and zygote's onrestart restarts netd. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_INET_ 2
#define AF_INET6_ 10
#define AF_NETLINK_ 16
#define SOCK_DGRAM_ 2
#define SOCK_RAW_ 3
#define SOCK_CLOEXEC_ 02000000
#define SOCK_NONBLOCK_ 04000
#define IPPROTO_RAW_ 255
#define SOL_SOCKET_ 1
#define SOL_IP_ 0
#define SOL_IPV6_ 41
#define SOL_NETLINK_ 270
#define SO_TIMESTAMP_ 29
#define NETLINK_ROUTE_ 0
#define NETLINK_NETFILTER_ 12
#define NETLINK_CAP_ACK_ 10
#define MSG_DONTWAIT_ 0x40

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static char *num(char *o,unsigned long v) {
    char d[24];unsigned n=0;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static void put16(void *a,size_t off,uint16_t v) { memcpy((char *)a+off,&v,2); }
static void put32(void *a,size_t off,uint32_t v) { memcpy((char *)a+off,&v,4); }
static void put64(void *a,size_t off,uint64_t v) { memcpy((char *)a+off,&v,8); }
static uint16_t get16(const void *a,size_t off) { uint16_t v;memcpy(&v,(const char *)a+off,2);return v; }
static uint32_t get32(const void *a,size_t off) { uint32_t v;memcpy(&v,(const char *)a+off,4);return v; }
static uint64_t get64(const void *a,size_t off) { uint64_t v;memcpy(&v,(const char *)a+off,8);return v; }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}

/* -- iptables ----------------------------------------------------------------------------
 * x_tables.h, ip_tables.h, ip6_tables.h: an entry is the family's header, then a 32-byte
 * xt_entry_target and its data. The header's fields, by family. */
struct fam { long af, level; size_t eh, tgt, next, comefrom, counters; };
static const struct fam V4={AF_INET_,SOL_IP_,112,88,90,92,96};
static const struct fam V6={AF_INET6_,SOL_IPV6_,168,140,142,144,152};
#define GET_INFO 64
#define GET_ENTRIES 65
#define GET_REV_MATCH 66
#define SET_REPLACE 64
#define SET_ADD_COUNTERS 65
#define STD 40U                       /* xt_standard_target, XT_ALIGN(32+4) */
#define ERR 64U                       /* xt_error_target, XT_ALIGN(32+30) */
#define V_ACCEPT (-2)                 /* -NF_ACCEPT-1 */
#define V_RETURN (-5)                 /* XT_RETURN */
#define FILTER_HOOKS 0x0eU            /* LOCAL_IN, FORWARD, LOCAL_OUT */
#define BLOB 4096U

static size_t entry(const struct fam *f,char *b,size_t at,int error,const char *name,int verdict) {
    size_t size=f->eh+(error?ERR:STD);
    memset(b+at,0,size);
    put16(b,at+f->tgt,(uint16_t)f->eh);put16(b,at+f->next,(uint16_t)size);
    char *t=b+at+f->eh;
    put16(t,0,(uint16_t)(error?ERR:STD));
    if(error) { memcpy(t+2,"ERROR",5);memcpy(t+32,name,slen(name)); }
    else put32(t,32,(uint32_t)verdict);
    return at+size;
}
/* Counters and comefrom are the kernel's to fill: what is left must match. */
static void scrub(const struct fam *f,char *b,size_t size) {
    for(size_t at=0;at+f->eh<=size;) {
        size_t next=get16(b,at+f->next);
        put32(b,at+f->comefrom,0);put64(b,at+f->counters,0);put64(b,at+f->counters+8,0);
        if(!next) break;
        at+=next;
    }
}
static long xt_get(const struct fam *f,long s,int opt,void *buf,uint32_t len) {
    uint32_t l=len;
    return gc6(getsockopt,s,f->level,opt,buf,&l,0);
}
static long info(const struct fam *f,long s,const char *table,char out[84]) {
    memset(out,0,84);memcpy(out,table,slen(table));
    return xt_get(f,s,GET_INFO,out,84);
}
static long entries(const struct fam *f,long s,uint32_t size,char *out) {
    memset(out,0,40);memcpy(out,"filter",6);put32(out,32,size);
    return xt_get(f,s,GET_ENTRIES,out,40+size);
}

static int xtables(const struct fam *f) {
    long s=gc(socket,f->af,SOCK_RAW_|SOCK_CLOEXEC_,IPPROTO_RAW_,0);CHECK(1,s>=0);
    static char inf[84],got[40+BLOB],blob[96+BLOB],again[40+BLOB];
    /* The table filter's module made: a policy per hook, then ERROR. */
    CHECK(2,!info(f,s,"filter",inf));
    uint32_t size=3*(uint32_t)(f->eh+STD)+(uint32_t)(f->eh+ERR);
    CHECK(3,get32(inf,32)==FILTER_HOOKS && get32(inf,76)==4 && get32(inf,80)==size);
    CHECK(4,get32(inf,36+4)==0 && get32(inf,56+4)==0 && get32(inf,36+8)==f->eh+STD && get32(inf,36+12)==2*(f->eh+STD));
    CHECK(5,!entries(f,s,size,got));
    CHECK(6,get16(got+40,f->tgt)==f->eh && get16(got+40,f->next)==f->eh+STD && (int)get32(got+40,f->eh+32)==V_ACCEPT);
    /* -N m302; -A INPUT -j m302; m302 is a RETURN at its foot. */
    char *e=blob+96;size_t at=0;
    size_t chain=4*(f->eh+STD), foot=chain+f->eh+ERR;
    at=entry(f,e,at,0,0,(int)foot);                      /* INPUT -j m302 */
    at=entry(f,e,at,0,0,V_ACCEPT);                       /* INPUT policy */
    at=entry(f,e,at,0,0,V_ACCEPT);                       /* FORWARD */
    at=entry(f,e,at,0,0,V_ACCEPT);                       /* OUTPUT */
    at=entry(f,e,at,1,"m302",0);                         /* chain head */
    at=entry(f,e,at,0,0,V_RETURN);                       /* chain foot */
    at=entry(f,e,at,1,"ERROR",0);
    uint64_t old[10];                                    /* 4 xt_counters, then a sentinel */
    for(int i=0;i<10;i++) old[i]=~0ULL;
    memset(blob,0,96);memcpy(blob,"filter",6);
    put32(blob,32,FILTER_HOOKS);put32(blob,36,7);put32(blob,40,(uint32_t)at);
    uint32_t hook[5]={0,0,(uint32_t)(2*(f->eh+STD)),(uint32_t)(3*(f->eh+STD)),0};
    uint32_t under[5]={0,(uint32_t)(f->eh+STD),(uint32_t)(2*(f->eh+STD)),(uint32_t)(3*(f->eh+STD)),0};
    for(int i=0;i<5;i++) { put32(blob,44+4*i,hook[i]);put32(blob,64+4*i,under[i]); }
    put32(blob,84,4);put64(blob,88,(uint64_t)old);
    CHECK(7,!gc6(setsockopt,s,f->level,SET_REPLACE,blob,96+at,0));
    CHECK(8,old[0]==0 && old[1]==0 && old[7]==0);         /* four old counters, all 0 */
    CHECK(24,old[8]==~0ULL);                              /* and no more */
    CHECK(9,!info(f,s,"filter",inf) && get32(inf,76)==7 && get32(inf,80)==at && get32(inf,56+4)==f->eh+STD);
    CHECK(10,!entries(f,s,(uint32_t)at,got));
    scrub(f,got+40,at);scrub(f,e,at);
    CHECK(11,same(got+40,e,at));
    /* The kernel's comefrom: the jump's target is reached from LOCAL_IN only. */
    CHECK(12,!entries(f,s,(uint32_t)at,again) && (get32(again+40+foot,f->comefrom)&0x1f)==2);
    /* Another process sees the same table. */
    long pid=gfork();
    if(!pid) {
        long c=gc(socket,f->af,SOCK_RAW_,IPPROTO_RAW_,0);
        static char ci[84];
        gc(exit,c>=0 && !info(f,c,"filter",ci) && get32(ci,76)==7?0:1,0,0,0);
    }
    CHECK(13,child_code(pid)==0);
    /* The count of old counters is the table's own: four is stale now. */
    CHECK(14,gc6(setsockopt,s,f->level,SET_REPLACE,blob,96+at,0)==-EAGAIN);
    /* SET_ADD_COUNTERS adds into every entry. */
    static char add[40+7*16];
    memset(add,0,sizeof(add));memcpy(add,"filter",6);put32(add,32,7);
    for(int i=0;i<7;i++) { put64(add,40+16*i,1);put64(add,48+16*i,100); }
    CHECK(15,!gc6(setsockopt,s,f->level,SET_ADD_COUNTERS,add,sizeof(add),0));
    CHECK(16,!gc6(setsockopt,s,f->level,SET_ADD_COUNTERS,add,sizeof(add),0));
    CHECK(17,!entries(f,s,(uint32_t)at,got) && get64(got+40,f->counters)==2 && get64(got+40+chain,f->counters+8)==200);
    CHECK(18,gc6(setsockopt,s,f->level,SET_ADD_COUNTERS,add,sizeof(add)-1,0)==-EINVAL);
    /* What does not fit is refused. */
    CHECK(19,xt_get(f,s,GET_INFO,inf,80)==-EINVAL);
    CHECK(20,info(f,s,"nosuch",inf)==-ENOENT);
    CHECK(21,entries(f,s,(uint32_t)at-8,got)==-EAGAIN);  /* a size that is not the table's */
    memset(got,0,40);memcpy(got,"filter",6);put32(got,32,(uint32_t)at);
    CHECK(25,xt_get(f,s,GET_ENTRIES,got,40+(uint32_t)at-4)==-EINVAL);   /* a length that is not the size */
    /* ip6_tables.h numbers the revision queries 68 and 69; 66 and 67 are in its range, unused. */
    int rev_match=f->af==AF_INET_?GET_REV_MATCH:68;
    char rev[30]={0};memcpy(rev,"owner",5);rev[29]=1;
    CHECK(22,xt_get(f,s,rev_match,rev,30)>=1);
    memset(rev,0,30);memcpy(rev,"nosuchmatch",11);
    CHECK(23,xt_get(f,s,rev_match,rev,30)==-ENOENT);
    if(f->af==AF_INET6_) {
        memset(rev,0,30);memcpy(rev,"REJECT",6);
        CHECK(26,xt_get(f,s,69,rev,30)>=0);
        CHECK(27,xt_get(f,s,GET_REV_MATCH,rev,30)==-EINVAL);
    }
    gclose(s);
    return 0;
}

CASE(m3_02_xtables) {
    int r=setup();if(r) return r;
    r=xtables(&V4);if(r) return r;
    static char inf[84];
    long s=gc(socket,AF_INET_,SOCK_RAW_,IPPROTO_RAW_,0);CHECK(30,s>=0);
    CHECK(31,!info(&V4,s,"nat",inf) && get32(inf,76)==5);
    gclose(s);
    /* IPT_SO_* reach the tables through any AF_INET socket, as nf_sockopt does. The host
     * decides whether an App may have one: Pixel 5's 4.19 refuses it without the inet group. */
    long u=gc(socket,AF_INET_,SOCK_DGRAM_,0,0);
    CHECK(32,u>=0 || u==-EACCES || u==-EPERM);
    if(u>=0) { CHECK(33,!info(&V4,u,"filter",inf) && get32(inf,76)==7);gclose(u); }
    return 0;
}
CASE(m3_02_xtables6) {
    int r=setup();if(r) return r;
    r=xtables(&V6);if(r) return r;
    long s=gc(socket,AF_INET6_,SOCK_RAW_,IPPROTO_RAW_,0);CHECK(30,s>=0);
    static char inf[84];
    CHECK(31,info(&V6,s,"nat",inf)==-ENOENT);             /* no IP6_NF_NAT on this kernel */
    CHECK(32,!info(&V6,s,"mangle",inf) && get32(inf,32)==0x1f);
    gclose(s);
    return 0;
}

/* -- netlink ------------------------------------------------------------------------------ */
#define NLM_F_REQUEST 1
#define NLM_F_MULTI 2
#define NLM_F_ACK 4
#define NLM_F_EXCL 0x200
#define NLM_F_CREATE 0x400
#define NLM_F_DUMP 0x300
#define NLM_F_CAPPED 0x100
#define NLMSG_ERROR 2
#define NLMSG_DONE 3
#define RTM_NEWLINK 16
#define RTM_GETLINK 18
#define RTM_NEWADDR 20
#define RTM_GETADDR 22
#define RTM_NEWROUTE 24
#define RTM_GETROUTE 26
#define IFLA_IFNAME 3
#define IFA_ADDRESS 1
#define RTA_DST 1
#define RTA_OIF 4
#define RTA_TABLE 15
#define RTM_TABLE 1000U

struct nl { long fd; uint32_t seq; };
static char rx[16384];

static size_t attr(char *m,size_t at,uint16_t type,const void *data,uint16_t len) {
    put16(m,at,(uint16_t)(4+len));put16(m,at+2,type);memcpy(m+at+4,data,len);
    return at+((4U+len+3U)&~3U);
}
static void hdr(char *m,size_t len,uint16_t type,uint16_t flags,uint32_t seq) {
    put32(m,0,(uint32_t)len);put16(m,4,type);put16(m,6,flags);put32(m,8,seq);put32(m,12,0);
}
static const struct { uint16_t family, pad; uint32_t pid, groups; } kernel={AF_NETLINK_,0,0,0};
static long nl_send(struct nl *n,const char *m,size_t len) { return gc6(sendto,n->fd,m,len,0,&kernel,12); }
/* One datagram, and that it came from the kernel. */
static long nl_recv(struct nl *n,int nonblock) {
    struct { uint16_t family, pad; uint32_t pid, groups; } from={0,0,~0U,~0U};
    uint32_t len=sizeof(from);
    long r=gc6(recvfrom,n->fd,rx,sizeof(rx),nonblock?MSG_DONTWAIT_:0,&from,&len);
    if(r>=0 && (len!=12 || from.family!=AF_NETLINK_ || from.pid)) return -EPROTO;
    return r;
}
/* The error of the ack for seq: 1 when none came. */
static long ack(struct nl *n,uint32_t seq) {
    long r=nl_recv(n,0);
    if(r<0) return r;
    if(r<36 || get16(rx,4)!=NLMSG_ERROR || get32(rx,8)!=seq) return 1;
    return (int)get32(rx,16);
}
typedef int (*visit_fn)(const char *m,size_t len,void *ctx);
/* Every message of a dump to fn, until NLMSG_DONE. */
static int dump(struct nl *n,uint16_t type,uint8_t family,size_t body,visit_fn fn,void *ctx) {
    char m[64]={0};
    uint32_t seq=++n->seq;
    hdr(m,16+body,type,NLM_F_REQUEST|NLM_F_DUMP,seq);m[16]=(char)family;
    if(nl_send(n,m,16+body)!=(long)(16+body)) return 1;
    for(;;) {
        long r=nl_recv(n,0);
        if(r<=0) return 2;
        for(size_t at=0;at+16<=(size_t)r;) {
            uint32_t len=get32(rx,at);
            if(len<16 || at+len>(size_t)r || get32(rx,at+8)!=seq) return 3;
            uint16_t t=get16(rx,at+4);
            if(t==NLMSG_DONE) return 0;
            if(t==NLMSG_ERROR || !(get16(rx,at+6)&NLM_F_MULTI)) return 4;
            if(fn(rx+at,len,ctx)) return 5;
            at+=(len+3)&~3U;
        }
    }
}
/* The value of attribute type in a message whose fixed part is fixed bytes. */
static const char *find_attr(const char *m,size_t len,size_t fixed,uint16_t type,uint16_t *alen) {
    for(size_t at=16+fixed;at+4<=len;) {
        uint16_t l=get16(m,at);
        if(l<4) return 0;
        if(get16(m,at+2)==type) { *alen=(uint16_t)(l-4);return m+at+4; }
        at+=(l+3U)&~3U;
    }
    return 0;
}

struct links { int lo, eth0, n; };
static int on_link(const char *m,size_t len,void *ctx) {
    struct links *l=ctx;
    uint16_t alen;
    const char *name=find_attr(m,len,16,IFLA_IFNAME,&alen);
    if(get16(m,4)!=RTM_NEWLINK || !name) return 1;
    int index=(int)get32(m,20);
    if(alen==3 && same(name,"lo",3) && index==1) l->lo=1;
    if(alen==5 && same(name,"eth0",5) && index==2) l->eth0=1;
    l->n++;
    return 0;
}
struct addrs { int want4, want6, found, n; };
static int on_addr(const char *m,size_t len,void *ctx) {
    struct addrs *a=ctx;
    static const unsigned char lo4[4]={127,0,0,1}, eth4[4]={10,0,2,15};
    static const unsigned char lo6[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const unsigned char ll6[16]={0xfe,0x80,0,0,0,0,0,0,0x50,0x54,0,0xff,0xfe,0x12,0x34,0x56};
    uint16_t alen;
    const char *v=find_attr(m,len,8,IFA_ADDRESS,&alen);
    if(get16(m,4)!=RTM_NEWADDR || !v) return 1;
    unsigned family=(unsigned char)m[16], plen=(unsigned char)m[17];
    int index=(int)get32(m,20);
    if(family==AF_INET_ && alen==4 && same(v,lo4,4) && plen==8 && index==1) a->found|=1;
    if(family==AF_INET_ && alen==4 && same(v,eth4,4) && plen==8 && index==2) a->found|=2;
    if(family==AF_INET6_ && alen==16 && same(v,lo6,16) && plen==128 && index==1) a->found|=4;
    if(family==AF_INET6_ && alen==16 && same(v,ll6,16) && plen==64 && index==2) a->found|=8;
    a->n++;
    return 0;
}
struct route { uint8_t family, dst_len; const unsigned char *dst; int found; };
static int on_route(const char *m,size_t len,void *ctx) {
    struct route *w=ctx;
    uint16_t l1,l2,l3;
    const char *dst=find_attr(m,len,12,RTA_DST,&l1), *oif=find_attr(m,len,12,RTA_OIF,&l2),
               *table=find_attr(m,len,12,RTA_TABLE,&l3);
    if(get16(m,4)!=24 || (uint8_t)m[16]!=w->family) return 1;
    size_t alen=w->family==AF_INET_?4:16;
    if((uint8_t)m[17]==w->dst_len && dst && l1==alen && same(dst,w->dst,alen) &&
       oif && get32(oif,0)==2 && table && get32(table,0)==RTM_TABLE) w->found++;
    return 0;
}
static size_t route_msg(char *m,uint16_t type,uint16_t flags,uint32_t seq,uint8_t family,
                        const unsigned char *dst,uint8_t dst_len) {
    memset(m,0,128);
    m[16]=(char)family;m[17]=(char)dst_len;m[20]=(char)252 /* RT_TABLE_COMPAT: RTA_TABLE wins */;
    m[21]=4 /* RTPROT_STATIC */;m[22]=0 /* scope universe */;m[23]=1 /* RTN_UNICAST */;
    size_t at=attr(m,28,RTA_DST,dst,family==AF_INET_?4:16);
    uint32_t oif=2, table=RTM_TABLE;
    at=attr(m,at,RTA_OIF,&oif,4);
    at=attr(m,at,RTA_TABLE,&table,4);
    hdr(m,at,type,flags,seq);
    return at;
}
static int find_route(struct nl *n,uint8_t family,const unsigned char *dst,uint8_t dst_len) {
    struct route w={family,dst_len,dst,0};
    if(dump(n,RTM_GETROUTE,family,12,on_route,&w)) return -1;
    return w.found;
}
static long nl_open(struct nl *n,long proto,long flags) {
    n->seq=100;
    n->fd=gc(socket,AF_NETLINK_,SOCK_RAW_|SOCK_CLOEXEC_|flags,proto,0);
    return n->fd;
}

CASE(m3_02_rtnl) {
    int r=setup();if(r) return r;
    struct nl n;
    CHECK(1,nl_open(&n,NETLINK_ROUTE_,0)>=0);
    struct { uint16_t family, pad; uint32_t pid, groups; } me={AF_NETLINK_,0,0,0};
    CHECK(2,!gc(bind,n.fd,&me,12,0));
    /* Bound to port 0, the kernel gives the first socket its tgid. */
    uint32_t len=sizeof(me);
    CHECK(3,!gc(getsockname,n.fd,&me,&len,0) && len==12 && me.family==AF_NETLINK_ && me.pid==(uint32_t)gc(getpid,0,0,0,0));
    struct links l={0,0,0};
    CHECK(4,!dump(&n,RTM_GETLINK,0,16,on_link,&l) && l.lo && l.eth0 && l.n==2);
    struct addrs a={0,0,0,0};
    CHECK(5,!dump(&n,RTM_GETADDR,AF_INET_,8,on_addr,&a) && a.found==3 && a.n==2);
    a.found=0;a.n=0;
    CHECK(6,!dump(&n,RTM_GETADDR,0,8,on_addr,&a) && a.found==15 && a.n==4);
    /* A route goes into table 1000 and comes back out of a dump. */
    static const unsigned char net4[4]={192,0,2,0};
    static char m[256];
    uint32_t seq=++n.seq;
    size_t mlen=route_msg(m,RTM_NEWROUTE,NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,seq,AF_INET_,net4,24);
    CHECK(7,nl_send(&n,m,mlen)==(long)mlen);
    /* The answer is there when the send returns. */
    struct pollfd p={(int)n.fd,POLLIN,0};
    CHECK(8,gc(ppoll,&p,1,0,0)==1 && (p.revents&POLLIN));
    CHECK(9,ack(&n,seq)==0);
    CHECK(10,find_route(&n,AF_INET_,net4,24)==1);
    /* EXCL on a route that is there, sent with write(2). */
    seq=++n.seq;
    route_msg(m,RTM_NEWROUTE,NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,seq,AF_INET_,net4,24);
    CHECK(11,gc(write,n.fd,m,mlen,0)==(long)mlen && ack(&n,seq)==-EEXIST);
    /* An error's ack carries the request, past the nlmsgerr header. */
    CHECK(12,get32(rx,0)==(uint32_t)(16+4+mlen) && same(rx+20,m,mlen));
    /* IPv6, through sendmsg. */
    static const unsigned char net6[16]={0x20,0x01,0x0d,0xb8};
    seq=++n.seq;
    mlen=route_msg(m,RTM_NEWROUTE,NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE,seq,AF_INET6_,net6,32);
    struct { uint64_t base, len; } iov={(uint64_t)m,mlen};
    struct { uint64_t name; uint32_t namelen, pad; uint64_t iov, iovlen, control, controllen; uint32_t flags, pad1; }
        msg={(uint64_t)&kernel,12,0,(uint64_t)&iov,1,0,0,0,0};
    CHECK(13,gc(sendmsg,n.fd,&msg,0,0)==(long)mlen && ack(&n,seq)==0);
    CHECK(14,find_route(&n,AF_INET6_,net6,32)==1);
    /* Another process, another socket, the same namespace. */
    long pid=gfork();
    if(!pid) {
        struct nl c;
        int ok=nl_open(&c,NETLINK_ROUTE_,0)>=0 && find_route(&c,AF_INET_,net4,24)==1 &&
               find_route(&c,AF_INET6_,net6,32)==1;
        gc(exit,ok?0:1,0,0,0);
    }
    CHECK(15,child_code(pid)==0);
    /* A link that is not there; and no reply without NLM_F_REQUEST. */
    seq=++n.seq;
    memset(m,0,32);hdr(m,32,RTM_GETLINK,NLM_F_REQUEST,seq);put32(m,20,99);
    CHECK(16,nl_send(&n,m,32)==32 && ack(&n,seq)==-ENODEV);
    hdr(m,32,RTM_GETLINK,0,++n.seq);
    CHECK(17,nl_send(&n,m,32)==32 && nl_recv(&n,1)==-EAGAIN);
    /* NETLINK_CAP_ACK: the error's ack is the header alone. */
    int on=1;
    CHECK(18,!gc6(setsockopt,n.fd,SOL_NETLINK_,NETLINK_CAP_ACK_,&on,4,0));
    seq=++n.seq;
    hdr(m,32,RTM_GETLINK,NLM_F_REQUEST,seq);
    CHECK(19,nl_send(&n,m,32)==32 && ack(&n,seq)==-ENODEV && get32(rx,0)==36 && (get16(rx,6)&NLM_F_CAPPED));
    gclose(n.fd);
    return 0;
}

/* nfnetlink_log's config: NFULNL_MSG_CONFIG of NFNL_SUBSYS_ULOG, an nfgenmsg, one attribute. */
#define NFLOG_CONFIG ((4<<8)|1)
#define CMD_BIND 1
#define CMD_UNBIND 2
#define CMD_PF_UNBIND 4
static long nflog_cmd(struct nl *n,uint16_t flags,uint8_t family,uint16_t group,uint8_t cmd) {
    char m[32]={0};
    uint32_t seq=++n->seq;
    m[16]=(char)family;m[17]=0;m[18]=(char)(group>>8);m[19]=(char)group;   /* res_id, big-endian */
    size_t at=attr(m,20,1 /* NFULA_CFG_CMD */,&cmd,1);
    hdr(m,at,NFLOG_CONFIG,flags,seq);
    if(nl_send(n,m,at)!=(long)at) return 1;
    return flags&NLM_F_ACK?ack(n,seq):0;
}

CASE(m3_02_nflog) {
    int r=setup();if(r) return r;
    struct nl n;
    CHECK(1,nl_open(&n,NETLINK_NETFILTER_,SOCK_NONBLOCK_)>=0);
    struct { uint16_t family, pad; uint32_t pid, groups; } me={AF_NETLINK_,0,0,0};
    CHECK(2,!gc(bind,n.fd,&me,12,0));
    int on=1;
    CHECK(3,!gc6(setsockopt,n.fd,SOL_SOCKET_,SO_TIMESTAMP_,&on,4,0));
    /* As makeNFLogListener: PF_UNBIND with no ack wanted gets none. */
    CHECK(4,!nflog_cmd(&n,NLM_F_REQUEST,AF_INET_,0,CMD_PF_UNBIND) && nl_recv(&n,1)==-EAGAIN);
    CHECK(5,!nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,AF_INET_,0,CMD_PF_UNBIND));
    CHECK(6,!nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,0,3,CMD_BIND));
    CHECK(7,nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,0,3,CMD_BIND)==-EBUSY);
    /* Group 3 is this socket's: another process may not have it. */
    long pid=gfork();
    if(!pid) {
        struct nl c;
        int ok=nl_open(&c,NETLINK_NETFILTER_,0)>=0 && nflog_cmd(&c,NLM_F_REQUEST|NLM_F_ACK,0,3,CMD_BIND)==-EPERM &&
               nflog_cmd(&c,NLM_F_REQUEST|NLM_F_ACK,0,4,CMD_BIND)==0;
        gc(exit,ok?0:1,0,0,0);
    }
    CHECK(8,child_code(pid)==0);
    CHECK(9,!nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,0,3,CMD_UNBIND));
    CHECK(10,nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,0,3,CMD_UNBIND)==-ENODEV);
    /* The child's socket is gone, and its group with it. */
    CHECK(11,!nflog_cmd(&n,NLM_F_REQUEST|NLM_F_ACK,0,4,CMD_BIND));
    gclose(n.fd);
    return 0;
}

/* -- m3_02_boot: the real init, device only ------------------------------------------- */

#define BOOT_CAP (1U<<21)
#define BOOT_NS 25000000000ULL    /* the runner kills a case at 30 s */
#define SMALL_NS 3000000000ULL
#define GRACE_NS 3000000000ULL    /* netd keeps going after the pid file: its HAL threads */
#define PIDFILE "systems/aosp34-arm64-r04/rw/data/misc/net/netd_pid"

static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
static int pidfile_there(void) { return s3(faccessat,AT_FDCWD_,PIDFILE,0)==0; }
/* init's line for a service's own end: "Service 'netd' (pid N) exited with status S". A
 * SIGKILL from init itself (zygote's onrestart restarts netd) reads "received signal". */
#define NETD_END "init: Service 'netd' (pid "
static const char *netd_exit(size_t got) {
    size_t len=slen(NETD_END);
    for(size_t i=0;i+len<=got;i++) {
        if(!same(boot_out+i,NETD_END,len)) continue;
        size_t e=i;while(e<got && boot_out[e]!='\n') e++;
        if(has(boot_out+i,e-i,"exited with status")) return boot_out+i;
    }
    return 0;
}
struct run { size_t got; int status, killed, eof, pidfile; uint64_t took_ns; };
/* Until netd ends by itself, or its pid file has been there for GRACE_NS. */
static long run_boot(char *const *args,char *const *envp,uint64_t limit,struct run *out) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    unsigned n=0;argv[n++]="/init";argv[n++]="@boot";
    while(*args && n<15) argv[n++]=*args++;
    argv[n]=0;
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *e2[32];unsigned en=0;if(envp) while(envp[en] && en<30) { e2[en]=envp[en];en++; } e2[en++]="APPOS_GUEST_DIR=systems/aosp34-arm64-r04";e2[en]=0;die((int)-s3(execve,loader,argv,e2));
    }
    s1(close,p[1]);
    out->got=0;out->killed=0;out->eof=0;out->pidfile=0;
    uint64_t start=now(), deadline=start+limit, seen=0;
    for(;;) {
        if(now()>=deadline) break;
        if(!seen && pidfile_there()) { seen=now();out->pidfile=1; }
        if(!out->killed && ((seen && now()-seen>=GRACE_NS) || netd_exit(out->got))) {
            s2(kill,pid,SIGKILL);out->killed=1;
            deadline=now()+SMALL_NS;
        }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],boot_out+out->got,BOOT_CAP-1-out->got);
        if(k==-EINTR) continue;
        if(k<=0) { out->eof=1;break; }
        out->got+=(size_t)k;
        if(out->got==BOOT_CAP-1) break;
    }
    out->took_ns=now()-start;
    boot_out[out->got]=0;
    s1(close,p[0]);
    if(!out->eof) s2(kill,pid,SIGKILL);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    out->status=status;
    return w==pid?0:w;
}
static const char *find(const char *t) {
    size_t len=slen(t);const char *end=boot_out+slen(boot_out);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,(unsigned long)x->status);
    p=cat(p,",\"ms\":");p=num(p,(unsigned long)(x->took_ns/1000000));
    p=cat(p,",\"file\":\"");
    for(const unsigned char *s=(const unsigned char *)extra;*s && p<line+200;s++) *p++=*s>=32 && *s<127 && *s!='"' && *s!='\\'?(char)*s:'.';
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1840;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}
/* Show the console from a little before t, if it is there. */
static void note_at(const char *check,const struct run *x,const char *t) {
    const char *at=find(t);
    if(at) note(check,x,at>boot_out+200?at-200:boot_out,"");
}
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    return w==pid && status==0?0:-EIO;
}
/* netd's pid file: its pid in decimal, then a newline. */
static long pidfile_pid(char *text,size_t cap) {
    long f=s3(openat,AT_FDCWD_,PIDFILE,O_RDONLY|O_CLOEXEC);
    if(f<0) return f;
    long n=s3(read,f,text,cap-1);
    s1(close,f);
    if(n<=0) return -EIO;
    text[n]=0;
    long v=0;
    for(long i=0;i<n && text[i]!='\n';i++) {
        if(text[i]<'0' || text[i]>'9') return -EINVAL;
        v=v*10+(text[i]-'0');
    }
    return v;
}

#define NETD "init: starting service 'netd'"
#define BPFLOADER "init: Service 'bpfloader' (pid "
#define ZYGOTE_START "zygote-start) from ("
static int boot_checks(void) {
    CHECK(1,!fresh_data());struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    /* netd's own end, if it comes first, stops the run as the pid file would. */
    CHECK(2,!run_boot(args,envp,BOOT_NS,&x));
    const char *netd=find(NETD);
    static char pidtext[32];
    long npid=pidfile_pid(pidtext,sizeof(pidtext));
    note("m3_02_boot",&x,0,x.pidfile?"pidfile":"no pidfile");
    note_at("m3_02_boot_netd",&x,NETD);
    {   const char *end=netd_exit(x.got);
        if(end) note("m3_02_boot_netd_end",&x,end>boot_out+1200?end-1200:boot_out,""); }
    note_at("m3_02_boot_netd_killed",&x,NETD_END);
    note_at("m3_02_boot_kernel",&x,"appos-kernel: ");
    {   /* The end of the console, whatever it was doing when the run stopped. */
        const char *end=boot_out+x.got;
        note("m3_02_boot_tail",&x,end-boot_out>1600?end-1600:boot_out,pidtext);
    }
    CHECK(3,netd!=0);
    /* netd went past every exit(1) and registered: its pid file is written after
     * addService returned OK, and it never ended. */
    CHECK(4,x.pidfile && npid>1);
    CHECK(5,!netd_exit(x.got));
    /* What earlier cards' boot cases look for is still there, before netd. */
    const char *zyg=find(ZYGOTE_START), *done=find(BPFLOADER);
    CHECK(6,zyg!=0 && zyg<netd && done!=0 && done<netd);
    CHECK(7,before("init: processing action (load_bpf_programs)",netd));
    CHECK(8,before("servicemanager: Starting sm instance on /dev/binder",netd));
    CHECK(9,before("init: processing action (post-fs-data)",netd));
    CHECK(10,before("apexd: Activated 32 packages.",netd));
    CHECK(11,!find("bpfloader-failed"));
    CHECK(12,!find("InitFatalReboot") && !find("FATAL") && !find("reboot,"));
    CHECK(13,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
CASE(m3_02_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}

