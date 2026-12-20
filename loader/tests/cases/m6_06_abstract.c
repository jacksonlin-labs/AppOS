/* M6-06: guest calls use foreign text under the production filter; sN calls
 * deliberately bypass it to model a host socket and inspect kernel names. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define NONBLOCK 04000
#define DONTWAIT 0x40
struct addr { uint16_t family; char path[108]; };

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
static int bytes_equal(const void *a,const void *b,size_t n) {
    const uint8_t *x=a,*y=b;
    while(n--) if(*x++!=*y++) return 0;
    return 1;
}
static uint32_t named(struct addr *a,const char *s,size_t n) {
    memset(a,0,sizeof(*a));a->family=1;memcpy(a->path+1,s,n);return 3+(uint32_t)n;
}
static int name_is(long fd,int peer,const struct addr *want,uint32_t len) {
    struct addr got={0};uint32_t n=sizeof(got);
    return guest_call(peer?__NR_getpeername:__NR_getsockname,fd,(long)&got,(long)&n,0,0,0)==0 &&
        n==len && bytes_equal(&got,want,len);
}
/* Derive the expected prefix independently of abstract_id's cache. */
static unsigned expected_prefix(char out[28]) {
    char path[108];long n=shim_net_dir(path,sizeof(path));
    if(n<5 || n>=108 || !bytes_equal(path+n-4,"/net",4)) return 0;
    long end=n-4,start=end;while(start>0 && path[start-1]!='/') start--;
    if(end-start<1 || end-start>20) return 0;
    memcpy(out,"appos.",6);memcpy(out+6,path+start,(size_t)(end-start));
    unsigned len=6+(unsigned)(end-start);out[len++]='.';out[len]=0;return len;
}
static int kernel_name(long fd,const struct addr *guest,uint32_t len) {
    char prefix[28];unsigned p=expected_prefix(prefix);if(!p) return 0;
    struct addr got={0};uint32_t n=sizeof(got);
    return !s3(getsockname,fd,&got,&n) && n==len+p && got.family==1 && !got.path[0] &&
        bytes_equal(got.path+1,prefix,p) && bytes_equal(got.path+1+p,guest->path+1,len-3);
}
/* 1 listed, 0 not listed, -1 the table may not be read, its errno in proc_errno (an App's /proc/net on a device:
 * SELinux keeps untrusted_app out of it, M6-14). The whole table is read: a device has
 * thousands of AF_UNIX sockets, far past the first 64 KB. */
static long proc_errno;
static char *utoa_dec(char *o,unsigned long v) {
    char tmp[24];int n=0;
    do tmp[n++]=(char)("0123456789"[v%10]); while((v/=10));
    while(n) *o++=tmp[--n];
    return o;
}
static int proc_has(long fd) {
    struct addr a={0};uint32_t n=sizeof(a);
    if(s3(getsockname,fd,&a,&n) || n<=3 || n>sizeof(a)) return 0;
    long f=s4(openat,AT_FDCWD,"/proc/net/unix",O_RDONLY|O_CLOEXEC,0);
    if(f<0) { proc_errno=-f;return -1; }
    static char buf[1<<21];long used=0,r;
    while(used<(long)sizeof(buf) && (r=s3(read,f,buf+used,sizeof(buf)-(size_t)used))>0) used+=r;
    s1(close,f);
    if(r<0 && used==0) { proc_errno=-r;return -1; }
    /* /proc represents the leading NUL as @. Match through the line ending. */
    for(long i=0;i+(long)n-2<used;i++)
        if(buf[i]=='@' && bytes_equal(buf+i+1,a.path+1,n-3) && buf[i+n-2]=='\n') return 1;
    return 0;
}

CASE(m6_06_stream) {
    struct addr server,client,got;
    uint32_t slen=named(&server,"jdwp-control",12);
    /* Occupy the host name before installing the guest filter. A real device's
     * adbd may already own it, which is the same collision being tested. */
    long host=s3(socket,1,1|NONBLOCK,0);CHECK(1,host>=0);
    long held=s3(bind,host,&server,slen);CHECK(2,held==0 || held==-EADDRINUSE);
    int r=setup();if(r) return r;
    long s=gc(socket,1,1|NONBLOCK,0,0);CHECK(3,s>=0);
    CHECK(4,gc(bind,s,&server,slen,0)==0);
    CHECK(5,name_is(s,0,&server,slen));
    CHECK(6,kernel_name(s,&server,slen));
    /* The kernel's own table names it too, where this uid may read the table: x86_64
     * always (the check's discriminating run); a device's App may not, and CHECK 6 has
     * the kernel's name through getsockname there. */
    int listed=proc_has(s);
    {
        static const char *say[]={"unreadable","absent","listed"};
        char line[200],*o=line;const char *p;
        for(p="{\"check\":\"m6_06_stream\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"proc_net_unix\":\"";*p;) *o++=*p++;
        for(p=say[listed+1];*p;) *o++=*p++;
        for(p="\",\"errno\":";*p;) *o++=*p++;
        o=utoa_dec(o,(unsigned long)proc_errno);
        for(p="}}\n";*p;) *o++=*p++;
        writeall(1,line,(size_t)(o-line));
    }
    /* Relaxed only for a refusal (EACCES / EPERM: SELinux) on a device, never on x86_64. */
    CHECK(7,listed==1 || (listed<0 && (proc_errno==EACCES || proc_errno==EPERM) &&
                          s3(faccessat,AT_FDCWD,"/bin/busybox",1)!=0));
    CHECK(8,gc(listen,s,4,0,0)==0);
    long raw=s3(socket,1,1|NONBLOCK,0);CHECK(9,raw>=0);
    long dial=s3(connect,raw,&server,slen);
    CHECK(10,dial==0 || dial==-ECONNREFUSED || dial==-EPROTOTYPE || dial==-EAGAIN);
    uint32_t n=sizeof(got);
    CHECK(11,gc(accept4,s,&got,&n,NONBLOCK)==-EAGAIN);
    s1(close,raw);
    uint32_t clen=named(&client,"m6-06-client",12);
    long c=gc(socket,1,1,0,0);CHECK(12,c>=0);
    CHECK(13,gc(bind,c,&client,clen,0)==0);
    CHECK(14,gc(connect,c,&server,slen,0)==0);
    n=sizeof(got);long a=gc(accept4,s,&got,&n,NONBLOCK);
    CHECK(15,a>=0 && n==clen && bytes_equal(&got,&client,clen));
    CHECK(16,name_is(c,1,&server,slen) && name_is(a,1,&client,clen));
    memset(&got,0xee,sizeof(got));n=4;
    CHECK(17,gc(getpeername,a,&got,&n,0)==0 && n==clen && bytes_equal(&got,&client,4) && (uint8_t)got.path[2]==0xee);
    n=0;CHECK(18,gc(getsockname,s,&got,&n,0)==0 && n==slen);
    n=sizeof(got);CHECK(19,gc(getsockname,s,1,&n,0)==-EFAULT);
    CHECK(20,gc(getsockname,s,&got,1,0)==-EFAULT);
    gc(close,a,0,0,0);gc(close,c,0,0,0);
    /* accept as well as accept4; exercise a truncated peer address. */
    c=gc(socket,1,1,0,0);CHECK(21,c>=0);
    CHECK(22,gc(bind,c,&client,clen,0)==0 && gc(connect,c,&server,slen,0)==0);
    memset(&got,0xee,sizeof(got));n=4;
    a=gc(accept,s,&got,&n,0);
    CHECK(23,a>=0 && n==clen && bytes_equal(&got,&client,4) && (uint8_t)got.path[2]==0xee);
    gc(close,a,0,0,0);gc(close,c,0,0,0);gc(close,s,0,0,0);s1(close,host);
    return 0;
}

CASE(m6_06_datagram) {
    int r=setup();if(r) return r;
    /* No inet socket yet: the base filter must trap these low-fd datagrams. */
    struct addr dst,src,got;
    const char binary[]={'m','6','-','0','6',0,'s','r','c'};
    uint32_t dn=named(&dst,"m6-06-dgram",11),sn=named(&src,binary,sizeof(binary));
    long d=gc(socket,1,2,0,0),s=gc(socket,1,2,0,0);CHECK(1,d>=0 && s>=0);
    CHECK(2,gc(bind,d,&dst,dn,0)==0 && gc(bind,s,&src,sn,0)==0);
    CHECK(3,name_is(s,0,&src,sn) && kernel_name(s,&src,sn));
    CHECK(4,gc6(sendto,s,"a",1,0,&dst,dn)==1);
    uint32_t n=sizeof(got);char byte=0;
    CHECK(5,gc6(recvfrom,d,&byte,1,DONTWAIT,&got,&n)==1 && byte=='a' && n==sn && bytes_equal(&got,&src,sn));
    CHECK(6,gc6(sendto,s,"b",1,0,&dst,dn)==1);
    memset(&got,0xee,sizeof(got));n=4;
    CHECK(7,gc6(recvfrom,d,&byte,1,DONTWAIT,&got,&n)==1 && byte=='b' && n==sn && bytes_equal(&got,&src,4) && (uint8_t)got.path[2]==0xee);
    CHECK(8,gc6(sendto,s,"c",1,0,&dst,dn)==1);
    n=0;CHECK(9,gc6(recvfrom,d,&byte,1,DONTWAIT,&got,&n)==1 && n==sn);
    CHECK(10,gc6(sendto,s,"d",1,0,1,dn)==-EFAULT);
    /* A UDP stand-in arms the existing sendmsg/recvmsg filter. */
    long udp=gc(socket,2,2,0,0);CHECK(11,udp>=0);
    struct iov io={&byte,1};struct msg m={0};
    m.name=&dst;m.namelen=dn;m.iov=&io;m.iovlen=1;byte='m';
    CHECK(12,gc(sendmsg,s,&m,0,0)==1 && m.name==&dst && m.namelen==dn);
    m.name=&got;m.namelen=sizeof(got);byte=0;
    CHECK(13,gc(recvmsg,d,&m,DONTWAIT,0)==1 && byte=='m' && m.name==&got && m.namelen==sn && bytes_equal(&got,&src,sn));
    m.name=&dst;m.namelen=dn;CHECK(14,gc(sendmsg,s,&m,0,0)==1);
    memset(&got,0xee,sizeof(got));m.name=&got;m.namelen=4;
    CHECK(15,gc(recvmsg,d,&m,DONTWAIT,0)==1 && m.namelen==sn && bytes_equal(&got,&src,4) && (uint8_t)got.path[2]==0xee);
    gc(close,udp,0,0,0);gc(close,d,0,0,0);gc(close,s,0,0,0);return 0;
}

CASE(m6_06_boundaries) {
    int r=setup();if(r) return r;
    char prefix[28];unsigned p=expected_prefix(prefix);CHECK(1,p>=8 && p<=27);
    struct addr a={.family=1},got;
    for(unsigned k=1;k<108;k++) a.path[k]='x';
    long s=gc(socket,1,2,0,0);CHECK(2,s>=0);
    CHECK(3,gc(bind,s,&a,sizeof(a),0)==-EINVAL);
    CHECK(4,gc(connect,s,&a,sizeof(a),0)==-EINVAL);
    CHECK(5,gc6(sendto,s,"x",1,0,&a,sizeof(a))==-EINVAL);
    CHECK(6,gc(bind,s,&a,sizeof(a)-p,0)==0 && name_is(s,0,&a,sizeof(a)-p));
    CHECK(7,kernel_name(s,&a,sizeof(a)-p));gc(close,s,0,0,0);
    s=gc(socket,1,2,0,0);CHECK(8,s>=0);a.family=1;
    CHECK(9,gc(bind,s,&a,2,0)==0);
    uint32_t n=sizeof(got);CHECK(10,gc(getsockname,s,&got,&n,0)==0 && n==8 && got.family==1 && !got.path[0]);
    gc(close,s,0,0,0);
    /* Raw service-style names must survive output conversion byte for byte. */
    uint32_t len=named(&a,"appos-net.m6-06.t4301",21);
    s=s3(socket,1,2,0);CHECK(11,s>=0 && s3(bind,s,&a,len)==0);
    CHECK(12,name_is(s,0,&a,len));
    s1(close,s);
    /* Guest names beginning with appos-net. still gain and lose only our prefix. */
    s=gc(socket,1,2,0,0);CHECK(13,s>=0 && gc(bind,s,&a,len,0)==0);
    CHECK(14,name_is(s,0,&a,len) && kernel_name(s,&a,len));gc(close,s,0,0,0);
    return 0;
}

CASE(m6_06_passcred) {
    int r=setup();if(r) return r;
    struct addr dst,src,got;
    uint32_t dn=named(&dst,"m6-06-cred-dst",14),sn=named(&src,"m6-06-cred-src",14);
    long d=gc(socket,1,2,0,0),s=gc(socket,1,2,0,0);CHECK(1,d>=0 && s>=0);
    CHECK(2,gc(bind,d,&dst,dn,0)==0 && gc(bind,s,&src,sn,0)==0);
    int on=1;CHECK(3,gc6(setsockopt,d,1,16,&on,4,0)==0); /* SO_PASSCRED arms only recvmsg. */
    CHECK(4,gc6(sendto,s,"p",1,0,&dst,dn)==1);
    char byte=0,control[64];struct iov io={&byte,1};struct msg m={0};
    m.name=&got;m.namelen=sizeof(got);m.iov=&io;m.iovlen=1;m.control=control;m.controllen=sizeof(control);
    CHECK(5,gc(recvmsg,d,&m,DONTWAIT,0)==1 && byte=='p' && m.namelen==sn && bytes_equal(&got,&src,sn));
    CHECK(6,m.controllen>=28);
    gc(close,d,0,0,0);gc(close,s,0,0,0);return 0;
}

CASE(m6_06_passthrough) {
    /* With no service/view the newly trapped sendto/recvfrom still use raw names. */
    char *p=anon(PAGE);CHECK(1,!bad((long)p));
    size_t size=(size_t)(stub_end-stub_start);memcpy(p,stub_start,size);arch_icache_sync(p,size);
    CHECK(2,s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)==0);
    guest_call=(void *)(p+(stub_call6-stub_start));CHECK(3,shim_install(&shim_default_config)==0);
    struct addr a,got;uint32_t n=named(&a,"m6-06-no-view",13);
    long d=gc(socket,1,2,0,0),s=gc(socket,1,2,0,0);CHECK(4,d>=0 && s>=0);
    CHECK(5,gc(bind,d,&a,n,0)==0 && name_is(d,0,&a,n));
    struct addr host={0};uint32_t hn=sizeof(host);
    CHECK(6,s3(getsockname,d,&host,&hn)==0 && hn==n && bytes_equal(&host,&a,n));
    CHECK(7,gc6(sendto,s,"n",1,0,&a,n)==1);
    char byte=0;hn=sizeof(got);
    CHECK(8,gc6(recvfrom,d,&byte,1,DONTWAIT,&got,&hn)==1 && byte=='n');
    gc(close,d,0,0,0);gc(close,s,0,0,0);return 0;
}

CASE(m6_06_band) {
    int r=setup();if(r) return r;
    struct addr dst,src,got;
    uint32_t dn=named(&dst,"m6-06-band-dst",14),sn=named(&src,"m6-06-band-src",14);
    long d=gc(socket,1,2,0,0),s=gc(socket,1,2,0,0);CHECK(1,d>=0 && s>=0);
    CHECK(2,gc(bind,d,&dst,dn,0)==0 && gc(bind,s,&src,sn,0)==0);
    long hd=s3(fcntl,d,F_DUPFD_CLOEXEC,SHIM_VFD_BAND),hs=s3(fcntl,s,F_DUPFD_CLOEXEC,SHIM_VFD_BAND);
    CHECK(3,hd>=SHIM_VFD_BAND && hd<SHIM_FD_BASE && hs>=SHIM_VFD_BAND && hs<SHIM_FD_BASE);
    /* Only fd-band entries trap these message calls; no inet/UDP filter yet. */
    char byte='h';struct iov io={&byte,1};struct msg m={0};
    m.name=&dst;m.namelen=dn;m.iov=&io;m.iovlen=1;
    CHECK(4,gc(sendmsg,hs,&m,0,0)==1);
    m.name=&got;m.namelen=sizeof(got);
    CHECK(5,gc(recvmsg,hd,&m,DONTWAIT,0)==1 && m.namelen==sn && bytes_equal(&got,&src,sn));
    CHECK(6,gc(connect,hs,&dst,dn,0)==0);
    /* ARG entry is false: BAND must still trap a connected sendto/recvfrom. */
    unsigned long before=shim_stats.ours;
    CHECK(7,gc6(sendto,hs,"z",1,0,0,0)==1 && shim_stats.ours>before);
    before=shim_stats.ours;
    CHECK(8,gc6(recvfrom,hd,&byte,1,DONTWAIT,0,0)==1 && byte=='z' && shim_stats.ours>before);
    gc(close,hs,0,0,0);gc(close,hd,0,0,0);gc(close,s,0,0,0);gc(close,d,0,0,0);return 0;
}

CASE(m6_06_cache) {
    int r=setup();if(r) return r;
    unsigned long before=shim_stats.service_calls;
    const char *prefix=abstract_id();CHECK(1,prefix && shim_stats.service_calls==before+1);
    CHECK(2,abstract_id()==prefix && shim_stats.service_calls==before+1);
    char expected[28];unsigned n=expected_prefix(expected);CHECK(3,n && bytes_equal(prefix,expected,n+1));
    long pid=guest_call(__NR_clone,SIGCHLD,0,0,0,0,0);CHECK(4,pid>=0);
    if(!pid) {
        unsigned long child_before=shim_stats.service_calls;
        const char *inherited=abstract_id();
        die(inherited && bytes_equal(inherited,expected,n+1) && shim_stats.service_calls==child_before?0:5);
    }
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0);while(w==-EINTR);
    CHECK(6,w==pid && status==0);return 0;
}
