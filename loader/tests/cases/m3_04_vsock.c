/* M3-04: socket(AF_VSOCK, SOCK_STREAM) as the emulator's guest library uses it. libqemupipe
 * opens every pipe that is not graphics by connecting to port 5000 of the host (CID 2) and
 * then naming it as on /dev/goldfish_pipe_dprctd ("pipe:<name>[:<args>]" and a NUL); the
 * ranchu sensors HAL aborts at start without it, and system_server waits for its
 * sensorservice forever. Here, on an @boot instance with the production filter, through
 * guest stubs: the socket is a socket to fstat, the host's other ports refuse, another cid
 * is unreachable, a connected socket is a pipe connection (the stub `opengles` loops back,
 * `qemud:sensors` answers list-sensors), and two sockets are two streams. Each CASE gets a
 * fresh instance and makes no guest file, so all are repeatable. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,c) do { if(!(c)) return (n); } while(0)
#define AF_VSOCK_ 40
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOCK_NONBLOCK_ 04000
#define ECONNREFUSED_ 111
#define ENETUNREACH_ 101
#define EISCONN_ 106

struct sockaddr_vm_ { uint16_t family, reserved; uint32_t port, cid; uint8_t flags, zero[3]; };
struct pollfd_ { int fd; short events, revents; };
struct ts_ { long sec, nsec; };

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config config;
static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    unsigned count=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,count*sizeof(test_nrs[0]));
    test_nrs[count++]=(unsigned)APPOS_NR_TEST;
    config.trap_nrs=test_nrs;config.trap_count=count;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gwrite(long fd,const void *b,long n) { return gc(write,fd,b,n,0); }
static long gread(long fd,void *b,long n) { return gc(read,fd,b,n,0); }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static long readable(long fd,long ms) {
    struct pollfd_ p={(int)fd,POLLIN,0};struct ts_ t={ms/1000,(ms%1000)*1000000};
    long r=gc6(ppoll,&p,1,&t,0,8,0);
    if(r<0) return r;
    return r==1 && (p.revents&POLLIN)?1:0;
}
static long read_all(long fd,char *out,long n) {
    long got=0;
    while(got<n) {
        if(readable(fd,5000)!=1) return -ETIMEDOUT;
        long r=gread(fd,out+got,n-got);
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}
static long vconnect(long fd,uint32_t cid,uint32_t port) {
    struct sockaddr_vm_ a={AF_VSOCK_,0,port,cid,0,{0,0,0}};
    return gc(connect,fd,&a,sizeof(a),0);
}
/* open_verbose_vsock(VsockPort::Data) then qemu_pipe_open_ns's name and NUL. */
static long vsock_pipe(const char *ns,const char *name) {
    long fd=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);
    if(fd<0) return fd;
    long r=vconnect(fd,2,5000);
    if(r) { gclose(fd);return r; }
    char buf[128]="pipe:";size_t n=5;
    if(ns) { memcpy(buf+n,ns,slen(ns));n+=slen(ns);buf[n++]=':'; }
    memcpy(buf+n,name,slen(name)+1);n+=slen(name);
    long w=gwrite(fd,buf,(long)n+1);
    if(w!=(long)n+1) { gclose(fd);return w<0?w:-EIO; }
    return fd;
}

CASE(m3_04_vsock) {
    int r=setup();if(r) return r;
    long fd=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);CHECK(1,fd>=0);
    struct stat st;
    CHECK(2,!gc(fstat,fd,&st,0,0) && S_ISSOCK(st.st_mode));
    CHECK(3,(gc(fcntl,fd,F_GETFD,0,0)&FD_CLOEXEC)!=0);
    /* The ping port refuses (libqemupipe's vsock_ping expects it to), as does any port
     * but 5000; another cid has nobody. */
    CHECK(4,vconnect(fd,2,5001)==-ECONNREFUSED_);
    CHECK(5,vconnect(fd,3,5000)==-ENETUNREACH_);
    CHECK(6,vconnect(fd,2,5000)==0);
    CHECK(7,vconnect(fd,2,5000)==-EISCONN_);
    char b[64];
    CHECK(8,gwrite(fd,"pipe:opengles\0hello",19)==19);
    CHECK(9,read_all(fd,b,5)==5 && same(b,"hello",5));
    /* qemu_pipe_open's O_NONBLOCK, set with F_SETFL as open_verbose_vsock does. */
    long fl=gc(fcntl,fd,F_GETFL,0,0);CHECK(10,fl>=0);
    CHECK(11,!gc(fcntl,fd,F_SETFL,fl|O_NONBLOCK,0));
    CHECK(12,gread(fd,b,sizeof(b))==-EAGAIN);
    /* Two sockets are two streams. */
    long two=vsock_pipe(0,"opengles");CHECK(13,two>=0);
    CHECK(14,gwrite(fd,"A",1)==1 && gwrite(two,"B",1)==1);
    CHECK(15,read_all(two,b,1)==1 && b[0]=='B' && read_all(fd,b,1)==1 && b[0]=='A');
    CHECK(16,!gclose(two));
    CHECK(17,!gclose(fd));
    return 0;
}

/* The ranchu sensors HAL's start: time, then list-sensors and one framed answer, a
 * decimal mask the HAL sscanf's (0: this instance has no host sensors). */
CASE(m3_04_vsock_sensors) {
    int r=setup();if(r) return r;
    long fd=vsock_pipe("qemud","sensors");CHECK(1,fd>=0);
    CHECK(2,gwrite(fd,"0008time:123",12)==12);
    CHECK(3,gwrite(fd,"000clist-sensors",16)==16);
    char b[16];
    CHECK(4,read_all(fd,b,4)==4 && same(b,"0001",4));
    CHECK(5,read_all(fd,b,1)==1 && b[0]=='0');
    CHECK(6,gwrite(fd,"0012set:acceleration:1",22)==22);
    CHECK(7,readable(fd,200)==0);                           /* set: has no answer */
    CHECK(8,!gclose(fd));
    /* The host's clipboard takes the guest's and has nothing to say. */
    long clip=vsock_pipe(0,"clipboard");CHECK(12,clip>=0);
    static const char msg[9]={5,0,0,0,'h','e','l','l','o'};
    CHECK(13,gwrite(clip,msg,9)==9 && readable(clip,300)==0);
    CHECK(14,!gclose(clip));
    /* A valid qemud channel nobody serves stays connected and silent. */
    long other=vsock_pipe("qemud","nosuchchannel");CHECK(9,other>=0);
    CHECK(10,gwrite(other,"0004list",8)==8 && readable(other,300)==0);
    CHECK(11,!gclose(other));
    /* A malformed name is still refused with EOF. */
    long invalid=gc(socket,AF_VSOCK_,SOCK_STREAM_|SOCK_CLOEXEC_,0,0);
    CHECK(15,invalid>=0 && !vconnect(invalid,2,5000));
    CHECK(16,gwrite(invalid,"nopipeprefix\0",13)==13 && readable(invalid,3000)==1
             && gread(invalid,b,sizeof(b))==0);
    CHECK(17,!gclose(invalid));
    return 0;
}
