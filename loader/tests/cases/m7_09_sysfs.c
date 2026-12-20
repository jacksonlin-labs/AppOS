/* M7-09 (docs/12 §11.2, §6.2): the guest's /sys/class/power_supply is the App's reading of the
 * host's battery. This case is the App (an abstract listener, shim_service_spawn("--ctl-host=NAME"))
 * and a guest process (guest calls under the production filter):
 *   m7_09_sysfs  before any message the tree is there with the service's boot default
 *                (battery present, level 50, status Unknown, ac online): exactly ac, battery, usb,
 *                wireless, each with its files, none of the host's; the supplies are devices of
 *                /devices/virtual/power_supply without a node. A `battery` message from the App
 *                (an event, id 0) changes the files and sends healthd's trigger, a `change` with
 *                SUBSYSTEM=power_supply and no MAJOR / DEVNAME, from the kernel, for each supply;
 *                temp in tenths of a degree as sent, voltage_now in µV. A message out of range,
 *                of another shape, an unknown event: no change, no uevent, and the connection
 *                stays (a good message after them still applies). The same reading again: no
 *                uevent. The files take no write.
 * The case starts a fresh service and creates no guest files. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define AF_UNIX_ 1
#define AF_NETLINK_ 16
#define NETLINK_KOBJECT_UEVENT_ 15
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PASSCRED_ 16
#define SO_PEERCRED_ 17
#define SCM_CREDENTIALS_ 2
#define MSG_DONTWAIT_ 0x40
#define EINTR_ 4
#define PS "/sys/class/power_supply"
/* How long a change's uevents may take to come, and how long "none" is watched for. */
#define EVENT_MS 3000
#define QUIET_MS 400

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static int starts(const char *s,const char *p) { size_t k=slen(p);return slen(s)>=k && same(s,p,k); }

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m709.");num(o,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long host_wait(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=s5(ppoll,&p,1,&t,0,0); while(r==-EINTR_);
    return r;
}
static long app_send(long fd,const char *json) {
    static char buf[1024];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    for(uint32_t at=0;at<n+4;) {
        long w=s3(write,fd,buf+at,n+4-at);
        if(w==-EINTR_) continue;
        if(w<=0) return -EIO;
        at+=(uint32_t)w;
    }
    return 0;
}
/* One frame within ms: its JSON (no LF) in out. */
static long app_recv(long fd,char *out,unsigned cap,long ms) {
    char len4[4];unsigned long have=0;
    while(have<4) {
        if(host_wait(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,len4+have,4-have);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    uint32_t n;memcpy(&n,len4,4);
    if(n<2 || n>=cap) return -EMSGSIZE;
    have=0;
    while(have<n) {
        if(host_wait(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,out+have,n-have);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static long app_attach(long listener) {
    if(host_wait(listener,10000)!=1) return -ETIMEDOUT;
    long c=s4(accept4,listener,0,0,SOCK_CLOEXEC_);
    if(c<0) return c;
    struct cred_ cr;uint32_t len=sizeof(cr);
    if(s5(getsockopt,c,SOL_SOCKET_,SO_PEERCRED_,&cr,&len) || cr.uid!=(uint32_t)s0(getuid)) { s1(close,c);return -EACCES; }
    char got[256];
    if(app_recv(c,got,sizeof(got),5000) || !starts(got,"{\"id\":0,\"event\":\"hello\",")) { s1(close,c);return -EPROTO; }
    return c;
}

static long setup(long *ctl) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    long l=app_listen();if(l<0) return 94;
    static char arg[96];
    cat(cat(arg,"--ctl-host="),app_name);
    if(shim_service_spawn(arg)) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    *ctl=app_attach(l);
    s1(close,l);
    return *ctl<0?95:0;
}

/* -- the guest's side ---------------------------------------------------------------------- */

static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY|O_CLOEXEC);if(f<0) return f;
    size_t done=0;
    while(done<size-1) {
        long n=gc(read,f,out+done,size-1-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    out[done]=0;
    gclose(f);return (long)done;
}
static int file_is(const char *p,const char *want) {
    char b[512];long n=text(p,b,sizeof(b));return n==(long)slen(want) && same(b,want,(size_t)n);
}
/* A directory's names (no . or ..), each followed by one space, in listing order. */
static long names(const char *dir,char *out,size_t cap) {
    static char d[8192];
    long f=gopen(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(f<0) return f;
    long n=gc(getdents64,f,d,sizeof(d),0);gclose(f);
    if(n<0) return n;
    char *o=out;*o=0;
    for(long at=0;at<n;) {
        unsigned short len=*(unsigned short *)(d+at+16);
        const char *name=d+at+19;
        if(!same(name,".",2) && !same(name,"..",3) && o+slen(name)+2<out+cap) { o=cat(o,name);o=cat(o," "); }
        at+=len;
    }
    return o-out;
}
static int names_are(const char *dir,const char *want) {
    char b[512];return names(dir,b,sizeof(b))>=0 && same(b,want,slen(want)+1);
}

/* libcutils' uevent_open_socket (m3_14_uevent.c). */
static long ue_open(void) {
    long s=gc(socket,AF_NETLINK_,2|O_CLOEXEC,NETLINK_KOBJECT_UEVENT_,0);
    if(s<0) return s;
    int on=1, buf=1024*1024;
    if(gc6(setsockopt,s,SOL_SOCKET_,8,&buf,sizeof(buf),0)) return -1000;
    if(gc6(setsockopt,s,SOL_SOCKET_,SO_PASSCRED_,&on,sizeof(on),0)) return -1001;
    struct { uint16_t family, pad; uint32_t pid, groups; } nl={AF_NETLINK_,0,0,0xffffffffU};
    if(gc(bind,s,&nl,sizeof(nl),0)) return -1002;
    return s;
}
static int readable(long s,long ms) {
    struct pollfd p={(int)s,POLLIN,0};struct timespec t={ms/1000,(ms%1000)*1000000};
    return gc(ppoll,&p,1,&t,0)==1;
}
struct event {
    long n;
    char buf[2048];
    struct { uint16_t family, pad; uint32_t pid, groups; } from;
    unsigned namelen;
    int cred;
    struct { int pid; uint32_t uid, gid; } who;
};
static long ue_recv(long s,struct event *e) {
    union { unsigned long align; char bytes[64]; } control;
    struct iov io={e->buf,sizeof(e->buf)-1};
    struct msg mh={0};
    mh.name=&e->from;mh.namelen=sizeof(e->from);
    mh.iov=&io;mh.iovlen=1;mh.control=control.bytes;mh.controllen=sizeof(control.bytes);
    e->n=gc(recvmsg,s,&mh,MSG_DONTWAIT_,0);
    e->namelen=mh.namelen;
    e->cred=0;
    if(e->n<0) return e->n;
    e->buf[e->n]=0;
    if(mh.controllen>=sizeof(struct cmsg)+12) {
        struct cmsg h;memcpy(&h,control.bytes,sizeof(h));
        if(h.level==SOL_SOCKET_ && h.type==SCM_CREDENTIALS_) { e->cred=1;memcpy(&e->who,control.bytes+sizeof(h),12); }
    }
    return e->n;
}
static int from_kernel(const struct event *e) {
    return e->n>0 && e->namelen==12 && e->from.family==AF_NETLINK_ && e->from.pid==0 &&
           e->from.groups==1 && e->cred && e->who.pid==0 && e->who.uid==0 && e->who.gid==0;
}
static const char *key(const struct event *e,const char *k) {
    size_t len=slen(k);
    for(long at=0;at<e->n;) {
        const char *s=e->buf+at;
        if(same(s,k,len) && s[len]=='=') return s+len+1;
        at+=(long)slen(s)+1;
    }
    return 0;
}
static int key_is(const struct event *e,const char *k,const char *v) {
    const char *got=key(e,k);return got && same(got,v,slen(v)+1);
}
/* The four supplies' `change`s, one each in any order, from the kernel, power_supply, no node. */
static int changes(long s) {
    static const char *const supply[4]={"ac","battery","usb","wireless"};
    int seen=0;
    for(int i=0;i<4;i++) {
        if(!readable(s,EVENT_MS)) return 0;
        static struct event e;
        if(ue_recv(s,&e)<=0 || !from_kernel(&e)) return 0;
        if(!key_is(&e,"ACTION","change") || !key_is(&e,"SUBSYSTEM","power_supply")) return 0;
        if(key(&e,"MAJOR") || key(&e,"MINOR") || key(&e,"DEVNAME")) return 0;
        int which=-1;
        for(int k=0;k<4;k++) {
            char path[64];cat(cat(path,"/devices/virtual/power_supply/"),supply[k]);
            if(key_is(&e,"DEVPATH",path)) which=k;
        }
        if(which<0 || (seen&(1<<which))) return 0;
        seen|=1<<which;
    }
    return seen==15;
}
static int quiet(long s) { return !readable(s,QUIET_MS); }

#define MSG(level,status,health,plugged,temp,volt,tech) \
    "{\"id\":0,\"event\":\"battery\",\"level\":" level ",\"status\":\"" status "\",\"health\":\"" health \
    "\",\"plugged\":\"" plugged "\",\"temp\":" temp ",\"voltage\":" volt ",\"technology\":\"" tech "\"}"

CASE_TIMEOUT(m7_09_sysfs,60) {
    long ctl;
    int r=(int)setup(&ctl);if(r) return r;
    /* The tree from the start: ours only, the boot default. */
    CHECK(1,names_are(PS,"ac battery usb wireless "));
    CHECK(2,names_are(PS "/battery","capacity health present status technology temp type voltage_now "));
    CHECK(3,names_are(PS "/ac","online type ") && names_are(PS "/usb","online type ") && names_are(PS "/wireless","online type "));
    CHECK(4,file_is(PS "/battery/type","Battery\n") && file_is(PS "/battery/present","1\n"));
    CHECK(5,file_is(PS "/battery/capacity","50\n") && file_is(PS "/battery/status","Unknown\n"));
    CHECK(6,file_is(PS "/battery/health","Unknown\n") && file_is(PS "/battery/technology","Li-ion\n"));
    CHECK(7,file_is(PS "/battery/temp","250\n") && file_is(PS "/battery/voltage_now","3800000\n"));
    CHECK(8,file_is(PS "/ac/type","Mains\n") && file_is(PS "/ac/online","1\n"));
    CHECK(9,file_is(PS "/usb/type","USB\n") && file_is(PS "/usb/online","0\n"));
    CHECK(10,file_is(PS "/wireless/type","Wireless\n") && file_is(PS "/wireless/online","0\n"));
    struct stat st;
    CHECK(11,!gc(newfstatat,AT_FDCWD_,PS "/battery/capacity",&st,0) && S_ISREG(st.st_mode) && (st.st_mode&0777)==0444);
    CHECK(12,gopen(PS "/battery/nothing",O_RDONLY|O_CLOEXEC)==-ENOENT);
    /* The devices healthd's trigger names, without a node. */
    CHECK(13,names_are("/sys/devices/virtual/power_supply","ac battery usb wireless "));
    CHECK(14,file_is("/sys/devices/virtual/power_supply/battery/uevent",""));
    /* A reading: healthd is told, the files follow. */
    long ue=ue_open();CHECK(20,ue>=0);
    CHECK(21,quiet(ue));
    CHECK(22,!app_send(ctl,MSG("77","charging","good","usb","312","4100","Li-poly")));
    CHECK(23,changes(ue));
    CHECK(24,quiet(ue));
    CHECK(25,file_is(PS "/battery/capacity","77\n") && file_is(PS "/battery/status","Charging\n"));
    CHECK(26,file_is(PS "/battery/temp","312\n") && file_is(PS "/battery/voltage_now","4100000\n"));
    CHECK(27,file_is(PS "/battery/health","Good\n") && file_is(PS "/battery/technology","Li-poly\n"));
    CHECK(28,file_is(PS "/usb/online","1\n") && file_is(PS "/ac/online","0\n") && file_is(PS "/wireless/online","0\n"));
    /* Not taken: out of range, a status of another spelling, a field more, a field less, a
     * request's shape, an event nobody serves. No uevent, nothing changes. */
    CHECK(30,!app_send(ctl,MSG("101","charging","good","usb","312","4100","Li-ion")));
    CHECK(31,!app_send(ctl,MSG("60","Charging","good","usb","312","4100","Li-ion")));
    CHECK(32,!app_send(ctl,"{\"id\":0,\"event\":\"battery\",\"level\":60,\"status\":\"charging\",\"health\":\"good\","
                         "\"plugged\":\"usb\",\"temp\":312,\"voltage\":4100,\"technology\":\"Li-ion\",\"x\":1}"));
    CHECK(33,!app_send(ctl,"{\"id\":0,\"event\":\"battery\",\"level\":60}"));
    CHECK(34,!app_send(ctl,MSG("60","charging","good","usb","-401","4100","Li-ion")));
    CHECK(35,!app_send(ctl,"{\"id\":0,\"event\":\"sensor\",\"x\":1}"));
    CHECK(36,quiet(ue));
    CHECK(37,file_is(PS "/battery/capacity","77\n") && file_is(PS "/usb/online","1\n"));
    /* The same reading again: nothing to tell. */
    CHECK(38,!app_send(ctl,MSG("77","charging","good","usb","312","4100","Li-poly")));
    CHECK(39,quiet(ue));
    /* Unplugged, cold: the connection is still there and the next one applies. */
    CHECK(40,!app_send(ctl,MSG("76","discharging","cold","none","-52","3700","Li-ion")));
    CHECK(41,changes(ue));
    CHECK(42,file_is(PS "/battery/capacity","76\n") && file_is(PS "/battery/status","Discharging\n"));
    CHECK(43,file_is(PS "/battery/health","Cold\n") && file_is(PS "/battery/temp","-52\n"));
    CHECK(44,file_is(PS "/ac/online","0\n") && file_is(PS "/usb/online","0\n") && file_is(PS "/wireless/online","0\n"));
    CHECK(45,!app_send(ctl,MSG("100","full","good","ac","290","4350","Li-ion")));
    CHECK(46,changes(ue));
    CHECK(47,file_is(PS "/battery/status","Full\n") && file_is(PS "/ac/online","1\n"));
    /* Read-only. */
    long w=gopen(PS "/battery/capacity",O_WRONLY|O_CLOEXEC);
    if(w>=0) { CHECK(51,gc(write,w,"5\n",2,0)<0);gclose(w); }
    CHECK(52,file_is(PS "/battery/capacity","100\n"));
    gclose(ue);
    s1(close,ctl);
    return 0;
}
