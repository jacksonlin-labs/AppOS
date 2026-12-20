/* M8-01 (docs/12 §11.3, §6.2): /dev/snd/controlC0 and pcmC0D0p as libtinyalsav2 drives them,
 * and the guest's PCM on the App's `open-pipe appos.pcm` stream. This case is the App (an
 * abstract listener, shim_service_spawn("--ctl-host=NAME")) and a guest process (guest calls
 * under the production filter); the nodes are made as ueventd makes them (116:4, 116:2).
 *   m8_01_alsa  mixer_open's CARD_INFO and ELEM_LIST (no controls); pcm_open's INFO, HW_PARAMS
 *               (refined to tinyalsa's request, period_size read back), SW_PARAMS (boundary),
 *               the refused status mmap, TTSTAMP; PREPARE and SYNC_PTR; one substream (EBUSY).
 *               The App's stream: the 20-byte header of the configuration, then exactly the
 *               frames written. An App that stops reading does not stop the writer: after a
 *               period the ring drains by the wall clock (2 s of frames take about 2 s, not
 *               forever); with no App stream the same. HW_PARAMS again ends the stream (EOF) and
 *               the next stream carries the new header. Bad arguments: EFAULT, EINVAL, EBADFD.
 * The case starts a fresh service and leaves /dev/snd behind in its instance only. */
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
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000
#define SOL_SOCKET_ 1
#define SO_PEERCRED_ 17
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
#define EINTR_ 4
#define F_GETFL_ 3
#define F_SETFL_ 4
#define O_NONBLOCK_ 04000
#define EBADFD_ 77

/* The ALSA UAPI (sound/asound.h, LP64; appos_proto::alsa has the same numbers). */
#define PCM_INFO 0x81204101UL
#define PCM_TTSTAMP 0x40044103UL
#define PCM_HW_PARAMS 0xC2604111UL
#define PCM_SW_PARAMS 0xC0884113UL
#define PCM_SYNC_PTR 0xC0884123UL
#define PCM_PREPARE 0x00004140UL
#define PCM_DROP 0x00004143UL
#define PCM_WRITEI 0x40184150UL
#define PCM_PVERSION 0x80044100UL
#define CTL_PVERSION 0x80045500UL
#define CTL_CARD_INFO 0x81785501UL
#define CTL_ELEM_LIST 0xC0505510UL
#define CTL_ELEM_INFO 0xC1105511UL
#define SND_RDEV(minor) ((116UL<<8)|(minor))
#define HW_SIZE 608
#define SW_SIZE 136
#define SYNC_SIZE 136
#define IV(p) (260+12*((p)-8))   /* interval p's offset */
#define P_CHANNELS 10
#define P_RATE 11
#define P_PERIOD_SIZE 13
#define P_PERIODS 15
#define HEADER 20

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
static void put32(unsigned char *b,unsigned at,uint32_t v) { memcpy(b+at,&v,4); }
static void put64(unsigned char *b,unsigned at,uint64_t v) { memcpy(b+at,&v,8); }
static uint32_t get32(const unsigned char *b,unsigned at) { uint32_t v;memcpy(&v,b+at,4);return v; }
static uint64_t get64(const unsigned char *b,unsigned at) { uint64_t v;memcpy(&v,b+at,8);return v; }

/* -- the App's side: host calls ---------------------------------------------------------- */

struct sun_ { uint16_t family; char path[108]; };
struct cred_ { int32_t pid; uint32_t uid, gid; };
struct iov_ { void *base; unsigned long len; };
struct mh_ { void *name; uint32_t namelen; struct iov_ *iov; unsigned long iovlen; void *control; unsigned long controllen; int flags; };

static char app_name[48];
static long app_listen(void) {
    char *o=cat(app_name,"appos.m801.");num(o,s0(getpid));
    long s=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);
    if(s<0) return s;
    struct sun_ a;memset(&a,0,sizeof(a));a.family=AF_UNIX_;
    size_t k=slen(app_name);memcpy(a.path+1,app_name,k);
    long r=s3(bind,s,&a,(long)(2+1+k));
    if(!r) r=s2(listen,s,4);
    if(r) { s1(close,s);return r; }
    return s;
}
static long wait_in(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};
    struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;
    do r=s5(ppoll,&p,1,&t,0,0); while(r==-EINTR_);
    return r;
}
static long app_send(long fd,const char *json) {
    char buf[512];uint32_t n=(uint32_t)slen(json)+1;
    if(n+4>sizeof(buf)) return -E2BIG;
    memcpy(buf,&n,4);memcpy(buf+4,json,n-1);buf[3+n]='\n';
    return s3(write,fd,buf,n+4)==(long)(n+4)?0:-EIO;
}
static long recv_fds(long fd,char *buf,unsigned long n,long *got) {
    uint64_t control[8];
    struct iov_ io={buf,n};
    struct mh_ m={0,0,&io,1,control,sizeof(control),0};
    long r;
    do r=s3(recvmsg,fd,&m,MSG_CMSG_CLOEXEC_); while(r==-EINTR_);
    if(r<0) return r;
    unsigned char *c=(unsigned char *)control,*end=c+m.controllen;
    while(c+16<=end) {
        unsigned long len;int level,type;
        memcpy(&len,c,8);memcpy(&level,c+8,4);memcpy(&type,c+12,4);
        if(len<16 || c+len>end) break;
        if(level==SOL_SOCKET_ && type==SCM_RIGHTS_) {
            for(unsigned long i=16;i+4<=len;i+=4) {
                int v;memcpy(&v,c+i,4);
                if(*got>=0) s1(close,*got);
                *got=v;
            }
        }
        c+=(len+7)&~7UL;
    }
    return r;
}
static long app_recv(long fd,char *out,unsigned cap,long *rfd,long ms) {
    *rfd=-1;
    char len4[4];unsigned long have=0;
    while(have<4) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,len4+have,4-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    uint32_t n;memcpy(&n,len4,4);
    if(n<2 || n>=cap) return -EMSGSIZE;
    have=0;
    while(have<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=recv_fds(fd,out+have,n-have,rfd);
        if(r<=0) return r?r:-EPIPE;
        have+=(unsigned long)r;
    }
    if(out[n-1]!='\n') return -EPROTO;
    out[n-1]=0;
    return 0;
}
static int is(const char *got,const char *want) { return slen(got)==slen(want) && same(got,want,slen(want)); }
static long app_attach(long listener) {
    if(wait_in(listener,10000)!=1) return -ETIMEDOUT;
    long c=s4(accept4,listener,0,0,SOCK_CLOEXEC_);
    if(c<0) return c;
    struct cred_ cr;uint32_t len=sizeof(cr);
    if(s5(getsockopt,c,SOL_SOCKET_,SO_PEERCRED_,&cr,&len) || cr.uid!=(uint32_t)s0(getuid)) { s1(close,c);return -EACCES; }
    char got[256];long fd=-1;
    if(app_recv(c,got,sizeof(got),&fd,5000) || fd>=0) { s1(close,c);return -EPROTO; }
    return c;
}
static long ctl_id=1;
/* open-pipe appos.pcm: the App's stream, answered at once. */
static long open_pcm(long ctl) {
    char req[96],want[64],got[256];long fd=-1;
    char *o=cat(req,"{\"id\":");o=num(o,ctl_id);cat(o,",\"op\":\"open-pipe\",\"name\":\"appos.pcm\"}");
    o=cat(want,"{\"id\":");o=num(o,ctl_id);cat(o,",\"ok\":true,\"fd\":true}");
    ctl_id++;
    if(app_send(ctl,req)) return -EIO;
    long r=app_recv(ctl,got,sizeof(got),&fd,5000);
    if(r) return r;
    if(!is(got,want) || fd<0) { if(fd>=0) s1(close,fd);return -EPROTO; }
    return fd;
}
/* Exactly n bytes within ms (0), or -errno; -EPIPE at EOF. */
static long xread(long fd,void *buf,long n,long ms) {
    long got=0;
    while(got<n) {
        if(wait_in(fd,ms)!=1) return -ETIMEDOUT;
        long r=s3(read,fd,(char *)buf+got,n-got);
        if(r==-EINTR_) continue;
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return 0;
}
/* Read and drop until EOF within ms: 0 at EOF. */
static long until_eof(long fd,long ms) {
    static char sink[65536];
    uint64_t end=now()+(uint64_t)ms*1000000ULL;
    while(now()<end) {
        if(wait_in(fd,100)!=1) continue;
        long r=s3(read,fd,sink,sizeof(sink));
        if(r==0) return 0;
        if(r<0 && r!=-EINTR_) return r;
    }
    return -ETIMEDOUT;
}

/* -- the guest's side ---------------------------------------------------------------------- */

static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags|O_CLOEXEC,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long ctl(long fd,unsigned long cmd,void *arg) { return gc(ioctl,fd,cmd,arg,0); }

static long setup(long *app) {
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
    *app=app_attach(l);
    s1(close,l);
    if(*app<0) return 95;
    if(gc(setresuid,0,0,0,0) || gc(getuid,0,0,0,0)!=0) return 96;
    long r=gc(mkdirat,AT_FDCWD_,"/dev/snd",0755,0);
    if(r && r!=-EEXIST) return 97;
    r=gc(mknodat,AT_FDCWD_,"/dev/snd/controlC0",S_IFCHR|0660,SND_RDEV(4));
    if(r && r!=-EEXIST) return 98;
    r=gc(mknodat,AT_FDCWD_,"/dev/snd/pcmC0D0p",S_IFCHR|0660,SND_RDEV(2));
    if(r && r!=-EEXIST) return 99;
    return 0;
}

/* tinyalsa's param_init + pcm_set_config for RW_INTERLEAVED S16_LE. */
static void tiny_hw(unsigned char *b,uint32_t channels,uint32_t rate,uint32_t period,uint32_t periods,uint32_t format) {
    memset(b,0,HW_SIZE);
    for(unsigned m=0;m<3;m++) { put32(b,4+32*m,~0U);put32(b,4+32*m+4,~0U); }
    for(unsigned i=8;i<=19;i++) { put32(b,IV(i),0);put32(b,IV(i)+4,~0U); }
    put32(b,512,~0U);put32(b,520,~0U);
    memset(b+4,0,32);put32(b,4,1U<<3);                         /* ACCESS: RW_INTERLEAVED */
    memset(b+36,0,32);put32(b,36+4*(format/32),1U<<(format%32)); /* FORMAT */
    put32(b,IV(P_PERIOD_SIZE),period);
    put32(b,IV(P_CHANNELS),channels);put32(b,IV(P_CHANNELS)+4,channels);put32(b,IV(P_CHANNELS)+8,4);
    put32(b,IV(P_PERIODS),periods);put32(b,IV(P_PERIODS)+4,periods);put32(b,IV(P_PERIODS)+8,4);
    put32(b,IV(P_RATE),rate);put32(b,IV(P_RATE)+4,rate);put32(b,IV(P_RATE)+8,4);
}
static void tiny_sw(unsigned char *b,uint64_t period,uint64_t buffer) {
    memset(b,0,SW_SIZE);
    put32(b,0,1);put32(b,4,1);
    put64(b,16,period);put64(b,24,period/2);put64(b,32,buffer/2);put64(b,40,buffer);
}
/* SYNC_PTR with flags: state, hw_ptr, appl_ptr back. */
static long sync_ptr(long fd,uint32_t flags,uint32_t *state,uint64_t *hw,uint64_t *appl) {
    unsigned char b[SYNC_SIZE];memset(b,0,sizeof(b));
    put32(b,0,flags);
    long r=ctl(fd,PCM_SYNC_PTR,b);
    if(r) return r;
    *state=get32(b,8);*hw=get64(b,16);*appl=get64(b,72);
    return 0;
}
struct xferi_ { int64_t result; void *buf; uint64_t frames; };
/* WRITEI_FRAMES: the frames taken, or -errno. */
static long writei(long fd,const void *buf,uint64_t frames) {
    struct xferi_ x={-1,(void *)buf,frames};
    long r=ctl(fd,PCM_WRITEI,&x);
    return r?r:(long)x.result;
}
/* pcm_open + pcm_prepare as tinyalsa does them (blocking afterwards). */
static long tiny_open(long *pcm,uint32_t channels,uint32_t rate,uint32_t period,uint32_t periods) {
    long fd=gopen("/dev/snd/pcmC0D0p",O_RDWR|O_NONBLOCK_);
    if(fd<0) return fd;
    *pcm=fd;
    long fl=gc(fcntl,fd,F_GETFL_,0,0);
    if(fl<0 || gc(fcntl,fd,F_SETFL_,fl&~O_NONBLOCK_,0)) return -1001;
    unsigned char info[288];memset(info,0x5a,sizeof(info));
    if(ctl(fd,PCM_INFO,info) || get32(info,0)!=0 || get32(info,8)!=0 || get32(info,12)!=0) return -1002;
    unsigned char hw[HW_SIZE];tiny_hw(hw,channels,rate,period,periods,2);
    if(ctl(fd,PCM_HW_PARAMS,hw)) return -1003;
    if(get32(hw,IV(P_PERIOD_SIZE)+4)!=period || get32(hw,IV(P_PERIODS)+4)!=periods) return -1004;
    unsigned char sw[SW_SIZE];tiny_sw(sw,period,(uint64_t)period*periods);
    if(ctl(fd,PCM_SW_PARAMS,sw) || get64(sw,64)<(uint64_t)period*periods) return -1005;
    long m=gc6(mmap,0,PAGE,PROT_READ,MAP_SHARED,fd,0x80000000L);
    if(!bad(m)) return -1006;                                     /* status page refused */
    int mono=1;
    if(ctl(fd,PCM_TTSTAMP,&mono)) return -1007;
    if(ctl(fd,PCM_PREPARE,0)) return -1008;
    uint32_t st;uint64_t h,a;
    if(sync_ptr(fd,6,&st,&h,&a) || st!=2 || h!=0 || a!=0) return -1009;  /* APPL|AVAIL_MIN */
    return 0;
}
static int header_is(const unsigned char *h,uint16_t channels,uint32_t rate,uint32_t period) {
    unsigned char want[HEADER]={'A','P','C','M',1,0};
    memcpy(want+6,&channels,2);memcpy(want+8,&rate,4);memcpy(want+12,&period,4);
    want[16]=1;
    return same(h,want,HEADER);
}

static unsigned char frames[192000*4];

CASE_TIMEOUT(m8_01_alsa,90) {
    long app;
    int r=(int)setup(&app);if(r) return r;
    /* mixer_open. */
    long mix=gopen("/dev/snd/controlC0",O_RDWR);
    CHECK(1,mix>=0);
    unsigned char card[376];memset(card,0x5a,sizeof(card));
    CHECK(2,!ctl(mix,CTL_CARD_INFO,card) && get32(card,0)==0 && same(card+24,"virtio_snd",11));
    unsigned char list[80];memset(list,0,sizeof(list));
    CHECK(3,!ctl(mix,CTL_ELEM_LIST,list) && get32(list,8)==0 && get32(list,12)==0);
    uint32_t v=0;
    CHECK(4,!ctl(mix,CTL_PVERSION,&v) && v==0x00020009);
    unsigned char einfo[272];memset(einfo,0,sizeof(einfo));put32(einfo,0,1);
    CHECK(5,ctl(mix,CTL_ELEM_INFO,einfo)==-ENOENT);
    CHECK(6,ctl(mix,0x5a5a,0)==-ENOTTY);
    /* pcm_open, one substream. */
    long pcm=-1;
    long t=tiny_open(&pcm,2,48000,240,4);
    CHECK(10,t==0);
    CHECK(11,gopen("/dev/snd/pcmC0D0p",O_RDWR|O_NONBLOCK_)==-EBUSY);
    CHECK(12,!ctl(pcm,PCM_PVERSION,&v) && v==0x00020012);
    /* A format the device does not take: EINVAL, the struct as it was. */
    unsigned char hw[HW_SIZE],hw0[HW_SIZE];tiny_hw(hw,2,48000,240,4,10);memcpy(hw0,hw,HW_SIZE);
    CHECK(13,ctl(pcm,PCM_HW_PARAMS,hw)==-EINVAL && same(hw,hw0,HW_SIZE));
    /* The App's stream, before any frame: nothing on it yet. */
    long s=open_pcm(app);
    CHECK(20,s>=0);
    CHECK(21,wait_in(s,200)==0);
    /* Frames: the header, then exactly them. */
    for(unsigned i=0;i<sizeof(frames);i++) frames[i]=(unsigned char)(i*7+i/251);
    CHECK(22,writei(pcm,frames,960)==960);
    unsigned char head[HEADER];
    CHECK(23,!xread(s,head,HEADER,3000) && header_is(head,2,48000,240));
    static unsigned char got[960*4];
    CHECK(24,!xread(s,got,sizeof(got),3000) && same(got,frames,sizeof(got)));
    uint32_t st;uint64_t hwp,appl;
    CHECK(25,!sync_ptr(pcm,6,&st,&hwp,&appl) && st==3 && appl==960);
    /* hw_ptr follows what the App took. */
    uint64_t until=now()+2000000000ULL;
    do CHECK(26,!sync_ptr(pcm,6,&st,&hwp,&appl)); while(hwp<960 && now()<until);
    CHECK(27,hwp==960);
    /* A guest buffer that is not there: EFAULT, nothing taken. */
    CHECK(28,writei(pcm,(void *)8,240)==-EFAULT);
    CHECK(29,!sync_ptr(pcm,6,&st,&hwp,&appl) && appl==960);
    /* The App stops reading: 2 s of frames still go in, at about the wall clock's pace. */
    uint64_t t0=now();
    long w=writei(pcm,frames,96000);
    uint64_t took=(now()-t0)/1000000ULL;
    CHECK(30,w==96000);
    CHECK(31,took>=1200 && took<=6000);
    /* Reconfigured: the stream ends after what it carried; a new one has the new header. */
    CHECK(32,!ctl(pcm,PCM_DROP,0));
    unsigned char hw2[HW_SIZE];tiny_hw(hw2,1,44100,441,4,2);
    CHECK(33,!ctl(pcm,PCM_HW_PARAMS,hw2) && get32(hw2,IV(P_RATE))==44100 && get32(hw2,IV(P_CHANNELS))==1);
    CHECK(34,until_eof(s,5000)==0);
    s1(close,s);
    unsigned char sw[SW_SIZE];tiny_sw(sw,441,1764);
    CHECK(35,!ctl(pcm,PCM_SW_PARAMS,sw));
    /* WRITEI before PREPARE: EBADFD. */
    CHECK(36,writei(pcm,frames,441)==-EBADFD_);
    CHECK(37,!ctl(pcm,PCM_PREPARE,0));
    s=open_pcm(app);
    CHECK(38,s>=0);
    CHECK(39,writei(pcm,frames,882)==882);
    CHECK(40,!xread(s,head,HEADER,3000) && header_is(head,1,44100,441));
    static unsigned char got2[882*2];
    CHECK(41,!xread(s,got2,sizeof(got2),3000) && same(got2,frames,sizeof(got2)));
    /* No App stream at all: the writer goes on at the wall clock's pace. */
    s1(close,s);
    t0=now();
    w=writei(pcm,frames,44100);
    took=(now()-t0)/1000000ULL;
    CHECK(42,w==44100);
    CHECK(43,took>=600 && took<=4000);
    /* SYNC_PTR's appl_ptr past the boundary: EINVAL. */
    unsigned char sp[SYNC_SIZE];memset(sp,0,sizeof(sp));
    put64(sp,72,~0ULL);
    CHECK(44,ctl(pcm,PCM_SYNC_PTR,sp)==-EINVAL);
    /* Closed: the substream is free again. */
    CHECK(50,!gclose(pcm));
    long again=-1;
    uint64_t free_by=now()+2000000000ULL;
    while((again=gopen("/dev/snd/pcmC0D0p",O_RDWR|O_NONBLOCK_))==-EBUSY && now()<free_by) {
        struct timespec ms10={0,10000000};s2(nanosleep,&ms10,0);
    }
    CHECK(51,again>=0);
    gclose(again);
    gclose(mix);
    s1(close,app);
    return 0;
}
