/* M4-01: evdev through the production guest filter, on a fresh @boot instance per
 * CASE. Nodes are made as ueventd makes them; no host input device is opened. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/input-event-codes.h>
#include <linux/poll.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,c) do { if(!(c)) return (n); } while(0)
/* Linux's 64-bit ioctl and input_event ABIs, shared by aarch64 and x86_64. */
#define EIOC(dir,nr,size) (((unsigned long)(dir)<<30)|((unsigned long)(size)<<16)|('E'<<8)|(nr))
#define EVIOCGVERSION EIOC(2,0x01,4)
#define EVIOCGID EIOC(2,0x02,8)
#define EVIOCGREP EIOC(2,0x03,8)
#define EVIOCSREP EIOC(1,0x03,8)
#define EVIOCGNAME(n) EIOC(2,0x06,n)
#define EVIOCGPHYS(n) EIOC(2,0x07,n)
#define EVIOCGUNIQ(n) EIOC(2,0x08,n)
#define EVIOCGPROP(n) EIOC(2,0x09,n)
#define EVIOCGMTSLOTS(n) EIOC(2,0x0a,n)
#define EVIOCGKEY(n) EIOC(2,0x18,n)
#define EVIOCGLED(n) EIOC(2,0x19,n)
#define EVIOCGSND(n) EIOC(2,0x1a,n)
#define EVIOCGSW(n) EIOC(2,0x1b,n)
#define EVIOCGBIT(ev,n) EIOC(2,0x20+(ev),n)
#define EVIOCGABS(abs) EIOC(2,0x40+(abs),24)
#define EVIOCSABS(abs) EIOC(1,0xc0+(abs),24)
#define EVIOCGRAB EIOC(1,0x90,4)
#define EVIOCREVOKE EIOC(1,0x91,4)
#define EVIOCGMASK EIOC(2,0x92,16)
#define EVIOCSMASK EIOC(1,0x93,16)
#define EVIOCSCLOCKID EIOC(1,0xa0,4)
#define INPUT_RDEV(n) ((13UL<<8)|(64+(n))) /* makedev(13,64+N), these minors are <256 */

struct event { uint16_t type,code; int32_t value; };
struct input_event_ { int64_t sec,usec; uint16_t type,code; int32_t value; };
struct absinfo { int32_t value,min,max,fuzz,flat,resolution; };
struct input_mask_ { uint32_t type,codes_size; uint64_t codes_ptr; };
struct pollfd_ { int fd; short events,revents; };
struct ts_ { long sec,nsec; };
_Static_assert(sizeof(struct event)==8,"APPOS_TEST_INPUT ABI");
_Static_assert(sizeof(struct input_event_)==24,"input_event ABI");
_Static_assert(sizeof(struct absinfo)==24,"input_absinfo ABI");
_Static_assert(sizeof(struct input_mask_)==16,"input_mask ABI");

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config config;
static const char *paths[]={"/dev/input/event0","/dev/input/event1","/dev/input/event12"};
static const unsigned indices[]={0,1,12};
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
    if(gc(setresuid,0,0,0,0) || gc(getuid,0,0,0,0)!=0) return 94;
    if(gc(umask,0,0,0,0)<0) return 95;
    long r=gc(mkdirat,AT_FDCWD_,"/dev/input",0755,0);
    if(r && r!=-EEXIST) return 96;
    for(unsigned i=0;i<3;i++) {
        r=gc(mknodat,AT_FDCWD_,paths[i],S_IFCHR|0660,INPUT_RDEV(indices[i]));
        if(r && r!=-EEXIST) return 97;
    }
    return 0;
}
static long gopen(const char *p) { return gc(openat,AT_FDCWD_,p,O_RDWR|O_NONBLOCK|O_CLOEXEC,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long ctl(long fd,unsigned long cmd,void *arg) { return gc(ioctl,fd,cmd,arg,0); }
static long gread(long fd,void *b,long n) { return gc(read,fd,b,n,0); }
static long gwrite(long fd,const void *b,long n) { return gc(write,fd,b,n,0); }
static long inject(unsigned index,const struct event *events,long n) {
    return guest_call(APPOS_NR_TEST,APPOS_TEST_INPUT,index,(long)events,n,0,0);
}
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int zero(const void *b,size_t n) {
    const unsigned char *p=b;for(size_t i=0;i<n;i++) if(p[i]) return 0;return 1;
}
static long readable(long fd) {
    struct pollfd_ p={(int)fd,POLLIN,0};struct ts_ timeout={0,0};
    long r=gc6(ppoll,&p,1,&timeout,0,8,0);
    return r<0?r:r==1 && (p.revents&POLLIN)?1:0;
}
static int slots(long fd,int32_t first) {
    int32_t values[11];memset(values,0x55,sizeof(values));values[0]=ABS_MT_TRACKING_ID;
    if(ctl(fd,EVIOCGMTSLOTS(sizeof(values)),values)) return 0;
    if(values[0]!=ABS_MT_TRACKING_ID || values[1]!=first) return 0;
    for(unsigned i=2;i<11;i++) if(values[i]!=-1) return 0;
    return 1;
}
static int sequence(long fd,const struct event *expected,unsigned n,const struct ts_ *before) {
    struct input_event_ events[16];struct ts_ after;
    if(n>16 || gread(fd,events,sizeof(events))!=(long)(n*sizeof(events[0]))) return 0;
    if(gc(clock_gettime,CLOCK_MONOTONIC,&after,0,0)) return 0;
    int64_t lo=(int64_t)before->sec*1000000+before->nsec/1000-1000;
    int64_t hi=(int64_t)after.sec*1000000+after.nsec/1000+1000;
    int64_t prev=0;
    for(unsigned i=0;i<n;i++) {
        const struct input_event_ *e=&events[i];
        if(e->type!=expected[i].type || e->code!=expected[i].code || e->value!=expected[i].value) return 0;
        int64_t t=e->sec*1000000+e->usec;
        if(e->sec<=0 || e->usec<0 || e->usec>=1000000 || t<lo || t>hi || t<prev) return 0;
        prev=t;
    }
    return gread(fd,events,sizeof(events))==-EAGAIN && readable(fd)==0;
}

CASE(m4_01_evdev_ioctl) {
    int r=setup();if(r) return r;
    static const char *names[]={"gpio-keys","virtio_input_multi_touch_1","qwerty2"};
    static const char *phys[]={"gpio-keys/input0","virtio10/input0","virtio21/input0"};
    static const uint16_t ids[][4]={{0x19,1,1,0x100},{6,0,0,0},{6,0x627,1,1}};
    static const uint64_t keys[3][12]={
        {0,1ULL<<52}, {0,0,0,0,0,0x802},
        {0xfffffffffffffffeULL,0xf3beffff1bcfffffULL,0x3078f900dfffULL,0x10001e702000000ULL,
         0,0x10000000000000ULL,0x8000,0x30,0,0x7f0,0,0},
    };
    static const uint64_t ev[]={3,0x2b,0x120003};
    for(unsigned i=0;i<3;i++) {
        int base=(int)i*60;
        long fd=gopen(paths[i]);CHECK(base+1,fd>=0);
        struct stat st;CHECK(base+2,!gc(fstat,fd,&st,0,0) && st.st_mode==(S_IFCHR|0660) &&
            st.st_rdev==INPUT_RDEV(indices[i]) && st.st_uid==0 && st.st_gid==1004);
        int32_t version=0;uint16_t id[4]={0};
        CHECK(base+3,!ctl(fd,EVIOCGVERSION,&version) && version==0x10001);
        CHECK(base+4,!ctl(fd,EVIOCGID,id) && same(id,ids[i],8));
        char b[79];memset(b,0x55,sizeof(b));
        CHECK(base+5,ctl(fd,EVIOCGNAME(79),b)==(long)slen(names[i])+1 && same(b,names[i],slen(names[i])+1));
        CHECK(base+6,ctl(fd,EVIOCGPHYS(79),b)==(long)slen(phys[i])+1 && same(b,phys[i],slen(phys[i])+1));
        CHECK(base+7,i?ctl(fd,EVIOCGUNIQ(79),b)==1 && b[0]==0:ctl(fd,EVIOCGUNIQ(79),b)==-ENOENT);
        uint32_t prop=~0U;CHECK(base+8,ctl(fd,EVIOCGPROP(4),&prop)==4 && !prop);
        uint64_t bits[12];memset(bits,0x55,sizeof(bits));
        CHECK(base+9,ctl(fd,EVIOCGBIT(EV_KEY,96),bits)==96 && same(bits,keys[i],96));
        uint64_t abs=~0ULL;
        CHECK(base+10,ctl(fd,EVIOCGBIT(EV_ABS,8),&abs)==8 && abs==(i==1?0x06f3800000000007ULL:0));
        uint16_t small=0xffff;
        CHECK(base+11,ctl(fd,EVIOCGBIT(EV_SW,2),&small)==2 && small==(i==1?1:0));
        CHECK(base+12,ctl(fd,EVIOCGBIT(EV_LED,2),&small)==2 && small==(i==2?7:0));
        CHECK(base+13,ctl(fd,EVIOCGBIT(EV_REL,2),&small)==2 && !small);
        uint8_t msc=0xff;CHECK(base+14,ctl(fd,EVIOCGBIT(EV_MSC,1),&msc)==1 && !msc);
        uint64_t ff[2]={~0ULL,~0ULL};CHECK(base+15,ctl(fd,EVIOCGBIT(EV_FF,16),ff)==16 && zero(ff,16));
        uint64_t types=0;CHECK(base+16,ctl(fd,EVIOCGBIT(0,8),&types)==8 && types==ev[i]);
        memset(bits,0x55,sizeof(bits));CHECK(base+17,ctl(fd,EVIOCGKEY(96),bits)==96 && zero(bits,96));
        small=0xffff;CHECK(base+18,ctl(fd,EVIOCGSW(2),&small)==2 && !small);
        struct absinfo a;
        if(i==1) {
            static const unsigned axes[]={ABS_MT_SLOT,ABS_MT_TOUCH_MAJOR,ABS_MT_TOUCH_MINOR,
                ABS_MT_ORIENTATION,ABS_MT_POSITION_X,ABS_MT_POSITION_Y,ABS_MT_TRACKING_ID,ABS_MT_PRESSURE};
            for(unsigned j=0;j<sizeof(axes)/sizeof(axes[0]);j++) {
                memset(&a,0x55,sizeof(a));
                CHECK(base+19,!ctl(fd,EVIOCGABS(axes[j]),&a) && !a.value && !a.min && !a.fuzz && !a.flat && !a.resolution);
                if(axes[j]==ABS_MT_POSITION_X) CHECK(base+20,a.max==32767);
            }
        } else CHECK(base+21,ctl(fd,EVIOCGABS(ABS_MT_SLOT),&a)==-EINVAL);
        int32_t clock=1;CHECK(base+22,!ctl(fd,EVIOCSCLOCKID,&clock));
        clock=5;CHECK(base+23,ctl(fd,EVIOCSCLOCKID,&clock)==-EINVAL);
        uint32_t rep[2]={0,0};
        CHECK(base+24,ctl(fd,EVIOCGREP,rep)==(i==2?0:-ENOSYS));
        if(i==2) CHECK(base+25,rep[0]==250 && rep[1]==33);
        rep[0]=100;rep[1]=20;CHECK(base+26,ctl(fd,EVIOCSREP,rep)==(i==2?0:-ENOSYS));
        if(i==2) {
            memset(rep,0,sizeof(rep));CHECK(base+27,!ctl(fd,EVIOCGREP,rep) && rep[0]==100 && rep[1]==20);
        }
        CHECK(base+28,ctl(fd,EIOC(2,0x0b,4),&version)==-EINVAL);
        CHECK(base+29,ctl(fd,0x1234,&version)==-EINVAL);
        CHECK(base+30,!gclose(fd));
    }
    return 0;
}

CASE(m4_01_evdev_read) {
    int r=setup();if(r) return r;
    long a=gopen(paths[1]),b=gopen(paths[1]);CHECK(1,a>=0 && b>=0);
    int32_t clock=1;CHECK(2,!ctl(a,EVIOCSCLOCKID,&clock) && !ctl(b,EVIOCSCLOCKID,&clock));
    struct input_event_ buf[16];
    CHECK(3,gread(a,buf,sizeof(buf))==-EAGAIN && gread(b,buf,sizeof(buf))==-EAGAIN);
    CHECK(4,readable(a)==0 && readable(b)==0 && slots(a,-1));
    static const struct event touch[]={
        {EV_ABS,ABS_MT_SLOT,0},{EV_ABS,ABS_MT_TRACKING_ID,7},
        {EV_ABS,ABS_MT_POSITION_X,1000},{EV_ABS,ABS_MT_POSITION_Y,2000},
        {EV_ABS,ABS_MT_PRESSURE,100},{EV_SYN,SYN_REPORT,0},
        {EV_ABS,ABS_MT_TRACKING_ID,-1},{EV_SYN,SYN_REPORT,0},
    };
    struct ts_ before;CHECK(5,!gc(clock_gettime,CLOCK_MONOTONIC,&before,0,0));
    CHECK(6,inject(1,touch,6)==6 && slots(a,7));
    CHECK(7,readable(a)==1 && readable(b)==1);
    CHECK(8,gread(a,buf,23)==-EINVAL && readable(a)==1);
    CHECK(9,inject(1,touch+6,2)==2 && slots(a,-1));
    CHECK(10,sequence(a,touch,8,&before) && sequence(b,touch,8,&before));
    long key=gopen(paths[2]);CHECK(11,key>=0);
    struct event keys[]={{EV_KEY,KEY_BACK,1},{EV_SYN,SYN_REPORT,0}};uint64_t bits[12];
    CHECK(12,inject(12,keys,2)==2 && ctl(key,EVIOCGKEY(96),bits)==96 && (bits[2]&(1ULL<<30)));
    keys[0].value=0;
    CHECK(13,inject(12,keys,2)==2 && ctl(key,EVIOCGKEY(96),bits)==96 && !(bits[2]&(1ULL<<30)));
    CHECK(14,!ctl(a,EVIOCGRAB,(void *)1));
    CHECK(15,ctl(a,EVIOCGRAB,(void *)1)==-EBUSY && ctl(b,EVIOCGRAB,(void *)1)==-EBUSY);
    CHECK(16,ctl(b,EVIOCGRAB,0)==-EINVAL);
    CHECK(17,inject(1,touch,6)==6 && readable(a)==1 && readable(b)==0);
    CHECK(18,gread(a,buf,sizeof(buf))==6*24 && gread(b,buf,sizeof(buf))==-EAGAIN);
    CHECK(19,!ctl(a,EVIOCGRAB,0));
    CHECK(20,inject(1,touch+6,2)==2 && readable(a)==1 && readable(b)==1);
    CHECK(21,gread(a,buf,sizeof(buf))==2*24 && gread(b,buf,sizeof(buf))==2*24);
    CHECK(22,readable(a)==0 && readable(b)==0);
    CHECK(23,inject(2,touch,1)==-ENODEV && inject(1,touch,257)==-EINVAL);
    CHECK(24,inject(1,(void *)1,1)==-EFAULT);
    CHECK(25,!gclose(key) && !gclose(b) && !gclose(a));
    return 0;
}

CASE(m4_01_evdev_clients) {
    int r=setup();if(r) return r;
    long a=gopen(paths[2]),b=gopen(paths[2]);CHECK(1,a>=0 && b>=0);
    uint8_t types[8]={1};struct input_mask_ mask={0,sizeof(types),(uint64_t)types};
    CHECK(2,!ctl(b,EVIOCSMASK,&mask)); /* only SYN for b; a keeps the default */
    struct event keys[]={{EV_KEY,KEY_BACK,1},{EV_SYN,SYN_REPORT,0}};
    struct input_event_ out[4];
    CHECK(3,inject(12,keys,2)==2 && gread(a,out,sizeof(out))==48 && gread(b,out,sizeof(out))==24 &&
        out[0].type==EV_SYN && out[0].code==SYN_REPORT);
    memset(types,0,sizeof(types));CHECK(4,!ctl(b,EVIOCGMASK,&mask) && types[0]==1 && zero(types+1,7));
    struct input_event_ led={0,0,EV_LED,LED_NUML,1};uint16_t bits=0;
    CHECK(5,gwrite(a,&led,23)==-EINVAL);
    CHECK(6,gwrite(a,&led,24)==24 && ctl(a,EVIOCGLED(2),&bits)==2 && bits==1);
    CHECK(7,gread(a,out,sizeof(out))==24 && out[0].type==EV_LED && out[0].value==1 && readable(b)==0);
    led.type=EV_KEY;led.code=KEY_BACK;led.value=0;
    CHECK(8,gwrite(a,&led,24)==24 && readable(a)==0); /* accepted, ignored */
    uint64_t state[12];CHECK(9,ctl(a,EVIOCGKEY(96),state)==96 && (state[2]&(1ULL<<30)));
    CHECK(10,ctl(b,EVIOCREVOKE,(void *)1)==-EINVAL && !ctl(b,EVIOCREVOKE,0));
    CHECK(11,gread(b,out,sizeof(out))==-ENODEV && gwrite(b,&led,24)==-ENODEV);
    int32_t version;CHECK(12,ctl(b,EVIOCGVERSION,&version)==-ENODEV);
    CHECK(13,!gclose(b) && !gclose(a));
    return 0;
}

static const char expected_devices[]=
    "I: Bus=0019 Vendor=0001 Product=0001 Version=0100\n"
    "N: Name=\"gpio-keys\"\n"
    "P: Phys=gpio-keys/input0\n"
    "S: Sysfs=/devices/platform/gpio-keys/input/input0\n"
    "U: Uniq=\n"
    "H: Handlers=event0 \n"
    "B: PROP=0\n"
    "B: EV=3\n"
    "B: KEY=10000000000000 0\n"
    "\n"
    "I: Bus=0006 Vendor=0000 Product=0000 Version=0000\n"
    "N: Name=\"virtio_input_multi_touch_1\"\n"
    "P: Phys=virtio10/input0\n"
    "S: Sysfs=/devices/platform/3f000000.pcie/pci0000:00/0000:00:04.0/virtio10/input/input1\n"
    "U: Uniq=\n"
    "H: Handlers=event1 \n"
    "B: PROP=0\n"
    "B: EV=2b\n"
    "B: KEY=802 0 0 0 0 0\n"
    "B: ABS=6f3800000000007\n"
    "B: SW=1\n"
    "\n"
    "I: Bus=0006 Vendor=0627 Product=0001 Version=0001\n"
    "N: Name=\"qwerty2\"\n"
    "P: Phys=virtio21/input0\n"
    "S: Sysfs=/devices/platform/3f000000.pcie/pci0000:00/0000:00:10.0/virtio21/input/input12\n"
    "U: Uniq=\n"
    "H: Handlers=leds event12 \n"
    "B: PROP=0\n"
    "B: EV=120003\n"
    "B: KEY=7f0 0 30 8000 10000000000000 0 10001e702000000 3078f900dfff f3beffff1bcfffff fffffffffffffffe\n"
    "B: LED=7\n"
    "\n"
    ;
CASE(m4_01_evdev_proc) {
    int r=setup();if(r) return r;
    long fd=gc(openat,AT_FDCWD_,"/proc/bus/input/devices",O_RDONLY|O_CLOEXEC,0);CHECK(1,fd>=0);
    char text[4096];size_t used=0;
    for(;;) {
        CHECK(2,used<sizeof(text));
        long n=gread(fd,text+used,37);CHECK(3,n>=0 && n<=37);
        if(!n) break;
        used+=(size_t)n;
    }
    CHECK(4,used==sizeof(expected_devices)-1 && same(text,expected_devices,used));
    CHECK(5,gread(fd,text,1)==0 && !gclose(fd));
    CHECK(6,gc(openat,AT_FDCWD_,"/proc/bus/input/devices",O_WRONLY,0)==-EACCES);
    return 0;
}
