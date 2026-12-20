/* M8-03: protocol B through APPOS_TEST_INPUT -> Input::inject -> guest evdev.
 * Each CASE has a fresh @boot instance, as in m4_01_evdev.c. The frames mirror
 * Main.touch: down = slot/id/x/y/pressure, move = slot/changed axes/pressure,
 * up = slot/id(-1), with one SYN_REPORT per MotionEvent. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/input-event-codes.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,c) do { if(!(c)) return (n); } while(0)
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
#define EIOC(dir,nr,size) (((unsigned long)(dir)<<30)|((unsigned long)(size)<<16)|('E'<<8)|(nr))
#define EVIOCGMTSLOTS(n) EIOC(2,0x0a,n)
#define EVIOCGABS(abs) EIOC(2,0x40+(abs),24)
#define TOUCH 1
#define SLOTS 10
#define INPUT_RDEV(n) ((13UL<<8)|(64+(n)))

struct event { uint16_t type,code; int32_t value; };
struct input_event_ { int64_t sec,usec; uint16_t type,code; int32_t value; };
struct absinfo { int32_t value,min,max,fuzz,flat,resolution; };
_Static_assert(sizeof(struct event)==8,"APPOS_TEST_INPUT ABI");
_Static_assert(sizeof(struct input_event_)==24,"input_event ABI");
_Static_assert(sizeof(struct absinfo)==24,"input_absinfo ABI");

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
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
    if(gc(setresuid,0,0,0,0) || gc(getuid,0,0,0,0)!=0) return 94;
    if(gc(umask,0,0,0,0)<0) return 95;
    long r=gc(mkdirat,AT_FDCWD_,"/dev/input",0755,0);
    if(r && r!=-EEXIST) return 96;
    r=gc(mknodat,AT_FDCWD_,"/dev/input/event1",S_IFCHR|0660,INPUT_RDEV(TOUCH));
    if(r && r!=-EEXIST) return 97;
    return 0;
}
static long gopen(void) { return gc(openat,AT_FDCWD_,"/dev/input/event1",O_RDWR|O_NONBLOCK|O_CLOEXEC,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long ctl(long fd,unsigned long cmd,void *arg) { return gc(ioctl,fd,cmd,arg,0); }
static long gread(long fd,void *b,long n) { return gc(read,fd,b,n,0); }
static long inject(unsigned index,const struct event *events,long n) {
    return guest_call(APPOS_NR_TEST,APPOS_TEST_INPUT,index,(long)events,n,0,0);
}

/* An unsupported optional ioctl is observed, never a substitute for a successful
 * ioctl with incorrect data. Other errors (including EFAULT) fail the case. */
static void observed(unsigned axis) {
    const char tracking[]="{\"check\":\"m8_03\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"ioctl\":\"EVIOCGMTSLOTS(ABS_MT_TRACKING_ID) unsupported\"}}\n";
    const char x[]="{\"check\":\"m8_03\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"ioctl\":\"EVIOCGMTSLOTS(ABS_MT_POSITION_X) unsupported\"}}\n";
    if(axis==ABS_MT_TRACKING_ID) writeall(1,tracking,sizeof(tracking)-1);
    else writeall(1,x,sizeof(x)-1);
}
static int slots(long fd,unsigned axis,const int32_t expected[SLOTS]) {
    int32_t values[SLOTS+1];memset(values,0x55,sizeof(values));values[0]=(int32_t)axis;
    long r=ctl(fd,EVIOCGMTSLOTS(sizeof(values)),values);
    if(r==-EINVAL || r==-ENOTTY || r==-ENOSYS) { observed(axis);return 1; }
    if(r || values[0]!=(int32_t)axis) return 0;
    for(unsigned i=0;i<SLOTS;i++) if(values[i+1]!=expected[i]) return 0;
    return 1;
}
static int selected(long fd,int32_t slot) {
    struct absinfo a;
    return !ctl(fd,EVIOCGABS(ABS_MT_SLOT),&a) && a.min==0 && a.max==SLOTS-1 && a.value==slot;
}

struct contacts { int32_t slot,id[SLOTS],started[SLOTS];unsigned seen; };
static void contacts_init(struct contacts *c) {
    memset(c,0,sizeof(*c));
    for(unsigned i=0;i<SLOTS;i++) c->id[i]=c->started[i]=-1;
}
/* Read back every event's type/code/value, including SYN and invalid slot values.
 * Decode only the valid two-finger stream when c is supplied. */
static int sequence(long fd,const struct event *expected,unsigned n,struct contacts *c) {
    struct input_event_ events[16];
    if(n>COUNT(events) || gread(fd,events,sizeof(events))!=(long)(n*sizeof(events[0]))) return 0;
    for(unsigned i=0;i<n;i++) {
        const struct input_event_ *e=&events[i];
        if(e->type!=expected[i].type || e->code!=expected[i].code || e->value!=expected[i].value) return 0;
        if(!c || e->type!=EV_ABS) continue;
        if(e->code==ABS_MT_SLOT) {
            if(e->value<0 || e->value>=SLOTS) return 0;
            c->slot=e->value;c->seen|=1U<<c->slot;
        } else if(e->code==ABS_MT_TRACKING_ID) {
            c->id[c->slot]=e->value;
            if(e->value!=-1) c->started[c->slot]=e->value;
        }
    }
    return gread(fd,events,sizeof(events))==-EAGAIN;
}
static int frame(long fd,const struct event *events,unsigned n,struct contacts *c) {
    return inject(TOUCH,events,n)==(long)n && sequence(fd,events,n,c);
}

static const struct event down0[]={
    {EV_ABS,ABS_MT_SLOT,0},{EV_ABS,ABS_MT_TRACKING_ID,41},
    {EV_ABS,ABS_MT_POSITION_X,8000},{EV_ABS,ABS_MT_POSITION_Y,12000},
    {EV_ABS,ABS_MT_PRESSURE,512},{EV_SYN,SYN_REPORT,0},
};
static const struct event down1[]={
    {EV_ABS,ABS_MT_SLOT,1},{EV_ABS,ABS_MT_TRACKING_ID,42},
    {EV_ABS,ABS_MT_POSITION_X,24000},{EV_ABS,ABS_MT_POSITION_Y,20000},
    {EV_ABS,ABS_MT_PRESSURE,640},{EV_SYN,SYN_REPORT,0},
};
static const struct event move[]={
    {EV_ABS,ABS_MT_SLOT,0},{EV_ABS,ABS_MT_POSITION_X,4000},
    {EV_ABS,ABS_MT_POSITION_Y,10000},{EV_ABS,ABS_MT_PRESSURE,500},
    {EV_ABS,ABS_MT_SLOT,1},{EV_ABS,ABS_MT_POSITION_X,28000},
    {EV_ABS,ABS_MT_POSITION_Y,22000},{EV_ABS,ABS_MT_PRESSURE,600},
    {EV_SYN,SYN_REPORT,0},
};
static const struct event up1[]={
    {EV_ABS,ABS_MT_SLOT,1},{EV_ABS,ABS_MT_TRACKING_ID,-1},{EV_SYN,SYN_REPORT,0},
};
static const struct event up0[]={
    {EV_ABS,ABS_MT_SLOT,0},{EV_ABS,ABS_MT_TRACKING_ID,-1},{EV_SYN,SYN_REPORT,0},
};

CASE(m8_03_two_slots) {
    int r=setup();if(r) return r;
    long fd=gopen();CHECK(1,fd>=0);
    struct contacts c;contacts_init(&c);
    CHECK(2,frame(fd,down0,COUNT(down0),&c) && c.id[0]==41 && c.id[1]==-1);
    CHECK(3,frame(fd,down1,COUNT(down1),&c) && c.id[0]==41 && c.id[1]==42);
    CHECK(4,c.seen==3 && c.started[0]!=-1 && c.started[1]!=-1 && c.started[0]!=c.started[1]);
    CHECK(5,frame(fd,move,COUNT(move),&c) && c.id[0]==41 && c.id[1]==42);
    CHECK(6,frame(fd,up1,COUNT(up1),&c) && c.id[0]==41 && c.id[1]==-1);
    CHECK(7,frame(fd,up0,COUNT(up0),&c) && c.id[0]==-1 && c.id[1]==-1);
    CHECK(8,!gclose(fd));
    return 0;
}

CASE(m8_03_abs_state) {
    int r=setup();if(r) return r;
    long fd=gopen();CHECK(1,fd>=0);
    struct absinfo a;
    CHECK(2,selected(fd,0));
    CHECK(3,!ctl(fd,EVIOCGABS(ABS_MT_POSITION_X),&a) && a.min==0 && a.max==32767);
    CHECK(4,!ctl(fd,EVIOCGABS(ABS_MT_POSITION_Y),&a) && a.min==0 && a.max==32767);
    CHECK(5,!ctl(fd,EVIOCGABS(ABS_MT_PRESSURE),&a) && a.min==0 && a.max==1024);
    int32_t ids[SLOTS],x[SLOTS]={0};
    for(unsigned i=0;i<SLOTS;i++) ids[i]=-1;
    CHECK(6,slots(fd,ABS_MT_TRACKING_ID,ids));
    CHECK(7,frame(fd,down0,COUNT(down0),0) && frame(fd,down1,COUNT(down1),0));
    ids[0]=41;ids[1]=42;x[0]=8000;x[1]=24000;
    CHECK(8,selected(fd,1) && slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    CHECK(9,frame(fd,move,COUNT(move),0));
    x[0]=4000;x[1]=28000;
    CHECK(10,slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    CHECK(11,frame(fd,up1,COUNT(up1),0));ids[1]=-1;
    CHECK(12,slots(fd,ABS_MT_TRACKING_ID,ids));
    CHECK(13,frame(fd,up0,COUNT(up0),0));ids[0]=-1;
    CHECK(14,selected(fd,0) && slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    CHECK(15,!gclose(fd));
    return 0;
}

CASE(m8_03_slot_bounds) {
    int r=setup();if(r) return r;
    long fd=gopen();CHECK(1,fd>=0);
    struct absinfo a;
    CHECK(2,!ctl(fd,EVIOCGABS(ABS_MT_SLOT),&a) && a.min==0 && a.max==SLOTS-1);
    int32_t max=a.max,ids[SLOTS],x[SLOTS]={0};
    for(unsigned i=0;i<SLOTS;i++) ids[i]=-1;
    struct event down[]={
        {EV_ABS,ABS_MT_SLOT,max},{EV_ABS,ABS_MT_TRACKING_ID,77},
        {EV_ABS,ABS_MT_POSITION_X,32767},{EV_ABS,ABS_MT_POSITION_Y,0},
        {EV_ABS,ABS_MT_PRESSURE,1},{EV_SYN,SYN_REPORT,0},
    };
    CHECK(3,frame(fd,down,COUNT(down),0));ids[max]=77;x[max]=32767;
    CHECK(4,selected(fd,max) && slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    /* State::update ignores an invalid selection, retains the last valid slot,
     * and applies subsequent axes to it. State::emit queues the entire batch. */
    int32_t invalid[]={max+1,max+2,0x7fffffff,-1};
    for(unsigned i=0;i<COUNT(invalid);i++) {
        struct event batch[]={
            {EV_ABS,ABS_MT_SLOT,invalid[i]},{EV_ABS,ABS_MT_TRACKING_ID,80+(int32_t)i},
            {EV_ABS,ABS_MT_POSITION_X,1000+(int32_t)i},{EV_ABS,ABS_MT_POSITION_Y,2000},
            {EV_ABS,ABS_MT_PRESSURE,100},{EV_SYN,SYN_REPORT,0},
        };
        CHECK(5,frame(fd,batch,COUNT(batch),0));
        ids[max]=80+(int32_t)i;x[max]=1000+(int32_t)i;
        CHECK(6,selected(fd,max) && slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    }
    struct event up[]={
        {EV_ABS,ABS_MT_SLOT,max},{EV_ABS,ABS_MT_TRACKING_ID,-1},{EV_SYN,SYN_REPORT,0},
    };
    CHECK(7,frame(fd,up,COUNT(up),0));ids[max]=-1;
    CHECK(8,selected(fd,max) && slots(fd,ABS_MT_TRACKING_ID,ids));
    /* A later valid gesture still works; neither client nor service was lost. */
    CHECK(9,frame(fd,down0,COUNT(down0),0));ids[0]=41;x[0]=8000;
    CHECK(10,selected(fd,0) && slots(fd,ABS_MT_TRACKING_ID,ids) && slots(fd,ABS_MT_POSITION_X,x));
    CHECK(11,frame(fd,up0,COUNT(up0),0));ids[0]=-1;
    CHECK(12,slots(fd,ABS_MT_TRACKING_ID,ids) && !gclose(fd));
    return 0;
}
