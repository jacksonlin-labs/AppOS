/* M7-10 (CR M4-04-3): the service's minimal HCI controller on /dev/hvc5, the UART the
 * guest's Bluetooth HAL (android.hardware.bluetooth-service.default) falls back to when
 * it has no AF_BLUETOOTH. This case is the HAL, from guest calls under the production
 * filter: it writes each H4 packet as the HAL's H4Protocol::Send does (writev of the type
 * byte and the packet) and reads events back.
 *   m7_10_hci  the node: crw-rw---- bluetooth bluetooth 229:5, no sysfs device (ueventd
 *              would make it root's 0600); bluetooth's uid opens it, an app's does not;
 *              TCGETS is ENOTTY (the HAL only logs it). The init sequence of the HAL
 *              (Reset) and the AOSP stack's Controller::impl::Start, each answered by one
 *              Command Complete, status success, the return parameters' length right:
 *              version 5.0 / manufacturer 0xffff, the supported-commands bits of what
 *              is answered, BD_ADDR the fixed locally administered 02:41:50:50:4F:53.
 *              An unknown opcode and a vendor one: Command Complete with Unknown HCI
 *              Command; Inquiry: Command Status with it; Host Number Of Completed
 *              Packets: nothing. Garbage, a truncated command, ACL / SCO / ISO / event
 *              packets from the host (the longest an ACL header can say): no answer, no
 *              hang, and the next command is answered. A command written a byte at a time
 *              is answered once whole. A second open is a fresh controller.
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
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define EINTR_ 4
#define TCGETS_ 0x5401
#define AID_BLUETOOTH 1002L
#define AID_APP 10200L
#define DEV "/dev/hvc5"
/* How long an answer may take, and how long "nothing" is watched for. */
#define ANSWER_MS 3000
#define QUIET_MS 300

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}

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

static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;do w=gc(wait4,pid,&status,0,0);while(w==-EINTR_);
    return w==pid && !(status&127)?(status>>8)&255:255;
}
/* What opening the node as uid (its group too) comes to, in a child. */
static long open_as(long uid) {
    long pid=gfork();
    if(pid<0) return 1000;
    if(!pid) {
        long code=0;
        if(gc(setgroups,0,0,0,0) || gc(setresgid,uid,uid,uid,0) || gc(setresuid,uid,uid,uid,0)) code=200;
        else {
            long fd=gopen(DEV,O_RDWR|O_CLOEXEC);
            code=fd>=0?0:fd==-EACCES?13:100;
            if(fd>=0) gclose(fd);
        }
        guest_call(__NR_exit_group,code,0,0,0,0,0);
    }
    return child_code(pid);
}

static int readable(long fd,long ms) {
    struct pollfd p={(int)fd,POLLIN,0};struct timespec t={ms/1000,(ms%1000)*1000000};
    long r;do r=gc(ppoll,&p,1,&t,0); while(r==-EINTR_);
    return r==1 && (p.revents&POLLIN);
}
static int quiet(long fd) { return !readable(fd,QUIET_MS); }
/* Exactly n bytes, or fail. */
static int take(long fd,unsigned char *out,size_t n) {
    for(size_t have=0;have<n;) {
        if(!readable(fd,ANSWER_MS)) return 0;
        long r=gc(read,fd,out+have,n-have,0);
        if(r==-EINTR_) continue;
        if(r<=0) return 0;
        have+=(size_t)r;
    }
    return 1;
}
static long put(long fd,const void *b,size_t n) {
    for(size_t at=0;at<n;) {
        long w=gc(write,fd,(const char *)b+at,n-at,0);
        if(w==-EINTR_) continue;
        if(w<=0) return -1;
        at+=(size_t)w;
    }
    return 0;
}
/* H4Protocol::Send: the type byte and the packet in one writev. */
static long send(long fd,unsigned char type,const unsigned char *pkt,size_t n) {
    struct iov io[2]={{&type,1},{(void *)pkt,n}};
    long w;do w=gc(writev,fd,io,2,0); while(w==-EINTR_);
    return w==(long)(n+1)?0:-1;
}
static long cmd(long fd,unsigned op,const unsigned char *params,unsigned plen) {
    unsigned char p[3+255];
    p[0]=(unsigned char)op;p[1]=(unsigned char)(op>>8);p[2]=(unsigned char)plen;
    if(plen) memcpy(p+3,params,plen);
    return send(fd,0x01,p,3+plen);
}
/* One H4 event: ev[0]=code, ev[1]=plen, then the parameters. */
static unsigned char ev[2+255];
static int event(long fd) {
    unsigned char t;
    if(!take(fd,&t,1) || t!=0x04) return 0;
    if(!take(fd,ev,2)) return 0;
    return take(fd,ev+2,ev[1]);
}
/* A Command Complete for op with status and rlen return-parameter bytes after it. */
static int complete(long fd,unsigned op,unsigned char status,unsigned rlen) {
    return event(fd) && ev[0]==0x0e && ev[1]==4+rlen && ev[2]==1 &&
           ev[3]==(unsigned char)op && ev[4]==(unsigned char)(op>>8) && ev[5]==status;
}
/* The stack's command with no parameters, answered with success. */
static int ask(long fd,unsigned op,unsigned rlen) { return !cmd(fd,op,0,0) && complete(fd,op,0,rlen); }
static int supported(const unsigned char *bits,unsigned octet,unsigned bit) { return bits[octet]>>bit&1; }

CASE_TIMEOUT(m7_10_hci,60) {
    int r=setup();if(r) return r;
    /* The node, as nothing else in /dev has it: the HAL runs as bluetooth. */
    struct stat st;
    CHECK(1,!gc(newfstatat,AT_FDCWD_,DEV,&st,0));
    CHECK(2,S_ISCHR(st.st_mode) && (st.st_mode&07777)==0660);
    CHECK(3,st.st_rdev==((229UL<<8)|5) && st.st_uid==AID_BLUETOOTH && st.st_gid==AID_BLUETOOTH);
    /* No device for ueventd to find: its default would make the node root's 0600. */
    CHECK(4,gc(faccessat,AT_FDCWD_,"/sys/devices/virtual/tty/hvc5",0,0)==-ENOENT);
    CHECK(5,gc(faccessat,AT_FDCWD_,"/sys/class/tty/hvc5",0,0)==-ENOENT);
    CHECK(6,open_as(AID_BLUETOOTH)==0);
    CHECK(7,open_as(AID_APP)==13);

    long fd=gopen(DEV,O_RDWR|O_CLOEXEC);
    CHECK(10,fd>=0);
    /* The HAL's SetTerminalRaw: tcgetattr fails, the HAL logs it and goes on. */
    unsigned char tio[64];
    CHECK(11,gc(ioctl,fd,TCGETS_,tio,0)==-ENOTTY);
    CHECK(12,quiet(fd));

    /* BluetoothHci::reset, then gd's HciLayer and Controller::impl::Start, in order. */
    static const unsigned char mask[8]={0xff,0xff,0xfb,0xff,0x07,0xf8,0xbf,0x3d};
    static const unsigned char le_host[2]={1,0};
    static const unsigned char page0[1]={0};
    static const unsigned char le_mask[8]={0x7f,0x1a,0,0,0,0,0,0};
    static const unsigned char ssp[1]={1};
    CHECK(20,ask(fd,0x0c03,0));                                     /* Reset (the HAL's) */
    CHECK(21,ask(fd,0x0c03,0));                                     /* Reset (the stack's) */
    CHECK(22,!cmd(fd,0x0c01,mask,8) && complete(fd,0x0c01,0,0));   /* Set Event Mask */
    CHECK(23,!cmd(fd,0x0c6d,le_host,2) && complete(fd,0x0c6d,0,0)); /* Write LE Host Support */
    CHECK(24,ask(fd,0x0c14,248));                                   /* Read Local Name */
    CHECK(25,ask(fd,0x1001,8));                                     /* Read Local Version */
    CHECK(26,ev[6]==0x09 && ev[9]==0x09 && ev[10]==0xff && ev[11]==0xff);
    CHECK(27,ask(fd,0x1002,64));                                    /* Read Local Supported Commands */
    unsigned char bits[64];memcpy(bits,ev+6,64);
    CHECK(28,supported(bits,5,7) && supported(bits,5,6) && supported(bits,15,1) && supported(bits,14,7));
    CHECK(29,supported(bits,25,1) && supported(bits,26,6) && supported(bits,24,6) && supported(bits,17,6));
    /* What Controller::impl::Start sends only when supported, and this controller does
     * not answer: LE Read Buffer Size v2, LE Read Resolving List Size, LE Read Maximum
     * Data Length, Set Min Encryption Key Size, LE Set Host Feature, Read Default
     * Erroneous Data Reporting, LE extended advertising / scanning (AOSP OpCodeIndex). */
    CHECK(30,!supported(bits,41,5) && !supported(bits,34,6) && !supported(bits,35,3) && !supported(bits,33,7));
    CHECK(31,!supported(bits,45,7) && !supported(bits,44,1) && !supported(bits,18,2));
    CHECK(32,!supported(bits,36,2) && !supported(bits,36,6) && !supported(bits,36,7) && !supported(bits,37,5) && !supported(bits,38,6));
    CHECK(33,ask(fd,0x2003,8));                                     /* LE Read Local Supported Features */
    CHECK(47,ask(fd,0x201c,8));                                     /* LE Read Supported States */
    CHECK(34,!cmd(fd,0x1004,page0,1) && complete(fd,0x1004,0,10));  /* Read Local Extended Features */
    CHECK(35,ev[6]==0 && ev[7]==0);
    CHECK(36,!cmd(fd,0x2001,le_mask,8) && complete(fd,0x2001,0,0)); /* LE Set Event Mask */
    CHECK(37,ask(fd,0x1005,7));                                     /* Read Buffer Size */
    CHECK(38,(ev[6]|ev[7]<<8)>0 && (ev[9]|ev[10]<<8)>0);
    CHECK(39,ask(fd,0x2002,3));                                     /* LE Read Buffer Size */
    CHECK(40,(ev[6]|ev[7]<<8)>0 && ev[8]>0);
    CHECK(41,ask(fd,0x200f,1));                                     /* LE Read Filter Accept List Size */
    CHECK(42,!cmd(fd,0x0c56,ssp,1) && complete(fd,0x0c56,0,0));    /* Write Simple Pairing Mode */
    CHECK(43,!cmd(fd,0xfd53,0,0) && complete(fd,0xfd53,0x01,0));   /* LE Get Vendor Capabilities */
    CHECK(44,ask(fd,0x1009,6));                                     /* Read BD_ADDR, last */
    static const unsigned char addr[6]={0x53,0x4f,0x50,0x50,0x41,0x02};
    CHECK(45,same(ev+6,addr,6) && (ev[11]&0x02));
    CHECK(46,quiet(fd));

    /* Not offered: Unknown HCI Command, in the event the stack waits for. */
    CHECK(50,!cmd(fd,0x0c7f,0,0) && complete(fd,0x0c7f,0x01,0));
    static const unsigned char inq[5]={0x33,0x8b,0x9e,0x08,0x00};
    CHECK(51,!cmd(fd,0x0401,inq,5) && event(fd) && ev[0]==0x0f && ev[1]==4 &&
             ev[2]==0x01 && ev[3]==1 && ev[4]==0x01 && ev[5]==0x04);
    /* Host Number Of Completed Packets has no answer: the Reset's is the next event. */
    static const unsigned char hnocp[5]={1,0x01,0x00,0x01,0x00};
    CHECK(52,!cmd(fd,0x0c35,hnocp,5) && ask(fd,0x0c03,0));

    /* Garbage (no H4 type byte in it): dropped a byte at a time, then a command. */
    static unsigned char junk[1000];
    for(unsigned i=0;i<sizeof(junk);i++) { unsigned char b=(unsigned char)(i*37+11);junk[i]=b>=1&&b<=5?0:b; }
    CHECK(60,!put(fd,junk,sizeof(junk)) && quiet(fd));
    CHECK(61,ask(fd,0x0c03,0));
    /* A truncated command waits for the rest. */
    static const unsigned char part[8]={0x01,0x01,0x0c,8,0xff,0xff,0xff,0xff};
    static const unsigned char rest[4]={0xff,0xff,0xff,0x3d};
    CHECK(62,!put(fd,part,8) && quiet(fd));
    CHECK(63,!put(fd,rest,4) && complete(fd,0x0c01,0,0));
    /* What only a controller sends, and data with no connection: skipped, never kept. */
    static unsigned char block[4096];
    unsigned char acl[4]={0x01,0x00,0xff,0xff};                     /* the longest ACL */
    CHECK(64,!send(fd,0x02,acl,4));
    for(unsigned left=0xffff;left;) { unsigned k=left>sizeof(block)?sizeof(block):left;CHECK(65,!put(fd,block,k));left-=k; }
    unsigned char sco[3+255]={0x01,0x00,255};
    CHECK(66,!send(fd,0x03,sco,sizeof(sco)));
    unsigned char iso[4+16]={0x01,0x00,0x10,0xc0};                  /* PB flags in the length */
    CHECK(67,!send(fd,0x05,iso,sizeof(iso)));
    unsigned char hev[2+6]={0x0e,6,1,0x03,0x0c,0,0,0};              /* an event from the host */
    CHECK(68,!send(fd,0x04,hev,sizeof(hev)) && quiet(fd));
    CHECK(69,ask(fd,0x0c03,0));
    /* A byte at a time. */
    static const unsigned char rd[4]={0x01,0x09,0x10,0x00};
    for(unsigned i=0;i<4;i++) { CHECK(70,!put(fd,rd+i,1)); if(i<3) CHECK(71,quiet(fd)); }
    CHECK(72,complete(fd,0x1009,0,6) && same(ev+6,addr,6));
    /* Two commands in one write: two answers, in order. */
    static const unsigned char two[8]={0x01,0x03,0x0c,0x00,0x01,0x01,0x10,0x00};
    CHECK(73,!put(fd,two,8) && complete(fd,0x0c03,0,0) && complete(fd,0x1001,0,8));
    CHECK(74,quiet(fd));
    gclose(fd);

    /* A second open, as after the HAL's close and the stack's restart. */
    fd=gopen(DEV,O_RDWR|O_CLOEXEC);
    CHECK(80,fd>=0);
    CHECK(81,ask(fd,0x0c03,0) && quiet(fd));
    gclose(fd);
    return 0;
}
