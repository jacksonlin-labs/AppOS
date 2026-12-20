/* M3-05: the goldfish graphics devices through guest stubs and the production filter,
 * on an @boot instance (first stage's /dev), every success read back through another
 * call or another process. The host side here is the stub of this card: `opengles` a
 * loopback, `refcount`/`GLProcessPipe` recording, and a sync host that holds every
 * wait until APPOS_GFX_SYNC_INC (what M3-06's backend will do once a GL fence passes).
 * Each CASE gets a fresh instance and makes no guest file, so all are repeatable. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,c) do { if(!(c)) return (n); } while(0)
#define MISC(minor) ((10UL<<8)|(minor))
#define AS_ALLOCATE 0xc018470aL
#define AS_DEALLOCATE 0xc008470bL
#define AS_PING 0xc028470cL
#define AS_CLAIM 0xc010470dL
#define AS_UNCLAIM 0xc008470eL
#define QUEUE_WORK 0xc0184000L
#define QUEUE_WORK_20 0xc0144000L      /* what goldfish_sync.h computes for a 20-byte struct */
#define SYNC_MERGE 0xc0303e03L
#define SYNC_FILE_INFO 0xc0383e04L
#define AREA_PHYS 0x1000000000ULL
#define HMA 5
#define BIG (1U<<20)

struct alloc_block { uint64_t size, offset, phys; };
struct as_ping { uint64_t offset, size, metadata; uint32_t resource_id, wait_fd, wait_flags, direction; };
struct claim { uint64_t offset, size; };
struct queue_work { uint64_t glsync, thread; int32_t fence; int32_t pad; };
struct merge_data { char name[32]; int32_t fd2, fence; uint32_t flags, pad; };
struct file_info { char name[32]; int32_t status; uint32_t flags, num_fences, pad; uint64_t fences; };
struct fence_info { char obj[32], driver[32]; int32_t status; uint32_t flags; uint64_t timestamp; };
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
static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static long ctl(long fd,long cmd,void *arg) { return gc(ioctl,fd,cmd,arg,0); }
static long gwrite(long fd,const void *b,long n) { return gc(write,fd,b,n,0); }
static long gread(long fd,void *b,long n) { return gc(read,fd,b,n,0); }
static long gmap(long fd,long len,long prot,long off) { return gc6(mmap,0,len,prot,MAP_SHARED,fd,off); }
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static long gfx(long op,long ref,long a,long b) { return guest_call(APPOS_NR_TEST,APPOS_TEST_GFX,op,ref,a,b,0); }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static int child_ok(long pid) {
    int status=0;long n;do n=gc(wait4,pid,&status,0,0);while(n==-EINTR);
    return n==pid && !(status&127) && !((status>>8)&255);
}
/* POLLIN within ms, as libsync's sync_wait asks: 1 ready, 0 not, or -errno. */
static long readable(long fd,long ms) {
    struct pollfd_ p={(int)fd,POLLIN,0};struct ts_ t={ms/1000,(ms%1000)*1000000};
    long r=gc6(ppoll,&p,1,&t,0,8,0);
    if(r<0) return r;
    return r==1 && (p.revents&POLLIN)?1:0;
}
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=(unsigned long)v;
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static long fd_link(long fd,char *out,long cap) {
    char path[48]="/proc/self/fd/";num(path+14,fd);
    long n=gc(readlinkat,AT_FDCWD_,path,out,cap-1);
    if(n>=0) out[n]=0;
    return n;
}
static long text(const char *path,char *out,size_t cap) {
    long fd=gopen(path,O_RDONLY|O_CLOEXEC);if(fd<0) return fd;
    size_t used=0;
    while(used<cap-1) {
        long n=gread(fd,out+used,(long)(cap-1-used));
        if(n<0) { gclose(fd);return n; }
        if(!n) break;
        used+=(size_t)n;
    }
    out[used]=0;gclose(fd);return (long)used;
}

/* qemu_pipe_open_ns: open with the caller's flags, then the whole "pipe:<name>" and its
 * NUL; no reply is read. */
static long qemu_pipe_open(const char *name) {
    long fd=gopen("/dev/goldfish_pipe_dprctd",O_RDWR|O_NONBLOCK);
    if(fd<0) return fd;
    char buf[256]="pipe:";size_t n=5+slen(name);memcpy(buf+5,name,slen(name)+1);
    long w=gwrite(fd,buf,(long)n+1);
    if(w!=(long)n+1) { gclose(fd);return w<0?w:-EIO; }
    return fd;
}
/* Read exactly n bytes from a non-blocking fd, waiting with poll. */
static long read_all(long fd,char *out,long n) {
    long got=0;
    while(got<n) {
        long r=gread(fd,out+got,n-got);
        if(r==-EAGAIN) { if(readable(fd,5000)!=1) return -ETIMEDOUT; continue; }
        if(r<=0) return r?r:-EPIPE;
        got+=r;
    }
    return got;
}

/* The nodes as the target shows them: misc 10:120/121/122, crw-rw-rw- system system,
 * and neither /dev/dri nor /dev/goldfish_pipe. */
CASE(m3_05_nodes) {
    int r=setup();if(r) return r;
    static const struct { const char *path; unsigned minor; } dev[]={
        {"/dev/goldfish_sync",120},{"/dev/goldfish_pipe_dprctd",121},{"/dev/goldfish_address_space",122},
    };
    for(unsigned i=0;i<3;i++) {
        struct stat st;
        CHECK(1+10*(int)i,!gstat(dev[i].path,&st));
        CHECK(2+10*(int)i,st.st_mode==(S_IFCHR|0666) && st.st_rdev==MISC(dev[i].minor));
        CHECK(3+10*(int)i,st.st_uid==1000 && st.st_gid==1000);
        long fd=gopen(dev[i].path,O_RDWR|O_CLOEXEC);CHECK(4+10*(int)i,fd>=0);
        struct stat fs;
        CHECK(5+10*(int)i,!gc(fstat,fd,&fs,0,0) && fs.st_mode==st.st_mode && fs.st_rdev==st.st_rdev);
        CHECK(6+10*(int)i,!gclose(fd));
    }
    struct stat st;
    CHECK(40,gstat("/dev/dri",&st)==-ENOENT);
    CHECK(41,gstat("/dev/dri/renderD128",&st)==-ENOENT);
    CHECK(42,gstat("/dev/goldfish_pipe",&st)==-ENOENT);
    CHECK(43,gopen("/dev/goldfish_pipe",O_RDWR)==-ENOENT);
    return 0;
}

/* qemu_pipe_open("opengles") and QemuPipeStream's first bytes; the loopback reads back
 * what was written, in order, and the service saw it all. */
CASE(m3_05_pipe_opengles) {
    int r=setup();if(r) return r;
    long fd=qemu_pipe_open("opengles");CHECK(1,fd>=0);
    long ref=shim_vfd_ref(fd);CHECK(2,ref!=0);
    char b[64];
    CHECK(3,gread(fd,b,sizeof(b))==-EAGAIN);              /* nothing yet, and O_NONBLOCK */
    CHECK(4,gfx(APPOS_GFX_PIPE_STAT,ref,0,0)==1);
    char name[32]={0};
    CHECK(5,gfx(APPOS_GFX_PIPE_NAME,ref,(long)name,sizeof(name))==8 && same(name,"opengles",8));
    static const char flags[4]={0,0,0,0};                   /* clientFlags */
    CHECK(6,gwrite(fd,flags,4)==4);
    static const char cmd[12]={0x10,0x27,0,0,12,0,0,0,1,2,3,4};   /* rcGetRendererVersion-shaped */
    CHECK(7,gwrite(fd,cmd,12)==12);
    CHECK(8,read_all(fd,b,16)==16 && same(b,flags,4) && same(b+4,cmd,12));
    CHECK(9,gfx(APPOS_GFX_PIPE_STAT,ref,1,0)==16);
    CHECK(10,gread(fd,b,sizeof(b))==-EAGAIN);
    /* The name may come in pieces, and the first bytes may ride with it. */
    long two=gopen("/dev/goldfish_pipe_dprctd",O_RDWR|O_NONBLOCK);CHECK(11,two>=0);
    long ref2=shim_vfd_ref(two);
    CHECK(12,gwrite(two,"pip",3)==3 && gfx(APPOS_GFX_PIPE_STAT,ref2,0,0)==0);
    CHECK(13,gwrite(two,"e:opengles\0hi",13)==13);
    CHECK(14,read_all(two,b,2)==2 && same(b,"hi",2) && gfx(APPOS_GFX_PIPE_STAT,ref2,0,0)==1);
    /* Two connections are two streams. */
    CHECK(15,gwrite(fd,"A",1)==1 && gwrite(two,"B",1)==1);
    CHECK(16,read_all(two,b,1)==1 && b[0]=='B' && read_all(fd,b,1)==1 && b[0]=='A');
    CHECK(17,!gclose(two));
    CHECK(18,!gclose(fd));
    return 0;
}

/* More than any socket holds, both ways: what the guest cannot take yet waits in the
 * service and comes out in order as it reads. */
CASE(m3_05_pipe_bulk) {
    int r=setup();if(r) return r;
    long fd=qemu_pipe_open("opengles");CHECK(1,fd>=0);
    long ref=shim_vfd_ref(fd);
    static char out[BIG],in[BIG];
    for(unsigned i=0;i<BIG;i++) out[i]=(char)(i*7+(i>>9));
    long sent=0,got=0;
    while(got<BIG) {
        if(sent<BIG) {
            long w=gwrite(fd,out+sent,BIG-sent>65536?65536:BIG-sent);
            if(w>0) sent+=w; else CHECK(2,w==-EAGAIN);
        }
        long n=gread(fd,in+got,BIG-got);
        if(n>0) got+=n;
        else {
            CHECK(3,n==-EAGAIN);
            /* Writing first lets the echo pile up past the socket: the queue holds it. */
            if(sent==BIG) CHECK(4,readable(fd,5000)==1);
        }
    }
    CHECK(5,same(out,in,BIG));
    CHECK(6,gfx(APPOS_GFX_PIPE_STAT,ref,1,0)==BIG);
    CHECK(7,gfx(APPOS_GFX_PIPE_STAT,ref,2,0)==0 && gfx(APPOS_GFX_PIPE_STAT,ref,3,0)==0);
    /* Now write it all before reading any. */
    sent=0;got=0;
    while(sent<BIG) {
        long w=gwrite(fd,out+sent,BIG-sent);
        if(w>0) sent+=w;
        else { CHECK(8,w==-EAGAIN);
            long n=gread(fd,in+got,BIG-got);if(n>0) got+=n; }
    }
    CHECK(9,read_all(fd,in+got,BIG-got)==BIG-got && same(out,in,BIG));
    CHECK(10,gfx(APPOS_GFX_PIPE_STAT,ref,2,0)==0);
    return (int)gclose(fd);
}

/* The other names the image uses record what they get; a name nobody serves is
 * refused, which the guest reads as EOF. */
CASE(m3_05_pipe_services) {
    int r=setup();if(r) return r;
    long rc=qemu_pipe_open("refcount");CHECK(1,rc>=0);
    long ref=shim_vfd_ref(rc);
    static const char handle[4]={(char)0xa1,0,0,0};
    CHECK(2,gwrite(rc,handle,4)==4);
    char rec[16]={0};
    CHECK(3,gfx(APPOS_GFX_PIPE_RECORD,ref,(long)rec,sizeof(rec))==4 && same(rec,handle,4));
    char b[8];
    CHECK(4,gread(rc,b,sizeof(b))==-EAGAIN);
    long gp=qemu_pipe_open("GLProcessPipe");CHECK(5,gp>=0);
    int32_t confirm=100;CHECK(6,gwrite(gp,&confirm,4)==4);
    long gref=shim_vfd_ref(gp);int32_t seen=0;
    CHECK(7,gfx(APPOS_GFX_PIPE_RECORD,gref,(long)&seen,4)==4 && seen==100);
    char name[32]={0};
    CHECK(8,gfx(APPOS_GFX_PIPE_NAME,gref,(long)name,sizeof(name))==13 && same(name,"GLProcessPipe",13));
    /* The loopback has no record. */
    long gl=qemu_pipe_open("opengles");CHECK(9,gl>=0);
    CHECK(10,gfx(APPOS_GFX_PIPE_RECORD,shim_vfd_ref(gl),(long)rec,sizeof(rec))==-ENODATA);
    long no=qemu_pipe_open("nosuch");CHECK(11,no>=0);    /* the write cannot say no: a stream */
    long nref=shim_vfd_ref(no);
    CHECK(12,gfx(APPOS_GFX_PIPE_STAT,nref,0,0)==2);
    CHECK(13,readable(no,5000)==1 && gread(no,b,sizeof(b))==0);
    CHECK(14,gwrite(no,"x",1)==1);                           /* still no SIGPIPE */
    long bare=gopen("/dev/goldfish_pipe_dprctd",O_RDWR|O_NONBLOCK);CHECK(15,bare>=0);
    CHECK(16,gwrite(bare,"opengles",9)==9 && gfx(APPOS_GFX_PIPE_STAT,shim_vfd_ref(bare),0,0)==2);
    CHECK(17,ctl(rc,0x1234,0)==-ENOTTY);
    gclose(bare);gclose(no);gclose(gl);gclose(gp);
    return (int)gclose(rc);
}

/* gralloc's HostMemoryAllocator path: PING sets the subdevice, ALLOCATE, PING allocate,
 * mmap(PROT_WRITE, MAP_SHARED) at the block's offset. Another process that claims the
 * offset maps the same memory; DEALLOCATE takes it back. */
CASE(m3_05_address_space) {
    int r=setup();if(r) return r;
    long fd=gopen("/dev/goldfish_address_space",O_RDWR|O_CLOEXEC);CHECK(1,fd>=0);
    long ref=shim_vfd_ref(fd);
    struct as_ping p={0};p.resource_id=sizeof(p);p.metadata=HMA;
    CHECK(2,!ctl(fd,AS_PING,&p) && (p.metadata==0 || p.metadata==HMA));
    CHECK(3,gfx(APPOS_GFX_AS_STAT,ref,0,0)==HMA);
    struct alloc_block a={5000,0,0};
    CHECK(4,!ctl(fd,AS_ALLOCATE,&a) && a.size==2*PAGE && !(a.offset&(PAGE-1)) && a.phys==AREA_PHYS+a.offset);
    uint64_t off=a.offset;
    struct as_ping q={0};q.resource_id=sizeof(q);q.offset=off;q.size=a.size;q.metadata=1;
    CHECK(5,!ctl(fd,AS_PING,&q) && q.metadata==0 && q.offset==AREA_PHYS+off);
    long m=gmap(fd,2*PAGE,PROT_READ|PROT_WRITE,(long)off);CHECK(6,!bad(m));
    volatile char *mem=(void *)m;
    for(unsigned i=0;i<2*PAGE;i+=PAGE) mem[i+1]=(char)(0x40+i/PAGE);
    CHECK(7,gmap(fd,PAGE,PROT_READ,(long)(off+2*PAGE))==-EPERM);   /* past the block */
    CHECK(8,gmap(fd,3*PAGE,PROT_READ,(long)off)==-EPERM);
    static char maps[65536];long n=text("/proc/self/maps",maps,sizeof(maps));
    CHECK(9,n>0 && has(maps,(size_t)n,"/dev/goldfish_address_space"));
    long pid=gfork();CHECK(10,pid>=0);
    if(!pid) {
        /* Its own open: nothing is its own until it claims. */
        long other=gopen("/dev/goldfish_address_space",O_RDWR);if(other<0) die(20);
        if(gmap(other,2*PAGE,PROT_READ|PROT_WRITE,(long)off)!=-EPERM) die(21);
        struct claim c={off,2*PAGE};
        if(ctl(other,AS_CLAIM,&c)) die(22);
        if(ctl(other,AS_CLAIM,&c)!=-EINVAL) die(23);
        long cm=gmap(other,2*PAGE,PROT_READ|PROT_WRITE,(long)off);if(bad(cm)) die(24);
        volatile char *cmem=(void *)cm;
        if(cmem[1]!=0x40 || cmem[PAGE+1]!=0x41) die(25);
        cmem[2]=0x55;
        /* The fd it inherited is the parent's open file: its blocks are mine too. */
        long im=gmap(fd,PAGE,PROT_READ,(long)off);if(bad(im) || ((volatile char *)im)[2]!=0x55) die(26);
        uint64_t o=off;
        if(ctl(other,AS_UNCLAIM,&o) || ctl(other,AS_UNCLAIM,&o)!=-ENXIO) die(27);
        die(0);
    }
    CHECK(11,child_ok(pid));
    CHECK(12,mem[2]==0x55);
    CHECK(13,ctl(fd,AS_DEALLOCATE,&off)==0 && ctl(fd,AS_DEALLOCATE,&off)==-ENXIO);
    CHECK(14,gmap(fd,PAGE,PROT_READ,(long)off)==-EPERM);
    CHECK(15,gfx(APPOS_GFX_AS_STAT,ref,1,0)==0);
    struct alloc_block again={PAGE,0,0};
    CHECK(16,!ctl(fd,AS_ALLOCATE,&again) && again.offset==off && again.size==PAGE);   /* first fit */
    long fresh=gmap(fd,PAGE,PROT_READ,(long)off);CHECK(17,!bad(fresh) && ((volatile char *)fresh)[1]==0);
    struct alloc_block zero={0,0,0};
    CHECK(18,ctl(fd,AS_ALLOCATE,&zero)==-EINVAL && ctl(fd,AS_ALLOCATE,(void *)8)==-EFAULT);
    CHECK(19,ctl(fd,0xc0084799L,&off)==-ENOTTY);
    /* The last close gives its blocks back. */
    long two=gopen("/dev/goldfish_address_space",O_RDWR);CHECK(20,two>=0);
    struct alloc_block b={PAGE,0,0};CHECK(21,!ctl(two,AS_ALLOCATE,&b) && b.offset==off+PAGE);
    CHECK(22,!gclose(two));
    /* Last close is the service seeing the socket's EOF (M2-15), so it lands a moment
     * after close returns: within the deadline the block is back, first fit finds it. */
    int back=0;
    for(int i=0;i<500 && !back;i++) {
        struct alloc_block c={PAGE,0,0};CHECK(23,!ctl(fd,AS_ALLOCATE,&c));
        if(c.offset==off+PAGE) back=1;
        else {
            CHECK(24,!ctl(fd,AS_DEALLOCATE,&c.offset));
            struct ts_ t={0,10000000};gc(nanosleep,&t,0,0,0);
        }
    }
    CHECK(25,back);
    return (int)gclose(fd);
}

/* goldfish_sync_queue_work as the library does it: the 20-byte cmd first, ENOTTY, then
 * the 64-bit kernel's. The fence is a sync_file that poll finds unready until the host
 * moves the timeline, and ready after. */
CASE(m3_05_sync) {
    int r=setup();if(r) return r;
    long dev=gopen("/dev/goldfish_sync",O_RDWR);CHECK(1,dev>=0);
    long ref=shim_vfd_ref(dev);
    struct queue_work w={0x1234,0x5678,-1,0};
    long cmd=QUEUE_WORK_20;
    long e=ctl(dev,cmd,&w);
    CHECK(2,e==-ENOTTY && w.fence==-1);
    cmd=QUEUE_WORK;
    CHECK(3,!ctl(dev,cmd,&w) && w.fence>=0);
    long fence=w.fence;
    char link[64];CHECK(4,fd_link(fence,link,sizeof(link))>0 && same(link,"anon_inode:sync_file",21));
    CHECK(5,gc(fcntl,fence,F_GETFD,0,0)==FD_CLOEXEC);
    CHECK(6,gfx(APPOS_GFX_SYNC_STAT,ref,2,0)==1 && gfx(APPOS_GFX_SYNC_STAT,ref,3,0)==0x1234 && gfx(APPOS_GFX_SYNC_STAT,ref,4,0)==0x5678);
    CHECK(7,gfx(APPOS_GFX_SYNC_STAT,ref,1,0)==1 && gfx(APPOS_GFX_SYNC_STAT,ref,0,0)==0);
    CHECK(8,readable(fence,50)==0);
    long fref=shim_vfd_ref(fence);
    CHECK(9,gfx(APPOS_GFX_FENCE_STATUS,fref,0,0)==0);
    struct file_info fi={0};
    CHECK(10,!ctl(fence,SYNC_FILE_INFO,&fi) && fi.status==0 && fi.num_fences==1 && has(fi.name,32,"goldfish_sync"));
    CHECK(11,gfx(APPOS_GFX_SYNC_INC,ref,1,0)==1);
    CHECK(12,readable(fence,5000)==1);
    CHECK(13,gfx(APPOS_GFX_FENCE_STATUS,fref,0,0)==1);
    struct fence_info info[1];
    fi=(struct file_info){0};fi.num_fences=1;fi.fences=(uint64_t)(unsigned long)info;
    CHECK(14,!ctl(fence,SYNC_FILE_INFO,&fi) && fi.status==1 && fi.num_fences==1);
    CHECK(15,info[0].status==1 && info[0].timestamp!=0 && same(info[0].driver,"goldfish_sync",14));
    fi.flags=1;CHECK(16,ctl(fence,SYNC_FILE_INFO,&fi)==-EINVAL);
    CHECK(17,ctl(fence,0x1234,0)==-ENOTTY);
    /* A fork child polls the same fence. */
    long pid=gfork();CHECK(18,pid>=0);
    if(!pid) die(readable(fence,1000)==1?0:30);
    CHECK(19,child_ok(pid));
    CHECK(20,!gclose(fence));
    /* The next work is the next point: the old inc does not cover it. */
    CHECK(21,!ctl(dev,cmd,&w) && w.fence>=0 && readable(w.fence,50)==0);
    CHECK(22,gfx(APPOS_GFX_SYNC_STAT,ref,1,0)==2);
    CHECK(23,gfx(APPOS_GFX_SYNC_INC,ref,1,0)==2 && readable(w.fence,5000)==1);
    gclose(w.fence);
    return (int)gclose(dev);
}

/* SYNC_IOC_MERGE across two timelines: ready only when both are; FILE_INFO lists both
 * and wants room for both; one per context when both fences are on one timeline. */
CASE(m3_05_sync_merge) {
    int r=setup();if(r) return r;
    long d1=gopen("/dev/goldfish_sync",O_RDWR),d2=gopen("/dev/goldfish_sync",O_RDWR);
    CHECK(1,d1>=0 && d2>=0);
    long r1=shim_vfd_ref(d1),r2=shim_vfd_ref(d2);
    struct queue_work a={1,1,-1,0},b={2,2,-1,0},c={3,3,-1,0};
    CHECK(2,!ctl(d1,QUEUE_WORK,&a) && !ctl(d2,QUEUE_WORK,&b) && !ctl(d1,QUEUE_WORK,&c));
    struct merge_data m={0};memcpy(m.name,"m3_05_merge",12);m.fd2=b.fence;m.fence=-1;
    CHECK(3,!ctl(a.fence,SYNC_MERGE,&m) && m.fence>=0);
    long ab=m.fence;
    struct fence_info info[2];
    struct file_info fi={0};fi.num_fences=1;fi.fences=(uint64_t)(unsigned long)info;
    CHECK(4,ctl(ab,SYNC_FILE_INFO,&fi)==-EINVAL);
    fi.num_fences=2;
    CHECK(5,!ctl(ab,SYNC_FILE_INFO,&fi) && fi.num_fences==2 && fi.status==0 && same(fi.name,"m3_05_merge",12));
    CHECK(6,readable(ab,50)==0);
    CHECK(7,gfx(APPOS_GFX_SYNC_INC,r1,1,0)==1 && readable(a.fence,5000)==1);
    CHECK(8,readable(ab,50)==0);
    CHECK(9,gfx(APPOS_GFX_SYNC_INC,r2,1,0)==1 && readable(ab,5000)==1);
    CHECK(10,!ctl(ab,SYNC_FILE_INFO,&fi) && fi.status==1 && info[0].status==1 && info[1].status==1);
    /* Same timeline: the later point stands for both. */
    struct merge_data s={0};s.fd2=c.fence;s.fence=-1;
    CHECK(11,!ctl(a.fence,SYNC_MERGE,&s) && s.fence>=0);
    fi=(struct file_info){0};CHECK(12,!ctl(s.fence,SYNC_FILE_INFO,&fi) && fi.num_fences==1 && fi.status==0);
    CHECK(13,readable(s.fence,50)==0);
    CHECK(14,gfx(APPOS_GFX_SYNC_INC,r1,1,0)==2 && readable(s.fence,5000)==1);
    /* fd2 that is no sync_file, and flags. */
    struct merge_data bad_fd={0};bad_fd.fd2=(int32_t)d1;
    CHECK(15,ctl(a.fence,SYNC_MERGE,&bad_fd)==-ENOENT);
    struct merge_data flagged={0};flagged.fd2=b.fence;flagged.flags=1;
    CHECK(16,ctl(a.fence,SYNC_MERGE,&flagged)==-EINVAL);
    gclose(s.fence);gclose(ab);gclose(a.fence);gclose(b.fence);gclose(c.fence);
    gclose(d2);return (int)gclose(d1);
}
