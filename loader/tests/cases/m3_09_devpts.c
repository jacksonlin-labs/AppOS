/* M3-09: devpts and /dev/ptmx. m3_09_host asks the host itself, before any shim, what
 * an untrusted_app may do with its ptmx: the card's decision between mapping the host's
 * ptys and writing pty objects of our own rests on it (mapping: proto.h, devpts). The
 * other cases are guest stubs under the production filter on an @boot instance, every
 * success read back through another call. m3_09_boot runs the real init (device only:
 * the x86_64 fixture has no init) as far as servicemanager and looks at what
 * update_linker_config left. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define TCGETS_ 0x5401UL
#define TCSETS_ 0x5402UL
#define TIOCGWINSZ_ 0x5413UL
#define TIOCSWINSZ_ 0x5414UL
#define TIOCGPTN_ 0x80045430UL
#define TIOCSPTLCK_ 0x40045431UL
#define TIOCGPTPEER_ 0x5441UL
#define DEVPTS_MAGIC 0x1cd1UL
#define DT_CHR_ 2
#define ECHO_ 0x8U
#define ICANON_ 0x2U
#define BOOT_CAP (1U<<20)
#define BOOT_NS 40000000000ULL
#define SMALL_NS 15000000000ULL

struct termios_ { uint32_t iflag, oflag, cflag, lflag; uint8_t line, cc[19]; };
struct winsize_ { uint16_t row, col, xpixel, ypixel; };

static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
/* One observation as an info line: name and value. */
static void seen(const char *check,const char *what,long v) {
    char line[256],*o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"");o=cat(o,what);
    o=cat(o,"\":");o=num(o,v);o=cat(o,"}}\n");
    writeall(1,line,(size_t)(o-line));
}
static char *ptsname(char *buf,long n) { char *o=cat(buf,"/dev/pts/");num(o,n);return buf; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}

/* The host's ptmx, as the App's own process sees it. Every step is recorded; the
 * case passes when the whole loop works, which is what mapping the host's ptys needs.
 * Listing /dev/pts is the one thing the host refuses (EACCES on both devices). */
CASE(m3_09_host) {
    const char *k="m3_09_host";
    long m=s3(openat,AT_FDCWD_,"/dev/ptmx",O_RDWR|O_NOCTTY|O_CLOEXEC);
    seen(k,"open_ptmx",m);
    CHECK(1,m>=0);
    unsigned n=~0U;
    long r=s3(ioctl,m,TIOCGPTN_,&n);seen(k,"tiocgptn",r?r:(long)n);
    CHECK(2,!r);
    int unlock=0;r=s3(ioctl,m,TIOCSPTLCK_,&unlock);seen(k,"tiocsptlck",r);
    CHECK(3,!r);
    char path[32];ptsname(path,n);
    struct stat st;
    r=s4(newfstatat,AT_FDCWD_,path,&st,0);seen(k,"stat_pts",r);
    if(!r) { seen(k,"pts_uid",st.st_uid);seen(k,"pts_gid",st.st_gid);seen(k,"pts_mode",st.st_mode);seen(k,"pts_rdev",(long)st.st_rdev); }
    r=s4(newfstatat,AT_FDCWD_,"/dev/pts",&st,0);seen(k,"stat_dir",r);
    if(!r) seen(k,"dir_mode",st.st_mode);
    long d=s3(openat,AT_FDCWD_,"/dev/pts",O_RDONLY|O_DIRECTORY|O_CLOEXEC);seen(k,"open_dir",d);
    if(d>=0) { char b[2048];seen(k,"getdents",s3(getdents64,d,b,sizeof(b)));s1(close,d); }
    struct { long type, bsize; uint64_t blocks, bfree, bavail, files, ffree; int fsid[2]; long namelen, frsize, flags, spare[4]; } sf;
    r=s2(statfs,"/dev/pts",&sf);seen(k,"statfs",r?r:sf.type);
    long s=s3(openat,AT_FDCWD_,path,O_RDWR|O_NOCTTY|O_CLOEXEC);seen(k,"open_pts",s);
    long peer=s3(ioctl,m,TIOCGPTPEER_,O_RDWR|O_NOCTTY|O_CLOEXEC);seen(k,"tiocgptpeer",peer);
    if(peer>=0) s1(close,peer);
    CHECK(4,s>=0);
    struct termios_ t;
    r=s3(ioctl,s,TCGETS_,&t);seen(k,"tcgets",r);
    CHECK(5,!r);
    t.lflag&=~ECHO_;
    r=s3(ioctl,s,TCSETS_,&t);seen(k,"tcsets",r);
    struct winsize_ w={24,80,0,0},w2={0,0,0,0};
    r=s3(ioctl,m,TIOCSWINSZ_,&w);seen(k,"tiocswinsz",r);
    r=s3(ioctl,s,TIOCGWINSZ_,&w2);seen(k,"tiocgwinsz",r?r:w2.col);
    CHECK(6,!r && w2.col==80);
    r=s3(write,m,"hi\n",3);seen(k,"write_master",r);
    char b[16];
    r=s3(read,s,b,sizeof(b));seen(k,"read_slave",r);
    CHECK(7,r==3);
    r=s3(write,s,"ok\n",3);seen(k,"write_slave",r);
    r=0;
    uint64_t deadline=now()+2000000000ULL;
    while(r<3) {
        uint64_t t=now();if(t>=deadline) break;
        uint64_t left=deadline-t;
        struct pollfd ready={(int)m,POLLIN,0};
        struct timespec wait={(long)(left/1000000000ULL),(long)(left%1000000000ULL)};
        long k=s5(ppoll,&ready,1,&wait,0,0);
        if(k==-EINTR) continue;
        if(k<=0) break;
        k=s3(read,m,b+r,sizeof(b)-(size_t)r);
        if(k==-EINTR) continue;
        if(k<=0) break;
        r+=k;
    }
    seen(k,"read_master",r);
    CHECK(8,r>=3);
    s1(close,m);
    r=s3(read,s,b,sizeof(b));seen(k,"read_after_close",r);
    s1(close,s);
    r=s4(newfstatat,AT_FDCWD_,path,&st,0);seen(k,"stat_after",r);
    return 0;
}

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

static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY);if(f<0) return f;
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
static int file_has(const char *p,const char *want) {
    static char b[65536];long n=text(p,b,sizeof(b));return n>0 && has(b,(size_t)n,want);
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
/* posix_openpt and ptsname_r as bionic does them. */
static long openpt(char *name,unsigned *n) {
    long m=gopen("/dev/ptmx",O_RDWR|O_NOCTTY|O_CLOEXEC);
    if(m<0) return m;
    long r=gc(ioctl,m,TIOCGPTN_,n,0);
    if(r) { gclose(m);return r; }
    ptsname(name,*n);
    return m;
}
static long unlockpt(long m) { int zero=0;return gc(ioctl,m,TIOCSPTLCK_,&zero,0); }
static int isatty_(long fd) { struct termios_ t;return gc(ioctl,fd,TCGETS_,&t,0)==0; }
/* Whether the guest's listing of /dev/pts has this name, and as what. -1: no listing. */
static int listed(const char *name,unsigned char *type) {
    static char d[4096];
    long f=gopen("/dev/pts",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(f<0) return -1;
    int found=0;
    for(;;) {
        long n=gc(getdents64,f,d,sizeof(d),0);
        if(n<=0) break;
        for(long o=0;o<n;) {
            unsigned short len=*(unsigned short *)(d+o+16);
            const char *e=d+o+19;
            if(same(e,name,slen(name)+1)) { found=1;if(type) *type=(unsigned char)d[o+18]; }
            o+=len;
        }
    }
    gclose(f);
    return found;
}

/* first_stage_init's devpts and /dev/ptmx: the mount is in the table with the kernel's
 * options, the node is 5:2 for everyone, the mount says what it is to statfs. */
CASE(m3_09_mount) {
    int r=setup();if(r) return r;
    CHECK(1,file_has("/proc/mounts","devpts /dev/pts devpts rw,"));
    CHECK(2,file_has("/proc/mounts","relatime,mode=600,ptmxmode=000 0 0\n"));
    CHECK(3,file_has("/proc/self/mountinfo"," / /dev/pts rw,relatime "));
    CHECK(4,file_has("/proc/self/mountinfo"," - devpts devpts rw,"));
    struct stat st;
    CHECK(5,!gstat("/dev/ptmx",&st) && st.st_mode==(S_IFCHR|0666) && st.st_rdev==0x502);
    CHECK(6,!gstat("/dev/pts",&st) && S_ISDIR(st.st_mode));
    struct { long type, bsize; uint64_t blocks, bfree, bavail, files, ffree; int fsid[2]; long namelen, frsize, flags, spare[4]; } sf;
    CHECK(7,!gc(statfs,"/dev/pts",&sf,0,0) && (unsigned long)sf.type==DEVPTS_MAGIC);
    /* The root lists itself and ptmx: the host refuses the App its own listing. */
    unsigned char t=0;
    CHECK(8,listed("ptmx",&t)==1 && t==DT_CHR_);
    CHECK(9,listed(".",0)==1 && listed("..",0)==1);
    CHECK(10,gopen("/dev/pts",O_WRONLY|O_DIRECTORY)==-EISDIR);
    long d=gopen("/dev/pts",O_RDONLY|O_DIRECTORY);
    CHECK(11,d>=0 && !gc(fstat,d,&st,0,0) && st.st_mode==(S_IFDIR|0755) && st.st_ino==1);
    gclose(d);
    return 0;
}

/* openpt, grantpt, unlockpt, ptsname, the slave, and both ways through. */
CASE(m3_09_pty) {
    int r=setup();if(r) return r;
    char name[32];unsigned n=~0U;
    long m=openpt(name,&n);
    CHECK(1,m>=0);
    /* grantpt is bionic's no-op; what it would check is that the slave is there. */
    struct stat st;
    CHECK(2,!gstat(name,&st) && S_ISCHR(st.st_mode) && st.st_rdev==((136UL<<8)|n));
    /* Locked until unlockpt: the kernel's EIO. */
    CHECK(3,gopen(name,O_RDWR|O_NOCTTY)==-EIO);
    CHECK(4,!unlockpt(m));
    long s=gopen(name,O_RDWR|O_NOCTTY|O_CLOEXEC);
    CHECK(5,s>=0);
    /* The new pty is listed, as a character device. */
    unsigned char t=0;
    CHECK(6,listed(name+9,&t)==1 && t==DT_CHR_);
    /* isatty: both ends yes, a plain device no. */
    CHECK(7,isatty_(s) && isatty_(m));
    long z=gopen("/dev/null",O_RDWR);
    CHECK(8,z>=0 && !isatty_(z));
    gclose(z);
    /* ttyname: the fd reads back as the slave's name. */
    char self[32],link[64];char *o=cat(self,"/proc/self/fd/");num(o,s);
    long k=gc(readlinkat,AT_FDCWD_,self,link,sizeof(link)-1);
    CHECK(9,k==(long)slen(name) && same(link,name,(size_t)k));
    /* termios: raw mode set on the slave reads back at both ends. */
    struct termios_ a,b;
    CHECK(10,!gc(ioctl,s,TCGETS_,&a,0) && (a.lflag&ECHO_) && (a.lflag&ICANON_));
    a.lflag&=~(ECHO_|ICANON_);a.cc[6]=1;a.cc[5]=0;   /* VMIN 1, VTIME 0 */
    CHECK(11,!gc(ioctl,s,TCSETS_,&a,0));
    CHECK(12,!gc(ioctl,s,TCGETS_,&b,0) && !(b.lflag&(ECHO_|ICANON_)) && b.cc[6]==1);
    CHECK(13,!gc(ioctl,m,TCGETS_,&b,0) && !(b.lflag&(ECHO_|ICANON_)));
    /* Window size, set at either end, read at the other. */
    struct winsize_ w={24,80,0,0},w2={0,0,0,0};
    CHECK(14,!gc(ioctl,m,TIOCSWINSZ_,&w,0));
    CHECK(15,!gc(ioctl,s,TIOCGWINSZ_,&w2,0) && w2.row==24 && w2.col==80);
    w=(struct winsize_){50,132,0,0};
    CHECK(16,!gc(ioctl,s,TIOCSWINSZ_,&w,0));
    CHECK(17,!gc(ioctl,m,TIOCGWINSZ_,&w2,0) && w2.row==50 && w2.col==132);
    /* Both ways. */
    char buf[64];
    CHECK(18,gc(write,m,"ping",4,0)==4);
    CHECK(19,gc(read,s,buf,sizeof(buf),0)==4 && same(buf,"ping",4));
    CHECK(20,gc(write,s,"pong\n",5,0)==5);
    long got=gc(read,m,buf,sizeof(buf),0);
    CHECK(21,got==6 && same(buf,"pong\r\n",6));   /* ONLCR */
    /* The master goes: the slave reads end of file or EIO, the pty leaves devpts. */
    CHECK(22,!gclose(m));
    long e=gc(read,s,buf,sizeof(buf),0);
    CHECK(23,e==0 || e==-EIO);
    CHECK(24,gstat(name,&st)==-ENOENT);
    CHECK(25,listed(name+9,0)==0);
    gclose(s);
    return 0;
}

/* logwrapper's way: the parent keeps the master, a child in its own session opens the
 * slave by name as its stdout, and the parent reads it to the end. */
CASE(m3_09_logwrap) {
    int r=setup();if(r) return r;
    char name[32];unsigned n;
    long m=openpt(name,&n);
    CHECK(1,m>=0 && !unlockpt(m));
    long pid=gfork();
    if(!pid) {
        if(gc(setsid,0,0,0,0)<0) die(10);
        long s=gopen(name,O_RDWR|O_CLOEXEC);
        if(s<0) die(11);
        gclose(m);
        if(gc(dup3,s,1,0,0)!=1) die(12);
        gclose(s);
        if(gc(write,1,"linkerconfig ran\n",17,0)!=17) die(13);
        die(0);
    }
    CHECK(2,pid>0);
    static char out[256];size_t got=0;long k;
    for(;;) {
        k=gc(read,m,out+got,sizeof(out)-1-got,0);
        if(k==-EINTR) continue;
        if(k<=0) break;
        got+=(size_t)k;
    }
    CHECK(3,got==18 && same(out,"linkerconfig ran\r\n",18));
    CHECK(4,k==-EIO);   /* every slave closed: the master's EIO, logwrap's end */
    CHECK(5,child_code(pid)==0);
    gclose(m);
    return 0;
}

static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
struct run { size_t got; int status, killed, eof; uint64_t took_ns; };
static long run_boot(char *const *args,char *const *envp,const char *until,uint64_t limit,struct run *out) {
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
    out->got=0;out->killed=0;out->eof=0;
    uint64_t start=now(), deadline=start+limit;
    for(;;) {
        if(now()>=deadline) break;
        if(until && !out->killed && has(boot_out,out->got,until)) {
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
    size_t len=slen(t);
    for(const char *s=boot_out;*s;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s<end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,x->status);
    p=cat(p,",\"ms\":");p=num(p,(long)(x->took_ns/1000000));
    p=cat(p,",\"file\":\"");p=cat(p,extra);
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1840;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

/* A file of the instance's tmpfs mounts, from the host side: each tmpfs is
 * systems/aosp34-arm64-r04/tmpfs/<service pid>/<n>/ under the App's files, and the instance just ended
 * leaves them until the next one starts. The first <n>/<rel> found, read into data. */
static long tmpfs_find(const char *rel,char *out,size_t cap,char *data,size_t dcap) {
    static char d1[8192],d2[8192];
    long a=s3(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(a<0) return a;
    long n=s3(getdents64,a,d1,sizeof(d1));
    long found=-ENOENT;
    for(long o=0;o<n && found<0;) {
        unsigned short len=*(unsigned short *)(d1+o+16);const char *name=d1+o+19;o+=len;
        if(name[0]<'0' || name[0]>'9') continue;
        char dir[256];char *e=cat(dir,"systems/aosp34-arm64-r04/tmpfs/");cat(e,name);
        long b=s3(openat,AT_FDCWD_,dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(b<0) continue;
        long m=s3(getdents64,b,d2,sizeof(d2));
        for(long q=0;q<m && found<0;) {
            unsigned short l2=*(unsigned short *)(d2+q+16);const char *sub=d2+q+19;q+=l2;
            if(sub[0]=='.') continue;
            char path[384];e=cat(path,dir);*e++='/';e=cat(e,sub);*e++='/';cat(e,rel);
            long f=s3(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC);
            if(f<0) continue;
            size_t done=0;long k;
            while(done<dcap-1 && (k=s3(read,f,data+done,dcap-1-done))>0) done+=(size_t)k;
            data[done]=0;
            found=(long)done;
            s1(close,f);
            size_t l=slen(path);if(l>=cap) l=cap-1;memcpy(out,path,l);out[l]=0;
        }
        s1(close,b);
    }
    s1(close,a);
    return found;
}

/* The real init with ptys: logwrapper makes its pty, update_linker_config runs
 * linkerconfig, and what /linkerconfig holds is the generated configuration, not
 * early-init's "#". M3-08's way to servicemanager, cgroups and all, still holds. */
CASE(m3_09_boot) {
    if(on_x86()) return 0;
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(1,!run_boot(args,envp,"servicemanager: Starting sm instance on /dev/binder",BOOT_NS,&x));
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    static char conf[65536];char where[384]="";
    long cn=tmpfs_find("bootstrap/ld.config.txt",where,sizeof(where),conf,sizeof(conf));
    const char *gen=find("init: linkerconfig generated /linkerconfig with mounted APEX modules info");
    const char *upd=find("update_linker_config");
    note("m3_09_boot",&x,gen?gen:upd?upd:sm,where);
    /* M2-09's markers, in order. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *start=find("init: starting service 'servicemanager'...\n");
    const char *started=find("init: ... started service 'servicemanager' has pid ");
    CHECK(2,policy!=0 && second>policy);
    CHECK(3,start!=0 && start>second && started>start);
    CHECK(4,sm!=0 && sm>started);
    /* Nothing on the way was fatal; M3-08's cgroups are there for everyone. */
    CHECK(5,!before("InitFatalReboot",sm) && !before("FATAL",sm) && !before("reboot,",sm));
    CHECK(6,!before("FindController",sm));
    CHECK(7,!before("Cgroups support in kernel is not enabled",sm));
    CHECK(8,!before("Failed to setup",sm) && !before("createProcessGroup(",sm));
    static char rc[4096];
    long rn=tmpfs_find("cgroup_info/cgroup.rc",where,sizeof(where),rc,sizeof(rc));
    CHECK(9,rn>=8 && *(uint32_t *)rc==1 && *(uint32_t *)(rc+4)>=6);
    /* This card: the pty, linkerconfig, and what it left in /linkerconfig. */
    CHECK(10,!before("Cannot create parent ptty",sm) && !before("Problem with /dev/ptmx",sm));
    CHECK(11,!before("Cannot open child_ptty",sm));
    CHECK(12,!before("failed to execute linkerconfig",sm));
    CHECK(13,gen!=0 && gen>second && gen<start);
    CHECK(14,cn>2 && has(conf,(size_t)cn,"dir.system = /system/bin/\n"));
    CHECK(15,has(conf,(size_t)cn,"namespace.default."));
    static char lib[8192];
    CHECK(16,tmpfs_find("bootstrap/apex.libraries.config.txt",where,sizeof(where),lib,sizeof(lib))>0);
    CHECK(30,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
