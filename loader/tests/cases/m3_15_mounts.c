/* M3-15: a mount table's change notification, as fs/proc_namespace.c's mounts_poll gives
 * it. An open /proc/mounts or mountinfo is always readable, and reports EPOLLPRI|EPOLLERR
 * once for each change of the namespace it shows since its open or since the last poll
 * that reported one; epoll and poll both; another namespace's mounts are not its; a read
 * from offset 0 shows the table as it is now. m3_15_boot: the real init's MountHandler
 * sees the mounts and sets dev.mnt.*, as on the reference AVD; earlier markers hold. */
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

#define BOOT_CAP (1U<<21)
#define BOOT_NS 120000000000ULL
#define SMALL_NS 15000000000ULL
#define MS_REC_ (1UL<<14)
#define MS_PRIVATE_ (1UL<<18)
#define MS_SHARED_ (1UL<<20)
#define MS_REMOUNT_ 32UL
#define MS_RDONLY_ 1UL
#define EPOLLIN_ 0x001U
#define EPOLLPRI_ 0x002U
#define EPOLLERR_ 0x008U
#define EPOLLRDNORM_ 0x040U
#define EPOLLONESHOT_ (1U<<30)
#define CLONE_NEWNS_ 0x00020000L

/* The UAPI epoll_event: packed on x86_64 only. */
struct ev {
    uint32_t events;
    uint64_t data;
}
#ifdef __x86_64__
__attribute__((packed))
#endif
;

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

static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?(unsigned long)-v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
static long gmount(const char *source,const char *target,const char *type,unsigned long flags) {
    return gc(mount,source,target,type,flags);
}
static long gumount(const char *target) { return gc(umount2,target,0,0,0); }
static int dir_at(const char *p) {
    long r=gc(mkdirat,AT_FDCWD_,p,0755,0);return r==0 || r==-EEXIST;
}
/* What an open table shows now: rewind, then read to the end, as getline after rewind. */
static char seen[65536];
static long reread(long f) {
    if(gc(lseek,f,0,0,0)!=0) return -1;
    size_t done=0;
    for(;;) {
        long n=gc(read,f,seen+done,sizeof(seen)-1-done,0);
        if(n<0) return n;
        if(!n) break;
        done+=(size_t)n;
    }
    seen[done]=0;
    return (long)done;
}
static int shows(long f,const char *row) { long n=reread(f);return n>0 && has(seen,(size_t)n,row); }
/* epoll_wait, as bionic issues it: no mask. */
static long ewait(long ep,struct ev *out,int max,int ms) { return gc6(epoll_pwait,ep,out,max,ms,0,8); }
static long pwait(struct pollfd *p,unsigned n,long ms) {
    struct timespec t={ms/1000,(ms%1000)*1000000};
    return gc6(ppoll,p,n,ms<0?0:&t,0,8,0);
}
static long nap(long ms) { struct timespec t={ms/1000,(ms%1000)*1000000};return s2(nanosleep,&t,0); }

#define ROW_A "tmpfs /mnt/m3_15a tmpfs "
#define ROW_B "tmpfs /mnt/m3_15b tmpfs "

/* epoll: the event per change, consumed by the wait that reports it; EPOLLIN when asked;
 * a propagation change is none; a mount in another process of the namespace wakes a
 * waiter; DEL stops it. */
CASE(m3_15_mounts_epoll) {
    int r=setup();if(r) return r;
    CHECK(1,dir_at("/mnt/m3_15a") && dir_at("/mnt/m3_15b"));
    long f=gopen("/proc/mounts",O_RDONLY|O_CLOEXEC);CHECK(2,f>=0);
    long m=gopen("/proc/self/mountinfo",O_RDONLY|O_CLOEXEC);CHECK(3,m>=0);
    long ep=gc(epoll_create1,O_CLOEXEC,0,0,0);CHECK(4,ep>=0);
    struct ev e={EPOLLPRI_|EPOLLERR_,111};
    CHECK(5,!gc(epoll_ctl,ep,1,f,&e));
    e.data=222;CHECK(6,!gc(epoll_ctl,ep,1,m,&e));
    CHECK(7,gc(epoll_ctl,ep,1,f,&e)==-EEXIST);
    struct ev got[4];
    /* Nothing changed since the open. */
    CHECK(8,ewait(ep,got,4,0)==0);
    CHECK(9,!shows(f,ROW_A));
    /* A mount: both tables, once each. */
    CHECK(10,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    long n=ewait(ep,got,4,1000);CHECK(11,n==2);
    CHECK(12,got[0].events==(EPOLLPRI_|EPOLLERR_) && got[1].events==(EPOLLPRI_|EPOLLERR_));
    CHECK(13,(got[0].data==111 && got[1].data==222) || (got[0].data==222 && got[1].data==111));
    CHECK(14,ewait(ep,got,4,0)==0);
    /* The rewind reads the new table: the mount is there. */
    CHECK(15,shows(f,ROW_A) && shows(m," /mnt/m3_15a "));
    /* Reading does not make an event. */
    CHECK(16,ewait(ep,got,4,0)==0);
    /* Two changes before a wait: one event. */
    CHECK(17,!gmount("tmpfs","/mnt/m3_15b","tmpfs",0) && !gumount("/mnt/m3_15b"));
    CHECK(18,ewait(ep,got,4,0)==2 && ewait(ep,got,4,0)==0);
    /* A umount is one too, and the table loses the row. */
    CHECK(19,!gumount("/mnt/m3_15a"));
    CHECK(20,ewait(ep,got,4,1000)==2);
    CHECK(21,!shows(f,ROW_A));
    /* A remount is one; MS_SHARED alone changes no row of /proc/mounts and is none. */
    CHECK(22,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0) && ewait(ep,got,4,0)==2);
    CHECK(23,!gmount(0,"/mnt/m3_15a",0,MS_REMOUNT_|MS_RDONLY_) && ewait(ep,got,4,0)==2);
    CHECK(24,!gmount(0,"/mnt/m3_15a",0,MS_SHARED_) && ewait(ep,got,4,0)==0);
    /* EPOLLIN asked: always ready, as a regular file; with an event, all three. */
    e.events=EPOLLIN_|EPOLLPRI_;e.data=333;
    CHECK(25,!gc(epoll_ctl,ep,3,f,&e));            /* EPOLL_CTL_MOD */
    n=ewait(ep,got,4,0);CHECK(26,n==1 && got[0].events==EPOLLIN_ && got[0].data==333);
    CHECK(27,ewait(ep,got,4,0)==1);
    CHECK(28,!gumount("/mnt/m3_15a"));
    n=ewait(ep,got,4,0);CHECK(29,n==2);
    for(long i=0;i<n;i++) {
        if(got[i].data==333) CHECK(30,got[i].events==(EPOLLIN_|EPOLLPRI_|EPOLLERR_));
        else CHECK(31,got[i].data==222 && got[i].events==(EPOLLPRI_|EPOLLERR_));
    }
    /* Not asked for EPOLLPRI: the event is still taken, EPOLLERR shows it. */
    e.events=0;e.data=444;
    CHECK(32,!gc(epoll_ctl,ep,3,f,&e));
    CHECK(33,ewait(ep,got,4,0)==0);
    CHECK(34,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    n=ewait(ep,got,4,0);CHECK(35,n==2);
    for(long i=0;i<n;i++) if(got[i].data==444) CHECK(36,got[i].events==EPOLLERR_);
    /* A waiter sleeps until another process of the namespace mounts. */
    e.events=EPOLLPRI_|EPOLLERR_;e.data=111;
    CHECK(37,!gc(epoll_ctl,ep,3,f,&e));
    long pid=gfork();CHECK(38,pid>=0);
    if(!pid) { nap(200);die(gumount("/mnt/m3_15a")?1:0); }
    n=ewait(ep,got,4,5000);
    CHECK(39,n>=1 && (got[0].events&(EPOLLPRI_|EPOLLERR_))==(EPOLLPRI_|EPOLLERR_));
    CHECK(40,!child_code(pid));
    ewait(ep,got,4,0);
    /* A one-shot registration: reported once, then nothing until re-armed. */
    e.events=EPOLLPRI_|EPOLLONESHOT_;
    CHECK(41,!gc(epoll_ctl,ep,3,f,&e) && !gc(epoll_ctl,ep,2,m,0));   /* DEL m */
    CHECK(42,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    n=ewait(ep,got,4,0);CHECK(43,n==1 && got[0].events==(EPOLLPRI_|EPOLLERR_) && got[0].data==111);
    CHECK(44,!gumount("/mnt/m3_15a") && ewait(ep,got,4,0)==0);
    CHECK(45,!gc(epoll_ctl,ep,3,f,&e) && ewait(ep,got,4,0)==1);
    /* DEL: no more events. */
    CHECK(46,!gc(epoll_ctl,ep,2,f,0));
    CHECK(47,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0) && ewait(ep,got,4,0)==0 && !gumount("/mnt/m3_15a"));
    /* A closed table goes from the set with its file; a new one is added afresh. */
    gclose(m);
    long g=gopen("/proc/mounts",O_RDONLY|O_CLOEXEC);CHECK(48,g>=0);
    e.events=EPOLLPRI_;e.data=555;CHECK(49,!gc(epoll_ctl,ep,1,g,&e));
    CHECK(50,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    n=ewait(ep,got,4,0);CHECK(51,n==1 && got[0].data==555 && got[0].events==(EPOLLPRI_|EPOLLERR_));
    CHECK(52,!gumount("/mnt/m3_15a"));
    gclose(g);gclose(f);gclose(ep);
    return 0;
}

/* poll: the same bits through ppoll, among other fds. */
CASE(m3_15_mounts_poll) {
    int r=setup();if(r) return r;
    CHECK(1,dir_at("/mnt/m3_15a"));
    long f=gopen("/proc/mounts",O_RDONLY|O_CLOEXEC);CHECK(2,f>=0);
    int pp[2];CHECK(3,!gc(pipe2,pp,O_CLOEXEC,0,0));
    struct pollfd p[2]={{pp[0],POLLIN,0},{(int)f,POLLPRI,0}};
    CHECK(4,pwait(p,2,0)==0 && p[0].revents==0 && p[1].revents==0);
    CHECK(5,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    CHECK(6,pwait(p,2,1000)==1 && p[1].revents==(POLLPRI|POLLERR) && p[0].revents==0);
    CHECK(7,p[1].events==POLLPRI && p[1].fd==(int)f);
    CHECK(8,pwait(p,2,0)==0);
    CHECK(9,shows(f,ROW_A));
    /* Another fd ready and no event: only that one. */
    CHECK(10,gc(write,pp[1],"x",1,0)==1);
    CHECK(11,pwait(p,2,0)==1 && p[0].revents==POLLIN && p[1].revents==0);
    char x;CHECK(12,gc(read,pp[0],&x,1,0)==1);
    /* POLLIN asked: ready at once; an event adds POLLERR, POLLPRI only when asked. */
    p[1].events=POLLIN;
    CHECK(13,pwait(p,2,-1)==1 && p[1].revents==POLLIN);
    CHECK(14,!gumount("/mnt/m3_15a"));
    CHECK(15,pwait(p,2,0)==1 && p[1].revents==(POLLIN|POLLERR));
    p[1].events=POLLIN|POLLPRI|POLLRDNORM;
    CHECK(16,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    CHECK(17,pwait(p,2,0)==1 && p[1].revents==(POLLIN|POLLPRI|POLLERR|POLLRDNORM));
    /* A sleeper wakes for a mount by another process. */
    p[1].events=POLLPRI;
    long pid=gfork();CHECK(18,pid>=0);
    if(!pid) { nap(200);die(gumount("/mnt/m3_15a")?1:0); }
    CHECK(19,pwait(p,2,5000)==1 && p[1].revents==(POLLPRI|POLLERR));
    CHECK(20,!child_code(pid));
    /* The same table twice in one poll: the first takes the event. */
    struct pollfd q[2]={{(int)f,POLLPRI,0},{(int)f,POLLPRI,0}};
    CHECK(21,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    CHECK(22,pwait(q,2,0)==1 && q[0].revents==(POLLPRI|POLLERR) && q[1].revents==0);
    CHECK(23,!gumount("/mnt/m3_15a"));
    gclose(pp[0]);gclose(pp[1]);gclose(f);
    return 0;
}

/* /sys/block itself lists the instance's block devices: MountHandler's GetRootDisk walks
 * it to find a partition's disk. */
CASE(m3_15_sys_block) {
    int r=setup();if(r) return r;
    long d=gopen("/sys/block",O_RDONLY|O_DIRECTORY|O_CLOEXEC);CHECK(1,d>=0);
    static char b[8192];long n=gc(getdents64,d,b,sizeof(b),0);gclose(d);CHECK(2,n>0);
    int zram=0;
    for(long o=0;o<n;) {
        unsigned short len=*(unsigned short *)(b+o+16);
        if(same(b+o+19,"zram0",6)) zram=1;
        o+=len;
    }
    CHECK(3,zram);
    struct stat st;CHECK(4,!gc(newfstatat,AT_FDCWD_,"/sys/block",&st,0) && S_ISDIR(st.st_mode));
    return 0;
}

/* Namespaces: a table shows the namespace of its open, and only that one's changes are
 * its events, /proc/<pid>/mounts included. */
CASE(m3_15_mounts_ns) {
    int r=setup();if(r) return r;
    CHECK(1,dir_at("/mnt/m3_15a") && dir_at("/mnt/m3_15b"));
    int go[2], back[2];
    CHECK(2,!s2(pipe2,go,0) && !s2(pipe2,back,0));
    long pid=gfork();CHECK(3,pid>=0);
    if(!pid) {
        char c;
        if(gc(unshare,CLONE_NEWNS_,0,0,0)) die(1);
        if(gmount(0,"/",0,MS_REC_|MS_PRIVATE_)) die(2);
        long own=gopen("/proc/self/mounts",O_RDONLY|O_CLOEXEC);if(own<0) die(3);
        if(s3(write,back[1],"a",1)!=1 || s3(read,go[0],&c,1)!=1) die(4);
        /* Its own mount: its own table's event. */
        if(gmount("tmpfs","/mnt/m3_15b","tmpfs",0)) die(5);
        struct pollfd p={(int)own,POLLPRI,0};
        if(pwait(&p,1,1000)!=1 || p.revents!=(POLLPRI|POLLERR)) die(6);
        if(s3(write,back[1],"b",1)!=1 || s3(read,go[0],&c,1)!=1) die(7);
        /* The parent's mount is not in this namespace: no event. */
        if(pwait(&p,1,300)!=0) die(8);
        if(gumount("/mnt/m3_15b")) die(9);
        die(0);
    }
    char c;CHECK(4,s3(read,back[0],&c,1)==1);
    long mine=gopen("/proc/self/mounts",O_RDONLY|O_CLOEXEC);CHECK(5,mine>=0);
    char path[64];char *o=cat(path,"/proc/");o=num(o,pid);cat(o,"/mounts");
    long theirs=gopen(path,O_RDONLY|O_CLOEXEC);CHECK(6,theirs>=0);
    struct pollfd p[2]={{(int)mine,POLLPRI,0},{(int)theirs,POLLPRI,0}};
    CHECK(7,s3(write,go[1],"1",1)==1 && s3(read,back[0],&c,1)==1);
    /* The child's mount: its table's event, not ours; and it is in its table only. */
    CHECK(8,pwait(p,2,1000)==1 && p[0].revents==0 && p[1].revents==(POLLPRI|POLLERR));
    CHECK(9,shows(theirs,ROW_B) && !shows(mine,ROW_B));
    /* Ours: the other way round. */
    CHECK(10,!gmount("tmpfs","/mnt/m3_15a","tmpfs",0));
    CHECK(11,pwait(p,2,1000)==1 && p[0].revents==(POLLPRI|POLLERR) && p[1].revents==0);
    CHECK(12,s3(write,go[1],"2",1)==1);
    CHECK(13,!child_code(pid));
    CHECK(14,!gumount("/mnt/m3_15a"));
    gclose(theirs);gclose(mine);
    s1(close,go[0]);s1(close,go[1]);s1(close,back[0]);s1(close,back[1]);
    return 0;
}

/* -- the real init ---------------------------------------------------------------- */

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
    size_t len=slen(t);const char *end=boot_out+slen(boot_out);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s+len<=end;s++) if(same(s,t,len)) return 1;
    return 0;
}
/* The line starting at the first t has w in it. */
static int line_has(const char *t,const char *w) {
    const char *s=find(t);
    if(!s) return 0;
    const char *e=s;while(*e && *e!='\n') e++;
    return has(s,(size_t)(e-s),w);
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

/* A property of the instance just ended, from its property area as the host sees it:
 * prop_info is a serial, value[92], then the name. The value, or 0 when there is none. */
static const char *prop_get(const char *file,const char *name) {
    static char area[1<<17];char where[384];
    static long n=-1;static const char *last=0;
    if(last!=file) { n=tmpfs_find(file,where,sizeof(where),area,sizeof(area));last=file; }
    if(n<=0) return 0;
    size_t len=slen(name)+1;
    for(long at=96;at+(long)len<=n;at++) if(same(area+at,name,len)) return area+at-92;
    return 0;
}
#define SYSTEM_PROP "__properties__/u:object_r:system_prop:s0"
static int prop_is(const char *name,const char *value) {
    const char *v=prop_get(SYSTEM_PROP,name);
    return v && same(v,value,slen(value)+1);
}

/* What the reference AVD's getprop shows (research/capture/avd-api34-20261105-193305/
 * getprop.txt): mount point, dev, blk, rootdisk. /data has none there either: it is a
 * dm device on vdc, a whole disk, so GetRootDisk finds no disk above it. */
static const char *const dev_mnt[][4]={
    {"root","dm-0","vda2","vda"},
    {"system_dlkm","dm-1","vda2","vda"},
    {"system_ext","dm-2","vda2","vda"},
    {"product","dm-3","vda2","vda"},
    {"vendor","dm-4","vda2","vda"},
    {"metadata","vdd1","vdd1","vdd"},
};

/* The real init to load_bpf_programs, as m3_12_boot runs it. MountHandler opened
 * /proc/mounts at second stage and has it in its epoll set; every mount after that is an
 * event, and the table it reads then gives dev.mnt.* for each /dev/block row. */
static int boot_checks(void) {
    CHECK(1,!fresh_data());
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,"init: processing action (load_bpf_programs)",BOOT_NS,&x));
    const char *bpf=find("init: processing action (load_bpf_programs)");
    note("m3_15_boot",&x,bpf?(bpf>boot_out+1200?bpf-1200:boot_out):0,"");
    CHECK(3,bpf!=0);
    /* M2-09's way to servicemanager, M3-08's cgroups, M3-09's linkerconfig, M3-12's
     * mount_all and post-fs-data, M3-14's cold boot. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    CHECK(4,policy!=0 && second>policy && sm>second);
    CHECK(5,!find("FindController") && !find("Cgroups support in kernel is not enabled"));
    CHECK(6,!find("Cannot create parent ptty") && !find("failed to execute linkerconfig"));
    CHECK(7,find("init: linkerconfig generated /linkerconfig with mounted APEX modules info")!=0);
    CHECK(8,find("apexd: Activated 32 packages.")!=0);
    const char *pfd=find("init: processing action (post-fs-data)");
    CHECK(9,pfd!=0 && bpf>pfd && !find("Service 'vold' (pid "));
    const char *cold=find("ueventd: Coldboot took");
    CHECK(10,cold!=0 && cold<bpf);
    /* libdm's GetParentBlockDeviceByPath on each dm row: one slave each. */
    CHECK(11,!find("No slaves in /sys/block/") && !find("Too many slaves in /sys/block/"));
    CHECK(12,!before("InitFatalReboot",bpf) && !before("FATAL",bpf) && !before("reboot,",bpf));
    CHECK(13,x.killed && x.eof && (x.status&127)==SIGKILL);
    /* This card: dev.mnt.* as on the reference AVD. */
    static char got[1800];char *o=got;
    static const char *const kinds[3]={"dev.mnt.dev.","dev.mnt.blk.","dev.mnt.rootdisk."};
    for(unsigned i=0;i<sizeof(dev_mnt)/sizeof(dev_mnt[0]);i++) {
        for(unsigned k=0;k<3;k++) {
            char name[64];cat(cat(name,kinds[k]),dev_mnt[i][0]);
            const char *v=prop_get(SYSTEM_PROP,name);
            o=cat(o,name);o=cat(o,"=");o=cat(o,v?v:"(none)");o=cat(o," ");
        }
    }
    note("m3_15_boot_props",&x,got,"");
    for(unsigned i=0;i<sizeof(dev_mnt)/sizeof(dev_mnt[0]);i++) {
        for(unsigned k=0;k<3;k++) {
            char name[64];cat(cat(name,kinds[k]),dev_mnt[i][0]);
            CHECK(20+(int)(i*3+k),prop_is(name,dev_mnt[i][k+1]));
        }
    }
    CHECK(40,!prop_get(SYSTEM_PROP,"dev.mnt.dev.data") && !prop_get(SYSTEM_PROP,"dev.mnt.blk.data"));
    return 0;
}
CASE(m3_15_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}
