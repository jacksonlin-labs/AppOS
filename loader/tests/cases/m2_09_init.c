/* M2-09: the instance as first_stage_init leaves it (@boot), and the real
 * /system/bin/init on top of it. Guest stubs under the production filter for what a
 * call changes; whole instances through the loader for what a boot does. Every success
 * is read back through another call. On x86_64 the fixture has no init, no ramdisk
 * and no NDK probe: busybox stands in where a guest program is needed, and the cases
 * that need the real image say so in their device branch. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/stat.h>
#include <linux/capability.h>
#include <linux/eventpoll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define BOOT_CAP (1U<<20)
#define BOOT_NS 25000000000ULL
#define SMALL_NS 15000000000ULL
#define DEVICE_PROBE "/metadata/appos/m2_09_probe"
#define X86_BUSYBOX "/system/bin/busybox"
#define AF_NETLINK_ 16
#define NETLINK_ROUTE_ 0
#define EPOLLPRI_ 2
#define EPOLLERR_ 8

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

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY);if(f<0) return f;
    size_t done=0;
    while(done<size) {
        long n=gc(read,f,out+done,size-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    gclose(f);return (long)done;
}
static long put(const char *p,const char *s) {
    long f=gopen(p,O_WRONLY);if(f<0) return f;
    long r=gc(write,f,s,slen(s),0);
    gclose(f);return r;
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
/* Take one capability out of this process's effective set. */
static long drop(int cap) {
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2];
    long r=gc(capget,&h,d,0,0);if(r) return r;
    d[cap/32].effective&=~(1U<<(cap%32));
    return gc(capset,&h,d,0,0);
}

/* What first_stage_init leaves: the mounts, the /dev directories, the kernel log device,
 * the ramdisk's build.prop and modules, and cgroups not mounted yet. */
CASE(m2_09_first_stage) {
    int r=setup();if(r) return r;
    static char m[65536];
    long n=text("/proc/mounts",m,sizeof(m));CHECK(1,n>0);
    CHECK(2,has(m,(size_t)n,"selinuxfs /sys/fs/selinux selinuxfs "));
    CHECK(3,has(m,(size_t)n,"tmpfs /mnt tmpfs "));
    CHECK(4,has(m,(size_t)n,"tmpfs /debug_ramdisk tmpfs "));
    CHECK(5,has(m,(size_t)n,"tmpfs /second_stage_resources tmpfs "));
    struct { long type, bsize; uint64_t blocks, bfree, bavail, files, ffree; int fsid[2]; long namelen, frsize, flags, spare[4]; } sf;
    CHECK(6,!gc(statfs,"/sys/fs/selinux",&sf,0,0) && (unsigned long)sf.type==0xf97cff8cUL);
    /* selinuxfs is there to be used: libselinux's first question. */
    CHECK(7,file_has("/sys/fs/selinux/enforce","0"));
    struct stat st;
    CHECK(8,!gstat("/mnt",&st) && st.st_mode==(S_IFDIR|0755) && st.st_uid==0 && st.st_gid==1000);
    static const char *const dirs[]={"/dev/pts","/dev/socket","/dev/dm-user","/mnt/vendor","/mnt/product"};
    for(unsigned i=0;i<5;i++) CHECK(10+(int)i,!gstat(dirs[i],&st) && st.st_mode==(S_IFDIR|0755) && !st.st_uid);
    CHECK(20,!gstat("/dev/kmsg",&st) && st.st_mode==(S_IFCHR|0600) && st.st_rdev==((1<<8)|11));
    /* The kernel has cgroups since M3-08 (init and libprocessgroup check this), and none
     * is mounted yet: /proc/cgroups is the guest's, every controller on hierarchy 0. */
    CHECK(21,gc(faccessat,AT_FDCWD_,"/proc/cgroups",0,0)==0);
    long cg=gopen("/proc/cgroups",O_RDONLY);CHECK(22,cg>=0);
    n=gc(read,cg,m,sizeof(m),0);gclose(cg);
    CHECK(24,n>0 && has(m,(size_t)n,"#subsys_name\thierarchy") && has(m,(size_t)n,"\ncpu\t0\t1\t1\n"));
    /* The rest of /proc is the host's, as before. */
    CHECK(23,!gstat("/proc/self",&st));
    if(on_x86()) return 0;
    /* The device store has the ramdisk: its build.prop, and its nine modules loaded. */
    CHECK(30,file_has("/second_stage_resources/system/etc/ramdisk/build.prop","ro.product.bootimage.brand=Android"));
    CHECK(31,gstat("/lib/modules",&st)==-ENOENT);
    n=text("/proc/modules",m,sizeof(m));CHECK(32,n>0);
    static const char *const mods[]={"virtio_blk ","virtio_console ","virtio_dma_buf ","virtio_mmio ","virtio_pci ",
        "virtio_pci_legacy_dev ","virtio_pci_modern_dev ","virtio_rng ","vmw_vsock_virtio_transport "};
    for(unsigned i=0;i<9;i++) CHECK(33+(int)i,has(m,(size_t)n,mods[i]));
    /* virtio_pci needs both of these, so they went first and it holds them. */
    CHECK(42,has(m,(size_t)n,"virtio_pci_legacy_dev ") && has(m,(size_t)n,"virtio_pci,"));
    CHECK(43,file_has("/sys/module/virtio_blk/initstate","live"));
    return 0;
}

/* devkmsg: one write one record, the <N> prefix, one record per read, and the
 * format a reader parses. */
CASE(m2_09_kmsg) {
    int r=setup();if(r) return r;
    long w=gopen("/dev/kmsg",O_WRONLY|O_CLOEXEC);CHECK(1,w>=0);
    CHECK(2,gc(write,w,"<3>m209: first\n",15,0)==15);
    CHECK(3,gc(write,w,"m209: plain",11,0)==11);
    struct { const void *b; long n; } iov[2]={{"<6>m209: ",9},{"two\\parts",9}};
    CHECK(4,gc(writev,w,iov,2,0)==18);
    gclose(w);
    long f=gopen("/dev/kmsg",O_RDONLY|O_NONBLOCK);CHECK(5,f>=0);
    char b[256];
    long n=gc(read,f,b,sizeof(b),0);CHECK(6,n>0);
    /* The service logs nothing of its own before this: the first record is ours. */
    CHECK(7,same(b,"11,0,",5) && has(b,(size_t)n,",-;m209: first\n"));
    n=gc(read,f,b,sizeof(b),0);CHECK(8,n>0 && same(b,"12,1,",5) && has(b,(size_t)n,";m209: plain\n"));
    CHECK(9,gc(read,f,b,8,0)==-EINVAL);          /* too small for the record: it stays */
    n=gc(read,f,b,sizeof(b),0);CHECK(10,n>0 && same(b,"14,2,",5) && has(b,(size_t)n,";m209: two\\x5cparts\n"));
    CHECK(11,gc(read,f,b,sizeof(b),0)==-EAGAIN);
    /* A second reader starts again at the oldest record. */
    long g=gopen("/dev/kmsg",O_RDONLY|O_NONBLOCK);CHECK(12,g>=0);
    n=gc(read,g,b,sizeof(b),0);CHECK(13,n>0 && same(b,"11,0,",5));
    gclose(g);gclose(f);
    return 0;
}

/* SetHighestAvailableOptionValue, as init runs it: from the top down, read back. */
CASE(m2_09_sysctl) {
    int r=setup();if(r) return r;
    char b[32];
    CHECK(1,text("/proc/sys/kernel/kptr_restrict",b,sizeof(b))==2 && same(b,"0\n",2));
    CHECK(2,put("/proc/sys/kernel/kptr_restrict","4\n")==-EINVAL);
    CHECK(3,put("/proc/sys/kernel/kptr_restrict","3\n")==-EINVAL);
    CHECK(4,text("/proc/sys/kernel/kptr_restrict",b,sizeof(b))==2 && same(b,"0\n",2));
    CHECK(5,put("/proc/sys/kernel/kptr_restrict","2\n")==2);
    CHECK(6,text("/proc/sys/kernel/kptr_restrict",b,sizeof(b))==2 && same(b,"2\n",2));
    CHECK(7,put("/proc/sys/vm/mmap_rnd_bits","33\n")==-EINVAL);
    CHECK(8,put("/proc/sys/vm/mmap_rnd_bits","24\n")==3);
    CHECK(9,text("/proc/sys/vm/mmap_rnd_bits",b,sizeof(b))==3 && same(b,"24\n",3));
    CHECK(10,put("/proc/sys/vm/mmap_rnd_bits","x\n")==-EINVAL);
    CHECK(11,text("/proc/sys/vm/mmap_rnd_bits",b,sizeof(b))==3 && same(b,"24\n",3));
    /* kptr_restrict is for CAP_SYS_ADMIN to change. */
    long pid=gfork();CHECK(12,pid>=0);
    if(!pid) {
        if(drop(CAP_SYS_ADMIN)) die(1);
        die(put("/proc/sys/kernel/kptr_restrict","1\n")==-EPERM?0:2);
    }
    CHECK(13,!child_code(pid));
    CHECK(14,text("/proc/sys/kernel/kptr_restrict",b,sizeof(b))==2 && same(b,"2\n",2));
    return 0;
}

/* init's MountHandler puts /proc/mounts in an epoll set for EPOLLPRI|EPOLLERR, and dies
 * if it cannot. The table read through it is the guest's. */
CASE(m2_09_mounts_poll) {
    int r=setup();if(r) return r;
    long f=gopen("/proc/mounts",O_RDONLY|O_CLOEXEC);CHECK(1,f>=0);
    long ep=gc(epoll_create1,O_CLOEXEC,0,0,0);CHECK(2,ep>=0);
    struct epoll_event ev={EPOLLPRI_|EPOLLERR_,{0}};ev.data.fd=(int)f;
    CHECK(3,gc(epoll_ctl,ep,1,f,&ev)==0);           /* EPOLL_CTL_ADD */
    struct epoll_event got;
    /* Nothing changed since the open: no event. Each change after it is one, taken by
     * the wait that reports it (M3-15: m3_15_mounts_*). */
    CHECK(4,gc6(epoll_pwait,ep,&got,1,0,0,8)==0);
    char b[4096];long n=gc(read,f,b,sizeof(b),0);CHECK(5,n>0 && has(b,(size_t)n,"/sys/fs/selinux"));
    /* A rewind reads the same table again, as getline after rewind does. */
    CHECK(6,gc(lseek,f,0,0,0)==0);
    char c[4096];CHECK(7,gc(read,f,c,sizeof(c),0)==n && same(b,c,(size_t)n));
    /* Its bytes come through read: a splice gets what /proc on 4.19 gives. */
    int p[2];CHECK(10,!gc(pipe2,p,O_CLOEXEC,0,0));
    CHECK(11,gc(sendfile,p[1],f,0,64)==-EINVAL);
    CHECK(12,gc6(splice,f,0,p[1],0,64,0)==-EINVAL);
    gclose(p[0]);gclose(p[1]);
    long g=gopen("/proc/self/mountinfo",O_RDONLY);CHECK(8,g>=0);
    CHECK(9,gc(epoll_ctl,ep,1,g,&ev)==0);
    /* Reading either table is no event. */
    CHECK(13,gc6(epoll_pwait,ep,&got,1,0,0,8)==0);
    gclose(g);gclose(f);gclose(ep);
    return 0;
}

/* ueventd's socket. Through stubs here; the device probe covers it from a real bionic.
 * What arrives on it, and from whom, is M3-14's. */
CASE(m2_09_uevent) {
    int r=setup();if(r) return r;
    long s=gc(socket,AF_NETLINK_,2|O_CLOEXEC,15,0);CHECK(1,s>=0);
    int buf=16*1024*1024, back=0, on=1;unsigned len=sizeof(back);
    CHECK(2,!gc6(setsockopt,s,1,8,&buf,sizeof(buf),0));
    CHECK(3,!gc6(getsockopt,s,1,8,&back,&len,0) && back>0);
    CHECK(4,!gc6(setsockopt,s,1,33,&buf,sizeof(buf),0));
    CHECK(5,!gc6(setsockopt,s,1,16,&on,sizeof(on),0));       /* SO_PASSCRED */
    struct { uint16_t family, pad; uint32_t pid, groups; } nl={AF_NETLINK_,0,0,0xffffffffU};
    CHECK(6,!gc(bind,s,&nl,sizeof(nl),0));
    /* Events come only when a device does (M3-14, m3_14_uevent): none since it opened. */
    char b[64];
    CHECK(7,gc6(recvfrom,s,b,sizeof(b),0x40,0,0)==-EAGAIN);   /* MSG_DONTWAIT */
    struct pollfd p={(int)s,POLLIN,0};
    struct timespec t={0,50000000};
    CHECK(8,gc(ppoll,&p,1,&t,0)==0);
    CHECK(9,gc(socket,AF_NETLINK_,1,15,0)==-ESOCKTNOSUPPORT);  /* SOCK_STREAM */
    long pid=gfork();CHECK(10,pid>=0);
    if(!pid) {
        if(drop(CAP_NET_ADMIN)) die(1);
        die(gc6(setsockopt,s,1,33,&buf,sizeof(buf),0)==-EPERM?0:2);
    }
    CHECK(11,!child_code(pid));
    gclose(s);
    /* A netlink family other than uevents is the host's, untouched. */
    long route=gc(socket,AF_NETLINK_,2|O_CLOEXEC,NETLINK_ROUTE_,0);
    long host=s3(socket,AF_NETLINK_,2|O_CLOEXEC,NETLINK_ROUTE_);
    CHECK(12,(route>=0)==(host>=0));
    if(route>=0) gclose(route);
    if(host>=0) s1(close,host);
    return 0;
}

/* A whole instance through the loader, its console on a pipe, read until `until` is
 * seen (then init is killed) or the pipe ends because the instance did. */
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
            deadline=now()+SMALL_NS;        /* the rest of the instance goes with init */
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
static void note(const char *check,const struct run *x,const char *from) {
    char line[1800],*p=line;
    for(const char *t="{\"check\":\"";*t;) *p++=*t++;
    for(const char *t=check;*t;) *p++=*t++;
    for(const char *t="\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":";*t;) *p++=*t++;
    char d[24];unsigned n=0;uint64_t v=(unsigned)x->status;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    for(const char *t=",\"ms\":";*t;) *p++=*t++;
    v=x->took_ns/1000000;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    for(const char *t=",\"output\":\"";*t;) *p++=*t++;
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1740;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    for(const char *t="\"}}\n";*t;) *p++=*t++;
    writeall(1,line,(size_t)(p-line));
}
static const char *find(const char *t) {
    size_t len=slen(t);
    for(const char *s=boot_out;*s;s++) if(same(s,t,len)) return s;
    return 0;
}

/* reboot(2) when the instance is the machine. */
CASE(m2_09_reboot) {
    struct run x;
    char *envp[]={"PATH=/system/bin",0};
    if(on_x86()) {
        char *args[]={X86_BUSYBOX,"sh","-c","busybox sleep 60 & busybox reboot -f; echo reboot returned",0};
        CHECK(1,!run_boot(args,envp,0,BOOT_NS,&x));
        note("m2_09_reboot",&x,0);
        CHECK(2,x.eof && x.took_ns<SMALL_NS);           /* the sleep went too */
        CHECK(3,find("reboot: Restarting system\n") && !find("reboot returned"));
        CHECK(4,(x.status&127)==SIGKILL);
        return 0;
    }
    char *args[]={DEVICE_PROBE,"reboot",0};
    CHECK(11,!run_boot(args,envp,0,BOOT_NS,&x));
    note("m2_09_reboot",&x,0);
    CHECK(12,find("reboot nocap=-1\n"));                 /* -EPERM */
    CHECK(13,find("reboot badmagic=-22\n") && find("reboot badcmd=-22\n"));
    CHECK(14,find("reboot cadoff=0\n"));
    CHECK(15,find("reboot: Restarting system with command 'm209'\n"));
    CHECK(16,!find("reboot returned") && !find("probe done"));
    CHECK(17,x.eof && x.took_ns<SMALL_NS && (x.status&127)==SIGKILL);
    return 0;
}

/* init exits: every other process of the instance goes with it. */
CASE(m2_09_init_exit) {
    struct run x;
    char *envp[]={"PATH=/system/bin",0};
    char *x86[]={X86_BUSYBOX,"sh","-c","busybox sleep 60 & echo orphan parent exits",0};
    char *dev[]={DEVICE_PROBE,"orphan",0};
    CHECK(1,!run_boot(on_x86()?x86:dev,envp,0,BOOT_NS,&x));
    note("m2_09_init_exit",&x,0);
    CHECK(2,find("orphan parent exits"));
    CHECK(3,x.eof && x.took_ns<SMALL_NS);
    CHECK(4,!(x.status&127) && !((x.status>>8)&255));
    return 0;
}

/* ueventd's socket from a real bionic, on the device. */
CASE(m2_09_uevent_probe) {
    if(on_x86()) return 0;
    struct run x;
    char *envp[]={"PATH=/system/bin",0};
    char *args[]={DEVICE_PROBE,"uevent",0};
    CHECK(1,!run_boot(args,envp,0,BOOT_NS,&x));
    note("m2_09_uevent_probe",&x,0);
    CHECK(2,find("uevent socket=0 errno=0\n") && find("uevent rcvbuf=0 errno=0\n"));
    CHECK(3,find("uevent readback=0 positive=1\n") && find("uevent force=0 errno=0\n"));
    CHECK(4,find("uevent passcred=0 errno=0\n") && find("uevent bind=0 errno=0\n"));
    CHECK(5,find("uevent recv=-1 errno=11\n") && find("uevent poll=0\n"));
    CHECK(6,find("uevent stream=-1 errno=94\n"));        /* ESOCKTNOSUPPORT */
    CHECK(7,find("uevent force-nocap=-1 errno=1\n"));
    CHECK(8,find("probe done\n"));
    return 0;
}

/* The real init: selinux_setup, second_stage, and `on init` starting servicemanager,
 * which opens /dev/binder and serves. The instance's console is /dev/kmsg's. Everything
 * after servicemanager (mount_all, vold) is not this card's, so init is stopped there. */
CASE(m2_09_init) {
    if(on_x86()) return 0;
    struct run x;
    /* first_stage_init.cpp: clearenv, then PATH, then the stage's start time. */
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(1,!run_boot(args,envp,"servicemanager: Starting sm instance on /dev/binder",BOOT_NS,&x));
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    note("m2_09_init",&x,sm?sm:0);
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *start=find("init: starting service 'servicemanager'...\n");
    const char *started=find("init: ... started service 'servicemanager' has pid ");
    CHECK(2,policy!=0);                                   /* selinux_setup */
    CHECK(3,second!=0 && second>policy);                  /* second_stage */
    CHECK(4,start!=0 && start>second && started>start);
    CHECK(5,sm!=0 && sm>started);
    /* Nothing on the way was fatal. */
    for(const char *s=boot_out;s<sm;s++) {
        CHECK(6,!same(s,"InitFatalReboot",15));
        CHECK(7,!same(s,"FATAL",5));
    }
    /* Killed after that, init took the instance with it. */
    CHECK(8,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
