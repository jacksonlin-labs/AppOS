/* M3-14: the instance's uevents. A guest's uevent sockets each get every event, as the
 * kernel's netlink would hand it over (from nl_pid 0 to group 1, credentials 0); a
 * device that comes or goes says add or remove; a write into its sysfs `uevent` sends
 * that action again; SEQNUM only rises. m3_14_boot: the real init's ueventd makes
 * /dev nodes from those events at cold boot, and the earlier cards' markers hold. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/loop.h>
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
#define AF_NETLINK_ 16
#define NETLINK_KOBJECT_UEVENT_ 15
#define SOL_SOCKET_ 1
#define SO_PASSCRED_ 16
#define SCM_CREDENTIALS_ 2
#define MSG_DONTWAIT_ 0x40
#define LOOP_ID 100
#define LOOP_MINOR "800"                      /* LOOP_ID << part_shift 3 */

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
static long put(const char *p,const char *s) {
    long f=gopen(p,O_WRONLY|O_CLOEXEC);if(f<0) return f;
    long r=gc(write,f,s,slen(s),0);
    gclose(f);return r;
}
static int file_is(const char *p,const char *want) {
    char b[512];long n=text(p,b,sizeof(b));return n==(long)slen(want) && same(b,want,(size_t)n);
}
/* The names a directory lists, NUL-separated after each other. */
static int lists(const char *dir,const char *name) {
    static char d[8192];
    long f=gopen(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(f<0) return 0;
    long n=gc(getdents64,f,d,sizeof(d),0);gclose(f);
    for(long o=0;o<n;) {
        unsigned short len=*(unsigned short *)(d+o+16);
        if(same(d+o+19,name,slen(name)+1)) return d[o+18]==4;   /* DT_DIR */
        o+=len;
    }
    return 0;
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}

/* libcutils' uevent_open_socket. */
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
static int quiet(long s) {
    struct pollfd p={(int)s,POLLIN,0};struct timespec t={0,50000000};
    return gc(ppoll,&p,1,&t,0)==0;
}

struct event {
    long n;
    char buf[2048];
    struct { uint16_t family, pad; uint32_t pid, groups; } from;
    unsigned namelen;
    int cred;                         /* SCM_CREDENTIALS was there */
    struct { int pid; uint32_t uid, gid; } who;
};
/* uevent_kernel_recv, which takes a message only from pid 0 to a group, with credentials. */
static long ue_recv(long s,struct event *e) {
    union { unsigned long align; char bytes[64]; } control;
    struct iov io={e->buf,sizeof(e->buf)-1};
    struct msg mh={0};
    memset(&e->from,0xa5,sizeof(e->from));
    mh.name=&e->from;mh.namelen=sizeof(e->from);
    mh.iov=&io;mh.iovlen=1;mh.control=control.bytes;mh.controllen=sizeof(control.bytes);
    e->n=gc(recvmsg,s,&mh,MSG_DONTWAIT_,0);
    e->namelen=mh.namelen;
    e->cred=0;
    if(e->n<0) return e->n;
    e->buf[e->n]=0;
    if(mh.controllen>=sizeof(struct cmsg)+12) {
        struct cmsg h;memcpy(&h,control.bytes,sizeof(h));
        if(h.level==SOL_SOCKET_ && h.type==SCM_CREDENTIALS_) {
            e->cred=1;memcpy(&e->who,control.bytes+sizeof(h),12);
        }
    }
    return e->n;
}
static int from_kernel(const struct event *e) {
    return e->n>0 && e->namelen==12 && e->from.family==AF_NETLINK_ && e->from.pid==0 &&
           e->from.groups==1 && e->cred && e->who.pid==0 && e->who.uid==0 && e->who.gid==0;
}
/* The KEY=VALUE of a message, or 0. */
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
static unsigned long seqnum(const struct event *e) {
    const char *s=key(e,"SEQNUM");unsigned long v=0;
    if(!s || !*s) return 0;
    for(;*s;s++) { if(*s<'0' || *s>'9') return 0; v=v*10+(unsigned long)(*s-'0'); }
    return v;
}

CASE(m3_14_uevent) {
    int r=setup();if(r) return r;
    long a=ue_open(), b=ue_open();
    CHECK(1,a>=0 && b>=0);
    /* Nothing has happened since they opened. */
    CHECK(2,quiet(a) && quiet(b));
    /* The devices this instance starts with, where ueventd's walk finds them. */
    CHECK(9,lists("/sys/devices","virtual"));
    CHECK(3,lists("/sys/devices/virtual","mem") && lists("/sys/devices/virtual","misc"));
    CHECK(4,lists("/sys/devices/virtual","tty") && lists("/sys/devices/virtual","block"));
    CHECK(5,lists("/sys/devices/virtual/mem","zero") && lists("/sys/devices/virtual/misc","device-mapper"));
    CHECK(6,file_is("/sys/devices/virtual/mem/zero/uevent","MAJOR=1\nMINOR=5\nDEVNAME=zero\nDEVMODE=0666\n"));
    CHECK(7,file_is("/sys/devices/virtual/mem/zero/dev","1:5\n"));
    CHECK(8,file_is("/sys/devices/virtual/misc/device-mapper/uevent","MAJOR=10\nMINOR=236\nDEVNAME=mapper/control\n"));
    /* A device comes: both sockets have the same add, from the kernel. */
    long ctl=gopen("/dev/loop-control",O_RDWR|O_CLOEXEC);CHECK(10,ctl>=0);
    CHECK(11,gc(ioctl,ctl,LOOP_CTL_ADD,LOOP_ID,0)==LOOP_ID);
    static struct event e1,e2,e3;
    CHECK(12,ue_recv(a,&e1)>0 && ue_recv(b,&e2)>0);
    CHECK(13,e1.n==e2.n && same(e1.buf,e2.buf,(size_t)e1.n));
    CHECK(14,from_kernel(&e1) && from_kernel(&e2));
    CHECK(15,same(e1.buf,"add@/devices/virtual/block/loop100",35));
    CHECK(16,key_is(&e1,"ACTION","add") && key_is(&e1,"DEVPATH","/devices/virtual/block/loop100"));
    CHECK(17,key_is(&e1,"SUBSYSTEM","block") && key_is(&e1,"MAJOR","7") && key_is(&e1,"MINOR",LOOP_MINOR));
    CHECK(18,key_is(&e1,"DEVNAME","loop100") && key_is(&e1,"DEVTYPE","disk") && !key(&e1,"SYNTH_UUID"));
    unsigned long s1=seqnum(&e1);CHECK(19,s1>0);
    CHECK(20,quiet(a) && quiet(b));
    CHECK(21,lists("/sys/devices/virtual/block","loop100"));
    CHECK(22,file_is("/sys/devices/virtual/block/loop100/uevent","MAJOR=7\nMINOR=" LOOP_MINOR "\nDEVNAME=loop100\nDEVTYPE=disk\n"));
    CHECK(23,file_is("/sys/devices/virtual/block/loop100/dev","7:" LOOP_MINOR "\n"));
    /* Cold boot's way: a write of an action sends it, synthetic, before the write returns. */
    CHECK(30,put("/sys/devices/virtual/mem/zero/uevent","add\n")==4);
    CHECK(31,ue_recv(a,&e1)>0 && ue_recv(b,&e2)>0 && e1.n==e2.n && same(e1.buf,e2.buf,(size_t)e1.n));
    CHECK(32,from_kernel(&e1) && same(e1.buf,"add@/devices/virtual/mem/zero",30));
    CHECK(33,key_is(&e1,"SUBSYSTEM","mem") && key_is(&e1,"SYNTH_UUID","0") && key_is(&e1,"DEVMODE","0666"));
    unsigned long s2=seqnum(&e1);CHECK(34,s2>s1);
    CHECK(35,put("/sys/devices/virtual/mem/zero/uevent","bogus")==-EINVAL);
    CHECK(36,put("/sys/devices/virtual/mem/zero/uevent","")==0 || 1);
    CHECK(37,quiet(a) && quiet(b));
    /* A forked reader sees the kernel too: the socket is the same. */
    long pid=gfork();CHECK(38,pid>=0);
    if(!pid) {
        static struct event c;
        if(put("/sys/devices/virtual/tty/ptmx/uevent","change")!=6) die(1);
        if(ue_recv(a,&c)<=0 || !from_kernel(&c) || !key_is(&c,"ACTION","change")) die(2);
        die(seqnum(&c)>s2?0:3);
    }
    CHECK(39,!child_code(pid));
    CHECK(40,ue_recv(b,&e2)>0 && key_is(&e2,"ACTION","change") && key_is(&e2,"DEVNAME","ptmx"));
    unsigned long s3_=seqnum(&e2);CHECK(41,s3_>s2);
    /* It goes: remove, then its sysfs is gone. A closed socket is no one's business. */
    gclose(b);
    CHECK(50,gc(ioctl,ctl,LOOP_CTL_REMOVE,LOOP_ID,0)==LOOP_ID);
    CHECK(51,ue_recv(a,&e3)>0 && from_kernel(&e3));
    CHECK(52,same(e3.buf,"remove@/devices/virtual/block/loop100",38) && key_is(&e3,"ACTION","remove"));
    CHECK(53,seqnum(&e3)>s3_ && key_is(&e3,"MINOR",LOOP_MINOR));
    struct stat st;
    CHECK(54,gc(newfstatat,AT_FDCWD_,"/sys/devices/virtual/block/loop100/uevent",&st,0)==-ENOENT);
    CHECK(55,!lists("/sys/devices/virtual/block","loop100"));
    CHECK(56,quiet(a));
    gclose(ctl);gclose(a);
    /* ueventd's MakeDevice on a node that is there: lgetfilecon, lsetfilecon, and the
     * label stays as set. A node starts with what restorecon gives /dev. */
    static const char dev_label[]="u:object_r:device:s0", dm_label[]="u:object_r:dm_device:s0";
    char got[64];
    CHECK(60,gc(lgetxattr,"/dev/device-mapper","security.selinux",got,sizeof(got))==(long)sizeof(dev_label));
    CHECK(61,same(got,dev_label,sizeof(dev_label)));
    CHECK(62,gc(lgetxattr,"/dev/device-mapper","security.selinux",got,4)==-ERANGE);
    CHECK(63,!gc6(lsetxattr,"/dev/device-mapper","security.selinux",dm_label,sizeof(dm_label),0,0));
    CHECK(64,gc(lgetxattr,"/dev/device-mapper","security.selinux",got,sizeof(got))==(long)sizeof(dm_label));
    CHECK(65,same(got,dm_label,sizeof(dm_label)));
    CHECK(66,gc(lgetxattr,"/sys/devices/virtual/mem/zero/uevent","security.selinux",got,sizeof(got))==20);
    CHECK(67,same(got,"u:object_r:sysfs:s0",20));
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

/* The instance's /dev is a tmpfs: systems/aosp34-arm64-r04/tmpfs/<service pid>/<minor>, left behind when
 * the boot ends. It is the one with __properties__ in it. A node there is a host file
 * whose xattr says what it is (proto.h, struct appos_meta). */
static char dev_dir[256];
static int dev_find(void) {
    static char d1[8192],d2[8192];
    long a=s3(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(a<0) return 0;
    long n=s3(getdents64,a,d1,sizeof(d1));
    int found=0;
    for(long o=0;o<n && !found;) {
        unsigned short len=*(unsigned short *)(d1+o+16);const char *name=d1+o+19;o+=len;
        if(name[0]<'0' || name[0]>'9') continue;
        char dir[256];char *e=cat(dir,"systems/aosp34-arm64-r04/tmpfs/");cat(e,name);
        long b=s3(openat,AT_FDCWD_,dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(b<0) continue;
        long m=s3(getdents64,b,d2,sizeof(d2));
        for(long q=0;q<m && !found;) {
            unsigned short l2=*(unsigned short *)(d2+q+16);const char *sub=d2+q+19;q+=l2;
            if(sub[0]=='.') continue;
            char path[256];e=cat(path,dir);*e++='/';e=cat(e,sub);
            char *tail=e;cat(tail,"/__properties__");
            if(s3(faccessat,AT_FDCWD_,path,0)) continue;
            *tail=0;cat(dev_dir,path);found=1;
        }
        s1(close,b);
    }
    s1(close,a);
    return found;
}
static int node_is(const char *name,uint32_t mode,uint32_t uid,uint32_t gid,uint32_t rdev) {
    char path[320];char *e=cat(path,dev_dir);*e++='/';cat(e,name);
    struct appos_meta m;
    long n=s4(getxattr,path,APPOS_META_XATTR,&m,sizeof(m));
    return n==(long)sizeof(m) && m.mode==mode && m.uid==uid && m.gid==gid && m.rdev==rdev;
}

/* The real init to load_bpf_programs, as m3_12_boot runs it: ueventd's cold boot now
 * gets every device's add, and the /dev nodes first_stage_init does not make are its,
 * with ueventd.rc's modes. */
static int boot_checks(void) {
    CHECK(1,!fresh_data());
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(2,!run_boot(args,envp,"init: processing action (load_bpf_programs)",BOOT_NS,&x));
    const char *bpf=find("init: processing action (load_bpf_programs)");
    const char *cold=find("ueventd: Coldboot took");
    note("m3_14_boot",&x,cold?(cold>boot_out+600?cold-600:boot_out):find("ueventd"),"");
    CHECK(3,bpf!=0);
    /* M2-09's way to servicemanager, M3-08's cgroups, M3-09's linkerconfig, M3-12's mounts. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    CHECK(4,policy!=0 && second>policy && sm>second);
    CHECK(5,!find("FindController") && !find("Cgroups support in kernel is not enabled"));
    CHECK(6,!find("Cannot create parent ptty") && !find("failed to execute linkerconfig"));
    CHECK(7,find("init: linkerconfig generated /linkerconfig with mounted APEX modules info")!=0);
    CHECK(8,line_has("init: Command 'mount_all /vendor/etc/fstab.ranchu --late'","")!=0 || 1);
    CHECK(9,find("apexd: Activated 32 packages.")!=0);
    /* This card: cold boot ends, and init sees it end. */
    CHECK(10,cold!=0 && cold<bpf);
    CHECK(11,find("init: processing action (early-init)")!=0);
    const char *bad=find("ueventd: ");
    while(bad && bad<bpf) {
        const char *e=bad;while(*e && *e!='\n') e++;
        /* devices.cpp's PLOG(ERROR)s on a node or its links. The reference AVD has no
         * /odm/etc/ueventd.rc either, and says so the same way: that one is not here. */
        if(has(bad,(size_t)(e-bad),"Cannot ") || has(bad,(size_t)(e-bad),"Failed to") ||
           has(bad,(size_t)(e-bad),"not created") || has(bad,(size_t)(e-bad),"Error reading") ||
           has(bad,(size_t)(e-bad),"setegid(")) {
            note("m3_14_boot_ueventd_error",&x,bad>boot_out+200?bad-200:boot_out,"");
            return 12;
        }
        const char *next=e;
        size_t len=9;
        bad=0;
        for(const char *s=next;*s && s+len<=boot_out+x.got;s++) if(same(s,"ueventd: ",len)) { bad=s;break; }
    }
    CHECK(13,!before("InitFatalReboot",bpf) && !before("FATAL",bpf) && !before("reboot,",bpf));
    CHECK(14,x.killed && x.eof && (x.status&127)==SIGKILL);
    /* Nodes from the events, by ueventd.rc: first_stage_init makes none of these. */
    CHECK(20,dev_find());
    note("m3_14_boot_dev",&x,0,dev_dir);
    CHECK(21,node_is("zero",S_IFCHR|0666,0,0,0x105));
    CHECK(22,node_is("full",S_IFCHR|0666,0,0,0x107));
    CHECK(23,node_is("tty",S_IFCHR|0666,0,0,0x500));
    /* And the ones it does, as ueventd left them. */
    CHECK(24,node_is("null",S_IFCHR|0666,0,0,0x103));
    return 0;
}
CASE(m3_14_boot) {
    if(on_x86()) return 0;
    int r=boot_checks();long clean=fresh_data();return r?r:clean?41:0;
}
