/* M2-12 probe: the official servicemanager and libbinder over the clean-room Binder,
 * in an instance booted with @boot. One binary, three roles:
 *
 *   boot    the instance's first process: what selinux_setup leaves (policy loaded,
 *           enforcing), then servicemanager, the server, the client, /system/bin/service,
 *           and servicemanager's death, in that order.
 *   serve   registers appos.m212 through libbinder_ndk and serves it.
 *   client  as uid 2000: ping, query, call by handle, then death notices.
 *
 * libbinder_ndk is the image's, opened with dlopen: the NDK stub does not export the
 * service manager calls. Every answer is one line on stdout starting "m212 "; the
 * instance's console (servicemanager's kernel log) shares the pipe.
 *
 * Round trips: the loader is a fixed-address image, so this process can read its own
 * shim's counters at the address build.sh found in libapposloader.so.
 * loader/tests/cases/m2_12_libbinder.c pins the two field offsets.
 *
 * Without init there are no system properties, and Android 14's defaultServiceManager()
 * waits for servicemanager.ready=true before it touches the driver. So boot also plays
 * the smallest part of init's property service: one property area in bionic's single-file
 * ("pre-split") form at /dev/__properties__, and /dev/socket/property_service taking the
 * old protocol's PROP_MSG_SETPROP, which is the one bionic uses when
 * ro.property_service.version is unset. servicemanager sets the property itself. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAME "appos.m212"
#define DESCRIPTOR "appos.m212.IEcho"
#define CLIENT_UID 2000           /* AID_SHELL */
#define CODE_ECHO 1               /* FIRST_CALL_TRANSACTION */
#define CODE_FD 2
#define CODE_STATS 3
#define LOOPS 100
/* The image's /system/bin/service through the bootstrap linker: its own interpreter,
 * /system/bin/linker64, is a link into the runtime APEX, which apexd-bootstrap activates
 * under init and nothing activates here. */
#define SERVICE "/system/bin/bootstrap/linker64","/system/bin/service"
#define STATUS_DEAD_OBJECT (-32)

/* struct shim_stats, unsigned long each: MEM_READ/MEM_WRITE served, FD_GET/PUT/CLOSE
 * served, requests sent. Every one is a round trip on the thread's channel. */
#define STATS_MEM 13
#define STATS_FD 15
#define STATS_CALLS 16

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AIBinder_DeathRecipient AIBinder_DeathRecipient;
typedef int32_t (*on_transact_fn)(AIBinder *, uint32_t, const AParcel *, AParcel *);

static struct {
    AIBinder_Class *(*Class_define)(const char *, void *(*)(void *), void (*)(void *), on_transact_fn);
    AIBinder *(*new_)(const AIBinder_Class *, void *);
    int32_t (*ping)(AIBinder *);
    bool (*isRemote)(const AIBinder *);
    bool (*isAlive)(const AIBinder *);
    bool (*associateClass)(AIBinder *, const AIBinder_Class *);
    int32_t (*prepareTransaction)(AIBinder *, AParcel **);
    int32_t (*transact)(AIBinder *, uint32_t, AParcel **, AParcel **, uint32_t);
    int32_t (*writeInt32)(AParcel *, int32_t);
    int32_t (*readInt32)(const AParcel *, int32_t *);
    int32_t (*writeFd)(AParcel *, int);
    int32_t (*readFd)(const AParcel *, int *);
    void (*Parcel_delete)(AParcel *);
    uid_t (*callingUid)(void);
    pid_t (*callingPid)(void);
    int32_t (*addService)(AIBinder *, const char *);
    AIBinder *(*checkService)(const char *);
    AIBinder_DeathRecipient *(*DeathRecipient_new)(void (*)(void *));
    int32_t (*linkToDeath)(AIBinder *, AIBinder_DeathRecipient *, void *);
    void (*startThreadPool)(void);
    void (*joinThreadPool)(void);
} B;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...) {
    char line[512];
    int n=snprintf(line,sizeof(line),"m212 ");
    va_list ap;
    va_start(ap,fmt);
    n+=vsnprintf(line+n,sizeof(line)-(size_t)n-1,fmt,ap);
    va_end(ap);
    if(n>(int)sizeof(line)-2) n=(int)sizeof(line)-2;
    line[n++]='\n';
    /* One write per line: lines from several processes share the pipe. */
    write(1,line,(size_t)n);
}

/* Requests, memory callbacks and fd callbacks so far, in that order. */
struct trips { unsigned long n[3]; };
static struct trips trips_now(void) {
    struct trips t={{0,0,0}};
#ifdef APPOS_SHIM_STATS
    const volatile unsigned long *s=(const volatile unsigned long *)APPOS_SHIM_STATS;
    t.n[0]=s[STATS_CALLS];
    t.n[1]=s[STATS_MEM];
    t.n[2]=s[STATS_FD];
#endif
    return t;
}
static unsigned long total(struct trips a, struct trips b) {
    return (b.n[0]-a.n[0])+(b.n[1]-a.n[1])+(b.n[2]-a.n[2]);
}

static unsigned long mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return (unsigned long)ts.tv_sec*1000000000UL+(unsigned long)ts.tv_nsec;
}
static int by_value(const void *a, const void *b) {
    unsigned long x=*(const unsigned long *)a, y=*(const unsigned long *)b;
    return x<y?-1:x>y;
}

static int load_binder(void) {
    void *h=dlopen("libbinder_ndk.so",RTLD_NOW);
    if(!h) { say("dlopen failed: %s",dlerror()); return -1; }
#define SYM(field, name) if(!(*(void **)&B.field=dlsym(h,name))) { say("dlsym %s failed",name); return -1; }
    SYM(Class_define,"AIBinder_Class_define");
    SYM(new_,"AIBinder_new");
    SYM(ping,"AIBinder_ping");
    SYM(isRemote,"AIBinder_isRemote");
    SYM(isAlive,"AIBinder_isAlive");
    SYM(associateClass,"AIBinder_associateClass");
    SYM(prepareTransaction,"AIBinder_prepareTransaction");
    SYM(transact,"AIBinder_transact");
    SYM(writeInt32,"AParcel_writeInt32");
    SYM(readInt32,"AParcel_readInt32");
    SYM(writeFd,"AParcel_writeParcelFileDescriptor");
    SYM(readFd,"AParcel_readParcelFileDescriptor");
    SYM(Parcel_delete,"AParcel_delete");
    SYM(callingUid,"AIBinder_getCallingUid");
    SYM(callingPid,"AIBinder_getCallingPid");
    SYM(addService,"AServiceManager_addService");
    SYM(checkService,"AServiceManager_checkService");
    SYM(DeathRecipient_new,"AIBinder_DeathRecipient_new");
    SYM(linkToDeath,"AIBinder_linkToDeath");
    SYM(startThreadPool,"ABinderProcess_startThreadPool");
    SYM(joinThreadPool,"ABinderProcess_joinThreadPool");
#undef SYM
    return 0;
}

static void *on_create(void *args) { return args; }
static void on_destroy(void *data) { (void)data; }

/* The service: ECHO answers v+1 and who called; FD answers what arrived; STATS this
 * process's round trips so far. */
static int32_t on_transact(AIBinder *self, uint32_t code, const AParcel *in, AParcel *out) {
    (void)self;
    int32_t v=0;
    switch(code) {
    case CODE_ECHO:
        if(B.readInt32(in,&v)) return -22;
        B.writeInt32(out,v+1);
        B.writeInt32(out,(int32_t)B.callingUid());
        B.writeInt32(out,(int32_t)B.callingPid());
        return 0;
    case CODE_FD: {
        int fd=-1;
        if(B.readFd(in,&fd) || fd<0) return -22;
        struct stat st;
        char head[4]={0};
        int32_t size=fstat(fd,&st)?-errno:(int32_t)st.st_size;
        int32_t elf=pread(fd,head,4,0)==4 && !memcmp(head,"\177ELF",4);
        close(fd);
        B.writeInt32(out,size);
        B.writeInt32(out,elf);
        return 0;
    }
    case CODE_STATS: {
        struct trips t=trips_now();
        for(unsigned i=0;i<3;i++) B.writeInt32(out,(int32_t)t.n[i]);
        return 0;
    }
    }
    return -74;    /* STATUS_UNKNOWN_TRANSACTION */
}

static AIBinder_Class *echo_class(void) {
    return B.Class_define(DESCRIPTOR,on_create,on_destroy,on_transact);
}

static int serve(void) {
    alarm(60);
    if(load_binder()) return 1;
    AIBinder *b=B.new_(echo_class(),0);
    int32_t r=B.addService(b,NAME);
    say("serve add=%d uid=%d pid=%d",r,(int)getuid(),(int)getpid());
    if(r) return 2;
    B.joinThreadPool();
    return 3;
}

/* A transaction on the proxy: in gets args, out comes back (caller deletes). */
static int32_t call(AIBinder *b, uint32_t code, int32_t arg, int fd, AParcel **out) {
    AParcel *in=0;
    int32_t r=B.prepareTransaction(b,&in);
    if(r) return r;
    if(fd>=0) r=B.writeFd(in,fd);
    else if(code!=CODE_STATS) r=B.writeInt32(in,arg);
    if(r) { B.Parcel_delete(in); return r; }
    return B.transact(b,code,&in,out,0);
}

static struct trips server_trips(AIBinder *b) {
    AParcel *out=0;
    struct trips t={{0,0,0}};
    if(!call(b,CODE_STATS,0,-1,&out)) {
        for(unsigned i=0;i<3;i++) { int32_t v=0; B.readInt32(out,&v); t.n[i]=(unsigned long)(uint32_t)v; }
        B.Parcel_delete(out);
    }
    return t;
}

static int death_pipe[2]={-1,-1};
static void on_died(void *cookie) {
    char c=(char)(intptr_t)cookie;
    write(death_pipe[1],&c,1);
}
/* The cookie of the next death notice, or 0 if none came in time. */
static char next_death(int ms) {
    struct pollfd p={death_pipe[0],POLLIN,0};
    char c=0;
    if(poll(&p,1,ms)==1 && read(death_pipe[0],&c,1)==1) return c;
    return 0;
}
static int wait_line(int fd, const char *want) {
    char b[64];
    size_t n=0;
    struct pollfd p={fd,POLLIN,0};
    while(n<sizeof(b)-1 && poll(&p,1,30000)==1) {
        if(read(fd,b+n,1)!=1) break;
        if(b[n++]=='\n') { b[n]=0; return strcmp(b,want)?-1:0; }
    }
    return -1;
}
static void tell(int fd, const char *s) { write(fd,s,strlen(s)); }

static int client(int go, int ack, const char *sock) {
    alarm(60);
    /* The caller everyone should see: euid 2000 in the guest, nothing like the App's
     * own uid. Real uid stays 0, so the saved set-user-ID allows nothing more. */
    if(setresuid(0,CLIENT_UID,0)) { say("client setresuid errno=%d",errno); return 1; }
    say("client self uid=%d euid=%d pid=%d",(int)getuid(),(int)geteuid(),(int)getpid());

    /* B4: SO_PEERCRED of the connecting side names the listener, the boot process. */
    int s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un a;
    memset(&a,0,sizeof(a));
    a.sun_family=AF_UNIX;
    size_t len=strlen(sock+1)+1;
    memcpy(a.sun_path,sock,len);
    if(s<0 || connect(s,(struct sockaddr *)&a,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+len))) {
        say("client connect errno=%d",errno);
    } else {
        struct ucred c;
        socklen_t cl=sizeof(c);
        int r=getsockopt(s,SOL_SOCKET,SO_PEERCRED,&c,&cl);
        say("client peercred=%d pid=%d uid=%d gid=%d",r?-errno:0,(int)c.pid,(int)c.uid,(int)c.gid);
    }

    if(load_binder()) return 2;
    say("client libbinder_ndk loaded");
    if(pipe2(death_pipe,O_CLOEXEC)) return 3;
    /* servicemanager first: it is the context object, handle 0. */
    AIBinder *sm=B.checkService("manager");
    say("client manager=%s",sm?"found":"null");
    if(!sm) return 4;
    say("client manager ping=%d remote=%d",B.ping(sm),(int)B.isRemote(sm));

    /* The server registers on its own time. */
    AIBinder *svc=0;
    for(int i=0;i<100 && !(svc=B.checkService(NAME));i++) usleep(100000);
    say("client check %s=%s",NAME,svc?"found":"null");
    if(!svc) return 5;
    AIBinder *missing=B.checkService("appos.m212.absent");
    say("client check absent=%s",missing?"found":"null");
    say("client service ping=%d remote=%d",B.ping(svc),(int)B.isRemote(svc));
    say("client associate=%d",(int)B.associateClass(svc,echo_class()));

    AParcel *out=0;
    int32_t r=call(svc,CODE_ECHO,41,-1,&out);
    int32_t v=-1, uid=-1, pid=-1;
    if(!r) { B.readInt32(out,&v); B.readInt32(out,&uid); B.readInt32(out,&pid); B.Parcel_delete(out); }
    say("client echo=%d value=%d calling_uid=%d calling_pid=%d",r,v,uid,pid);

    int fd=open("/system/bin/servicemanager",O_RDONLY|O_CLOEXEC);
    struct stat st;
    fstat(fd,&st);
    out=0;
    r=call(svc,CODE_FD,0,fd,&out);
    int32_t size=-1, elf=-1;
    if(!r) { B.readInt32(out,&size); B.readInt32(out,&elf); B.Parcel_delete(out); }
    say("client fd=%d size_match=%d elf=%d",r,(int)(size==(int32_t)st.st_size),elf);

    /* Round trips of one call, both ends, averaged. The STATS calls bracket LOOPS calls
     * plus one STATS call's own tail and head. */
    int bad=0;
    struct trips s0=server_trips(svc);
    struct trips c0=trips_now();
    for(int i=0;i<LOOPS;i++) {
        out=0;
        if(call(svc,CODE_ECHO,i,-1,&out)) bad++;
        else B.Parcel_delete(out);
    }
    struct trips c1=trips_now();
    struct trips s1=server_trips(svc);
    struct trips c2=trips_now();
    for(int i=0;i<LOOPS;i++) {
        out=0;
        if(call(svc,CODE_FD,0,fd,&out)) bad++;
        else B.Parcel_delete(out);
    }
    struct trips c3=trips_now();
    struct trips s2=server_trips(svc);
    say("client trips loops=%d bad=%d echo_client=%lu echo_server=%lu fd_client=%lu fd_server=%lu",
        LOOPS,bad,total(c0,c1),total(s0,s1),total(c2,c3),total(s1,s2));
    /* The same, split into requests/memory callbacks/fd callbacks. */
    say("client trips-split echo_client=%lu/%lu/%lu echo_server=%lu/%lu/%lu fd_client=%lu/%lu/%lu fd_server=%lu/%lu/%lu",
        c1.n[0]-c0.n[0],c1.n[1]-c0.n[1],c1.n[2]-c0.n[2],s1.n[0]-s0.n[0],s1.n[1]-s0.n[1],s1.n[2]-s0.n[2],
        c3.n[0]-c2.n[0],c3.n[1]-c2.n[1],c3.n[2]-c2.n[2],s2.n[0]-s1.n[0],s2.n[1]-s1.n[1],s2.n[2]-s1.n[2]);
    /* M3-16: end-to-end latency of one synchronous call, each call timed on its own,
     * LOOPS of them, the median and the 90th percentile. Recorded, not judged. */
    unsigned long echo_ns[LOOPS], fd_ns[LOOPS];
    int lat_bad=0;
    for(int i=0;i<LOOPS;i++) {
        out=0;
        unsigned long t0=mono_ns();
        if(call(svc,CODE_ECHO,i,-1,&out)) lat_bad++;
        echo_ns[i]=mono_ns()-t0;
        if(out) B.Parcel_delete(out);
    }
    for(int i=0;i<LOOPS;i++) {
        out=0;
        unsigned long t0=mono_ns();
        if(call(svc,CODE_FD,0,fd,&out)) lat_bad++;
        fd_ns[i]=mono_ns()-t0;
        if(out) B.Parcel_delete(out);
    }
    qsort(echo_ns,LOOPS,sizeof(echo_ns[0]),by_value);
    qsort(fd_ns,LOOPS,sizeof(fd_ns[0]),by_value);
    say("client latency loops=%d bad=%d echo_median_ns=%lu echo_p90_ns=%lu echo_min_ns=%lu fd_median_ns=%lu fd_p90_ns=%lu fd_min_ns=%lu",
        LOOPS,lat_bad,echo_ns[LOOPS/2],echo_ns[LOOPS*9/10],echo_ns[0],fd_ns[LOOPS/2],fd_ns[LOOPS*9/10],fd_ns[0]);
    close(fd);
    tell(ack,"called\n");

    /* B8: death notices, the old handle refused, other handles unaffected. */
    if(wait_line(go,"link\n")) return 6;
    B.startThreadPool();
    AIBinder_DeathRecipient *dr=B.DeathRecipient_new(on_died);
    say("client link manager=%d service=%d",B.linkToDeath(sm,dr,(void *)'m'),B.linkToDeath(svc,dr,(void *)'s'));
    tell(ack,"linked\n");
    if(wait_line(go,"sm-killed\n")) return 7;
    say("client died=%c",next_death(10000)?:'-');
    say("client after-sm manager ping=%d alive=%d",B.ping(sm),(int)B.isAlive(sm));
    say("client after-sm service ping=%d alive=%d",B.ping(svc),(int)B.isAlive(svc));
    out=0;
    r=call(svc,CODE_ECHO,7,-1,&out);
    v=-1;
    if(!r) { B.readInt32(out,&v); B.Parcel_delete(out); }
    say("client after-sm echo=%d value=%d",r,v);
    tell(ack,"checked\n");
    if(wait_line(go,"server-killed\n")) return 8;
    say("client died=%c",next_death(10000)?:'-');
    say("client after-server service ping=%d alive=%d",B.ping(svc),(int)B.isAlive(svc));
    return 0;
}

static pid_t spawn(char *const argv[], int keep1, int keep2) {
    pid_t pid=fork();
    if(pid) return pid;
    if(keep1>=0) fcntl(keep1,F_SETFD,0);
    if(keep2>=0) fcntl(keep2,F_SETFD,0);
    execv(argv[0],argv);
    say("exec %s errno=%d",argv[0],errno);
    _exit(127);
}
static int reap(pid_t pid, int seconds) {
    for(int i=0;i<seconds*10;i++) {
        int status=0;
        pid_t w=waitpid(pid,&status,WNOHANG);
        if(w==pid) return WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);
        if(w<0) return -errno;
        usleep(100000);
    }
    kill(pid,SIGKILL);
    waitpid(pid,0,0);
    return -ETIMEDOUT;
}
static int run(char *const argv[]) {
    pid_t pid=spawn(argv,-1,-1);
    return pid<0?-errno:reap(pid,20);
}

static int put(const char *path, const void *data, size_t n) {
    int fd=open(path,O_WRONLY|O_CLOEXEC);
    if(fd<0) return -errno;
    ssize_t w=write(fd,data,n);
    int e=w<0?-errno:(int)(w==(ssize_t)n?0:-EIO);
    close(fd);
    return e;
}

/* selinux_setup's two writes: the vendor's precompiled policy, then enforcing. */
static void selinux(void) {
    static const char *const where[]={"/vendor/etc/selinux/precompiled_sepolicy","/odm/etc/selinux/precompiled_sepolicy"};
    for(unsigned i=0;i<2;i++) {
        int fd=open(where[i],O_RDONLY|O_CLOEXEC);
        if(fd<0) continue;
        struct stat st;
        char *p=0;
        if(!fstat(fd,&st) && (p=malloc((size_t)st.st_size)) && read(fd,p,(size_t)st.st_size)==st.st_size)
            say("selinux load=%d from=%s size=%lld",put("/sys/fs/selinux/load",p,(size_t)st.st_size),where[i],(long long)st.st_size);
        free(p);
        close(fd);
        break;
    }
    say("selinux enforce=%d",put("/sys/fs/selinux/enforce","1",1));
}

/* What libbinder's ProcessState::isDriverFeatureEnabled reads, by name: the two a 6.1
 * kernel has, and two later ones it must not see. */
static void features(void) {
    static const char *const names[]={"oneway_spam_detection","extended_error","freeze_notification","transaction_report"};
    for(unsigned i=0;i<4;i++) {
        char path[96], v[16]={0};
        snprintf(path,sizeof(path),"/dev/binderfs/features/%s",names[i]);
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        if(fd<0) { say("feature %s errno=%d",names[i],errno); continue; }
        ssize_t k=read(fd,v,sizeof(v)-1);
        close(fd);
        if(k>0 && v[k-1]=='\n') v[k-1]=0;
        say("feature %s=%s",names[i],k>0?v:"?");
    }
}

/* bionic's prop_area (system_properties/prop_area.h): a header, then a trie of
 * dot-separated name parts, each level a binary tree ordered by length then bytes. */
#define PA_SIZE (128*1024)
#define PROP_AREA_MAGIC 0x504f5250U
#define PROP_AREA_VERSION 0xfc6ed0abU
#define PROP_VALUE_MAX_ 92
struct prop_bt { uint32_t namelen, prop, left, right, children; char name[]; };
struct prop_area { uint32_t bytes_used, serial, magic, version, reserved[28]; char data[]; };
struct prop_info { uint32_t serial; char value[PROP_VALUE_MAX_]; char name[]; };

static void *pa_alloc(struct prop_area *pa, size_t size, uint32_t *off) {
    size_t aligned=(size+3)&~(size_t)3;
    if(pa->bytes_used+aligned>PA_SIZE-sizeof(*pa)) return 0;
    *off=pa->bytes_used;
    pa->bytes_used+=(uint32_t)aligned;
    return pa->data+*off;
}
static uint32_t pa_new_bt(struct prop_area *pa, const char *name, size_t len) {
    uint32_t off=0;
    struct prop_bt *b=pa_alloc(pa,sizeof(*b)+len+1,&off);
    if(!b) return 0;
    b->namelen=(uint32_t)len;
    memcpy(b->name,name,len);
    return off;
}
static int pa_cmp(const char *a, size_t al, const char *b, size_t bl) {
    if(al!=bl) return al<bl?-1:1;
    return strncmp(a,b,al);
}
/* The node for one name part under *slot, made if missing. */
static struct prop_bt *pa_child(struct prop_area *pa, uint32_t *slot, const char *name, size_t len) {
    for(;;) {
        uint32_t off=__atomic_load_n(slot,__ATOMIC_ACQUIRE);
        if(!off) {
            if(!(off=pa_new_bt(pa,name,len))) return 0;
            __atomic_store_n(slot,off,__ATOMIC_RELEASE);
        }
        struct prop_bt *b=(struct prop_bt *)(pa->data+off);
        int c=pa_cmp(name,len,b->name,b->namelen);
        if(!c) return b;
        slot=c<0?&b->left:&b->right;
    }
}
static void futex_wake(uint32_t *addr) { syscall(SYS_futex,addr,FUTEX_WAKE,INT_MAX,0,0,0); }
/* SystemProperties::Add/Update, as init's property service does them. */
static int pa_set(struct prop_area *pa, const char *name, const char *value) {
    size_t vlen=strlen(value);
    if(vlen>=PROP_VALUE_MAX_) return -1;
    struct prop_bt *b=(struct prop_bt *)pa->data;
    for(const char *s=name;;) {
        const char *dot=strchr(s,'.');
        size_t len=dot?(size_t)(dot-s):strlen(s);
        if(!len || !(b=pa_child(pa,&b->children,s,len))) return -1;
        if(!dot) break;
        s=dot+1;
    }
    uint32_t off=__atomic_load_n(&b->prop,__ATOMIC_ACQUIRE);
    if(off) {
        struct prop_info *pi=(struct prop_info *)(pa->data+off);
        uint32_t serial=pi->serial|1;
        __atomic_store_n(&pi->serial,serial,__ATOMIC_RELAXED);
        memcpy(pi->value,value,vlen+1);
        __atomic_store_n(&pi->serial,(uint32_t)(vlen<<24)|((serial+1)&0xffffff),__ATOMIC_RELEASE);
        futex_wake(&pi->serial);
    } else {
        size_t nlen=strlen(name);
        struct prop_info *pi=pa_alloc(pa,sizeof(*pi)+nlen+1,&off);
        if(!pi) return -1;
        pi->serial=(uint32_t)(vlen<<24);
        memcpy(pi->value,value,vlen+1);
        memcpy(pi->name,name,nlen+1);
        __atomic_store_n(&b->prop,off,__ATOMIC_RELEASE);
    }
    __atomic_store_n(&pa->serial,__atomic_load_n(&pa->serial,__ATOMIC_RELAXED)+1,__ATOMIC_RELEASE);
    futex_wake(&pa->serial);
    return 0;
}

/* The area every later process's libc maps at start, and a process that serves
 * setprop into it until the instance ends. */
static int properties(void) {
    int fd=open("/dev/__properties__",O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0444);
    if(fd<0) { say("properties open errno=%d",errno); return -1; }
    struct prop_area *pa=0;
    if(ftruncate(fd,PA_SIZE) || (pa=mmap(0,PA_SIZE,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0))==MAP_FAILED) {
        say("properties map errno=%d",errno);
        return -1;
    }
    close(fd);
    pa->bytes_used=sizeof(struct prop_bt);     /* the root node, empty name */
    pa->magic=PROP_AREA_MAGIC;
    pa->version=PROP_AREA_VERSION;
    int s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un a;
    memset(&a,0,sizeof(a));
    a.sun_family=AF_UNIX;
    strcpy(a.sun_path,"/dev/socket/property_service");
    if(s<0 || bind(s,(struct sockaddr *)&a,sizeof(a)) || chmod(a.sun_path,0666) || listen(s,8)) {
        say("properties socket errno=%d",errno);
        return -1;
    }
    say("properties ready");
    if(fork()) { close(s); munmap(pa,PA_SIZE); return 0; }
    for(;;) {
        int c=accept4(s,0,0,SOCK_CLOEXEC);
        if(c<0) continue;
        struct { uint32_t cmd; char name[32]; char value[PROP_VALUE_MAX_]; } msg;
        size_t n=0;
        ssize_t k;
        while(n<sizeof(msg) && (k=read(c,(char *)&msg+n,sizeof(msg)-n))>0) n+=(size_t)k;
        if(n==sizeof(msg) && msg.cmd==1) {
            msg.name[sizeof(msg.name)-1]=0;
            msg.value[sizeof(msg.value)-1]=0;
            say("setprop %s=%s result=%d",msg.name,msg.value,pa_set(pa,msg.name,msg.value));
        } else {
            say("setprop bad message size=%zu cmd=%u",n,n>=4?msg.cmd:0);
        }
        close(c);
    }
}

/* init.rc `on early-init`, the part servicemanager and libbinder need: binderfs and the
 * device links into it. */
static void binderfs(void) {
    int mk=mkdir("/dev/binderfs",0755)?-errno:0;
    int mnt=mount("binder","/dev/binderfs","binder",0,"stats=global")?-errno:0;
    say("binderfs mkdir=%d mount=%d chmod=%d",mk,mnt,chmod("/dev/binderfs",0755)?-errno:0);
    static const char *const devs[]={"binder","hwbinder","vndbinder"};
    for(unsigned i=0;i<3;i++) {
        char from[64], to[64];
        snprintf(from,sizeof(from),"/dev/binderfs/%s",devs[i]);
        snprintf(to,sizeof(to),"/dev/%s",devs[i]);
        int l=symlink(from,to)?-errno:0;
        say("binderfs %s symlink=%d chmod=%d",devs[i],l,chmod(from,0666)?-errno:0);
    }
}

static int boot(const char *self) {
    alarm(100);
    say("boot pid=%d uid=%d",(int)getpid(),(int)getuid());
    selinux();
    binderfs();
    properties();
    features();

    char *sm_argv[]={"/system/bin/servicemanager",0};
    pid_t sm=spawn(sm_argv,-1,-1);
    say("boot servicemanager pid=%d",(int)sm);
    char *serve_argv[]={(char *)self,"serve",0};
    pid_t srv=spawn(serve_argv,-1,-1);
    say("boot server pid=%d",(int)srv);

    /* The B4 rendezvous: an abstract name the App's other runs cannot collide with. */
    char sock[64];
    int sl=snprintf(sock,sizeof(sock),"%cappos-m2-12-%d-%ld",0,(int)getpid(),(long)time(0));
    int ls=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un a;
    memset(&a,0,sizeof(a));
    a.sun_family=AF_UNIX;
    memcpy(a.sun_path,sock,(size_t)sl);
    if(ls<0 || bind(ls,(struct sockaddr *)&a,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+(size_t)sl)) || listen(ls,1))
        say("boot listen errno=%d",errno);

    int go[2], ack[2];
    if(pipe2(go,O_CLOEXEC) || pipe2(ack,O_CLOEXEC)) return 1;
    char gofd[16], ackfd[16], name[64];
    snprintf(gofd,sizeof(gofd),"%d",go[0]);
    snprintf(ackfd,sizeof(ackfd),"%d",ack[1]);
    /* The name travels with a leading '@' for the NUL. */
    snprintf(name,sizeof(name),"@%s",sock+1);
    char *client_argv[]={(char *)self,"client",gofd,ackfd,name,0};
    pid_t cl=spawn(client_argv,go[0],ack[1]);
    say("boot client pid=%d",(int)cl);
    close(go[0]);
    close(ack[1]);

    struct pollfd p={ls,POLLIN,0};
    int conn=poll(&p,1,30000)==1?accept4(ls,0,0,SOCK_CLOEXEC):-1;
    if(conn<0) say("boot accept errno=%d",errno);
    else {
        struct ucred c;
        socklen_t len=sizeof(c);
        int r=getsockopt(conn,SOL_SOCKET,SO_PEERCRED,&c,&len);
        say("boot peercred=%d pid=%d uid=%d gid=%d",r?-errno:0,(int)c.pid,(int)c.uid,(int)c.gid);
        close(conn);
    }

    if(!wait_line(ack[0],"called\n")) {
        char *list[]={SERVICE,"list",0};
        char *check[]={SERVICE,"check",NAME,0};
        char *absent[]={SERVICE,"check","appos.m212.absent",0};
        char *callv[]={SERVICE,"call",NAME,"1","i32","41",0};
        say("service list exit=%d",run(list));
        say("service check exit=%d",run(check));
        say("service check absent exit=%d",run(absent));
        say("service call exit=%d",run(callv));

        tell(go[1],"link\n");
        if(!wait_line(ack[0],"linked\n")) {
            say("boot kill servicemanager=%d",kill(sm,SIGKILL));
            say("boot servicemanager reaped=%d",reap(sm,10));
            tell(go[1],"sm-killed\n");
            if(!wait_line(ack[0],"checked\n")) {
                say("boot kill server=%d",kill(srv,SIGKILL));
                say("boot server reaped=%d",reap(srv,10));
                tell(go[1],"server-killed\n");
            }
        }
    }
    say("boot client exit=%d",reap(cl,30));
    kill(sm,SIGKILL);
    kill(srv,SIGKILL);
    say("probe done");
    return 0;
}

int main(int argc, char **argv) {
    if(argc>=2 && !strcmp(argv[1],"serve")) return serve();
    if(argc>=5 && !strcmp(argv[1],"client")) {
        char sock[64];
        snprintf(sock,sizeof(sock),"%s",argv[4]);
        sock[0]=0;
        return client(atoi(argv[2]),atoi(argv[3]),sock);
    }
    if(argc>=2 && !strcmp(argv[1],"boot")) return boot(argv[0]);
    say("usage: %s boot|serve|client",argv[0]);
    return 2;
}
