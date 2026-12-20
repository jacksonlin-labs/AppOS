/* M4-01: the Launcher on the App's display, and a touch of the App's reaching it.
 *
 *   m4_01_launcher   the real init with APPOS_GFX_HOST (device only)
 *
 * The instance boots as m4_05_boot's does (`/init @boot /system/bin/init selinux_setup`,
 * a fresh /data, the guest's logd read as a stream from 2 s on with APPOS_HOST_ROOT=1)
 * until init has run its sys.boot_completed=1 actions and the Launcher has been
 * displayed. Then the App plays a swipe up on its own window (a GESTURE connection,
 * gfx/entry/appos_gfx_wire.h): the same handler a finger's MotionEvents go through
 * turns it into multi-touch protocol B on the guest's /dev/input/event1. Then a back
 * key the same way. What success looks like, and where it is read:
 *   logd, main     EventHub/InputReader took virtio_input_multi_touch_1 as a touchscreen
 *                  and qwerty2 as a keyboard.
 *   logd, system   ActivityTaskManager's "Displayed com.android.launcher3/...".
 *   logd, events   input_focus (62001) naming the Launcher's window: it has focus;
 *                  input_interaction (62000) after the swipe naming it: InputDispatcher
 *                  sent the touch there.
 *   the App        GESTURE played every step, its backend sent INPUT records, and
 *                  PixelCopy of the frame after the swipe differs from the one before
 *                  (all apps opened over the workspace) in more than MIN_CHANGED pixels.
 * Two signals each, since Pixel 7's logd can lose lines in a burst (M4-05). Only
 * APPOS_HOST_ROOT is set, for the logd socket: an App's own boot sets neither switch. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define CONSOLE_CAP (8U<<20)
#define LOG_CAP (6U<<20)
#define CASE_S 300
/* boot_completed and the Launcher by then, or the case gives up. */
#define BOOT_NS 225000000000ULL
/* After both: the Launcher's first frames, and the logd burst of boot_completed. */
#define SETTLE_NS 8000000000ULL
#define SMALL_NS 2000000000ULL
#define EINTR_ 4
#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_SEQPACKET_ 5
#define SOCK_CLOEXEC_ 02000000
#define O_DIRECTORY_ 0200000
#define GFX_MAGIC 0x58464741u
#define GFX_KIND_QUERY 3
#define GFX_KIND_GESTURE 4
#define GFX_W 480
#define GFX_H 800
/* 2% of the 480 x 800 frame. */
#define MIN_CHANGED 7680
#define KEYCODE_BACK 4
#define TAG_INPUT_INTERACTION 62000
#define TAG_INPUT_FOCUS 62001
#define LOG_ID_EVENTS 2

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static const char *find_in(const char *hay,size_t n,const char *t) {
    size_t len=slen(t);
    for(size_t i=0;i+len<=n;i++) if(same(hay+i,t,len)) return hay+i;
    return 0;
}
static char *cat(char *p,const char *s) { while(*s) *p++=*s++; return p; }
static long parse_num(const char *s,const char **end) {
    long n=0;int any=0,neg=0;
    if(*s=='-') { neg=1;s++; }
    while(*s>='0' && *s<='9') { n=n*10+(*s++-'0');any=1; }
    if(end) *end=s;
    return any?(neg?-n:n):-1;
}

static const char *gfx_host(const struct boot_info *b) {
    static const char key[]="APPOS_GFX_HOST=";
    for(char **e=b->envp;*e;e++) {
        size_t i=0;while(i<sizeof(key)-1 && (*e)[i]==key[i]) i++;
        if(i==sizeof(key)-1 && (*e)[i]) return *e+i;
    }
    return 0;
}

/* -- the App's backend: QUERY (status, PixelCopy points) and GESTURE ------------------ */

static long connect_app(const char *name) {
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    size_t len=slen(name);if(!len || len>100) return -EINVAL;
    memcpy(addr.path+1,name,len);
    long fd=s3(socket,AF_UNIX_,SOCK_STREAM_|SOCK_CLOEXEC_,0);if(fd<0) return fd;
    long r=s3(connect,fd,&addr,2+1+len);
    if(r) { s1(close,fd);return r; }
    return fd;
}
static long read_full(long fd,void *p,size_t n) {
    size_t have=0;
    while(have<n) {
        long k=s3(read,fd,(char *)p+have,n-have);
        if(k==-EINTR_) continue;
        if(k<=0) return -EIO;
        have+=(size_t)k;
    }
    return 0;
}
static char status_json[16384];
static long status_len;
static long query(const char *name,const int32_t *xy,unsigned n) {
    status_len=-1;
    long fd=connect_app(name);if(fd<0) return fd;
    struct { uint32_t magic,kind; uint64_t arg; } h={GFX_MAGIC,GFX_KIND_QUERY,n};
    long r=writeall(fd,&h,sizeof(h));r=r<0?r:0;
    if(!r && n) { r=writeall(fd,xy,8UL*n);r=r<0?r:0; }
    uint32_t size=0;
    if(!r) r=read_full(fd,&size,4);
    if(!r && size>=sizeof(status_json)) r=-E2BIG;
    if(!r) r=read_full(fd,status_json,size);
    s1(close,fd);
    if(r) return r;
    status_json[size]=0;status_len=(long)size;
    return 0;
}
static long jnum(const char *key) {
    char pat[48];char *p=cat(cat(cat(pat,"\""),key),"\":");*p=0;
    const char *s=status_len>0?find_in(status_json,(size_t)status_len,pat):0;
    return s?parse_num(s+slen(pat),0):-1;
}
/* The i-th point of "px":[r,g,b,...] as one number: Main.readback's (-n, k) points
 * answer a count, spread over the three bytes. */
static long px(unsigned i) {
    const char *s=status_len>0?find_in(status_json,(size_t)status_len,"\"px\":["):0;
    if(!s) return -1;
    s+=6;
    long v=0;
    for(unsigned k=0;k<=i;k++) {
        v=0;
        for(unsigned c=0;c<3;c++) {
            const char *e;long b=parse_num(s,&e);if(b<0) return -1;
            v=v<<8|b;s=e;
            if(*s==',') s++;
        }
    }
    return v;
}
static long gesture(const char *name,const int32_t *steps,unsigned n) {
    long fd=connect_app(name);if(fd<0) return fd;
    struct { uint32_t magic,kind; uint64_t arg; } h={GFX_MAGIC,GFX_KIND_GESTURE,n};
    long r=writeall(fd,&h,sizeof(h));r=r<0?r:0;
    if(!r) { r=writeall(fd,steps,16UL*n);r=r<0?r:0; }
    int32_t rc=-1;
    if(!r) r=read_full(fd,&rc,4);
    s1(close,fd);
    return r?r:rc;
}

/* A swipe up the middle of the workspace, clear of the gesture area at the bottom:
 * Launcher3 opens all apps. {op, x, y, ms}: 0 down, 1 move, 2 up, 3 key. */
static const int32_t swipe[]={
    0,240,560,16, 1,240,520,16, 1,240,470,16, 1,240,410,16, 1,240,350,16,
    1,240,290,16, 1,240,230,16, 1,240,180,16, 2,240,160,0,
};
#define NSWIPE 9
static const int32_t back[]={3,KEYCODE_BACK,0,0};
/* A tap on OK of the boot-time "There's an internal problem with your device" dialog
 * (the build-consistency check: VINTF cannot read /proc/config.gz here), where it sits on
 * the 480 x 800 display at 240 dpi. It cannot be cancelled with BACK. */
static const int32_t tap_ok[]={0,390,485,60, 2,390,485,0};

/* -- the boot ---------------------------------------------------------------------------- */

static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
static long fresh_data(void) {
    char *argv[]={"sh","-c","chmod -R u+rwX systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata 2>/dev/null;"
                  " rm -rf systems/aosp34-arm64-r04/rw/data systems/aosp34-arm64-r04/rw/metadata systems/aosp34-arm64-r04/rw/vdc-encrypted",0};
    char *envp[]={"PATH=/system/bin",0};
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) die((int)-s3(execve,"/system/bin/sh",argv,envp));
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR_);
    return w==pid && status==0?0:-EIO;
}
/* logd's socket in the guest's tmpfs: systems/aosp34-arm64-r04/tmpfs/<pid>/<n>/socket/NAME. */
static long guest_socket(const char *name,int type) {
    static char dirs[4096],subs[4096];
    struct { uint16_t family; char path[108]; } addr={AF_UNIX_,{0}};
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(top<0) return top;
    long n=s3(getdents64,top,dirs,sizeof(dirs));
    s1(close,top);
    size_t nl0=slen(name);
    for(long i=0;i<n;) {
        const char *dir=dirs+i+19;unsigned short rec;memcpy(&rec,dirs+i+16,2);i+=rec;
        if(dir[0]<'0' || dir[0]>'9') continue;
        char path[160]="systems/aosp34-arm64-r04/tmpfs/";size_t pl=31,nl=slen(dir);
        if(nl>20) continue;
        memcpy(path+pl,dir,nl);pl+=nl;path[pl]=0;
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
        if(d<0) continue;
        long m=s3(getdents64,d,subs,sizeof(subs));
        s1(close,d);
        for(long j=0;j<m;) {
            const char *sub=subs+j+19;unsigned short rec2;memcpy(&rec2,subs+j+16,2);j+=rec2;
            if(sub[0]<'0' || sub[0]>'9') continue;
            size_t sl=slen(sub);if(pl+1+sl+8+nl0+1>=sizeof(addr.path)) continue;
            size_t q=0;
            memcpy(addr.path,path,pl);q=pl;addr.path[q++]='/';
            memcpy(addr.path+q,sub,sl);q+=sl;
            memcpy(addr.path+q,"/socket/",8);q+=8;
            memcpy(addr.path+q,name,nl0+1);q+=nl0;
            long fd=s3(socket,AF_UNIX_,type|SOCK_CLOEXEC_,0);if(fd<0) return fd;
            if(!s3(connect,fd,&addr,2+q+1)) return fd;
            s1(close,fd);
        }
    }
    return -ENOENT;
}

/* Whether ueventd made NAME in the guest's /dev: a tmpfs, systems/aosp34-arm64-r04/tmpfs/<pid>/<n>/. */
static int dev_node_made(const char *name) {
    static char dirs[4096],subs[4096];
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(top<0) return 0;
    long n=s3(getdents64,top,dirs,sizeof(dirs));
    s1(close,top);
    for(long i=0;i<n;) {
        const char *dir=dirs+i+19;unsigned short rec;memcpy(&rec,dirs+i+16,2);i+=rec;
        if(dir[0]<'0' || dir[0]>'9' || slen(dir)>20) continue;
        char path[160]="systems/aosp34-arm64-r04/tmpfs/";
        char *p=cat(path+(sizeof("systems/aosp34-arm64-r04/tmpfs/")-1),dir);*p=0;
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
        if(d<0) continue;
        long m=s3(getdents64,d,subs,sizeof(subs));
        s1(close,d);
        for(long j=0;j<m;) {
            const char *sub=subs+j+19;unsigned short rec2;memcpy(&rec2,subs+j+16,2);j+=rec2;
            if(sub[0]<'0' || sub[0]>'9' || slen(sub)>20) continue;
            char full[200];char *q=cat(cat(cat(cat(full,path),"/"),sub),"/");q=cat(q,name);*q=0;
            if(!s3(faccessat,AT_FDCWD_,full,0)) return 1;
        }
    }
    return 0;
}

/* The names in the guest's /dev (the tmpfs with socket/ in it), for the notes. */
static char dev_names[4096];
static void dev_list(void) {
    static char dirs[4096],subs[4096],ents[16384];
    char *w=dev_names;
    long top=s4(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
    if(top<0) return;
    long n=s3(getdents64,top,dirs,sizeof(dirs));
    s1(close,top);
    for(long i=0;i<n;) {
        const char *dir=dirs+i+19;unsigned short rec;memcpy(&rec,dirs+i+16,2);i+=rec;
        if(dir[0]<'0' || dir[0]>'9' || slen(dir)>20) continue;
        char path[160]="systems/aosp34-arm64-r04/tmpfs/";
        char *p=cat(path+(sizeof("systems/aosp34-arm64-r04/tmpfs/")-1),dir);*p=0;
        long d=s4(openat,AT_FDCWD_,path,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
        if(d<0) continue;
        long m=s3(getdents64,d,subs,sizeof(subs));
        s1(close,d);
        for(long j=0;j<m;) {
            const char *sub=subs+j+19;unsigned short rec2;memcpy(&rec2,subs+j+16,2);j+=rec2;
            if(sub[0]<'0' || sub[0]>'9' || slen(sub)>20) continue;
            char full[200];char *q=cat(cat(cat(full,path),"/"),sub);*q=0;
            char probe[220];char *r=cat(cat(probe,full),"/socket");*r=0;
            if(s3(faccessat,AT_FDCWD_,probe,0)) continue;
            long e=s4(openat,AT_FDCWD_,full,O_RDONLY|O_DIRECTORY_|O_CLOEXEC,0);
            if(e<0) continue;
            long k=s3(getdents64,e,ents,sizeof(ents));
            s1(close,e);
            for(long t=0;t<k;) {
                const char *ent=ents+t+19;unsigned short rec3;memcpy(&rec3,ents+t+16,2);t+=rec3;
                if(ent[0]=='.') continue;
                if(w+slen(ent)+2>=dev_names+sizeof(dev_names)) return;
                w=cat(cat(w,ent)," ");*w=0;
            }
            return;
        }
    }
}

/* -- what logd says ---------------------------------------------------------------------- */

struct run {
    int status, killed;
    long completed_ms, displayed_ms, focus_ms, touch_ms, kbd_ms, logd_ms, gesture_ms;
    long interaction_ms, interactions, interactions_launcher, focus_launcher, focus_now, dismissed;
    unsigned eventhub_touch, reader_touch, eventhub_kbd, reader_kbd, ss_fatal, launcher_died;
    unsigned long log_entries;
    uint64_t start;
};
static struct run x;
static long instance_pid, console_fd=-1, logd_fd=-1;
static char console[CONSOLE_CAP];
static size_t got;
static unsigned long dropped;
static char store[LOG_CAP];
static size_t stored, store_dropped;
static long ms_now(void) { return (long)((now()-x.start)/1000000); }

static void keep_text(const char *s,size_t n) {
    for(size_t i=0;i<n;i++) {
        if(stored>=LOG_CAP-1) { store_dropped++;return; }
        unsigned char c=(unsigned char)s[i];
        store[stored++]=c<32 || c>126?' ':(char)c;
    }
}
static void keep_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) { char c=d[--n];keep_text(&c,1); }
}
static void keep_line(long ms,const char *tag,size_t tl,const char *msg,size_t ml) {
    keep_num((unsigned long)ms);keep_text(" ",1);
    keep_text(tag,tl<40?tl:40);keep_text(": ",2);
    while(ml && (msg[ml-1]=='\n' || !msg[ml-1])) ml--;
    keep_text(msg,ml<500?ml:500);
    if(stored<LOG_CAP-1) store[stored++]='\n';
}
static int kept_tag(const char *tag) {
    static const char *const tags[]={"EventHub","InputReader","InputDispatcher","InputManager",
        "InputManager-JNI","ActivityTaskManager","WindowManager","Launcher","QuickstepLauncher",
        "AllAppsTransitionController","AndroidRuntime"};
    for(unsigned i=0;i<sizeof(tags)/sizeof(tags[0]);i++) if(equal(tag,tags[i])) return 1;
    return 0;
}
/* "name='DEVICE'" with a class or source among WANT. */
static int names(const char *msg,size_t ml,const char *device,const char *want) {
    char pat[64];char *p=cat(cat(cat(pat,"name='"),device),"'");*p=0;
    return find_in(msg,ml,pat) && find_in(msg,ml,want);
}
static void text_entry(const char *tag,size_t tl,const char *msg,size_t ml,unsigned prio) {
    if(equal(tag,"EventHub") && find_in(msg,ml,"New device:")) {
        if(names(msg,ml,"virtio_input_multi_touch_1","TOUCH")) { x.eventhub_touch++;if(x.touch_ms<0) x.touch_ms=ms_now(); }
        if(names(msg,ml,"qwerty2","KEYBOARD")) { x.eventhub_kbd++;if(x.kbd_ms<0) x.kbd_ms=ms_now(); }
    }
    if(equal(tag,"InputReader") && find_in(msg,ml,"Device added:")) {
        if(names(msg,ml,"virtio_input_multi_touch_1","TOUCHSCREEN")) { x.reader_touch++;if(x.touch_ms<0) x.touch_ms=ms_now(); }
        if(names(msg,ml,"qwerty2","KEYBOARD")) { x.reader_kbd++;if(x.kbd_ms<0) x.kbd_ms=ms_now(); }
    }
    if(equal(tag,"ActivityTaskManager") && find_in(msg,ml,"Displayed com.android.launcher3/") && x.displayed_ms<0)
        x.displayed_ms=ms_now();
    if(find_in(msg,ml,"FATAL EXCEPTION IN SYSTEM PROCESS")) x.ss_fatal++;
    if(equal(tag,"ActivityManager") && find_in(msg,ml,"Process com.android.launcher3 ") && find_in(msg,ml,"has died"))
        x.launcher_died++;
    if(kept_tag(tag) || prio>=6 || (equal(tag,"ActivityManager") && find_in(msg,ml,"has died")))
        keep_line(ms_now(),tag,tl,msg,ml);
}
/* An events entry: int32 tag, then the typed payload; only its text matters here. */
static void event_entry(const char *pay,size_t len) {
    if(len<4) return;
    uint32_t tag;memcpy(&tag,pay,4);
    if(tag!=TAG_INPUT_INTERACTION && tag!=TAG_INPUT_FOCUS) return;
    int launcher=find_in(pay+4,len-4,"launcher3")!=0;
    if(tag==TAG_INPUT_FOCUS) {
        if(find_in(pay+4,len-4,"Focus entering")) x.focus_now=launcher;
        if(launcher && find_in(pay+4,len-4,"ntering")) { x.focus_launcher++;if(x.focus_ms<0) x.focus_ms=ms_now(); }
        keep_line(ms_now(),"input_focus",11,pay+4,len-4);
    } else {
        x.interactions++;
        if(launcher && x.gesture_ms>=0) {
            x.interactions_launcher++;
            if(x.interaction_ms<0) x.interaction_ms=ms_now();
        }
        keep_line(ms_now(),"input_interaction",17,pay+4,len-4);
    }
}
static void logd_entry(const char *entry,long k) {
    uint16_t len,hdr;memcpy(&len,entry,2);memcpy(&hdr,entry+2,2);
    if(hdr<24 || (long)hdr+len>k || len<1) return;
    x.log_entries++;
    uint32_t lid;memcpy(&lid,entry+20,4);
    const char *pay=entry+hdr;
    if(lid==LOG_ID_EVENTS) { event_entry(pay,len);return; }
    if(len<3) return;
    unsigned prio=(unsigned char)pay[0];
    const char *tag=pay+1;size_t tl=slen(tag);
    if(1+tl+1>len) return;
    const char *msg=tag+tl+1;size_t ml=slen(msg);
    text_entry(tag,tl,msg,ml,prio);
}
static void logd_open(void) {
    long fd=guest_socket("logdr",SOCK_SEQPACKET_);
    if(fd<0) return;
    const char cmd[]="stream lids=0,2,3,4";
    if(writeall(fd,cmd,sizeof(cmd))<0) { s1(close,fd);return; }
    logd_fd=fd;x.logd_ms=ms_now();
}

/* The console and logd's stream until UNTIL; 1 when the console has ended. */
static int drain(uint64_t until) {
    static char spill[65536], entry[5200];
    while(now()<until) {
        struct pollfd ready[2]={{(int)console_fd,POLLIN,0},{(int)logd_fd,POLLIN,0}};
        struct timespec tick={0,50000000};
        long n=s5(ppoll,ready,logd_fd>=0?2:1,&tick,0,0);
        if(n<=0) continue;
        if(logd_fd>=0 && (ready[1].revents&(POLLIN|POLLHUP|POLLERR))) {
            long k=s3(read,logd_fd,entry,sizeof(entry)-1);
            if(k>0) { entry[k]=0;logd_entry(entry,k); }
            else if(k!=-EINTR_) { s1(close,logd_fd);logd_fd=-1; }
        }
        if(ready[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            int full=got>=CONSOLE_CAP-1;
            long k=full?s3(read,console_fd,spill,sizeof(spill)):s3(read,console_fd,console+got,CONSOLE_CAP-1-got);
            if(k==-EINTR_) continue;
            if(k<=0) return 1;
            if(full) dropped+=(unsigned long)k; else got+=(size_t)k;
        }
    }
    console[got]=0;
    return 0;
}

#define COMPLETED "init: processing action (sys.boot_completed=1)"
static long run_boot(const char *host) {
    static char loader[1024];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    static char env_host[128]="APPOS_GFX_HOST=";
    size_t k=slen(host);memcpy(env_host+15,host,k+1);
    char *argv[]={"/init","@boot","/system/bin/init","selinux_setup",0};
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",
                  env_host,"APPOS_HOST_ROOT=1","APPOS_TRACE=1",0};
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    instance_pid=pid;console_fd=p[0];
    got=0;
    x.start=now();
    uint64_t deadline=x.start+BOOT_NS, next_try=0;
    size_t scanned=0;
    while(now()<deadline) {
        if(drain(now()+200000000ULL)) return -EPIPE;
        if(logd_fd<0 && now()>=next_try && now()-x.start>2000000000ULL) {
            logd_open();next_try=now()+1000000000ULL;
        }
        if(x.completed_ms<0) {
            size_t from=scanned>64?scanned-64:0;
            if(find_in(console+from,got-from,COMPLETED)) x.completed_ms=ms_now();
            scanned=got;
        }
        if(x.completed_ms>=0 && (x.displayed_ms>=0 || x.focus_ms>=0)) break;
    }
    if(drain(now()+SETTLE_NS)) return -EPIPE;
    return 0;
}

/* -- notes --------------------------------------------------------------------------------- */

static char line[60000];
static char *lp;
static void put_text(const char *s,size_t n) {
    for(size_t i=0;i<n && lp<line+sizeof(line)-64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(c=='"' || c=='\\') { *lp++='\\';*lp++=(char)c; }
        else if(c=='\n') { *lp++='\\';*lp++='n'; }
        else *lp++=c<32 || c>126?' ':(char)c;
    }
}
static void put_num(unsigned long v) {
    char d[24];unsigned n=0;do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *lp++=d[--n];
}
static void put_kv(const char *k,long v) {
    *lp++=',';*lp++='"';lp=cat(lp,k);*lp++='"';*lp++=':';
    if(v<0) { *lp++='-';v=-v; }
    put_num((unsigned long)v);
}
static void note_begin(const char *check) {
    lp=cat(cat(cat(line,"{\"check\":\""),check),"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"output\":\"");
}
static void note_end(void) { lp=cat(lp,"\"}}\n");writeall(1,line,(size_t)(lp-line)); }
static void logd_notes(void) {
    unsigned part=0;
    note_begin("m4_01_logd");
    for(size_t i=0;i<stored;) {
        size_t e=i;while(e<stored && store[e]!='\n') e++;
        if(lp>line+sizeof(line)-1200) {
            note_end();part++;
            char name[32];char *q=cat(name,"m4_01_logd_");
            unsigned v=part;char d[8];unsigned dn=0;do { d[dn++]=(char)('0'+v%10);v/=10; } while(v);
            while(dn) *q++=d[--dn];
            *q=0;note_begin(name);
        }
        put_text(store+i,e-i);*lp++='\\';*lp++='n';
        i=e+1;
    }
    note_end();
    note_begin("m4_01_dev");put_text(dev_names,slen(dev_names));note_end();
    note_begin("m4_01_console_input");
    for(size_t i=0;i<got;) {
        size_t e=i;while(e<got && console[e]!='\n') e++;
        if((find_in(console+i,e-i,"input/") || find_in(console+i,e-i,"/dev/input") || find_in(console+i,e-i,"InputReader") ||
            find_in(console+i,e-i,"EventHub") || find_in(console+i,e-i,"Coldboot") || find_in(console+i,e-i,"ueventd: nr")) && !find_in(console+i,e-i," cred ") &&
           lp<line+sizeof(line)-600) {
            put_text(console+i,e-i<300?e-i:300);*lp++='\\';*lp++='n';
        }
        i=e+1;
    }
    note_end();
    note_begin("m4_01_console_tail");
    size_t from=got>3000?got-3000:0;
    put_text(console+from,got-from);
    note_end();
}

static long dev_event1, dev_event12;
struct app { long gfx_query, inputs0, inputs1, gestures, swipe_rc, back_rc, changed, back_changed, saved, density; };
static struct app a;
static void summary(void) {
    lp=cat(line,"{\"check\":\"m4_01_launcher\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    put_num((unsigned long)x.status);
    put_kv("completed_ms",x.completed_ms);put_kv("displayed_ms",x.displayed_ms);put_kv("focus_ms",x.focus_ms);
    put_kv("focus_launcher",x.focus_launcher);put_kv("touch_ms",x.touch_ms);put_kv("kbd_ms",x.kbd_ms);
    put_kv("eventhub_touch",x.eventhub_touch);put_kv("reader_touch",x.reader_touch);
    put_kv("eventhub_kbd",x.eventhub_kbd);put_kv("reader_kbd",x.reader_kbd);
    put_kv("gesture_ms",x.gesture_ms);put_kv("interaction_ms",x.interaction_ms);
    put_kv("interactions",x.interactions);put_kv("interactions_launcher",x.interactions_launcher);
    put_kv("swipe_rc",a.swipe_rc);put_kv("back_rc",a.back_rc);put_kv("changed",a.changed);
    put_kv("back_changed",a.back_changed);put_kv("frame_saved",a.saved);
    put_kv("inputs_before",a.inputs0);put_kv("inputs_after",a.inputs1);put_kv("gestures",a.gestures);
    put_kv("dev_event1",dev_event1);put_kv("dev_event12",dev_event12);
    put_kv("density",a.density);put_kv("gfx_query",a.gfx_query);
    put_kv("focus_now",x.focus_now);put_kv("dismissed",x.dismissed);
    put_kv("ss_fatal",x.ss_fatal);put_kv("launcher_died",x.launcher_died);
    put_kv("logd_ms",x.logd_ms);put_kv("log_entries",(long)x.log_entries);put_kv("log_kept",(long)stored);
    put_kv("log_dropped",(long)store_dropped);put_kv("console_bytes",(long)got);put_kv("console_dropped",(long)dropped);
    lp=cat(lp,"}}\n");
    writeall(1,line,(size_t)(lp-line));
}

/* -- the case ---------------------------------------------------------------------------- */

static void finish(void) {
    drain(now()+SMALL_NS);
    if(logd_fd>=0) { s1(close,logd_fd);logd_fd=-1; }
    s2(kill,instance_pid,SIGKILL);x.killed=1;
    drain(now()+SMALL_NS/2);
    s1(close,console_fd);
    long w;
    do w=waitfor(instance_pid,&x.status,0); while(w==-EINTR_);
}
static int launcher_checks(const char *host) {
    x.completed_ms=x.displayed_ms=x.focus_ms=x.touch_ms=x.kbd_ms=x.logd_ms=x.gesture_ms=x.interaction_ms=-1;
    a.swipe_rc=a.back_rc=a.changed=a.back_changed=a.saved=-1;
    CHECK(1,!fresh_data());
    long boot=run_boot(host);
    int ready=!boot && x.completed_ms>=0 && (x.displayed_ms>=0 || x.focus_ms>=0);
    dev_event1=dev_node_made("input/event1");dev_event12=dev_node_made("input/event12");
    dev_list();
    if(ready) {
        /* With a touchscreen, AMS shows its error dialogs (shouldShowDialogs), and one
         * takes the focus from the Launcher: a tap on OK closes it; BACK what else comes
         * (a crash dialog, M4-04). Both through the App's handlers. */
        for(int i=0;i<4 && !x.focus_now;i++) {
            if(i==0 ? gesture(host,tap_ok,2)==2 : gesture(host,back,1)==1) x.dismissed++;
            drain(now()+3000000000ULL);
        }
        static const int32_t before[]={-3,0};
        a.gfx_query=query(host,before,1);
        a.inputs0=jnum("inputs");a.density=jnum("density");
        a.swipe_rc=gesture(host,swipe,NSWIPE);
        x.gesture_ms=ms_now();
        drain(now()+3000000000ULL);
        static const int32_t after[]={-4,0,-2,0,-3,1};
        if(!query(host,after,3)) { a.changed=px(0);a.saved=px(1); }
        a.back_rc=gesture(host,back,1);
        drain(now()+2500000000ULL);
        static const int32_t closed[]={-4,1};
        if(!query(host,closed,1)) a.back_changed=px(0);
        if(!query(host,0,0)) { a.inputs1=jnum("inputs");a.gestures=jnum("gestures"); }
    }
    finish();
    summary();
    logd_notes();
    CHECK(2,!boot);
    CHECK(3,x.completed_ms>=0);
    /* The touchscreen and the keyboard, as InputReader took them. */
    CHECK(4,x.reader_touch || x.eventhub_touch);
    CHECK(5,x.reader_kbd || x.eventhub_kbd);
    /* The Launcher shown and focused. */
    CHECK(6,x.displayed_ms>=0 || x.focus_ms>=0);
    CHECK(7,!a.gfx_query);
    /* The App's handler played the swipe and sent its events. */
    CHECK(8,a.swipe_rc==NSWIPE);
    CHECK(9,a.inputs1>a.inputs0 && a.inputs0>=0);
    /* InputDispatcher gave it to the Launcher, and the frame changed. */
    CHECK(10,x.interactions_launcher>0);
    CHECK(11,a.changed>MIN_CHANGED);
    CHECK(12,a.back_rc==1);
    CHECK(13,!x.ss_fatal && !x.launcher_died);
    CHECK(14,x.killed && (x.status&127)==SIGKILL);
    return 0;
}
CASE_TIMEOUT(m4_01_launcher,CASE_S) {
    if(on_x86()) return 0;
    const char *host=gfx_host(boot);
    CHECK(80,host);
    int r=launcher_checks(host);long clean=fresh_data();return r?r:clean?41:0;
}
