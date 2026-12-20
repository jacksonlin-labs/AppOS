/* Boot inputs and instance-local module state, through the production filter. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/capability.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define DATA "/data/m208-"
static const char expected_bootconfig[]=
    "androidboot.boot_devices = \"a003600.virtio_mmio\"\n"
    "androidboot.dalvik.vm.heapsize = \"576m\"\n"
    "androidboot.debug.hwui.renderer = \"skiagl\"\n"
    "androidboot.debug.sf.nobootanimation = \"1\"\n"
    "androidboot.hardware = \"ranchu\"\n"
    "androidboot.hardware.gltransport = \"pipe\"\n"
    "androidboot.hardware.vulkan = \"ranchu\"\n"
    "androidboot.logcat = \"*:V\"\n"
    "androidboot.opengles.version = \"196609\"\n"
    "androidboot.qemu = \"1\"\n"
    "androidboot.qemu.adb.pubkey = \"\"\n"
    "androidboot.qemu.avd_name = \"Pixel_7\"\n"
    "androidboot.qemu.camera_hq_edge_processing = \"0\"\n"
    "androidboot.qemu.camera_protocol_ver = \"1\"\n"
    "androidboot.qemu.cpuvulkan.version = \"4206592\"\n"
    "androidboot.qemu.gltransport.drawFlushInterval = \"800\"\n"
    "androidboot.qemu.gltransport.name = \"pipe\"\n"
    "androidboot.qemu.hwcodec.avcdec = \"2\"\n"
    "androidboot.qemu.hwcodec.hevcdec = \"2\"\n"
    "androidboot.qemu.hwcodec.vpxdec = \"2\"\n"
    "androidboot.qemu.settings.system.screen_off_timeout = \"2147483647\"\n"
    "androidboot.qemu.skin = \"pixel_7\"\n"
    "androidboot.qemu.vsync = \"60\"\n"
    "androidboot.serialno = \"EMULATOR36X6X11X0\"\n"
    "androidboot.vbmeta.digest = \"253e1a8d74ff31dd7324224f982d55a240cf2b89826fb32d7a43e607345f98e3\"\n"
    "androidboot.vbmeta.hash_alg = \"sha256\"\n"
    "androidboot.vbmeta.size = \"6656\"\n"
    "androidboot.veritymode = \"enforcing\"\n";
static const char expected_cmdline[]=
    "console=ttynull stack_depot_disable=on cgroup_disable=pressure kasan.page_alloc.sample=10 "
    "kasan.stacktrace=off kvm-arm.mode=protected bootconfig ioremap_guard 8250.nr_uarts=1 "
    "no_timer_check console=ttyAMA0,38400 keep_bootcon earlyprintk=ttyAMA0 loop.max_part=7 "
    "printk.devkmsg=on bootconfig mac80211_hwsim.radios=0\n";

/* Device /data survives instances. Delete only this case file's own prior files. */
static void wipe(void) {
    static const char *const paths[]={DATA "a.ko",DATA "b.ko",DATA "bad.ko",DATA "dash.ko"};
    for(unsigned i=0;i<sizeof(paths)/sizeof(paths[0]);i++) gc(unlinkat,AT_FDCWD_,paths[i],0,0);
}
static int setup(int image) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(image?shim_service_attach_image():shim_service_attach()) return 93;
    if(image) wipe();
    return 0;
}
static long open_(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0600); }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int contains(const char *s,long n,const char *t) {
    size_t len=slen(t);for(long i=0;i+(long)len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long text(const char *p,char *out,size_t size) {
    long f=open_(p,O_RDONLY);if(f<0) return f;
    size_t done=0;
    while(done<size) {
        long n=gc(read,f,out+done,size-done,0);
        if(n<0) { gc(close,f,0,0,0);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    gc(close,f,0,0,0);return (long)done;
}
static int equals(const char *path,const char *expected) {
    char b[4096];long n=text(path,b,sizeof(b));return n==(long)slen(expected) && same(b,expected,(size_t)n);
}
static long stat_(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static int absent(const char *name) {
    char b[4096];long n=text("/proc/modules",b,sizeof(b));return n>=0 && !contains(b,n,name);
}
static int live_a(void) {
    return equals("/proc/modules","appos_a 4096 0 - Live 0x0000000000000000 (E)\n")
        && equals("/sys/module/appos_a/initstate","live\n");
}

/* No compiler-produced .ko fixture: just ELF64, section headers, shstrtab and modinfo. */
static size_t module(unsigned char *b,const char *name,const char *depends) {
    static const char strings[]="\0.shstrtab\0.modinfo\0";
    memset(b,0,1024);
    Elf64_Ehdr *h=(void *)b;memcpy(h->e_ident,ELFMAG,SELFMAG);
    h->e_ident[EI_CLASS]=ELFCLASS64;h->e_ident[EI_DATA]=ELFDATA2LSB;h->e_ident[EI_VERSION]=EV_CURRENT;
    h->e_type=ET_REL;h->e_version=EV_CURRENT;
#ifdef __aarch64__
    h->e_machine=EM_AARCH64;
#else
    h->e_machine=EM_X86_64;
#endif
    h->e_ehsize=sizeof(*h);h->e_shoff=sizeof(*h);h->e_shentsize=sizeof(Elf64_Shdr);h->e_shnum=3;h->e_shstrndx=1;
    Elf64_Shdr *s=(void *)(b+h->e_shoff);size_t at=sizeof(*h)+3*sizeof(*s);
    s[1].sh_name=1;s[1].sh_type=SHT_STRTAB;s[1].sh_offset=at;s[1].sh_size=sizeof(strings);s[1].sh_addralign=1;
    memcpy(b+at,strings,sizeof(strings));at+=sizeof(strings);
    s[2].sh_name=11;s[2].sh_type=SHT_PROGBITS;s[2].sh_offset=at;s[2].sh_addralign=1;
    memcpy(b+at,"name=",5);at+=5;memcpy(b+at,name,slen(name)+1);at+=slen(name)+1;
    memcpy(b+at,"depends=",8);at+=8;memcpy(b+at,depends,slen(depends)+1);at+=slen(depends)+1;
    s[2].sh_size=at-s[2].sh_offset;return at;
}
static long make_module(const char *path,const char *name,const char *depends) {
    unsigned char b[1024] __attribute__((aligned(8)));size_t n=module(b,name,depends);
    long f=open_(path,O_CREAT|O_EXCL|O_RDWR);if(f<0) return f;
    if(gc(write,f,b,n,0)!=(long)n) { gc(close,f,0,0,0);return -EIO; }
    /* finit reads the whole file regardless of the caller's current offset. */
    return f;
}
static long load(long f,long flags) { return gc(finit_module,f,"debug=1",flags,0); }
static long remove_(const char *name) { return gc(delete_module,name,O_NONBLOCK,0,0); }

CASE(m2_08_bootconfig) {
    int r=setup(1);if(r) return r;
    CHECK(1,equals("/proc/bootconfig",expected_bootconfig));
    unsigned lines=0;for(size_t i=0;i<sizeof(expected_bootconfig)-1;i++) if(expected_bootconfig[i]=='\n') lines++;
    CHECK(2,lines==28);CHECK(3,contains(expected_bootconfig,sizeof(expected_bootconfig)-1,"androidboot.hardware.gltransport = \"pipe\"\n"));
    struct stat st;CHECK(4,stat_("/proc/bootconfig",&st)==0 && st.st_mode==(S_IFREG|0444) && !st.st_uid && !st.st_gid);
    CHECK(5,gc(fchmodat,AT_FDCWD_,"/proc/bootconfig",0440,0)==0);
    CHECK(6,equals("/proc/bootconfig",expected_bootconfig));
    CHECK(7,open_("/proc/bootconfig",O_WRONLY)==-EACCES);
    long f=open_("/proc/bootconfig",O_RDONLY);CHECK(8,f>=0);
    CHECK(9,gc(write,f,"bad",3,0)==-EBADF);gc(close,f,0,0,0);
    CHECK(10,equals("/proc/bootconfig",expected_bootconfig));return 0;
}
CASE(m2_08_cmdline) {
    int r=setup(1);if(r) return r;
    CHECK(1,equals("/proc/cmdline",expected_cmdline));
    CHECK(2,gc(fchmodat,AT_FDCWD_,"/proc/cmdline",0440,0)==0);
    CHECK(3,equals("/proc/cmdline",expected_cmdline));
    CHECK(4,open_("/proc/cmdline",O_WRONLY)==-EACCES);
    long f=open_("/proc/cmdline",O_RDONLY);CHECK(5,f>=0);
    CHECK(6,gc(write,f,"bad",3,0)==-EBADF);gc(close,f,0,0,0);
    CHECK(7,equals("/proc/cmdline",expected_cmdline));return 0;
}
CASE(m2_08_devicetree) {
    int r=setup(1);if(r) return r;struct stat st;
    CHECK(1,stat_("/proc/device-tree/firmware/android",&st)==-ENOENT);
    CHECK(2,open_("/proc/device-tree/firmware/android/compatible",O_RDONLY)==-ENOENT);
    CHECK(3,stat_("/sys/firmware/devicetree/base/firmware/android",&st)==-ENOENT);
    CHECK(4,stat_("/proc/device-tree",&st)==0 && S_ISDIR(st.st_mode));
    CHECK(5,stat_("/sys/firmware/devicetree",&st)==0 && S_ISDIR(st.st_mode));return 0;
}
CASE(m2_08_finit) {
    int r=setup(1);if(r) return r;long f=make_module(DATA "a.ko","appos_a","");CHECK(1,f>=0);
    CHECK(2,load(f,3)==0);CHECK(3,live_a());
    CHECK(4,equals("/sys/module/appos_a/refcnt","0\n") && equals("/sys/module/appos_a/taint","E\n"));
    CHECK(5,equals("/sys/module/appos_a/coresize","4096\n") && equals("/sys/module/appos_a/initsize","0\n"));
    struct stat st;
    CHECK(6,stat_("/sys/module/appos_a",&st)==0 && S_ISDIR(st.st_mode));
    CHECK(7,stat_("/sys/module/appos_a/holders",&st)==0 && S_ISDIR(st.st_mode));
    CHECK(8,stat_("/sys/module/appos_a/parameters",&st)==0 && S_ISDIR(st.st_mode));
    CHECK(9,load(f,0)==-EEXIST);CHECK(10,live_a());
    CHECK(11,remove_("appos_a")==0);CHECK(12,absent("appos_a"));
    CHECK(13,stat_("/sys/module/appos_a",&st)==-ENOENT && open_("/sys/module/appos_a/initstate",O_RDONLY)==-ENOENT);
    CHECK(14,remove_("appos_a")==-ENOENT);CHECK(15,absent("appos_a"));gc(close,f,0,0,0);return 0;
}
CASE(m2_08_deps) {
    int r=setup(1);if(r) return r;
    long a=make_module(DATA "a.ko","appos_a","");long b=make_module(DATA "b.ko","appos_b","appos_a");CHECK(1,a>=0 && b>=0);
    CHECK(2,load(b,0)==-ENOENT);CHECK(3,absent("appos_b"));
    CHECK(4,load(a,0)==0);CHECK(5,live_a());CHECK(6,load(b,0)==0);
    static const char both[]="appos_b 4096 0 - Live 0x0000000000000000 (E)\nappos_a 4096 1 appos_b, Live 0x0000000000000000 (E)\n";
    CHECK(7,equals("/proc/modules",both) && equals("/sys/module/appos_a/refcnt","1\n"));
    CHECK(8,remove_("appos_a")==-EWOULDBLOCK);CHECK(9,equals("/proc/modules",both));
    CHECK(10,remove_("appos_b")==0);CHECK(11,live_a() && equals("/sys/module/appos_a/refcnt","0\n"));
    CHECK(12,remove_("appos_a")==0);CHECK(13,absent("appos_a") && absent("appos_b"));return 0;
}
CASE(m2_08_init_module) {
    int r=setup(1);if(r) return r;unsigned char b[1024] __attribute__((aligned(8)));size_t n=module(b,"appos_a","");
    CHECK(1,gc(init_module,b,n,"debug=1",0)==0);CHECK(2,live_a());
    CHECK(3,gc(init_module,b,n,"",0)==-EEXIST);CHECK(4,live_a());
    CHECK(5,remove_("appos_a")==0);CHECK(6,absent("appos_a"));return 0;
}
CASE(m2_08_errors) {
    int r=setup(1);if(r) return r;
    long f=make_module(DATA "a.ko","appos_a","");CHECK(1,f>=0);
    CHECK(2,gc(init_module,"not ELF",7,"",0)==-ENOEXEC);CHECK(3,absent("appos_a"));
    long badfd=open_(DATA "bad.ko",O_CREAT|O_EXCL|O_RDWR);CHECK(4,badfd>=0 && gc(write,badfd,"not ELF",7,0)==7);
    CHECK(5,load(badfd,0)==-ENOEXEC);CHECK(6,absent("appos_a"));
    CHECK(7,gc(init_module,1,64,"",0)==-EFAULT);
    CHECK(8,gc(finit_module,f,1,0,0)==-EFAULT);CHECK(9,gc(delete_module,1,0,0,0)==-EFAULT);
    CHECK(10,load(f,4)==-EINVAL);CHECK(11,absent("appos_a"));
    CHECK(12,gc(finit_module,-1,"",0,0)==-EBADF);
    CHECK(13,load(f,0)==0);CHECK(14,live_a());
    CHECK(15,gc(delete_module,"appos_a",1,0,0)==-EINVAL);CHECK(16,live_a());
    CHECK(17,gc(delete_module,"appos_a",O_NONBLOCK|O_TRUNC,0,0)==0);CHECK(18,absent("appos_a"));
    long d=make_module(DATA "dash.ko","appos-dash","");CHECK(19,d>=0 && load(d,0)==0);
    CHECK(20,equals("/sys/module/appos_dash/initstate","live\n"));
    unsigned char b[1024] __attribute__((aligned(8)));size_t n=module(b,"appos_dash","");
    CHECK(21,gc(init_module,b,n,"",0)==-EEXIST);
    CHECK(22,remove_("appos-dash")==0);CHECK(23,absent("appos_dash"));
    struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};
    struct __user_cap_data_struct caps[2],saved[2];CHECK(24,gc(capget,&h,saved,0,0)==0);memcpy(caps,saved,sizeof(caps));
    caps[0].effective&=~(1U<<CAP_SYS_MODULE);CHECK(25,gc(capset,&h,caps,0,0)==0);
    memset(caps,0,sizeof(caps));CHECK(26,gc(capget,&h,caps,0,0)==0 && !(caps[0].effective&(1U<<CAP_SYS_MODULE)));
    CHECK(27,load(f,0)==-EPERM && gc(init_module,b,n,"",0)==-EPERM && remove_("appos_a")==-EPERM
        && gc(finit_module,-1,"",0,0)==-EPERM);
    CHECK(28,absent("appos_a") && absent("appos_dash"));
    CHECK(29,gc(capset,&h,saved,0,0)==0);CHECK(30,gc(capget,&h,caps,0,0)==0 && same(caps,saved,sizeof(caps)));
    CHECK(31,load(f,0)==0);CHECK(32,live_a());CHECK(33,remove_("appos_a")==0);CHECK(34,absent("appos_a"));return 0;
}

static long host_text(const char *path,char *b,size_t size) {
    long fd=s4(openat,AT_FDCWD_,path,O_RDONLY,0);if(fd<0) return fd;
    long n=s3(read,fd,b,size);s1(close,fd);return n;
}
CASE(m2_08_host_root_unchanged) {
    char before[4096],after[4096];long n=host_text("/proc/bootconfig",before,sizeof(before));
    struct stat dt;long dt_before=s4(newfstatat,AT_FDCWD_,"/proc/device-tree/firmware/android",&dt,0);
    long fw_before=s4(newfstatat,AT_FDCWD_,"/sys/firmware/devicetree",&dt,0);
    int r=setup(0);if(r) return r;
    CHECK(1,gc(init_module,1,64,1,0)==0);CHECK(2,gc(finit_module,-1,1,0,0)==0);CHECK(3,gc(delete_module,1,0,0,0)==0);
    long m=text("/proc/bootconfig",after,sizeof(after));CHECK(4,m==n && (n<0 || same(before,after,(size_t)n)));
    CHECK(5,m!=(long)(sizeof(expected_bootconfig)-1) || !same(after,expected_bootconfig,(size_t)m));
    CHECK(6,stat_("/proc/device-tree/firmware/android",&dt)==dt_before);
    CHECK(7,stat_("/sys/firmware/devicetree",&dt)==fw_before);return 0;
}
