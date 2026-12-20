/* Guest loading. Which guest depends on where this runs: the App's files/guest
 * holds the image's bootstrap linker64 (device-run stages it), and alpine has a
 * real PIE plus interpreter. A case with neither fails rather than skips. The
 * full runs exec the production loader, so main.c's guest path is what is tested. */
#include "shim/shim.h"
#include "elfload/elfload.h"
#include "tests/runner.h"
#include <asm/errno.h>
#include <linux/wait.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define DEVICE_ROOT "systems/aosp34-arm64-r04"
#define DEVICE_GUEST "/system/bin/bootstrap/linker64"
#define DEVICE_PIE "/m1_06_pie"
#define DEVICE_LIBS "/systems/aosp34-arm64-r04/system/lib64/bootstrap"
#define X86_GUEST "/bin/busybox"
#define X86_INTERP "/lib/ld-musl-x86_64.so.1"
#define MEMFD_CLOEXEC 1U
#define OUTPUT_CAP 8192
#define RUN_NS 20000000000ULL
#define SIG_BIT(sig) (1UL<<((sig)-1))
/* Builtins only. A command would be a real execve, which leaves the loader until
 * exec interception exists, and would report on that process instead. */
#define READ_STATUS "while read -r l; do echo \"$l\"; done </proc/self/status"

static int on_device(void) { return s3(faccessat,AT_FDCWD_,DEVICE_ROOT DEVICE_GUEST,4)==0; }
static const char *guest_root(void) { return on_device()?DEVICE_ROOT:""; }
static const char *guest_path(void) { return on_device()?DEVICE_GUEST:X86_GUEST; }

static int contains(const char *hay, const char *needle) {
    size_t n=slen(needle);
    for(;*hay;hay++) {
        size_t i=0;
        while(i<n && hay[i]==needle[i]) i++;
        if(i==n) return 1;
    }
    return 0;
}
static char *append(char *p, const char *s) { while(*s) *p++=*s++; return p; }
static int contains_at(const char *at, const char *word) {
    while(*word) if(*at++!=*word++) return 0;
    return 1;
}
/* The hex mask after a /proc/<pid>/status key; ash sets bits of its own. */
static unsigned long status_mask(const char *text, const char *key) {
    size_t n=slen(key);
    for(;*text;text++) {
        size_t i=0;
        while(i<n && text[i]==key[i]) i++;
        if(i<n) continue;
        unsigned long v=0;
        for(text+=n;(*text>='0' && *text<='9') || (*text>='a' && *text<='f');text++)
            v=v*16+(unsigned long)(*text<='9'?*text-'0':*text-'a'+10);
        return v;
    }
    return ~0UL;
}

/* One info line: the evidence a device run leaves about what the guest printed. */
static void note_as(const char *check, const char *kind, int status, const char *output) {
    char line[900], *p=line;
    p=append(p,"{\"check\":\""); p=append(p,check);
    p=append(p,"\",\"case\":\""); p=append(p,kind);
    p=append(p,"\",\"result\":\"info\",\"detail\":{\"status\":");
    char digits[16]; unsigned n=0; unsigned v=(unsigned)status;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *p++=digits[--n];
    p=append(p,",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)output;*s && p<line+860;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\'; *p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=append(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}
/* M6-15: a debug loader that dies of a fault or an exec abort says so on stderr first
 * (shim/signal.c, boot_fail). That line gets a row of its own, whatever came before it. */
static const char *fault_line(const char *output) {
    for(const char *p=output;*p;p++)
        if((p==output || p[-1]=='\n') && (contains_at(p,"appos-fault ") || contains_at(p,"appos-abort ")))
            return p;
    return 0;
}
static void note(const char *check, int status, const char *output) {
    note_as(check,"observed",status,output);
    const char *fault=fault_line(output);
    if(fault) note_as(check,"fault",status,fault);
}

/* /proc/self/exe is the test flavor; the production loader is its sibling. */
static long loader_path(char *out, size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}

/* Start the production loader on a guest, capture its stdout and stderr. */
static long run_guest(const char *path, char *const *guest_args, char *const *envp, int armed,
                      char *output, int *status) {
    static char loader[ELF_MAX_PATH];
    char *argv[16], *exec_env[64];
    long r=loader_path(loader,sizeof(loader));
    if(r) return r;
    unsigned n=0;
    argv[n++]="/init"; argv[n++]=(char *)guest_root(); argv[n++]=(char *)path;
    while(*guest_args && n<15) argv[n++]=*guest_args++;
    argv[n]=0;
    int p[2];
    r=s2(pipe2,p,O_CLOEXEC);
    if(r) return r;
    long pid=forkproc();
    if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);
        s3(dup3,p[1],2,0);
        /* What ART leaves behind in every App child. */
        unsigned long held=SIG_BIT(SIGUSR1);
        struct __kernel_sigaction ignore={.sa_handler=SIG_IGN};
        s4(rt_sigprocmask,SIG_BLOCK,&held,0,8);
        s4(rt_sigaction,SIGUSR2,&ignore,0,8);
        char *const *env=envp;
        if(armed) {
            /* What a later exec intercept will do: the filter is already on. */
            if(shim_install(&shim_default_config)) die(90);
            if(shim_build_exec_env(exec_env,64,envp)<0) die(91);
            env=exec_env;
        }
        die((int)-s3(execve,loader,argv,env));
    }
    s1(close,p[1]);
    size_t got=0;
    uint64_t deadline=now()+RUN_NS;
    for(;;) {
        if(now()>=deadline) { s2(kill,pid,SIGKILL); break; }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
        if(k==-EINTR) continue;
        if(k<=0) break;
        got+=(size_t)k;
        if(got==OUTPUT_CAP-1) break;
    }
    output[got]=0;
    s1(close,p[0]);
    long w;
    do w=waitfor(pid,status,0); while(w==-EINTR);
    return w==pid?0:w;
}

static int maps_perms(unsigned long addr, char perms[5]) {
    static char maps[256*1024];
    long n=readfile("/proc/self/maps",maps,sizeof(maps));
    if(n<=0) return 0;
    for(char *line=maps;*line;) {
        unsigned long lo=0, hi=0;
        char *p=line;
        for(;*p!='-';p++) lo=lo*16+(unsigned long)(*p<='9'?*p-'0':*p-'a'+10);
        for(p++;*p!=' ';p++) hi=hi*16+(unsigned long)(*p<='9'?*p-'0':*p-'a'+10);
        if(addr>=lo && addr<hi) { memcpy(perms,p+1,4); perms[4]=0; return 1; }
        while(*line && *line!='\n') line++;
        if(*line) line++;
    }
    return 0;
}

static int check_segments(const struct elf_image *e) {
    const Elf64_Phdr *ph=(const Elf64_Phdr *)e->phdr;
    int loads=0;
    for(unsigned i=0;i<e->phnum;i++) {
        const Elf64_Phdr *p=&ph[i];
        if(p->p_type!=PT_LOAD) continue;
        loads++;
        char perms[5];
        unsigned long at=e->bias+p->p_vaddr;
        if(!maps_perms(at,perms)) return 1;
        if((perms[0]=='r')!=!!(p->p_flags&PF_R) || (perms[1]=='w')!=!!(p->p_flags&PF_W) ||
           (perms[2]=='x')!=!!(p->p_flags&PF_X) || perms[3]!='p') return 2;
        if(p->p_memsz>p->p_filesz && *(volatile char *)(at+p->p_memsz-1)) return 3;
    }
    return loads?0:4;
}

static struct guest_image image;
static long load_guest(const struct boot_info *boot, struct guest_spec *spec) {
    static char *const no_args[]={0};
    spec->root=guest_root(); spec->path=guest_path();
    spec->argv=no_args; spec->envp=boot->envp; spec->auxv=guest_auxv_of(boot->envp);
    return guest_load(spec,&image);
}

CASE(m1_06_layout) {
    struct guest_spec spec;
    long r=load_guest(boot,&spec);
    if(r) return 1;
    const struct elf_image *e=&image.exe;
    unsigned long loader=(unsigned long)__image_start;
    if((e->lo|e->hi)&(PAGE-1) || e->hi<=e->lo) return 2;
    if(e->hi+ELF_LOADER_MARGIN>loader && e->lo<loader+ELF_LOADER_MARGIN) return 3;
    if(e->phdr<e->lo || e->phdr>=e->hi || e->phent!=sizeof(Elf64_Phdr)) return 4;
    const Elf64_Ehdr *h=(const Elf64_Ehdr *)e->lo;
    if(((const unsigned char *)h)[1]!='E' || e->entry!=e->bias+h->e_entry) return 5;
    if(on_device()) {
        /* A linker running as the program: nothing above it, and 64 KiB segments. */
        if(image.has_interp || image.entry!=e->entry || e->bias&0xffff) return 6;
    } else {
        if(!image.has_interp || !equal(e->interp,X86_INTERP)) return 7;
        if(image.entry!=image.interp.entry || image.interp.interp[0]) return 8;
        if(image.interp.hi>e->lo && image.interp.lo<e->hi) return 9;
        int c=check_segments(&image.interp);
        if(c) return 20+c;
    }
    int c=check_segments(e);
    return c?30+c:0;
}

CASE(m1_06_stack_view) {
    struct guest_spec spec;
    if(load_guest(boot,&spec)) return 1;
    char *argv[]={"guest-arg0","guest-arg1",0};
    char *envp[]={"A=1","B=two",0};
    spec.argv=argv; spec.envp=envp;
    size_t size=guest_stack_size(&spec);
    char *area=anon(size+PAGE);
    if(bad((long)area)) return 2;
    if(guest_stack_fill(area,size-1,&spec,&image)) return 3;
    unsigned long sp=guest_stack_fill(area,size,&spec,&image);
    if(!sp || sp&15 || sp<(unsigned long)area) return 4;
    unsigned long *w=(unsigned long *)sp;
    char *top=area+size;
    if(*w++!=2) return 5;
    for(unsigned i=0;i<2;i++) {
        char *s=(char *)*w++;
        if(s<area || s>=top || !equal(s,argv[i])) return 6;
    }
    if(*w++) return 7;
    for(unsigned i=0;i<2;i++) {
        char *s=(char *)*w++;
        if(s<area || s>=top || !equal(s,envp[i])) return 8;
    }
    if(*w++) return 9;
    unsigned long seen=0;
    const unsigned long base=image.has_interp?image.interp.bias:0;
    for(;w[0];w+=2) {
        unsigned long type=w[0], value=w[1];
        if(type<64) {
            if(seen>>type&1) return 10;
            seen|=1UL<<type;
        }
        /* Nothing the guest reads may lead it back into the loader. */
        if(value>=(unsigned long)__image_start && value<(unsigned long)__image_end) return 11;
        switch(type) {
        case AT_PHDR: if(value!=image.exe.phdr) return 12; break;
        case AT_PHENT: if(value!=sizeof(Elf64_Phdr)) return 13; break;
        case AT_PHNUM: if(value!=image.exe.phnum) return 14; break;
        case AT_BASE: if(value!=base) return 15; break;
        case AT_ENTRY: if(value!=image.exe.entry) return 16; break;
        case AT_PAGESZ: if(value!=boot->at_pagesz) return 17; break;
        case AT_RANDOM: if(value!=boot->at_random) return 18; break;
        case AT_EXECFN:
            if((char *)value<area || (char *)value>=top || !equal((char *)value,spec.path)) return 19;
            break;
        }
    }
    unsigned long need=1UL<<AT_PHDR|1UL<<AT_PHENT|1UL<<AT_PHNUM|1UL<<AT_BASE|1UL<<AT_ENTRY|
                       1UL<<AT_PAGESZ|1UL<<AT_RANDOM|1UL<<AT_EXECFN;
    if((seen&need)!=need) return 20;
    return w[1]?21:0;
}

/* A small image for what the real guests never show. */
#define MINI_FILE (2*PAGE)
struct mini {
    Elf64_Ehdr e;
    Elf64_Phdr ph[3];
    char pad[MINI_FILE-sizeof(Elf64_Ehdr)-3*sizeof(Elf64_Phdr)];
};
_Static_assert(sizeof(struct mini)==MINI_FILE, "mini image size");

static void mini_init(struct mini *m) {
    memset(m,0,sizeof(*m));
    memcpy(m->e.e_ident,"\177ELF",4);
    m->e.e_ident[EI_CLASS]=ELFCLASS64;
    m->e.e_ident[EI_DATA]=ELFDATA2LSB;
    m->e.e_type=ET_DYN;
    m->e.e_machine=(unsigned short)ARCH_AUDIT;
    m->e.e_phoff=sizeof(Elf64_Ehdr);
    m->e.e_phentsize=sizeof(Elf64_Phdr);
    m->e.e_phnum=3;
    m->ph[0]=(Elf64_Phdr){.p_type=PT_LOAD,.p_flags=PF_R,.p_filesz=MINI_FILE,.p_memsz=MINI_FILE,.p_align=PAGE};
}

static long mini_load(const struct mini *m, size_t file, struct elf_image *out) {
    long fd=s2(memfd_create,"m1_06",MEMFD_CLOEXEC);
    if(fd<0) return fd-1000;
    if(writeall((int)fd,m,file)<0) return -1001;
    long r=elf_load((int)fd,out);
    s1(close,fd);
    return r;
}

static long mini_try(const struct mini *m) {
    static struct elf_image out;
    long r=mini_load(m,MINI_FILE,&out);
    if(!r) s2(munmap,out.lo,out.hi-out.lo);
    return r;
}

CASE(m1_06_reject) {
    static struct mini good, m;
    mini_init(&good);
#define EXPECT(id,want,...) do { m=good; __VA_ARGS__; if(mini_try(&m)!=(want)) return id; } while(0)
    EXPECT(1,0,);
    EXPECT(2,-ENOEXEC,m.e.e_ident[1]='X');
    EXPECT(3,-ENOEXEC,m.e.e_ident[EI_CLASS]=ELFCLASS32);
    EXPECT(4,-ENOEXEC,m.e.e_machine=(unsigned short)(m.e.e_machine+1));
    EXPECT(5,-ENOEXEC,m.e.e_type=ET_REL);
    EXPECT(6,-ENOEXEC,m.e.e_phnum=0);
    EXPECT(7,-ENOEXEC,m.e.e_phnum=ELF_MAX_PHDRS+1);
    EXPECT(8,-ENOEXEC,m.e.e_phentsize=32);
    EXPECT(9,-ENOEXEC,m.ph[0].p_type=PT_NULL);
    EXPECT(10,-ENOEXEC,m.ph[0].p_filesz=MINI_FILE+1);
    EXPECT(11,-ENOEXEC,m.ph[0].p_memsz=1);
    EXPECT(12,-ENOEXEC,m.ph[0].p_vaddr=1);
    EXPECT(13,-ENOEXEC,m.ph[0].p_memsz=m.ph[0].p_filesz=~0UL/2);
    EXPECT(14,-ENOEXEC,m.ph[0].p_align=3*PAGE);
    /* Falling and overlapping segments. */
    EXPECT(15,-ENOEXEC,m.ph[1]=m.ph[0]);
    EXPECT(16,-ENOEXEC,m.ph[0].p_vaddr=4*PAGE;m.ph[1]=good.ph[0]);
    /* Headers that are not inside any segment. */
    EXPECT(17,-ENOEXEC,m.e.e_phoff=PAGE;m.ph[0].p_filesz=PAGE;m.ph[0].p_memsz=PAGE);
    EXPECT(18,-ENOEXEC,m.e.e_phoff=MINI_FILE*4);
    /* PT_INTERP: unterminated, out of the file, too long. */
    memcpy(good.pad+64,"/x\0",3);
    unsigned long interp=(unsigned long)(good.pad-(char *)&good)+64;
    EXPECT(19,-ENOEXEC,m.ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=interp,.p_filesz=2});
    EXPECT(20,-ENOEXEC,m.ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=MINI_FILE,.p_filesz=3});
    EXPECT(21,-ENOEXEC,m.ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=interp,.p_filesz=ELF_MAX_PATH+1});
    EXPECT(22,0,m.ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=interp,.p_filesz=3});
    /* Fixed images may not touch the loader, nor anything mapped. */
    unsigned long fixed=(unsigned long)__image_start;
    EXPECT(23,-EADDRINUSE,m.e.e_type=ET_EXEC;m.ph[0].p_vaddr=fixed);
    void *busy=anon(2*PAGE);
    if(bad((long)busy)) return 24;
    EXPECT(25,-EEXIST,m.e.e_type=ET_EXEC;m.ph[0].p_vaddr=(unsigned long)busy);
#undef EXPECT
    return 0;
}

CASE(m1_06_bss_and_align) {
    static struct mini m;
    static struct elf_image out;
    mini_init(&m);
    memset(m.pad+sizeof(m.pad)-PAGE/2,0x5a,PAGE/2);   /* file bytes past p_filesz */
    /* A read-only segment with bss in its last file page, 64 KiB aligned. */
    m.ph[0].p_filesz=MINI_FILE-PAGE/2;
    m.ph[0].p_memsz=4*PAGE;
    m.ph[0].p_align=0x10000;
    long r=mini_load(&m,MINI_FILE,&out);
    if(r) return 1;
    if(out.lo&0xffff || out.hi-out.lo!=4*PAGE || out.bias!=out.lo) return 2;
    const volatile char *mem=(const char *)out.lo;
    if(mem[0]!=0x7f || mem[MINI_FILE-PAGE/2-1]!=0) return 3;
    for(unsigned long i=MINI_FILE-PAGE/2;i<4*PAGE;i+=256) if(mem[i]) return 4;
    char perms[5];
    if(!maps_perms(out.lo+PAGE,perms) || !equal(perms,"r--p")) return 5;
    if(!maps_perms(out.lo+3*PAGE,perms) || !equal(perms,"r--p")) return 6;
    /* A fixed image lands exactly where it says. */
    unsigned long fixed=0x10000000UL;
    mini_init(&m);
    m.e.e_type=ET_EXEC;
    m.ph[0].p_vaddr=fixed;
    r=mini_load(&m,MINI_FILE,&out);
    if(r) return 7;
    if(out.bias || out.lo!=fixed || out.phdr!=fixed+sizeof(Elf64_Ehdr)) return 8;
    return 0;
}

CASE(m1_06_guest_output) {
    static char output[OUTPUT_CAP];
    int status=-1;
    char *x86_args[]={"echo","m1-06-guest-reached-main",0};
    char *device_args[]={0};
    long r=run_guest(guest_path(),on_device()?device_args:x86_args,boot->envp,0,output,&status);
    if(r) return 1;
    note("m1_06_guest_output",status,output);
    if(status) return 2;
    return contains(output,on_device()?"Usage: ":"m1-06-guest-reached-main")?0:3;
}

/* The second way in: exec under a filter already installed, as every later guest
 * process arrives. The guest must not see the marker that told the loader so. */
CASE(m1_06_armed_exec) {
    static char output[OUTPUT_CAP];
    int status=-1;
    char *env[]={"M1_06_MARK=visible",0};
    char *x86_args[]={"sh","-c","export; " READ_STATUS,0};
    char *device_args[]={0};
    long r=run_guest(guest_path(),on_device()?device_args:x86_args,env,1,output,&status);
    if(r) return 1;
    note("m1_06_armed_exec",status,output);
    if(status) return 2;
    if(contains(output,"APPOS_SHIM_ARMED")) return 3;
    if(on_device()) return contains(output,"Usage: ")?0:4;
    if(!contains(output,"M1_06_MARK='visible'")) return 5;
    /* exec keeps what the parent guest blocked and ignored. */
    if(status_mask(output,"SigBlk:	")!=SIG_BIT(SIGUSR1)) return 6;
    return status_mask(output,"SigIgn:	")&SIG_BIT(SIGUSR2)?0:7;
}

/* Real libc over the shim: a forked subshell, then a handler reached through the
 * guest's own sigaction, sigprocmask and sigreturn. */
CASE(m1_06_guest_shell) {
    static char output[OUTPUT_CAP];
    int status=-1;
    char *x86_args[]={"sh","-c","(echo sub); trap 'echo caught' USR1; kill -USR1 $$; echo end; "
                      READ_STATUS,0};
    char *device_args[]={"--help",0};
    long r=run_guest(guest_path(),on_device()?device_args:x86_args,boot->envp,0,output,&status);
    if(r) return 1;
    note("m1_06_guest_shell",status,output);
    if(status) return 2;
    if(on_device()) return contains(output,"Usage: ")?0:3;
    if(!contains(output,"sub") || !contains(output,"caught") || !contains(output,"end")) return 4;
    /* The first guest starts clean of what the App's process held. */
    if(status_mask(output,"SigBlk:	")) return 5;
    return status_mask(output,"SigIgn:	")&SIG_BIT(SIGUSR2)?6:0;
}

/* An executable plus an interpreter: the interpreter gets control and finds the
 * executable through AT_PHDR and AT_ENTRY. On the device that is NDK code on the
 * image's own linker and libc. LD_LIBRARY_PATH stands in for the path translation
 * of M2-05, and the printed lines are bionic's thread, fork and signal paths over
 * the shim. */
/* M6-15: the report a debug loader leaves when a process on its way into a guest dies
 * early. A child dies three ways with fd 2 on a pipe: a fault in a new image (only
 * boot_fault_arm has run), a fault under an installed shim, and an exec abort. Each must
 * still end in SIGSEGV, as the kernel's would, and say where. */
static int fault_child(int mode, char *output) {
    int p[2];
    if(s2(pipe2,p,O_CLOEXEC)) return 1;
    long pid=forkproc();
    if(pid<0) return 2;
    if(!pid) {
        s3(dup3,p[1],2,0);
        boot_stage=BOOT_STAGE_GUEST;
        if(mode==0) boot_fault_arm();
        if(mode==1 && shim_install(&shim_default_config)) die(90);
        if(mode==2) boot_fail(BOOT_STAGE_LOAD,-ENOMEM);
        *(volatile int *)8=1;
        die(91);
    }
    s1(close,p[1]);
    size_t got=0;
    for(;;) {
        long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
        if(k==-EINTR) continue;
        if(k<=0 || (got+=(size_t)k)==OUTPUT_CAP-1) break;
    }
    output[got]=0;
    s1(close,p[0]);
    int status=0;
    long w;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    if(w!=pid) return 3;
    note_as("m1_06_fault_report","observed",status,output);
    return (status&0x7f)==SIGSEGV?0:4;
}
CASE(m1_06_fault_report) {
    static char output[OUTPUT_CAP];
    int r=fault_child(0,output);
    if(r) return 10+r;
    if(!contains(output,"appos-fault sig=11 code=1 addr=0x8 ") || !contains(output," in=loader via=dfl stage=guest ")
       || !contains(output," thread=none") || !contains(output," pc=[")) return 20;
    r=fault_child(1,output);
    if(r) return 30+r;
    if(!contains(output,"appos-fault sig=11 code=1 addr=0x8 ") || !contains(output," via=dfl stage=guest ")
       || !contains(output," depth=0 ")) return 40;
    r=fault_child(2,output);
    if(r) return 50+r;
    return contains(output,"appos-abort stage=3 err=-12\n")?0:60;
}

/* One run of the device PIE: 0, or which line it missed. */
static int pie_once(char *output, char *libs, int *status) {
    char *args[]={"m1-06-arg",0};
    char *env[]={libs,"APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
    *status=-1;
    long r=run_guest(DEVICE_PIE,args,env,0,output,status);
    if(r) return 4;
    if(*status) return 5;
    if(!contains(output,"pie-main argc=2 argv1=m1-06-arg")) return 6;
    if(!contains(output,"pie-auxv entry=1 execfn=" DEVICE_PIE)) return 7;
    if(!contains(output,"pie-thread created=0 joined=1 tls=7")) return 8;
    if(!contains(output,"pie-fork exit=42")) return 9;
    return contains(output,"pie-signal caught=1")?0:10;
}
static int pie_libs(char *libs) {
    char *p=append(libs,"LD_LIBRARY_PATH=");
    long n=s2(getcwd,p,ELF_MAX_PATH);
    if(n<=0) return 3;
    append(p+n-1,DEVICE_LIBS);
    return 0;
}

CASE(m1_06_pie_reaches_main) {
    static char output[OUTPUT_CAP], libs[ELF_MAX_PATH+32];
    int status=-1;
    char *x86_args[]={"echo","pie-main",0};
    if(!on_device()) {
        long r=run_guest(X86_GUEST,x86_args,boot->envp,0,output,&status);
        if(r) return 1;
        note("m1_06_pie_reaches_main",status,output);
        return !status && contains(output,"pie-main")?0:2;
    }
    if(pie_libs(libs)) return 3;
    int r=pie_once(output,libs,&status);
    if(r!=4) note("m1_06_pie_reaches_main",status,output);
    return r;
}

/* M6-15: the PIE over and over, the rare early SIGSEGV's repro loop. Never in "all" (the
 * runner skips soak_ cases there): device-run.sh <serial> <label> soak_m1_06_pie|soak_m1_06_par.
 * Only failures leave an observed row (and a fault row when the loader said why), then
 * one count row per worker. _par runs SOAK_WORKERS loops at once, the load they put on
 * each other being the point. */
#define SOAK_NS 260000000000ULL
#define SOAK_WORKERS 4
#define SOAK_NOTES 20
static void soak_count(const char *check, int worker, long runs, long failed, int first_code) {
    char line[256], *p=line;
    char digits[24];
    const long values[]={worker,runs,failed,first_code};
    const char *const keys[]={"worker","runs","failed","first_code"};
    p=append(p,"{\"check\":\""); p=append(p,check);
    p=append(p,"\",\"case\":\"count\",\"result\":\"info\",\"detail\":{");
    for(unsigned k=0;k<4;k++) {
        if(k) *p++=',';
        *p++='"'; p=append(p,keys[k]); p=append(p,"\":");
        unsigned long v=(unsigned long)values[k];
        unsigned n=0;
        do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
        while(n) *p++=digits[--n];
    }
    p=append(p,"}}\n");
    writeall(1,line,(size_t)(p-line));
}
static int soak_worker(const char *check, int worker, uint64_t deadline) {
    static char output[OUTPUT_CAP], libs[ELF_MAX_PATH+32];
    if(pie_libs(libs)) return 3;
    long runs=0, failed=0;
    int first=0;
    while(now()<deadline) {
        int status=-1;
        int r=pie_once(output,libs,&status);
        runs++;
        if(!r) continue;
        if(failed<SOAK_NOTES && r!=4) note(check,status,output);
        failed++;
        if(!first) first=r;
    }
    soak_count(check,worker,runs,failed,first);
    return failed?1:0;
}
static int soak(const char *check, int workers) {
    if(!on_device()) return 0;
    uint64_t deadline=now()+SOAK_NS;
    long pids[SOAK_WORKERS];
    for(int w=0;w<workers;w++) {
        pids[w]=forkproc();
        if(pids[w]<0) return 2;
        if(!pids[w]) die(soak_worker(check,w,deadline));
    }
    int bad=0;
    for(int w=0;w<workers;w++) {
        int status=0;
        long r;
        do r=waitfor(pids[w],&status,0); while(r==-EINTR);
        if(r!=pids[w] || status) bad=1;
    }
    return bad?5:0;
}
CASE_TIMEOUT(soak_m1_06_pie,290) { return soak("soak_m1_06_pie",1); }
CASE_TIMEOUT(soak_m1_06_par,290) { return soak("soak_m1_06_par",SOAK_WORKERS); }
