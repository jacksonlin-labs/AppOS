#define APPOS_ENTRY
#include "sys.h"
#include "boot.h"
#include "shim/shim.h"
#include "elfload/elfload.h"
#ifdef APPOS_TEST
#include "tests/runner.h"
#endif

static void boot_text(char **p, const char *s) { while(*s) *(*p)++=*s++; }
static void boot_num(char **p, unsigned long v) {
    char digits[32]; unsigned n=0;
    do { digits[n++]=(char)('0'+v%10); v/=10; } while(v);
    while(n) *(*p)++=digits[--n];
}
static void boot_report(const struct boot_info *b, int argv_ok, int entry_ok, int phdr_ok) {
    char line[768], *p=line;
    boot_text(&p,"{\"check\":\"M1-01\",\"case\":\"boot\",\"result\":\"");
    boot_text(&p,argv_ok && entry_ok && phdr_ok?"pass":"fail");
    boot_text(&p,"\",\"detail\":{\"argv0_ok\":"); boot_num(&p,argv_ok);
    boot_text(&p,",\"entry_ok\":"); boot_num(&p,entry_ok);
    boot_text(&p,",\"phdr_ok\":"); boot_num(&p,phdr_ok);
    boot_text(&p,",\"argc\":"); boot_num(&p,b->argc);
    boot_text(&p,",\"at_entry\":"); boot_num(&p,b->at_entry);
    boot_text(&p,",\"at_phdr\":"); boot_num(&p,b->at_phdr);
    boot_text(&p,",\"at_random\":"); boot_num(&p,b->at_random);
    boot_text(&p,",\"at_pagesz\":"); boot_num(&p,b->at_pagesz);
    boot_text(&p,",\"initial_sp\":"); boot_num(&p,b->initial_sp);
    boot_text(&p,"}}\n");
    if(writeall(1,line,(size_t)(p-line))<0) die(122);
}

#ifndef APPOS_TEST
/* M5-12 (docs/12 §10.2): the App's mechanism self-test is a run with no guest arguments.
 * The boot line shows the fixed image exec'd and mapped; shim_boot has installed the
 * filter and the SIGSYS handler; this shows a trap delivered and answered. chroot from
 * outside the exempt text traps, and with no service attached the dispatcher answers it
 * -ENOSYS (the host's own chroot would give an App -EPERM). Exit 0 pass, 4 fail. */
static __attribute__((noreturn)) void selfcheck(const struct boot_info *b) {
    unsigned long before=__atomic_load_n(&shim_stats.ours,__ATOMIC_RELAXED);
    foreign_fn fn=foreign_page();
    long r=fn?fn(__NR_chroot,(long)"/",0):-ENOMEM;
    unsigned long trapped=__atomic_load_n(&shim_stats.ours,__ATOMIC_RELAXED)-before;
    if(fn) s2(munmap,(void *)fn,PAGE);
    int ok=fn && r==-ENOSYS && trapped==1;
    char line[256], *p=line;
    boot_text(&p,"{\"check\":\"M5-12\",\"case\":\"selfcheck\",\"result\":\"");
    boot_text(&p,ok?"pass":"fail");
    boot_text(&p,"\",\"detail\":{\"stub\":"); boot_num(&p,fn!=0);
    boot_text(&p,",\"errno\":"); boot_num(&p,r<0?(unsigned long)-r:0);
    boot_text(&p,",\"trapped\":"); boot_num(&p,trapped);
    boot_text(&p,",\"at_pagesz\":"); boot_num(&p,b->at_pagesz);
    boot_text(&p,",\"image\":"); boot_num(&p,(unsigned long)__image_start);
    boot_text(&p,"}}\n");
    if(writeall(1,line,(size_t)(p-line))<0) die(122);
    die(ok?0:4);
}
#endif

/* argv and envp stay the strings the kernel holds, which /proc/self/cmdline and environ
 * read: a guest that rewrites its argv to rename itself, as zygote does, shows there. */
static const struct boot_info *image_boot;
static void image_ready(unsigned long sp) {
    char **w=(char **)sp+1;
    for(char **a=image_boot->argv;*a;a++) *w++=*a;
    w++;
    for(char **e=image_boot->envp;*e;e++) *w++=*e;
    shim_exec_ready(sp);
    boot_stage=BOOT_STAGE_GUEST;
}

/* The tail of a guest's exec, begun in shim/exec.c. Past its commit: nothing here has a
 * caller to fail to. */
static __attribute__((noreturn)) void new_image(const struct boot_info *b, const struct shim_exec_state *st) {
    boot_stage=BOOT_STAGE_RESUME;
    long r=shim_exec_resume(st);
    if(r) boot_fail(BOOT_STAGE_RESUME,r);
#ifdef APPOS_TEST
    if(st->flags&SHIM_EXEC_F_SELF) {
        s1(close,SHIM_FD_EXEC_FILE);
        boot_stage=BOOT_STAGE_LOADER;
        runner_main(b);
    }
#endif
    static struct guest_image image;
    boot_stage=BOOT_STAGE_LOAD;
    r=guest_load_fds(SHIM_FD_EXEC_FILE,st->flags&SHIM_EXEC_F_INTERP?SHIM_FD_EXEC_INTERP:-1,&image);
    s1(close,SHIM_FD_EXEC_FILE);
    s1(close,SHIM_FD_EXEC_INTERP);
    if(r) boot_fail(BOOT_STAGE_LOAD,r);
    struct guest_spec spec={.root="",.path=st->execfn,.argv=b->argv,.envp=b->envp,
                            .auxv=guest_auxv_of(b->envp)};
    image_boot=b;
    boot_stage=BOOT_STAGE_ENTER;
    boot_fail(BOOT_STAGE_ENTER,guest_enter(&spec,&image,image_ready));
}

__attribute__((used,noreturn)) void loader_main(unsigned long *sp) {
    struct boot_info boot={0};
    boot.argc=*sp; boot.argv=(char **)(sp+1);
    boot.envp=boot.argv+boot.argc+1; boot.initial_sp=(unsigned long)sp;
    char **e=boot.envp; while(*e) e++;
    for(unsigned long *aux=(unsigned long *)(e+1);aux[0];aux+=2) {
        switch(aux[0]) {
        case AT_PHDR: boot.at_phdr=aux[1]; break;
        case AT_ENTRY: boot.at_entry=aux[1]; break;
        case AT_RANDOM: boot.at_random=aux[1]; break;
        case AT_PAGESZ: boot.at_pagesz=aux[1]; break;
        }
    }
    /* A new image, before anything of it can fault. The first one is the App's. */
    if(s3(fcntl,SHIM_FD_EXEC_STATE,F_GETFD,0)>=0) boot_fault_arm();
    boot_stage=BOOT_STAGE_TAKE;
    const struct shim_exec_state *arrived=shim_exec_take();
    boot_stage=BOOT_STAGE_LOADER;
    if(arrived) new_image(&boot,arrived);
    int argv_ok=boot.argc>0 && equal(boot.argv[0],"/init");
    int entry_ok=boot.at_entry>=(unsigned long)__text_start && boot.at_entry<(unsigned long)__text_end;
    int phdr_ok=boot.at_phdr>=(unsigned long)__image_start && boot.at_phdr<(unsigned long)__image_end;
#ifdef APPOS_TEST
    boot_report(&boot,argv_ok,entry_ok,phdr_ok);
    if(!argv_ok || !entry_ok || !phdr_ok) die(1);
    runner_main(&boot);
#else
    /* /init <root|@image|@boot> <guest-path> [args...]. fd 1 is the guest's from the start. */
    int run_guest=boot.argc>=3;
    if(!run_guest) boot_report(&boot,argv_ok,entry_ok,phdr_ok);
    if(!argv_ok || !entry_ok || !phdr_ok) die(1);
    int from_guest=0;
    for(char **p=boot.envp;*p;p++) from_guest|=equal(*p,SHIM_ARMED_ENV);
    if(run_guest && !from_guest) {
        guest_reset_signals();
        if(shim_service_spawn(0)) die(2);     /* before the filter: it must not inherit it */
    }
    if(shim_boot(&shim_default_config,boot.envp)) die(2);
    if(!run_guest) selfcheck(&boot);
    /* @image in place of a root: the guest's tree is the image, not a host directory.
     * @boot: the image as first_stage_init leaves it, for /system/bin/init selinux_setup. */
    int booting=equal(boot.argv[1],"@boot");
    int image=booting || equal(boot.argv[1],"@image");
    if(image && (booting?shim_service_attach_boot():shim_service_attach_image())) die(2);
    long r=shim_exec_boot(image?"":boot.argv[1],boot.argv[2],boot.argv+2,boot.envp);
    die(r<-120?3:3+(int)-r);
#endif
}
