#include "elfload/elfload.h"
#include "tests/runner.h"
#include <asm/errno.h>

#define MINI_FILE (2*PAGE)
#define MINI_PATH "m2_13_elf_tmp"
#define INTERP_PATH "/m2_13/fd-only-linker"
#define INTERP_OFF 512UL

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
    m->e.e_machine=ELF_MACHINE;
    m->e.e_entry=256;
    m->e.e_phoff=sizeof(Elf64_Ehdr);
    m->e.e_phentsize=sizeof(Elf64_Phdr);
    m->e.e_phnum=3;
    m->ph[0]=(Elf64_Phdr){.p_type=PT_LOAD,.p_flags=PF_R|PF_X,
        .p_filesz=MINI_FILE,.p_memsz=MINI_FILE,.p_align=PAGE};
}

static void mini_interp(struct mini *m) {
    memcpy((char *)m+INTERP_OFF,INTERP_PATH,sizeof(INTERP_PATH));
    m->ph[1]=(Elf64_Phdr){.p_type=PT_INTERP,.p_offset=INTERP_OFF,.p_filesz=sizeof(INTERP_PATH)};
}

static long mini_fd(const struct mini *m, size_t size) {
    long fd=openfile(MINI_PATH,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC,0755);
    if(fd<0) return fd;
    long r=writeall((int)fd,m,size);
    s1(close,fd);
    if(r>=0) r=openfile(MINI_PATH,O_RDONLY|O_CLOEXEC,0);
    /* Each fd keeps its own inode when the next image reuses the path. */
    s3(unlinkat,AT_FDCWD_,MINI_PATH,0);
    return r;
}

enum variant {
    GOOD, MAGIC_BAD, CLASS_BAD, ENDIAN_BAD, MACHINE_BAD, REL_BAD, CORE_BAD,
    PHNUM_ZERO, PHNUM_LARGE, PHENT_BAD, LOAD_NONE, FILE_GT_MEM, LOAD_PAST_FILE,
    OFFSET_PAST_FILE, CONGRUENCE_BAD, ALIGN_BAD, LOAD_OVERLAP, LOAD_DESCENDING,
    SPAN_LARGE, PHDR_OUTSIDE, PHOFF_PAST_FILE, PHOFF_OVERFLOW, MEM_LARGE,
    VADDR_LARGE, ALIGN_LARGE, INTERP_UNTERMINATED, INTERP_NUL, INTERP_PAST_FILE,
    INTERP_LONG, INTERP_SHORT, INTERP_GOOD,
};
static const struct { enum variant kind; long want; } rejects[]={
    {GOOD,0}, {MAGIC_BAD,-ENOEXEC}, {CLASS_BAD,-ENOEXEC}, {ENDIAN_BAD,-ENOEXEC},
    {MACHINE_BAD,-ENOEXEC}, {REL_BAD,-ENOEXEC}, {CORE_BAD,-ENOEXEC},
    {PHNUM_ZERO,-ENOEXEC}, {PHNUM_LARGE,-ENOEXEC}, {PHENT_BAD,-ENOEXEC},
    {LOAD_NONE,-ENOEXEC}, {FILE_GT_MEM,-ENOEXEC}, {LOAD_PAST_FILE,-ENOEXEC},
    {OFFSET_PAST_FILE,-ENOEXEC}, {CONGRUENCE_BAD,-ENOEXEC}, {ALIGN_BAD,-ENOEXEC},
    {LOAD_OVERLAP,-ENOEXEC}, {LOAD_DESCENDING,-ENOEXEC}, {SPAN_LARGE,-ENOEXEC},
    {PHDR_OUTSIDE,-ENOEXEC}, {PHOFF_PAST_FILE,-ENOEXEC}, {PHOFF_OVERFLOW,-ENOEXEC},
    {MEM_LARGE,-ENOEXEC}, {VADDR_LARGE,-ENOEXEC}, {ALIGN_LARGE,-ENOEXEC},
    {INTERP_UNTERMINATED,-ENOEXEC}, {INTERP_NUL,-ENOEXEC}, {INTERP_PAST_FILE,-ENOEXEC},
    {INTERP_LONG,-ENOEXEC}, {INTERP_SHORT,-ENOEXEC}, {INTERP_GOOD,0},
};

static void mini_variant(struct mini *m, enum variant kind) {
    mini_init(m);
    switch(kind) {
    case GOOD: break;
    case MAGIC_BAD: m->e.e_ident[1]='X'; break;
    case CLASS_BAD: m->e.e_ident[EI_CLASS]=ELFCLASS32; break;
    case ENDIAN_BAD: m->e.e_ident[EI_DATA]=ELFDATA2MSB; break;
    case MACHINE_BAD: m->e.e_machine++; break;
    case REL_BAD: m->e.e_type=ET_REL; break;
    case CORE_BAD: m->e.e_type=ET_CORE; break;
    case PHNUM_ZERO: m->e.e_phnum=0; break;
    case PHNUM_LARGE: m->e.e_phnum=ELF_MAX_PHDRS+1; break;
    case PHENT_BAD: m->e.e_phentsize=32; break;
    case LOAD_NONE: m->ph[0].p_type=PT_NULL; break;
    case FILE_GT_MEM: m->ph[0].p_memsz=1; break;
    case LOAD_PAST_FILE: m->ph[0].p_filesz=m->ph[0].p_memsz=MINI_FILE+1; break;
    case OFFSET_PAST_FILE: m->ph[0].p_offset=MINI_FILE+PAGE; break;
    case CONGRUENCE_BAD: m->ph[0].p_vaddr=1; break;
    case ALIGN_BAD: m->ph[0].p_align=3*PAGE; break;
    case LOAD_OVERLAP: m->ph[1]=m->ph[0]; break;
    case LOAD_DESCENDING:
        m->ph[1]=m->ph[0]; m->ph[0].p_vaddr=4*PAGE; break;
    case SPAN_LARGE:
        m->ph[0].p_filesz=m->ph[0].p_memsz=PAGE;
        m->ph[1]=m->ph[0]; m->ph[1].p_vaddr=ELF_MAX_SPAN; break;
    case PHDR_OUTSIDE:
        m->ph[0].p_offset=m->ph[0].p_vaddr=PAGE;
        m->ph[0].p_filesz=m->ph[0].p_memsz=PAGE; break;
    case PHOFF_PAST_FILE: m->e.e_phoff=MINI_FILE*4; break;
    case PHOFF_OVERFLOW: m->e.e_phoff=~0UL-8; break;
    case MEM_LARGE: m->ph[0].p_memsz=ELF_MAX_SPAN+PAGE; break;
    case VADDR_LARGE: m->ph[0].p_vaddr=ELF_MAX_VADDR+PAGE; break;
    case ALIGN_LARGE: m->ph[0].p_align=2*ELF_MAX_SPAN; break;
    case INTERP_UNTERMINATED: mini_interp(m); m->ph[1].p_filesz--; break;
    case INTERP_NUL: mini_interp(m); ((char *)m)[INTERP_OFF+2]=0; break;
    case INTERP_PAST_FILE: mini_interp(m); m->ph[1].p_offset=MINI_FILE; break;
    case INTERP_LONG: mini_interp(m); m->ph[1].p_filesz=ELF_MAX_PATH+1; break;
    case INTERP_SHORT: mini_interp(m); m->ph[1].p_filesz=1; break;
    case INTERP_GOOD: mini_interp(m); break;
    }
}

CASE(m2_13_elf_reject) {
    (void)boot;
    static struct mini m;
    struct elf_check out;
    for(unsigned i=0;i<sizeof(rejects)/sizeof(rejects[0]);i++) {
        mini_variant(&m,rejects[i].kind);
        long fd=mini_fd(&m,sizeof(m));
        if(fd<0) return 100+(int)i;
        memset(&out,0x5a,sizeof(out));
        long r=elf_check((int)fd,&out);
        s1(close,fd);
        if(r!=rejects[i].want) return 1+(int)i;
        if(!r && (out.type!=ET_DYN || out.lo || out.hi!=MINI_FILE ||
           !equal(out.interp,rejects[i].kind==INTERP_GOOD?INTERP_PATH:""))) return 150+(int)i;
    }
    return 0;
}

CASE(m2_13_elf_truncated) {
    (void)boot;
    static struct mini m;
    struct elf_check out;
    mini_init(&m);
    const size_t sizes[]={0,1,4,16,63,64,m.e.e_phoff+1,PAGE};
    for(unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
        long fd=mini_fd(&m,sizes[i]);
        if(fd<0) return 100+(int)i;
        long r=elf_check((int)fd,&out);
        s1(close,fd);
        if(r!=-ENOEXEC) return 1+(int)i;
    }
    return 0;
}

CASE(m2_13_elf_agrees) {
    (void)boot;
    static struct mini m;
    struct elf_check check;
    struct elf_image out;
    for(unsigned i=0;i<sizeof(rejects)/sizeof(rejects[0]);i++) {
        mini_variant(&m,rejects[i].kind);
        long fd=mini_fd(&m,sizeof(m));
        if(fd<0) return 100+(int)i;
        long checked=elf_check((int)fd,&check);
        long loaded=elf_load((int)fd,&out);
        s1(close,fd);
        if(!loaded && s2(munmap,out.lo,out.hi-out.lo)) return 150+(int)i;
        if(checked!=rejects[i].want || loaded!=checked) return 1+(int)i;
        if(!loaded && (out.entry!=out.bias+m.e.e_entry ||
           out.phdr!=out.bias+m.e.e_phoff || out.phnum!=m.e.e_phnum ||
           out.phent!=m.e.e_phentsize || out.hi-out.lo!=check.hi-check.lo ||
           !equal(out.interp,check.interp))) return 200+(int)i;
    }
    return 0;
}

CASE(m2_13_elf_exe) {
    (void)boot;
    static struct mini m;
    struct elf_check out;
    mini_init(&m);
    m.e.e_type=ET_EXEC;
    m.ph[0].p_vaddr=(unsigned long)__image_start;
    long fd=mini_fd(&m,sizeof(m));
    if(fd<0) return 1;
    long r=elf_check((int)fd,&out);
    long exe=elf_check_exe((int)fd,&out);
    s1(close,fd);
    if(r || out.type!=ET_EXEC || out.lo!=(unsigned long)__image_start ||
       out.hi!=out.lo+MINI_FILE) return 2;
    if(exe!=-ENOEXEC) return 3;
    mini_init(&m);
    fd=mini_fd(&m,sizeof(m));
    if(fd<0) return 4;
    r=elf_check_exe((int)fd,&out);
    s1(close,fd);
    if(r) return 5;
    return elf_check_exe(-1,&out)==-EBADF?0:6;
}

CASE(m2_13_elf_interp) {
    (void)boot;
    static struct mini m;
    struct elf_check out;
    const struct { enum variant kind; size_t size; long want; } tests[]={
        {MAGIC_BAD,MINI_FILE,-ELIBBAD}, {MACHINE_BAD,MINI_FILE,-ELIBBAD},
        {REL_BAD,MINI_FILE,-ELIBBAD}, {GOOD,63,-ELIBBAD},
        {INTERP_GOOD,MINI_FILE,-ELIBBAD}, {GOOD,MINI_FILE,0},
    };
    for(unsigned i=0;i<sizeof(tests)/sizeof(tests[0]);i++) {
        mini_variant(&m,tests[i].kind);
        long fd=mini_fd(&m,tests[i].size);
        if(fd<0) return 100+(int)i;
        long r=elf_check_interp((int)fd,&out);
        s1(close,fd);
        if(r!=tests[i].want) return 1+(int)i;
    }
    mini_init(&m);
    m.e.e_type=ET_EXEC;
    m.ph[0].p_vaddr=(unsigned long)__image_start;
    long fd=mini_fd(&m,sizeof(m));
    if(fd<0) return 7;
    long r=elf_check_interp((int)fd,&out);
    s1(close,fd);
    if(r!=-ELIBBAD) return 8;
    return elf_check_interp(-1,&out)==-EBADF?0:9;
}

static long maps_lines(void) {
    static char buf[512*1024];
    long n=readfile("/proc/self/maps",buf,sizeof(buf));
    if(n<0) return n;
    if(n==(long)sizeof(buf)-1) return -E2BIG;
    long lines=0;
    for(long i=0;i<n;i++) if(buf[i]=='\n') lines++;
    return lines;
}

CASE(m2_13_elf_nothing_mapped) {
    (void)boot;
    static struct mini m;
    struct elf_check out;
    mini_init(&m);
    m.ph[0].p_offset=16;
    m.ph[0].p_vaddr=3*PAGE+16;
    m.ph[0].p_filesz=m.ph[0].p_memsz=MINI_FILE-16;
    long fd=mini_fd(&m,sizeof(m));
    if(fd<0) return 1;
    long (*const checks[])(int,struct elf_check *)={elf_check,elf_check_exe,elf_check_interp};
    int result=0;
    for(unsigned i=0;i<sizeof(checks)/sizeof(checks[0]);i++) {
        long before=maps_lines();
        if(before<=0) { result=2; break; }
        if(s3(lseek,fd,7,0)!=7) { result=3; break; }
        long r=checks[i]((int)fd,&out);
        long after=maps_lines();
        if(r) { result=4+(int)i; break; }
        if(after!=before) { result=7+(int)i; break; }
        if(out.type!=ET_DYN || out.lo!=3*PAGE || out.hi!=5*PAGE || out.interp[0]) {
            result=10+(int)i; break;
        }
    }
    s1(close,fd);
    return result;
}

static void guest_unmap(struct guest_image *out) {
    if(out->exe.hi>out->exe.lo) s2(munmap,out->exe.lo,out->exe.hi-out->exe.lo);
    if(out->has_interp && out->interp.hi>out->interp.lo)
        s2(munmap,out->interp.lo,out->interp.hi-out->interp.lo);
}

CASE(m2_13_elf_load_fds) {
    (void)boot;
    static struct mini m;
    static struct guest_image out;
    mini_init(&m);
    mini_interp(&m);
    long exe=mini_fd(&m,sizeof(m));
    if(exe<0) return 1;
    mini_init(&m);
    m.e.e_entry=384;
    long interp=mini_fd(&m,sizeof(m));
    if(interp<0) { s1(close,exe); return 2; }
    long r=guest_load_fds((int)exe,(int)interp,&out);
    int result=0;
    if(r || !out.has_interp || out.entry!=out.interp.entry ||
       out.interp.entry!=out.interp.bias+384 || out.exe.entry!=out.exe.bias+256 ||
       !equal(out.exe.interp,INTERP_PATH) || out.interp.interp[0]) result=3;
    if(s3(lseek,exe,0,1)<0 || s3(lseek,interp,0,1)<0) result=4;
    guest_unmap(&out);
    s1(close,interp);
    if(result) { s1(close,exe); return result; }

    memset(&out,0,sizeof(out));
    r=guest_load_fds((int)exe,-1,&out);
    guest_unmap(&out);
    if(r!=-ELIBBAD) { s1(close,exe); return 5; }

    mini_interp(&m);
    interp=mini_fd(&m,sizeof(m));
    if(interp<0) { s1(close,exe); return 6; }
    memset(&out,0,sizeof(out));
    r=guest_load_fds((int)exe,(int)interp,&out);
    guest_unmap(&out);
    s1(close,exe);
    if(r!=-ELIBBAD) { s1(close,interp); return 7; }

    mini_init(&m);
    exe=mini_fd(&m,sizeof(m));
    if(exe<0) { s1(close,interp); return 8; }
    const int ignored[]={(int)interp,-1};
    for(unsigned i=0;i<sizeof(ignored)/sizeof(ignored[0]);i++) {
        memset(&out,0,sizeof(out));
        r=guest_load_fds((int)exe,ignored[i],&out);
        if(r || out.has_interp || out.entry!=out.exe.entry) result=9+(int)i;
        guest_unmap(&out);
        if(result) break;
    }
    if(s3(lseek,exe,0,1)<0 || s3(lseek,interp,0,1)<0) result=11;
    s1(close,exe);
    s1(close,interp);
    return result;
}
