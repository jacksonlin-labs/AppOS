#include "elfload/elfload.h"
#include "boot.h"
#include <asm/errno.h>

#define PAGE_DOWN(v) ((v)&~(PAGE-1))
#define PAGE_UP(v) (((v)+PAGE-1)&~(PAGE-1))
#define MAP_FIXED_NOREPLACE_ 0x100000

static long read_at(int fd, void *buf, size_t n, unsigned long off) {
    char *p=buf;
    size_t done=0;
    while(done<n) {
        long r=s4(pread64,fd,p+done,n-done,off+done);
        if(r==-EINTR) continue;
        if(r<0) return r;
        if(!r) return -ENOEXEC;
        done+=(size_t)r;
    }
    return 0;
}

static int prot_of(unsigned flags) {
    return (flags&PF_R?PROT_READ:0)|(flags&PF_W?PROT_WRITE:0)|(flags&PF_X?PROT_EXEC:0);
}

static int near_loader(unsigned long lo, unsigned long hi) {
    return lo<(unsigned long)__image_end+ELF_LOADER_MARGIN &&
           hi+ELF_LOADER_MARGIN>(unsigned long)__image_start;
}

/* Sizes are bounded here so nothing below can overflow. Segments must rise, as
 * binfmt_elf assumes. */
static long check_loads(const Elf64_Phdr *ph, unsigned n, unsigned long file_size,
                        unsigned long *lo, unsigned long *hi, unsigned long *align) {
    int seen=0;
    for(unsigned i=0;i<n;i++) {
        const Elf64_Phdr *p=&ph[i];
        if(p->p_type!=PT_LOAD) continue;
        if(p->p_filesz>p->p_memsz || p->p_memsz>ELF_MAX_SPAN || p->p_vaddr>ELF_MAX_VADDR ||
           p->p_offset>file_size || p->p_filesz>file_size-p->p_offset) return -ENOEXEC;
        if((p->p_vaddr^p->p_offset)&(PAGE-1)) return -ENOEXEC;
        if(p->p_align>1 && (p->p_align&(p->p_align-1))) return -ENOEXEC;
        unsigned long start=PAGE_DOWN(p->p_vaddr), end=PAGE_UP(p->p_vaddr+p->p_memsz);
        if(seen && start<*hi) return -ENOEXEC;
        if(!seen) *lo=start;
        seen=1;
        *hi=end;
        if(p->p_align>*align) *align=p->p_align;
    }
    if(!seen || *hi-*lo>ELF_MAX_SPAN || *align>ELF_MAX_SPAN) return -ENOEXEC;
    return 0;
}

/* The whole span first: segments keep their distances, and the holes between
 * them stay PROT_NONE. The kernel picks the place, which is the guest's ASLR. */
static long reserve(int type, unsigned long lo, unsigned long hi, unsigned long align,
                    struct elf_image *out) {
    size_t span=hi-lo;
    if(type==ET_EXEC) {
        if(near_loader(lo,hi)) return -EADDRINUSE;
        void *r=(void *)s6(mmap,lo,span,PROT_NONE,
                           MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE_,-1,0);
        if(bad((long)r)) return (long)r;
        if((unsigned long)r!=lo) { s2(munmap,r,span); return -EADDRINUSE; }
        out->bias=0; out->lo=lo; out->hi=hi;
        return 0;
    }
    if(align<PAGE) align=PAGE;
    size_t total=span+align-PAGE;
    char *raw=mapmem(total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1);
    if(bad((long)raw)) return (long)raw;
    char *base=(char *)(((unsigned long)raw+align-1)&~(align-1));
    if(base>raw) s2(munmap,raw,(size_t)(base-raw));
    if(raw+total>base+span) s2(munmap,base+span,(size_t)(raw+total-base-span));
    if(near_loader((unsigned long)base,(unsigned long)base+span)) {
        s2(munmap,base,span);
        return -EADDRINUSE;
    }
    out->bias=(unsigned long)base-lo; out->lo=(unsigned long)base; out->hi=(unsigned long)base+span;
    return 0;
}

static long map_segment(int fd, const Elf64_Phdr *p, unsigned long bias) {
    unsigned long start=PAGE_DOWN(bias+p->p_vaddr);
    unsigned long file_end=bias+p->p_vaddr+p->p_filesz;
    unsigned long file_page_end=p->p_filesz?PAGE_UP(file_end):start;
    unsigned long mem_end=PAGE_UP(bias+p->p_vaddr+p->p_memsz);
    int prot=prot_of(p->p_flags);
    if(p->p_filesz) {
        void *r=(void *)s6(mmap,start,file_page_end-start,prot,MAP_PRIVATE|MAP_FIXED,
                           fd,PAGE_DOWN(p->p_offset));
        if(bad((long)r)) return (long)r;
    }
    /* The rest of the file's last page is bss, and holds whatever the file does
     * there. A read-only segment needs a moment of write access to clear it. */
    if(p->p_memsz>p->p_filesz && p->p_filesz && (file_end&(PAGE-1))) {
        unsigned long page=PAGE_DOWN(file_end);
        long r=prot&PROT_WRITE?0:s3(mprotect,page,PAGE,PROT_READ|PROT_WRITE);
        if(r) return r;
        memset((void *)file_end,0,file_page_end-file_end);
        r=prot&PROT_WRITE?0:s3(mprotect,page,PAGE,prot);
        if(r) return r;
    }
    if(mem_end>file_page_end) {
        void *r=(void *)s6(mmap,file_page_end,mem_end-file_page_end,prot,
                           MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);
        if(bad((long)r)) return (long)r;
    }
    return 0;
}

/* The program headers as loaded. A table outside every segment is no use to a
 * guest reading AT_PHDR, and no image in the guest has one. */
static long find_phdr(const Elf64_Ehdr *e, const Elf64_Phdr *ph, unsigned long *out) {
    unsigned long size=e->e_phnum*sizeof(Elf64_Phdr);
    for(unsigned i=0;i<e->e_phnum;i++) {
        const Elf64_Phdr *p=&ph[i];
        if(p->p_type==PT_LOAD && e->e_phoff>=p->p_offset &&
           e->e_phoff+size<=p->p_offset+p->p_filesz) {
            *out=p->p_vaddr+(e->e_phoff-p->p_offset);
            return 0;
        }
    }
    return -ENOEXEC;
}

static long read_interp(int fd, const Elf64_Phdr *ph, unsigned n, unsigned long file_size,
                        char *interp) {
    interp[0]=0;
    for(unsigned i=0;i<n;i++) {
        const Elf64_Phdr *p=&ph[i];
        if(p->p_type!=PT_INTERP) continue;
        if(p->p_filesz<2 || p->p_filesz>ELF_MAX_PATH || p->p_offset>file_size ||
           p->p_filesz>file_size-p->p_offset) return -ENOEXEC;
        long r=read_at(fd,interp,p->p_filesz,p->p_offset);
        if(r) return r;
        if(interp[p->p_filesz-1] || slen(interp)!=p->p_filesz-1) return -ENOEXEC;
        return 0;
    }
    return 0;
}

static long read_elf(int fd, Elf64_Ehdr *e, Elf64_Phdr *ph, struct elf_check *out,
                     unsigned long *align, unsigned long *phdr) {
    long file_size=s3(lseek,fd,0,2);
    if(file_size<0) return file_size;
    long r=read_at(fd,e,sizeof(*e),0);
    if(r) return r;
    if(e->e_ident[0]!=0x7f || e->e_ident[1]!='E' || e->e_ident[2]!='L' || e->e_ident[3]!='F' ||
       e->e_ident[EI_CLASS]!=ELFCLASS64 || e->e_ident[EI_DATA]!=ELFDATA2LSB ||
       e->e_machine!=ELF_MACHINE || (e->e_type!=ET_DYN && e->e_type!=ET_EXEC) ||
       e->e_phentsize!=sizeof(Elf64_Phdr) || !e->e_phnum || e->e_phnum>ELF_MAX_PHDRS) return -ENOEXEC;
    if(e->e_phoff>(unsigned long)file_size ||
       e->e_phnum*sizeof(Elf64_Phdr)>(unsigned long)file_size-e->e_phoff) return -ENOEXEC;
    r=read_at(fd,ph,e->e_phnum*sizeof(Elf64_Phdr),e->e_phoff);
    if(r) return r;
    out->type=e->e_type;
    out->lo=out->hi=*align=0;
    r=check_loads(ph,e->e_phnum,(unsigned long)file_size,&out->lo,&out->hi,align);
    if(r) return r;
    r=read_interp(fd,ph,e->e_phnum,(unsigned long)file_size,out->interp);
    if(r) return r;
    return find_phdr(e,ph,phdr);
}

long elf_check(int fd, struct elf_check *out) {
    Elf64_Ehdr e;
    Elf64_Phdr ph[ELF_MAX_PHDRS];
    unsigned long align, phdr;
    return read_elf(fd,&e,ph,out,&align,&phdr);
}

static long check_exec(int fd, const struct elf_check *out) {
    if(out->type==ET_EXEC && near_loader(out->lo,out->hi)) return -ENOEXEC;
    long r=s6(mmap,0,PAGE,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0);
    if(bad(r)) return r==-EACCES || r==-EPERM?-EACCES:r;
    s2(munmap,r,PAGE);
    return 0;
}

long elf_check_exe(int fd, struct elf_check *out) {
    long r=elf_check(fd,out);
    return r?r:check_exec(fd,out);
}

long elf_check_interp(int fd, struct elf_check *out) {
    long r=elf_check(fd,out);
    if(!r) r=out->interp[0]?-ENOEXEC:check_exec(fd,out);
    return r==-ENOEXEC?-ELIBBAD:r;
}

long elf_load(int fd, struct elf_image *out) {
    Elf64_Ehdr e;
    Elf64_Phdr ph[ELF_MAX_PHDRS];
    struct elf_check check;
    unsigned long align, phdr;
    long r=read_elf(fd,&e,ph,&check,&align,&phdr);
    if(r) return r;
    memcpy(out->interp,check.interp,slen(check.interp)+1);
    r=reserve(e.e_type,check.lo,check.hi,align,out);
    if(r) return r;
    for(unsigned i=0;i<e.e_phnum;i++) {
        if(ph[i].p_type!=PT_LOAD) continue;
        r=map_segment(fd,&ph[i],out->bias);
        if(r) return r;
    }
    out->entry=out->bias+e.e_entry;
    out->phnum=e.e_phnum;
    out->phent=e.e_phentsize;
    out->phdr=out->bias+phdr;
    return 0;
}

static long load_path(const char *root, const char *path, struct elf_image *out) {
    char host[ELF_MAX_PATH];
    size_t a=slen(root), b=slen(path);
    if(a+b>=sizeof(host)) return -ENAMETOOLONG;
    memcpy(host,root,a);
    memcpy(host+a,path,b+1);
    long fd=openfile(host,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return fd;
    long r=elf_load((int)fd,out);
    s1(close,fd);
    return r;
}

static long guest_finish(struct guest_image *out, long r) {
    out->entry=out->exe.entry;
    if(r) return r;
    if(!out->has_interp) return 0;
    /* The kernel refuses an interpreter that names its own. */
    if(out->interp.interp[0]) return -ELIBBAD;
    out->entry=out->interp.entry;
    return 0;
}

long guest_load(const struct guest_spec *spec, struct guest_image *out) {
    long r=load_path(spec->root,spec->path,&out->exe);
    if(r) return r;
    out->has_interp=out->exe.interp[0]!=0;
    r=out->has_interp?load_path(spec->root,out->exe.interp,&out->interp):0;
    return guest_finish(out,r);
}

long guest_load_fds(int exe_fd, int interp_fd, struct guest_image *out) {
    long r=elf_load(exe_fd,&out->exe);
    if(r) return r;
    out->has_interp=out->exe.interp[0]!=0;
    r=out->has_interp?(interp_fd<0?-ELIBBAD:elf_load(interp_fd,&out->interp)):0;
    return guest_finish(out,r);
}

void guest_reset_signals(void) {
    unsigned long none=0;
    s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
    const struct __kernel_sigaction dfl={0};
    for(int sig=1;sig<=64;sig++) {
        struct __kernel_sigaction old;
        if(sig==SIGKILL || sig==SIGSTOP) continue;
        if(!s4(rt_sigaction,sig,0,&old,8) && old.sa_handler==SIG_IGN) s4(rt_sigaction,sig,&dfl,0,8);
    }
}

unsigned long *guest_auxv_of(char **envp) {
    while(*envp) envp++;
    return (unsigned long *)(envp+1);
}

static size_t table_len(char *const *t) {
    size_t n=0;
    while(t[n]) n++;
    return n;
}
static size_t strings_size(char *const *t) {
    size_t total=0;
    for(;*t;t++) total+=slen(*t)+1;
    return total;
}
static size_t aux_pairs(const unsigned long *aux) {
    size_t n=0;
    while(aux[n*2]) n++;
    return n;
}
static size_t stack_words(const struct guest_spec *spec) {
    return 1+table_len(spec->argv)+1+table_len(spec->envp)+1+(aux_pairs(spec->auxv)+ELF_AUX_SPARE)*2;
}
static size_t stack_text(const struct guest_spec *spec) {
    return strings_size(spec->argv)+strings_size(spec->envp)+slen(spec->path)+1;
}

size_t guest_stack_size(const struct guest_spec *spec) {
    return stack_words(spec)*sizeof(long)+stack_text(spec)+16;
}

static char *put_string(char **cursor, const char *s) {
    char *copy=*cursor;
    size_t n=slen(s)+1;
    memcpy(copy,s,n);
    *cursor=copy+n;
    return copy;
}

/* What the kernel said about the loader is replaced by the guest's. The rest
 * (hwcaps, ids, AT_RANDOM, the vdso) describes the machine and stays. */
static void build_aux(unsigned long *out, const unsigned long *aux,
                      const struct guest_image *g, const char *execfn) {
    const unsigned long values[][2]={
        {AT_PHDR,g->exe.phdr}, {AT_PHENT,g->exe.phent}, {AT_PHNUM,g->exe.phnum},
        {AT_BASE,g->has_interp?g->interp.bias:0}, {AT_ENTRY,g->exe.entry},
        {AT_EXECFN,(unsigned long)execfn},
    };
    const size_t count=sizeof(values)/sizeof(values[0]);
    _Static_assert(sizeof(values)/sizeof(values[0])<=ELF_AUX_SPARE-1,"room for these and AT_NULL");
    for(size_t i=0;i<count;i++) {
        *out++=values[i][0];
        *out++=values[i][1];
    }
    for(;aux[0];aux+=2) {
        int replaced=0;
        for(size_t i=0;i<count;i++) replaced|=aux[0]==values[i][0];
        if(replaced) continue;
        *out++=aux[0];
        *out++=aux[1];
    }
    *out++=AT_NULL;
    *out=0;
}

static unsigned long *put_table(unsigned long *out, char **cursor, char *const *in) {
    for(;*in;in++) *out++=(unsigned long)put_string(cursor,*in);
    *out++=0;
    return out;
}

unsigned long guest_stack_fill(char *area, size_t size, const struct guest_spec *spec,
                               const struct guest_image *image) {
    if(size<guest_stack_size(spec)) return 0;
    size_t words=stack_words(spec);
    unsigned long sp=((unsigned long)area+size-stack_text(spec)-words*sizeof(long))&~15UL;
    unsigned long *w=(unsigned long *)sp;
    char *cursor=(char *)(w+words);
    *w++=table_len(spec->argv);
    w=put_table(w,&cursor,spec->argv);
    w=put_table(w,&cursor,spec->envp);
    build_aux(w,spec->auxv,image,put_string(&cursor,spec->path));
    return sp;
}

/* The stack the kernel gave this process stays the guest's: it is the VMA that
 * grows and the one /proc reports, and AT_RANDOM and AT_PLATFORM already point
 * into it. The guest starts below this frame, which nothing returns to. */
long guest_enter(const struct guest_spec *spec, const struct guest_image *image,
                 void (*ready)(unsigned long sp)) {
    size_t size=guest_stack_size(spec);
    char area[size] __attribute__((aligned(16)));
    unsigned long sp=guest_stack_fill(area,size,spec,image);
    if(!sp) return -E2BIG;
    if(ready) ready(sp);
    elf_arch_enter(image->entry,sp);
}
