/* Guest ELF loading: what the kernel's execve does, done in user space.
 *
 * The kernel loaded this loader; the guest comes from here. Its segments and
 * its interpreter are mapped, a stack in the guest's view is built, and control
 * passes to the guest with every register cleared. The shim must be booted
 * first: from the first guest instruction on, the guest's svcs are outside the
 * exempt text and trap. Nothing here runs after the guest does, and the guest's
 * TPIDR/FS are never touched.
 *
 * Only a path prefix is applied (spec.root). Per-process mount views belong to
 * the path translation in M2-05.
 */
#ifndef APPOS_ELFLOAD_H
#define APPOS_ELFLOAD_H
#include "sys.h"

#define ELF_MAX_PHDRS 64U
#define ELF_MAX_PATH 4096U
/* Nothing of the guest may land this close to the loader image. */
#define ELF_LOADER_MARGIN (4UL<<30)
#define ELF_MAX_SPAN (1UL<<36)
#define ELF_MAX_VADDR (1UL<<48)
#define ELF_AUX_SPARE 8U              /* entries a guest vector can add to the kernel's */

/* One mapped ELF. Addresses are absolute. */
struct elf_image {
    unsigned long bias;               /* load address minus link address */
    unsigned long lo, hi;             /* mapped range, page aligned */
    unsigned long entry;
    unsigned long phdr;
    unsigned phnum, phent;
    char interp[ELF_MAX_PATH];        /* PT_INTERP as linked, empty if none */
};

struct guest_spec {
    const char *root;                 /* host prefix of guest paths; "" for none */
    const char *path;                 /* the guest's own name for the executable */
    char *const *argv;
    char *const *envp;                /* must not hold the private exec marker */
    const unsigned long *auxv;        /* the kernel's vector for this process */
};

struct guest_image {
    struct elf_image exe;
    struct elf_image interp;          /* valid only when has_interp */
    int has_interp;
    unsigned long entry;              /* first guest instruction */
};

/* lo/hi are the page-aligned PT_LOAD link range; interp is empty if absent. */
struct elf_check { int type; unsigned long lo, hi; char interp[ELF_MAX_PATH]; };
long elf_check(int fd, struct elf_check *out);
long elf_check_exe(int fd, struct elf_check *out);
long elf_check_interp(int fd, struct elf_check *out);

/* The kernel's auxv. Call before shim_boot, which compacts envp. */
unsigned long *guest_auxv_of(char **envp);

/* For the first guest out of the App, before shim_boot. What the App's process
 * blocked or ignored (ART blocks SIGQUIT and SIGUSR1, ignores SIGPIPE) is host
 * state the exec carried over. Later guests inherit their parent's, as exec does. */
void guest_reset_signals(void);

/* Each returns 0 or -errno. A failure can leave guest mappings behind: the
 * caller's next step is to exit. */
long elf_load(int fd, struct elf_image *out);
long guest_load(const struct guest_spec *spec, struct guest_image *out);
long guest_load_fds(int exe_fd, int interp_fd, struct guest_image *out);

/* Bytes guest_stack_fill needs. */
size_t guest_stack_size(const struct guest_spec *spec);
/* Lay out argc, argv, envp, auxv and their strings at the top of [area,area+size)
 * and return the guest's initial sp, or 0 if size is too small. */
unsigned long guest_stack_fill(char *area, size_t size, const struct guest_spec *spec,
                               const struct guest_image *image);

/* Build the guest's stack and enter it. ready, if given, sees the finished stack. Returns
 * only on failure, with -errno. */
long guest_enter(const struct guest_spec *spec, const struct guest_image *image,
                 void (*ready)(unsigned long sp));
#endif
