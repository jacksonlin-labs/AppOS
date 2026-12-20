#ifndef APPOS_BOOT_H
#define APPOS_BOOT_H
struct boot_info {
    unsigned long argc;
    char **argv;
    char **envp;
    unsigned long at_phdr;
    unsigned long at_entry;
    unsigned long at_random;
    unsigned long at_pagesz;
    unsigned long initial_sp;
};
extern char __image_start[], __image_end[], __text_start[], __text_end[];

/* M6-15: where a process is on its way into its guest. A debug build names it when the
 * process dies of a fault or of shim_exec_abort, so an early SIGSEGV with no output
 * says which it was (research/m6/m1_06/). Set by main.c, read by the reports. */
enum boot_stage {
    BOOT_STAGE_LOADER,                /* the first image: argv, filter, service, exec */
    BOOT_STAGE_TAKE,                  /* the new image reads what the exec carried */
    BOOT_STAGE_RESUME,                /* rearms the shim, attaches to the service */
    BOOT_STAGE_LOAD,                  /* maps the guest's executable and interpreter */
    BOOT_STAGE_ENTER,                 /* builds the guest's stack */
    BOOT_STAGE_GUEST,                 /* guest code has started */
};
extern volatile int boot_stage;
/* Debug builds: the last call each thread trapped, found by its shim block. */
struct boot_trap { const void *owner; long nr; unsigned long call_addr; };
#define BOOT_TRAP_SLOTS 64U
extern struct boot_trap boot_traps[BOOT_TRAP_SLOTS];
/* Ends the process with SIGSEGV, as shim_exec_abort does, after a debug build has said
 * at which stage and with what error. */
__attribute__((noreturn)) void boot_fail(int stage, long err);
/* The fault signals a debug build reports (shim/signal.c); shim handlers leave them open.
 * Release builds: none, and nothing changes. */
#ifdef APPOS_DEBUG
#define BOOT_FAULT_BITS ((1UL<<(SIGSEGV-1))|(1UL<<(SIGBUS-1))|(1UL<<(SIGILL-1))| \
                         (1UL<<(SIGFPE-1))|(1UL<<(SIGTRAP-1)))
#else
#define BOOT_FAULT_BITS 0UL
#endif
/* The new image's first step: the exec left every signal blocked, so a fault before the
 * guest's mask is set would end the process with nothing said. */
void boot_fault_arm(void);
#endif
