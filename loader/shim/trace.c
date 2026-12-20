#ifdef APPOS_DEBUG
/* M3-03 debugging: failed calls on the console. With APPOS_TRACE=1 in the loader's
 * environment the service runs with --trace and prints each TRACE it gets as an
 * "appos-kernel: trace" line; without it TRACE answers -ENOSYS and the process stops
 * asking. Only the calls below are reported, and only when they fail: the ones a
 * zygote's fork and specialize make, and the fd checks it runs on itself first.
 * An App's normal boot never sets the variable. */
#include "shim/internal.h"

static int off;

static int traced(long nr, long r) {
    switch(nr) {
#ifdef __NR_fstat
    case __NR_fstat:
#endif
    case __NR_newfstatat: case __NR_statx: case __NR_fcntl: case __NR_getdents64:
    case __NR_readlinkat: case __NR_getsockname: case __NR_getsockopt:
    case __NR_unshare: case __NR_mount: case __NR_umount2: case __NR_setns:
    case __NR_setresuid: case __NR_setresgid: case __NR_setgroups: case __NR_capset:
    case __NR_capget: case __NR_prctl: case __NR_prlimit64: case __NR_setrlimit:
    case __NR_seccomp: case __NR_setxattr: case __NR_fsetxattr: case __NR_lsetxattr:
    case __NR_ioctl: case __NR_memfd_create: case __NR_userfaultfd: case __NR_mmap:
    case __NR_mprotect: case __NR_madvise: case __NR_clone: case __NR_execve:
    case __NR_personality: case __NR_setpriority: case __NR_sched_setscheduler:
    case __NR_setpgid: case __NR_setsid: case __NR_kill: case __NR_tgkill:
    case __NR_socket: case __NR_connect: case __NR_bind:
        return 1;
    case __NR_openat:
        return r!=-ENOENT && r!=-ENOTDIR && r!=-EEXIST;
    default:
        return 0;
    }
}

static char *put_hex(char *p, unsigned long v) {
    *p++='0';*p++='x';
    char d[16];unsigned n=0;
    do { d[n++]="0123456789abcdef"[v&15];v>>=4; } while(v);
    while(n) *p++=d[--n];
    return p;
}
static char *put_dec(char *p, long v) {
    if(v<0) { *p++='-';v=-v; }
    char d[24];unsigned n=0;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *p++=d[--n];
    return p;
}

void shim_trace_result(struct shim_call *c, long r) {
    if(off || r>=0 || r<-4095 || r==SHIM_RESTART || r==-ENOENT || r==-ENOTDIR || !traced(c->nr,r)) return;
    if(c->nr==__NR_prctl && c->args[0]==23 && r==-EINVAL) return;   /* PR_CAPBSET_READ past the last */
    if(!shim_service_present()) return;   /* no service to ask: a lost one would end us */
    char text[200], *p=text;
    for(const char *t="nr ";*t;) *p++=*t++;
    p=put_dec(p,c->nr);
    for(unsigned i=0;i<4;i++) { *p++=' ';p=put_hex(p,(unsigned long)c->args[i]); }
    for(const char *t=" -> ";*t;) *p++=*t++;
    p=put_dec(p,r);
    /* A path argument says more than its address. */
    long path=c->nr==__NR_openat || c->nr==__NR_newfstatat || c->nr==__NR_readlinkat ||
              c->nr==__NR_statx?c->args[1]:c->nr==__NR_mount?c->args[1]:0;
    if(path) {
        *p++=' ';
        char name[96];
        if(!shim_guest_read(name,path,sizeof(name)-1)) {
            name[sizeof(name)-1]=0;
            for(unsigned i=0;name[i] && p<text+sizeof(text)-2;i++) *p++=name[i]>=32 && name[i]<127?name[i]:'?';
        }
    }
    long args[6]={(long)text,(long)(p-text),0,0,0,0};
    if(shim_service_call(c,APPOS_NR_TRACE,args)==-ENOSYS) off=1;
}

#endif
