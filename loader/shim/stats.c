/* M4-03 debugging: shim.h has the layout and who turns it on. */
#include "shim/internal.h"

#if APPOS_SYSCALL_STATS
struct shim_stats_map *shim_syscall_stats;
static unsigned row;

long shim_stats_attach(long fd) {
    struct shim_stats_map *m=(void *)s6(mmap,0,SHIM_STATS_SIZE,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(bad((long)m)) return (long)m;
    if(m->magic!=SHIM_STATS_MAGIC || m->version!=SHIM_STATS_VERSION) {
        s2(munmap,m,SHIM_STATS_SIZE);
        return -EPROTO;
    }
    row=SHIM_STATS_PROCS-1;
    __atomic_store_n(&shim_syscall_stats,m,__ATOMIC_RELEASE);
    return 0;
}

static int same_name(const volatile char *a, const char *b) {
    for(unsigned i=0;i<sizeof(((struct shim_stat_proc *)0)->name);i++) {
        if(a[i]!=b[i]) return 0;
        if(!b[i]) return 1;
    }
    return 1;
}

void shim_stats_image(const char *name) {
    struct shim_stats_map *m=shim_syscall_stats;
    if(!m) return;
    char key[sizeof(m->proc[0].name)];
    unsigned n=0;
    while(name[n] && n<sizeof(key)-1) { key[n]=name[n]; n++; }
    key[n]=0;
    /* Rows are claimed and named once, never freed: a reader that sees 2 sees the name. */
    for(unsigned i=0;i<SHIM_STATS_PROCS-1;i++) {
        struct shim_stat_proc *p=&m->proc[i];
        uint32_t st=__atomic_load_n(&p->state,__ATOMIC_ACQUIRE);
        if(st==0) {
            uint32_t free_state=0;
            if(__atomic_compare_exchange_n(&p->state,&free_state,1,0,__ATOMIC_ACQUIRE,__ATOMIC_ACQUIRE)) {
                for(unsigned k=0;k<=n;k++) p->name[k]=key[k];
                __atomic_store_n(&p->state,2,__ATOMIC_RELEASE);
                row=i;
                __atomic_add_fetch(&p->images,1,__ATOMIC_RELAXED);
                return;
            }
            st=free_state;
        }
        while(st==1) { s0(sched_yield); st=__atomic_load_n(&p->state,__ATOMIC_ACQUIRE); }
        if(same_name(p->name,key)) {
            row=i;
            __atomic_add_fetch(&p->images,1,__ATOMIC_RELAXED);
            return;
        }
    }
    row=SHIM_STATS_PROCS-1;
    __atomic_add_fetch(&m->overflow,1,__ATOMIC_RELAXED);
}

void shim_stats_add(unsigned nr, unsigned what, uint64_t ticks) {
    struct shim_stats_map *m=shim_syscall_stats;
    if(!m) return;
    if(nr>=SHIM_NR_LIMIT) nr=SHIM_STATS_OUTSIDE;
    struct shim_stat_cell *c=&m->cell[row][nr];
    uint64_t *count=what==0?&c->traps:what==1?&c->svc:&c->direct;
    __atomic_add_fetch(count,1,__ATOMIC_RELAXED);
    __atomic_add_fetch(count+1,ticks,__ATOMIC_RELAXED);
}

void shim_stats_req(long req, uint64_t ticks) {
    struct shim_stats_map *m=shim_syscall_stats;
    if(!m) return;
    unsigned long i=req>=0 && req<(long)SHIM_NR_LIMIT?(unsigned long)req:
                    (unsigned long)(req-APPOS_NR_PRIVATE)+SHIM_NR_LIMIT;
    if(req<0 || i>=SHIM_STATS_REQS) i=SHIM_STATS_REQS-1;
    __atomic_add_fetch(&m->req[i].count,1,__ATOMIC_RELAXED);
    __atomic_add_fetch(&m->req[i].ticks,ticks,__ATOMIC_RELAXED);
}
#endif
