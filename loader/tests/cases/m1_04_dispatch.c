/* Unit calls have no ucontext; live calls originate in anonymous RX text. */
#include "shim/shim.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

static volatile unsigned fast_calls, forward_calls;

static long fast_reply(struct shim_call *call) {
    fast_calls++;
    return MAGIC+call->args[0];
}
static long forward_reply(struct shim_call *call) {
    forward_calls++;
    return MAGIC+call->args[1];
}
static int is_android(void) {
    return s3(faccessat,AT_FDCWD_,"/system/build.prop",0)==0;
}

CASE(m1_04_classify) {
    void *page=anon(PAGE); if(bad((long)page)) return 90;
    struct shim_call call={.nr=__NR_chroot,.call_addr=(unsigned long)page,.data=SHIM_TRAP_DATA};
    if(shim_classify(&call)!=SHIM_SRC_OURS) return 1;
    call.data=0;
    if(shim_classify(&call)!=SHIM_SRC_HOST) return 2;
    call.data=0x7777;
    if(shim_classify(&call)!=SHIM_SRC_UNKNOWN) return 3;
    call.call_addr=(unsigned long)__text_start;
    if(shim_classify(&call)!=SHIM_SRC_SELF) return 4;
    call.call_addr=(unsigned long)__text_end;
    if(shim_classify(&call)!=SHIM_SRC_SELF) return 5;
    call.data=SHIM_TRAP_DATA;
    if(shim_classify(&call)!=SHIM_SRC_SELF) return 6;
    call.data=0;
    if(shim_classify(&call)!=SHIM_SRC_SELF) return 7;
    call.call_addr=(unsigned long)__text_end+4;
    if(shim_classify(&call)!=SHIM_SRC_HOST) return 8;
    return 0;
}

CASE(m1_04_ours_fast_then_forward) {
    void *page=anon(PAGE); if(bad((long)page)) return 90;
    struct shim_call call={.nr=__NR_chroot,.args={7,9},
        .call_addr=(unsigned long)page,.data=SHIM_TRAP_DATA};
    shim_set_forward(forward_reply);
    if(shim_set_fast(__NR_chroot,fast_reply)) return 1;
    if(shim_dispatch(&call)!=MAGIC+7 || fast_calls!=1 || forward_calls) return 2;
    if(shim_stats.ours!=1 || shim_stats.forwarded) return 3;
    if(shim_set_fast(__NR_chroot,0)) return 4;
    if(shim_dispatch(&call)!=MAGIC+9 || fast_calls!=1 || forward_calls!=1) return 5;
    if(shim_stats.ours!=2 || shim_stats.forwarded!=1) return 6;
    shim_set_forward(0);
    if(shim_dispatch(&call)!=-ENOSYS || forward_calls!=1) return 7;
    if(shim_stats.ours!=3 || shim_stats.forwarded!=1 || shim_stats.traps) return 8;
    return 0;
}

CASE(m1_04_host_fallback) {
    void *page=anon(PAGE); if(bad((long)page)) return 90;
    struct shim_call call={.call_addr=(unsigned long)page,.args={7}};
    const unsigned nrs[]={__NR_setfsuid,__NR_finit_module,__NR_init_module,
                          __NR_delete_module,__NR_setfsgid};
    shim_set_forward(forward_reply);
    for(unsigned i=0;i<sizeof(nrs)/sizeof(nrs[0]);i++) {
        call.nr=nrs[i];
        if(shim_dispatch(&call)!=0) return 1;
    }
    call.nr=__NR_chroot;
    if(shim_dispatch(&call)!=-ENOSYS) return 2;
    call.nr=__NR_setfsuid;
    if(shim_set_fast(__NR_setfsuid,fast_reply)) return 3;
    if(shim_dispatch(&call)!=MAGIC+7 || fast_calls!=1) return 4;
    if(forward_calls || shim_stats.forwarded || shim_stats.ours) return 5;
    return shim_stats.host==7?0:6;
}

CASE(m1_04_unknown_and_self_untouched) {
    void *page=anon(PAGE); if(bad((long)page)) return 90;
    struct shim_call call={.nr=__NR_chroot,.call_addr=(unsigned long)page,.data=0x7777};
    if(shim_set_fast(__NR_chroot,fast_reply)) return 1;
    shim_set_forward(forward_reply);
    if(shim_dispatch(&call)!=-ENOSYS || shim_stats.unknown!=1) return 2;
    call.call_addr=(unsigned long)__text_start;
    call.data=SHIM_TRAP_DATA;
    if(shim_dispatch(&call)!=-ENOSYS || shim_stats.self!=1) return 3;
    if(fast_calls || forward_calls || shim_stats.forwarded) return 4;
    if(shim_stats.unknown!=1 || shim_stats.ours || shim_stats.host || shim_stats.traps) return 5;
    return 0;
}

CASE(m1_04_live_chroot_ours) {
    foreign_fn foreign=foreign_page(); if(!foreign) return 90;
    if(shim_install(&shim_default_config)) return 1;
    if(foreign(__NR_chroot,(long)"/",0)!=-ENOSYS) return 2;
    if(shim_stats.ours!=1 || shim_stats.traps!=1) return 3;
    if(shim_stats.host || shim_stats.self || shim_stats.unknown) return 4;
    return s3(faccessat,AT_FDCWD_,"/",0)==0?0:5;
}

CASE(m1_04_live_host_blocked) {
    int android=is_android();
    foreign_fn foreign=foreign_page(); if(!foreign) return 90;
    if(shim_install(&shim_default_config)) return 1;
    long r=foreign(__NR_setfsuid,0,0);
    if(android) {
        if(r!=0 || shim_stats.host!=1 || shim_stats.ours!=0) return 2;
    } else if(shim_stats.host!=0) return 3;
    return 0;
}

CASE(m1_04_live_self_host_blocked) {
    if(!is_android()) return 0;
    if(shim_install(&shim_default_config)) return 1;
    long r=s1(setfsuid,0);
    return r==-ENOSYS && shim_stats.self==1 && shim_stats.host==0?0:2;
}
