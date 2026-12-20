#include "shim/shim.h"

/* M6-07 (docs/12 §6.2): the shell App's control socket; the service gets it as --ctl-host=.
 * service.c reads the same variable (shim.h is outside the card's scope). */
#ifndef SHIM_CTL_HOST_ENV
#define SHIM_CTL_HOST_ENV "APPOS_CTL_HOST="
#endif

/* M9-04: guest root and storecheck expectations are the loader/service's, never the guest's. */
#ifndef SHIM_GUEST_DIR_ENV
#define SHIM_GUEST_DIR_ENV "APPOS_GUEST_DIR="
#endif
#ifndef SHIM_EXPECT_BUILD_ENV
#define SHIM_EXPECT_BUILD_ENV "APPOS_EXPECT_BUILD="
#endif
#ifndef SHIM_EXPECT_KERNEL_SHA256_ENV
#define SHIM_EXPECT_KERNEL_SHA256_ENV "APPOS_EXPECT_KERNEL_SHA256="
#endif

static int prefixed(const char *s, const char *t) {
    while(*t) if(*s++!=*t++) return 0;
    return 1;
}
static int loader_entry(const char *s) {
    return prefixed(s,SHIM_GFX_HOST_ENV) || prefixed(s,SHIM_CTL_HOST_ENV)
        || prefixed(s,SHIM_GUEST_DIR_ENV) || prefixed(s,SHIM_EXPECT_BUILD_ENV)
        || prefixed(s,SHIM_EXPECT_KERNEL_SHA256_ENV)
#ifdef APPOS_DEBUG
        || prefixed(s,SHIM_HOST_ROOT_ENV) || prefixed(s,SHIM_TRACE_ENV)
#endif
        ;
}

/* APPOS_GFX_HOST, APPOS_CTL_HOST and APPOS_HOST_ROOT are the loader's (shim_service_spawn read them);
 * the guest never sees them. */
long shim_boot(const struct shim_config *cfg, char **envp) {
    char **out=envp;
    int armed=0;
    for(char **p=envp;*p;p++) {
        if(equal(*p,SHIM_ARMED_ENV)) armed=1;
        else if(!loader_entry(*p)) *out++=*p;
    }
    *out=0;
    return armed?shim_arm():shim_install(cfg);
}

long shim_build_exec_env(char **out, unsigned cap, char *const *envp) {
    unsigned n=0;
    int armed=0;
    while(envp[n]) {
        if(n>=cap) return -E2BIG;
        if(equal(envp[n],SHIM_ARMED_ENV)) armed=1;
        out[n]=envp[n];
        n++;
    }
    if(n>=cap || (!armed && cap-n<2)) return -E2BIG;
    if(!armed) out[n++]=SHIM_ARMED_ENV;
    out[n]=0;
    return n;
}
