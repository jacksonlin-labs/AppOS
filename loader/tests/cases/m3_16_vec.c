/* Protocol v2 through the real shim and service, using guest syscall stubs. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
static unsigned test_nrs[SHIM_MAX_TRAP_NRS];
static struct shim_config test_config;

static int setup(void) {
    char *page=anon(PAGE);
    if(bad((long)page)) return 90;
    size_t size=(size_t)(stub_end-stub_start);
    memcpy(page,stub_start,size);
    arch_icache_sync(page,size);
    if(s3(mprotect,page,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)((unsigned long)page+(unsigned long)(stub_call6-stub_start));
    unsigned n=shim_default_config.trap_count;
    memcpy(test_nrs,shim_default_config.trap_nrs,n*sizeof(test_nrs[0]));
    test_nrs[n++]=(unsigned)APPOS_NR_TEST;
    test_config.trap_nrs=test_nrs;
    test_config.trap_count=n;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&test_config)) return 92;
    if(shim_service_attach()) return 93;
    return 0;
}

static long op(long which, const void *p0, size_t n0, const void *p1, size_t n1, long seed) {
    return guest_call(APPOS_NR_TEST,which,(long)p0,(long)n0,(long)p1,(long)n1,seed);
}

static uint64_t fnv_part(uint64_t h, const unsigned char *p, size_t n) {
    while(n--) h=(h^*p++)*0x100000001b3ULL;
    return h;
}
static long fnv(const unsigned char *p0, size_t n0, const unsigned char *p1, size_t n1) {
    return (long)fnv_part(fnv_part(0xcbf29ce484222325ULL,p0,n0),p1,n1);
}
static int pattern_matches(const unsigned char *p, size_t n, long seed, unsigned k) {
    for(size_t j=0;j<n;j++) if(p[j]!=(unsigned char)(seed+0x100*k+j)) return 0;
    return 1;
}

CASE(m3_16_vec_readv) {
    int r=setup(); if(r) return r;
    unsigned char *m=anon(3*PAGE);
    if(bad((long)m)) return 90;
    unsigned char *p0=m+23, *p1=m+PAGE+71;
    const size_t n0=113, n1=257;
    for(size_t j=0;j<n0;j++) p0[j]=(unsigned char)(j*7+3);
    for(size_t j=0;j<n1;j++) p1[j]=(unsigned char)(j*11+5);
    long expected=fnv(p0,n0,p1,n1);
    unsigned long before=shim_stats.service_mem;
    long value=op(APPOS_TEST_PEEKV,p0,n0,p1,n1,0);
    if(value!=expected) return 1;
    if(shim_stats.service_mem-before!=1) return 2;
    if(s2(munmap,m+2*PAGE,PAGE)) return 90;
    if(op(APPOS_TEST_PEEKV,p0,n0,m+2*PAGE,n1,0)!=-EFAULT) return 3;
    return 0;
}

CASE(m3_16_vec_writev) {
    int r=setup(); if(r) return r;
    unsigned char *m=anon(2*PAGE);
    if(bad((long)m)) return 90;
    unsigned char *p0=m+19, *p1=m+PAGE+37;
    const size_t n0=113, n1=257;
    p0[n0]=0xa5; p1[n1]=0x5a;
    unsigned long before=shim_stats.service_mem;
    long value=op(APPOS_TEST_POKEV,p0,n0,p1,n1,0xfe);
    if(value) return 1;
    if(shim_stats.service_mem-before!=1) return 2;
    if(!pattern_matches(p0,n0,0xfe,0) || !pattern_matches(p1,n1,0xfe,1)) return 3;
    if(p0[n0]!=0xa5 || p1[n1]!=0x5a) return 4;

    memset(p0,0xcc,n0); memset(p1,0x6d,n1);
    if(s3(mprotect,m+PAGE,PAGE,PROT_READ)) return 90;
    if(op(APPOS_TEST_POKEV,p0,n0,p1,n1,0x32)!=-2014) return 5;
    if(!pattern_matches(p0,n0,0x32,0) || p0[n0]!=0xa5) return 6;
    for(size_t j=0;j<n1;j++) if(p1[j]!=0x6d) return 7;

    if(s3(mprotect,m+PAGE,PAGE,PROT_READ|PROT_WRITE)) return 90;
    if(s3(mprotect,m,PAGE,PROT_READ)) return 90;
    memset(p1,0x6d,n1);
    if(op(APPOS_TEST_POKEV,p0,n0,p1,n1,0x74)!=-1014) return 8;
    for(size_t j=0;j<n1;j++) if(p1[j]!=0x6d) return 9;
    if(p1[n1]!=0x5a) return 10;
    return 0;
}

CASE(m3_16_vec_fallback) {
    int r=setup(); if(r) return r;
    /* Each range fits a chunk, but their sum forces single-range transfers. */
    const size_t n0=APPOS_MEM_CHUNK/2+17, n1=APPOS_MEM_CHUNK/2+29;
    unsigned char *p0=anon(n0+1), *p1=anon(n1+1);
    if(bad((long)p0) || bad((long)p1)) return 90;
    for(size_t j=0;j<n0;j++) p0[j]=(unsigned char)(j*3+1);
    for(size_t j=0;j<n1;j++) p1[j]=(unsigned char)(j*5+2);
    long expected=fnv(p0,n0,p1,n1);
    unsigned long before=shim_stats.service_mem;
    long value=op(APPOS_TEST_PEEKV,p0,n0,p1,n1,0);
    if(value!=expected) return 1;
    if(shim_stats.service_mem-before!=2) return 2;
    p0[n0]=0xa5; p1[n1]=0x5a;
    before=shim_stats.service_mem;
    value=op(APPOS_TEST_POKEV,p0,n0,p1,n1,0xf9);
    if(value) return 3;
    if(shim_stats.service_mem-before!=2) return 4;
    if(!pattern_matches(p0,n0,0xf9,0) || !pattern_matches(p1,n1,0xf9,1)) return 5;
    if(p0[n0]!=0xa5 || p1[n1]!=0x5a) return 6;
    if(op(APPOS_TEST_PEEKV,p0,n0,p1,n1,0)!=fnv(p0,n0,p1,n1)) return 7;

    /* A null pointer with length zero is ignored, in either original slot. */
    for(unsigned empty=0;empty<2;empty++) {
        const void *a=empty?p0:0, *b=empty?0:p1;
        size_t na=empty?31:0, nb=empty?0:31;
        expected=fnv(a,na,b,nb);
        before=shim_stats.service_mem;
        value=op(APPOS_TEST_PEEKV,a,na,b,nb,0);
        if(value!=expected) return 8;
        if(shim_stats.service_mem-before!=1) return 9;
        before=shim_stats.service_mem;
        value=op(APPOS_TEST_POKEV,a,na,b,nb,0x43);
        if(value) return 10;
        if(shim_stats.service_mem-before!=1) return 11;
        if(!pattern_matches(empty?p0:p1,31,0x43,empty?0:1)) return 12;
    }
    /* Skipping slot zero must still report a fault in original slot one. */
    if(op(APPOS_TEST_POKEV,0,0,0,1,0)!=-2014) return 13;
    return 0;
}
