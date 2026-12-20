#ifndef APPOS_TEST_RUNNER_H
#define APPOS_TEST_RUNNER_H
#include "boot.h"

/* seconds: how long the runner lets the case run before it kills it. */
struct test_case { const char *name; int (*fn)(const struct boot_info *); unsigned long seconds; };
#define CASE_SECONDS 30
#define CASE_TIMEOUT_MAX 300
/* A case that needs longer than CASE_SECONDS (M3-04, CR M3-04-1: a boot that does its
 * first-boot dexopt). At most CASE_TIMEOUT_MAX, checked at compile time. */
#define CASE_TIMEOUT(name,secs) \
    _Static_assert((secs)>0 && (secs)<=CASE_TIMEOUT_MAX,"CASE_TIMEOUT: 1 to 300 s"); \
    static int name(const struct boot_info *); \
    static const struct test_case appos_case_##name \
        __attribute__((section(".cases"),used,aligned(8)))={#name,name,(secs)}; \
    static int name(const struct boot_info *boot)
#define CASE(name) CASE_TIMEOUT(name,CASE_SECONDS)

__attribute__((noreturn)) void runner_main(const struct boot_info *boot);
#endif
