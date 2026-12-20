#include "sys.h"
#include "tests/runner.h"

CASE(m1_01_boot) {
    if(!boot->argc || !equal(boot->argv[0],"/init")) return 1;
    if(boot->at_entry<(unsigned long)__text_start || boot->at_entry>=(unsigned long)__text_end) return 2;
    if(boot->at_phdr<(unsigned long)__image_start || boot->at_phdr>=(unsigned long)__image_end) return 3;
    if(boot->at_pagesz!=4096 || !boot->at_random) return 4;
    if((unsigned long)__image_start!=0x5a00000000UL) return 5;
    foreign_fn fn=foreign_page(); if(!fn) return 6;
    long r=fn(__NR_getppid,0,0);
    long unmapped=s2(munmap,(void *)fn,PAGE);
    return r<0 || unmapped<0?7:0;
}
