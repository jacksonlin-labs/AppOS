/* Static PIE: all pointer values are constructed at runtime, without a CRT. */
#define APPOS_ENTRY
#include "sys.h"

__attribute__((used,noreturn)) void loader_main(unsigned long *sp) {
    unsigned long argc=*sp;
    char **argv=(char **)(sp+1), **env=argv+argc+1;
    long r=-22;
    if(argc>=2) {
        /* Volatile prevents absolute pointer pools requiring PIE relocation. */
        char *volatile args[argc];
        args[0]="/init";
        for(unsigned long i=2;i<argc;i++) args[i-1]=argv[i];
        args[argc-1]=0;
        r=s3(execve,argv[1],(char **)args,env);
    }
    const char line[]="{\"check\":\"M1-01\",\"case\":\"wrapper-exec\",\"result\":\"fail\",\"detail\":{\"errno\":";
    char b[24], reverse[24]; unsigned long v=(unsigned long)-r; unsigned n=0;
    do { reverse[n++]=(char)('0'+v%10); v/=10; } while(v);
    unsigned i=0; while(n) b[i++]=reverse[--n];
    writeall(1,line,sizeof(line)-1); writeall(1,b,i); writeall(1,"}}\n",3);
    die(127);
}
