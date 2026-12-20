/* M3-13: BINDER_FREEZE and BINDER_GET_FROZEN_INFO against the real kernel's `freeze`
 * transcript (ukernel/binder/golden/freeze.txt, recorded on appos-binder34), the same
 * way m2_11_binder.c replays the others: the scenario runs as a real guest under the
 * production loader and service and must read the same byte for byte. A call to a
 * frozen process is BR_FROZEN_REPLY, a oneway queues and is read after the thaw,
 * GET_FROZEN_INFO's sync and async bits, and a freeze with a call still unfinished is
 * -EAGAIN, at once or after its timeout, and leaves the process thawed.
 *
 * The runner below is m2_11_binder.c's, copied so that card's file stays as it was. */
#include "sys.h"
#include "tests/runner.h"
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define OUTPUT_CAP (1024*1024)
#define PATH_CAP 512
#define RUN_NS 28000000000ULL
#define NOTE_CAP 1500
#define EINTR 4
#if defined(__x86_64__)
#define SCEN "binder-scen"
#else
#define SCEN "libbinderscen.so"
#endif

#define GOLDEN(name) \
    __asm__(".section .rodata\n" \
            "m3_13_golden_" #name ":\n" \
            ".incbin \"ukernel/binder/golden/" #name ".txt\"\n" \
            "m3_13_golden_" #name "_end:\n" \
            ".byte 0\n.text\n"); \
    extern const char m3_13_golden_##name[] __asm__("m3_13_golden_" #name); \
    extern const char m3_13_golden_##name##_end[] __asm__("m3_13_golden_" #name "_end");

static char output[OUTPUT_CAP];

static long sibling(char *out, size_t cap, const char *name) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,name,slen(name)+1);
    return 0;
}

/* /init <root> <guest>: the loader that ships, its service, its filters. */
static long run_scenario(char *const *args, int *status) {
    static char loader[PATH_CAP], scen[PATH_CAP];
    char *argv[12];
    char *envp[]={"PATH=/bin","APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
    long r=sibling(loader,sizeof(loader),"libapposloader.so");
    if(!r) r=sibling(scen,sizeof(scen),SCEN);
    if(r) return r;
    unsigned n=0;
    argv[n++]="/init"; argv[n++]="/"; argv[n++]=scen;
    while(*args && n<11) argv[n++]=*args++;
    argv[n]=0;
    int p[2];
    r=s2(pipe2,p,O_CLOEXEC);
    if(r) return r;
    long pid=forkproc();
    if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);
        s3(dup3,p[1],2,0);
        const unsigned long none=0;
        s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        die((int)-s3(execve,loader,argv,envp));
    }
    s1(close,p[1]);
    size_t got=0;
    uint64_t deadline=now()+RUN_NS;
    for(;;) {
        if(now()>=deadline) { s2(kill,pid,SIGKILL); break; }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],output+got,OUTPUT_CAP-1-got);
        if(k==-EINTR) continue;
        if(k<=0) break;
        got+=(size_t)k;
        if(got==OUTPUT_CAP-1) break;
    }
    output[got]=0;
    s1(close,p[0]);
    long w;
    do w=waitfor(pid,status,0); while(w==-EINTR);
    return w==pid?0:w;
}

static char *put(char *p, char *end, const char *s, size_t n) {
    while(n-- && *s && p<end) {
        char c=*s++;
        if(c=='"' || c=='\\') { if(p+1<end) { *p++='\\'; *p++=c; } }
        else *p++=c>=32 && c<127?c:'.';
    }
    return p;
}

static int differ(const char *a, const char *b, size_t n) {
    for(size_t i=0;i<n;i++) if(a[i]!=b[i]) return 1;
    return 0;
}

static size_t line_len(const char *s, const char *end) {
    size_t n=0;
    while(s+n<end && s[n]!='\n') n++;
    return n;
}

static char *raw(char *p, const char *s) { size_t n=slen(s); memcpy(p,s,n); return p+n; }

static void note(const char *check, const char *what, unsigned line, const char *want,
                 const char *want_end, const char *have, const char *have_end) {
    static char text[NOTE_CAP+200];
    char *p=text;
    p=raw(p,"{\"check\":\""); p=raw(p,check);
    p=raw(p,"\",\"case\":\"diff\",\"result\":\"info\",\"detail\":{\"what\":\""); p=raw(p,what);
    p=raw(p,"\",\"line\":");
    char digits[16]; unsigned n=0;
    do { digits[n++]=(char)('0'+line%10); line/=10; } while(line);
    while(n) *p++=digits[--n];
    p=raw(p,",\"golden\":\"");
    p=put(p,p+600,want,line_len(want,want_end));
    p=raw(p,"\",\"ours\":\"");
    p=put(p,p+600,have,line_len(have,have_end));
    p=raw(p,"\"}}\n");
    writeall(1,text,(size_t)(p-text));
}

/* First difference, by line, with both sides. */
static int same(const char *check, const char *want, const char *want_end, const char *have) {
    const char *have_end=have+slen(have);
    const char *a=want, *b=have;
    unsigned line=1;
    for(;;) {
        if(a==want_end && b==have_end) return 1;
        size_t la=line_len(a,want_end), lb=line_len(b,have_end);
        if(la!=lb || differ(a,b,la) || (a==want_end)!=(b==have_end)) {
            note(check,"transcript",line,a,want_end,b,have_end);
            return 0;
        }
        a+=la+(a+la<want_end); b+=lb+(b+lb<have_end);
        line++;
    }
}

static const char *find_line(const char *s, const char *prefix) {
    size_t n=slen(prefix);
    for(const char *t=s;*t;t++) {
        if((t==s || t[-1]=='\n') && !differ(t,prefix,n)) return t;
    }
    return 0;
}

static int scenario(const char *check, const char *name, const char *want, const char *want_end) {
    char *args[]={(char *)name,0};
    int status=-1;
    long r=run_scenario(args,&status);
    if(r) return 2;
    if(!same(check,want,want_end,output)) return 3;
    return status?4:0;
}

/* Races show as a run that differs from the one before it, not as a wrong answer. */
static int stress(const char *check, const char *name, const char *rounds, const char *want,
                  const char *want_end) {
    char *args[]={(char *)name,"--loop",(char *)rounds,0};
    int status=-1;
    long r=run_scenario(args,&status);
    if(r) return 2;
    const char *tail=find_line(output,"# LOOP-");
    if(!tail) { note(check,"no loop line",0,want,want_end,output,output+slen(output)); return 5; }
    if(!find_line(output,"# LOOP-OK")) {
        for(char *q=(char *)tail;*q;q++) if(*q==10) *q=124;
        note(check,"loop",0,want,want_end,tail,output+slen(output));
        return 6;
    }
    /* The transcript of the first round is the rest of the output. */
    *(char *)tail=0;
    if(!same(check,want,want_end,output)) return 3;
    return (status&0xff00)==0?0:4;
}

#define SCENARIO(name) \
    GOLDEN(name) \
    CASE(m3_13_##name) { \
        return scenario("m3_13_" #name,#name,m3_13_golden_##name,m3_13_golden_##name##_end); \
    }
#define STRESS(name,rounds) \
    CASE(m3_13_stress_##name) { \
        return stress("m3_13_stress_" #name,#name,#rounds,m3_13_golden_##name,m3_13_golden_##name##_end); \
    }

SCENARIO(freeze)
STRESS(freeze,5)
