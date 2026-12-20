#include "sys.h"
#include "tests/runner.h"
#include <linux/wait.h>

extern const struct test_case __start_cases[], __stop_cases[];
static const char *check_id, *case_id="result";

/* M0 JSONL helpers: each line fits inside PIPE_BUF. No libc or allocator. */
struct json { char b[3000]; size_t n; int fields; };
static void put(struct json *j, char c) { if(j->n>=sizeof(j->b)-2) die(121); j->b[j->n++]=c; }
static void text(struct json *j, const char *s) { while(*s) put(j,*s++); }
static void quoted(struct json *j, const char *s) {
    const char *hex="0123456789abcdef"; put(j,'"');
    for(const unsigned char *p=(const unsigned char *)s;*p;p++) {
        if(*p=='"'||*p=='\\') { put(j,'\\'); put(j,(char)*p); }
        else if(*p<32) { text(j,"\\u00"); put(j,hex[*p>>4]); put(j,hex[*p&15]); }
        else put(j,(char)*p);
    }
    put(j,'"');
}
static void uintstr(char *b, uint64_t v, unsigned base) {
    char tmp[32]; unsigned n=0;
    do { tmp[n++]="0123456789abcdef"[v%base]; v/=base; } while(v);
    unsigned i=0; while(n) b[i++]=tmp[--n]; b[i]=0;
}
static void integer(struct json *j, long v) {
    char b[32]; if(v<0) put(j,'-');
    uintstr(b,v<0?0ULL-(uint64_t)v:(uint64_t)v,10); text(j,b);
}
static void begin(struct json *j, const char *result) {
    j->n=0; j->fields=0; text(j,"{\"check\":"); quoted(j,check_id);
    text(j,",\"case\":"); quoted(j,case_id); text(j,",\"result\":"); quoted(j,result);
    text(j,",\"detail\":{");
}
static void key(struct json *j, const char *k) {
    if(j->fields++) put(j,',');
    quoted(j,k); put(j,':');
}
static void num(struct json *j, const char *k, long v) { key(j,k); integer(j,v); }
static void str(struct json *j, const char *k, const char *v) { key(j,k); quoted(j,v); }
static void addr(struct json *j, const char *k, unsigned long v) {
    char b[32]="0x"; uintstr(b+2,v,16); str(j,k,b);
}
static void end(struct json *j) { text(j,"}}\n"); if(writeall(1,j->b,j->n)<0) die(122); }

static int prefix_matches(const char *name, const char *prefix) {
    if(equal(prefix,"all")) return 1;
    while(*prefix) { if(*name++!=*prefix++) return 0; }
    return 1;
}
static int run_case(const struct test_case *c, const struct boot_info *boot) {
    check_id=c->name;
    long pid=forkproc(), waited=-1;
    int status=0, timeout=0;
    if(!pid) die(c->fn(boot));
    if(pid>0) {
        uint64_t deadline=now()+(uint64_t)c->seconds*1000000000ULL;
        for(;;) {
            waited=waitfor(pid,&status,WNOHANG);
            if(waited==pid || (waited<0 && waited!=-4)) break;
            if(now()>=deadline) {
                timeout=1; s2(kill,pid,SIGKILL);
                do { waited=waitfor(pid,&status,0); } while(waited==-4);
                break;
            }
            pause_ns(10000000);
        }
    }
    int sig=status&127, code=(status>>8)&255;
    int ok=pid>0 && waited==pid && !timeout && !sig && !code;
    struct json j; begin(&j,ok?"pass":"fail");
    num(&j,"exit",pid>0 && waited==pid && !sig?code:-1);
    num(&j,"signal",sig); num(&j,"timeout",timeout);
    if(pid<0) num(&j,"fork_errno",-pid);
    else if(waited!=pid) num(&j,"wait_return",waited);
    end(&j); return !ok;
}
/* M6-15: loop<N>_<prefix> runs what <prefix> selects N times over in this one process,
 * as "all" runs it once: the repro loop for what only shows after earlier cases. */
#define LOOP_MAX 1000U
static const char *loop_prefix(const char *prefix, unsigned *rounds) {
    *rounds=1;
    if(!prefix_matches(prefix,"loop")) return prefix;
    const char *p=prefix+4;
    unsigned n=0;
    while(*p>='0' && *p<='9' && n<=LOOP_MAX) n=n*10+(unsigned)(*p++-'0');
    if(*p!='_' || !n || n>LOOP_MAX || !p[1]) return prefix;
    *rounds=n;
    return p+1;
}
__attribute__((noreturn)) void runner_main(const struct boot_info *boot) {
    const char *prefix=boot->argc>1?boot->argv[1]:"all";
    unsigned matched=0, rounds; int failed=0;
    for(const struct test_case *c=__start_cases;c<__stop_cases;c++) {
        if(prefix_matches(c->name,"stage_") && boot->argc>1 && equal(c->name,boot->argv[1])) die(c->fn(boot));
    }
    prefix=loop_prefix(prefix,&rounds);
    for(unsigned round=0;round<rounds;round++) {
        if(rounds>1) {
            check_id="runner"; case_id="round";
            struct json j; begin(&j,"info"); num(&j,"round",round); num(&j,"failed_so_far",failed); end(&j);
            case_id="result";
        }
        for(const struct test_case *c=__start_cases;c<__stop_cases;c++) {
            if(prefix_matches(c->name,"stage_")) continue;
            if(!prefix_matches(c->name,prefix)) continue;
            /* M6-15: repro loops run only when named. */
            if(equal(prefix,"all") && prefix_matches(c->name,"soak_")) continue;
            matched++; failed|=run_case(c,boot);
        }
    }
    if(!matched) {
        check_id="runner";
        struct json j; begin(&j,"fail"); str(&j,"reason","no matching cases"); str(&j,"prefix",prefix);
        num(&j,"exit",-1); num(&j,"signal",0); num(&j,"timeout",0); end(&j); failed=1;
    }
    const char done[]="{\"check\":\"done\"}\n";
    if(writeall(1,done,sizeof(done)-1)<0) die(122);
    die(failed?1:0);
}
