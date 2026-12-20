/* M5-12 (docs/12 §10.2): the App's mechanism self-test, the production loader started with
 * no guest arguments (exec wrapper + loader, as Main's ProcessBuilder does):
 *   m5_12_selfcheck   debug and release loaders each exit 0 within the deadline, print
 *                     the M1-01 boot line with result pass and then the selfcheck line
 *                     with result pass, chroot's trap answered -ENOSYS (errno 38) and
 *                     counted once, AT_PAGESZ 4096 and the image at 0x5a00000000.
 * x86_64 only: the paired artifacts live in /appos (tools/x86-test.sh); on a device the
 * App's own run is the check (tools/release-smoke.sh selfcheck). */
#include "sys.h"
#include "tests/runner.h"
#include <linux/wait.h>

static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0;return o; }
static char *num(char *o,long v) {
    char d[24];unsigned n=0;unsigned long u=v<0?0UL-(unsigned long)v:(unsigned long)v;
    if(v<0) *o++='-';
    do { d[n++]=(char)('0'+u%10);u/=10; } while(u);
    while(n) *o++=d[--n];
    *o=0;return o;
}
/* The line of out holding t, as [start,end), or 0. */
static const char *line_with(const char *s,size_t n,const char *t,size_t *len) {
    size_t tl=slen(t);
    for(size_t i=0;i+tl<=n;i++) {
        size_t j=0;while(j<tl && s[i+j]==t[j]) j++;
        if(j<tl) continue;
        size_t a=i,b=i;
        while(a>0 && s[a-1]!='\n') a--;
        while(b<n && s[b]!='\n') b++;
        *len=b-a;return s+a;
    }
    return 0;
}
static int in_line(const char *l,size_t n,const char *t) {
    size_t tl=slen(t);
    for(size_t i=0;i+tl<=n;i++) {
        size_t j=0;while(j<tl && l[i+j]==t[j]) j++;
        if(j==tl) return 1;
    }
    return 0;
}

struct seen { long status, exited, ms, boot_pass, check_pass, enosys, trapped, pagesz, image; };
static void note(const char *probe,const struct seen *x) {
    char line[768],*o=cat(line,"{\"check\":\"m5_12_selfcheck\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"probe\":\"");
    o=cat(o,probe);o=cat(o,"\",\"exited\":");o=num(o,x->exited);
    o=cat(o,",\"status\":");o=num(o,x->status);
    o=cat(o,",\"elapsed_ms\":");o=num(o,x->ms);
    o=cat(o,",\"boot_pass\":");o=num(o,x->boot_pass);
    o=cat(o,",\"selfcheck_pass\":");o=num(o,x->check_pass);
    o=cat(o,",\"enosys\":");o=num(o,x->enosys);
    o=cat(o,",\"trapped_once\":");o=num(o,x->trapped);
    o=cat(o,",\"pagesz_4096\":");o=num(o,x->pagesz);
    o=cat(o,",\"image_fixed\":");o=num(o,x->image);
    o=cat(o,"}}\n");writeall(1,line,(size_t)(o-line));
}

static int probe(const char *name,const char *exec,const char *loader) {
    struct seen x={.status=-1};int p[2];
    if(s2(pipe2,p,O_CLOEXEC)) return 90;
    uint64_t start=now();long pid=forkproc();
    if(pid<0) { s1(close,p[0]);s1(close,p[1]);return 91; }
    if(!pid) {
        s3(dup3,p[1],1,0);s1(close,p[0]);s1(close,p[1]);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *argv[]={(char *)exec,(char *)loader,0};char *envp[]={0};
        s3(execve,exec,argv,envp);die(127);
    }
    s1(close,p[1]);
    char out[4096];size_t got=0;int status=0;
    uint64_t end=start+5000000000ULL;
    for(;;) {
        long n=s3(read,p[0],out+got,sizeof(out)-1-got);
        if(n>0) { got+=(size_t)n;if(got<sizeof(out)-1) continue; }
        if(n==-4) continue;
        break;   /* EOF (the loader is gone) or the buffer is full */
    }
    out[got]=0;
    while(now()<end) {
        long r=waitfor(pid,&status,WNOHANG);
        if(r==pid) { x.exited=1;x.status=status;break; }
        if(r<0 && r!=-4) break;
        pause_ns(5000000);
    }
    if(!x.exited) { s2(kill,pid,SIGKILL);waitfor(pid,&status,0); }
    s1(close,p[0]);
    x.ms=(long)((now()-start)/1000000);
    size_t n;const char *l=line_with(out,got,"\"case\":\"boot\"",&n);
    x.boot_pass=l && in_line(l,n,"\"result\":\"pass\"");
    const char *c=line_with(out,got,"\"case\":\"selfcheck\"",&n);
    if(c) {
        x.check_pass=in_line(c,n,"\"check\":\"M5-12\"") && in_line(c,n,"\"result\":\"pass\"");
        x.enosys=in_line(c,n,"\"errno\":38,");
        x.trapped=in_line(c,n,"\"trapped\":1,");
        x.pagesz=in_line(c,n,"\"at_pagesz\":4096,");
        x.image=in_line(c,n,"\"image\":386547056640}");   /* 0x5a00000000 */
    }
    note(name,&x);
    if(!x.exited || (x.status&127) || (x.status>>8)) return 2;
    if(!x.boot_pass) return 3;
    if(!c || l>c) return 4;   /* the boot line comes first */
    if(!x.check_pass || !x.enosys || !x.trapped) return 5;
    if(!x.pagesz || !x.image) return 6;
    return 0;
}

CASE(m5_12_selfcheck) {
    (void)boot;
#if defined(__x86_64__)
    int r=probe("debug","/appos/libapposexec.so","/appos/libapposloader.so");
    int t=probe("release","/appos/release/libapposexec.so","/appos/release/libapposloader.so");
    return r?r:t?10+t:0;
#else
    const char line[]="{\"check\":\"m5_12_selfcheck\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"x86_only\":1}}\n";
    writeall(1,line,sizeof(line)-1);return 0;
#endif
}
