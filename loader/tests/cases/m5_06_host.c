/* M5-06: what the host gives the App process itself (not a guest) for socket(AF_INET) and
 * socket(AF_INET6), recorded as an info line. Without INTERNET the host refuses (Pixel 5's
 * 4.19: EACCES, 12 §4.0); with it, it does not. Either way the guest's answer is the gate's
 * (m5_06_inetgate), so this case only records: it is the evidence that the guest's EACCES
 * comes from the shim, not from a permission the App lacks. */
#include "sys.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE passes boot to every case */

#define AF_INET_ 2
#define AF_INET6_ 10
#define SOCK_DGRAM_ 2
#define SOCK_STREAM_ 1
#define SOCK_CLOEXEC_ 02000000

static char *put(char *p, const char *s) { while(*s) *p++=*s++; return p; }
static char *putnum(char *p, long v) {
    unsigned long u=(unsigned long)v; char d[24]; unsigned n=0;
    if(v<0) { *p++='-'; u=0UL-u; }
    do { d[n++]=(char)('0'+u%10); u/=10; } while(u);
    while(n) *p++=d[--n];
    return p;
}

/* The host's answer: a fd (closed at once) reads as 0, a refusal as -errno. */
static long host_socket(long family, long type) {
    long r=s3(socket,family,type|SOCK_CLOEXEC_,0);
    if(r>=0) { s1(close,r); return 0; }
    return r;
}

CASE(m5_06_host) {
    long v4d=host_socket(AF_INET_,SOCK_DGRAM_), v4s=host_socket(AF_INET_,SOCK_STREAM_);
    long v6d=host_socket(AF_INET6_,SOCK_DGRAM_), v6s=host_socket(AF_INET6_,SOCK_STREAM_);
    char line[256], *p=line;
    p=put(p,"{\"check\":\"m5_06_host\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{");
    p=put(p,"\"inet_dgram\":"); p=putnum(p,v4d);
    p=put(p,",\"inet_stream\":"); p=putnum(p,v4s);
    p=put(p,",\"inet6_dgram\":"); p=putnum(p,v6d);
    p=put(p,",\"inet6_stream\":"); p=putnum(p,v6s);
    p=put(p,"}}\n");
    writeall(1,line,(size_t)(p-line));
    return 0;
}
