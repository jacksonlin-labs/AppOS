/* Pure address helpers for inet stand-ins (M6-03, docs/12 §4.3). */
#include "shim/internal.h"

#define AF_UNSPEC_ 0
#define AF_INET_ 2
#define AF_INET6_ 10

static int bytes_equal(const uint8_t *a, const uint8_t *b, unsigned n) {
    for(unsigned i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}
long shim_inet_parse(const void *raw, unsigned long len, long sock_family, unsigned flags, struct shim_inet *out) {
    const uint8_t *p=raw;
    uint16_t family;
    if(len<2) return -EINVAL;
    memcpy(&family,p,2);
    if(sock_family!=AF_INET_ && sock_family!=AF_INET6_) return -EAFNOSUPPORT;
    struct shim_inet a={0};
    /* Like rec_addr: the socket's minimum length precedes the address family check. */
    if(sock_family==AF_INET6_ && !((flags&SHIM_INET_V4_ON_V6) && family==AF_INET_)) {
        if(len<24) return -EINVAL;
        if(family!=AF_INET6_) return -EAFNOSUPPORT;
        a.family=AF_INET6_;
        memcpy(&a.flowinfo,p+4,4);
        memcpy(a.ip,p+8,16);
        if(len>=28) memcpy(&a.scope_id,p+24,4);
        const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if(bytes_equal(a.ip,mapped,12)) {
            a.family=AF_INET_;
            memcpy(a.ip,a.ip+12,4);
            memset(a.ip+4,0,12);
            a.flowinfo=a.scope_id=0;
        }
    } else {
        if(len<16) return -EINVAL;
        if(family!=AF_INET_ && !((flags&SHIM_INET_UNSPEC_AS_V4) && family==AF_UNSPEC_ && sock_family==AF_INET_))
            return -EAFNOSUPPORT;
        a.family=AF_INET_;
        memcpy(a.ip,p+4,4);
    }
    a.port=(uint16_t)((unsigned)p[2]<<8|p[3]);
    *out=a;
    return 0;
}
int shim_inet_class(const struct shim_inet *a) {
    const uint8_t *ip=a->ip;
    const uint8_t zero[16]={0};
    if(a->family==AF_INET_) {
        const uint8_t guest[4]={10,0,2,15}, gateway[4]={10,0,2,2}, dns[4]={10,0,2,3};
        const uint8_t broadcast[4]={255,255,255,255}, subnet[4]={10,0,2,255};
        if(bytes_equal(ip,zero,4)) return SHIM_INET_UNSPEC;
        if(ip[0]==127 || bytes_equal(ip,guest,4)) return SHIM_INET_LOCAL;
        if(bytes_equal(ip,gateway,4)) return SHIM_INET_GATEWAY;
        if(bytes_equal(ip,dns,4)) return SHIM_INET_DNS;
        if((ip[0]&0xf0)==0xe0 || bytes_equal(ip,broadcast,4) || bytes_equal(ip,subnet,4)) return SHIM_INET_MULTICAST;
    } else if(a->family==AF_INET6_) {
        const uint8_t loop[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        const uint8_t guest[16]={0xfe,0x80,0,0,0,0,0,0,0x50,0x54,0,0xff,0xfe,0x12,0x34,0x56};
        if(bytes_equal(ip,zero,16)) return SHIM_INET_UNSPEC;
        if(bytes_equal(ip,loop,16) || bytes_equal(ip,guest,16)) return SHIM_INET_LOCAL;
        if(ip[0]==0xff) return SHIM_INET_MULTICAST;
    }
    return SHIM_INET_EXTERNAL;
}
long shim_inet_encode(const struct shim_inet *a, long sock_family, void *out) {
    uint8_t *p=out;
    if(sock_family!=AF_INET_ && sock_family!=AF_INET6_) return -EAFNOSUPPORT;
    if(a->family!=AF_INET_ && a->family!=AF_INET6_) return -EAFNOSUPPORT;
    if(sock_family==AF_INET_ && a->family!=AF_INET_) return -EAFNOSUPPORT;
    unsigned len=sock_family==AF_INET_?16:28;
    uint16_t family=(uint16_t)sock_family;
    memset(p,0,len);
    memcpy(p,&family,2);
    p[2]=(uint8_t)(a->port>>8);p[3]=(uint8_t)a->port;
    if(sock_family==AF_INET_) memcpy(p+4,a->ip,4);
    else if(a->family==AF_INET_) {
        p[18]=p[19]=0xff;
        memcpy(p+20,a->ip,4);
    } else {
        memcpy(p+4,&a->flowinfo,4);
        memcpy(p+8,a->ip,16);
        memcpy(p+24,&a->scope_id,4);
    }
    return len;
}
int shim_inet_port_name(const char *name, unsigned long len, char *proto, uint16_t *port) {
    while(len && !name[len-1]) len--;
    unsigned long at=len && !name[0]?1:0;
    for(unsigned long i=at;i<len;i++) if(name[i]=='/' || name[i]=='.') at=i+1;
    if(len-at<2 || len-at>6) return 0;
    char kind=name[at++];
    if((kind!='t' && kind!='u') || name[at]=='0') return 0;
    unsigned value=0;
    for(;at<len;at++) {
        if(name[at]<'0' || name[at]>'9') return 0;
        value=value*10+(unsigned)(name[at]-'0');
    }
    if(!value || value>65535) return 0;
    *proto=kind;*port=(uint16_t)value;
    return 1;
}
