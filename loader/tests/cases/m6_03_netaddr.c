/* M6-03 (docs/12 §4.3): pure address helpers, with no service or guest setup:
 *   m6_03_netaddr  v4/v6 parsing, network-order ports, length before family errors,
 *                  optional scope, mapped-v4 normalization, every address class,
 *                  sockaddr encoding round trips and filesystem/abstract port names. */
#include "shim/internal.h"
#include "tests/runner.h"

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define AF_UNSPEC_ 0
#define AF_INET_ 2
#define AF_INET6_ 10

static int bytes_equal(const void *a, const void *b, unsigned n) {
    const uint8_t *p=a,*q=b;
    for(unsigned i=0;i<n;i++) if(p[i]!=q[i]) return 0;
    return 1;
}
static void family(void *raw, uint16_t f) { memcpy(raw,&f,2); }
static const uint8_t ZERO[16]={0};
static const uint8_t EXT6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
static const uint8_t MAPPED[16]={0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
static const struct { uint8_t ip[4]; int kind; } CLASSES4[]={
    {{0,0,0,0},SHIM_INET_UNSPEC},
    {{127,0,0,1},SHIM_INET_LOCAL},
    {{127,255,255,254},SHIM_INET_LOCAL},
    {{10,0,2,15},SHIM_INET_LOCAL},
    {{10,0,2,2},SHIM_INET_GATEWAY},
    {{10,0,2,3},SHIM_INET_DNS},
    {{224,0,0,251},SHIM_INET_MULTICAST},
    {{239,255,255,255},SHIM_INET_MULTICAST},
    {{255,255,255,255},SHIM_INET_MULTICAST},
    {{10,0,2,255},SHIM_INET_MULTICAST},
    {{8,8,8,8},SHIM_INET_EXTERNAL},
    {{223,255,255,255},SHIM_INET_EXTERNAL},
    {{240,0,0,0},SHIM_INET_EXTERNAL},
    {{10,0,2,14},SHIM_INET_EXTERNAL},
};
static const struct { uint8_t ip[16]; int kind; } CLASSES6[]={
    {{0},SHIM_INET_UNSPEC},
    {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},SHIM_INET_LOCAL},
    {{0xfe,0x80,0,0,0,0,0,0,0x50,0x54,0,0xff,0xfe,0x12,0x34,0x56},SHIM_INET_LOCAL},
    {{0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb},SHIM_INET_MULTICAST},
    {{0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},SHIM_INET_EXTERNAL},
    {{0xfe,0x80,0,0,0,0,0,0,0x50,0x54,0,0xff,0xfe,0x12,0x34,0x57},SHIM_INET_EXTERNAL},
};
#define NAME(s,p,n) {s,sizeof(s)-1,p,n}
static const struct { const char *name; unsigned long len; char proto; uint16_t port; } NAMES[]={
    NAME("/x/net/t5555",'t',5555),
    NAME("\0appos-net.123.t40001",'t',40001),
    NAME("/x/net/u53",'u',53),
    NAME("/x/net/t05",0,0),
    NAME("/x/net/t0",0,0),
    NAME("/x/net/t70000",0,0),
    NAME("/x/net/x12",0,0),
    NAME("/x/net/t12a",0,0),
    NAME("t1",'t',1),
    NAME("u65535",'u',65535),
    NAME("\0t12",'t',12),
    NAME("/x.net/u53\0",'u',53),
    NAME("/x/net.t42",'t',42),
    NAME("t53\0\0",'t',53),
    NAME("",0,0),
    NAME("\0",0,0),
    NAME("/x/net/",0,0),
    NAME("appos-net.",0,0),
    NAME("t",0,0),
    NAME("t65536",0,0),
    NAME("t123456",0,0),
    NAME("u00",0,0),
    NAME("t-1",0,0),
    NAME("t+1",0,0),
    NAME("t1\0x",0,0),
};

CASE(m6_03_netaddr) {
    (void)boot;
    uint8_t raw[28]={0}, encoded[30];
    struct shim_inet a,b;
    family(raw,AF_INET_);raw[2]=0x12;raw[3]=0x34;
    raw[4]=127;raw[7]=1;
    memset(&a,0xa5,sizeof(a));
    CHECK(1,shim_inet_parse(raw,16,AF_INET_,0,&a)==0);
    CHECK(2,a.family==AF_INET_ && a.port==0x1234 && a.ip[0]==127 && a.ip[3]==1);
    CHECK(3,!a.flowinfo && !a.scope_id && bytes_equal(a.ip+4,ZERO,12));
    CHECK(4,shim_inet_class(&a)==SHIM_INET_LOCAL);
    memset(encoded,0xa5,sizeof(encoded));
    CHECK(5,shim_inet_encode(&a,AF_INET_,encoded+1)==16);
    CHECK(6,bytes_equal(encoded+1,raw,16) && encoded[0]==0xa5 && encoded[17]==0xa5);
    CHECK(7,shim_inet_parse(encoded+1,16,AF_INET_,0,&b)==0 && bytes_equal(&a,&b,sizeof(a)));
    /* A v4 address encoded for a v6 socket is mapped, with no v6-only metadata. */
    a.flowinfo=0x12345678;a.scope_id=0x87654321;
    CHECK(8,shim_inet_encode(&a,AF_INET6_,encoded+1)==28);
    uint16_t f;memcpy(&f,encoded+1,2);
    CHECK(9,f==AF_INET6_ && encoded[3]==0x12 && encoded[4]==0x34);
    CHECK(10,bytes_equal(encoded+5,ZERO,4) && bytes_equal(encoded+9,MAPPED,16) && bytes_equal(encoded+25,ZERO,4));
    CHECK(11,encoded[0]==0xa5 && encoded[29]==0xa5);
    CHECK(12,shim_inet_parse(encoded+1,28,AF_INET6_,0,&b)==0);
    CHECK(13,b.family==AF_INET_ && b.port==0x1234 && bytes_equal(b.ip,a.ip,16) && !b.flowinfo && !b.scope_id);
    CHECK(14,shim_inet_class(&b)==SHIM_INET_LOCAL);

    family(raw,AF_INET6_);memcpy(raw+8,EXT6,16);
    raw[4]=0x12;raw[5]=0x34;raw[6]=0x56;raw[7]=0x78;
    raw[24]=0x87;raw[25]=0x65;raw[26]=0x43;raw[27]=0x21;
    uint32_t flow,scope;memcpy(&flow,raw+4,4);memcpy(&scope,raw+24,4);
    CHECK(20,shim_inet_parse(raw,28,AF_INET6_,0,&a)==0);
    CHECK(21,a.family==AF_INET6_ && a.port==0x1234 && a.flowinfo==flow && a.scope_id==scope && bytes_equal(a.ip,EXT6,16));
    for(unsigned len=24;len<28;len++) {
        CHECK(22,shim_inet_parse(raw,len,AF_INET6_,0,&b)==0);
        CHECK(23,b.family==AF_INET6_ && b.port==0x1234 && b.flowinfo==flow && !b.scope_id && bytes_equal(b.ip,EXT6,16));
    }
    CHECK(24,shim_inet_encode(&a,AF_INET6_,encoded+1)==28 && bytes_equal(encoded+1,raw,28));
    CHECK(25,shim_inet_parse(encoded+1,28,AF_INET6_,0,&b)==0 && bytes_equal(&a,&b,sizeof(a)));
    CHECK(26,shim_inet_encode(&a,AF_INET_,encoded)==-EAFNOSUPPORT);
    CHECK(27,shim_inet_encode(&a,1,encoded)==-EAFNOSUPPORT);
    memcpy(raw+8,MAPPED,16);
    CHECK(28,shim_inet_parse(raw,28,AF_INET6_,0,&a)==0);
    CHECK(29,a.family==AF_INET_ && a.port==0x1234 && bytes_equal(a.ip,MAPPED+12,4) && bytes_equal(a.ip+4,ZERO,12) && !a.flowinfo && !a.scope_id);
    CHECK(30,shim_inet_class(&a)==SHIM_INET_LOCAL);
    /* IPv4-compatible v6 and near-mapped prefixes stay v6. */
    raw[18]=raw[19]=0;
    CHECK(31,shim_inet_parse(raw,28,AF_INET6_,0,&a)==0 && a.family==AF_INET6_);
    raw[18]=raw[19]=0xff;raw[8]=1;
    CHECK(32,shim_inet_parse(raw,28,AF_INET6_,0,&a)==0 && a.family==AF_INET6_);

    /* Each short input has the wrong family, to pin the kernel's error order. */
    CHECK(40,shim_inet_parse(raw,15,AF_INET_,0,&a)==-EINVAL);
    CHECK(41,shim_inet_parse(raw,28,AF_INET_,0,&a)==-EAFNOSUPPORT);
    family(raw,AF_INET_);
    CHECK(42,shim_inet_parse(raw,23,AF_INET6_,0,&a)==-EINVAL);
    CHECK(43,shim_inet_parse(raw,1,AF_INET6_,0,&a)==-EINVAL);
    CHECK(44,shim_inet_parse(raw,1,AF_INET_,0,&a)==-EINVAL);
    CHECK(45,shim_inet_parse(raw,16,AF_INET6_,0,&a)==-EINVAL);
    CHECK(46,shim_inet_parse(raw,28,AF_INET6_,0,&a)==-EAFNOSUPPORT);
    CHECK(47,shim_inet_parse(raw,16,AF_INET6_,SHIM_INET_V4_ON_V6,&a)==0 && a.family==AF_INET_ && a.port==0x1234);
    CHECK(48,shim_inet_parse(raw,15,AF_INET6_,SHIM_INET_V4_ON_V6,&a)==-EINVAL);
    CHECK(49,shim_inet_parse(raw,28,1,0,&a)==-EAFNOSUPPORT);
    family(raw,AF_UNSPEC_);memset(raw+4,0,24);
    CHECK(50,shim_inet_parse(raw,16,AF_INET_,SHIM_INET_UNSPEC_AS_V4,&a)==0 && a.family==AF_INET_ && a.port==0x1234 && bytes_equal(a.ip,ZERO,16));
    CHECK(51,shim_inet_parse(raw,16,AF_INET_,0,&a)==-EAFNOSUPPORT);
    CHECK(52,shim_inet_parse(raw,28,AF_INET6_,SHIM_INET_UNSPEC_AS_V4,&a)==-EAFNOSUPPORT);
    raw[4]=8;
    CHECK(53,shim_inet_parse(raw,16,AF_INET_,SHIM_INET_UNSPEC_AS_V4,&a)==0 && a.ip[0]==8);
    for(unsigned i=0;i<sizeof(CLASSES4)/sizeof(CLASSES4[0]);i++) {
        family(raw,AF_INET_);memcpy(raw+4,CLASSES4[i].ip,4);
        CHECK(60,shim_inet_parse(raw,16,AF_INET_,0,&a)==0);
        CHECK(61,shim_inet_class(&a)==CLASSES4[i].kind);
    }
    for(unsigned i=0;i<sizeof(CLASSES6)/sizeof(CLASSES6[0]);i++) {
        family(raw,AF_INET6_);memcpy(raw+8,CLASSES6[i].ip,16);
        CHECK(62,shim_inet_parse(raw,28,AF_INET6_,0,&a)==0);
        CHECK(63,shim_inet_class(&a)==CLASSES6[i].kind);
    }
    for(unsigned i=0;i<sizeof(NAMES)/sizeof(NAMES[0]);i++) {
        char proto='?';uint16_t port=0;
        int ok=shim_inet_port_name(NAMES[i].name,NAMES[i].len,&proto,&port);
        CHECK(70,ok==(NAMES[i].proto!=0));
        if(ok) CHECK(71,proto==NAMES[i].proto && port==NAMES[i].port);
    }
    return 0;
}
