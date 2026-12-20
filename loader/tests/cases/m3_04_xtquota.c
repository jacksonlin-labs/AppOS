/* quota2's named proc counters, through guest sockopts and file syscalls. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define QUOTA_PATH "/proc/net/xt_quota/appos_q"
#define BLOB 4096
#define STD 40U
#define ERR 64U

struct fam { long af,level; size_t eh,offsets; };
static const struct fam V4={2,0,112,88},V6={10,41,168,140};

static int on_x86(void) { return s3(faccessat,AT_FDCWD_,"/bin/busybox",1)==0; }
static int setup(void) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    return 0;
}
static void put16(void *b,size_t at,uint16_t v) { memcpy((char *)b+at,&v,2); }
static void put32(void *b,size_t at,uint32_t v) { memcpy((char *)b+at,&v,4); }
static void put64(void *b,size_t at,uint64_t v) { memcpy((char *)b+at,&v,8); }
static uint32_t get32(const void *b,size_t at) { uint32_t v;memcpy(&v,(const char *)b+at,4);return v; }
static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static long info(const struct fam *f,long s,char out[84]) {
    uint32_t len=84;
    memset(out,0,84);memcpy(out,"filter",6);
    return gc6(getsockopt,s,f->level,64,out,&len,0);
}
static size_t entry(const struct fam *f,char *b,size_t at,const char *chain,int verdict,int quota,uint64_t value,unsigned flags) {
    size_t match=quota?64:0,target=chain?ERR:STD,size=f->eh+match+target;
    memset(b+at,0,size);
    put16(b,at+f->offsets,(uint16_t)(f->eh+match));
    put16(b,at+f->offsets+2,(uint16_t)size);
    if(quota) {
        char *m=b+at+f->eh;
        put16(m,0,64);memcpy(m+2,"quota2",6);m[31]=3;
        memcpy(m+32,"appos_q",7);m[47]=(char)flags;put64(m,48,value);
    }
    char *t=b+at+f->eh+match;
    put16(t,0,(uint16_t)target);
    if(chain) { memcpy(t+2,"ERROR",5);memcpy(t+32,chain,slen(chain)); }
    else put32(t,32,(uint32_t)verdict);
    return at+size;
}

/* The original empty filter table, saved for unconditional cleanup. */
static char original[96+BLOB];
static size_t original_len;
static uint64_t old_counters[64];

static long replace(const struct fam *f,long s,int rules,unsigned flags) {
    static char request[96+BLOB],inf[84];
    long r=info(f,s,inf);if(r) return r;
    if(!rules) {
        put32(original,84,get32(inf,76));put64(original,88,(uint64_t)old_counters);
        return gc6(setsockopt,s,f->level,64,original,original_len,0);
    }
    memset(request,0,96);memcpy(request,"filter",6);
    char *b=request+96;size_t at=0,std=f->eh+STD;
    size_t chain=4*std,first=chain+f->eh+ERR;
    at=entry(f,b,at,0,(int)first,0,0,0);           /* INPUT -j m304 */
    at=entry(f,b,at,0,-2,0,0,0);                  /* INPUT policy */
    at=entry(f,b,at,0,-2,0,0,0);                  /* FORWARD */
    at=entry(f,b,at,0,-2,0,0,0);                  /* OUTPUT */
    at=entry(f,b,at,"m304",0,0,0,0);
    for(int i=0;i<rules;i++) at=entry(f,b,at,0,-5,1,i?999:12345,flags);
    at=entry(f,b,at,0,-5,0,0,0);                  /* user chain RETURN */
    at=entry(f,b,at,"ERROR",0,0,0,0);
    put32(request,32,14);put32(request,36,(uint32_t)(7+rules));put32(request,40,(uint32_t)at);
    for(int h=1;h<=3;h++) {
        put32(request,44+4*h,(uint32_t)(h==1?0:h*std));
        put32(request,64+4*h,(uint32_t)(h*std));
    }
    put32(request,84,get32(inf,76));put64(request,88,(uint64_t)old_counters);
    return gc6(setsockopt,s,f->level,64,request,96+at,0);
}

static int read_quota(const char *expected) {
    char out[32];size_t n=slen(expected);
    long fd=gc(openat,AT_FDCWD_,QUOTA_PATH,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    int ok=gc(read,fd,out,sizeof(out),0)==(long)n && same(out,expected,n);
    if(gc(read,fd,out,sizeof(out),0)!=0) ok=0;
    if(gc(close,fd,0,0,0)) ok=0;
    return ok;
}

static int exercise(const struct fam *f,long s) {
    CHECK(5,!replace(f,s,2,0));
    CHECK(6,read_quota("12345\n"));
    long fd=gc(openat,AT_FDCWD_,QUOTA_PATH,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    CHECK(7,fd>=0);
    long written=gc(write,fd,"777\n",4,0),closed=gc(close,fd,0,0,0);
    CHECK(8,written==4 && !closed);
    CHECK(9,read_quota("777\n"));
    CHECK(10,replace(f,s,2,0x10)==-EINVAL);
    CHECK(11,read_quota("777\n"));                 /* failed replace leaves old counter */
    CHECK(12,!replace(f,s,1,0));
    CHECK(13,read_quota("777\n"));
    CHECK(14,!replace(f,s,0,0));
    fd=gc(openat,AT_FDCWD_,QUOTA_PATH,O_RDONLY|O_CLOEXEC,0);
    if(fd>=0) gc(close,fd,0,0,0);
    CHECK(15,fd==-ENOENT);
    CHECK(16,replace(f,s,2,0x10)==-EINVAL);
    fd=gc(openat,AT_FDCWD_,QUOTA_PATH,O_RDONLY|O_CLOEXEC,0);
    if(fd>=0) gc(close,fd,0,0,0);
    CHECK(17,fd==-ENOENT);
    return 0;
}

static int run(const struct fam *f) {
    long s=gc(socket,f->af,3|02000000,255,0);CHECK(1,s>=0);
    char inf[84];
    CHECK(2,!info(f,s,inf) && get32(inf,76)==4 && get32(inf,32)==14);
    uint32_t size=get32(inf,80),len=40+size;
    CHECK(3,size<=BLOB);
    static char got[40+BLOB];
    memset(got,0,40);memcpy(got,"filter",6);put32(got,32,size);
    CHECK(4,!gc6(getsockopt,s,f->level,65,got,&len,0));
    memset(original,0,96);memcpy(original,"filter",6);
    put32(original,32,get32(inf,32));put32(original,36,4);put32(original,40,size);
    memcpy(original+44,inf+36,20);memcpy(original+64,inf+56,20);
    memcpy(original+96,got+40,size);original_len=96+size;
    int result=exercise(f,s);
    long clean=replace(f,s,0,0),closed=gc(close,s,0,0,0);
    return result?result:clean?50:closed?51:0;
}

CASE(m3_04_xtquota) {
    (void)boot;
    if(!on_x86()) return 0;                       /* real Apps may not open raw sockets */
    int r=setup();return r?r:run(&V4);
}
CASE(m3_04_xtquota6) {
    (void)boot;
    if(!on_x86()) return 0;
    int r=setup();return r?r:run(&V6);
}
