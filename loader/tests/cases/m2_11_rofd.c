/* How a guest's view of the Binder receive area can be read-only, asked of the host.
 * Host calls, no guest: this is the domain the service runs in. Only a device under
 * enforcing answers the question, so x86_64 results say nothing about the fence. */
#include "sys.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define MFD_CLOEXEC_ 1U
#define MFD_ALLOW_SEALING_ 2U
#define F_ADD_SEALS_ 1033
#define F_GET_SEALS_ 1034
#define F_SEAL_SHRINK_ 2
#define F_SEAL_GROW_ 4
#define F_SEAL_FUTURE_WRITE_ 0x10

static char *put(char *p, const char *s) { while(*s) *p++=*s++; return p; }
static char *number(char *p, long v) {
    char digits[24]; unsigned n=0;
    unsigned long u=v<0?0UL-(unsigned long)v:(unsigned long)v;
    if(v<0) *p++='-';
    do { digits[n++]=(char)('0'+u%10); u/=10; } while(u);
    while(n) *p++=digits[--n];
    return p;
}
static char line[512], *at;
static void field(const char *name, long v) {
    if(at[-1]!='{') *at++=',';
    *at++='"'; at=put(at,name); at=put(at,"\":"); at=number(at,v);
}
static long self_path(char *out, long fd) {
    char *p=put(out,"/proc/self/fd/");
    p=number(p,fd); *p=0;
    return 0;
}
static long map_rc(long r) { return bad(r)?r:0; }

CASE(m2_11_rofd_probe) {
    at=put(line,"{\"check\":\"m2_11_rofd\",\"case\":\"probe\",\"result\":\"info\",\"detail\":{");
    long fd=s2(memfd_create,"appos-rofd",MFD_CLOEXEC_|MFD_ALLOW_SEALING_);
    field("memfd",fd<0?fd:0);
    if(fd<0) return 1;
    if(s2(ftruncate,fd,8192)) return 2;
    field("seal",s3(fcntl,fd,F_ADD_SEALS_,F_SEAL_SHRINK_|F_SEAL_GROW_));
    char path[64];
    self_path(path,fd);
    long ro=s4(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    field("reopen_ro",ro<0?ro:0);
    if(ro>=0) {
        long r=s6(mmap,0,8192,PROT_READ,MAP_SHARED,ro,0);
        field("ro_map",map_rc(r));
        if(!bad(r)) {
            field("ro_mprotect_w",s3(mprotect,r,8192,PROT_READ|PROT_WRITE));
            s2(munmap,r,8192);
        }
        field("ro_map_w",map_rc(s6(mmap,0,8192,PROT_READ|PROT_WRITE,MAP_SHARED,ro,0)));
        s1(close,ro);
    }
    long fw=s2(memfd_create,"appos-rofd2",MFD_CLOEXEC_|MFD_ALLOW_SEALING_);
    if(fw>=0) {
        s2(ftruncate,fw,8192);
        long keep=s6(mmap,0,8192,PROT_READ|PROT_WRITE,MAP_SHARED,fw,0);
        field("future_write",s3(fcntl,fw,F_ADD_SEALS_,F_SEAL_FUTURE_WRITE_));
        long r=s6(mmap,0,8192,PROT_READ,MAP_SHARED,fw,0);
        field("fw_map",map_rc(r));
        if(!bad(r)) field("fw_mprotect_w",s3(mprotect,r,8192,PROT_READ|PROT_WRITE));
        field("fw_keep",map_rc(keep));
        s1(close,fw);
    }
    s1(close,fd);
    at=put(at,"}}\n");
    writeall(1,line,(size_t)(at-line));
    return 0;
}
