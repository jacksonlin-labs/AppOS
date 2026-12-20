/* M7-11: SELinux superblock labels, from the API 34 AVD capture. The CASE
 * section and loader/build.sh's cases glob register this on x86 and devices. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)

static const struct { const char *type; int label; } expected[] = {
    {"ext4",1}, {"erofs",1}, {"tmpfs",1}, {"devpts",1},
    {"sysfs",1}, {"pstore",1}, {"tracefs",1},
    {"proc",0}, {"cgroup",0}, {"cgroup2",0}, {"bpf",0},
    {"binder",0}, {"configfs",0}, {"fuse",0}, {"fusectl",0},
    {"selinuxfs",0},
};
static int label(const char *opts) {
    while(*opts) {
        const char *p=opts;while(*opts && *opts!=',') opts++;
        if(opts-p==8) {
            const char *s="seclabel";unsigned i=0;
            while(i<8 && p[i]==s[i]) i++;
            if(i==8) return 1;
        }
        if(*opts) opts++;
    }
    return 0;
}
/* Stdout is the device harness's results.jsonl: one JSON object per row, never bare
 * text. Rows are "info"; the case's exit code carries the verdict. */
static char *raw(char *p,char *end,const char *s) {
    while(*s && p<end) *p++=*s++;
    return p;
}
static char *esc(char *p,char *end,const char *s) {
    for(;*s && p+2<end;s++) {
        unsigned char c=(unsigned char)*s;
        if(c=='"' || c=='\\') *p++='\\';
        *p++=(c<32 || c>126)?'.':(char)c;
    }
    return p;
}
static int check(char *type,char *target,char *opts,char *mnt_opts) {
    int want=-1;
    for(unsigned i=0;i<sizeof(expected)/sizeof(expected[0]);i++)
        if(equal(type,expected[i].type)) want=expected[i].label;
    /* mountinfo carries seclabel only in the superblock options. */
    int ok=want>=0 && label(opts)==want && (!mnt_opts || !label(mnt_opts));
    char line[1024],*p=line,*end=line+sizeof(line)-4;
    p=raw(p,end,"{\"check\":\"m7_11_row\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"verdict\":\"");
    p=raw(p,end,ok?"PASS":"FAIL");p=raw(p,end,"\",\"fstype\":\"");
    p=esc(p,end,type);p=raw(p,end,"\",\"mountpoint\":\"");
    p=esc(p,end,target);p=raw(p,end,"\",\"opts\":\"");
    if(mnt_opts) { p=esc(p,end,mnt_opts);p=raw(p,end," - "); }
    p=esc(p,end,opts);
    *p++='"';*p++='}';*p++='}';*p++='\n';
    writeall(1,line,(size_t)(p-line));
    return ok?0:1;
}
static char text[65536];
static int table(const char *path,int info) {
    long fd=gc(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 10;
    size_t used=0;
    for(;;) {
        if(used==sizeof(text)-1) { gc(close,fd,0,0,0);return 11; }
        long n=gc(read,fd,text+used,sizeof(text)-1-used,0);
        if(n==-EINTR) continue;
        if(n<0) { gc(close,fd,0,0,0);return 12; }
        if(!n) break;
        used+=(size_t)n;
    }
    gc(close,fd,0,0,0);text[used]=0;
    int failures=0,rows=0,proc=0;
    for(char *line=text;*line;) {
        char *end=line;while(*end && *end!='\n') end++;
        char *next=*end?end+1:end;*end=0;
        char *fields[64];unsigned count=0;
        for(char *p=line;*p;) {
            if(count==64) return 13;
            fields[count++]=p;
            while(*p && *p!=' ') p++;
            if(*p) *p++=0;
        }
        if(info) {
            unsigned sep=6;
            while(sep<count && !equal(fields[sep],"-")) sep++;
            if(count<10 || sep+4!=count) return 14;
            failures+=check(fields[sep+1],fields[4],fields[sep+3],fields[5]);
            proc+=equal(fields[sep+1],"proc");
        } else {
            if(count!=6) return 15;
            failures+=check(fields[2],fields[1],fields[3],0);
            proc+=equal(fields[2],"proc");
        }
        rows++;line=next;
    }
    /* No empty-table or host-table false positives: boot attachment seeds proc. */
    return failures || !rows || !proc ? 16 : 0;
}
CASE(m7_11_mount_seclabel) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_boot()) return 93;
    /* Always read both files, even if the first has a mislabeled mount. */
    int info=table("/proc/self/mountinfo",1);
    int mounts=table("/proc/mounts",0);
    return info?info:mounts;
}
