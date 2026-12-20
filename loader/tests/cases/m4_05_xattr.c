/* M4-05: a label on a link in a guest's tmpfs. zygote's isolateAppData (Zygote.cpp
 * "Failed to lsetfilecon /data/user/0") mounts a tmpfs on /data/user in the App's mount
 * namespace, links /data/user/0 to /data/data there, chowns the link and labels it; a
 * failure is a JNI FatalError, and the App process (webview_zygote, printspooler, ...)
 * dies before it runs. The host keeps a guest's xattrs as user xattrs, which Linux
 * allows only on files and directories (proto.h), so on a link the label succeeds and
 * shows nothing, as a chown does; a guest's own user.* on a link is EPERM, as in Linux.
 * Under the production filters, guest stubs, x86_64 and devices alike. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE always passes boot */

#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_REMOVEDIR_ 0x200
#define DATA_CTX "u:object_r:system_data_file:s0"

extern const char stub_start[], stub_call6[], stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))

static int stubs_load(void) {
    char *p=anon(PAGE); if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start); memcpy(p,stub_start,n); arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    return 0;
}
static int setup(void) {
    if(stubs_load()) return 90;
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(shim_service_attach_image()) return 93;
    if(!shim_view_on()) return 94;
    return 0;
}
static int same(const void *a, const void *b, size_t n) {
    const unsigned char *x=a,*y=b; for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0; return 1;
}

CASE(m4_05_linklabel) {
    CHECK(1,!setup());
    struct stat st;
    CHECK(2,!gc(mount,"tmpfs","/mnt","tmpfs",0));
    /* isolateAppData's order: the directory, the link to it, its owner, its label. */
    CHECK(3,!gc(mkdirat,AT_FDCWD_,"/mnt/data",0771,0));
    CHECK(4,!gc(symlinkat,"/mnt/data",AT_FDCWD_,"/mnt/user0",0));
    CHECK(5,!gc6(fchownat,AT_FDCWD_,"/mnt/user0",1000,1000,AT_SYMLINK_NOFOLLOW_,0));
    CHECK(6,!gc6(lsetxattr,"/mnt/user0","security.selinux",DATA_CTX,sizeof(DATA_CTX),0,0));
    /* Still a link, and a label reads back (the link keeps none: its directory's). */
    CHECK(8,!gc(newfstatat,AT_FDCWD_,"/mnt/user0",&st,AT_SYMLINK_NOFOLLOW_) && S_ISLNK(st.st_mode));
    char value[64];
    CHECK(9,gc(lgetxattr,"/mnt/user0","security.selinux",value,sizeof(value))>0);
    /* A guest's user xattr on a link is Linux's EPERM; on a file it is kept. */
    CHECK(10,gc6(lsetxattr,"/mnt/user0","user.x","v",1,0,0)==-EPERM);
    CHECK(11,!gc6(lsetxattr,"/mnt/data","user.x","v",1,0,0));
    CHECK(12,gc(lgetxattr,"/mnt/data","user.x",value,sizeof(value))==1 && value[0]=='v');
    /* The following form labels what the link names, and that label stays. */
    CHECK(13,!gc6(setxattr,"/mnt/user0","security.selinux","u:x",3,0,0));
    CHECK(14,gc(lgetxattr,"/mnt/data","security.selinux",value,sizeof(value))==3 && same(value,"u:x",3));
    /* What is not there is still ENOENT, link or no link. */
    CHECK(15,gc6(lsetxattr,"/mnt/none","security.selinux",DATA_CTX,sizeof(DATA_CTX),0,0)==-ENOENT);
    CHECK(16,!gc(unlinkat,AT_FDCWD_,"/mnt/user0",0,0) && !gc(unlinkat,AT_FDCWD_,"/mnt/data",AT_REMOVEDIR_,0));
    CHECK(17,!gc(umount2,"/mnt",0,0,0));
    return 0;
}
