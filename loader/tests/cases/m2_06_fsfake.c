/* Image-root filesystem emulation, under the production filter on both ABIs.
 * Independent vectors generated with bash tools/py.sh - <<'PY':
 * import hashlib,hmac,struct
 * raw=bytes(range(64)); prk=hmac.digest(bytes(64),raw,'sha512')
 * print(hmac.digest(prk,b'fscrypt\0'+bytes([1,1]),'sha512')[:16].hex())
 * for alg in [1,2]:
 *  for n in [0,1,4097,5*1024*1024]:
 *   H=hashlib.sha256 if alg==1 else hashlib.sha512
 *   data=bytes(i%251 for i in range(n))
 *   level=[H(data[i:i+4096].ljust(4096,b'\0')).digest() for i in range(0,n,4096)]
 *   while len(level)>1:
 *    b=b''.join(level)
 *    level=[H(b[i:i+4096].ljust(4096,b'\0')).digest() for i in range(0,len(b),4096)]
 *   root=level[0] if level else bytes(H().digest_size)
 *   desc=struct.pack('<BBBBIQ',1,alg,12,0,0,n)+root.ljust(64,b'\0')+bytes(176)
 *   print(alg,n,H(desc).hexdigest())
 * PY
 */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/fscrypt.h>
#include <linux/fsverity.h>
#include <linux/fs.h>
#include <linux/fiemap.h>
#include <linux/quota.h>
#include <linux/stat.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)
#define DATA "/data/m206-"
#define DEV "/dev/block/vdc"
#define ZRAM "/dev/block/zram0"
#define O_PATH_ 010000000
#define AT_EMPTY_PATH_ 0x1000
#define HEADER "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"

/* /data outlives a run on a device, so what an earlier run made goes first, children
 * before parents. A case that makes a new directory adds it here. */
static void wipe(void) {
    static const char *const files[]={DATA "policy/child/file",DATA "nonempty/file"};
    static const char *const dirs[]={DATA "policy/child",DATA "policy",DATA "nonempty",
                                     DATA "nokey",DATA "permissions",DATA "v1-policy"};
    for(unsigned i=0;i<sizeof(files)/sizeof(files[0]);i++) gc(unlinkat,AT_FDCWD_,files[i],0,0);
    for(unsigned i=0;i<sizeof(dirs)/sizeof(dirs[0]);i++) gc(unlinkat,AT_FDCWD_,dirs[i],0x200,0);
}

static int setup(int image) {
    char *p=anon(PAGE);if(bad((long)p)) return 90;
    size_t n=(size_t)(stub_end-stub_start);memcpy(p,stub_start,n);arch_icache_sync(p,n);
    if(s3(mprotect,p,PAGE,PROT_READ|PROT_EXEC)) return 90;
    guest_call=(void *)(p+(stub_call6-stub_start));
    if(shim_service_spawn("--test-ops")) return 91;
    if(shim_install(&shim_default_config)) return 92;
    if(image?shim_service_attach_image():shim_service_attach()) return 93;
    if(image) wipe();
    return 0;
}
static long open_(const char *p,long flags) {return gc(openat,AT_FDCWD_,p,flags,0600);}
static long io(long fd,long cmd,void *p) {return gc(ioctl,fd,cmd,p,0);}
static long make(const char *p) {gc(unlinkat,AT_FDCWD_,p,0,0);return open_(p,O_CREAT|O_RDWR|O_EXCL);}
static int same(const void *a,const void *b,size_t n) {const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;}
static int ishex(const unsigned char *b,const char *h,size_t n) {
    const char *digits="0123456789abcdef";for(size_t i=0;i<n;i++) if(h[2*i]!=digits[b[i]>>4] || h[2*i+1]!=digits[b[i]&15]) return 0;return 1;
}
static int contains(const char *s,long n,const char *t) {
    size_t len=slen(t);for(long i=0;i+(long)len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long text(const char *p,char *out,size_t size) {
    long f=open_(p,O_RDONLY);if(f<0) return f;long n=gc(read,f,out,size,0);gc(close,f,0,0,0);return n;
}
static long mkdir_(const char *p) {return gc(mkdirat,AT_FDCWD_,p,0700,0);}
struct add_arg { struct fscrypt_key_specifier spec; uint32_t size,key_id,reserved[7],flags; unsigned char raw[128]; };
_Static_assert(offsetof(struct add_arg,raw)==80,"fscrypt add layout");
static void add_init(struct add_arg *a) {memset(a,0,sizeof(*a));a->spec.type=2;a->size=64;for(unsigned i=0;i<64;i++) a->raw[i]=(unsigned char)i;}
static void policy_init(struct fscrypt_policy_v2 *p,const struct add_arg *a) {
    memset(p,0,sizeof(*p));p->version=2;p->contents_encryption_mode=1;p->filenames_encryption_mode=4;
    memcpy(p->master_key_identifier,a->spec.u.identifier,16);
}
CASE(m2_06_fscrypt_probe) {
    int r=setup(1);if(r) return r;long fd=open_("/data",O_RDONLY|O_DIRECTORY);CHECK(1,fd>=0);
    CHECK(2,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,0)==-EFAULT);
    long op=open_("/data",O_PATH_);CHECK(3,op>=0);CHECK(4,io(op,FS_IOC_ADD_ENCRYPTION_KEY,0)==-EBADF);
    struct add_arg a;add_init(&a);a.size=15;CHECK(5,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==-EINVAL);
    add_init(&a);a.reserved[0]=1;CHECK(6,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==-EINVAL);
    add_init(&a);a.size=0;a.key_id=123;CHECK(7,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==-ENOKEY);
    return 0;
}
CASE(m2_06_fscrypt_key) {
    int r=setup(1);if(r) return r;long fd=open_("/data",O_RDONLY|O_DIRECTORY);struct add_arg a;add_init(&a);
    CHECK(1,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    CHECK(2,ishex(a.spec.u.identifier,"8699c2c53707405da5aba5ae4d8583c0",16));
    struct fscrypt_get_key_status_arg s={.key_spec=a.spec};
    CHECK(3,io(fd,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&s)==0 && s.status==2 && s.status_flags==1 && s.user_count==1);
    CHECK(4,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    memset(&s,0,sizeof(s));s.key_spec=a.spec;CHECK(5,io(fd,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&s)==0 && s.user_count==1);
    struct fscrypt_remove_key_arg rem={.key_spec=a.spec};CHECK(6,io(fd,FS_IOC_REMOVE_ENCRYPTION_KEY,&rem)==0 && rem.removal_status_flags==0);
    memset(&s,0,sizeof(s));s.key_spec=a.spec;CHECK(7,io(fd,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&s)==0 && s.status==1 && !s.status_flags && !s.user_count);
    CHECK(8,io(fd,FS_IOC_REMOVE_ENCRYPTION_KEY,&rem)==-ENOKEY);
    add_init(&a);a.size=128;a.flags=1;CHECK(9,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    memset(&s,0,sizeof(s));s.key_spec=a.spec;CHECK(10,io(fd,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&s)==0 && s.status==2);
    rem.key_spec=a.spec;CHECK(11,io(fd,FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS,&rem)==0);
    memset(&s,0,sizeof(s));s.key_spec=a.spec;CHECK(12,io(fd,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&s)==0 && s.status==1);
    return 0;
}
CASE(m2_06_fscrypt_policy) {
    int r=setup(1);if(r) return r;CHECK(1,mkdir_(DATA "policy")==0);long fd=open_(DATA "policy",O_RDONLY|O_DIRECTORY);
    struct add_arg a;add_init(&a);CHECK(2,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    struct fscrypt_policy_v2 p;policy_init(&p,&a);CHECK(3,io(fd,FS_IOC_SET_ENCRYPTION_POLICY,&p)==0);
    struct fscrypt_get_policy_ex_arg ex={.policy_size=24};CHECK(4,io(fd,FS_IOC_GET_ENCRYPTION_POLICY_EX,&ex)==0 && ex.policy_size==24 && same(&p,&ex.policy,24));
    CHECK(5,io(fd,FS_IOC_SET_ENCRYPTION_POLICY,&p)==0);p.flags=1;CHECK(6,io(fd,FS_IOC_SET_ENCRYPTION_POLICY,&p)==-EEXIST);p.flags=0;
    unsigned char nonce[16],again[16],zero[16]={0};CHECK(7,io(fd,FS_IOC_GET_ENCRYPTION_NONCE,nonce)==0 && !same(nonce,zero,16));
    CHECK(8,io(fd,FS_IOC_GET_ENCRYPTION_NONCE,again)==0 && same(nonce,again,16));
    CHECK(9,mkdir_(DATA "policy/child")==0);long f=make(DATA "policy/child/file");CHECK(10,f>=0);gc(close,f,0,0,0);
    for(unsigned i=0;i<2;i++) {
        const char *path=i?DATA "policy/child/file":DATA "policy/child";long c=open_(path,O_RDONLY);CHECK(11,c>=0);
        ex.policy_size=24;CHECK(12,io(c,FS_IOC_GET_ENCRYPTION_POLICY_EX,&ex)==0 && same(&p,&ex.policy,24));
        unsigned fl=0;CHECK(13,io(c,FS_IOC_GETFLAGS,&fl)==0 && (fl&FS_ENCRYPT_FL));
        struct statx x;CHECK(14,gc(statx,AT_FDCWD_,path,0,0)==-EFAULT); /* bad output ptr */
        CHECK(15,guest_call(__NR_statx,AT_FDCWD_,(long)path,0,STATX_ALL,(long)&x,0)==0 && (x.stx_attributes&STATX_ATTR_ENCRYPTED) && (x.stx_attributes_mask&STATX_ATTR_ENCRYPTED));
        gc(close,c,0,0,0);
    }
    struct fscrypt_policy_v1 v1;CHECK(16,io(fd,FS_IOC_GET_ENCRYPTION_POLICY,&v1)==-EINVAL);
    ex.policy_size=1;CHECK(17,io(fd,FS_IOC_GET_ENCRYPTION_POLICY_EX,&ex)==-EOVERFLOW);
    CHECK(18,mkdir_(DATA "nonempty")==0);f=make(DATA "nonempty/file");CHECK(19,f>=0);gc(close,f,0,0,0);long ne=open_(DATA "nonempty",O_RDONLY|O_DIRECTORY);
    CHECK(20,io(ne,FS_IOC_SET_ENCRYPTION_POLICY,&p)==-ENOTEMPTY);
    CHECK(21,mkdir_(DATA "nokey")==0);long nk=open_(DATA "nokey",O_RDONLY|O_DIRECTORY);p.master_key_identifier[0]^=1;
    CHECK(22,io(nk,FS_IOC_SET_ENCRYPTION_POLICY,&p)==-ENOKEY);
    f=make(DATA "regular");CHECK(23,io(f,FS_IOC_SET_ENCRYPTION_POLICY,&p)==-ENOTDIR);
    return 0;
}
CASE(m2_06_fscrypt_fs_kind) {
    int r=setup(1);if(r) return r;CHECK(1,gc(mount,"tmpfs","/apex","tmpfs",0)==0);
    long t=open_("/apex",O_RDONLY|O_DIRECTORY);CHECK(2,io(t,FS_IOC_ADD_ENCRYPTION_KEY,0)==-ENOTTY);
    CHECK(3,io(t,FS_IOC_GETFLAGS,0)==-ENOTTY);CHECK(4,io(t,FS_IOC_ENABLE_VERITY,0)==-ENOTTY);
    long f=open_("/system/etc/hosts",O_RDONLY);CHECK(5,f>=0);CHECK(6,io(f,FS_IOC_ADD_ENCRYPTION_KEY,0)==-EOPNOTSUPP);
    unsigned fl=99;CHECK(7,io(f,FS_IOC_GETFLAGS,&fl)==0 && fl==0);CHECK(8,io(f,FS_IOC_SETFLAGS,&fl)==-EROFS);
    struct fsxattr x;memset(&x,0xff,sizeof(x));CHECK(9,io(f,FS_IOC_FSGETXATTR,&x)==0 && !x.fsx_xflags && !x.fsx_projid);
    return 0;
}
static const char *digests[]={"3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95","b803429503d95915829b29fdbc8bbad142f3abfd11b1cadf5526582e685c0551","b0d074abef4d544404facfab6ba242f6a8ccbde90f1325cd286f3c8aa8d0f8aa","5c971f3a0baf458bcac3f4145c30f257d1c3c6d968e32a46411be7adc9265b6e"};
CASE(m2_06_verity) {
    int r=setup(1);if(r) return r;
    const unsigned sizes[]={0,1,4097,5*1024*1024};const char *paths[]={DATA "v0",DATA "v1",DATA "v4097",DATA "v5m"};
    struct fsverity_enable_arg en={.version=1,.hash_algorithm=1,.block_size=4096};
    for(unsigned i=0;i<4;i++) {
        long f=make(paths[i]);CHECK(1,f>=0);unsigned char b[4096];
        for(unsigned at=0;at<sizes[i];) {unsigned n=sizes[i]-at;if(n>4096) n=4096;for(unsigned j=0;j<n;j++) b[j]=(unsigned char)((at+j)%251);CHECK(2,gc(write,f,b,n,0)==n);at+=n;}
        CHECK(3,io(f,FS_IOC_ENABLE_VERITY,&en)==-ETXTBSY);gc(close,f,0,0,0);f=open_(paths[i],O_RDONLY);
        unsigned char measure[68]={0};measure[2]=64;CHECK(4,io(f,FS_IOC_MEASURE_VERITY,measure)==-ENODATA);
        CHECK(5,io(f,FS_IOC_ENABLE_VERITY,&en)==0);CHECK(6,io(f,FS_IOC_MEASURE_VERITY,measure)==0 && measure[0]==1 && measure[2]==32 && ishex(measure+4,digests[i],32));
        CHECK(7,io(f,FS_IOC_ENABLE_VERITY,&en)==-EEXIST);
        measure[2]=1;CHECK(8,io(f,FS_IOC_MEASURE_VERITY,measure)==-EOVERFLOW);
        unsigned fl=0;CHECK(9,io(f,FS_IOC_GETFLAGS,&fl)==0 && (fl&FS_VERITY_FL));
        struct statx x;CHECK(10,guest_call(__NR_statx,f,(long)"",AT_EMPTY_PATH_,STATX_ALL,(long)&x,0)==0 && (x.stx_attributes&STATX_ATTR_VERITY));
        CHECK(11,open_(paths[i],O_RDWR)==-EPERM);CHECK(12,open_(paths[i],O_RDONLY|O_TRUNC)==-EPERM);
        CHECK(13,gc(truncate,paths[i],0,0,0)==-EPERM);CHECK(14,gc(ftruncate,f,0,0,0)==-EPERM);
        unsigned char desc[256];struct fsverity_read_metadata_arg md={.metadata_type=2,.length=256,.buf_ptr=(unsigned long)desc};
        CHECK(15,io(f,FS_IOC_READ_VERITY_METADATA,&md)==256 && desc[0]==1 && desc[1]==1 && desc[2]==12);
        md.metadata_type=1;CHECK(16,io(f,FS_IOC_READ_VERITY_METADATA,&md)==-EOPNOTSUPP);
        gc(close,f,0,0,0);f=open_(paths[i],O_RDONLY);measure[2]=64;CHECK(17,io(f,FS_IOC_MEASURE_VERITY,measure)==0 && ishex(measure+4,digests[i],32));
        CHECK(18,gc(fchmod,f,0600,0,0)==0);fl=0;CHECK(19,io(f,FS_IOC_GETFLAGS,&fl)==0 && (fl&FS_VERITY_FL));
        char names[256];CHECK(20,gc(flistxattr,f,names,sizeof(names),0)==0);gc(close,f,0,0,0);
    }
    long f=make(DATA "sha512");gc(close,f,0,0,0);f=open_(DATA "sha512",O_RDONLY);en.hash_algorithm=2;
    CHECK(21,io(f,FS_IOC_ENABLE_VERITY,&en)==0);unsigned char m[68]={0};m[2]=64;
    CHECK(22,io(f,FS_IOC_MEASURE_VERITY,m)==0 && m[0]==2 && m[2]==64 && ishex(m+4,"ccf9e5aea1c2a64efa2f2354a6024b90dffde6bbc017825045dce374474e13d10adb9dadcc6ca8e17a3c075fbd31336e8f266ae6fa93a6c3bed66f9e784e5abf",64));
    return 0;
}
CASE(m2_06_flags) {
    int r=setup(1);if(r) return r;long f=make(DATA "flags");CHECK(1,f>=0);unsigned fl=FS_NODUMP_FL|FS_PROJINHERIT_FL;
    CHECK(2,io(f,FS_IOC_SETFLAGS,&fl)==0);fl=0;CHECK(3,io(f,FS_IOC_GETFLAGS,&fl)==0 && fl==(FS_NODUMP_FL|FS_PROJINHERIT_FL));
    struct fsxattr x={0};CHECK(4,io(f,FS_IOC_FSGETXATTR,&x)==0 && (x.fsx_xflags&FS_XFLAG_PROJINHERIT));
    x.fsx_projid=1234;x.fsx_xflags=FS_XFLAG_PROJINHERIT;CHECK(5,io(f,FS_IOC_FSSETXATTR,&x)==0);memset(&x,0,sizeof(x));
    CHECK(6,io(f,FS_IOC_FSGETXATTR,&x)==0 && x.fsx_projid==1234 && x.fsx_xflags==FS_XFLAG_PROJINHERIT);
    fl=FS_ENCRYPT_FL;CHECK(7,io(f,FS_IOC_SETFLAGS,&fl)==-EOPNOTSUPP);fl=FS_VERITY_FL;CHECK(8,io(f,FS_IOC_SETFLAGS,&fl)==-EOPNOTSUPP);
    char names[256];CHECK(9,gc(listxattr,DATA "flags",names,sizeof(names),0)==0);return 0;
}
CASE(m2_06_permissions) {
    int r=setup(1);if(r) return r;CHECK(1,mkdir_(DATA "permissions")==0);
    long dir=open_(DATA "permissions",O_RDONLY|O_DIRECTORY);long f=make(DATA "permissions-file");CHECK(2,dir>=0 && f>=0);
    gc(close,f,0,0,0);f=open_(DATA "permissions-file",O_RDONLY);
    struct add_arg a;add_init(&a);CHECK(3,io(dir,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    CHECK(4,gc(setresuid,-1,10123,-1,0)==0);
    struct add_arg descriptor;add_init(&descriptor);descriptor.spec.type=1;
    CHECK(5,io(dir,FS_IOC_ADD_ENCRYPTION_KEY,&descriptor)==-EACCES);
    struct fscrypt_policy_v2 p;policy_init(&p,&a);CHECK(6,io(dir,FS_IOC_SET_ENCRYPTION_POLICY,&p)==-EACCES);
    unsigned fl=FS_NODUMP_FL;CHECK(7,io(f,FS_IOC_SETFLAGS,&fl)==-EPERM);
    struct fsverity_enable_arg en={.version=1,.hash_algorithm=1,.block_size=4096};CHECK(8,io(f,FS_IOC_ENABLE_VERITY,&en)==-EACCES);
    struct fstrim_range trim={.len=100};CHECK(9,io(dir,FITRIM,&trim)==-EPERM);
    CHECK(10,gc(swapon,"/no-such-swap",0,0,0)==-EPERM);CHECK(11,gc(acct,0,0,0,0)==-EPERM);
    CHECK(12,io(dir,FS_IOC_ADD_ENCRYPTION_KEY,&a)==0);
    struct fscrypt_get_key_status_arg status={.key_spec=a.spec};CHECK(13,io(dir,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&status)==0 && status.status==2 && status.status_flags==1 && status.user_count==2);
    struct fscrypt_remove_key_arg rem={.key_spec=a.spec};CHECK(14,io(dir,FS_IOC_REMOVE_ENCRYPTION_KEY,&rem)==0 && rem.removal_status_flags==2);
    memset(&status,0,sizeof(status));status.key_spec=a.spec;CHECK(15,io(dir,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&status)==0 && status.status==2 && status.status_flags==0 && status.user_count==1);
    CHECK(16,io(dir,FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS,&rem)==-EACCES);
    CHECK(17,gc(setresuid,-1,0,-1,0)==0);
    CHECK(18,io(dir,FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS,&rem)==0);
    memset(&status,0,sizeof(status));status.key_spec=a.spec;CHECK(19,io(dir,FS_IOC_GET_ENCRYPTION_KEY_STATUS,&status)==0 && status.status==1);
    return 0;
}
CASE(m2_06_meta_compat) {
    int r=setup(1);if(r) return r;long f=make(DATA "legacy-meta");CHECK(1,f>=0);
    uint32_t old[4]={S_IFREG|0600,0,0,0};CHECK(2,s5(fsetxattr,f,APPOS_META_XATTR,old,sizeof(old),0)==0);
    struct appos_meta m;CHECK(3,shim_meta_fd(f,&m)==0 && m.flags==0 && m.mode==old[0]);
    CHECK(4,gc(fchmod,f,0644,0,0)==0);CHECK(5,s4(fgetxattr,f,APPOS_META_XATTR,&m,sizeof(m))==20 && m.mode==(S_IFREG|0644) && m.flags==0);
    CHECK(6,mkdir_(DATA "v1-policy")==0);long dir=open_(DATA "v1-policy",O_RDONLY|O_DIRECTORY);
    struct fscrypt_policy_v1 p={.version=0,.contents_encryption_mode=5,.filenames_encryption_mode=6};
    CHECK(7,io(dir,FS_IOC_SET_ENCRYPTION_POLICY,&p)==0);struct fscrypt_policy_v1 got;CHECK(8,io(dir,FS_IOC_GET_ENCRYPTION_POLICY,&got)==0 && same(&p,&got,sizeof(p)));
    return 0;
}
CASE(m2_06_unknown_ioctl) {
    int r=setup(1);if(r) return r;long f=make(DATA "unknown");CHECK(1,f>=0);CHECK(2,io(f,0x12345678,0)==-ENOTTY);
    CHECK(3,io(f,0x4004f50d,0)==-ENOTTY); /* F2FS SET_PIN_FILE on ext4 */
    CHECK(4,io(f,FS_IOC_FIEMAP,0)==-EOPNOTSUPP);
    long d=open_("/data",O_RDONLY|O_DIRECTORY);struct fstrim_range range={.len=12345};CHECK(5,io(d,FITRIM,&range)==0 && range.len==0);
    return 0;
}
CASE(m2_06_quota) {
    int r=setup(1);if(r) return r;struct if_dqblk q={.dqb_bhardlimit=8192,.dqb_bsoftlimit=4096,.dqb_curspace=1024,.dqb_ihardlimit=77,.dqb_valid=QIF_ALL};
    CHECK(1,gc(quotactl,QCMD(Q_SETQUOTA,USRQUOTA),DEV,1042,&q)==0);memset(&q,0,sizeof(q));
    CHECK(2,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),DEV,1042,&q)==0 && q.dqb_bhardlimit==8192 && q.dqb_bsoftlimit==4096 && q.dqb_curspace==1024 && q.dqb_ihardlimit==77 && q.dqb_valid==QIF_ALL);
    unsigned fmt=0;CHECK(3,gc(quotactl,QCMD(Q_GETFMT,USRQUOTA),DEV,0,&fmt)==0 && fmt==QFMT_VFS_V1);
    struct if_nextdqblk next;memset(&next,0,sizeof(next));CHECK(4,gc(quotactl,QCMD(Q_GETNEXTQUOTA,USRQUOTA),DEV,0,&next)==0 && next.dqb_id==1042 && next.dqb_bhardlimit==8192);
    CHECK(5,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),"/dev/block/missing",0,&q)==-ENOENT);
    CHECK(6,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),"/dev/null",0,&q)==-ENOTBLK);
    CHECK(7,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),DEV,0,&q)==0 && q.dqb_valid==QIF_ALL && q.dqb_curspace==0);
    CHECK(13,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),"/system/etc/hosts",0,&q)==-ENOTBLK);
    CHECK(14,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),ZRAM,0,&q)==-ENODEV);
    q.dqb_bhardlimit=42;q.dqb_valid=QIF_BLIMITS;CHECK(15,gc(quotactl,QCMD(Q_SETQUOTA,GRPQUOTA),DEV,55,&q)==0);
    memset(&q,0,sizeof(q));CHECK(16,gc(quotactl,QCMD(Q_GETQUOTA,GRPQUOTA),DEV,55,&q)==0 && q.dqb_bhardlimit==42);
    CHECK(17,gc(quotactl,QCMD(Q_QUOTAOFF,GRPQUOTA),DEV,0,0)==0);CHECK(18,gc(quotactl,QCMD(Q_GETQUOTA,GRPQUOTA),DEV,55,&q)==-ESRCH);
    CHECK(19,gc(quotactl,QCMD(Q_QUOTAON,GRPQUOTA),DEV,QFMT_VFS_V1,0)==0);CHECK(20,gc(quotactl,QCMD(Q_GETQUOTA,GRPQUOTA),DEV,55,&q)==0 && q.dqb_bhardlimit==42);
    struct if_dqinfo info={.dqi_bgrace=22,.dqi_igrace=33,.dqi_valid=IIF_ALL};CHECK(8,gc(quotactl,QCMD(Q_SETINFO,PRJQUOTA),DEV,0,&info)==0);
    memset(&info,0,sizeof(info));CHECK(9,gc(quotactl,QCMD(Q_GETINFO,PRJQUOTA),DEV,0,&info)==0 && info.dqi_bgrace==22 && info.dqi_igrace==33);
    CHECK(10,gc(setresuid,10123,10123,10123,0)==0);
    CHECK(11,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),DEV,0,&q)==-EPERM);
    CHECK(12,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),DEV,10123,&q)==0);return 0;
}
CASE(m2_06_swap) {
    int r=setup(1);if(r) return r;long f=open_(ZRAM,O_RDWR);CHECK(1,f>=0);unsigned char b[4096]={0};
    CHECK(2,gc(read,f,b,1,0)==-ENXIO && gc(write,f,b,1,0)==-ENXIO);
    long s=open_("/sys/block/zram0/disksize",O_WRONLY);CHECK(3,s>=0 && gc(write,s,"8192\n",5,0)==5);gc(close,s,0,0,0);
    char t[512];CHECK(4,text("/sys/block/zram0/disksize",t,sizeof(t))==5 && same(t,"8192\n",5));
    CHECK(5,text("/sys/block/zram0/size",t,sizeof(t))==3 && same(t,"16\n",3));
    uint64_t size=0;CHECK(6,io(f,BLKGETSIZE64,&size)==0 && size==8192);CHECK(7,io(f,BLKGETSIZE,&size)==0 && size==16);
    unsigned sector=0;CHECK(8,io(f,BLKSSZGET,&sector)==0 && sector==512);
    memcpy(b+4086,"SWAPSPACE2",10);CHECK(9,gc(pwrite64,f,b,4096,0)==4096);
    unsigned char again[4096];CHECK(10,gc(pread64,f,again,4096,0)==4096 && same(b,again,4096));
    CHECK(11,gc(swapon,ZRAM,0,0,0)==0);
    const char expected[]=HEADER "/dev/block/zram0                        partition\t4\t\t0\t\t-2\n";
    long n=text("/proc/swaps",t,sizeof(t));CHECK(12,n==(long)sizeof(expected)-1 && same(t,expected,sizeof(expected)-1));
    CHECK(13,gc(swapon,ZRAM,0,0,0)==-EBUSY);CHECK(14,gc(swapoff,ZRAM,0,0,0)==0);
    n=text("/proc/swaps",t,sizeof(t));CHECK(15,n==(long)slen(HEADER) && same(t,HEADER,slen(HEADER)));
    CHECK(16,gc(swapoff,ZRAM,0,0,0)==-EINVAL);CHECK(17,gc(swapon,ZRAM,0x8007,0,0)==0);
    n=text("/proc/swaps",t,sizeof(t));CHECK(18,contains(t,n,"\t7\n"));CHECK(19,gc(swapoff,ZRAM,0,0,0)==0);
    uint64_t range[2]={0,4096};CHECK(20,io(f,BLKDISCARD,range)==0);memset(again,1,sizeof(again));CHECK(21,gc(pread64,f,again,4096,0)==4096 && !same(b,again,4096));
    CHECK(22,gc(swapon,ZRAM,0,0,0)==-EINVAL);
    long sf=make(DATA "swapfile");CHECK(23,sf>=0);CHECK(24,gc(write,sf,b,4096,0)==4096 && gc(write,sf,b,4096,0)==4096);gc(close,sf,0,0,0);
    CHECK(25,gc(swapon,DATA "swapfile",0,0,0)==0);n=text("/proc/swaps",t,sizeof(t));CHECK(26,contains(t,n,"file\t\t4\t\t0\t\t-3\n"));
    CHECK(27,gc(swapoff,DATA "swapfile",0,0,0)==0);return 0;
}
static int tmpfs(const char *path) {
    int r=setup(1);if(r) return r;
    CHECK(1,guest_call(__NR_mount,(long)"tmpfs",(long)path,(long)"tmpfs",4|8|2,(long)"mode=0755",0)==0);
    struct stat st;CHECK(2,gc(newfstatat,AT_FDCWD_,path,&st,0)==0 && st.st_mode==(S_IFDIR|0755));
    char mounts[2048];long n=text("/proc/mounts",mounts,sizeof(mounts));CHECK(3,contains(mounts,n,path));
    long d=open_(path,O_RDONLY|O_DIRECTORY);CHECK(4,d>=0);long f=gc(openat,d,"created",O_CREAT|O_RDWR,0600);CHECK(5,f>=0 && gc(write,f,"ok",2,0)==2);
    char b[2];CHECK(6,gc(pread64,f,b,2,0)==2 && same(b,"ok",2));return 0;
}
CASE(m2_06_apex_tmpfs) {return tmpfs("/apex");}
CASE(m2_06_linkerconfig_tmpfs) {return tmpfs("/linkerconfig");}
CASE(m2_06_host_root_unchanged) {
    int r=setup(0);if(r) return r;CHECK(1,!shim_view_on());long fd=s2(memfd_create,"m206-host",1);CHECK(2,fd>=0);
    CHECK(3,io(fd,FS_IOC_ADD_ENCRYPTION_KEY,0)==s3(ioctl,fd,FS_IOC_ADD_ENCRYPTION_KEY,0));
    CHECK(4,io(fd,0x12345678,0)==s3(ioctl,fd,0x12345678,0));
    CHECK(5,gc(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),"/m206-does-not-exist",0,0)==s4(quotactl,QCMD(Q_GETQUOTA,USRQUOTA),"/m206-does-not-exist",0,0));
    return 0;
}
