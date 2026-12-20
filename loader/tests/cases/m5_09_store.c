/* M5-09 (docs/12 §7.4, §13.2): the store is the directory guest/store.current names, and
 * libapposunpack.so (ukernel/unpack) changes it only by renaming that pointer.
 *
 * The service (as m5_07 runs it, in a scratch directory of its own under the cwd):
 *  - pointer_followed: the pointer names store-2, whose headers are another build's, while
 *    the old guest/store has this run's: the service refuses (78), so it read store-2.
 *  - pointer_good: the other way round: it runs.
 *  - pointer_invalid: a pointer that is not "store-<n>\n": refused, the reason names it.
 *  - pointer_missing: a pointer to no directory: no store (it runs, and says where).
 * The unpacker, exec'd from beside this loader (nativeLibraryDir on a device):
 *  - clean: a store no pointer names and image/tmp/ go; the current store stays.
 *  - bad_zip: install of a file that is no zip fails; the current store is untouched.
 *  - failed_late: install of a zip with the four members that is not the image fails
 *    after tmp/ is full; nothing of it is left, the current store is untouched.
 *  - killed: install SIGKILLed while it reads the members, then clean: the same.
 * The headers are this run's own store's: the real image's on a device, the descriptor's
 * in the x86 fixture. The real zip on the device is the App's own check (UnpackCheck). */
#include "sys.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/wait.h>
#pragma clang diagnostic ignored "-Wunused-parameter" /* CASE passes boot to every case */

#define EXIT_STORE_MISMATCH 78
#define MARKER "appos-kernel: store version mismatch (exit 78): "
#define GUEST_ID "aosp34-arm64-r04"
#define GUEST_ROOT "systems/" GUEST_ID
#if defined(__aarch64__)
#define RM "/system/bin/rm"
#else
#define RM "/bin/rm"
#endif
#define BIG (192UL<<20) /* the fake system.img: a dozen members progress lines' worth */

static char *put(char *p, const char *s) { while(*s) *p++=*s++; *p=0; return p; }
static char *putnum(char *p, long v) {
    unsigned long u=(unsigned long)v; char d[24]; unsigned n=0;
    if(v<0) { *p++='-'; u=0UL-u; }
    do { d[n++]=(char)('0'+u%10); u/=10; } while(u);
    while(n) *p++=d[--n];
    *p=0;
    return p;
}
static char *putsafe(char *p, const char *s, size_t n, size_t max) {
    for(size_t i=0;i<n && i<max;i++) {
        char c=s[i];
        *p++=(c>=0x20 && c<0x7f && c!='"' && c!='\\')?c:'.';
    }
    *p=0;
    return p;
}
static int contains(const char *s, size_t n, const char *want) {
    size_t len=slen(want);
    for(size_t i=0;i+len<=n;i++) {
        size_t j=0; while(j<len && s[i+j]==want[j]) j++;
        if(j==len) return 1;
    }
    return 0;
}
static int readable(int fd, long ms) {
    struct pollfd p={fd,POLLIN,0}; struct timespec t={ms/1000,(ms%1000)*1000000L};
    long r;
    do { r=s5(ppoll,&p,1,&t,0,0); } while(r==-4);
    return r>0 && (p.revents&(POLLIN|POLLHUP));
}
static long beside(char *out, size_t cap, const char *name) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-1);
    if(n<0) return n;
    while(n>0 && out[n-1]!='/') n--;
    size_t k=slen(name);
    if(!n || (size_t)n+k+1>cap) return -36;
    memcpy(out+n,name,k+1);
    return 0;
}
static long write_file(const char *path, const char *body, size_t n) {
    long fd=openfile(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0) return fd;
    long r=writeall((int)fd,body,n);
    s1(close,fd);
    return r<0?r:0;
}
static int exists(const char *path) {
    char st[256];
    return s4(newfstatat,AT_FDCWD_,path,st,0x100 /* AT_SYMLINK_NOFOLLOW */)==0;
}
static void remove_tree(const char *dir) {
    long pid=forkproc();
    if(!pid) {
        char *argv[]={RM,"-rf",(char *)dir,0}; char *envp[]={0};
        s3(execve,RM,argv,envp); die(127);
    }
    int status=0; long w;
    if(pid>0) do { w=waitfor(pid,&status,0); } while(w==-4);
}
/* work/rel as one path. */
static const char *at(char *buf, const char *work, const char *rel) {
    char *p=put(buf,work); *p++='/'; put(p,rel); return buf;
}
static long mkdirs(const char *work, const char *rel) {
    char path[256]; at(path,work,rel);
    for(char *p=path+1;*p;p++) {
        if(*p!='/') continue;
        *p=0; long r=s3(mkdirat,AT_FDCWD_,path,0700); *p='/';
        if(r && r!=-17) return r;
    }
    long r=s3(mkdirat,AT_FDCWD_,path,0700);
    return r==-17?0:r;
}
static char own_layout_buf[32768];
static size_t own_layout_len;

/* work/<dir> as a store with this header line in all three indexes plus layout.json. */
static long make_store(const char *work, const char *dir, const char *header) {
    static const char *const names[3]={"index.jsonl","apex.jsonl","ramdisk.jsonl"};
    long r=mkdirs(work,dir);
    if(r) return r;
    char body[512], path[256], rel[96];
    size_t n=slen(header);
    if(n+32>sizeof(body)) return -7;
    memcpy(body,header,n);
    const char row[]="\n{\"p\":\"/\",\"t\":\"d\"}\n";
    memcpy(body+n,row,sizeof(row)-1);
    for(int i=0;i<3;i++) {
        char *p=put(rel,dir); *p++='/'; put(p,names[i]);
        if((r=write_file(at(path,work,rel),body,n+sizeof(row)-1))) return r;
    }
    if(own_layout_len) {
        char *p=put(rel,dir); *p++='/'; put(p,"layout.json");
        if((r=write_file(at(path,work,rel),own_layout_buf,own_layout_len))) return r;
    }
    return 0;
}
static long pointer(const char *work, const char *text) {
    char path[256];
    return write_file(at(path,work,GUEST_ROOT "/store.current"),text,slen(text));
}

static long own_layout(char *out, size_t cap) {
    char name[40], path[128];
    long k=readfile(GUEST_ROOT "/store.current",name,sizeof(name));
    if(k>1 && name[k-1]=='\n') { name[k-1]=0; char *p=put(path,GUEST_ROOT "/"); p=put(p,name); put(p,"/layout.json"); }
    else put(path,GUEST_ROOT "/store/layout.json");
    return readfile(path,out,cap);
}
static long own_header(char *out, size_t cap) {
    char name[40], path[128];
    long k=readfile(GUEST_ROOT "/store.current",name,sizeof(name));
    if(k>1 && name[k-1]=='\n') { name[k-1]=0; char *p=put(path,GUEST_ROOT "/"); p=put(p,name); put(p,"/index.jsonl"); }
    else put(path,GUEST_ROOT "/store/index.jsonl");
    long n=readfile(path,out,cap-1);
    if(n<0) return n;
    for(long i=0;i<n;i++) if(out[i]=='\n') { out[i]=0; return i; }
    return -22;
}

/* Runs argv[0] with cwd (0: this one); stdout and stderr into out. Ends within ms, else
 * killed; with kill_on, killed as soon as out has that text. *code: its exit status, or
 * minus the signal; *exited 0 when it was still running at the deadline. */
static long run_tool(char *const argv[], const char *cwd, long ms, const char *kill_on,
                     int *exited, int *code, char *out, size_t cap, size_t *n) {
    int p[2], sock[2]={-1,-1};
    *exited=0; *code=-1; *n=0;
    int service=cwd!=0;
    if(service && pair(sock,SEQPACKET_)) return -90;
    if(s2(pipe2,p,O_CLOEXEC)) return -91;
    long pid=forkproc();
    if(!pid) {
        s3(dup3,p[1],1,0); s3(dup3,p[1],2,0);
        if(service) {
            long fd=s3(fcntl,sock[1],F_DUPFD,16);
            if(fd<0 || s3(dup3,fd,3,0)<0) die(126);
            s1(close,fd);
            if(s1(chdir,cwd)) die(125);
        }
        const unsigned long none=0; s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *envp[]={service ? "APPOS_GUEST_DIR=" GUEST_ROOT : 0, 0};
        s3(execve,argv[0],argv,envp); die(127);
    }
    s1(close,p[1]);
    if(service) s1(close,sock[1]);
    long r=pid<0?pid:0;
    int status=0, killed=0;
    if(pid>0) {
        uint64_t end=now()+(uint64_t)ms*1000000ULL;
        while(now()<end) {
            while(*n<cap-1 && readable(p[0],0)) {
                long got=s3(read,p[0],out+*n,cap-1-*n);
                if(got<=0) break;
                *n+=(size_t)got;
            }
            if(kill_on && !killed && contains(out,*n,kill_on)) { s2(kill,pid,SIGKILL); killed=1; }
            long w=waitfor(pid,&status,WNOHANG);
            if(w==pid) { *exited=1; break; }
            if(w<0 && w!=-4) { r=w; break; }
            pause_ns(10000000);
        }
        if(*exited) *code=(status&127)?-(status&127):((status>>8)&255);
        else {
            s2(kill,pid,SIGKILL);
            long w; do { w=waitfor(pid,&status,0); } while(w==-4);
        }
        while(*n<cap-1 && readable(p[0],*exited?200:50)) {
            long got=s3(read,p[0],out+*n,cap-1-*n);
            if(got<=0) break;
            *n+=(size_t)got;
        }
    }
    out[*n]=0;
    if(service) s1(close,sock[0]);
    s1(close,p[0]);
    return r;
}

static void report(const char *name, int ok, long setup, int exited, int code, const char *out, size_t n,
                   const char *extra) {
    char line[1536], *p=line;
    p=put(p,"{\"check\":\"m5_09_store\",\"case\":\""); p=put(p,name);
    p=put(p,"\",\"result\":\""); p=put(p,ok?"pass":"fail");
    p=put(p,"\",\"detail\":{\"setup\":"); p=putnum(p,setup);
    p=put(p,",\"exited\":"); p=putnum(p,exited);
    p=put(p,",\"code\":"); p=putnum(p,code);
    if(extra) { *p++=','; p=put(p,extra); }
    p=put(p,",\"output\":\""); p=putsafe(p,out,n,400);
    p=put(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

static void workdir(char *work, const char *name) {
    char *w=put(work,"m5_09-"); w=put(w,name); *w++='-'; putnum(w,s0(getpid));
    remove_tree(work);
}

/* One service variant: legacy systems/<id>/store and store-2 headers, and the pointer text. */
static int service_case(const char *service, const char *name, const char *legacy, const char *pointed,
                        const char *ptr, int mismatch, const char *says) {
    char work[64]; workdir(work,name);
    long r=mkdirs(work,GUEST_ROOT);
    if(!r && legacy) r=make_store(work,GUEST_ROOT "/store",legacy);
    if(!r && pointed) r=make_store(work,GUEST_ROOT "/store-2",pointed);
    if(!r && ptr) r=pointer(work,ptr);
    int exited=0, code=-1; char out[2048]; size_t n=0;
    if(!r) {
        char *argv[]={(char *)service,"--instance-fd=3",0};
        r=run_tool(argv,work,mismatch?3000:700,0,&exited,&code,out,sizeof(out),&n);
    } else out[0]=0;
    remove_tree(work);
    int ok=!r && (mismatch ? exited && code==EXIT_STORE_MISMATCH && contains(out,n,MARKER) && contains(out,n,says)
                           : !exited && !contains(out,n,MARKER) && (!says || contains(out,n,says)));
    report(name,ok,r,exited,code,out,n,0);
    return ok?0:1;
}

/* The CRC-32 of zip (table-free: only used on small and constant data). */
static uint32_t crc_update(uint32_t c, const unsigned char *b, size_t n) {
    for(size_t i=0;i<n;i++) {
        c^=b[i];
        for(int k=0;k<8;k++) c=(c>>1)^(0xedb88320U&(0U-(c&1)));
    }
    return c;
}
static void le16(unsigned char *b, unsigned v) { b[0]=(unsigned char)v; b[1]=(unsigned char)(v>>8); }
static void le32(unsigned char *b, uint32_t v) { le16(b,v&0xffff); le16(b+2,v>>16); }

/* A stored zip: the descriptor's three member names, build.prop saying the right build,
 * ramdisk.img 4 KB of zeros, system.img BIG bytes of zeros. Not an image (no GPT). */
static long make_zip(const char *path) {
    /* M6-01 (store format 2): the descriptor names kernel-ranchu too. */
    static const char *const names[4]={"arm64-v8a/build.prop","arm64-v8a/ramdisk.img","arm64-v8a/system.img",
                                       "arm64-v8a/kernel-ranchu"};
    static const char prop[]="ro.build.id=UE1A.230829.036.A1\nro.build.version.sdk=34\n";
    static unsigned char zero[65536];
    unsigned long sizes[4]={sizeof(prop)-1,4096,BIG,4096};
    uint32_t crcs[4], offsets[4];
    for(int i=0;i<4;i++) {
        uint32_t c=~0U;
        if(i==0) c=crc_update(c,(const unsigned char *)prop,sizes[0]);
        else {
            /* zeros: one chunk's CRC step repeated (each byte zero). */
            for(unsigned long done=0;done<sizes[i];done+=sizeof(zero)) {
                unsigned long take=sizes[i]-done<sizeof(zero)?sizes[i]-done:sizeof(zero);
                c=crc_update(c,zero,take);
            }
        }
        crcs[i]=~c;
    }
    long fd=openfile(path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0) return fd;
    uint32_t off=0; long r=0;
    for(int i=0;i<4 && r>=0;i++) {
        unsigned char h[30]={0}; size_t nl=slen(names[i]);
        le32(h,0x04034b50); le32(h+14,crcs[i]); le32(h+18,(uint32_t)sizes[i]); le32(h+22,(uint32_t)sizes[i]);
        le16(h+26,(unsigned)nl);
        offsets[i]=off;
        if((r=writeall((int)fd,h,30))<0 || (r=writeall((int)fd,names[i],nl))<0) break;
        off+=30+(uint32_t)nl;
        if(i==0) r=writeall((int)fd,prop,sizes[0]);
        else for(unsigned long done=0;done<sizes[i] && r>=0;done+=sizeof(zero))
            r=writeall((int)fd,zero,sizes[i]-done<sizeof(zero)?sizes[i]-done:sizeof(zero));
        off+=(uint32_t)sizes[i];
    }
    uint32_t central=off, csize=0;
    for(int i=0;i<4 && r>=0;i++) {
        unsigned char c[46]={0}; size_t nl=slen(names[i]);
        le32(c,0x02014b50); le32(c+16,crcs[i]); le32(c+20,(uint32_t)sizes[i]); le32(c+24,(uint32_t)sizes[i]);
        le16(c+28,(unsigned)nl); le32(c+42,offsets[i]);
        if((r=writeall((int)fd,c,46))<0 || (r=writeall((int)fd,names[i],nl))<0) break;
        csize+=46+(uint32_t)nl;
    }
    if(r>=0) {
        unsigned char e[22]={0};
        le32(e,0x06054b50); le16(e+8,4); le16(e+10,4); le32(e+12,csize); le32(e+16,central);
        r=writeall((int)fd,e,22);
    }
    s1(close,fd);
    return r<0?r:0;
}

/* After an unpacker run: store-2 is still current with this run's header, nothing else. */
static int intact(const char *work, const char *header) {
    char path[256], text[256];
    if(readfile(at(path,work,GUEST_ROOT "/store.current"),text,sizeof(text))!=8 || !equal(text,"store-2\n")) return 0;
    long n=readfile(at(path,work,GUEST_ROOT "/store-2/index.jsonl"),text,sizeof(text));
    size_t k=slen(header);
    if(n<(long)k) return 0;
    for(size_t i=0;i<k;i++) if(text[i]!=header[i]) return 0;
    return !exists(at(path,work,GUEST_ROOT "/store-3")) && !exists(at(path,work,"image/tmp"))
        && !exists(at(path,work,GUEST_ROOT "/store.current.tmp"));
}

static int unpack_case(const char *unpack, const char *name, const char *header) {
    char work[64], files[96], zip[160], desc[160], extra[256];
    workdir(work,name);
    long r=mkdirs(work,GUEST_ROOT);
    if(!r) r=make_store(work,GUEST_ROOT "/store-2",header);
    if(!r) r=pointer(work,"store-2\n");
    put(files,work);
    at(zip,work,"input.zip");
    /* The descriptor the App ships, as the unpacker reads it in the App: next to it. */
    at(desc,work,"images.json");
    int exited=0, code=-1, ok=0; char out[4096]; size_t n=0; out[0]=0;
    extra[0]=0;
    if(!r && equal(name,"clean")) {
        r=mkdirs(work,GUEST_ROOT "/store-3/blobs");
        if(!r) r=mkdirs(work,"image/tmp");
        char path[256];
        if(!r) r=write_file(at(path,work,"image/tmp/system.img"),"x",1);
        char *argv[]={(char *)unpack,"clean","--files",files,"--id",GUEST_ID,"--root",GUEST_ROOT,0};
        if(!r) r=run_tool(argv,0,20000,0,&exited,&code,out,sizeof(out),&n);
        ok=!r && exited && code==0 && contains(out,n,"current store-2") && contains(out,n,"removed ") && intact(work,header);
    } else if(!r) {
        /* The default entry from loader/app/res/raw/images.json. Only its member names
         * and build id matter here: neither zip gets as far as the index digests. */
        static const char descriptor[]=
            "[\n"
            "  {\n"
            "    \"id\": \"aosp34-arm64-r04\",\n"
            "    \"api\": 34,\n"
            "    \"release\": \"14\",\n"
            "    \"abi\": \"arm64-v8a\",\n"
            "    \"url\": \"https://dl.google.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip\",\n"
            "    \"size\": 705115396,\n"
            "    \"sha1\": \"d9f2011131919abe952814e041f16f317242c3fa\",\n"
            "    \"license\": \"android-sdk-license\",\n"
            "    \"manifest\": \"https://dl.google.com/android/repository/sys-img/android/sys-img2-5.xml\",\n"
            "    \"status\": \"verified\",\n"
            "    \"storeFormat\": 3,\n"
            "    \"sha256\": \"1447958a4c6747c44390ac5f5f4c894be6d1dfce93868a0385a95c5f0ae4c339\",\n"
            "    \"buildId\": \"UE1A.230829.036.A1\",\n"
            "    \"indexes\": {\n"
            "      \"index.jsonl\": \"b8ebd562b6ccbcaf77b800a359b9d1f743e9b523103188fc034b2c002e3ec5fa\",\n"
            "      \"apex.jsonl\": \"9f79f1c28cd87d017959ad413bb3ab1d256716c8b5e4c23b16e3f5bfaddb6f0c\",\n"
            "      \"ramdisk.jsonl\": \"18119a9f708783633d6e09caf6e2d0c77630a330b80463d376a9f9ed38c8d24f\",\n"
            "      \"kernel.jsonl\": \"cf73710ad864a961ffbe3f59a1f958786d82b9f6bf98a6b2aea0f2399e163f27\"\n"
            "    },\n"
            "    \"verifiedOn\": [\"Pixel 5 · Android 14\", \"Pixel 7 · Android 17\"]\n"
            "  }\n"
            "]\n";
        r=write_file(desc,descriptor,sizeof(descriptor)-1);
        if(!r) r=equal(name,"bad_zip") ? write_file(zip,"PK\3\4 not a zip at all",22) : make_zip(zip);
        char *argv[]={(char *)unpack,"install","--descriptor",desc,"--files",files,"--id",GUEST_ID,"--root",GUEST_ROOT,"--zip",zip,0};
        int killed=equal(name,"killed");
        if(!r) r=run_tool(argv,0,60000,killed?"\nprogress members 1":0,&exited,&code,out,sizeof(out),&n);
        if(!r && killed) {
            int e2=0, c2=-1; char out2[1024]; size_t n2=0;
            char *clean[]={(char *)unpack,"clean","--files",files,"--id",GUEST_ID,"--root",GUEST_ROOT,0};
            /* Left by the kill: tmp/ and store-3 until the clean. */
            char path[256];
            int left=exists(at(path,work,"image/tmp"));
            r=run_tool(clean,0,20000,0,&e2,&c2,out2,sizeof(out2),&n2);
            char *p=put(extra,"\"left_before_clean\":"); p=putnum(p,left);
            p=put(p,",\"clean_code\":"); putnum(p,c2);
            ok=!r && exited && code==-9 && left && e2 && c2==0 && intact(work,header);
        } else {
            ok=!r && exited && code==1 && intact(work,header)
                && (equal(name,"bad_zip") ? contains(out,n,"appos-unpack: ") : contains(out,n,"GPT"));
        }
    }
    remove_tree(work);
    report(name,ok,r,exited,code,out,n,extra[0]?extra:0);
    return ok?0:1;
}

CASE_TIMEOUT(m5_09_store,120) {
    static char header[256];
    if(own_header(header,sizeof(header))<=0) return 90;
    long ll=own_layout(own_layout_buf,sizeof(own_layout_buf));
    if(ll<=0 || (size_t)ll>=sizeof(own_layout_buf)) return 93;
    own_layout_len=(size_t)ll;
    const char *other="{\"format\":1,\"build\":\"M5-09.not.this.build\"}";
    char service[512], unpack[512];
    if(beside(service,sizeof(service),"libapposkernel.so")) return 91;
    if(beside(unpack,sizeof(unpack),"libapposunpack.so")) return 92;
    int failed=0;
    failed|=service_case(service,"pointer_followed",header,other,"store-2\n",1,"index.jsonl header");
    failed|=service_case(service,"pointer_good",other,header,"store-2\n",0,0);
    failed|=service_case(service,"pointer_invalid",header,header,"store-2",1,"store.current: ");
    failed|=service_case(service,"pointer_missing",header,0,"store-9\n",0,"/" GUEST_ROOT "/store-9");
    failed|=unpack_case(unpack,"clean",header);
    failed|=unpack_case(unpack,"bad_zip",header);
    failed|=unpack_case(unpack,"failed_late",header);
    failed|=unpack_case(unpack,"killed",header);
    return failed;
}
