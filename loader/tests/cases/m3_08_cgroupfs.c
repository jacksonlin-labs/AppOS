/* M3-08: cgroupfs. cgroup v1 (blkio, cpu, cpuset, memory) and the v2 hierarchy as a
 * guest mounts and uses them: guest stubs under the production filter on an @boot
 * instance, every success read back through another call. m3_08_boot runs the real
 * init (device only: the x86_64 fixture has no init) and looks at what SetupCgroups
 * left and what the console says. */
#define APPOS_FOREIGN_STUBS
#include "shim/internal.h"
#include "tests/runner.h"
#include <linux/stat.h>
#include <linux/poll.h>
#pragma clang diagnostic ignored "-Wunused-parameter"

extern const char stub_start[],stub_call6[],stub_end[];
static long (*guest_call)(long,long,long,long,long,long,long);
#define gc(n,a,b,c,d) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define gc6(n,a,b,c,d,e,f) guest_call(__NR_##n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(n,cond) do { if(!(cond)) return (n); } while(0)

#define MS_NOSUID_ 2L
#define MS_NODEV_ 4L
#define MS_NOEXEC_ 8L
#define CG_FLAGS (MS_NOSUID_|MS_NODEV_|MS_NOEXEC_)
#define CGROUP_MAGIC 0x27e0ebUL
#define CGROUP2_MAGIC 0x63677270UL
#define BOOT_CAP (1U<<20)
#define BOOT_NS 40000000000ULL
#define SMALL_NS 15000000000ULL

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

static int same(const void *a,const void *b,size_t n) {
    const unsigned char *x=a,*y=b;for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return 0;return 1;
}
static int has(const char *s,size_t n,const char *t) {
    size_t len=slen(t);for(size_t i=0;i+len<=n;i++) if(same(s+i,t,len)) return 1;return 0;
}
static long gopen(const char *p,long flags) { return gc(openat,AT_FDCWD_,p,flags,0); }
static long gclose(long fd) { return gc(close,fd,0,0,0); }
static long gstat(const char *p,struct stat *st) { return gc(newfstatat,AT_FDCWD_,p,st,0); }
static long gmkdir(const char *p,long mode) { return gc(mkdirat,AT_FDCWD_,p,mode,0); }
static long grmdir(const char *p) { return gc(unlinkat,AT_FDCWD_,p,0x200,0); }
static long gmount(const char *target,const char *fstype,const char *data) {
    return gc6(mount,"none",target,fstype,CG_FLAGS,data,0);
}
static long text(const char *p,char *out,size_t size) {
    long f=gopen(p,O_RDONLY);if(f<0) return f;
    size_t done=0;
    while(done<size-1) {
        long n=gc(read,f,out+done,size-1-done,0);
        if(n<0) { gclose(f);return n; }
        if(!n) break;
        done+=(size_t)n;
    }
    out[done]=0;
    gclose(f);return (long)done;
}
static long put(const char *p,const char *s) {
    long f=gopen(p,O_WRONLY);if(f<0) return f;
    long r=gc(write,f,s,slen(s),0);
    gclose(f);return r;
}
/* The whole text of a file is exactly `want`. */
static int file_is(const char *p,const char *want) {
    static char b[8192];long n=text(p,b,sizeof(b));
    return n==(long)slen(want) && same(b,want,(size_t)n);
}
static int file_has(const char *p,const char *want) {
    static char b[65536];long n=text(p,b,sizeof(b));return n>0 && has(b,(size_t)n,want);
}
static long gfork(void) { return guest_call(__NR_clone,SIGCHLD,0,0,0,0,0); }
static int child_code(long pid) {
    int status=0;long w;
    do w=gc(wait4,pid,&status,0,0); while(w==-EINTR);
    if(w!=pid) return 255;
    return status&127?200+(status&127):(status>>8)&255;
}
static char *num(char *o,unsigned long v) {
    char d[24];unsigned n=0;
    do { d[n++]=(char)('0'+v%10);v/=10; } while(v);
    while(n) *o++=d[--n];
    *o=0;return o;
}
static char *cat(char *o,const char *s) { while(*s) *o++=*s++; *o=0; return o; }
/* "<dir>/<leaf>" */
static const char *at(char *buf,const char *dir,const char *leaf) {
    char *o=cat(buf,dir);*o++='/';cat(o,leaf);return buf;
}
static int exists(const char *p) { struct stat st;return !gstat(p,&st); }
/* What a file holds, as an info line: the evidence when a read-back check fails. */
static void observe(const char *check,const char *path) {
    static char b[1024],line[1600];
    long n=text(path,b,sizeof(b));
    char *o=cat(line,"{\"check\":\"");o=cat(o,check);
    o=cat(o,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"n\":");
    if(n<0) { *o++='-';o=num(o,(unsigned long)-n); } else o=num(o,(unsigned long)n);
    o=cat(o,",\"text\":\"");
    for(long i=0;i<n;i++) { char c=b[i];*o++=c=='\n'?'|':(c<32 || c>126 || c=='"' || c=='\\')?'.':c; }
    o=cat(o,"\"}}\n");
    writeall(1,line,(size_t)(o-line));
}
/* A child that waits for a byte on fd, then exits 0. */
static long sleeper(int fds[2]) {
    if(gc(pipe2,fds,O_CLOEXEC,0,0)) return -1;
    long pid=gfork();
    if(!pid) { char c;gclose(fds[1]);gc(read,fds[0],&c,1,0);die(0); }
    gclose(fds[0]);
    return pid;
}
static int release(int fds[2],long pid) { gc(write,fds[1],"x",1,0);gclose(fds[1]);return child_code(pid); }

#define V1_BLK "/dev/m308blk"
#define V1_CPU "/dev/m308cpu"
#define V1_SET "/dev/m308set"
#define V1_MEM "/dev/m308mem"
#define V2 "/sys/fs/cgroup"

/* The four v1 hierarchies, as SetupCgroups mounts them (blkio, cpu, cpuset, memory in
 * cgroups.json order), and the v2 one. */
static int mount_all(void) {
    static const char *const dirs[]={V1_BLK,V1_CPU,V1_SET,V1_MEM};
    for(unsigned i=0;i<4;i++) { long r=gmkdir(dirs[i],0755);if(r && r!=-EEXIST) return 50+(int)i; }
    if(gmount(V1_BLK,"cgroup","blkio")) return 60;
    if(gmount(V2,"cgroup2","memory_recursiveprot")) return 61;
    if(gmount(V1_CPU,"cgroup","cpu")) return 62;
    if(gmount(V1_SET,"cpuset",0)) return 63;
    if(gmount(V1_MEM,"cgroup","memory")) return 64;
    return 0;
}

/* Each kind mounts, shows in /proc/mounts with the kernel's options, and says what it
 * is to statfs; the guest's /proc/cgroups and /proc/self/cgroup follow. */
CASE(m3_08_mount) {
    int r=setup();if(r) return r;
    /* Before any mount the kernel already has cgroups: init's CgroupsAvailable. */
    CHECK(1,gc(faccessat,AT_FDCWD_,"/proc/cgroups",0,0)==0);
    CHECK(2,file_is("/proc/cgroups","#subsys_name\thierarchy\tnum_cgroups\tenabled\n"
                    "cpuset\t0\t1\t1\ncpu\t0\t1\t1\nblkio\t0\t1\t1\nmemory\t0\t1\t1\n"));
    CHECK(3,file_is("/proc/self/cgroup","0::/\n"));
    r=mount_all();if(r) return r;
    static char m[65536];
    long n=text("/proc/mounts",m,sizeof(m));CHECK(4,n>0);
    CHECK(5,has(m,(size_t)n,"none " V1_BLK " cgroup rw,"));
    CHECK(6,has(m,(size_t)n,"nosuid,nodev,noexec,relatime,blkio 0 0\n"));
    CHECK(7,has(m,(size_t)n,"none " V2 " cgroup2 rw,"));
    CHECK(8,has(m,(size_t)n,",memory_recursiveprot 0 0\n"));
    CHECK(9,has(m,(size_t)n,"relatime,cpuset,noprefix,release_agent=/sbin/cpuset_release_agent 0 0\n"));
    CHECK(10,has(m,(size_t)n,"relatime,cpu 0 0\n") && has(m,(size_t)n,"relatime,memory 0 0\n"));
    n=text("/proc/self/mountinfo",m,sizeof(m));CHECK(11,n>0);
    CHECK(12,has(m,(size_t)n," - cgroup none rw,cpuset,noprefix,release_agent=/sbin/cpuset_release_agent\n"));
    struct { long type, bsize; uint64_t blocks, bfree, bavail, files, ffree; int fsid[2]; long namelen, frsize, flags, spare[4]; } sf;
    CHECK(13,!gc(statfs,V1_CPU,&sf,0,0) && (unsigned long)sf.type==CGROUP_MAGIC);
    CHECK(14,!gc(statfs,V2,&sf,0,0) && (unsigned long)sf.type==CGROUP2_MAGIC);
    /* Hierarchy ids in mount order; v2 is 0. */
    CHECK(15,file_has("/proc/cgroups","cpuset\t3\t1\t1\n") && file_has("/proc/cgroups","blkio\t1\t1\t1\n"));
    CHECK(16,file_is("/proc/self/cgroup","4:memory:/\n3:cpuset:/\n2:cpu:/\n1:blkio:/\n0::/\n"));
    CHECK(17,file_is("/proc/1/cgroup","4:memory:/\n3:cpuset:/\n2:cpu:/\n1:blkio:/\n0::/\n"));
    /* What the kernel has not: an unknown controller, an unknown v2 option. */
    CHECK(18,!gmkdir("/dev/m308bad",0755));
    CHECK(19,gmount("/dev/m308bad","cgroup","schedtune")==-ENOENT);
    CHECK(20,gmount("/dev/m308bad","cgroup2","bogus")==-EINVAL);
    CHECK(21,gmount("/dev/m308bad","cgroup","cpu,memory")==-EBUSY);
    /* A second mount of a hierarchy is the same one. */
    CHECK(22,!gmount("/dev/m308bad","cgroup","cpu"));
    CHECK(23,!gmkdir(V1_CPU "/shared",0755) && exists("/dev/m308bad/shared/cpu.shares"));
    CHECK(24,!grmdir("/dev/m308bad/shared") && !exists(V1_CPU "/shared"));
    /* The root's files. */
    static char cpus[64];long k=text(V1_SET "/cpus",cpus,sizeof(cpus));
    CHECK(25,k>=2 && cpus[0]=='0' && cpus[k-1]==10);
    CHECK(26,file_is(V1_SET "/mems","0\n"));
    CHECK(27,file_is(V1_CPU "/cpu.shares","1024\n") && file_is(V1_MEM "/memory.swappiness","60\n"));
    CHECK(28,file_is(V1_SET "/release_agent","/sbin/cpuset_release_agent\n"));
    CHECK(29,!exists(V2 "/cgroup.freeze") && exists(V2 "/cgroup.procs") && exists(V2 "/cgroup.max.depth"));
    return 0;
}

/* mkdir makes a cgroup with its control files, owned by its maker; the files keep a
 * chmod and chown; nothing else is made or removed there. */
CASE(m3_08_mkdir) {
    int r=setup();if(r) return r;
    r=mount_all();if(r) return r;
    CHECK(1,!gmkdir(V1_CPU "/fg",0750));
    struct stat st;
    CHECK(2,!gstat(V1_CPU "/fg",&st) && st.st_mode==(S_IFDIR|0750) && !st.st_uid);
    static const char *const cpu[]={"cgroup.procs","tasks","cpu.shares","cpu.idle","notify_on_release","cgroup.clone_children"};
    char b[256];
    for(unsigned i=0;i<6;i++) CHECK(10+(int)i,exists(at(b,V1_CPU "/fg",cpu[i])));
    CHECK(16,!exists(V1_CPU "/fg/release_agent") && !exists(V1_CPU "/fg/cgroup.sane_behavior"));
    CHECK(17,!gstat(V1_CPU "/fg/tasks",&st) && st.st_mode==(S_IFREG|0644) && st.st_size==0);
    /* v2: a child has twelve files, the root eight. */
    CHECK(20,!gmkdir(V2 "/uid_0",0750));
    static const char *const v2[]={"cgroup.type","cgroup.procs","cgroup.threads","cgroup.controllers",
        "cgroup.subtree_control","cgroup.events","cgroup.max.descendants","cgroup.max.depth",
        "cgroup.stat","cgroup.freeze","cgroup.kill","cpu.stat"};
    for(unsigned i=0;i<12;i++) CHECK(21+(int)i,exists(at(b,V2 "/uid_0",v2[i])));
    long dir=gopen(V2 "/uid_0",O_RDONLY|O_DIRECTORY);CHECK(33,dir>=0);
    static char d[8192];long n=gc(getdents64,dir,d,sizeof(d),0);gclose(dir);
    int names=0;
    for(long o=0;o<n;) { unsigned short len=*(unsigned short *)(d+o+16);const char *name=d+o+19;
        if(!(name[0]=='.' && (!name[1] || (name[1]=='.' && !name[2])))) names++; o+=len; }
    CHECK(34,names==12);
    /* cpuset: a new cpuset has no cpus and no mems until it is given some. */
    CHECK(35,!gmkdir(V1_SET "/fg",0755) && file_is(V1_SET "/fg/cpus","\n") && file_is(V1_SET "/fg/mems","\n"));
    CHECK(36,exists(V1_SET "/fg/sched_load_balance") && !exists(V1_SET "/fg/memory_pressure_enabled"));
    /* memory: the files lmkd and task profiles name. */
    CHECK(37,!gmkdir(V1_MEM "/apps",0755) && exists(V1_MEM "/apps/memory.limit_in_bytes") &&
             exists(V1_MEM "/apps/memory.soft_limit_in_bytes") && exists(V1_MEM "/apps/cgroup.event_control"));
    /* init's `chown system system` and `chmod 0664` stick, and so does the owner a
     * non-root maker gives the new directory. */
    CHECK(40,!gc6(fchownat,AT_FDCWD_,V1_CPU "/fg/tasks",1000,1000,0,0));
    CHECK(41,!gc(fchmodat,AT_FDCWD_,V1_CPU "/fg/tasks",0664,0));
    CHECK(42,!gstat(V1_CPU "/fg/tasks",&st) && st.st_mode==(S_IFREG|0664) && st.st_uid==1000 && st.st_gid==1000);
    /* chmod 0040 on a file with no read handler lets it be opened, not read. */
    CHECK(43,!gc(fchmodat,AT_FDCWD_,V1_MEM "/memory.pressure_level",0040,0));
    long f=gopen(V1_MEM "/memory.pressure_level",O_RDONLY);CHECK(44,f>=0);
    CHECK(45,gc(read,f,b,sizeof(b),0)==-EINVAL);gclose(f);
    CHECK(46,!gc(fchmodat,AT_FDCWD_,V1_MEM "/memory.pressure_level",0,0));
    CHECK(47,gopen(V1_MEM "/memory.pressure_level",O_RDONLY)==-EACCES);   /* kernfs, not caps */
    /* Names taken: a cgroup, a control file. Nothing else can be made or removed. */
    CHECK(50,gmkdir(V1_CPU "/fg",0755)==-EEXIST);
    CHECK(51,gmkdir(V1_CPU "/cpu.shares",0755)==-EEXIST);
    CHECK(52,gc(unlinkat,AT_FDCWD_,V1_CPU "/fg/tasks",0,0)==-EPERM);
    CHECK(53,gopen(V1_CPU "/fg/newfile",O_WRONLY|O_CREAT)==-EACCES);
    CHECK(54,gc(mknodat,AT_FDCWD_,V1_CPU "/fg/node",S_IFREG|0644,0)==-EPERM);
    CHECK(55,grmdir(V1_CPU "/fg/tasks")==-ENOTDIR);
    CHECK(56,grmdir(V1_CPU)==-EBUSY);
    /* rmdir with a child is busy; without, the cgroup and its files are gone. */
    CHECK(57,!gmkdir(V1_CPU "/fg/sub",0755) && grmdir(V1_CPU "/fg")==-EBUSY);
    CHECK(58,!grmdir(V1_CPU "/fg/sub") && !grmdir(V1_CPU "/fg") && !exists(V1_CPU "/fg"));
    /* A maker that is not root owns what it makes. */
    CHECK(59,!gc6(fchownat,AT_FDCWD_,V2 "/uid_0",1000,1000,0,0) && !gc(fchmodat,AT_FDCWD_,V2 "/uid_0",0775,0));
    long pid=gfork();CHECK(60,pid>=0);
    if(!pid) {
        if(gc(setresgid,1000,1000,1000,0) || gc(setresuid,1000,1000,1000,0)) die(1);
        if(gmkdir(V2 "/uid_0/pid_x",0750)) die(2);
        struct stat s;
        if(gstat(V2 "/uid_0/pid_x/cgroup.procs",&s) || s.st_uid!=1000 || s.st_gid!=1000) die(3);
        die(0);
    }
    CHECK(61,!child_code(pid));
    return 0;
}

/* Members: cgroup.procs and tasks written and read back, /proc/<pid>/cgroup agrees,
 * rmdir is busy while a member lives and not after it is gone. */
CASE(m3_08_procs) {
    int r=setup();if(r) return r;
    r=mount_all();if(r) return r;
    int fds[2];long pid=sleeper(fds);CHECK(1,pid>0);
    char p[24],dir[128],line[128];num(p,(unsigned long)pid);
    /* createProcessGroup: uid_<uid>/pid_<pid>, then the pid into its cgroup.procs. */
    CHECK(2,!gmkdir(V2 "/uid_0",0750));
    char *o=cat(dir,V2 "/uid_0/pid_");cat(o,p);
    CHECK(3,!gmkdir(dir,0750));
    char procs[160];at(procs,dir,"cgroup.procs");
    CHECK(4,put(procs,p)==(long)slen(p));
    o=cat(line,p);cat(o,"\n");
    if(!file_is(procs,line)) {
        char st[64];char *e=cat(st,"/proc/");e=num(e,(unsigned long)pid);cat(e,"/stat");
        observe("m3_08_procs",V2 "/cgroup.procs");observe("m3_08_procs",st);
        observe("m3_08_procs",procs);
    }
    CHECK(5,file_is(procs,line));
    CHECK(6,file_is(V2 "/uid_0/cgroup.procs",""));
    char self[64];o=cat(self,"/proc/");o=num(o,(unsigned long)pid);cat(o,"/cgroup");
    o=cat(line,"0::/uid_0/pid_");o=cat(o,p);cat(o,"\n");
    CHECK(7,file_has(self,line));
    /* v1: tasks of a one-thread process moves the process. */
    CHECK(9,!gmkdir(V1_CPU "/fg",0755));
    CHECK(10,put(V1_CPU "/fg/tasks",p)==(long)slen(p));
    o=cat(line,p);cat(o,"\n");
    CHECK(11,file_is(V1_CPU "/fg/tasks",line) && file_is(V1_CPU "/fg/cgroup.procs",line));
    CHECK(12,file_has(self,":cpu:/fg\n"));
    CHECK(13,!file_has(V1_CPU "/cgroup.procs",line));
    /* populated while it lives. */
    o=cat(line,dir);cat(o,"/cgroup.events");
    CHECK(14,file_is(line,"populated 1\nfrozen 0\n"));
    CHECK(15,file_is(V2 "/uid_0/cgroup.events","populated 1\nfrozen 0\n"));
    /* Busy with a member. */
    CHECK(16,grmdir(dir)==-EBUSY && grmdir(V1_CPU "/fg")==-EBUSY);
    CHECK(17,grmdir(V2 "/uid_0")==-EBUSY);
    /* The member goes: rmdir succeeds, the parent's populated drops. */
    CHECK(18,!release(fds,pid));
    CHECK(19,file_is(V1_CPU "/fg/tasks",""));
    CHECK(20,!grmdir(dir) && !grmdir(V1_CPU "/fg"));
    CHECK(21,file_is(V2 "/uid_0/cgroup.events","populated 0\nfrozen 0\n"));
    CHECK(22,!grmdir(V2 "/uid_0"));
    /* 0 is the writer. */
    CHECK(23,!gmkdir(V1_CPU "/me",0755) && put(V1_CPU "/me/cgroup.procs","0")==1);
    CHECK(24,file_is(V1_CPU "/me/cgroup.procs","1\n") && file_has("/proc/self/cgroup","2:cpu:/me\n"));
    CHECK(25,put(V1_CPU "/cgroup.procs","1\n")==2 && file_has("/proc/self/cgroup","2:cpu:/\n"));
    return 0;
}

/* A child starts where its parent is, and stays when the parent moves on. */
CASE(m3_08_fork) {
    int r=setup();if(r) return r;
    r=mount_all();if(r) return r;
    CHECK(1,!gmkdir(V1_CPU "/inh",0755) && !gmkdir(V2 "/inh",0755));
    CHECK(2,put(V1_CPU "/inh/cgroup.procs","0")==1 && put(V2 "/inh/cgroup.procs","0")==1);
    int fds[2];long pid=sleeper(fds);CHECK(3,pid>0);
    char p[24],line[64];num(p,(unsigned long)pid);
    char *o=cat(line,p);cat(o,"\n");
    /* The parent moves back to the root: the child stays. */
    CHECK(4,put(V1_CPU "/cgroup.procs","0")==1 && put(V2 "/cgroup.procs","0")==1);
    if(!file_is(V1_CPU "/inh/cgroup.procs",line) || !file_is(V2 "/inh/cgroup.procs",line)) {
        char st[64];char *e=cat(st,"/proc/");e=num(e,(unsigned long)pid);cat(e,"/stat");
        observe("m3_08_fork",V1_CPU "/cgroup.procs");observe("m3_08_fork",V2 "/cgroup.procs");
        observe("m3_08_fork",st);
        observe("m3_08_fork",V1_CPU "/inh/cgroup.procs");observe("m3_08_fork",V2 "/inh/cgroup.procs");
    }
    CHECK(5,file_is(V1_CPU "/inh/cgroup.procs",line) && file_is(V2 "/inh/cgroup.procs",line));
    char self[64];o=cat(self,"/proc/");o=num(o,(unsigned long)pid);cat(o,"/cgroup");
    CHECK(6,file_has(self,"2:cpu:/inh\n") && file_has(self,"0::/inh\n"));
    CHECK(7,!release(fds,pid));
    /* A child that asks itself. */
    CHECK(8,put(V1_CPU "/inh/cgroup.procs","0")==1);
    pid=gfork();CHECK(9,pid>=0);
    if(!pid) die(file_has("/proc/self/cgroup","2:cpu:/inh\n")?0:1);
    CHECK(10,!child_code(pid));
    CHECK(11,put(V1_CPU "/cgroup.procs","0")==1 && !grmdir(V1_CPU "/inh") && !grmdir(V2 "/inh"));
    return 0;
}

/* Writes the kernel refuses leave the value as it was; good ones read back as the
 * kernel prints them. */
CASE(m3_08_invalid) {
    int r=setup();if(r) return r;
    r=mount_all();if(r) return r;
    CHECK(1,!gmkdir(V1_CPU "/c",0755) && !gmkdir(V1_SET "/c",0755) && !gmkdir(V1_MEM "/c",0755));
    CHECK(2,!gmkdir(V2 "/c",0755));
    /* cpu.shares: a number, clamped to [2, 262144]. */
    CHECK(3,put(V1_CPU "/c/cpu.shares","abc")==-EINVAL && file_is(V1_CPU "/c/cpu.shares","1024\n"));
    CHECK(4,put(V1_CPU "/c/cpu.shares","-1")==-EINVAL);
    CHECK(5,put(V1_CPU "/c/cpu.shares","1\n")==2 && file_is(V1_CPU "/c/cpu.shares","2\n"));
    CHECK(6,put(V1_CPU "/c/cpu.shares","512")==3 && file_is(V1_CPU "/c/cpu.shares","512\n"));
    /* cpuset: lists within the parent's; tasks need cpus and mems first. */
    CHECK(7,put(V1_SET "/c/cpus","999")==-EINVAL && put(V1_SET "/c/cpus","0-")==-EINVAL);
    CHECK(8,put(V1_SET "/c/mems","1")==-EINVAL);
    CHECK(9,put(V1_SET "/c/tasks","0")==-ENOSPC);
    CHECK(10,put(V1_SET "/c/cpus","0")==1 && put(V1_SET "/c/mems","0")==1);
    CHECK(11,file_is(V1_SET "/c/cpus","0\n") && file_is(V1_SET "/c/effective_mems","0\n"));
    CHECK(12,put(V1_SET "/c/tasks","0")==1 && file_has("/proc/self/cgroup","3:cpuset:/c\n"));
    CHECK(13,put(V1_SET "/c/cpus","\n")==-ENOSPC);               /* emptied with a task */
    CHECK(14,put(V1_SET "/cgroup.procs","0")==1);
    CHECK(15,put(V1_SET "/cpus","0")==-EACCES);                   /* the root's are the machine's */
    /* memory. */
    CHECK(16,put(V1_MEM "/c/memory.swappiness","201")==-EINVAL && file_is(V1_MEM "/c/memory.swappiness","60\n"));
    CHECK(17,put(V1_MEM "/c/memory.swappiness","100")==3 && file_is(V1_MEM "/c/memory.swappiness","100\n"));
    CHECK(18,put(V1_MEM "/c/memory.limit_in_bytes","1M")==2 && file_is(V1_MEM "/c/memory.limit_in_bytes","1048576\n"));
    CHECK(19,put(V1_MEM "/c/memory.limit_in_bytes","12x")==-EINVAL);
    CHECK(20,put(V1_MEM "/memory.limit_in_bytes","1M")==-EINVAL);  /* not on the root */
    CHECK(21,put(V1_MEM "/c/memory.oom_control","2")==-EINVAL);
    /* v2 freeze: 0 or 1, else ERANGE; garbage EINVAL. Frozen is what events says. */
    CHECK(22,put(V2 "/c/cgroup.freeze","2")==-ERANGE && put(V2 "/c/cgroup.freeze","x")==-EINVAL);
    CHECK(23,put(V2 "/c/cgroup.freeze","1")==1 && file_is(V2 "/c/cgroup.freeze","1\n"));
    CHECK(24,file_is(V2 "/c/cgroup.events","populated 0\nfrozen 1\n"));
    CHECK(25,!gmkdir(V2 "/c/d",0755) && file_is(V2 "/c/d/cgroup.events","populated 0\nfrozen 1\n"));
    CHECK(26,put(V2 "/c/cgroup.freeze","0")==1 && file_is(V2 "/c/d/cgroup.events","populated 0\nfrozen 0\n"));
    /* pids. */
    CHECK(27,put(V2 "/c/cgroup.procs","abc")==-EINVAL && put(V2 "/c/cgroup.procs","-3")==-EINVAL);
    CHECK(28,put(V2 "/c/cgroup.procs","999999")==-ESRCH);
    CHECK(29,put(V1_CPU "/c/cpu.stat_nope","1")==-ENOENT);
    CHECK(30,gopen(V1_MEM "/c/memory.usage_in_bytes",O_WRONLY)==-EACCES);
    CHECK(31,!grmdir(V2 "/c/d") && !grmdir(V2 "/c") && !grmdir(V1_CPU "/c") && !grmdir(V1_SET "/c") && !grmdir(V1_MEM "/c"));
    return 0;
}

/* -- the real init ------------------------------------------------------------------ */

static char boot_out[BOOT_CAP];
static long loader_path(char *out,size_t cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",out,cap-32);
    if(n<0) return n;
    while(n && out[n-1]!='/') n--;
    memcpy(out+n,"libapposloader.so",18);
    return 0;
}
struct run { size_t got; int status, killed, eof; uint64_t took_ns; };
static long run_boot(char *const *args,char *const *envp,const char *until,uint64_t limit,struct run *out) {
    static char loader[1024];
    char *argv[16];
    long r=loader_path(loader,sizeof(loader));if(r) return r;
    unsigned n=0;argv[n++]="/init";argv[n++]="@boot";
    while(*args && n<15) argv[n++]=*args++;
    argv[n]=0;
    int p[2];r=s2(pipe2,p,O_CLOEXEC);if(r) return r;
    long pid=forkproc();if(pid<0) return pid;
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *e2[32];unsigned en=0;if(envp) while(envp[en] && en<30) { e2[en]=envp[en];en++; } e2[en++]="APPOS_GUEST_DIR=systems/aosp34-arm64-r04";e2[en]=0;die((int)-s3(execve,loader,argv,e2));
    }
    s1(close,p[1]);
    out->got=0;out->killed=0;out->eof=0;
    uint64_t start=now(), deadline=start+limit;
    for(;;) {
        if(now()>=deadline) break;
        if(until && !out->killed && has(boot_out,out->got,until)) {
            s2(kill,pid,SIGKILL);out->killed=1;
            deadline=now()+SMALL_NS;
        }
        struct pollfd ready={p[0],POLLIN,0};
        struct timespec tick={0,100000000};
        if(s5(ppoll,&ready,1,&tick,0,0)<=0) continue;
        long k=s3(read,p[0],boot_out+out->got,BOOT_CAP-1-out->got);
        if(k==-EINTR) continue;
        if(k<=0) { out->eof=1;break; }
        out->got+=(size_t)k;
        if(out->got==BOOT_CAP-1) break;
    }
    out->took_ns=now()-start;
    boot_out[out->got]=0;
    s1(close,p[0]);
    if(!out->eof) s2(kill,pid,SIGKILL);
    long w;int status=0;
    do w=waitfor(pid,&status,0); while(w==-EINTR);
    out->status=status;
    return w==pid?0:w;
}
static const char *find(const char *t) {
    size_t len=slen(t);
    for(const char *s=boot_out;*s;s++) if(same(s,t,len)) return s;
    return 0;
}
static int before(const char *t,const char *end) {
    size_t len=slen(t);
    for(const char *s=boot_out;s<end;s++) if(same(s,t,len)) return 1;
    return 0;
}
static void note(const char *check,const struct run *x,const char *from,const char *extra) {
    char line[1900],*p=line;
    p=cat(p,"{\"check\":\"");p=cat(p,check);
    p=cat(p,"\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"status\":");
    p=num(p,(unsigned)x->status);
    p=cat(p,",\"ms\":");p=num(p,x->took_ns/1000000);
    p=cat(p,",\"rc\":\"");p=cat(p,extra);
    p=cat(p,"\",\"output\":\"");
    for(const unsigned char *s=(const unsigned char *)(from?from:boot_out);*s && p<line+1840;s++) {
        if(*s=='"' || *s=='\\') { *p++='\\';*p++=(char)*s; }
        else if(*s<32 || *s>126) *p++='.';
        else *p++=(char)*s;
    }
    p=cat(p,"\"}}\n");
    writeall(1,line,(size_t)(p-line));
}

/* /dev/cgroup_info/cgroup.rc as SetupCgroups wrote it, from the host side: /dev is a
 * tmpfs of the instance, systems/aosp34-arm64-r04/tmpfs/<service pid>/<n>/ under the App's files, and the
 * instance just ended leaves it until the next one starts. format::CgroupFile: version,
 * count, then per controller version, flags, name[16], path[32]. */
#define RC_ENTRY 56U
#define RC_MOUNTED 1U
static long rc_find(char *out,size_t cap,char *rc,size_t rcap) {
    static char d1[8192],d2[8192];
    long a=s3(openat,AT_FDCWD_,"systems/aosp34-arm64-r04/tmpfs",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(a<0) return a;
    long n=s3(getdents64,a,d1,sizeof(d1));
    long found=-ENOENT;
    for(long o=0;o<n && found<0;) {
        unsigned short len=*(unsigned short *)(d1+o+16);const char *name=d1+o+19;o+=len;
        if(name[0]<'0' || name[0]>'9') continue;
        char dir[256];char *e=cat(dir,"systems/aosp34-arm64-r04/tmpfs/");cat(e,name);
        long b=s3(openat,AT_FDCWD_,dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(b<0) continue;
        long m=s3(getdents64,b,d2,sizeof(d2));
        for(long q=0;q<m && found<0;) {
            unsigned short l2=*(unsigned short *)(d2+q+16);const char *sub=d2+q+19;q+=l2;
            if(sub[0]=='.') continue;
            char path[384];e=cat(path,dir);*e++='/';e=cat(e,sub);cat(e,"/cgroup_info/cgroup.rc");
            long f=s3(openat,AT_FDCWD_,path,O_RDONLY|O_CLOEXEC);
            if(f<0) continue;
            found=s3(read,f,rc,rcap);
            s1(close,f);
            size_t k=slen(path);if(k>=cap) k=cap-1;memcpy(out,path,k);out[k]=0;
        }
        s1(close,b);
    }
    s1(close,a);
    return found;
}

/* The real init with cgroups: SetupCgroups mounts every hierarchy of cgroups.json and
 * writes cgroup.rc, no service start fails to find its controllers, and M2-09's way to
 * servicemanager still holds. */
CASE(m3_08_boot) {
    if(on_x86()) return 0;
    struct run x;
    char *envp[]={"PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
                  "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",0};
    char *args[]={"/system/bin/init","selinux_setup",0};
    CHECK(1,!run_boot(args,envp,"servicemanager: Starting sm instance on /dev/binder",BOOT_NS,&x));
    const char *sm=find("servicemanager: Starting sm instance on /dev/binder");
    static char rc[4096];char where[384]="";
    long rn=rc_find(where,sizeof(where),rc,sizeof(rc));
    note("m3_08_boot",&x,sm,where);
    /* M2-09's markers, in order. */
    const char *policy=find("init: Loading SELinux policy\n");
    const char *second=find("init: init second stage started!\n");
    const char *start=find("init: starting service 'servicemanager'...\n");
    const char *started=find("init: ... started service 'servicemanager' has pid ");
    CHECK(2,policy!=0 && second>policy);
    CHECK(3,start!=0 && start>second && started>start);
    CHECK(4,sm!=0 && sm>started);
    /* Nothing on the way was fatal, and cgroups were there for everyone. */
    CHECK(5,!before("InitFatalReboot",sm) && !before("FATAL",sm) && !before("reboot,",sm));
    CHECK(6,!before("FindController",sm));
    CHECK(7,!before("Cgroups support in kernel is not enabled",sm));
    CHECK(8,!before("Failed to setup",sm) && !before("cgroup.rc",sm));
    CHECK(9,!before("createProcessGroup(",sm));
    /* cgroup.rc: six controllers (blkio, cgroup2, cpu, cpuset, freezer, memory), each
     * mounted. */
    CHECK(10,rn>=8);
    uint32_t version=*(uint32_t *)rc, count=*(uint32_t *)(rc+4);
    CHECK(11,version==1 && count>=6 && rn==(long)(8+count*RC_ENTRY));
    static const char *const names[]={"blkio","cgroup2","cpu","cpuset","freezer","memory"};
    for(unsigned i=0;i<6;i++) {
        int ok=0;
        for(uint32_t k=0;k<count;k++) {
            const char *e=rc+8+k*RC_ENTRY;
            uint32_t flags=*(uint32_t *)(e+4);
            if(same(e+8,names[i],slen(names[i])+1) && (flags&RC_MOUNTED)) ok=1;
        }
        CHECK(20+(int)i,ok);
    }
    CHECK(30,x.killed && x.eof && (x.status&127)==SIGKILL);
    return 0;
}
