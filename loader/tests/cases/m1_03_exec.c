/* Exec stages run in place: the inherited filter must see the rebuilt handler,
 * or kill the no-handler control. All trapped calls use anonymous RX code. */
#include "shim/shim.h"
#include "tests/runner.h"
#include <linux/wait.h>

static const unsigned nrs[]={__NR_getppid};
static const struct shim_config cfg={nrs,1};

static long sum_args(struct shim_call *call) { return call->args[0]+call->args[1]; }

static long block_sigsys(void) {
    unsigned long mask=1UL<<(SIGSYS-1);
    return s4(rt_sigprocmask,SIG_BLOCK,&mask,0,8);
}

static long self_path(char *path, unsigned cap) {
    long n=s4(readlinkat,AT_FDCWD_,"/proc/self/exe",path,cap-1);
    if(n<0) return n;
    if((unsigned long)n>=cap-1) return -ENAMETOOLONG;
    path[n]=0;
    return 0;
}

/* Return a wait status, or a negative errno (including a killed timeout). */
static long spawn_stage(const char *name, int use_marker, int block_before_exec,
                        const struct boot_info *boot) {
    char self[4096];
    long r=self_path(self,sizeof(self));
    if(r) return r;
    long pid=forkproc();
    if(pid<0) return pid;
    if(!pid) {
        if(shim_install(&cfg)) die(101);
        if(block_before_exec && block_sigsys()) die(102);
        unsigned count=0;
        while(boot->envp[count]) count++;
        char *env[count+2];
        if(use_marker && shim_build_exec_env(env,count+2,boot->envp)<0) die(103);
        char *args[]={"/init",(char *)name,0};
        s3(execve,self,args,use_marker?env:boot->envp);
        die(104);
    }
    uint64_t deadline=now()+30000000000ULL;
    int status=0;
    for(;;) {
        r=waitfor(pid,&status,WNOHANG);
        if(r==pid) return status;
        if(r<0 && r!=-EINTR) return r;
        if(now()>=deadline) {
            s2(kill,pid,SIGKILL);
            do { r=waitfor(pid,&status,0); } while(r==-EINTR);
            return -ETIMEDOUT;
        }
        pause_ns(10000000);
    }
}

CASE(stage_m1_03_rearm) {
    if(shim_boot(&cfg,boot->envp)) return 1;
    for(char **e=boot->envp;*e;e++) if(equal(*e,SHIM_ARMED_ENV)) return 2;
    if(shim_set_fast(__NR_getppid,sum_args)) return 3;
    foreign_fn foreign=foreign_page();
    if(!foreign) return 4;
    if(foreign(__NR_getppid,0x10,0x20)!=0x30) return 5;
    if(shim_stats.traps!=1) return 6;
    if(foreign(__NR_getpid,0,0)!=s0(getpid)) return 7;
    return 0;
}

CASE(stage_m1_03_noarm) {
    (void)boot;
    foreign_fn foreign=foreign_page();
    if(!foreign) return 1;
    foreign(__NR_getppid,0,0);
    die(3);
}

CASE(stage_m1_03_blocked) {
    unsigned long inherited=0;
    if(s4(rt_sigprocmask,SIG_BLOCK,0,&inherited,8)) return 1;
    if(!(inherited&(1UL<<(SIGSYS-1)))) return 2;
    if(block_sigsys()) return 3;
    if(shim_boot(&cfg,boot->envp)) return 4;
    if(shim_set_fast(__NR_getppid,sum_args)) return 5;
    foreign_fn foreign=foreign_page();
    if(!foreign) return 6;
    return foreign(__NR_getppid,1,2)==3?0:7;
}

CASE(m1_03_exec_rearm) {
    long status=spawn_stage("stage_m1_03_rearm",1,0,boot);
    return status==0?0:1;
}

CASE(m1_03_exec_no_handler_killed) {
    long status=spawn_stage("stage_m1_03_noarm",1,0,boot);
    return status>=0 && (status&127)==31?0:1;
}

CASE(m1_03_exec_inherited_mask) {
    long status=spawn_stage("stage_m1_03_blocked",1,1,boot);
    return status==0?0:1;
}

CASE(m1_03_build_env) {
    (void)boot;
    char *plain[]={"A=1","APPOS_SHIM_ARMED=10","B=2",0};
    char *marked[]={"A=1",SHIM_ARMED_ENV,"B=2",0};
    char *out[5];
    if(shim_build_exec_env(out,5,plain)!=4) return 1;
    for(unsigned i=0;i<3;i++) if(out[i]!=plain[i]) return 2;
    if(!equal(out[3],SHIM_ARMED_ENV) || out[4]) return 3;
    if(shim_build_exec_env(out,4,marked)!=3) return 4;
    for(unsigned i=0;i<4;i++) if(out[i]!=marked[i]) return 5;
    if(shim_build_exec_env(out,4,plain)!=-E2BIG) return 6;
    if(shim_build_exec_env(out,3,marked)!=-E2BIG) return 7;
    if(shim_build_exec_env(out,0,plain)!=-E2BIG) return 8;
    return 0;
}

CASE(m1_03_two_args) {
    (void)boot;
    if(shim_install(&cfg)) return 1;
    if(shim_set_fast(__NR_getppid,sum_args)) return 2;
    foreign_fn foreign=foreign_page();
    if(!foreign) return 3;
    if(foreign(__NR_getppid,0x10,0x20)!=0x30) return 4;
    return shim_stats.traps==1?0:5;
}

CASE(m1_03_boot_env) {
    (void)boot;
    char *env[]={SHIM_ARMED_ENV,"A=1",SHIM_ARMED_ENV,"APPOS_SHIM_ARMED=10",
                 "B=2",SHIM_ARMED_ENV,0};
    /* This config would fail installation: a marker must select only arm. */
    const struct shim_config invalid={0,SHIM_MAX_TRAP_NRS+1};
    if(shim_boot(&invalid,env)) return 1;
    if(!equal(env[0],"A=1") || !equal(env[1],"APPOS_SHIM_ARMED=10") ||
       !equal(env[2],"B=2") || env[3]) return 2;
    /* With all exact markers removed, boot must now install the filter. */
    if(shim_boot(&cfg,env)) return 3;
    if(shim_set_fast(__NR_getppid,sum_args)) return 4;
    foreign_fn foreign=foreign_page();
    if(!foreign) return 5;
    if(foreign(__NR_getppid,4,5)!=9) return 6;
    return shim_stats.traps==1?0:7;
}
