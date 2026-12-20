/* Paired x86 service artifacts supplied by tools/x86-test.sh, as for M4-06. */
#include "sys.h"
#include "shim/proto.h"
#include "tests/runner.h"
#include <linux/poll.h>
#include <linux/wait.h>

static int readable(int fd) {
    struct pollfd p={fd,POLLIN,0};struct timespec timeout={2,0};
    long r;
    do { r=s5(ppoll,&p,1,&timeout,0,0); } while(r==-4);
    return r>0 && (p.revents&POLLIN);
}
static int contains(const char *s,size_t n,const char *want) {
    size_t len=slen(want);
    for(size_t i=0;i+len<=n;i++) {
        size_t j=0;while(j<len && s[i+j]==want[j]) j++;
        if(j==len) return 1;
    }
    return 0;
}
static struct appos_msg message(unsigned kind) {
    struct appos_msg m={0};
    m.magic=APPOS_PROTO_MAGIC;m.version=APPOS_PROTO_VERSION;m.kind=kind;
    return m;
}
static long send_message(int sock,const struct appos_msg *m,int fd) {
    union { unsigned long align; char bytes[24]; } c={0};
    struct iov i={(void *)m,sizeof(*m)};struct msg wire={0};
    wire.iov=&i;wire.iovlen=1;
    if(fd>=0) {
        struct cmsg *h=(struct cmsg *)c.bytes;h->len=20;h->level=1;h->type=1;
        memcpy(c.bytes+16,&fd,4);wire.control=&c;wire.controllen=sizeof(c.bytes);
    }
    return s3(sendmsg,sock,&wire,0);
}
static int receive(int fd,struct appos_msg *m,unsigned kind) {
    return readable(fd) && s3(read,fd,m,sizeof(*m))==sizeof(*m) &&
        m->magic==APPOS_PROTO_MAGIC && m->version==APPOS_PROTO_VERSION && m->kind==kind;
}
static int echo(int instance) {
    int control[2],channel[2];
    if(pair(control,SEQPACKET_)) return 10;
    if(pair(channel,SEQPACKET_)) { s1(close,control[0]);s1(close,control[1]);return 11; }
    int r=12;
    struct appos_msg m=message(APPOS_KIND_REG_PROCESS),ack;
    m.args[0]=s0(getpid);m.args[3]=s0(getppid);
    if(send_message(instance,&m,control[1])!=sizeof(m)) goto done;
    if(!receive(control[0],&ack,APPOS_KIND_ACK_PROCESS) || !ack.instance_gen || !ack.proc_gen) goto done;
    m=message(APPOS_KIND_REG_THREAD);
    m.instance_gen=ack.instance_gen;m.proc_gen=ack.proc_gen;
    m.guest_tid=(uint32_t)s0(gettid);m.args[0]=m.guest_tid;
    if(send_message(control[0],&m,channel[1])!=sizeof(m)) goto done;
    m.kind=APPOS_KIND_SYSCALL;m.seq=1;m.nr=APPOS_NR_TEST;
    m.args[0]=APPOS_TEST_ECHO;m.args[1]=0x123456789abcdefL;
    if(send_message(channel[0],&m,-1)!=sizeof(m)) goto done;
    struct appos_msg reply;
    if(receive(channel[0],&reply,APPOS_KIND_RESULT) && reply.seq==m.seq &&
       reply.instance_gen==m.instance_gen && reply.proc_gen==m.proc_gen &&
       reply.guest_tid==m.guest_tid && reply.args[0]==m.args[1]) r=0;
done:
    s1(close,channel[0]);s1(close,channel[1]);s1(close,control[0]);s1(close,control[1]);
    return r;
}
static int probe(const char *service,int debug) {
    int sock[2],p[2];
    if(pair(sock,SEQPACKET_)) return 90;
    if(s2(pipe2,p,O_CLOEXEC)) { s1(close,sock[0]);s1(close,sock[1]);return 91; }
    long pid=forkproc();
    if(!pid) {
        s3(dup3,p[1],1,0);s3(dup3,p[1],2,0);
        long fd=s3(fcntl,sock[1],F_DUPFD,16);
        s1(close,p[0]);s1(close,p[1]);s1(close,sock[0]);s1(close,sock[1]);
        if(fd<0 || s3(dup3,fd,3,0)<0) die(126);
        s1(close,fd);
        const unsigned long none=0;s4(rt_sigprocmask,SIG_SETMASK,&none,0,8);
        char *argv[]={(char *)service,"--instance-fd=3","--test-ops",0};char *envp[]={"APPOS_GUEST_DIR=systems/aosp34-arm64-r04",0};
        s3(execve,service,argv,envp);die(127);
    }
    s1(close,p[1]);s1(close,sock[1]);
    int r=92,reaped=0,status=0;
    if(pid>0) {
        if(debug) r=echo(sock[0]);
        else {
            /* Keep a valid peer open until the exit is observed. Acceptance of
             * the flag would enter the service loop and hit this deadline. */
            uint64_t end=now()+2000000000ULL;
            while(now()<end) {
                long w=waitfor(pid,&status,WNOHANG);
                if(w==pid) { reaped=1;break; }
                if(w<0 && w!=-4) break;
                pause_ns(10000000);
            }
            char out[4096];long n=readable(p[0])?s3(read,p[0],out,sizeof(out)):0;
            r=reaped && (status&127)==0 && (status>>8)==2 && n>0 &&
                contains(out,(size_t)n,"appos-kernel: unknown argument --test-ops")?0:1;
        }
        if(!reaped) {
            s2(kill,pid,SIGKILL);
            long w;do { w=waitfor(pid,&status,0); } while(w==-4);
            if(w!=pid) r=93;
        }
    }
    s1(close,sock[0]);s1(close,p[0]);
    return r;
}

CASE(m5_04_testops) {
    (void)boot;
#if defined(__x86_64__)
    int release=probe("/appos/release/libapposkernel.so",0);
    int debug=probe("/appos/libapposkernel.so",1);
    if(release) return release;
    return debug;
#else
    const char line[]="{\"check\":\"m5_04_testops\",\"case\":\"observed\",\"result\":\"info\",\"detail\":{\"x86_only\":1}}\n";
    writeall(1,line,sizeof(line)-1);return 0;
#endif
}
