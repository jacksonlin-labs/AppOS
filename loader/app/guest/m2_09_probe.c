/* M2-09 probe: a guest of an instance booted with @boot, run as /metadata/appos/m2_09_probe.
 * One line per answer on stdout; the instance's console shares the pipe. */
#include <errno.h>
#include <linux/capability.h>
#include <linux/netlink.h>
#include <linux/reboot.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Drop one capability from the effective set of this process. */
static int drop(int cap) {
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2];
    if(syscall(SYS_capget,&h,d)) return -1;
    d[cap/32].effective&=~(1U<<(cap%32));
    return (int)syscall(SYS_capset,&h,d);
}

static long sys_reboot(unsigned m1, unsigned m2, unsigned cmd, const char *arg) {
    long r=syscall(SYS_reboot,m1,m2,cmd,arg);
    return r?-errno:0;
}

static void uevent(void) {
    int s=socket(PF_NETLINK,SOCK_DGRAM|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT);
    printf("uevent socket=%d errno=%d\n",s<0?s:0,s<0?errno:0);
    if(s<0) return;
    int buf=16*1024*1024, back=0, on=1;
    socklen_t len=sizeof(back);
    int r=setsockopt(s,SOL_SOCKET,SO_RCVBUF,&buf,sizeof(buf));
    printf("uevent rcvbuf=%d errno=%d\n",r,r?errno:0);
    r=getsockopt(s,SOL_SOCKET,SO_RCVBUF,&back,&len);
    printf("uevent readback=%d positive=%d\n",r,back>0);
    r=setsockopt(s,SOL_SOCKET,SO_RCVBUFFORCE,&buf,sizeof(buf));
    printf("uevent force=%d errno=%d\n",r,r?errno:0);
    r=setsockopt(s,SOL_SOCKET,SO_PASSCRED,&on,sizeof(on));
    printf("uevent passcred=%d errno=%d\n",r,r?errno:0);
    struct sockaddr_nl a;
    memset(&a,0,sizeof(a)); a.nl_family=AF_NETLINK; a.nl_groups=0xffffffff;
    r=bind(s,(struct sockaddr *)&a,sizeof(a));
    printf("uevent bind=%d errno=%d\n",r,r?errno:0);
    char b[64];
    r=(int)recv(s,b,sizeof(b),MSG_DONTWAIT);
    printf("uevent recv=%d errno=%d\n",r,r<0?errno:0);
    struct pollfd p={s,POLLIN,0};
    printf("uevent poll=%d\n",poll(&p,1,100));
    int bad=socket(PF_NETLINK,SOCK_STREAM,NETLINK_KOBJECT_UEVENT);
    printf("uevent stream=%d errno=%d\n",bad<0?bad:0,bad<0?errno:0);
    pid_t pid=fork();
    if(!pid) {
        drop(CAP_NET_ADMIN);
        int f=setsockopt(s,SOL_SOCKET,SO_RCVBUFFORCE,&buf,sizeof(buf));
        printf("uevent force-nocap=%d errno=%d\n",f,f?errno:0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid,0,0);
}

static void power(void) {
    fflush(stdout);
    pid_t pid=fork();
    if(!pid) {
        drop(CAP_SYS_BOOT);
        printf("reboot nocap=%ld\n",sys_reboot(LINUX_REBOOT_MAGIC1,LINUX_REBOOT_MAGIC2,LINUX_REBOOT_CMD_POWER_OFF,0));
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid,0,0);
    printf("reboot badmagic=%ld\n",sys_reboot(1,LINUX_REBOOT_MAGIC2,LINUX_REBOOT_CMD_POWER_OFF,0));
    printf("reboot badcmd=%ld\n",sys_reboot(LINUX_REBOOT_MAGIC1,LINUX_REBOOT_MAGIC2,0x12345,0));
    printf("reboot cadoff=%ld\n",sys_reboot(LINUX_REBOOT_MAGIC1,LINUX_REBOOT_MAGIC2C,LINUX_REBOOT_CMD_CAD_OFF,0));
    fflush(stdout);
    /* A child that would outlive us if the machine did not stop. */
    if(!fork()) { sleep(60); _exit(0); }
    sys_reboot(LINUX_REBOOT_MAGIC1,LINUX_REBOOT_MAGIC2,LINUX_REBOOT_CMD_RESTART2,"m209");
    printf("reboot returned\n");
}

/* init exits and leaves processes behind, holding the pipe: a child, and a grandchild
 * whose own parent died first, so it belongs to no guest when init goes. Neither ever
 * calls into the instance. */
static void orphan(void) {
    if(!fork()) { sleep(60); _exit(0); }
    pid_t a=fork();
    if(!a) {
        if(!fork()) { sleep(60); _exit(0); }
        _exit(0);
    }
    waitpid(a,0,0);
    printf("orphan parent exits\n");
}

int main(int argc, char **argv) {
    setvbuf(stdout,0,_IOLBF,0);
    for(int i=1;i<argc;i++) {
        if(!strcmp(argv[i],"uevent")) uevent();
        if(!strcmp(argv[i],"reboot")) power();
        if(!strcmp(argv[i],"orphan")) orphan();
    }
    printf("probe done\n");
    return 0;
}
