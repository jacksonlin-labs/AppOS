/* bpf(2) (M3-01): the instance's maps, programs and BTF are the service's (proto.h, bpf).
 * Every command goes there as it is; only OBJ_PIN and OBJ_GET name a path, which is walked
 * here like any other path call, so the service is handed host text or the walk's error.
 * A command that makes an fd comes back as a node to open, the way cgroupfs files do. */
#include "shim/internal.h"

#define BPF_OBJ_PIN_ 6L
#define BPF_OBJ_GET_ 7L
#define BPF_F_RDONLY_ (1U<<3)
#define BPF_F_WRONLY_ (1U<<4)

static long sys_bpf(struct shim_call *c) {
    long cmd=(long)(uint32_t)c->args[0];
    long attr=c->args[1];
    unsigned long size=(uint32_t)c->args[2];
    long args[6]={cmd,attr,(long)size,0,0,0};
    struct view_path v;
    struct appos_meta m={0};
    /* Past a page the service says E2BIG before anything reads the attr. */
    if((cmd==BPF_OBJ_PIN_ || cmd==BPF_OBJ_GET_) && size<=PAGE) {
        uint64_t f[2]={0,0};                  /* pathname; bpf_fd | file_flags<<32 */
        size_t n=size<sizeof(f)?size:sizeof(f);
        if(n && shim_guest_read(f,attr,n)) return -EFAULT;
        uint32_t flags=(uint32_t)(f[1]>>32);
        unsigned want=flags&BPF_F_RDONLY_?4U:flags&BPF_F_WRONLY_?2U:6U;
        long r=cmd==BPF_OBJ_PIN_?shim_fs_bpf_pin(c,(long)f[0],&v,&m):shim_fs_bpf_get(c,(long)f[0],want,&v);
        if(r) args[4]=r<0?r:-EINVAL;
        else { args[3]=(long)v.text; args[4]=(long)v.text_len; args[5]=(long)&m; }
    }
    struct shim_reply reply={.send_fd=-1,.recv_fd=-1};
    long r=shim_service_request(c,APPOS_NR_BPF,args,&reply);
    if(r!=APPOS_BPF_OPEN) return r;
    struct appos_vnode node;
    long id=reply.args[0];
    return shim_vfd_node_copy((unsigned)id,&node)?shim_vfd_open(c,id,&node,reply.args[1]):-ENXIO;
}

void shim_bpf_arm(void) {
    shim_set_fast(__NR_bpf,sys_bpf);
}
