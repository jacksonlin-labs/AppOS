#ifndef BINDER_BD_H
#define BINDER_BD_H
#include "sc.h"
#include <linux/android/binder.h>
#include <linux/android/binderfs.h>
struct bd {
    int fd, quiet;
    unsigned char *map;
    size_t size;
    unsigned char write[4096], read[4096];
    size_t wn;
    struct binder_write_read bwr;
    struct binder_transaction_data tx;
    unsigned txcmd, codes[64], nc, refs;
    struct binder_ptr_cookie ref[32];
    unsigned refcmd[32];
};
struct bd_payload { uint64_t word; struct flat_binder_object obj[3]; };
void bd_open(struct bd *,int);
long bd_mmap(struct bd *,size_t,int);
long bd_ioctl(struct bd *,unsigned,void *);
void bd_cmd(struct bd *,unsigned,const void *);
void bd_u32(struct bd *,unsigned,uint32_t);
void bd_ptr(struct bd *,unsigned,uint64_t);
void bd_pc(struct bd *,unsigned,uint64_t,uint64_t);
void bd_hc(struct bd *,unsigned,uint32_t,uint64_t);
void bd_tx(struct bd *,unsigned,uint32_t,uint32_t,uint32_t,const void *,size_t,const binder_size_t *,size_t);
void bd_tx_sg(struct bd *,unsigned,uint32_t,uint32_t,uint32_t,const void *,size_t,const binder_size_t *,size_t,size_t);
void bd_send(struct bd *,unsigned,uint32_t,uint32_t,uint32_t,uint64_t);
long bd_rw(struct bd *,size_t);
long bd_repeat(struct bd *);
void bd_ack(struct bd *);
void bd_free(struct bd *,uint64_t);
int bd_has(struct bd *,unsigned);
int bd_recv(struct bd *);
void bd_init(struct bd *,int,int);
void bd_manager(struct bd *,unsigned);
void bd_reply(struct bd *,uint64_t);
void bd_close(struct bd *);
const char *bd_handle(uint32_t);
const char *bd_buffer(struct bd *,uint64_t);
int bd_inside(struct bd *,uint64_t,size_t);
#endif
