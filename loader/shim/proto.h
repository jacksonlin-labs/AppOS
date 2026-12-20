/* Wire protocol between the shim and appos-kernel. This header is the source of
 * truth; ukernel/proto mirrors it and its tests parse this file to prove the two
 * agree. Only fixed-width integers, so it builds in freestanding C.
 *
 * Three levels of AF_UNIX SOCK_SEQPACKET socket, never a filesystem path:
 *
 *   instance  one pair per instance, created before the first guest process.
 *             Every guest process inherits the client end at SHIM_FD_INSTANCE,
 *             across fork and exec. Clients only send on it (REG_PROCESS), so
 *             sharing it is safe: datagrams are atomic. EOF at the service means
 *             every guest process is gone, and the service exits.
 *   control   one pair per guest process, made by that process and handed over
 *             in REG_PROCESS. ACK_PROCESS comes back on it, after that clients
 *             only send REG_THREAD and REG_WATCH. EOF at the service means the
 *             process is gone.
 *   watch     one pair per guest process, handed over in REG_WATCH. Nothing is
 *             ever sent on it. The client end is O_ASYNC, so the service's death
 *             reaches a process that is not talking to it (shim.h). It cannot be
 *             the control socket: the kernel queues a datagram before it wakes the
 *             reader, so a client can take ACK_PROCESS, switch O_ASYNC on, and then
 *             get that datagram's POLL_IN, which would interrupt a guest call.
 *   channel   one pair per guest thread, made on its first forward and handed
 *             over in REG_THREAD. Everything else below runs here, one call at
 *             a time, so a blocked call holds up only its own thread.
 *
 * Every datagram starts with struct appos_msg. Kinds:
 *
 *   client -> service
 *   REG_PROCESS  instance, one fd (SCM_RIGHTS): the service's control end.
 *                flags: APPOS_REG_VFORK. args[0] host pid, args[1] parent proc_gen,
 *                args[2] the caller's cred id, args[3] host parent pid.
 *   REG_THREAD   control, one fd: the service's channel end. guest_tid names it;
 *                args[0] host tid, args[1] its cred id. No ack: the first call may
 *                follow at once, and a refused channel is closed, which reads as EOF.
 *   REG_WATCH    control, one fd: the service's watch end, held until the client's
 *                end is gone, whenever the control socket ended. No ack.
 *   SYSCALL      channel. nr and args as trapped. seq grows per thread. flags:
 *                APPOS_CALL_PRELOAD, guest memory sent ahead (below, Preload).
 *   CANCEL       channel, after a signal interrupted the wait for seq. The reply
 *                still comes, carrying a restart code or a real result, and the
 *                client keeps serving MEM_* until it does. Late cancels are ignored.
 *   MEM_DATA     channel, answers MEM_READ and MEM_READV. args[0] 0 with exactly the
 *                bytes asked for after the header, or -EFAULT with none.
 *   MEM_STATUS   channel, answers MEM_WRITE and MEM_WRITEV. args[0] 0 or -EFAULT.
 *
 *   service -> client
 *   ACK_PROCESS  control. instance_gen and proc_gen for the client to adopt. args[0]
 *                host pid of the instance's init, args[1..2] its RLIMIT_NOFILE view,
 *                args[3] its mount namespace's slot. flags: APPOS_ACK_KNOWN. With APPOS_REG_WANT_SHM the next datagram is
 *                a raw struct appos_cred, this process's identity.
 *   RESULT       channel, ends seq. args[0] is the return value. It may be a
 *                kernel restart code (APPOS_ERESTART*): the shim turns it into a
 *                restart or -EINTR by the signal that interrupted the call.
 *   MEM_READ     channel, during seq. args[0] guest address, args[1] length.
 *   MEM_WRITE    channel, during seq, same args. The next datagram is the raw
 *                bytes, with no header. The client answers MEM_STATUS.
 *   MEM_READV    channel, during seq. Up to three ranges, args[2i] address and
 *                args[2i+1] length (0: unused), at most MEM_CHUNK in all. MEM_DATA has
 *                them back to back, or -EFAULT if any range is bad.
 *   MEM_WRITEV   channel, during seq, ranges as MEM_READV. The next datagram is their
 *                bytes back to back. Stored in order: on -EFAULT the ranges before the
 *                bad one are written, part of it may be, and none after it.
 *
 * Generations. instance_gen is chosen by the service at start and never 0.
 * proc_gen is assigned per REG_PROCESS, grows, and is never reused; a fork child
 * gets a new one before it returns to the guest. A channel is bound to the
 * (instance_gen, proc_gen, guest_tid) of its REG_THREAD: a client request that
 * differs is refused with RESULT args[0]=-ESTALE and the bound generations,
 * and a client reply that differs in any of them or in seq is dropped.
 *
 * Guest pointers never reach the service as memory: it asks with MEM_*, the shim
 * hands the guest address straight to sendmsg/recv, and a bad one comes back as
 * -EFAULT from the kernel, not as a fault in the shim. Short reads and writes are
 * the service's to build from page-sized retries. A vectored MEM_* is one trip for
 * what would be several; when it fails the service redoes the ranges one by one,
 * which finds the bad one and leaves memory as the single calls would have.
 *
 * Preload (M3-16). A call whose first reads the shim can predict sends them with the
 * request: SYSCALL with APPOS_CALL_PRELOAD has after the header a uint64_t count (at
 * most APPOS_PRELOAD_SEGS), that many struct appos_preload, then their bytes back to
 * back, at most APPOS_PRELOAD_CAP in all. They are the guest's memory as of the trap,
 * which is a moment inside the call, so the service reads from them instead of asking
 * until it first writes guest memory; past their end it asks as usual. A range the
 * shim cannot read is simply left out. Today only Binder's BINDER_WRITE_READ is
 * preloaded: its binder_write_read and the unconsumed part of the write buffer.
 *
 * Identity (M2-14). A guest id is its host id, except that init's host pid and 1 trade
 * places: shim_id_h2g, shim_id_g2h. So a clone needs no trip here, a pid stays valid in
 * every call the kernel answers, and only pid 1 ever needs rewriting. What the service
 * keeps by host pid is what the kernel cannot know: credentials, and which pids are
 * guests at all. A Cred is immutable and interned, its id names it on the wire, and a
 * thread carries the id it runs under in the snapshot below, which is how a thread the
 * service has never heard of inherits the right one. Calls:
 *
 *   CRED       args[0] the guest nr (or APPOS_CRED_*), args[1..4] its arguments,
 *              args[5] where to store the caller's new struct appos_cred.
 *   ID_QUERY   host pid, and optionally addr, size; args[3] APPOS_ID_PEER when the pid is
 *              a unix socket's peer (SO_PEERCRED, SO_PEERSEC). 0 and RESULT args[1]
 *              ruid|euid<<32, args[2] rgid|egid<<32, args[3] the length of its current
 *              context with the NUL, stored at addr when size holds it; or -ESRCH for a
 *              process that was never a guest. M4-02: as a peer, and only then, the
 *              service itself answers as the host's adb shell (it sets sys.powerctl on
 *              init's property socket); it is never a guest otherwise.
 *   ID_SIGNAL  APPOS_SIGNAL_* target kind, host id, signal: may the caller send it?
 *   ID_LIST    addr, cap, signal: host pids kill(-1) reaches, as ints. The count, with
 *              RESULT args[1] the number of processes it could see at all.
 *   ID_WAIT    seen, ms. Sleeps until the child-exit counter differs from seen, or ms
 *              pass, and returns it. A child's end reaches the service a moment
 *              before wait4 can see it, so the caller retries on a short timer.
 *   ID_NOFILE  host pid or 0, set, cur, max. RESULT args[1..2] the value before.
 *   ID_EXEC    the cred id an exec about to run is made under, and the file it runs:
 *              st_mode, then the owner as the guest sees it. A set-id bit changes what
 *              the new image gets.
 *   ID_PROC    host pid, host tid or 0, APPOS_PROC_*: the guest's text of that file as
 *              of now, in a sealed memfd (APPOS_RESULT_FD). A virtual node could not be
 *              this: a shell moves what it opened to fd 0 or 1, past where a SYNC node
 *              answers, and a socket has no offset for the rest of the world. Except
 *              PROC_MOUNTS and PROC_MOUNTINFO: those must poll (init's MountHandler puts
 *              one in its epoll set), so RESULT args[0] is a one-open SYNC node, no fd.
 *              PROC_STATUS of the calling thread: args[3] 1 and args[4] the guest's
 *              signal mask, which SigBlk shows (the host's is the handler's then).
 *
 * Exec: the control socket closes with the old image, the process record stays by host
 * pid, and the new image's REG_PROCESS with no parent picks it up: args[4] is the
 * proc_gen it replaces, if it came through a guest exec. Its ack says KNOWN.
 *
 * Virtual fds (M2-15). An open file of a virtual node is one object in the service
 * and one socket end in the guest, its placeholder. Everything the kernel does for
 * a file then holds by itself: dup, fork, SCM_RIGHTS and exec keep the socket, close
 * of the last reference is EOF at the service, epoll sees it, and O_CLOEXEC and
 * O_NONBLOCK sit where they always do. Identity is (st_dev,st_ino) of the socket,
 * unique per open, never the fd number and never an anon_inode (M0-09: eventfds
 * share one). The object behind it is ref = id<<32 | gen; gen tells a reused key or
 * id from the old object, and a stale ref is answered -ESTALE. Calls that take an
 * fd reach the service as a private nr with the ref as args[0]:
 *
 *   VFD_OPEN   node, open flags, st_dev, st_ino of the guest end. The service's end
 *              comes with it (SCM_RIGHTS). The slot is published before RESULT.
 *   VFD_IOCTL  ref, cmd, arg, file status flags (F_SETFL stays on the placeholder,
 *              and a device like binder has to see O_NONBLOCK)
 *   VFD_READ   ref, addr, len, pos; pos -1 is the file offset, which lives in the
 *   VFD_WRITE  object, so it is shared exactly as far as the open file is.
 *   VFD_READV  ref, iov, iovcnt, pos
 *   VFD_WRITEV
 *   VFD_LSEEK  ref, offset, whence
 *   VFD_MMAP   ref, len, prot, flags, offset. RESULT carries a memfd (APPOS_RESULT_FD)
 *              with args[1..3] the offset, prot and flags to map it with.
 *   VFD_MAPPED ref, addr. Where that mapping landed, sent once it exists if RESULT
 *              asked with APPOS_RESULT_NOTIFY. Binder has to hand out addresses in it.
 *   VFD_GETDENTS ref, addr, size. A virtual directory; the position is the file offset.
 *
 * A mapping whose RESULT has APPOS_RESULT_DONTFORK must get MADV_DONTFORK after
 * mmap succeeds, so fork does not inherit it (VM_DONTCOPY). Read-only semantics for
 * Binder receive areas come from the memfd's F_SEAL_FUTURE_WRITE: the service creates
 * its shared writable mapping before sealing, then sends the fd. The seal prevents
 * new shared writable mappings and mprotect/pkey_mprotect from adding PROT_WRITE.
 * See dev/change-requests/M2-11-1.md; the shim only applies MADV_DONTFORK.
 *
 * While a call is running the service can also move fds, as Binder fd objects need:
 *   FD_GET     guest fd. FD_DATA answers: args[0] 0 with the file in SCM_RIGHTS, or an
 *              errno. O_PATH and the reserved range are -EBADF, as for a kernel's fget.
 *   FD_PUT     then one more datagram with the file in SCM_RIGHTS. MEM_STATUS answers:
 *              args[0] the new guest fd, close-on-exec, or an errno. Two steps so that
 *              the shim can hold the fd lock across the receive.
 *   FD_CLOSE   guest fd. MEM_STATUS answers with close's result.
 *
 * RESULT.flags: APPOS_RESULT_FD, one fd in SCM_RIGHTS. APPOS_RESULT_DRAIN, args[1]
 * bytes to take off the placeholder, which is how a level the service raised by
 * sending a byte comes down without the guest reading it.
 *
 * Views (M2-05). What a guest path names depends on the process's mount namespace, and
 * a boot makes hundreds of thousands of path calls, so the walk runs in the shim against
 * the shared region and the service hears only what changes the view (shim/view.c):
 *
 *   MNT_MOUNT    text, text size, the guest's source pointer, fstype pointer, flags, data
 *                pointer. text is the walked target, NUL, the walked source, NUL.
 *   MNT_UMOUNT   walked target, its length, flags.
 *   VIEW_DIR     tree key, key length, guest path, path length, mount id. 0 and RESULT
 *                args[1] the node of this open: an image directory has no host file to
 *                be, so it is a node nobody can look up, and it goes with its one open file.
 *   VIEW_DEVICE  rdev. The node of a device with that number, as RESULT args[1].
 *   NS_UNSHARE   the caller moves to a copy of its namespace. The result is its slot.
 *   NS_OPEN      host pid, query. Without query: 0 and RESULT args[1] a node standing for
 *                that process's namespace. With it: its nsfs inode number.
 *   NS_SET       a node from NS_OPEN. The caller moves there. The result is its slot.
 *
 * A namespace is a slot in the region; ACK_PROCESS args[3] says which is this process's.
 * The service writes a slot whole under its seqlock and only ever from a table's visible
 * rows: one row per target, so a walk asks one question per path component, by hash,
 * and a mount hidden by a later one is simply not there. Backing:
 *
 *   ROW_PASS   host paths as they are, back + rest, walked lexically: /proc, /sys, and
 *              with no image the whole root, which is what tests run on.
 *   ROW_HOST   a host directory holding a guest tree. Links are the guest's to resolve,
 *              so a link never reaches the host's root.
 *   ROW_TREE   the image at tree key back. ROW_F_PAYLOAD for an APEX payload, whose keys
 *              the index marks, so the image's own /apex stays empty.
 *   ROW_NODES  only nodes exist: what is not a node is ENOENT, never the host's.
 *
 * Who a file in a ROW_HOST directory belongs to, its mode and what kind of file it says
 * it is live in the file itself, as the xattr APPOS_META_XATTR holding struct appos_meta:
 * the host has one uid to give, and an xattr goes wherever the file goes, through rename
 * and link and across restarts, with no table to keep in step. The host's mode bits are
 * the App's own, 0600 or 0700. A guest's xattr NAME is APPOS_XATTR_PREFIX NAME. The kernel
 * allows user xattrs only on files and directories, so a link, a FIFO or a socket has
 * no meta and shows as root's, with its host mode.
 *
 * The image index is written once, before index_ready goes up, and never changes, so
 * reading it takes no lock. Entries by FNV-1a 32 of the key, linear probe, 0 ends a probe,
 * a value is entry index + 1. The blob table finds the first entry of a content hash by
 * its first four bytes, which is how a blob fd of unknown origin gets a stat.
 *
 * The shared region is one memfd, made by the service and mapped read-only by every
 * guest. It comes with ACK_PROCESS when REG_PROCESS asks with APPOS_REG_WANT_SHM. The
 * lookups a syscall needs (is this path a node, is this fd virtual) run in the trap
 * handler against it and cost no round trip. The service is the only writer. Each
 * table has a seqlock: a reader that saw seq odd, or changed by the end of its probe,
 * starts over. Slots are open-addressed by linear probe from a hash of the key, ino 0
 * marks an empty one, and removal shifts later entries back, so a probe ends at the
 * first empty slot and a miss stays short however many objects have come and gone.
 * Nodes keep their index for life, so a slot can name one; a removed node is a
 * tombstone (state 2) that probes walk over and inserts reuse.
 *
 *   slot index  SLOT_MUL * (ino ^ rotl64(dev,32)) >> (64 - log2 SLOT_CAP)
 *   node index  FNV-1a 32 of the path, & (NODE_CAP-1)
 */
#ifndef APPOS_SHIM_PROTO_H
#define APPOS_SHIM_PROTO_H
#include <stdint.h>

#define APPOS_PROTO_MAGIC 0x31504141U      /* "AAP1" little-endian */
#define APPOS_PROTO_VERSION 2U             /* 2: M3-16, MEM_READV/WRITEV and preload */
#define APPOS_MSG_SIZE 88U
#define APPOS_MEM_CHUNK 65536U             /* longest MEM_* transfer */

#define APPOS_KIND_REG_PROCESS 1U
#define APPOS_KIND_REG_THREAD 2U
#define APPOS_KIND_SYSCALL 3U
#define APPOS_KIND_CANCEL 4U
#define APPOS_KIND_MEM_DATA 5U
#define APPOS_KIND_MEM_STATUS 6U
#define APPOS_KIND_FD_DATA 7U
#define APPOS_KIND_REG_WATCH 8U
#define APPOS_KIND_ACK_PROCESS 16U
#define APPOS_KIND_RESULT 17U
#define APPOS_KIND_MEM_READ 18U
#define APPOS_KIND_MEM_WRITE 19U
#define APPOS_KIND_FD_GET 20U
#define APPOS_KIND_FD_PUT 21U
#define APPOS_KIND_FD_CLOSE 22U
#define APPOS_KIND_MEM_READV 23U
#define APPOS_KIND_MEM_WRITEV 24U
#define APPOS_MEM_RANGES 3U                /* ranges in one MEM_READV/WRITEV */

#define APPOS_CALL_PRELOAD 1U              /* SYSCALL: guest memory follows the header */
#define APPOS_PRELOAD_SEGS 2U
#define APPOS_PRELOAD_CAP 4096U            /* bytes of preloaded memory in one request */

#define APPOS_REG_VFORK 1U                 /* REG_PROCESS: child still shares parent memory */
#define APPOS_REG_WANT_SHM 2U              /* REG_PROCESS: send the shared region with the ack */
#define APPOS_REG_IMAGE 4U                 /* REG_PROCESS: the first guest, on the image */
#define APPOS_REG_BOOT 8U                  /* REG_PROCESS: with IMAGE, after first_stage's work */
#define APPOS_ACK_KNOWN 1U                 /* ACK_PROCESS: a process that execed, not a new one */
#define APPOS_ACK_NO_IMAGE 2U              /* ACK_PROCESS: REG_IMAGE, and there is no store */

#define APPOS_RESULT_FD 1U                 /* RESULT: one fd in SCM_RIGHTS */
#define APPOS_RESULT_DRAIN 2U              /* RESULT: take args[1] bytes off the placeholder */
#define APPOS_RESULT_NOTIFY 4U             /* RESULT: answer the mapping with VFD_MAPPED */
#define APPOS_RESULT_DONTFORK 8U           /* RESULT: apply MADV_DONTFORK after mmap */

/* The kernel's internal restart codes, valid only in RESULT. */
#define APPOS_ERESTARTSYS 512L
#define APPOS_ERESTARTNOINTR 513L
#define APPOS_ERESTARTNOHAND 514L
#define APPOS_ERESTART_RESTARTBLOCK 516L

/* nr at or above this is a request from the shim itself, not a guest syscall. */
#define APPOS_NR_PRIVATE 0x10000L
#define APPOS_NR_VFD_OPEN 0x10001L
#define APPOS_NR_VFD_IOCTL 0x10002L
#define APPOS_NR_VFD_READ 0x10003L
#define APPOS_NR_VFD_WRITE 0x10004L
#define APPOS_NR_VFD_READV 0x10005L
#define APPOS_NR_VFD_WRITEV 0x10006L
#define APPOS_NR_VFD_LSEEK 0x10007L
#define APPOS_NR_VFD_MMAP 0x10008L
#define APPOS_NR_VFD_MAPPED 0x10009L
#define APPOS_NR_VFD_ACCESS 0x1000aL       /* node, mode, faccessat flags */
#define APPOS_NR_VFD_GETDENTS 0x1000bL
/* node, op (0 get / 1 chmod / 2 chown), mode-or-uid, gid; RESULT mode,uid,gid.
 * op 3 / 4: security.selinux of any node, get (buffer, size; the length) or set
 * (value, length), held per node by the service (M3-14). */
#define APPOS_NR_VFD_META 0x1000cL
#define APPOS_NR_CRED 0x10010L
#define APPOS_NR_ID_QUERY 0x10011L
#define APPOS_ID_PEER 1L                      /* ID_QUERY args[3] */
#define APPOS_NR_ID_SIGNAL 0x10012L
#define APPOS_NR_ID_LIST 0x10013L
#define APPOS_NR_ID_WAIT 0x10014L
#define APPOS_NR_ID_NOFILE 0x10015L
#define APPOS_NR_ID_EXEC 0x10016L
#define APPOS_NR_ID_PROC 0x10017L
#define APPOS_NR_MNT_MOUNT 0x10020L
#define APPOS_NR_MNT_UMOUNT 0x10021L
#define APPOS_NR_VIEW_DIR 0x10022L
#define APPOS_NR_VIEW_DEVICE 0x10024L
#define APPOS_NR_NS_UNSHARE 0x10025L
#define APPOS_NR_NS_OPEN 0x10026L
#define APPOS_NR_NS_SET 0x10027L
#define APPOS_PROC_STATUS 1L
#define APPOS_PROC_STAT 2L
#define APPOS_PROC_MOUNTS 3L
#define APPOS_PROC_MOUNTINFO 4L
#define APPOS_PROC_MAPS 5L
#define APPOS_SIGNAL_PROCESS 1L
#define APPOS_SIGNAL_THREAD 2L
#define APPOS_SIGNAL_GROUP 3L
#define APPOS_CRED_SECCOMP 0x20001L        /* args[1] mode; 2 adds a filter. Not a guest nr */
/* Unassigned on both ABIs. Traps only under a test config, answers only under
 * --test-ops; args[0] picks one of the APPOS_TEST_* operations. */
#define APPOS_NR_TEST 0x0fa5L
#define APPOS_TEST_ECHO 1L                 /* args[1] */
#define APPOS_TEST_SUM 2L                  /* nr + sum of args[1..5] */
#define APPOS_TEST_ERRNO 3L                /* -args[1] */
#define APPOS_TEST_WHOAMI 4L               /* proc_gen<<32 | host tid */
#define APPOS_TEST_PID 5L                  /* service host pid */
#define APPOS_TEST_PEEK 6L                 /* args[1] addr, args[2] len: FNV-1a, all or -EFAULT */
#define APPOS_TEST_POKE 7L                 /* args[1] addr, args[2] len, args[3] seed: all or -EFAULT */
#define APPOS_TEST_PEEK_SHORT 8L           /* args[1] addr, args[2] len: bytes readable before a fault */
#define APPOS_TEST_BLOCK 9L                /* args[1] ms, args[2] cancel result; 0 on timeout */
#define APPOS_TEST_STALE 10L               /* stale replies first, then args[1] */
#define APPOS_TEST_STATS 11L               /* args[1]: one of the APPOS_STAT_* */
#define APPOS_STAT_CANCELS 1L              /* this process: calls ended by CANCEL */
#define APPOS_STAT_CHANNELS 2L             /* this process: channels open now */
#define APPOS_STAT_CHANNELS_EVER 3L        /* this process: channels ever registered */
#define APPOS_STAT_PROCESSES 4L            /* instance: processes registered now */
#define APPOS_STAT_PARENT 5L               /* this process: parent proc_gen */
#define APPOS_STAT_VFORK 6L                /* this process: 1 if registered as a vfork child */
#define APPOS_TEST_VSTAT 12L               /* args[1] ref, args[2]: one of the APPOS_VSTAT_* */
#define APPOS_VSTAT_ALIVE 1L               /* ref still names a live object: 0 or 1 */
#define APPOS_VSTAT_CLOSES 2L              /* last-close notifications for ref, kept after it dies */
#define APPOS_VSTAT_OBJECTS 3L             /* instance: live objects */
#define APPOS_VSTAT_CLOSES_ALL 4L          /* instance: last-close notifications ever */
#define APPOS_TEST_VWAKE 13L               /* args[1] ref, args[2] n: n bytes to the placeholder, 0 raises its level */
#define APPOS_TEST_VADOPT 14L              /* args[1] path, args[2] len: object keyed by that file's inode; ref */
#define APPOS_TEST_VDROP 15L               /* args[1] ref: end the object as last close would */
#define APPOS_TEST_EXEC_NOTE 16L           /* args[1..2] label, args[3] st_mode: SEC_EXEC then ID_EXEC */
#define APPOS_TEST_PEEKV 17L               /* args[1..4] addr/len pairs: FNV-1a of both ranges */
#define APPOS_TEST_POKEV 18L               /* args[1..4] addr/len pairs, args[5] seed: 0 or indexed errno */
/* M3-05: the goldfish graphics devices. args[1] one of the APPOS_GFX_*, args[2] the ref of
 * a fd of the device it names, then the sub-op's own. */
#define APPOS_TEST_GFX 19L
#define APPOS_TEST_INPUT 20L  /* args[1] N of /dev/input/eventN, args[2] addr, args[3] n: n x {u16 type, u16 code, i32 value} as one inject; n or -ENODEV */
#define APPOS_GFX_PIPE_STAT 1L             /* pipe; args[3]: 0 stage (0 naming, 1 open, 2 refused), 1 bytes to host, 2 queued for guest, 3 dropped */
#define APPOS_GFX_PIPE_NAME 2L             /* pipe; args[3] addr, args[4] len: the service name copied, its length */
#define APPOS_GFX_PIPE_RECORD 3L           /* pipe; args[3] addr, args[4] len: what a recording endpoint got, its length */
#define APPOS_GFX_AS_STAT 4L               /* address_space; args[3]: 0 subdevice (-1 unset), 1 blocks owned, 2 ranges claimed */
#define APPOS_GFX_SYNC_INC 5L              /* goldfish_sync; args[3] n: the host's TIMELINE_INC, the new value */
#define APPOS_GFX_SYNC_STAT 6L             /* goldfish_sync; args[3]: 0 value, 1 last point, 2 works, 3 last glsync, 4 last thread, 5 waiting */
#define APPOS_GFX_FENCE_STATUS 7L          /* sync_file: its status, 1 signaled, 0 active, <0 error */

/* Ioctls of the service's test nodes, present only under --test-ops. */
#define APPOS_TDEV_ECHO 0x7401L            /* arg: u64 in/out, value+1 */
#define APPOS_TDEV_SEEN 0x7402L            /* bytes this open file has received, written ones included */
#define APPOS_TDEV_LOWER 0x7403L           /* lower the level raised by VWAKE, by DRAIN */
#define APPOS_TDEV_BLOCK 0x7404L           /* arg ms, restartable */

/* The shared region. */
#define APPOS_SHM_MAGIC 0x4d504141U        /* "AAPM" little-endian */
#define APPOS_SHM_VERSION 3U
#define APPOS_SHM_SIZE 0x5301000U          /* sparse: only what is written costs memory */
#define APPOS_SHM_STORE_PATH 1024U
#define APPOS_SHM_NODE_OFFSET 0x1000U
#define APPOS_SHM_NODE_CAP 4096U
#define APPOS_SHM_NODE_SIZE 256U
#define APPOS_SHM_NODE_PATH 192U           /* path, NUL, link text, NUL */
#define APPOS_SHM_SLOT_OFFSET 0x101000U
#define APPOS_SHM_SLOT_CAP 65536U
#define APPOS_SHM_SLOT_SIZE 32U
#define APPOS_SHM_SLOT_MUL 0x1e3779b97f4a7c15L
#define APPOS_SHM_NS_OFFSET 0x301000U
#define APPOS_SHM_NS_CAP 1024U
#define APPOS_SHM_NS_SIZE 0x10000U
#define APPOS_SHM_INDEX_OFFSET 0x4301000U
#define APPOS_SHM_INDEX_SIZE 0x1000000U
#define APPOS_NS_HASH 2048U                /* a power of two, at least twice ROWS */
#define APPOS_NS_ROWS 1024U
#define APPOS_NS_ROW_SIZE 32U
#define APPOS_NS_TEXT_OFFSET 0xa000U
#define APPOS_NS_TEXT_SIZE 0x6000U
#define APPOS_ROW_PASS 1U
#define APPOS_ROW_HOST 2U
#define APPOS_ROW_TREE 3U
#define APPOS_ROW_NODES 4U
#define APPOS_ROW_F_RDONLY 1U
#define APPOS_ROW_F_NOSUID 2U
#define APPOS_ROW_F_NODEV 4U
#define APPOS_ROW_F_NOEXEC 8U
#define APPOS_ROW_F_PAYLOAD 16U
#define APPOS_IENTRY_SIZE 96U
#define APPOS_IENTRY_F_PAYLOAD 1U
#define APPOS_META_XATTR "user.appos.meta"
#define APPOS_XATTR_PREFIX "user.appos.x."
#define APPOS_SHM_FNV_OFFSET 0x811c9dc5U
#define APPOS_SHM_FNV_PRIME 0x01000193U

#define APPOS_NODE_EMPTY 0U
#define APPOS_NODE_LIVE 1U
#define APPOS_NODE_TOMB 2U
/* Node flags. SYNC: read, write and lseek go to the object through the fd band, for
 * files whose writes must answer. Without it the placeholder is the data path and
 * the object sees bytes as they arrive. */
#define APPOS_NODE_F_SYNC 1U
/* Live socket in both directions: a PSI monitor must never report EOF/HUP. */
#define APPOS_NODE_F_POLL_IDLE 2U
#define APPOS_NODE_F_SYSCTL 4U
#define APPOS_NODE_F_META 8U
/* M3-15: a mount table's open. The placeholder stays idle (no POLLIN of its own) and
 * the service sends a byte per change of the opener's namespace; the shim reports a
 * pending byte as EPOLLPRI|EPOLLERR and drains it, as mounts_poll consumes its event.
 * loader/shim/pollpri.c. */
#define APPOS_NODE_F_POLL_PRI 16U

/* One preloaded range: proto.h, Preload. */
struct appos_preload {
    uint64_t addr;
    uint64_t len;
};
struct appos_msg {
    uint32_t magic;
    uint16_t version;
    uint16_t kind;
    uint32_t instance_gen;
    uint32_t proc_gen;
    uint32_t guest_tid;
    uint32_t flags;
    uint64_t seq;
    int64_t nr;
    int64_t args[6];
};
/* A thread's credentials. groups holds the first APPOS_CRED_GROUPS of ngroups. */
#define APPOS_CRED_GROUPS 64U
#define APPOS_CRED_SIZE 360U
#define APPOS_CRED_F_NNP 1U                /* no_new_privs, the guest's own */
struct appos_cred {
    uint64_t id;                           /* interned; never 0 */
    uint32_t uid, euid, suid, fsuid;
    uint32_t gid, egid, sgid, fsgid;
    uint64_t cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb;
    uint32_t securebits;
    uint32_t flags;
    uint32_t seccomp_mode;
    uint32_t seccomp_filters;
    uint32_t ngroups;
    uint32_t pad;
    uint32_t groups[APPOS_CRED_GROUPS];
};

struct appos_shm_header {
    uint32_t magic;
    uint32_t version;
    uint64_t node_seq;                     /* seqlock of the node table */
    uint64_t slot_seq;                     /* seqlock of the slot table */
    uint32_t node_count;                   /* live nodes */
    uint32_t slot_count;                   /* live slots */
    uint32_t image_root;                   /* the root is the image, not the host's */
    uint32_t index_ready;                  /* the index and store below are written */
    char store[APPOS_SHM_STORE_PATH];      /* absolute host path of the unpacked store */
};

/* One mount a walk can reach. Offsets are into the slot's text. */
struct appos_ns_row {
    uint32_t hash;                         /* FNV-1a 32 of the target */
    uint32_t id;                           /* mount id */
    uint16_t target_off, target_len;
    uint16_t back_off, back_len;           /* tree key or host prefix */
    uint32_t kind;                         /* APPOS_ROW_PASS and so on */
    uint32_t flags;                        /* APPOS_ROW_F_* */
    uint32_t dev;                          /* new_encode_dev of st_dev */
    uint32_t pad;
};

/* One mount namespace: this, then u16 hash[NS_HASH] by target, value row index + 1, then
 * rows, then text at NS_TEXT_OFFSET. */
struct appos_ns_header {
    uint64_t seq;
    uint64_t inode;                        /* nsfs inode, /proc/<pid>/ns/mnt */
    uint32_t rows;
    uint32_t pad;
};
#define APPOS_NS_HASH_OFFSET 0x18U
#define APPOS_NS_ROWS_OFFSET 0x1018U

/* What a file in a host directory is to the guest. */
struct appos_meta {
    uint32_t mode;                         /* st_mode, the type too */
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;                         /* of a device */
    uint32_t flags;
};
#define APPOS_META_F_VERITY 1U
#define APPOS_META_F_ENCRYPTED 2U
/* FS_IOCTL: cmd, argp, F_GETFL, 0; SCM_RIGHTS carries the client's fd.
 * FS_QUOTA: cmd, walked guest path, length, id, addr.
 * FS_SWAP: 0 swapon / 1 swapoff, walked guest path, length, flags. */
#define APPOS_NR_FS_IOCTL 0x10030L
#define APPOS_NR_FS_QUOTA 0x10031L
#define APPOS_NR_FS_SWAP 0x10032L

/* SELinux (M2-07). A thread's contexts live in its Cred: current, prev, exec,
 * fscreate, keycreate, sockcreate.
 *   SEC_ATTR  host pid, host tid or 0, APPOS_SEC_ATTR_*: a /proc/<pid>/attr/<name>
 *             opened for writing. RESULT args[0] is a SYNC node to open; a write to it
 *             stores the caller's new struct appos_cred at args[5] of the VFD_WRITE,
 *             which is why every forwarded read and write carries that address.
 *             Reading alone is ID_PROC with APPOS_PROC_ATTR + APPOS_SEC_ATTR_*.
 *   SEC_EXEC  addr, len: security.selinux of the file the coming exec runs, len 0 for
 *             none. Always just before ID_EXEC, which takes it.
 *   SEC_GENFS APPOS_GENFS_BPF, path, its length, buf, size (M3-04): the label genfscon
 *             gives the inode at path, from a bpf mount's root ("/" the root), for one
 *             with none of its own. The length with the NUL, ERANGE, or ENODATA with no
 *             policy or no rule. */
#define APPOS_NR_SEC_ATTR 0x10040L
#define APPOS_NR_SEC_EXEC 0x10041L
#define APPOS_NR_SEC_GENFS 0x10042L
#define APPOS_GENFS_BPF 1L
/* MOD_LOAD: finit=0/init=1, image ptr, length, params ptr, flags. finit carries fd.
 * MOD_DELETE: name ptr, flags. Both are instance-local and require CAP_SYS_MODULE. */
#define APPOS_NR_MOD_LOAD 0x10050L
#define APPOS_NR_MOD_DELETE 0x10051L
/* REBOOT: magic1, magic2, cmd, arg, as reboot(2). The instance is the machine: a
 * restart, halt or power-off ends every guest process. Requires CAP_SYS_BOOT. */
#define APPOS_NR_REBOOT 0x10060L
#define APPOS_PROC_FILESYSTEMS 6L
#define APPOS_PROC_ATTR 16L
#define APPOS_SEC_ATTR_CURRENT 0L
#define APPOS_SEC_ATTR_PREV 1L
#define APPOS_SEC_ATTR_EXEC 2L
#define APPOS_SEC_ATTR_FSCREATE 3L
#define APPOS_SEC_ATTR_KEYCREATE 4L
#define APPOS_SEC_ATTR_SOCKCREATE 5L
#define APPOS_ROW_F_SELINUXFS 32U           /* statfs says SELINUX_MAGIC */
#define APPOS_ROW_F_ABSENT 64U              /* ROW_NODES whose own target does not exist */

/* cgroupfs (M3-08). A cgroup or cgroup2 mount is a ROW_HOST directory of the service's,
 * flagged APPOS_ROW_F_CGROUP or APPOS_ROW_F_CGROUP2 (statfs says CGROUP_SUPER_MAGIC or
 * CGROUP2_SUPER_MAGIC). Its control files are empty host files with meta, so stat,
 * getdents, chmod and chown go as on any ROW_HOST tree; what has meaning is the service's.
 * Paths are the walked host text, NUL-free, of the shim's own buffer.
 *   CG_MKDIR  path, length, mode (umask applied), uid, gid: a new cgroup, its control
 *             files owned by uid:gid as cgroup_kn_set_ugid leaves them.
 *   CG_RMDIR  path, length.
 *   CG_OPEN   path, length, open flags, the file's meta mode, uid, gid. RESULT args[0] is
 *             a SYNC node for this open: reads and writes are the control file's.
 * Nothing else can be made or removed there: unlink, mknod, symlink, link and rename
 * give -EPERM, an O_CREAT of a name not there -EACCES. /proc/<pid>/cgroup is ID_PROC
 * with APPOS_PROC_CGROUP, /proc/cgroups with APPOS_PROC_CGROUPS and pid 0. */
#define APPOS_NR_CG_MKDIR 0x10070L
#define APPOS_NR_CG_RMDIR 0x10071L
#define APPOS_NR_CG_OPEN 0x10072L
#define APPOS_PROC_CGROUP 7L
#define APPOS_PROC_CGROUPS 8L
#define APPOS_ROW_F_CGROUP 128U             /* statfs says CGROUP_SUPER_MAGIC */
#define APPOS_ROW_F_CGROUP2 256U            /* statfs says CGROUP2_SUPER_MAGIC */

/* devpts and /dev/ptmx (M3-09). The App's own ptmx works under untrusted_app on both
 * devices, so a guest's pty is the host's: /dev/ptmx (5:2) opens the host's, TIOCGPTN
 * answers the host's number, and a devpts mount is ROW_PASS onto the host's /dev/pts,
 * flagged APPOS_ROW_F_DEVPTS. The host does not let the App list /dev/pts, and would
 * list every pty of the device if it did, so the root of such a mount is the service's:
 *   PTS_NOTE  the number of a pty a guest just made through /dev/ptmx.
 *   PTS_DIR   mount id. 0 and RESULT args[0] a node for this one open of the root:
 *             ".", "..", "ptmx" and every pty PTS_NOTE told of that the host still has. */
#define APPOS_NR_PTS_NOTE 0x10080L
#define APPOS_NR_PTS_DIR 0x10081L
#define APPOS_ROW_F_DEVPTS 512U             /* the root lists the instance's ptys */

/* Keys (M3-12). The instance's key retention service: the host's keyrings are not the
 * guest's, and an App may not use them. The calls' own arguments, pointers into the
 * guest; the result is the call's.
 *   KEY_ADD      add_key(type, description, payload, plen, keyring).
 *   KEY_CTL      keyctl(option, arg2, arg3, arg4, arg5).
 *   KEY_REQUEST  request_key(type, description, callout, dest): no upcall, only a key
 *                the session keyring already reaches. */
#define APPOS_NR_KEY_ADD 0x10090L
#define APPOS_NR_KEY_CTL 0x10091L
#define APPOS_NR_KEY_REQUEST 0x10092L

/* Uevents (M3-14). The kernel's uevent netlink is the service's: a guest's
 * NETLINK_KOBJECT_UEVENT socket is one end of an AF_UNIX datagram pair (fsops.c), and
 *   UEVENT_OPEN  no args, SCM_RIGHTS the other end. The service sends every uevent of
 *                the instance to each end it holds, as the kernel builds them
 *                ("add@/devices/...", KEY=VALUE, SEQNUM last), and drops an end the
 *                guest has closed. Its devices are /sys/devices/virtual/<subsystem>/
 *                <name> with `uevent` (read: the device's keys; write: an action, which
 *                goes out as kobject_synth_uevent's) and `dev`. */
#define APPOS_NR_UEVENT_OPEN 0x100a0L

/* M3-03 debugging (APPOS_TRACE=1, the service's --trace):
 *   TRACE  text, length (at most 256): the service prints it on the console with the
 *          caller's guest pid and tid. Without --trace it answers -ENOSYS. */
#define APPOS_NR_TRACE 0x100d0L

/* bpf(2) (M3-01). The instance's maps, programs and BTF are objects of the service's, and
 * a guest fd of one is a placeholder (Virtual fds) of a node standing for that object:
 * fstat shows the anon inode's 0600 and /proc/self/fd says anon_inode:bpf-map, -prog or
 * btf. Nothing is verified or run. A bpf mount is a ROW_HOST directory flagged
 * APPOS_ROW_F_BPF (statfs says BPF_FS_MAGIC); a pinned object is a file there, 0600 less
 * the umask, with meta, and the object it stands for in the xattr APPOS_BPF_XATTR, so it
 * goes wherever rename takes it. Directories, rename, chmod, chown and unlink are those
 * of any ROW_HOST tree; an object once pinned lives as long as the instance.
 *   BPF  cmd, attr, size as bpf(2), then for OBJ_PIN and OBJ_GET the walked host path,
 *        its length or the walk's -errno, and the address of the new file's struct
 *        appos_meta (OBJ_PIN). The service checks the attr first and reads the fds in it
 *        with FD_GET, so the walk's error comes in the kernel's order. A call that makes
 *        an fd answers APPOS_BPF_OPEN, RESULT args[1] the object's node and args[2] the
 *        open flags: the shim opens that node as it would any (VFD_OPEN). */
#define APPOS_NR_BPF 0x100b0L
#define APPOS_BPF_OPEN 1L
#define APPOS_ROW_F_BPF 1024U               /* statfs says BPF_FS_MAGIC */
#define APPOS_BPF_XATTR "user.appos.bpf"

/* Network (M3-02). The instance's network namespace is the service's: its iptables tables
 * and the netlink families that read and change it, NETLINK_ROUTE and NETLINK_NETFILTER.
 * A guest socket of one of those is one end of an AF_UNIX SOCK_SEQPACKET pair parked in the
 * fd band (net.c), the service holding the other: what the kernel would queue for it is
 * sent there, so recv, poll and epoll are the socket's own, and a send traps and is
 * answered before it returns, as netlink_sendmsg's is. What comes in reads as the
 * kernel's: nl_pid 0, no group, credentials 0. A socket(AF_INET or AF_INET6, SOCK_RAW,
 * IPPROTO_RAW) of a guest with CAP_NET_RAW is an AF_UNIX datagram socket in the band; all
 * iptables does with it is getsockopt and setsockopt, and those reach the tables here
 * whatever inet socket names them.
 *   XT        family (AF_INET or AF_INET6), 1 for setsockopt, optname, optval, the optlen
 *             value: IPT_SO_* or IP6T_SO_*, past the protocol's own options.
 *   NL_OPEN   protocol, st_dev, st_ino of the guest end; SCM_RIGHTS the service's end.
 *   NL_BIND   st_dev, st_ino, addr, addrlen, 1 for connect(2).
 *   NL_NAME   st_dev, st_ino, 1 for the peer. RESULT args[1] the portid, args[2] groups.
 *   NL_SEND   st_dev, st_ino, a struct msghdr (the guest's for sendmsg, the shim's for
 *             sendto, write and writev), flags. The replies are queued before RESULT.
 *   NL_OPT    st_dev, st_ino, 1 to set, optname, optval, optlen: SOL_NETLINK. A set takes
 *             the optlen value, a get the address of the guest's.
 * Each NL_* call answers -ENOTSOCK for a key that is no socket of the service's. */
#define APPOS_NR_XT 0x100c0L
#define APPOS_NR_NL_OPEN 0x100c1L
#define APPOS_NR_NL_BIND 0x100c2L
#define APPOS_NR_NL_NAME 0x100c3L
#define APPOS_NR_NL_SEND 0x100c4L
#define APPOS_NR_NL_OPT 0x100c5L
/* A socket(AF_VSOCK, SOCK_STREAM) (M3-04) is an open file of the service's vsock node in the
 * fd band, a pipe connection like an open of /dev/goldfish_pipe_dprctd: the emulator's
 * guest library (libqemupipe) reaches every pipe that is not graphics through vsock port
 * 5000 of the host, with the same `pipe:<name>[:<args>]` handshake.
 *   VSOCK  VSOCK_SOCKET: RESULT the node, which the shim opens (VFD_OPEN).
 *          VSOCK_CONNECT, st_dev, st_ino of the guest end, cid, port: 0 once it is the
 *          pipe's; ECONNREFUSED for another port of the host, ENETUNREACH for another
 *          cid, EISCONN the second time, EINVAL for a file that is no vsock socket. */
#define APPOS_NR_VSOCK 0x100c6L
#define APPOS_VSOCK_SOCKET 0L
#define APPOS_VSOCK_CONNECT 1L
/* A guest inet socket (M6-02, docs/12 §4.2) is a stand-in: socket(AF_INET or AF_INET6) of a
 * TCP socket is an AF_UNIX SOCK_STREAM socket, of a UDP or ICMP echo (ping) socket an AF_UNIX
 * SOCK_DGRAM one, at an ordinary fd outside the band, so reads and writes never trap. The
 * guest never holds a host inet socket. What the socket is in the guest's eyes is a record
 * of the service's, keyed by the stand-in's (st_dev, st_ino): it follows the open file
 * through dup, fork, exec and SCM_RIGHTS, not a fd number. The service learns of no close;
 * a record whose socket is gone is dropped when its inode comes again or when no process
 * has had it open over two sweeps (sockrec.rs).
 *   SOCK  SOCK_OPEN, family, type (no flags), protocol as the guest gave it; SCM_RIGHTS
 *         the stand-in, whose key the service reads itself. The protocol's errors are
 *         inet_create's: EPROTONOSUPPORT, ESOCKTNOSUPPORT, EINVAL.
 *         SOCK_BIND, st_dev, st_ino, addr, addrlen; SCM_RIGHTS the stand-in: inet_bind's and
 *         inet6_bind's checks, then the port table (M6-03, docs/12 §4.4): port 0 is one the
 *         service picks, a port held by a live socket EADDRINUSE; the service binds the
 *         stand-in to the port's path and the record keeps the address.
 *         SOCK_CONNECT, st_dev, st_ino, addr, addrlen; SCM_RIGHTS the stand-in: an external
 *         destination is ENETUNREACH with the outbound gate shut (docs/12 §4.0), and so are
 *         10.0.2.3, multicast and a native IPv6 one; with the gate open an IPv4 one (or
 *         ::ffff:a.b.c.d) is the relay's (M6-04, §4.5): the service dials it from a host
 *         socket of its own and connects the stand-in itself, to the TCP connection or to
 *         the destination's datagram socket, RESULT args[0] 0; a failed dial is its errno;
 *         10.0.2.2 is ECONNREFUSED; a local one is the
 *         port table's: no entry, or a TCP one nobody listens on, ECONNREFUSED. RESULT
 *         args[0] what the shim does to the stand-in: 0 nothing, 1 connect it to the path
 *         of port args[1] (net/t<port> or net/u<port> under SOCK_NETDIR), 2 dissolve its
 *         peer (AF_UNSPEC). An unbound socket gets a port first: a TCP one an abstract name,
 *         a UDP one its path.
 *         SOCK_QUERY, st_dev, st_ino: RESULT args[0] family, args[1] type, args[2] the
 *         resolved protocol.
 *         SOCK_AUTOBIND, st_dev, st_ino, 1 for listen(2); SCM_RIGHTS the stand-in: a port and
 *         its path for a socket without one (inet_autobind), and for listen the record says
 *         so. RESULT args[0] the port. listen of a datagram socket is ENOTSOCK: the host's.
 *         SOCK_RECLAIM, st_dev, st_ino, port: the shim's connect to the port's path found
 *         nobody there; the entry goes if its holder is gone, and the record has no peer.
 *         SOCK_NETDIR, buf, size: the instance's port directory, a NUL-terminated host path
 *         (made if missing). RESULT its length. The parent directory's basename is
 *         the instance id; M6-06 accepts 1..20 [0-9A-Za-z_-] bytes for appos.<id>.
 *         abstract guest names. Internal appos-net.<id>. names stay unchanged.
 *         SOCK_OPT, st_dev, st_ino, level, optname | optlen << 32, optval: an option only
 *         recorded (multicast membership and its kin): 0.
 *         SOCK_ADDR, st_dev, st_ino, 1 for the peer, buf, size; SCM_RIGHTS the socket, when
 *         the shim has one: the address the record keeps, a sockaddr_in or sockaddr_in6 of
 *         the socket's family. A socket accept(2) gave, of no record yet, gets one from its
 *         ends' names (the listener's path, the client's port). RESULT the full length;
 *         ENOTCONN without a peer.
 *         SOCK_ROUTE, st_dev, st_ino, addr, addrlen; SCM_RIGHTS the stand-in (M6-04): a UDP
 *         or ICMP echo stand-in sends to an external destination it is not connected to.
 *         The relay makes or refreshes the destination's datagram socket in the port
 *         directory, x<port>-<ip as 8 hex digits>-<port> (UDP) or y<ident>-<ip>-0 (ICMP
 *         echo), naming the stand-in first if it has no name (u<port>, i<ident>); the shim
 *         sends there. A datagram the stand-in receives from such a socket came from the
 *         address its name spells. RESULT args[0] the stand-in's port or ident. ENETUNREACH
 *         with the gate shut, EACCES when the host gives no ICMP echo socket.
 *         SOCK_GETOPT, st_dev, st_ino, level, optname | len << 32, optval; SCM_RIGHTS the
 *         socket (M6-05, docs/12 §4.6): getsockopt of what the record keeps at SOL_IP,
 *         SOL_IPV6, SOL_TCP, SOL_UDP and its SOL_SOCKET options (SO_MARK, SO_BINDTODEVICE,
 *         SO_BINDTOIFINDEX, SO_REUSEPORT): the value set, else a fresh socket's, written to
 *         optval, at most len bytes. RESULT its length. ENOPROTOOPT for a level the socket
 *         has not, UDP_SEGMENT, UDP_GRO and an option never set that has no default.
 *         SO_ERROR (SOL_SOCKET, 4): waits while a non-blocking connect dials, then RESULT
 *         args[0] its errno, taken (0 for none); nothing is written.
 *       M6-05 also: SOCK_OPT records any option at those levels (the kernel's checks for
 *       the ones it knows, ENOPROTOOPT for UDP_SEGMENT and UDP_GRO) and copies TCP_NODELAY,
 *       SO_KEEPALIVE and TCP_KEEP* onto an external connection's host socket. SOCK_CONNECT
 *       args[5] 1 is a non-blocking socket: an external TCP destination is EINPROGRESS at
 *       once while the relay dials on; the next SOCK_CONNECT waits and says 0 or the dial's
 *       errno, once. SOCK_ADDR of the peer waits for such a dial (ENOTCONN when it failed).
 *       SOCK_QUERY may send the socket, which gets its record when accept(2) gave it.
 *       Each answers -ENOTSOCK for a key that is no stand-in: the call is the host's. */
#define APPOS_NR_SOCK 0x100c7L
#define APPOS_SOCK_OPEN 0L
#define APPOS_SOCK_BIND 1L
#define APPOS_SOCK_CONNECT 2L
#define APPOS_SOCK_QUERY 3L
#define APPOS_SOCK_AUTOBIND 4L
#define APPOS_SOCK_RECLAIM 5L
#define APPOS_SOCK_NETDIR 6L
#define APPOS_SOCK_OPT 7L
#define APPOS_SOCK_ADDR 8L
#define APPOS_SOCK_ROUTE 9L
#define APPOS_SOCK_GETOPT 10L
/* M7-03: an interface ioctl (sockios.h: SIOCGIFINDEX, SIOCGIFNAME and the rest of
 * 0x890b-0x89df but SIOCOUTQNSD and SIOCGSKNS, SIOCDEVPRIVATE, the wireless ones) on any
 * guest socket is the instance's links', never the host's (netlink.rs, Net::ifreq).
 *   NET_IFREQ  cmd, arg, the socket's family as the guest made it (a stand-in's record, 16
 *              for a netlink stand-in, else the host's SO_DOMAIN): the struct ifreq at arg
 *              (struct ifconf for SIOCGIFCONF) read and written back by MEM_READ and
 *              MEM_WRITE; RESULT 0 or -errno. Unknown names are ENODEV; a change is EPERM
 *              without CAP_NET_ADMIN and otherwise EOPNOTSUPP (not modelled). */
#define APPOS_NR_NET_IFREQ 0x100c8L

/* Shared storage (M7-07, docs/12 §8.2–§8.3). A FUSE mount is a ROW_HOST view of the emulated
 * volume's lower directory (/data/media), flagged APPOS_ROW_F_FUSE (so are binds of it); the
 * daemon sees only FUSE_INIT. On such a row the shim stands in for the daemon:
 *   - permission: the daemon, not DAC, decides on a FUSE mount without default_permissions;
 *     this one lets every guest process read, write, create and remove (Android 10's shared
 *     storage, a known limit). The row's own flags (ro, noexec) still count.
 *   - stat: the owner view of §8.2 item 4 over the lower file's meta. Below <user>/Android/data
 *     and <user>/Android/obb the lower owner shows as it is (vold made those the app's); any
 *     other file is group media_rw (1023), directories 02770 and files 0660 over the type.
 *   - MEDIA_NOTE  host path, its length: a file below the row was opened for writing,
 *     truncated, made, renamed (both names) or removed through it. RESULT 0, or EINVAL for a
 *     path the service does not know as a FUSE lower; the shim ignores the result. The
 *     service debounces the paths and has the guest agent scan or delete them (agent.rs). */
#define APPOS_ROW_F_FUSE 2048U              /* statfs says FUSE_SUPER_MAGIC */
#define APPOS_NR_MEDIA_NOTE 0x100e0L
#define APPOS_AID_MEDIA_RW 1023U

/* The image index, at SHM_INDEX_OFFSET. Offsets are from there. */
struct appos_index_header {
    uint32_t entries;
    uint32_t hash_cap;                     /* a power of two */
    uint32_t blob_cap;                     /* a power of two */
    uint32_t pad;
    uint32_t entries_off;
    uint32_t hash_off;
    uint32_t blob_off;
    uint32_t text_off;
};

/* One path of the image. xattrs are u16 name length, u16 value length, name, value, in
 * turn, xattr_len bytes in all, unterminated. */
struct appos_ientry {
    uint32_t hash;
    uint32_t key_off;
    uint32_t key_len;
    uint32_t mode;                         /* st_mode, the type too */
    uint32_t uid;
    uint32_t gid;
    uint32_t flags;
    uint32_t xattr_off;
    uint32_t xattr_len;
    uint32_t target_off;                   /* a link's text */
    uint32_t target_len;
    uint32_t pad;
    uint64_t ino;
    uint64_t size;
    uint8_t blob[32];                      /* a file's content hash */
};

/* One open file. */
struct appos_vslot {
    uint64_t dev;                          /* key: st_dev, st_ino of the placeholder */
    uint64_t ino;
    uint32_t id;
    uint32_t gen;
    uint32_t node;                         /* index into the node table */
    uint32_t flags;                        /* O_ACCMODE of the open */
};

/* What the guest sees of a node. dev, ino, mode, rdev, uid, gid and size are its
 * stat; link_off is where readlink of /proc/self/fd/N text starts in path, 0 for
 * the path itself. */
struct appos_vnode {
    uint32_t state;
    uint32_t hash;
    uint32_t mode;
    uint32_t rdev;
    uint32_t uid;
    uint32_t gid;
    uint32_t flags;
    uint32_t path_len;
    uint32_t link_off;
    uint32_t pad;
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    char path[APPOS_SHM_NODE_PATH];
};

_Static_assert(sizeof(struct appos_msg)==APPOS_MSG_SIZE, "appos_msg wire size");
_Static_assert(sizeof(struct appos_cred)==APPOS_CRED_SIZE, "appos_cred layout");
_Static_assert(sizeof(struct appos_vslot)==APPOS_SHM_SLOT_SIZE, "appos_vslot layout");
_Static_assert(sizeof(struct appos_vnode)==APPOS_SHM_NODE_SIZE, "appos_vnode layout");
_Static_assert(sizeof(struct appos_shm_header)==40+APPOS_SHM_STORE_PATH &&
               sizeof(struct appos_shm_header)<=APPOS_SHM_NODE_OFFSET, "appos_shm_header layout");
_Static_assert(sizeof(struct appos_ns_row)==APPOS_NS_ROW_SIZE, "appos_ns_row layout");
_Static_assert(sizeof(struct appos_ns_header)==APPOS_NS_HASH_OFFSET, "appos_ns_header layout");
_Static_assert(APPOS_NS_ROWS_OFFSET==APPOS_NS_HASH_OFFSET+2*APPOS_NS_HASH &&
               APPOS_NS_TEXT_OFFSET>=APPOS_NS_ROWS_OFFSET+APPOS_NS_ROWS*APPOS_NS_ROW_SIZE &&
               APPOS_NS_TEXT_OFFSET+APPOS_NS_TEXT_SIZE==APPOS_SHM_NS_SIZE, "namespace slot layout");
_Static_assert(sizeof(struct appos_meta)==20, "appos_meta layout");
_Static_assert(sizeof(struct appos_ientry)==APPOS_IENTRY_SIZE, "appos_ientry layout");
_Static_assert(APPOS_SHM_SLOT_OFFSET==APPOS_SHM_NODE_OFFSET+APPOS_SHM_NODE_CAP*APPOS_SHM_NODE_SIZE &&
               APPOS_SHM_NS_OFFSET==APPOS_SHM_SLOT_OFFSET+APPOS_SHM_SLOT_CAP*APPOS_SHM_SLOT_SIZE &&
               APPOS_SHM_INDEX_OFFSET==APPOS_SHM_NS_OFFSET+APPOS_SHM_NS_CAP*APPOS_SHM_NS_SIZE &&
               APPOS_SHM_SIZE==APPOS_SHM_INDEX_OFFSET+APPOS_SHM_INDEX_SIZE,
               "shared region layout");
_Static_assert(__builtin_offsetof(struct appos_msg,seq)==24 &&
               __builtin_offsetof(struct appos_msg,nr)==32 &&
               __builtin_offsetof(struct appos_msg,args)==40, "appos_msg wire layout");
#endif
