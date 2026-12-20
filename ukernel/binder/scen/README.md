# Binder syscall scenarios

`binder-scen` is an observer, built only against the NDK Linux UAPI headers.
It has no libc, runtime loader, TLS, or external libraries. Scenario C code
records results rather than asserting Binder semantics. Framework failures,
missing actor barriers, and nonidentical loop transcripts have separate exit
codes.

From the repository root in Git Bash:

```sh
bash ukernel/binder/scen/build.sh x86_64 ukernel/binder/scen/out/x86_64/binder-scen
bash ukernel/binder/scen/build.sh aarch64 ukernel/binder/scen/out/aarch64/binder-scen
bash tools/binder-golden.sh --serial emulator-5610 --runs 5
```

The recorder requires the explicit serial and accepts only `emulator-5610`.
It uses `adb exec-out`, checks boot completion before every invocation, and
does not restart the AVD or change SELinux. Every selected scenario must pass
every byte comparison before any selected golden is replaced. Raw recordings
are retained under ignored `out/record/`; META records the environment and
command. `--only b2` selects one scenario.

The binary accepts `list`, `<scenario>`, and `<scenario> --loop N`. Its scenario
table is `boot b1 b2 b3 b4 b6 b8 err thread spam sender secctx flags spamt
sender2 pile area b5 b7 fdgone sg lease freeze`.
Loops create a fresh process group and private Binder device each time. Only
the first transcript is printed, followed by `# LOOP-OK N`, or the first
different line with `# LOOP-DIFF`. Golden files contain single runs only.
Exit codes are 0 (complete), 2 (usage), 3 (watchdog), 4 (framework), and 5 (diff).

Actors have independent logs and normalization tables. The supervisor prints
them in actor creation order. Shared futex barriers establish causality; only
the blocking/signal experiments use 50 ms sleeps. Threads use private mmap
stacks and CHILD_CLEARTID joins. Process actors use clone(SIGCHLD). A 30 second
supervisor kills the entire scenario process group on timeout, and also cleans
up remaining descendants and the private device on all other exit paths.

Normalization decisions:

- Handles and mapped buffers use actor-local first-seen `h#N` and `b#N` names.
  Zero handles remain zero. Fixed application node pointers and cookies are
  recorded verbatim; other addresses are classified, never printed.
- Object spans in the payload hex dump use `__` for each byte. The following
  decoded object lines retain the fields, including normalized handles. This
  prevents payload bytes from reintroducing addresses or raw handles.
- Extended-error transaction IDs are global kernel counters. Nonzero IDs use
  first-seen `e#N` names, preserving equality; zero, command, and param are
  recorded separately. Sender PID uses the registered process actor name,
  including the owner reported for a fork-inherited fd.
- Successful open/mmap results use `ok`; ioctl returns, consumed counts,
  lengths, flags, scalar data, and symbolic errno values remain observations.
- The thread scenario follows observed SPAWN requests, with a bound of eight
  additional actors. The spam scenario suppresses per-send detail as requested
  and stops at the first suspect or allocation failure, or 400 sends.

Imported objects are explicitly retained before their containing buffer is
freed. INCREFS/ACQUIRE notifications receive matching DONE commands. Rejected
replies may leave FREE_BUFFER unconsumed, so the remaining write is resubmitted
with its consumed count intact after draining thread work.

Observed on the recorded AVD: SA_RESTART still yields EINTR; an unregistered
nonblocking reader cannot take process work and must ENTER_LOOPER to continue
that subcase; a two-byte read can report a complete transaction larger than its
requested size; a fork child cannot remap the inherited Binder fd. The receive
allocation remains 4096 bytes even for the short-read probe. The inherited
mapping is treated as inaccessible, and that reply is recorded as OUTSIDE.
These observations are not encoded as expected-value checks.

Observed for the receive area, fd objects and buffers (M2-11):

- `area`: a mapping of any length is whole pages and holds 4 MiB at most; past that
  is SIGBUS. Storing into it is SIGSEGV with SEGV_ACCERR even on a page no buffer has
  touched, mprotect and pkey_mprotect adding PROT_WRITE are EACCES (pkey_mprotect is ENOSYS on arm64, which has no pkeys, and is logged as EACCES), PROT_NONE and back
  are allowed, a fork child sees SEGV_MAPERR, read() into it is EFAULT.
- A page no transaction has touched is a SIGBUS on a kernel, and reads as zeros on the
  clean-room driver, where it is memfd behind it. Scenarios never read one.
- `b7`, `fdgone`: fds keep flags and cookie and arrive close-on-exec. A flat fd outlives
  its buffer. Refused object: EBADF for a bad or O_PATH fd, EPERM for a target that
  takes no fds. A failed transaction drops every file and node it had made, and nobody
  hears of the node. A receiver with no room for the fd hears nothing; a waiting caller
  gets BR_FAILED_REPLY without an extended error.
- `sg`: fds in an fd array close on BC_FREE_BUFFER. A bad source is EINVAL, not EFAULT.
  Fixups in one buffer move forward, and reach only the buffers on the chain from the
  last fixed object up. A buffer object at data offset 0 can never be fixed into.
- `lease`: an address names a buffer only while it is delivered and unfreed. Interior,
  stale, queued and foreign addresses change nothing, and neither does a mapping put
  back at the same address.

## freeze（M3-13）

Phases 0–4 record freeze/status ioctls for a pid without Binder state, an idle
server, repeated freeze requests, sync and oneway traffic, then thaw and drain.
Phases 5–7 record a sync exchange after thaw, freeze attempts with an unfinished
transaction, and a reply completed during a timed freeze wait.
Phase 8 freezes the caller and records its own sync call and subsequent thaw;
ioctl results and received commands remain observations without semantic assertions.
