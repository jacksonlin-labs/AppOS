# AppOS architecture overview

This page explains how AppOS boots an unmodified Android Emulator system image inside an ordinary
Android app. It is a map for contributors; the code comments carry the details.

> Many source comments cite internal design documents (for example `docs/12 §4.5` or `01-方案 D3`).
> Those specs live in the maintainers' development repository and are not published; the
> behaviour they describe is what the code and its tests implement.

## 1. Constraints

AppOS runs as a normal third-party app (SELinux domain `untrusted_app`, enforcing) on a stock,
non-rooted phone. That rules out a hypervisor, kernel modules, `ptrace`-based sandboxes that need
extra privileges, loop devices, real mounts, `/dev/binder` access and most of the device nodes an
Android system expects. The guest image itself is never modified: unpacking only changes the
container format (sparse/ext4/EROFS images to a file store); everything else is virtualised at
run time.

## 2. Components

| Component | Where | Language | Role |
|---|---|---|---|
| Shell app | `loader/app/` | Java | UI (image library, boot progress, settings), image download / import / unpack driver, input, the `Surface` the guest draws on, audio / clipboard / file bridges, a minimal adb client, foreground services |
| Loader | `loader/` (`main.c`, `elfload/`, `boot.h`) | freestanding C | Static `ET_EXEC` at the fixed address `0x5a00000000`, shipped as `libm0loader.so` in `nativeLibraryDir` (the only place an app may `exec` from). Installs the seccomp filter, then loads the guest's `init` (PIE + interpreter) |
| Shim | `loader/shim/` | freestanding C | Lives in every guest process. SIGSYS handler + dispatcher for trapped system calls, fast paths, signal / clone / exec virtualisation, path views, socket stand-ins |
| User-space kernel service | `ukernel/service/` | Rust | A separate process started before the filter is installed. Implements the Linux semantics the shim forwards: Binder, mount namespaces and APEX activation, procfs / sysfs / selinuxfs / cgroupfs views, properties and bootconfig, goldfish devices, evdev, ALSA, netlink, the network relay and outbound gate, FUSE for `/sdcard` |
| Clean-room Binder | `ukernel/binder/` | Rust | Binder driver state machine (transactions, references, death notifications, freezing), validated against golden traces |
| Image unpacker | `ukernel/unpack/` | Rust | Runs on the phone as `libapposunpack.so`: ZIP → content-addressed store with per-image layout facts |
| Graphics backend | `gfx/` | C++ (gfxstream) | Pinned AOSP gfxstream host backend; decodes the guest's `renderControl` / GLES / Vulkan streams onto the app's `ANativeWindow` |
| Guest agent | `agent/` | Java | Small system app installed into the guest: registers the default network, follows host network changes, triggers media scans |

## 3. One trapped system call

```mermaid
flowchart TD
    A["Guest process<br/>svc #0"] --> B["Host kernel seccomp filter<br/>SECCOMP_RET_TRAP → SIGSYS"]
    B --> C["Shim SIGSYS handler<br/>(its own svc instructions are exempt by address)"]
    C -->|"answerable in-process<br/>getpid, cached state, plain file I/O"| E["write the result into the saved registers → sigreturn"]
    C -->|"needs the kernel service<br/>Binder, mounts, devices, network"| F["request over a SEQPACKET socket<br/>(fds passed with SCM_RIGHTS)"]
    F --> G["User-space kernel service"]
    G --> E
```

The filter exempts the shim's own text range by instruction pointer, which is why the loader must
sit at a fixed address. System calls the host itself blocks for apps land in the same handler and
are emulated or given the errno real Android would return. On older host kernels (Pixel 5,
4.19), newer system calls are mapped onto what the host provides.

## 4. Booting Android

1. The shell app forks and execs the loader with the selected image's store.
2. The loader starts the kernel service, installs the filter and loads the guest `init`. AppOS
   performs first-stage init itself (mount layout, bootconfig, `selinuxfs`), so the guest starts
   in second stage.
3. APEX packages are "activated" by mapping their payloads into per-process mount namespaces
   (loop and device-mapper are simulated as directory mappings), so `linkerconfig`, `zygote` and
   `system_server` see the layout they expect.
4. `netd` / BPF are satisfied with stubs that report programs as loaded; `zygote` gets its
   `unshare` + mount namespace semantics; child reaping uses `PR_SET_CHILD_SUBREAPER`.
5. SurfaceFlinger talks to the emulated goldfish pipe / address-space / sync devices; gfxstream in
   the app process renders the result. The boot-progress screen follows these stages from the
   console log.

## 5. Images and storage

- **Catalog** — `loader/app/catalog/` holds Google's official system-image index
  (`sys-img2-5.xml`) and AppOS's own status file (`status.json`: verified / adapting / unverified,
  expected index digests for verified images).
- **Download / import** — only from `dl.google.com`, or a user ZIP whose size and checksums match
  the catalog. Downloads are resumable and checked before unpacking.
- **Store** — each image gets `files/systems/<id>/store-<n>/`, made current by atomically
  rewriting `store.current`. An interrupted unpack always leaves either the old store or a clean
  "not installed" state. Each Android version keeps its own `/data`.

## 6. Networking and isolation

Guest processes never hold a host internet socket. Each guest socket is a stand-in recorded by the
kernel service: traffic between guest apps is resolved in a guest-local port table; traffic to
the outside goes through a relay in the service process, behind an outbound gate that is closed
by default and controlled by the *Guest networking* setting. DNS for the virtual resolver
(`10.0.2.3`) is answered through the host's system resolver. The guest agent registers a network
with ConnectivityService so apps see a normal default network. Developer mode, when the user
turns it on, deliberately exposes the guest's adb port.

## 7. Host ↔ guest bridges

A control channel (abstract `AF_UNIX`, length-prefixed JSON headers, optional fds) connects the
kernel service and the shell app. Over it run: the adb stream used to install APKs, clipboard
sync, file import / export, battery state, sensors (rotation) and audio output (guest ALSA →
host `AudioTrack`). Input arrives as emulated evdev multitouch and keys.

## 8. What AppOS is not

The guest runs under the same Linux uid as the shell app. AppOS keeps the guest from exposing
listening ports to the host or LAN, but it is **not a security boundary** between guest apps and
the shell app, and it does not hide that it is an emulator.

## 9. Testing

- `tools/x86-test.sh` runs the loader / shim cases (`loader/tests/cases/`) and the Rust suites
  in Docker on x86_64 — this checks protocols and state machines, not the host's SELinux fence.
- `tools/device-run.sh <serial> <label> <prefix|all>` runs the same cases on a real device; only
  enforcing devices count as evidence for anything fence-related.
- `tools/release-smoke.sh` and `tools/ui-flow-check.sh` drive release builds end to end on a
  device (boot, download, import, networking gate, background, diagnostics).
