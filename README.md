<div align="center">

# AppOS

**Run unmodified official Android system images inside an ordinary Android app — no root.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/jacksonlin-labs/AppOS?include_prereleases&sort=semver)](https://github.com/jacksonlin-labs/AppOS/releases)
![Host](https://img.shields.io/badge/host-Android%2014%2B%20arm64%20·%204%20KB%20pages-3ddc84)
![Guest](https://img.shields.io/badge/guest-Android%2014%20verified-3ddc84)
[![Website](https://img.shields.io/badge/website-jacksonlin--labs.github.io%2Fappos-2B57C9)](https://jacksonlin-labs.github.io/appos/)

**[Website &amp; interactive demo](https://jacksonlin-labs.github.io/appos/)** · English · [简体中文](README.zh-CN.md)

</div>

AppOS is a second Android that lives in an app on your phone. It boots Google's official
Android Emulator system images (arm64) **byte for byte unmodified**, inside a normal app sandbox
(`untrusted_app`): no root, no hypervisor, no custom kernel. Instead, a **user-space kernel**
intercepts the guest's system calls and emulates the Linux interfaces, Binder and the emulator's
virtual hardware that Android expects.

<p align="center">
  <img src="docs/screenshots/home.png" width="19%" alt="Home: image library" />
  <img src="docs/screenshots/license.png" width="19%" alt="Image license sheet" />
  <img src="docs/screenshots/boot.png" width="19%" alt="Boot progress" />
  <img src="docs/screenshots/guest-desktop.png" width="19%" alt="Android 14 guest desktop" />
  <img src="docs/screenshots/guest-panel.png" width="19%" alt="Floating panel" />
</p>
<p align="center"><sub>Home &amp; image library · image license · boot progress · Android 14 guest · floating panel (Pixel 7)</sub></p>

> [!IMPORTANT]
> AppOS is an **experimental, non-commercial** project. It is **not a security sandbox** — do not
> use it to isolate untrusted apps. It does not include Google Play services, and it does not
> bypass Play Integrity or any anti-fraud checks.

## Features

- **Image library** — browse Google's official arm64 system images (Android 5 – 17), each marked
  *Verified*, *Adapting* or *Unverified*. Download straight from `dl.google.com` (resumable, with
  checksum verification) or import an unmodified official ZIP you already have.
- **No images redistributed** — AppOS ships no system image. You read the Android SDK License and
  decide yourself; one consent covers every image under the same license version.
- **On-device unpacking & multiple versions** — images are unpacked on the phone into a
  content-addressed store; every Android version keeps its own data; switching is safe even if an
  unpack is interrupted.
- **Real boot, shown step by step** — load image → kernel & init → system services → desktop,
  with the console log one tap away and stall detection instead of silent hangs.
- **Daily-use integration** — multi-touch, audio output (follows host audio focus), auto-rotation,
  two-way clipboard, `/sdcard`, file import/export, battery state, background running and
  keep-awake switches.
- **Install apps** — a built-in minimal adb client installs APKs into the guest from the floating
  panel; an optional developer mode exposes adb for your own tools.
- **Opt-in networking with isolation** — the guest never holds a host network socket: all traffic
  goes through a host-side relay behind an outbound gate that is **off by default**; DNS is
  answered by the host resolver.
- **Transparent diagnostics** — export a diagnostics ZIP or open a pre-filled GitHub report after
  reviewing exactly which five fields are included. Nothing is uploaded automatically; no
  telemetry.
- Chinese and English UI, light and dark themes.

## Supported devices

| | Status |
|---|---|
| **Pixel 7** · Android 17 · kernel 6.1 | Officially supported, full regression (476/476) |
| **Pixel 5** · Android 14 · kernel 4.19 | Officially supported, full regression (476/476) |
| Other arm64 phones, Android 14+, 4 KB pages | Best effort; the first-run check tells you what it finds |
| Devices with 16 KB memory pages | Not supported |

| Guest image | Status |
|---|---|
| Android 14 (`arm64-v8a-34_r04`) | **Verified** |
| Android 5 – 13, 15 – 17 | Unverified — try them and help adapt them (see [adaptation guide](docs/adaptation.md)) |

Recommended: 8 GB RAM and ~6 GB of free storage for a download (an installed Android 14 takes
about 2.2 GB). A running guest uses roughly 1.3–1.9 GB of memory.

## Getting started

1. Download the latest APK from **[Releases](https://github.com/jacksonlin-labs/AppOS/releases)**
   and check it against the attached `.sha256` file.
2. Install it and open AppOS. The three-step first-run wizard checks your device and walks you
   through turning off Android's *child process restrictions* (Phantom Process Killer) in
   Developer options — required, see the [guide](manual/phantom-process.md).
3. On the home screen pick **Android 14**, read and accept the image license, and let it download
   and unpack (a few minutes).
4. Tap **Start**. The first boot takes 1–2 minutes; you land on the guest desktop. Use the
   floating button (top right) to go home, install apps, move files or shut down.

The full [user manual](manual/README.md) (Chinese) covers installation, networking, files,
developer mode, the FAQ and the [known limitations](manual/known-limitations.md) — please read the
limitations before relying on AppOS.

## How it works

```mermaid
flowchart TB
    subgraph app["Android app · untrusted_app · no root"]
        shell["<b>Shell app</b> (Java)<br/>UI · image library · download &amp; unpack · input · Surface · adb client"]
        loader["<b>Loader + shim</b> (C)<br/>fixed-address static ELF loader · seccomp SECCOMP_RET_TRAP · SIGSYS handler in every guest process"]
        guest["<b>Guest</b>: official Android Emulator image<br/>init · zygote · system_server · apps (arm64)"]
        ukernel["<b>User-space kernel</b> (Rust)<br/>syscall semantics · clean-room Binder · mounts &amp; APEX · goldfish devices · properties · network relay &amp; gate"]
        gfx["<b>gfxstream host backend</b><br/>decodes guest GLES / Vulkan onto the app's Surface"]
    end
    shell -- "fork + exec" --> loader
    loader -- "loads" --> guest
    guest -- "every svc traps (SIGSYS)" --> loader
    loader -- "requests the shim cannot answer" --> ukernel
    guest -- "graphics streams" --> gfx
    gfx --> shell
```

Every `svc` the guest executes traps into a SIGSYS handler in its own address space; simple calls
are answered in place, the rest are forwarded to the user-space kernel service. The guest never
sees the host kernel directly. Read the [architecture overview](docs/architecture.md) for the
details.

## Building from source

Requirements: macOS or Linux (Windows via Git Bash), JDK 21, Android SDK with the NDK and
build-tools pinned in [`tools/toolchain.lock`](tools/toolchain.lock), Rust (toolchain pinned by
`ukernel/rust-toolchain.toml`), and Docker for the x86_64 test suites. There is no Gradle: the
scripts drive clang, aapt2, d8 and apksigner directly.

```bash
bash tools/toolchain.sh --check        # verify the pinned SDK / NDK / Rust
bash loader/build.sh aarch64           # loader + shim
bash ukernel/build.sh all              # user-space kernel service
bash loader/app/build.sh               # debug APK  -> loader/out/app/appos-m1.apk
bash loader/app/build.sh --release     # release APK -> loader/out/app/appos-release.apk
```

The first app build fetches and builds the pinned gfxstream backend (`gfx/`) and AOSP's public
platform test key for the guest agent (`agent/fetch-key.sh`). Tests:

```bash
bash tools/x86-rust-test.sh all        # Rust unit tests (Docker)
bash tools/x86-test.sh all             # loader/shim suites on x86_64 (Docker)
bash loader/app/jvmtest.sh             # shell-app JVM tests
bash tools/device-run.sh <serial> <label> all   # full suite on a connected device
bash tools/ci-local.sh                 # what CI runs
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for conventions and the license-inventory workflow.

## Repository layout

| Path | Contents |
|---|---|
| `loader/` | Static loader and the in-process shim (C), x86_64/device test cases, and the shell app (`loader/app/`) |
| `ukernel/` | User-space kernel service (Rust workspace): Binder, file systems, devices, networking, image unpacker |
| `gfx/` | Pinned gfxstream host backend build, patches and bill of materials |
| `agent/` | Guest-side agent app (default network, clipboard, files, battery) |
| `tools/` | Build, test, release and license tooling |
| `manual/` | User manual (Chinese) |
| `docs/` | Architecture, adaptation guide, design system, screenshots |

## Contributing

Bug reports, run reports for unverified Android versions, and pull requests are welcome. Start
with [CONTRIBUTING.md](CONTRIBUTING.md); adapting a new Android version is described in the
[adaptation guide](docs/adaptation.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

AppOS is licensed under the [Apache License 2.0](LICENSE). Third-party components and their
licenses are listed in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt); see also
[NOTICE](NOTICE).

The Binder implementation is clean-room (only the GPL-2.0-with-syscall-note UAPI headers are used).
Android system images are Google's software, published under the Android SDK License; AppOS does
not distribute them. AppOS is not affiliated with or endorsed by Google. Android is a trademark of
Google LLC.
