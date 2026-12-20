<div align="center">

# AppOS

**在普通 Android App 里运行未修改的官方 Android 系统镜像，无需 root。**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/jacksonlin-labs/AppOS?include_prereleases&sort=semver)](https://github.com/jacksonlin-labs/AppOS/releases)
![Host](https://img.shields.io/badge/host-Android%2014%2B%20arm64%20·%204%20KB%20pages-3ddc84)
![Guest](https://img.shields.io/badge/guest-Android%2014%20verified-3ddc84)
[![Website](https://img.shields.io/badge/website-jacksonlin--labs.github.io%2Fappos-2B57C9)](https://jacksonlin-labs.github.io/appos/)

**[项目主页与交互演示](https://jacksonlin-labs.github.io/appos/)** · [English](README.md) · 简体中文

</div>

AppOS 是装在手机 App 里的「第二个 Android」。它在普通应用沙箱（`untrusted_app`）内启动 Google
官方 Android 模拟器系统镜像（arm64），**镜像一字节不改**：不 root、不用虚拟机 / hypervisor、不换内核。
取而代之的是一个**用户态内核**：拦截客户机的系统调用，在用户态模拟 Android 需要的 Linux 接口、Binder
以及模拟器的虚拟硬件。

<p align="center">
  <img src="docs/screenshots/home.png" width="19%" alt="主界面：镜像库" />
  <img src="docs/screenshots/license.png" width="19%" alt="镜像许可弹层" />
  <img src="docs/screenshots/boot.png" width="19%" alt="开机阶段" />
  <img src="docs/screenshots/guest-desktop.png" width="19%" alt="Android 14 客户机桌面" />
  <img src="docs/screenshots/guest-panel.png" width="19%" alt="悬浮面板" />
</p>
<p align="center"><sub>主界面与镜像库 · 镜像许可 · 开机阶段 · Android 14 客户机 · 悬浮面板（Pixel 7）</sub></p>

> [!IMPORTANT]
> AppOS 是**实验性、非商业**项目，**不是安全沙箱**，请不要用它隔离不可信应用。客户机里没有 Google
> 服务；AppOS 不绕过 Play Integrity，也不绕过任何风控。

## 功能

- **镜像库**：列出 Google 官方 arm64 系统镜像（Android 5 – 17），每个版本标注「已验证 / 适配中 / 未验证」。
  直接从 `dl.google.com` 下载（可断点续传、自动校验），也可以导入你已有的未修改官方 zip。
- **不分发镜像**：APK 里不含任何系统镜像。由你阅读 Android SDK License 后自行决定是否同意；同一许可版本只需同意一次。
- **手机上解包、多版本共存**：镜像在手机上解包进内容寻址存储；每个 Android 版本的数据分开保存；解包中断也不会把已装版本弄坏。
- **真实开机、逐段可见**：加载镜像 → 内核与 init → 系统服务 → 桌面，可随时展开控制台日志；某一步长时间无进展会主动询问，而不是一直卡着。
- **日常使用**：多点触控、音频输出（跟随宿主音频焦点）、自动旋转、双向剪贴板、`/sdcard`、文件导入导出、电量同步、后台继续运行与息屏保持唤醒。
- **装应用**：壳 App 内置最小 adb 客户端，从悬浮面板「装应用」即可把 APK 装进客户机；可选的开发者模式为你自己的工具开放 adb。
- **联网可选且隔离**：客户机从不持有宿主的网络 socket，全部流量经宿主侧中继和出站闸门，闸门**默认关闭**；DNS 由宿主系统解析器代答。
- **诊断透明**：可导出诊断 zip，或在逐项核对 5 个字段后打开预填好的 GitHub 报告。不自动上传任何东西，没有遥测。
- 中英文界面，浅色 / 深色主题。

## 支持的设备

| 宿主 | 状态 |
|---|---|
| **Pixel 7** · Android 17 · 内核 6.1 | 官方支持，全量回归 476/476 |
| **Pixel 5** · Android 14 · 内核 4.19 | 官方支持，全量回归 476/476 |
| 其他 arm64、Android 14+、4 KB 页的手机 | 尽力而为；首启自检会告诉你检测结果 |
| 16 KB 内存页设备 | 不支持 |

| 客户机镜像 | 状态 |
|---|---|
| Android 14（`arm64-v8a-34_r04`） | **已验证** |
| Android 5 – 13、15 – 17 | 未验证：欢迎试用并参与适配（见[适配指南](docs/adaptation.md)） |

建议 8 GB 内存；下载一份镜像需约 6 GB 空闲存储（Android 14 装好后约占 2.2 GB）。客户机运行时约占 1.3–1.9 GB 内存。

## 快速开始

1. 从 **[Releases](https://github.com/jacksonlin-labs/AppOS/releases)** 下载最新 APK，并用附带的 `.sha256` 文件核对校验和。
2. 安装后打开 AppOS。三步首启向导会检查设备，并引导你在开发者选项里打开「停用子进程限制」（必需，见[指南](manual/phantom-process.md)）。
3. 在主界面选 **Android 14**，阅读并同意镜像许可，等待下载与解包完成（几分钟）。
4. 点「启动」。首次开机约 1–2 分钟，完成后自动进入客户机桌面。右上角悬浮按钮可回到主界面、装应用、导入导出文件或关机。

完整的[用户手册](manual/README.md)涵盖安装、联网、文件、开发者模式与常见问题；使用前请先读[已知限制](manual/known-limitations.md)。

## 工作原理

```mermaid
flowchart TB
    subgraph app["Android App · untrusted_app · 无 root"]
        shell["<b>壳 App</b>（Java）<br/>界面 · 镜像库 · 下载与解包 · 输入 · Surface · adb 客户端"]
        loader["<b>loader + shim</b>（C）<br/>固定地址静态 ELF 加载器 · seccomp SECCOMP_RET_TRAP · 常驻每个客户机进程的 SIGSYS 处理函数"]
        guest["<b>客户机</b>：官方 Android 模拟器镜像<br/>init · zygote · system_server · 应用（arm64）"]
        ukernel["<b>用户态内核</b>（Rust）<br/>系统调用语义 · 净室 Binder · 挂载与 APEX · goldfish 设备 · 属性 · 网络中继与闸门"]
        gfx["<b>gfxstream 宿主后端</b><br/>把客户机 GLES / Vulkan 指令流解码到 App 的 Surface"]
    end
    shell -- "fork + exec" --> loader
    loader -- "加载" --> guest
    guest -- "每条 svc 陷入（SIGSYS）" --> loader
    loader -- "shim 答不了的请求" --> ukernel
    guest -- "图形指令流" --> gfx
    gfx --> shell
```

客户机执行的每条 `svc` 都会陷入它自己地址空间里的 SIGSYS 处理函数：简单的调用就地应答，其余转给用户态内核服务。
客户机看不到宿主真实内核。细节见[架构概览](docs/architecture.md)（英文）。

## 从源码构建

需要 macOS 或 Linux（Windows 可用 Git Bash）、JDK 21、Android SDK（NDK 与 build-tools 版本锁定在
[`tools/toolchain.lock`](tools/toolchain.lock)）、Rust（版本由 `ukernel/rust-toolchain.toml` 锁定），以及运行
x86_64 测试用的 Docker。项目不用 Gradle，脚本直接调用 clang、aapt2、d8 与 apksigner。

```bash
bash tools/toolchain.sh --check        # 核对锁定的 SDK / NDK / Rust
bash loader/build.sh aarch64           # loader 与 shim
bash ukernel/build.sh all              # 用户态内核服务
bash loader/app/build.sh               # 调试 APK  -> loader/out/app/appos-m1.apk
bash loader/app/build.sh --release     # 发布 APK -> loader/out/app/appos-release.apk
```

首次构建 App 会拉取并编译锁定版本的 gfxstream 后端（`gfx/`），并下载 AOSP 公开的平台测试密钥给客户机代理签名
（`agent/fetch-key.sh`）。测试：

```bash
bash tools/x86-rust-test.sh all        # Rust 单测（Docker）
bash tools/x86-test.sh all             # loader / shim 用例，x86_64（Docker）
bash loader/app/jvmtest.sh             # 壳 App JVM 单测
bash tools/device-run.sh <serial> <label> all   # 在已连接的真机上跑全量用例
bash tools/ci-local.sh                 # CI 跑的内容
```

约定与许可清单的维护方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 目录结构

| 路径 | 内容 |
|---|---|
| `loader/` | 静态加载器与进程内 shim（C）、x86_64 / 真机用例、壳 App（`loader/app/`） |
| `ukernel/` | 用户态内核服务（Rust workspace）：Binder、文件系统、设备、网络、镜像解包器 |
| `gfx/` | 锁定版本的 gfxstream 宿主后端构建、补丁与物料清单 |
| `agent/` | 客户机侧代理（默认网络、剪贴板、文件、电量） |
| `tools/` | 构建、测试、发布与许可工具 |
| `manual/` | 用户手册（中文） |
| `docs/` | 架构、适配指南、设计规范、截图 |

## 参与贡献

欢迎提交问题、未验证版本的运行报告和 PR。请先读 [CONTRIBUTING.md](CONTRIBUTING.md)；适配新的 Android
版本见[适配指南](docs/adaptation.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

## 许可

AppOS 以 [Apache License 2.0](LICENSE) 开源。第三方组件及其许可见
[THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt)，另见 [NOTICE](NOTICE)。

Binder 为净室实现（只使用带 syscall note 例外的 GPL-2.0 UAPI 头文件）。Android 系统镜像是 Google 的软件，
以 Android SDK License 发布，AppOS 不分发它们。AppOS 与 Google 无关，也未获其认可。Android 是 Google LLC 的商标。
