# 参与适配 · Adapting Android versions

[中文](#中文) · [English](#english)

---

## 中文

AppOS 目前只有 **Android 14**（`arm64-v8a-34_r04`）通过了全量回归，标为「已验证」。主界面镜像库里的其他
官方 arm64 版本（Android 5 – 13、15 – 17）是「未验证」：可能解不了包、开机卡住或运行出错。这页说明怎样帮
这些版本走向「已验证」。

### 三档状态

| 状态 | 含义 | 在哪里定义 |
|---|---|---|
| 已验证 | 在两台官方支持机型（Pixel 5 / Pixel 7）上通过全量回归 | `loader/app/catalog/status.json` 中 `"status": "verified"` |
| 适配中 | 有人认领了这个版本，附带一个追踪 issue | `"status": "adapting"` + `"issue": "https://github.com/jacksonlin-labs/AppOS/issues/<n>"` |
| 未验证 | 尚未有人适配，可以试用并提交运行报告 | 默认状态（目录里的其他条目） |

### 第一步：提交运行报告（不需要写代码）

1. 在主界面下载或导入目标版本，启动它。
2. 出现异常弹窗时点「参与适配」→「提交运行报告」。AppOS 会先显示要带进 issue 的 5 个字段（AppOS 版本、镜像
   id 与 API、卡住阶段与原因码、手机型号、手机系统），你确认后才会打开 GitHub 预填页面。
3. 需要更多信息时，在异常弹窗或镜像详情页点「导出诊断信息」，**检查内容后**手动附到 issue。AppOS 不会自动上传任何东西。

所有适配相关的 issue 都带 [`adaptation`](https://github.com/jacksonlin-labs/AppOS/issues?q=is%3Aissue+label%3Aadaptation)
标签；先搜一下是否已有同版本的报告，有的话在原 issue 下补充。讨论在 [Discussions](https://github.com/jacksonlin-labs/AppOS/discussions)。

### 第二步：认领一个版本

在该版本的 issue 下留言认领，维护者会把它标为「适配中」并在 `status.json` 里写上追踪 issue，App 的下一个版本
就会在镜像库显示。适配通常按这个顺序推进：

1. **解包**：`ukernel/unpack/` 要能把该版本的 zip 解成 store（LP 分区表、ext4 / EROFS、ramdisk、APEX 清单都写进
   store 的 `layout.json`）。新的镜像布局先在这里补。
2. **开机**：对照开机阶段页卡住的那一段（内核与 init → 系统服务 → 桌面）和控制台日志，找出客户机依赖、
   而 AppOS 还没模拟的系统调用、设备节点、文件系统视图或 Binder 行为，在 `loader/shim/` 与 `ukernel/service/` 补齐。
   新版本常见的差异：新增或改号的系统调用、内核接口版本（`ikconfig`、BPF、cgroup 布局）、APEX 与 linkerconfig 布局、
   新的 HAL / 服务依赖。
3. **用例**：每个修复都配一个能区分修复前后的用例（`loader/tests/cases/`，或 Rust 单测），先在 x86_64 上跑
   `bash tools/x86-test.sh <前缀>`，再在真机上跑 `bash tools/device-run.sh <serial> <label> <前缀>`。
4. **回归**：目标版本能稳定开机、日常功能可用后，在至少一台官方支持机型上跑全量
   `bash tools/device-run.sh <serial> <label> all`，并确认 Android 14 的全量回归没有退化。

### 第三步：标为「已验证」

维护者在两台官方支持机型上复跑全量回归，把 `status.json` 的条目改为 `verified`，填入 store 索引的期望摘要
（`indexes`）与 `verifiedOn`，随下一个版本发布。改 `status.json` 后用 `bash tools/catalog.sh --check` 检查。

提交 PR 前请读 [CONTRIBUTING.md](../CONTRIBUTING.md)。

---

## English

Only **Android 14** (`arm64-v8a-34_r04`) has passed AppOS's full regression and is marked
*Verified*. The other official arm64 versions in the image library (Android 5 – 13, 15 – 17) are
*Unverified*: they may fail to unpack, hang during boot or crash. This page explains how to move a
version towards *Verified*.

### The three states

| State | Meaning | Defined in |
|---|---|---|
| Verified | Full regression passes on both officially supported devices (Pixel 5 / Pixel 7) | `loader/app/catalog/status.json`: `"status": "verified"` |
| Adapting | Someone has claimed the version; it has a tracking issue | `"status": "adapting"` + `"issue": "https://github.com/jacksonlin-labs/AppOS/issues/<n>"` |
| Unverified | Nobody is adapting it yet; try it and send a run report | default for every other catalog entry |

### Step 1 — send a run report (no code needed)

1. Download or import the version from the home screen and start it.
2. When the error dialog appears, tap **Help adapt → Submit a run report**. AppOS first shows the
   five fields that go into the issue (AppOS version, image id and API, the stage and reason code
   where it stopped, phone model, phone OS); GitHub opens only after you confirm.
3. If more detail is needed, use **Export diagnostics** in the error dialog or the image details
   page, **review the ZIP**, and attach it to the issue yourself. AppOS never uploads anything.

Adaptation issues carry the
[`adaptation`](https://github.com/jacksonlin-labs/AppOS/issues?q=is%3Aissue+label%3Aadaptation)
label — search first and add to an existing report for the same version. Discussion happens in
[Discussions](https://github.com/jacksonlin-labs/AppOS/discussions).

### Step 2 — claim a version

Comment on the version's issue to claim it; a maintainer marks it *Adapting* and records the
tracking issue in `status.json`, so the next app release shows it in the library. Work usually
goes in this order:

1. **Unpack** — `ukernel/unpack/` must turn the version's ZIP into a store (LP partition tables,
   ext4 / EROFS, ramdisk and the APEX list end up in the store's `layout.json`). New image layouts
   are added here first.
2. **Boot** — take the stage the boot screen stopped at (kernel & init → system services →
   desktop) and the console log, find the system calls, device nodes, file-system views or Binder
   behaviour the guest needs and AppOS does not emulate yet, and add them in `loader/shim/` and
   `ukernel/service/`. Typical differences between versions: new or renumbered system calls,
   kernel interface versions (`ikconfig`, BPF, cgroup layout), APEX and linkerconfig layout, new
   HAL / service dependencies.
3. **Tests** — every fix comes with a case that fails before it and passes after it
   (`loader/tests/cases/` or a Rust unit test): run `bash tools/x86-test.sh <prefix>` on x86_64,
   then `bash tools/device-run.sh <serial> <label> <prefix>` on a device.
4. **Regression** — once the version boots reliably and daily features work, run the full suite
   `bash tools/device-run.sh <serial> <label> all` on at least one supported device and confirm
   Android 14 did not regress.

### Step 3 — mark it *Verified*

A maintainer reruns the full regression on both supported devices, switches the `status.json`
entry to `verified` with the expected store index digests (`indexes`) and `verifiedOn`, and ships
it in the next release. Check `status.json` edits with `bash tools/catalog.sh --check`.

Please read [CONTRIBUTING.md](../CONTRIBUTING.md) before opening a pull request.
