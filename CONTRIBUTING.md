# Contributing to AppOS · 贡献指南

[English](#english) · [中文](#中文)

## English

Issues, run reports for unverified Android versions and pull requests are all welcome.

- **Bugs**: open an issue with steps to reproduce, phone model and Android version, AppOS version
  and relevant logs. Review a diagnostics ZIP before attaching it.
- **New Android versions**: see the [adaptation guide](docs/adaptation.md).
- **Security issues**: report privately, see [SECURITY.md](SECURITY.md).
- **Pull requests**: describe the purpose and list the commands you ran with their results. Keep a
  change focused; add a test that fails without it (`loader/tests/cases/`, Rust unit tests or
  `loader/app/test/`).

Contributions are licensed under Apache-2.0 (inbound = outbound); no CLA is required.

Maintainers develop in a private repository and publish to this one with an automated sync, so
merged pull requests are carried back into development and appear again in later sync commits.
Some source comments cite internal design documents (`docs/12 §…`, `M7-04`, …) that are not
published; the code and its tests are the reference.

### Build and test

Run from the repository root. `tools/android-env.sh` locates the SDK, NDK and JDK; on macOS set
`export JAVA_HOME=$(/usr/libexec/java_home)` first.

```bash
bash loader/build.sh aarch64
bash ukernel/build.sh all
bash loader/app/build.sh                 # debug APK
bash loader/app/build.sh --release       # release APK (signed with the debug key unless
                                         # APPOS_SIGNING_PROPERTIES points at a release key)
bash tools/x86-test.sh all               # needs Docker (local or remote engine)
bash tools/x86-rust-test.sh all          # needs Docker
bash loader/app/jvmtest.sh
bash tools/device-run.sh <serial> <label> all
```

UI code uses only the theme tokens (`loader/app/res/values{,-night}/colors.xml`, `Tokens`) and
the components in `Ui.java`; the design system is in [`docs/design/`](docs/design/DESIGN.md).
Before submitting UI changes run `bash tools/ui-lint.sh`, `bash tools/design-tokens.sh --check`
and `bash tools/strings-check.sh` (English and Chinese strings must stay in step).

### License inventory and images

After changing dependencies or `gfx/bom.tsv`, regenerate the inventory and include it in the PR:

```bash
bash tools/licenses.sh
bash tools/licenses.sh --check
```

It uses only the Python standard library, Cargo's offline lock and crate license files already
present, plus `gfx/bom.tsv`, `gfx/PIN` and `tools/license-texts/`; it downloads nothing.

Never commit Android system images or anything derived from them (unpacked files, stores,
modified copies, data archives). AppOS does not distribute system images; they are published by
Google under the Android SDK License.

## 中文

欢迎提交 issue、未验证版本的运行报告和 PR。

- **问题**：附上复现步骤、手机型号与系统版本、AppOS 版本和相关日志；诊断 zip 请先检查内容再附上。
- **适配新的 Android 版本**：见[适配指南](docs/adaptation.md)。
- **安全问题**：请私下报告，见 [SECURITY.md](SECURITY.md)。
- **PR**：说明改动目的，列出你跑过的验证命令与结果。一个 PR 只做一件事，并附一个没有这项改动就会失败的用例
  （`loader/tests/cases/`、Rust 单测或 `loader/app/test/`）。

贡献按 Apache-2.0 授权，入站许可与出站许可相同，不要求签署 CLA。

维护者在私有开发仓库里开发，用同步脚本发布到本仓库：合并进来的 PR 会被带回开发仓库，并在之后的同步提交里再次出现。
部分源码注释引用了未公开的内部设计文档（如 `docs/12 §…`、`M7-04`），以代码和用例为准。

构建、测试、界面约定与许可清单的命令同上文英文部分。不要提交 Android 系统镜像及其派生文件（解包后的文件、store、
修改副本与镜像数据归档）；镜像由 Google 以 Android SDK License 发布，AppOS 不分发。
