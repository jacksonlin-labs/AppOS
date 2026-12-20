# x86_64 开发闭环

在仓库根目录执行，本机用 NDK 编译，容器只打包、运行产物：

```bash
bash loader/build.sh x86_64
bash ukernel/build.sh x86_64
cp ukernel/out/x86_64/libapposkernel.so loader/out/x86_64/
docker compose -f loader/tests/x86/compose.yaml up --build --exit-code-from suite
```

默认运行全量用例，Compose 透传 `suite` 的退出码；非 0 表示失败，末行 `{"check":"done"}` 只表示运行结束。
单个用例或一组前缀用 `bash tools/x86-test.sh <前缀>`（也支持 `all`），会先重新编译 loader 与服务并把服务放到 loader 旁边；容器 stdout 直接输出。Rust 单测走 `bash tools/x86-rust-test.sh <crate|all>`。
编译后运行 `bash loader/tests/x86/negative.sh`，用不存在的前缀检查非 0 退出码和 `"result":"fail"`，证明失败能传出。
脚本已设置 `MSYS_NO_PATHCONV=1`，防止 Windows Git Bash 改写 `/appos/...` 参数。

Docker context 指向一台 Linux/amd64 引擎（本机或局域网远程引擎均可）；远程引擎时端口在引擎主机的 IP 上，不在 `localhost`，本套件无需开放端口。
外部端 `peer/` 的 17009/udp 是 M8-14 的第二个 UDP 回显目的地；真机用例使用的局域网常驻容器需要发布该端口。
不用 bind mount 或 volumes，产物通过 `COPY` 进入 `alpine:3`。构建 context 只有 `loader/out/x86_64` 的编译产物，无需 `.dockerignore`；容器中没有 NDK，也不安装依赖。

**这个环境只验协议与状态机，不验围栏。** Docker 默认 seccomp profile 不等同 Android 宿主过滤器，不能证明：

- 宿主过滤器叠加、IP 豁免与 `si_errno` 优先级。
- 宿主屏蔽号：这里没有 Android 宿主屏蔽号，`m1_04_live_host_blocked`、`m1_04_live_self_host_blocked` 在此降级。
- Android 上固定地址 exec 与 SELinux 放行。
- aarch64 专属行为，例如 `m1_03_two_args` 的参数转发、ART 继承的信号掩码。
- Android 镜像的 linker64；这里用 Alpine 的真实 PIE `/bin/busybox` 与 musl 解释器验证加载路径。

围栏只认真机 enforcing，证据见 `research/evidence/g2/`、`research/m0/SUMMARY.md`、`research/m1/SUMMARY.md`；x86_64 绿灯不得升级为围栏证据。
