# m6_04 的外部端（M6-04）

`m6_04_*` 用例要一台「外部机器」：TCP / UDP 回显在 17007（UDP 每次回显前先从 17008 发一个 `stranger`），HTTP 在 18080（`/100m.bin` 100 MiB，`/ok`）。

- x86_64 闭环：`loader/tests/x86/compose.yaml` 的 `peer` 服务，`bash tools/x86-test.sh <前缀>` 自动构建并拉起，地址 `172.30.204.10`。
- 真机：同一镜像在局域网 Docker 引擎上常驻，端口发布在引擎主机的局域网 IP 上（下文记为 `<docker-host>`，不用 bind mount）：

```bash
docker compose -f loader/tests/x86/compose.yaml build peer
docker run -d --name appos-m6-04-peer --restart unless-stopped -p <docker-host>:17007:17007/tcp -p <docker-host>:17007:17007/udp -p <docker-host>:18080:18080/tcp appos-x86-peer
```

`tools/device-run.sh` 把地址写进 App 的 `files/m6_04_peer`（用 `APPOS_M6_04_PEER=<docker-host>` 指定）。用完可以留着。

M6-13：外部端把每个到达的 TCP 连接与 UDP 报文记一行到 stdout（`peer <UTC 时间> tcp|udp <源 IP> <源端口> [长度]`，不记内容；HTTP 请求由 nginx 的访问日志记）。`tools/release-smoke.sh … egress` 用 `docker logs --since` 读这段时间的行，判断出站闸门关时手机有没有报文到达。改了 `peer.py` 之后按上面两条命令重建、重启（先 `docker rm -f appos-m6-04-peer`）。
