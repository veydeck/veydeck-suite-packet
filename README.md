# Veydeck 流量解析

Veydeck 流量解析套件镜像，用于 PCAP 流量解析、协议字段检查、流量统计和可视化数据包构造。

Veydeck 是一个可扩展的分布式 Linux 主机运维平台，用于统一管理一台或多台 Linux 主机，并支持通过套件按需扩展平台能力。

## 版本与镜像

套件版本以 `backend/pyproject.toml` 中的 `[project].version` 为准。FastAPI、镜像和 Git 标签使用同一版本。版本脚本需要 Python 3.11 或更高版本。

```bash
./set-version.sh --print
./build-image.sh
```

执行 `./set-version.sh 0.1.0-alpha.4` 可修改套件版本，并同步更新 `backend/uv.lock` 中本项目的版本。预发布后缀支持 `alpha.N`、`beta.N`、`rc.N` 和 `dev.N`。例如 `0.1.0-alpha.4` 在锁文件中记录为 `0.1.0a4`。

设置版本时会同步更新 GitHub Actions 运行名称（`Publish 镜像仓库:版本`）。发布前自动执行 `./set-version.sh --check`，版本不一致时停止发布。

构建默认生成 `veydeck/packet:<版本>`，可通过 `IMAGE_REPOSITORY` 指定其他镜像仓库。提交版本变更后，手动运行 Publish Docker Image 工作流。如果同名 Git 标签已指向其他提交，发布会终止。

运行时由 Veydeck 挂载 HTTPS 证书、私钥和入口令牌。请通过套件中心安装并打开套件。

本仓库只维护套件源码和 Docker 镜像。`.vsp` 套件交付包由 `veydeck-suites` 仓库统一维护和发布。

在 Veydeck 内运行时，后端通过 Suite Runtime SDK 使用 `operation-logs.write` 能力记录 PCAP 上传、解析终态、删除和构建操作。Agent 实例令牌不会暴露给前端。

## 大文件解析

本地上传和文件管理器导入均支持最大 512 MiB 的 PCAP、PCAPNG 文件。文件管理器导入还需要更新节点上的 Veydeck Agent。上传时直接将文件内容写入数据卷，只有完整接收到表单结束标记才会入队。

- 单实例使用一个解析工作线程。每 4000 包或约 1 秒发布一次已写入的结果。进度按文件读取位置计算，读完后还需要生成统计快照。
- 排队中和解析中可以取消。取消会保留原文件与已提交的结果。部分解析、失败和已取消的任务可以重新解析。重试或服务重启后恢复运行中任务时从头建立索引，排队中的任务继续等待，已取消的任务不会自动重启。
- 列表、会话和统计只覆盖已写入的包。打开统计时按当时的包数生成快照，重新打开可以查看最新统计。每段会话最多读取 512 包或 256 KiB 的帧数据，单个更大的帧会独占一段。
- 原始帧只保存在抓包文件中，详情按偏移读取。升级后自动重建旧摘要索引。备份时请同时保留整个数据卷中的数据库及原始文件。不要单独移动或覆盖原文件。
- 文件大小不能直接推算索引大小。小包越多，需要的磁盘空间越大。上传及写入索引时默认预留 128 MiB。若空间不足，请释放数据卷空间后重新解析。单条帧记录超过 4 MiB 时停止解析并显示原因。
- TCP 异常检测最多保留最近活跃的 16384 个单向连接和全局 131072 条载荷序列号。较早的记录淘汰后，与其相关的重复 SYN、重传或乱序可能漏报或误判。

## 本地压测

在 Linux 的 `backend` 目录执行。脚本在临时目录生成合成抓包，使用 ASGI 客户端执行上传、后台解析、末页查询、详情和统计校验，并验证超出 512 MiB 一个字节时返回 413。请为小包测试准备至少 4 GiB 可用空间。临时目录在正常结束时自动清理。

```bash
uv run --frozen python -m benchmarks.capture --length 496
uv run --frozen python -m benchmarks.capture --length 496 --tcp
uv run --frozen python -m benchmarks.capture --length 64
```

结果中的 `parse_s` 从上传返回后计时，包含统计生成和最多约 0.2 秒的轮询间隔。`max_rss_mib` 是整个测试进程的峰值驻留内存，`sqlite_mib` 包括数据库和 WAL 等辅助文件，不含原始抓包。样本使用 256 组端点，末包补足目标文件长度。实际速度随协议、端点数量和磁盘性能变化。压测不包含跨节点网络、TLS 或实际 Agent 审计写入。
