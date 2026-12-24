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
