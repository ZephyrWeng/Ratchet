# 团队扫描服务（scangateway）

把服务器上装的 semgrep 与 trivy 包装成一个 HTTP 服务，团队成员不必各自安装引擎，也不必把几 GB 的漏洞库拉到本机。

服务本身不做任何扫描逻辑，只负责：排队、隔离执行、把 SARIF 存下来并给出下载地址。扫描结果的解释权留给调用方（Ratchet 的引擎层直接吃 SARIF）。

## 部署形态

| 项 | 值 |
| --- | --- |
| 主机 | `<scan-host>`（Ubuntu 24.04，2 核 / 1G 内存） |
| 端口 | `28089`（18088 被 frps 占用） |
| 进程 | `systemd` 单元 `scangateway.service`，运行用户 `scan` |
| 二进制 | `/usr/local/bin/scangateway` |
| 配置 | `/etc/scangateway.env`（600，含 token） |
| 工作区 | `/var/lib/scangateway/<job_id>/` |
| 许可的路径源 | `/srv/repos`、`/opt` |

## API

所有接口除 `/healthz` 外都需要 `Authorization: Bearer <token>`。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 存活检查，不需要鉴权 |
| GET | `/v1/engines` | 可用引擎列表 |
| POST | `/v1/scans` | 创建扫描，返回 202 + job |
| GET | `/v1/scans/{id}` | 查询状态与各引擎结果 |
| GET | `/v1/scans/{id}/sarif/{engine}` | 下载该引擎的 SARIF |
| DELETE | `/v1/scans/{id}` | 取消排队中的任务 |

请求体：

```json
{
  "source": { "kind": "path", "path": "/opt/demo-java" },
  "engines": ["semgrep", "trivy"],
  "timeout_sec": 600
}
```

`source.kind` 两种：

- `path`：服务器上已存在的目录，必须落在 `SCAN_ALLOW_ROOTS` 内；
- `git`：`{ "kind": "git", "url": "https://github.com/org/repo.git", "ref": "main" }`，主机必须在 `SCAN_GIT_ALLOW_HOSTS` 内。

`engines` 省略时两个都跑。任务状态：`queued → running → succeeded | failed | canceled`。**部分引擎失败时状态仍是 `succeeded`**，但 `error` 字段会写 `1 of 2 engines failed`，对应引擎的 `results[].error` 也有原因——这条是刻意的，半份报告比没有报告有用，但不能让人误以为全绿。

## 调用示例

```bash
TOKEN=<你的 token>
API=http://<scan-host>:28089

# 发起
curl -s -X POST $API/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"source":{"kind":"git","url":"https://github.com/org/repo.git","ref":"main"},"engines":["semgrep","trivy"]}'

# 轮询
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/scans/<job_id>

# 取报告
curl -s -H "Authorization: Bearer $TOKEN" \
  $API/v1/scans/<job_id>/sarif/semgrep -o semgrep.sarif
```

Go 调用片段：

```go
req, _ := http.NewRequest("POST", api+"/v1/scans", bytes.NewReader(payload))
req.Header.Set("Authorization", "Bearer "+token)
req.Header.Set("Content-Type", "application/json")
```

## 配置项

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SCAN_ADDR` | `127.0.0.1:18088` | 监听地址 |
| `SCAN_TOKEN` | 空 | 为空则**不鉴权**，仅限本机 |
| `SCAN_WORK` | `/var/lib/scangateway` | 工作区 |
| `SCAN_WORKERS` | `1` | 并发扫描数；1G 内存的机器别调大 |
| `SCAN_ALLOW_ROOTS` | 空 | 允许的 path 源根目录，逗号分隔 |
| `SCAN_GIT_ALLOW_HOSTS` | 空 | 允许的 git 主机；为空会变成 SSRF 探针 |
| `SCAN_MAX_QUEUE` | `32` | 排队上限，满了返回 429 |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | 漏洞库位置，必须与下载时一致 |

## 运维

```bash
systemctl status scangateway
journalctl -u scangateway -f          # 每次请求一行：来源 IP、方法、路径、耗时
systemctl restart scangateway
```

升级：本机 `CGO_ENABLED=0 GOOS=linux go build -o out/scangateway ./cmd/scangateway`，传到服务器 `install -m 755` 覆盖后 `systemctl restart`。

漏洞库更新（建议每周）：在服务器上 `trivy fs --download-db-only`，`TRIVY_DB_REPOSITORY` 已在 `/etc/profile.d/ratchet-scan.sh` 指向国内镜像。更新期间不要重启服务，trivy 会自己读到新库。

## 安全边界

- **token 是唯一门槛**，服务直接暴露在公网 28089。务必在阿里云安全组把来源限定到团队出口 IP；不要 `0.0.0.0/0`。
- `path` 源被限制在 `/srv/repos` 与 `/opt`，且先解析符号链接再比对，防止用软链逃逸。
- `git` 源有主机白名单。白名单为空等于允许任意 URL，内网地址也能被 clone，属于 SSRF。
- 扫描器以 `scan` 用户运行，`ProtectSystem=full`、`ProtectHome=true`、`NoNewPrivileges=true`。
- 服务不执行仓库里的任何脚本，只跑两个扫描器。

## 在 Ratchet 里使用

`internal/engine/remote` 已经实现好这个适配器：`Scan()` 是「POST → 轮询 → 拉 SARIF」，`Normalize()` 复用 `engine/sarif`。配置示例见 `deploy/engines.remote.json`：

```json
{
  "engines": [
    { "name": "semgrep", "kind": "sast",
      "remote": { "endpoint": "http://<scan-host>:28089",
                  "token_env": "RATCHET_SCAN_TOKEN", "engine": "semgrep" } },
    { "name": "trivy", "kind": "sca",
      "remote": { "endpoint": "http://<scan-host>:28089",
                  "token_env": "RATCHET_SCAN_TOKEN", "engine": "trivy" } }
  ]
}
```

```bash
export RATCHET_SCAN_TOKEN=<token>
go run ./cmd/ratchet scan --repo /srv/repos/demo --config deploy/engines.remote.json
```

**两个必须知道的约束：**

1. `path` 源是**服务器上的路径**，不是本机路径。本机仓库要么推到 `/srv/repos`，要么用 `git` 源让网关自己 clone。
2. 远程适配器目前是**整仓扫描**。增量语义仍由 Ratchet 的基线比对承担——结果不会因为扫全仓而全变成"新增"，但耗时是整仓的量级。要真正做到只扫变更文件，需要网关支持文件清单参数。

联调记录（2026-11-29）：`/opt/demo-java` 经公网网关扫出 2 条（CWE-78 L18、CWE-89 L26），与本机直接跑 semgrep 一致，耗时 7 秒。
