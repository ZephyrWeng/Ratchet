# 接入 Ratchet MCP

写给组员：怎么在自己的 agent（WorkBuddy、Claude Code、Cursor 等）里连上服务器上的 Ratchet，不需要登录服务器。

## 你需要两样东西

| 项 | 从哪拿 |
| --- | --- |
| 服务地址 | 组内文档或群公告，形如 `http://<scan-host>:18090` |
| `RATCHET_MCP_TOKEN` | 找负责人单发（不要在群里贴） |

有了这两样就能连，不需要 SSH，不需要装 Go，不需要装扫描器。

## 客户端配置

**通用 JSON**（WorkBuddy、Cursor 等，`mcp.json` / `settings.json` 里的 `mcpServers`）：

```json
{
  "mcpServers": {
    "ratchet": {
      "type": "http",
      "url": "http://<scan-host>:18090",
      "headers": { "Authorization": "Bearer <RATCHET_MCP_TOKEN>" }
    }
  }
}
```

**Claude Code**：

```bash
claude mcp add --transport http ratchet http://<scan-host>:18090 \
  --header "Authorization: Bearer <RATCHET_MCP_TOKEN>"
```

配完记得重启客户端，或者在连接器管理页里信任这个自定义连接器。

## 先自检，再排错

```bash
HOST=<scan-host>
TOKEN=<RATCHET_MCP_TOKEN>

# 1. 不带令牌应当 401 —— 拿到 200 说明鉴权没生效，别往下走
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://$HOST:18090/ \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{}'

# 2. 带令牌应当返回 serverInfo
curl -s -X POST http://$HOST:18090/ \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
```

看到 `"serverInfo":{"name":"ratchet","version":"0.2.2"}` 就通了。

## 五个工具怎么用

| 工具 | 作用 | 注意 |
| --- | --- | --- |
| `scan_incremental` | 发起扫描，立刻返回 `task_id` | 异步，要轮询 |
| `get_scan_report` | 取报告，支持分页与过滤 | 等任务到终态再调 |
| `get_vulnerability_detail` | 单条漏洞的完整信息与各引擎原始断言 | — |
| `fix_vulnerability` | 发起沙箱修复 | **有副作用**，见下文 |
| `get_task_status` | 任务状态、迭代轮次、审计日志 | — |

## `repo_url` 填什么（最容易踩的坑）

`scan_incremental` 的 `repo_url` **只接受服务器上已存在的路径**，两种写法：

```json
{ "repo_url": "/srv/repos/demo-java" }   // 绝对路径
{ "repo_url": "demo-java" }              // 相对名，解析到 /srv/repos/demo-java
```

**目前不支持直接传 git 地址**（`https://github.com/...`）。传了会返回：

```
repository "https://github.com/xxx/yyy" not found on the server
```

要让自己的仓库能被扫，得先把代码放到服务器 `/srv/repos` 下——这一步需要服务器权限，找负责人做一次即可。后续如果加了 URL 自动 clone，这条会更新。

## 排错对照

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `401 unauthorized` | 没带令牌，或少了 `Bearer ` 前缀 | 检查 header 拼写 |
| 连接超时 / 无响应 | 端口未放行、或地址写错 | 先用上面的 curl 自检 |
| `repository ... not found on the server` | `repo_url` 不是服务器路径 | 见上一节 |
| 任务 `failed`，错误含 `outside the allowed roots` | 扫描网关只允许 `/srv/repos`、`/opt` | 把仓库放到这两个目录下 |
| 任务 `succeeded` 但 `error` 写着 `1 of 2 engines failed` | 一个引擎挂了，另一份结果仍有效 | 看 `results[].error` 定位 |

## 修完之后补丁去哪了

R5 要求"产出物是可评审的分支/MR，系统不得自动合并"，所以两种交付方式，由部署决定：

| 模式 | 参数 | 产出 | 谁来建 MR |
| --- | --- | --- | --- |
| 平台交付（推荐） | `commit_mode: "patch_only"` | `result.diff` 里的完整补丁 | 平台用自己已有的 GitLab 凭据 |
| 服务交付 | 默认（`branch`）+ 配置 `gitlab.enabled` | 分支已推送，`result.pr_url` | Ratchet 自己调 GitLab API |

用 `patch_only` 时不会有分支：调用方拿到 diff 后自行提交。这种方式下扫描服务不需要持有任何仓库写权限，权限边界更干净。

开启服务交付的配置：

```json
"gitlab": {
  "enabled": true,
  "base_url": "https://gitlab.example.com",
  "project_id": "group/project",
  "remote_url": "https://gitlab.example.com/group/project.git",
  "target_branch": "main",
  "token_env": "RATCHET_GITLAB_TOKEN"
}
```

**一个必须知道的约束**：被扫描的仓库必须是**完整克隆**。用 `--depth 1` 镜像的仓库推不出修复分支（接收端拒绝 `shallow update`，git 客户端没有强制开关），发布阶段会直接报 `the repository is a shallow mirror`。镜像时不要加 `--depth`。

## 三条安全约定

1. **令牌只单发**。它是进入这台机器的唯一凭证，拿到它就能触发扫描和修复。
2. **`fix_vulnerability` 会真的动手**：在服务器上跑修复循环、生成分支。测试只用 `demo-java`，别指向正式代码。
3. **不要把自己机器的绝对路径往里填**。`repo_url` 是服务器视角的路径，`D:\...` 或 `/Users/...` 在服务器上没有意义。
