# Ratchet · 代码漏洞治理 MCP

代码漏洞治理 MCP 服务。增量扫描 → 多引擎聚合去重 → 统一漏洞清单 → 沙箱修复闭环，
以 MCP Tool 形式对外提供，供 AI-SDLC 平台调用。

名字取自棘轮：它只能朝一个方向转。对应到本系统，基线只前进、不回退——修好的漏洞
不允许以"新增"的名义重新混回来；`reopened` 是唯一允许的回退，且必须显式记账。

设计原则只有一条：**不能出错的步骤交给代码，需要判断的步骤交给模型。**
文件选择、身份计算、去重、基线比对、覆盖率记账全部是确定性逻辑且有单测；
模型只在修复环节出现，且它的输出必须先过 `ValidatePatch` 才能碰文件系统。

## 文档

| 文档 | 内容 |
| --- | --- |
| [`docs/requirements.md`](docs/requirements.md) | 需求说明：R1–R7、5 个 Tool 的接口约定、错误码、交付边界 |
| [`docs/architecture.md`](docs/architecture.md) | 架构说明：分层与依赖方向、包职责、核心契约、数据模型、状态机、安全边界 |
| [`docs/acceptance-criteria.md`](docs/acceptance-criteria.md) | 交付内容与验收标准（A–F 六组，A/B 为必备项） |
| [`docs/gateway.md`](docs/gateway.md) | 团队扫描服务：HTTP API、鉴权、部署与运维 |
| [`docs/mcp-access.md`](docs/mcp-access.md) | 组员接入：在自己的 agent 里连上 Ratchet MCP |
| [`docs/mcp-workflow.md`](docs/mcp-workflow.md) | 工作流测试矩阵：七个用例验证流程，与具体扫描器解耦 |
| [`deploy/README.md`](deploy/README.md) | 本地 Docker 联调：拉起 PostgreSQL、跑真实引擎、排错 |
| [`docs/design/`](docs/design/) | 早期设计稿（含尚未实现的部分），与代码的差异见架构文档第 9 节 |

## 快速开始

```bash
go build ./...
go test ./...

# 在一个 git 仓库里跑一次全量扫描（用内置 mock 引擎，不需要任何外部工具）
go run ./cmd/ratchet scan --repo /path/to/repo --engines mock

# 起 MCP 服务（stdio）
go run ./cmd/ratchet serve

# 或者 Streamable HTTP
go run ./cmd/ratchet serve --http 127.0.0.1:8765

# 重跑一个任务（代码变了会拒绝）
go run ./cmd/ratchet resume <task_id>
```

## MCP 官网

官网包含实时接口目录、示例报告和客户端连接指南。从项目根目录启动 MCP 服务后，在另一个终端运行：

```bash
go run ./cmd/ratchet-site
```

打开 [本地预览](http://127.0.0.1:4173/)。页面加载和点击刷新时，官网服务通过 Go MCP SDK 向 `-mcp` 指定的服务握手并分页读取 `tools/list`。默认上游地址为 `http://127.0.0.1:8765/`。

官网公开提供页面和工具目录。官网后端从环境变量 `RATCHET_MCP_TOKEN` 读取令牌，通过 `-mcp` 连接 MCP。页面与客户端命令展示的地址由 `-public-mcp` 或 `RATCHET_PUBLIC_MCP_URL` 配置。开发时加上 `-site site` 可直接加载工作区里的页面文件。

同机部署时，`go build ./cmd/ratchet-site` 生成包含页面资源的二进制文件。将它安装到 `/usr/local/bin/ratchet-site`，将 `deploy/ratchet-site.service` 安装到 `/etc/systemd/system/`。该服务在 80 端口提供官网，通过本机 18090 端口读取 MCP 目录。令牌来自已有的 `/etc/ratchet.env`，在 `/etc/ratchet-site.env` 中设置 `RATCHET_PUBLIC_MCP_URL` 为客户端可访问的 MCP 地址。

```bash
systemctl daemon-reload
systemctl enable --now ratchet-site
```

## 本地 Docker 联调

一条命令集合在 `scripts/dev.sh`（`make <target>` 只是转发，所以没有 make 也能用）。

**唯一的前置条件：启动 Docker Desktop。** 验证 `docker info` 能打印 ServerVersion。

```bash
bash scripts/dev.sh pull        # semgrep + trivy 镜像，首次约 1.2 GB
bash scripts/dev.sh up          # PostgreSQL 16，映射到宿主机 5433
bash scripts/dev.sh test-pg     # 真实库的队列语义测试
bash scripts/dev.sh scan-demo   # semgrep + trivy 扫 examples/demo-java
bash scripts/dev.sh fetch-oss   # 下载 log4j-core 2.14.1 源码（678 个 .java）
bash scripts/dev.sh scan-oss    # 用 semgrep 扫真实开源代码
```

两个扫描对象的差别：

| 仓库 | 内容 | 覆盖 |
|---|---|---|
| `examples/demo-java` | 自建样例：2 个 SAST 命中 + 2 个过期依赖（实测 13 条） | SAST + SCA 全链路 |
| `examples/oss-java` | log4j-core 2.14.1 真实源码 | 只测 SAST（源码包没有 pom），实测 3 条 |

细节和排错见 [deploy/README.md](deploy/README.md)。

## 成熟度：哪些是真，哪些是壳

行数少不代表功能多。下面这张表是诚实的账：**约 4.5k 行生产代码里，真正有分量的只有
`core/*` 那几百行**，其余多是薄壳——协议交给官方 SDK，存储是 JSON 文件，沙箱是命令拼接。

| 能力 | 状态 | 边界（没验证到的地方） |
|---|---|---|
| 增量界定 `scope` | 已实现，单测覆盖 merge-base / 全量 / ref 注入 | 未在真实大仓上跑过 |
| 身份与去重 | 已实现，跨引擎合并 + 生产者指纹兜底有测试 | 只用 mock 与手写 SARIF 验证，没接过 Fortify |
| 状态机 | 迁移校验 + 非法跳步拒绝，单测覆盖 | 没有持久化状态变更事件流（只有当前状态） |
| 基线 diff | 已实现，new/existing/reopened/fixed/changed 全测 | 跨版本引擎升级场景未实测 |
| SARIF 解析 | 已实现 | 只覆盖 Semgrep/CodeQL 风格样本；FVDL 未支持 |
| MCP 5 个 Tool | 已实现，内存传输集成测试 + stdio 冒烟 | **无鉴权、无多租户、无限流** |
| 异步任务 | 文件或 **PostgreSQL** 存储 + 共享队列（SKIP LOCKED + 租约 + 心跳）+ 续跑身份校验 | PG 路径只有 sqlmock 单测，**真实库集成测试需要 `RATCHET_PG_DSN`** |
| 修复循环 | 已实现，真实 git 的端到端测试 | **LLM 没接过真 Qwen3**，只用假 planner |
| 本地沙箱 | 只隔离文件 | **不断网、不限 CPU**，不是安全边界 |
| K8s 沙箱 | 命令序列、资源限制、网络策略都有测试 | **没在真集群跑过** |
| PR 创建 | push 到本地 bare repo 实测；MR 用 httptest | **没连过真 GitLab** |
| 存储 | JSON 文件 + 原子写 | **没有 PG，300 仓库跑不动** |

结论：**能演示、能端到端跑通、接口形状是对的；离"能上线"还差鉴权、真实集群、PG 和一次真实引擎联调。**

## 五个 MCP Tool

| Tool | 模式 | 说明 |
|---|---|---|
| `scan_incremental` | 异步 | 返回 `task_id`，立即返回；`engines` 省略则跑全部已注册引擎 |
| `get_scan_report` | 同步 | 分页 + 按 severity/status 过滤，带 `coverage` |
| `get_vulnerability_detail` | 同步 | 单条漏洞全字段 + 所有引擎的原始断言 |
| `fix_vulnerability` | 异步 | 沙箱内迭代修复，最多 3 轮，只提分支不合并 |
| `get_task_status` | 同步 | 状态、进度、轮次、审计日志、结果 |

所有返回体都带 `success` 与可选的 `error{code,message}`。
**业务失败不是传输错误**：找不到漏洞会正常返回 `success=false` + `VULN_NOT_FOUND`，
客户端可以据此分支处理，而不是把服务当成挂了。

### 错误码

`REPO_NOT_FOUND` `REF_NOT_FOUND` `PERMISSION_DENIED` `ENGINE_UNAVAILABLE`
`SANDBOX_FAILED` `SANDBOX_TIMEOUT` `VERIFY_FAILED` `VERIFY_TIMEOUT`
`ITERATION_EXCEEDED` `COMMIT_FAILED` `VULN_NOT_FOUND` `REF_DRIFT`
`BASELINE_STALE` `TASK_NOT_FOUND` `INTERNAL`

区分 `SANDBOX_TIMEOUT` 与 `SANDBOX_FAILED`、`VERIFY_TIMEOUT` 与 `VERIFY_FAILED`，
是因为前者该加资源或调超时，后者该换方案——混成一个码，平台就只能一律重试。

## 任务状态机

```
scan: queued → scoping → scanning → aggregating → completed | partial | failed | skipped
fix : queued → preparing → editing → verifying → rescanning → committing → completed
                                      ↑________ retry（≤3 轮）________|
                                                     ↓ 超限
                                                 need_human
```

每次迁移都走 `Transition()` 校验：跳步（`queued → completed`）、终态再变，都会返回错误而不是静默写下。
这条借自 open-code-review 的 `ManifestBuilder`——它把状态机放在类型里，而不是放在调用者的自觉里。

### 存储与多副本

| 类型 | 队列 | 重启行为 | 适用 |
|---|---|---|---|
| `file`（默认） | 进程内 channel | 启动时 `Recover` 重新入队 | 单进程、演示、CI |
| `postgres` | 库内 `SKIP LOCKED` | 租约到期后**任意副本**可接手 | 多副本、300 仓库 |

```json
"storage": { "type": "postgres", "dsn_env": "RATCHET_PG_DSN" }
```

切换后不需要改任何业务代码：`Manager` 只认 `Queue` 接口，两种实现都提供
`Claim / Heartbeat / Release`。

队列协议很短，但每条都有原因：

- **Claim 用 `FOR UPDATE SKIP LOCKED`**：两个副本永远不会拿到同一行
- **认领即租约**（默认 5 分钟）：副本挂掉后租约过期，别人自然接手，不需要"启动扫描"
- **执行期间每 60 秒心跳续租**：否则一个跑了 6 分钟的扫描会被第二台机器抢走
- **`finished` 是独立列**：终态任务永不参与认领，而 `Enqueue` 会显式重置它——续跑就是靠这个

> 用 Postgres 时**不要**再调 `Recover`：它会把运行中的任务重置成 queued，导致别人重复认领。
> 代码里按 `shared` 标记区分，单进程才走恢复扫描。

### 重启恢复与续跑

进程重启时 `serve` 会先把上次没跑完的任务重新入队（`Recover`），否则持久化就只是"留了尸体"。
唯一的例外是**卡在 committing 的修复任务**：它可能已经把分支推上去了，重跑比让人来看更危险，
所以直接标失败并说明原因。

`resume` 不是简单地再跑一遍，它先校验**输入身份**：

```
identity = hash(repo, base_sha, head_sha, engines, extensions)
```

身份在端点冻结后写入任务。续跑时重新解析一遍并比对——仓库换路径、分支前进、引擎集合变化、
扫描范围变化，任一发生就返回 `RESUME_IDENTITY_MISMATCH` 并**保持任务原状**。
修复任务的身份是 `hash(repo, ref, vuln_id)`，因为对它来说不能漂移的是那个 SHA 和那条漏洞。

**`partial` 是显式的。** 只要有引擎没答上来，即使已经有结果也标 `partial`，
并把 `coverage.engines_failed[]` 一起返回——"扫了一部分"绝不能长得像"扫干净了"。

## 身份与指纹（整个系统最重要的约定）

> **身份剔除"会随修复而变的维度"，指纹纳入它。**

| | 不变的维 → 进 `vuln_id` | 会变的维 → 进 `content_fp` |
|---|---|---|
| SAST | 路径 + 方法签名 + CWE | 行号、sink 代码 |
| SCA | 组件坐标（不含版本）+ CVE | 组件版本 |

- `vuln_id = hash(ruleFamily | path | symbol)`，**不含引擎名** —— 否则跨引擎无法合并
- 引擎归属放在 `sources[]`，去重合并的是漏洞，不是证据
- 代码下移 17 行 → `vuln_id` 不变，状态 `existing`
- 漏洞被改写 → `vuln_id` 不变、`content_fp` 变 → 标 `changed`，不是"新增一条 + 关闭一条"
- 引擎不给方法名时退化为 `hash(rule|path|content_fp)`，标 `identity_quality: "weak"` 并在摘要里计数

**引擎自带的指纹只作别名。** Semgrep/CodeQL 会输出 `partialFingerprints`，我们原样存进
`sources[].producer_fp`（带命名空间，例如 `matchBasedId/v1=…`，避免跨引擎误比）。
当我们的身份因缺符号而漂移时，它可以把这个"新"漏洞认回旧的；但**只在身份匹配不上时才启用**，
绝不覆盖精确匹配，命中后会标 `matched_by: producer_fingerprint`，让这条捷径是可见的。

## 团队共用扫描服务

引擎不必每人装一份。`scangateway` 把 semgrep 与 trivy 包成 HTTP 服务，排队执行并返回 SARIF：

```bash
curl -s -X POST http://<host>:28089/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"source":{"kind":"git","url":"https://github.com/org/repo.git"},"engines":["semgrep","trivy"]}'
```

接口、配置与安全边界见 [`docs/gateway.md`](docs/gateway.md)。

## 接入真实引擎

扫描引擎的接入点是 **SARIF**，不是某家的 SDK。两条路：

### 路 1：配置文件（推荐）

`ratchet serve --config engines.json` / `ratchet scan --config engines.json`。
`argv` 来自部署配置，**不来自请求**，所以调用方无法决定执行什么。
只有 `{dir}` 和 `{out}` 两个占位符会被替换。

```json
{
  "rescan_engine": "semgrep",
  "engines": [
    {
      "name": "semgrep",
      "kind": "sast",
      "argv": ["docker","run","--rm","-v","{dir}:/src","semgrep/semgrep",
               "semgrep","--config","p/java","--sarif","-o","/src/scan-report.sarif","/src"],
      "out": "scan-report.sarif",
      "timeout": "10m"
    }
  ]
}
```

完整示例见 `engines.example.json`（含 Semgrep + Trivy）。
配置 `rescan_engine` 后，修复循环的重扫就接在同一个引擎上，闭环才真正打通。

引擎产出的报告读完即删，不会污染工作区；**运行前会先删掉上一次的报告**，
否则一个失败的引擎会读到旧报告，把"没扫"伪装成"扫干净了"。

### 路 2：报告目录

```
<repo>/.ratchet/reports/*.sarif   →   sarif 引擎自动摄取
```

所以先用开源工具把报告跑出来，完全不需要改代码：

```bash
# SAST
docker run --rm -v "$PWD:/src" semgrep/semgrep \
  semgrep --config p/java --sarif -o /src/.ratchet/reports/semgrep.sarif /src

# SCA
docker run --rm -v "$PWD:/src" aquasec/trivy fs \
  --scanners vuln --format sarif -o /src/.ratchet/reports/trivy.sarif /src

go run ./cmd/ratchet scan --repo "$PWD" --engines sarif
```

Fortify 也能导出 SARIF；导不出时再写 `engine/fortify` 解析 FVDL，
**顺序不能反**——先写 FVDL 等于把整条链路焊死在一家引擎上。

## 沙箱

| 实现 | 隔离什么 | 不隔离什么 |
|---|---|---|
| `sandbox.Local` | 文件（临时 clone） | 网络、CPU、内存、进程 |
| `sandbox/k8s` | 文件、网络（NetworkPolicy 默认拒绝全部 egress）、资源（limits + TTL） | 宿主内核（取决于集群运行时） |

配置 `"sandbox": {"type": "k8s", ...}` 切换。K8s 实现走 `kubectl`，命令序列与
资源/网络策略都有单测，但**没有在真实集群上跑过**——它的 Pod 用 `--overrides`
声明 `runAsNonRoot`、`allowPrivilegeEscalation: false`、CPU/内存 limits 和
`activeDeadlineSeconds`，策略以 `egress: []` 全拒。

> 远程沙箱没有本地路径，所以 `Publisher` 会跳过推送并在结果里说明原因，
> 而不是抛一个看不懂的文件系统错误。

## 发布 PR

```json
"gitlab": {
  "enabled": true,
  "base_url": "https://gitlab.internal",
  "project_id": "group/project",
  "remote_url": "https://gitlab.internal/group/project.git",
  "target_branch": "main",
  "token_env": "RATCHET_GITLAB_TOKEN"
}
```

默认关闭：装好就自动推分支的服务，没人想要。

- Token 从**环境变量**读，配置里只存变量名
- 推分支时 token 通过 `GIT_CONFIG_VALUE_0` 进 git 的**环境**，不进程 argv，`ps` 看不到
- 只创建 MR，**从不合并**；MR 描述里带上漏洞 ID、CWE、位置与"未自动合并"的说明
- 推送失败与 MR 失败分开报告：分支推上去了但 MR 没建成，是两种不同的补救动作

## 目录

```
cmd/ratchet/              CLI：serve / scan / tasks / resume
cmd/scangateway/          团队扫描服务（HTTP + 队列，包装 semgrep / trivy）
docs/                    需求、架构、验收标准；design/ 为早期设计稿
deploy/                  docker-compose（PostgreSQL）、Dockerfile、引擎配置示例
examples/demo-java/      自建漏洞样例（SAST + SCA）
examples/oss-java/       log4j-core 2.14.1 源码（SAST）
scripts/dev.sh           本地环境统一入口
internal/api/            MCP 出参入参
internal/mcpserver/      5 个 tool 的注册、校验、错误码映射（无业务逻辑）
internal/task/           任务模型、状态机、错误码、身份指纹、队列接口与恢复
internal/store/postgres/ PostgreSQL 存储 + 共享队列（SKIP LOCKED / 租约 / 心跳）
internal/scan/           一条扫描的编排：scope → engines → dedup → baseline → coverage
internal/core/scope/     增量界定（merge-base / 冻结 SHA / 文件过滤）
internal/core/vuln/      统一模型、身份、指纹（纯函数）
internal/core/dedup/     跨引擎聚簇
internal/core/baseline/  new / existing / reopened / fixed
internal/core/coverage/  覆盖记账（决定 completed / partial）
internal/engine/         Adapter 契约 + 注册表
internal/engine/sarif/   SARIF 2.1.0 解析与归一化
internal/engine/sarifdir/ 摄取 `.ratchet/reports` 下的报告
internal/engine/remote/  把团队扫描服务当作引擎（HTTP + 轮询 + SARIF）
internal/gateway/        扫描服务的队列、路径围栏与 SARIF 存储
internal/engine/external/ 跑外部命令并摄取其 SARIF（配置驱动）
internal/engine/mock/    确定性引擎，用于测试与离线演示
internal/rescan/         修复后的重扫：目标是否消失、是否引入新问题
internal/config/         部署配置（引擎清单、超时、扩展名、重扫引擎）
internal/fix/            修复循环 + patch 校验
internal/sandbox/        执行隔离接口 + 本地实现（命令是枚举，不是字符串）
internal/sandbox/k8s/    K8s Pod 实现：资源限制 + NetworkPolicy 全拒 egress
internal/vcs/gitlab/     推送分支 + 创建 MR（只提不合）
internal/llm/            OpenAI 兼容 planner（内网 Qwen3）
```

## 安全边界

| 面 | 措施 |
|---|---|
| ref 注入 | 以 `-` 开头直接拒；`rev-parse --verify --end-of-options` |
| 命令注入 | 沙箱命令是**枚举**，`verify_commands` 逐项比对白名单，不经 shell |
| 路径穿越 | patch 路径禁止 `..`、绝对路径；只允许 `.java` / `.kt` |
| 供应链 | patch 不许改 `pom.xml` / `build.gradle`；最多 5 文件 200 行 |
| 自动合并 | 不做。只创建分支/commit，PR 由平台发起 |
| 密钥泄漏 | LLM endpoint 与 token 全部来自环境变量，不落配置文件 |

## 已知边界（刻意未做）

- **仓库克隆**：`repo_url` 只接受服务器本地路径；URL 克隆需要凭据与出网策略，属于部署配置
- **重扫需显式配置**：不配 `rescan_engine` 时 `Rescanner` 为空，修复循环会在 `need_human`
  停下并说明原因，而不是假装成功。配上外部引擎后闭环成立（有端到端测试覆盖）
- **PR 创建**：需要 GitLab token，构建里没配；结果是沙箱内的 commit + 分支名，
  源仓库不会被修改（有测试断言这一点）
- **存储**：两种实现都只满足 5 个仓储方法；PostgreSQL 的 SQL 由 sqlmock 断言语句形状，
  真正的语义要靠 `RATCHET_PG_DSN` 下的集成测试验证（默认跳过）
- **续跑不自动**：`resume` 需要人触发。同一输入失败两次，系统不会自己换策略——那是平台的决策
- **测试覆盖不均**：`core/*` 高（baseline 100%、vuln 95.8%、dedup 86%、rescan 90.5%），
  `sandbox` 与 `llm` 偏低（16.5% / 23.2%），后者的 HTTP 路径还没测

## 下一步

1. **鉴权与多租户**：MCP 调用方认证（mTLS/token）、仓库级授权、审计日志
2. **真实 PG 联调**：跑一次 `RATCHET_PG_DSN=... go test ./internal/store/postgres/ -run Integration`
3. **真实联调**：K8s 集群、GitLab、Qwen3、Semgrep/Trivy 各跑一次，把"没验证过"消掉
4. 按包设覆盖率门槛（`core/*` ≥ 90%，适配层 ≥ 70%），而不是只看聚合值
5. `cmd/ratchet` 的启动路径测试（现在 0%）
