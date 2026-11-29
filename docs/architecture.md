# 代码漏洞治理 MCP · 架构说明

> 本文描述**当前代码的实际结构**。早期设计稿（含 Fortify / Mend 适配器、mTLS 等未实现部分）另存于 `docs/design/`，两者差异见第 9 节。

## 1. 分层与依赖方向

```
        ┌──────────────────────────────────────────┐
        │ cmd/ratchet          装配 + CLI            │
        └───────────────┬──────────────────────────┘
                        ▼
        ┌──────────────────────────────────────────┐
        │ internal/mcpserver  MCP 协议层（5 个 Tool）│
        │ internal/api        对外响应结构           │
        └───────────────┬──────────────────────────┘
                        ▼
        ┌──────────────────────────────────────────┐
        │ internal/scan       扫描链路编排           │
        │ internal/fix        修复闭环               │
        │ internal/task       状态机 · 队列 · 存储接口│
        └───┬──────────┬───────────┬───────────────┘
            ▼          ▼           ▼
   ┌────────────┐ ┌─────────┐ ┌──────────────┐
   │ core/*     │ │ engine/*│ │ sandbox · llm │
   │ 纯函数     │ │ 适配器   │ │ vcs · rescan  │
   └────────────┘ └─────────┘ └──────────────┘
                        ▼
        ┌──────────────────────────────────────────┐
        │ internal/store/postgres  存储 + 共享队列   │
        │ internal/config          部署配置          │
        └──────────────────────────────────────────┘
```

**唯一硬约束：`internal/core/*` 不得 import `net/http`、`database/sql`、`os` 之外的任何 I/O。**

理由很实际：去重错、指纹错这类 bug，只有在几百个仓库跑完之后才会以"数字不对"的形式暴露。把它们关在纯函数里，就能用单测钉死。

可以用一行命令在 CI 里守住：

```bash
go list -deps ./internal/core/... | grep -E 'net/http|database/sql' && exit 1
```

## 2. 包职责

| 包 | 职责 | 关键约束 |
| --- | --- | --- |
| `cmd/ratchet` | 装配依赖、CLI（`serve` / `scan` / `tasks` / `resume`） | 不含业务逻辑 |
| `internal/mcpserver` | 5 个 Tool 的 schema、参数校验、错误码映射 | 不直接碰引擎与存储 |
| `internal/api` | 对外响应信封与分页结构 | 只做序列化形状 |
| `internal/scan` | 扫描全链路：界定 → 引擎 → 归一化 → 去重 → 基线 → 覆盖 | 不实现算法，只编排 |
| `internal/task` | 任务模型、状态机、错误码、身份指纹、存储接口、队列接口 | 接口层，不绑定后端 |
| `internal/core/scope` | 端点解析、merge-base、ref 注入校验、文件过滤 | 纯函数 |
| `internal/core/vuln` | 统一模型、`VulnID`、`ContentFP`、身份降级 | 纯函数 |
| `internal/core/dedup` | 跨引擎聚簇，保留 `sources[]` | 纯函数 |
| `internal/core/baseline` | 五态判定与基线合并 | 纯函数 |
| `internal/core/coverage` | 覆盖记账，决定 `completed` / `partial` | 纯函数 |
| `internal/engine` | `Adapter` 契约与注册表 | 只依赖 `core/vuln` |
| `internal/engine/sarif` | SARIF 2.1.0 解析与归一化 | 纯解析，无引擎调用 |
| `internal/engine/sarifdir` | 摄取约定目录下已有的 SARIF | 供离线/CI 场景 |
| `internal/engine/external` | 按配置 argv 执行外部扫描器并读回报告 | argv 来自配置，不来自请求 |
| `internal/engine/mock` | 确定性引擎，供测试与离线演示 | — |
| `internal/fix` | 修复循环：沙箱 → 补丁 → 校验 → 验证 → 重扫 → 提交 | 不做编辑以外的事 |
| `internal/rescan` | 修复后定向重扫：目标是否消失、是否引入新问题 | 以来源扫描为基线 |
| `internal/sandbox` | 执行隔离接口 + 本地实现（命令枚举） | 命令白名单是唯一入口 |
| `internal/sandbox/k8s` | Pod 实现：资源限额、NetworkPolicy 全拒出网 | 复用同一张命令表 |
| `internal/llm` | OpenAI 兼容的补丁生成客户端 | 不内置任何 endpoint |
| `internal/vcs/gitlab` | 推分支 + 创建 MR | 只提不合 |
| `internal/store/postgres` | PG 存储 + `SKIP LOCKED` 共享队列 | 与 `FileStore` 同接口 |
| `internal/gateway` | 扫描服务的队列、路径围栏、SARIF 存储 | 只搬运，不解释结果 |
| `internal/engine/remote` | 把远端扫描服务当作引擎 | 复用 `engine/sarif`，不改核心 |
| `cmd/scangateway` | 扫描服务入口（HTTP + systemd） | 与 CLI 分离部署 |

## 3. 核心契约

### 3.1 端点冻结（`core/scope`）

```go
type Resolution struct {
    BaseSHA, HeadSHA string
    Range            string // 用于 git diff 的精确区间
    IsFull           bool
}
func Resolve(ctx, git, repo, baseRef, headRef string, mode Mode) (Resolution, error)
func ValidateRef(ref string) error
```

- 分支名只在 `Resolve` 出现一次，之后全程用 SHA。
- `ValidateRef` 拒绝以 `-` 开头的 ref 与控制字符，防止 `git checkout --help` 这类参数注入。
- `rev-parse --verify --end-of-options` 保证 ref 不会被解释成选项。

### 3.2 双身份（`core/vuln`）

```go
func BuildIdentity(r Raw) (vulnID, contentFP, quality string)
```

| 顺序 | 依据 | quality |
| --- | --- | --- |
| 1 | 符号（文件 + 方法签名） | `strong` |
| 2 | 引擎自带的 `partialFingerprints` | `medium` |
| 3 | CVE + 清单路径（SCA，**不含版本**） | `component` |
| 4 | 归一化后的代码片段哈希 | `weak` |

原则一句话：**身份剔除易变维度，指纹纳入它**。SAST 剔行号，SCA 剔版本号——否则依赖一升级，所有旧漏洞都会变成"新增"。

### 3.3 引擎适配器（`engine.Adapter`）

```go
type Adapter interface {
    Name() string
    Kind() Kind
    Version(ctx) (string, error)          // 供基线可比性判断
    Scan(ctx, Request) (Artifact, error)  // 执行引擎，产出归档
    Normalize(Artifact) ([]vuln.Raw, error) // 纯函数，可脱离引擎测试
}
```

`Version()` 不是装饰：规则包或引擎升级后，旧基线不再可比，需要重新建立。

### 3.4 存储与队列（`task.Store` / `task.Queue`）

```go
type Store interface {
    Save(*Task) error
    Get(string) (*Task, error)
    List() ([]*Task, error)
    SaveBaseline(string, []vuln.Finding) error
    LoadBaseline(string) ([]vuln.Finding, error)
}

type Queue interface {
    Enqueue(ctx, id) error
    Claim(ctx, worker) (id string, err error)  // 认领即租约
    Release(ctx, id) error
    Heartbeat(ctx, id, worker) error
}
```

两种后端：`FileStore`（单进程，JSON 原子写）与 `postgres`（多副本）。

## 4. 数据模型

```go
type Task struct {
    ID, Type, State          // Type: scan | fix
    RepoDir, BaseRef, HeadRef
    BaseSHA, HeadSHA         // 冻结端点
    Engines, Extensions      // 参与本次扫描的引擎与文件范围
    InputIdentity            // hash(repo, base, head, engines, extensions)
    Findings []vuln.Finding
    Iterations []Iteration   // 修复轮次
    Logs []LogEntry          // 审计日志
    Result *FixResult        // 修复产出：分支、commit、MR
}

type Finding struct {
    VulnID, ContentFP, IdentityQuality
    CWE, RuleFamily, Severity, Status
    Path, Symbol, StartLine, Sink
    Sources []Source         // 每个引擎的原始断言
}
```

`InputIdentity` 是续跑的前提：仓库路径、端点、引擎集合、文件范围任一变化，`resume` 直接拒绝。

## 5. 状态机

```
scan:  queued → scoping → scanning → aggregating → completed | partial | failed | skipped
fix:   queued → preparing → editing → verifying → rescanning → committing → completed
                                   ↑          │            │
                                   └──────────┴────────────┘  (retry)
                                              └→ need_human
```

迁移由 `Task.Transition()` 校验，非法跳步直接返回错误，不静默赋值。`need_human` 是显式终态——修复循环宁可停下来等人，也不假装成功。

## 6. 两条主链路

### 6.1 扫描

```
scan_incremental
  → task 落库并返回 task_id
  → scope.Resolve：冻结 base/head SHA，校验 ref
  → scope.Filter：按扩展名过滤变更文件
  → 并行执行引擎（external / sarifdir / mock）
  → 每个引擎 Normalize → []Raw
  → dedup.Build：按身份聚簇，合并 sources
  → baseline.Apply：与上次基线比对，落 new/existing/changed/fixed/reopened
  → coverage.Summarize：成功/失败引擎 → completed | partial
```

引擎报告在读取后立即删除；**运行前先删旧报告**，否则一个失败的引擎会读到上次的产物，把"没扫"伪装成"扫干净了"。

### 6.2 修复

```
fix_vulnerability
  → 沙箱 Prepare：克隆到临时目录并 checkout 到冻结 SHA
  → llm 生成补丁 → patch 校验（禁改构建文件、禁路径穿越、限文件数与行数）
  → 应用补丁 → 白名单命令编译/测试
  → rescan：目标是否消失、是否引入新问题
  → 通过：commit 到 fix/<cwe>-<id> 分支 → 可选推送并创建 MR
  → 未通过：回退，计一轮；超限转 need_human
```

沙箱命令是**枚举**不是字符串：`sandbox.Cmd{Kind: CmdMavenOfflineTest}` 映射到固定 argv，请求方无法拼接命令。

## 7. 安全边界

| 边界 | 做法 |
| --- | --- |
| ref 注入 | 拒绝 `-` 前缀与控制字符；`--end-of-options` |
| 引擎执行 | argv 来自部署配置，只有 `{dir}` / `{out}` 两个占位符；调用方无法指定命令 |
| 沙箱命令 | 枚举白名单，`Argv()` 是唯一映射点，k8s 与本地实现共用 |
| 补丁内容 | 禁改 `pom.xml` / `go.mod` 等构建文件；禁 `..` 路径；限 5 文件 200 行 |
| 网络 | k8s 沙箱 `egress: []` 全拒；本地实现不提供网络隔离（见第 9 节） |
| 推送凭据 | token 经环境变量进 git，不进程 argv，`ps` 不可见 |
| 合并 | 只创建 MR，永不自动合并 |

## 8. 配置

单一 JSON 文件，`serve --config` / `scan --config` 共用：

```json
{
  "storage": { "type": "postgres", "dsn_env": "RATCHET_PG_DSN" },
  "sandbox": { "type": "k8s", "image": "...", "allow_egress": false },
  "rescan_engine": "semgrep",
  "gitlab": { "enabled": true, "token_env": "RATCHET_GITLAB_TOKEN" },
  "engines": [
    { "name": "semgrep", "kind": "sast",
      "argv": ["docker","run","--rm","-v","{dir}:/src","-w","/src","semgrep/semgrep",
               "semgrep","--config","p/java","--sarif","-o","/src/scan-report.sarif","."],
      "out": "scan-report.sarif", "timeout": "10m" }
  ]
}
```

密钥一律通过 `*_env` 间接引用，配置文件里不出现明文。

## 9. 共享扫描服务

团队只有一套引擎和一份漏洞库。`scangateway` 把它们包成 HTTP 服务，`engine/remote` 在客户端侧适配：

```
ratchet scan --config engines.remote.json
        │  POST /v1/scans {source, engines, files}
        ▼
scangateway ── semgrep / trivy ──> SARIF ──> GET /sarif/{engine}
        │
        └─ 队列（并发 1）、路径围栏、报告落盘
```

为什么不让每人本地装：trivy 的漏洞库解包后 1.8 GB，semgrep 的规则每次拉取；更重要的是**版本一致**——两个人用不同规则包扫同一个仓库，结论不同却都自称"扫过了"。

三个约束必须记住：

- `source.kind=path` 指的是**服务器上的路径**，不是调用方本机路径；
- `files` 只对 SAST 生效，SCA 需要清单文件，仍整树扫描并在 `results[].note` 注明；
- 网关的 `path` 源被围栏在配置的根目录内（先解析符号链接），`git` 源有主机白名单，否则这个接口就是 SSRF 探针。

## 10. 与早期设计稿的偏离

| 设计稿 | 当前实现 | 原因 |
| --- | --- | --- |
| Fortify / Mend 专用适配器 | 统一走 SARIF + 可配置外部命令 | 先跑通链路；SARIF 是各引擎的最大公约数，换引擎只换一条命令 |
| mTLS + token 鉴权 | 未实现 | 本期为单机演示，鉴权属部署层 |
| 300 仓库规模 | 单仓库 + 共享队列已就绪，未压测 | 队列语义已用真实 PG 验证，容量未验证 |
| K8s Job 沙箱 | 已实现，未上真集群 | 命令序列与策略有单测，缺集群联调 |
| 本地沙箱"隔离" | 只隔离文件，不隔离网络/CPU | 本地实现仅用于开发与演示，生产必须用 k8s |

完整差异清单见根目录 `README.md` 的「成熟度」表。
