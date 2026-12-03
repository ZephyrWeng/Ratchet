# MCP 工作流测试

这套测试针对的是**工作流**，不是扫描能力。理由很直接：后续要换成客户自己的扫描器，如果测试断言的是"semgrep 在这个仓库报了几条"，换引擎那天所有断言都会失效——那是测扫描器，不是测系统。

所以用例全部用确定性引擎（`internal/engine/mock`）驱动：给它什么结果，它就返回什么结果。流程对不对，与装的是 Fortify、Mend 还是自研引擎无关。

## 怎么跑

```bash
go test ./internal/mcpserver -run Workflow -v
```

每个用例都会起一个真实 MCP 会话（内存传输）、真实任务管理器、真实文件存储，然后通过 `scan_incremental` → `get_task_status` → `get_scan_report` → `get_vulnerability_detail` 走完整流程。

## 用例矩阵

| 用例 | 验证的契约 | 对应需求 |
| --- | --- | --- |
| `ScanIsAsyncAndEndsCompleted` | 创建扫描立即返回 `task_id`，不阻塞；终态 `completed`；审计日志非空 | R7 |
| `ReportPaginatesAndFilters` | `limit`/`offset` 不重不漏，`total` 与页大小无关；`severity` 过滤不泄漏其他等级 | R7 |
| `DedupMergesTheSameDefectAcrossEngines` | 两个引擎报同一规则族 + 同一路径 + 同一符号 → **1 条** finding，`sources` 保留两份断言，取较高严重度 | R3 |
| `BaselineWalksNewExistingFixedReopened` | 三次扫描依次得到 `new` → `existing` / `fixed` → `reopened` | R4 |
| `PartialCoverageIsNeverCompleted` | 一个引擎失败：状态 `partial`，健康引擎的结果仍然返回，`coverage.engines_failed` 点名失败者 | R2 / R6 |
| `AllEnginesFailingFailsTheTask` | 全部失败：状态 `failed` 且带错误码，**不是** `partial` | R6 |
| `ErrorCodesAreStable` | `REPO_NOT_FOUND`、`TASK_NOT_FOUND`、`VULN_NOT_FOUND` 按错误码返回，不靠文案 | 接口约定 |
| `PartialScanDoesNotAdvanceBaseline` | 引擎故障后恢复，旧漏洞仍是 `existing`，不会集体变成"新增" | R4 |
| `MissingEngineIsNotEvidenceOfAFix` | 引擎没跑的发现保持 open，不被标成 `fixed` | R4 / R6 |

### 修复链（`fix_vulnerability`）

`internal/fix` 自身有 19 个单元/集成测试，其中两个用真沙箱 + 真 git 跑完整个循环。下面三条补的是 **MCP 层的接线**——平台真正调用到的那一层。

| 用例 | 验证的契约 |
| --- | --- |
| `FixWorkflowReachesCommittedAndPublished` | 工具调用 → 沙箱 → 补丁 → 验证 → 重扫 → 提交 → 发布，终态 `completed`；`commit_sha` 为 40 位、分支名 `fix/<CWE>-*`、`pr_url` 回填、发布只调一次 |
| `FixWorkflowEscalatesWhenThePatchDoesNotHelp` | 补丁能应用但漏洞仍在 → `need_human`，**不发布**，仓库 HEAD 不动 |
| `FixWorkflowNeedsACommitSHA` | 传分支名当 `ref` → `REF_NOT_FOUND`，在动任何沙箱之前就拒绝 |

测试用一个脚本化 planner 提供补丁、一个假重扫器给出结论、一个记录型 publisher，验证命令用 `git_rev_parse`——为的是让断言不依赖 JDK 与 Maven 私服，而验证语义本身由 `internal/fix` 的集成测试覆盖。

## 这不是形式主义：它抓到了一个真缺陷

写完 `AllEnginesFailingFailsTheTask` 时它是红的——真实行为是：

```
state = partial, want failed
```

原因是聚合阶段的判定只有"是否全部引擎成功"这一条分支，全部失败也落进了 `partial`。后果不是难看的日志，而是调用方的误判：平台看到 `partial` 会理解为"扫了，但结果不全"，而实际情况是**一条都没扫**。对一次"干净"的误读，代价比一次报错高得多。

修复在 `internal/scan/scan.go`：零个引擎成功时进入 `failed`，错误码取该引擎的失败码（默认 `ENGINE_UNAVAILABLE`）。同时把两条旧测试按需求 R6 改正——它们当时断言的是被放宽过的行为。

## 接入客户扫描器时要做什么

1. 实现 `engine.Adapter` 的四个方法（`Name` / `Kind` / `Version` / `Scan` / `Normalize`）。
2. 在 `config.Registry()` 里注册。
3. **上面七个用例一行都不用改**，它们只依赖统一模型和流程。

唯一需要新增的是该引擎自己的适配器测试：喂一份真实报告样本，断言归一化后的字段（规则族、CWE、路径、符号）正确。`internal/engine/sarif` 的测试就是模板。

## 尚未覆盖

- **沙箱网络隔离**：`sandbox.Local` 只有文件隔离，跑客户代码时没有网络边界（`internal/sandbox/k8s` 才是隔离版）。
- **真实 LLM 的补丁质量**：链路已用桩模型在服务器上跑通到 `committed`（分支 `fix/CWE-89-*`、commit `9ad2efc`），但模型好不好、diff 合不合规，只有接真端点后才能评估。
- 多副本下的任务租约（`SKIP LOCKED`、心跳、崩溃接管）。已有集成测试覆盖队列语义，但没有在并发抢任务场景下验证。
- 真实扫描器的回归基线：换引擎前应记录一份样例仓库的期望结果，用 `engine/mock` 之外的方式做对照。
