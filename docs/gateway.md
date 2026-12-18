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

> 主机地址不在文档里写死：仓库可能公开，`<scan-host>` 从组内渠道获取。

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
  "timeout_sec": 600,
  "files": ["src/main/java/com/example/UserRepository.java"]
}
```

`files` 是**仓库相对路径**的变更集，用于增量扫描：给了就只扫这些文件，不给就扫整棵树。两条限制：

- **只对 SAST 生效**。trivy 需要 `pom.xml` / `go.mod` 这类清单才能解析依赖，只给几个 `.java` 它什么也判定不了，所以 SCA 仍扫整树，并在该引擎的 `results[].note` 里写明 `file filter is not applied to SCA`——不写出来，调用方会以为过滤生效了。
- 路径必须是相对路径，`../`、绝对路径、以 `-` 开头的都会在提交时被拒（400）。上限 5000 个文件。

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

## Maven 依赖解析（SCA 的前提）

trivy 扫 Java 项目时要解析 `pom.xml`，用到 `<parent>` 的项目会去拉父 POM。机房 IP 访问 Maven Central 经常被限流：

```
trivy failed (exit 1): ... Retry-After: 1778.
The repository blocks all subsequent requests from this IP until the block clears.
```

结果就是这个项目的 SCA 永远失败，而 SAST 正常——很容易误判成"这个仓库没依赖漏洞"。

修复是把镜像写进扫描用户的 Maven 配置（模板见 `deploy/maven-settings.xml`）：

```bash
sudo -u scan bash -c 'mkdir -p ~/.m2 && cp /path/to/maven-settings.xml ~/.m2/settings.xml'
```

验证方法：拿一个已知有漏洞的项目对照。`/opt/demo-java`（log4j 2.14.1）应报 11 条；若为 0，说明解析链路没通。

## 服务器上的 Ratchet

扫描服务旁边还跑着一个 Ratchet 常驻实例，供服务器侧任务与 MCP 客户端使用。

| 项 | 位置 |
| --- | --- |
| 二进制 | `/usr/local/bin/ratchet` |
| 引擎配置 | `/etc/ratchet/engines.json`（模板见 `deploy/engines.server.json`） |
| 令牌 | `/etc/ratchet.env`（600，`RATCHET_SCAN_TOKEN`） |
| 数据 | `/var/lib/ratchet`（`tasks/`、`baselines/`） |
| 仓库根 | `/srv/repos` |
| 单元 | `ratchet.service`，监听 `0.0.0.0:18090`（需令牌） |
| MCP 令牌 | `/etc/ratchet.env` 的 `RATCHET_MCP_TOKEN`，与扫描服务的 `SCAN_TOKEN` 相互独立 |

```bash
systemctl status ratchet
journalctl -u ratchet -f
curl -s -X POST http://127.0.0.1:18090/ -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
```

团队接入（不需要登录服务器）：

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

客户端接入步骤（含排错对照）见 [`mcp-access.md`](mcp-access.md)。

`--http` 绑非回环地址时**强制要求 `--token`**（或 `RATCHET_MCP_TOKEN`），没有令牌会拒绝启动——一个能驱动 `fix_vulnerability` 的端点不该裸奔。令牌比对是常量时间的，且必须带 `Bearer ` 前缀。

三个刻意的选择：

- **用 remote 引擎，不用本机 external**。`external` 会把 SARIF 临时写进**被扫描的仓库目录**，服务账户因此需要对仓库有写权限，而且失败时还可能留下残留文件。走网关则完全在 `/var/lib/scangateway` 里完成。
- **鉴权是硬门槛，不是可选项**。`--http` 指向非回环地址而没有令牌时进程直接退出；带了令牌但请求没带 `Authorization: Bearer` 的，一律 401。
- **令牌与扫描服务分开**。`RATCHET_MCP_TOKEN` 管 MCP 端点，`SCAN_TOKEN` 管扫描网关，泄露一个不会连坐另一个。
- **安全组仍然要限来源 IP**。令牌是最后一道，不是第一道；运维端口对全网开放只会招来扫描器和暴力尝试。

### 扫描走网关，重扫走本地

`rescan_engines` 把两个方向分开：

```json
"rescan_engines": { "semgrep": "semgrep-local", "trivy": "trivy-local" }
```

修复在**沙箱**里进行，而沙箱目录属 `ratchet`、权限 0700；网关以 `scan` 运行，路径还被围栏在 `/srv/repos` 与 `/opt`。让网关去看沙箱既越权也越界，所以扫描（远程、共享、带漏洞库）与重扫（本地、只看沙箱）用两套引擎。

`rescan.Scanner` 按**产生该发现的引擎**选择重扫器。这不能省：用 SAST 重扫器验证 SCA 发现，它永远看不到目标，于是判定"已修复"——最坏的假阴性。找不到对应引擎时它报错，不退回默认值。

### 接入 LLM

补丁由 Planner 生成，接口是 OpenAI 兼容的 `/chat/completions`：

| 变量 | 说明 |
| --- | --- |
| `RATCHET_LLM_BASE_URL` | 形如 `https://api.deepseek.com/v1` |
| `RATCHET_LLM_MODEL` | 例如 `deepseek-flash` |
| `RATCHET_LLM_API_KEY` | 写进 `/etc/ratchet.env`，文件 600 |

前两个任一为空，`plannerFromEnv()` 返回 nil，修复任务直接 `need_human`（`no planner configured`），不会生成空补丁。

### 两种修复模式

| 模式 | 开启方式 | 模型产出 | 适用 |
| --- | --- | --- | --- |
| `diff`（默认） | 不设置 | 一段 unified diff | 便宜、一次调用；模型需精确复现行号与上下文 |
| `agent` | `RATCHET_PLANNER_MODE=agent` | 一串工具调用 | 多轮、更稳；模型直接读改文件，git 生成补丁 |

agent 模式的工具只有四个，全部限制在沙箱内：

| 工具 | 说明 |
| --- | --- |
| `read_file` | 读文件或列目录，路径解析后必须仍在沙箱内 |
| `grep` | 全仓子串搜索，结果上限 60 行 |
| `edit_file` | **精确字符串替换**，要求原文恰好出现一次 |
| `run_verify` | 跑配置里的验证命令，不接受任意 argv |

策略在**写入时**执行，而不是事后检查：只允许 `.java`/`.kt`、禁止 `pom.xml` 等构建文件、禁止越界路径、最多 5 个文件 200 行。出循环后仍然对 `git diff` 再跑一次 `ValidatePatch`——审查和提交用的都是它。

**为什么替换而不是 diff**：实测失败全部是补丁格式问题（`corrupt patch`、hunk 上下文不匹配），没有一次是"想法错了"。模型复现代码可靠，复现行号不可靠。

同一批 WebGoat 目标（5 条 SQL 注入）的实测对比：

| 模式 | 成功 | 备注 |
| --- | --- | --- |
| diff | 4/5 | 失败项是 hunk 上下文对不上 |
| agent（首版，12 步预算） | 3/5 | 两项耗尽预算仍未收尾 |
| agent（加 `finish` 工具、重复动作检测、20 步） | **5/5** | 每个补丁 1 个文件、改动 3–13 行 |

代价：agent 模式一次修复要 60–120 秒（多轮调用），是 diff 模式的两三倍。

体积纪律有两道：

- **硬上限 40 行**（原为 200）。超过的直接被 `edit_file` 拒掉并回错误给模型，不是事后统计。
- **越界告警**：补丁如果改了别的文件，或改动位置离漏洞超过 60 行，任务日志会记一条 `patch reaches beyond the finding`。不阻断，但审计里看得见。

提示词里也写死了规矩：只改造成危险的那条语句；日志、提示文案、注释、格式、import 都不许碰；不许顺手"清理"。

效果（同一批 5 条目标）：`SqlInjectionLesson5b` 从 `+8/-13`（顺手删了 4 处展示字符串）收敛到 **`+2/-1`**，只保留参数化那一处；成功率仍是 5/5。

**仍需注意**：早期版本 agent 会顺手改动无关代码。上面 5 条里有一条把 4 处日志字符串的 `.replace("?", login_count)` 一并删了——编译过、重扫过，但界面文案变了。`maxChangedLines` 目前是 200，生产环境建议压到 40 左右，或者给"只改漏洞所在方法"的更强约束。

### 模型能看到什么

每次调用给模型的输入是：目标文件全文 + **相关文件**（同包的其他源文件，以及代码里引用到该类名的文件，共 80 KB 预算、单文件 24 KB 上限）+ 上一轮的失败原因和**上一轮那份补丁原文**。

两处都是被实测逼出来的：

- **相关文件**：只给目标文件时，改签名、改调用点这类修复它根本无从判断；加上同包与调用方之后，WebGoat 上 5 条注入的修复成功率从 3/5 升到 4/5。
- **回传上一轮的 diff**：只回传错误文本（"patch does not apply"）时，模型看不到自己上一版错在哪，容易原地重复。带上原文后，`Assignment5.java` 从连续两轮失败变为可在第 2 轮修正。

收集是确定性的、只读的：由 Go 侧遍历沙箱目录完成，模型不能主动读文件或执行命令——那属于下一阶段的 agent 化，代价和攻击面都更大。

实测（2026-12-03，DeepSeek-V4.1-Flash）：第一轮 diff 上下文被截断，`git apply` 报 `corrupt patch at line 12`；系统回退并把错误原文写进下一轮提示，第二轮应用成功、编译通过、重扫确认目标消失、提交到 `fix/CWE-89-*`，全程 39 秒。**首轮失败是常态**，这也是重试放在外层、而非指望模型一次做对的原因。

### 沙箱隔离

修复过程执行的是**客户代码**，所以命令在网络层面要关起来：

```json
"sandbox": { "type": "netns" }
```

`netns` 把每条命令包进 `unshare --user --map-root-user --net`：进程照常用自己的身份写文件，但只有一张 down 掉的 `lo`，没有 DNS、没有外网。工作区的 `git clone/checkout` 仍在命名空间外执行——克隆本地镜像本来就不需要网络。

实测（2026-12-03，服务器）：命名空间内 `curl https://example.com` 直接 `Could not resolve host`，`http=000`；同一环境下 `mvn -o` 离线编译、semgrep 重扫、提交全部正常。

**前提**：Ubuntu 24.04 默认禁止非特权 user namespace（`kernel.apparmor_restrict_unprivileged_userns=1`），所以要给服务二进制单独放行，而不是改全局开关：

```bash
install -m 644 deploy/apparmor/ratchet-userns /etc/apparmor.d/ratchet-userns
apparmor_parser -r /etc/apparmor.d/ratchet-userns
```

路径必须与部署的二进制一致（`/usr/local/bin/ratchet`），否则规则不生效、沙箱退回无隔离。启动时会跑一次预检：建不出命名空间就打印 `fix tasks would run WITHOUT network isolation`，不会静默降级。

**它不隔离什么**：磁盘。沙箱里依然是宿主机文件系统，能读到服务账户有权限的一切。要连文件系统一起隔离，用 `internal/sandbox/k8s`（尚未在本项目环境中验证）。

### 每项目的编译环境

不同项目要不同 JDK。运维在服务端登记 toolchain，仓库只能**按名字选**：

```json
// 服务端 engines.json
"toolchains": {
  "jdk17": { "java_home": "/opt/jdks/17" },
  "jdk25": { "java_home": "/opt/jdks/25" }
}
```

```json
// 仓库内 .ratchet/project.json（随代码评审）
{ "toolchain": "jdk25", "verify": ["mvn_offline_compile"] }
```

校验优先级：**单次请求的 `verify_commands` > 仓库声明 > 部署默认 `verify_commands` > `mvn_offline_compile`**。声明未知 toolchain、不在白名单的命令、非法 JSON 都会让任务以明确错误失败。

实测（WebGoat，pom 要求 release 25）：JDK 17 时代 `mvn compile` 直接 `release version 25 not supported`，修复完全无法验证；配 `jdk25` 后 netns 里编译验证通过，整链接 completed。

netns 下两个顺带修掉的坑：`--map-root-user` 让 Java 把 `user.home` 解析成 `/root`（Maven 找不到仓库）→ 注入 `JAVA_TOOL_OPTIONS=-Duser.home=<真实 HOME>`；新命名空间 `lo` 默认 down → 命令前置 `ip link set lo up`。

**内存提醒**：WebGoat 的 423 个测试离线跑通（195s、0 失败），但在 1.7 GB 的机器上把整机拖死；该宿主机现在加了 2 GB swap，且 WebGoat 的声明改成编译级。把验证切到测试级前先确认宿主机内存 ≥ 项目测试所需（建议 ≥ 4 GB）或加 swap。

**中断恢复**：`verifying` / `rescanning` 阶段被打断的修复任务不会自动重跑，转为 `need_human` 并写明原因——否则一次 OOM 会变成"重启→重跑测试→再 OOM"的循环。

### 沙箱内存上限

```json
"sandbox": {
  "type": "netns",
  "mem_limit": "1024Mi",
  "swap_limit": "128Mi",
  "cpu_limit": "1",
  "cgroup_dir": "/sys/fs/cgroup/system.slice/ratchet.service/sandbox"
}
```

`mem_limit` 通过 cgroup v2 的 `memory.max` 限制**整棵命令进程树**（Maven 会 fork surefire 子 JVM，只限制父进程不够）；`swap_limit` 写入 `memory.swap.max`，避免上限被 swap 抵消成磁盘抖动；`cpu_limit` 写入 `cpu.max`（`1` 或 `500m` 这样的配额，按 100ms 周期），让编译/测试跑不快到饿死宿主。**设置后应用不上会直接让命令失败**——和网络隔离一样，不静默降级。

**cgroup v2 的委派有两道门**（本地实测才发现的）：

1. 进程只能在它**已经所属**的子树内迁移（`+cpu` 也要在 `ExecStartPre` 里一起打开，`deploy/cgroup-delegate.sh` 已包含）——所以不能自己建一个 `/sys/fs/cgroup/ratchet-sandbox` 然后把子进程搬进去；必须用 systemd `Delegate=yes` 把服务自己的 cgroup 交出来。
2. 有成员进程的 cgroup 不能给子树启用控制器——所以再用 `DelegateSubgroup=supervisor` 把服务进程放进子组，unit 本身变成空壳后再 `echo +memory > cgroup.subtree_control`。

部署脚本 `deploy/cgroup-delegate.sh` 一次装好：drop-in（`Delegate=yes` + `DelegateSubgroup=supervisor` + root 的 `ExecStartPre` 开控制器并建、chown `sandbox` 目录）。systemd 重启后会丢掉 `subtree_control`，所以放在 `ExecStartPre=+` 里每次自愈；`memory.max` 是在子组创建后才出现的文件，chown 必须 `-R`。

实测（WebGoat，1.7 GB 宿主机，上限 1 GiB + 128 MiB swap）：

| 验证级别 | 结果 |
| --- | --- |
| `mvn_offline_compile`（JDK 25） | ✅ completed，68 秒 |
| `mvn_offline_test`（423 个测试） | ❌ `need_human`，`verification failed (mvn_offline_test)` |

测试那次 `memory.events` 记录 `max 2421 / oom 1 / oom_kill 1`——**只有沙箱进程被内核杀掉**；20 次独立采样主机 SSH 均正常、available 稳定在 1.3 GB、load 峰值 1.88 后回落。同一条命令在没有上限时曾把整机拖死。

### 修复怎么落到仓库

两种模式，见 `mcp-access.md`。若开启服务侧交付，需要 `gitlab` 配置段（`base_url` / `project_id` / `remote_url` / `target_branch` / `token_env`），token 只从环境变量读。

只创建 MR，永不合并——`internal/vcs/gitlab` 的注释和测试都是这么写的。

**仓库镜像不要用 `--depth 1`**：浅仓库无法推送修复分支，`git push` 会被接收端以 `shallow update not allowed` 拒绝，而客户端没有强制开关。发布器会在推送前检测并给出明确错误，而不是把这个失败留到三层之下。

### 验证级别由配置决定

```json
"verify_commands": ["mvn_offline_test"]
```

不配时默认 `mvn_offline_compile`；调用方仍可在单次请求里用 `verify_commands` 覆盖。命令必须命中沙箱白名单，配置加载时就校验，写错了服务不会启动。

代价可以量出来（2026-12-03，本机离线）：dvja 有 0 个测试文件，`mvn test` 7 秒；petclinic 有 20 个测试类，**128 秒**——而编译只要 11 秒。这个时间在**每次迭代**都要付，所以测试级验证意味着单次修复从 20 秒级变成 2 分钟级。

`mvn test` 在没有测试的项目上照样通过。这时候它提供的保证和编译等价，别把"跑过测试"当成"行为没变"。

### 跑修复需要三样东西

| 依赖 | 用途 | 缺失时 |
| --- | --- | --- |
| JDK + Maven + 预热的 `~/.m2` | 默认验证命令 `mvn -o -B -q -DskipTests compile` | 验证失败，补丁被回退 |
| 本地 `semgrep` / `trivy` | 重扫 | 重扫报错，转 `need_human` |
| git 身份（`GIT_AUTHOR_*`） | 提交补丁 | `commit: Author identity unknown` |

### 审计界面（只读）

每次扫描/修复都会把状态、日志、补丁、结果写进任务库（`/var/lib/ratchet/tasks/*.json`）。`ratchet ui` 把同样的数据渲染成一个只读页面，答辩或复盘时可直接展示"沙箱里每一步发生了什么、留下了什么证据"：

```
ratchet ui --data /var/lib/ratchet --addr 0.0.0.0:18091
```

- 认证：环境变量 `RATCHET_UI_PASSWORD`，HTTP Basic（用户名任意，密码即该值）；为空时打印警告并裸奔。
- 页面：左侧任务列表（按时间倒序、可搜索），右侧任务详情——**时间线五步**（准备沙箱 → 生成补丁 → 验证 → 重扫 → 提交），每步带发生时刻、耗时、日志原文；下方是目标漏洞、执行环境（隔离模式、toolchain、验证命令）、补丁 diff（着色）、结果（分支/commit/MR/原因）与**原始任务 JSON**。
- 接口：`GET /api/tasks`、`GET /api/tasks/{id}`，全部只读，无任何控制/写入端点；带 CSP 与 nosniff。
- 部署：`deploy/ratchet-ui.service`（`User=ratchet`，`EnvironmentFile=/etc/ratchet.env`）。

**命令级审计表**（`task.commands`，随任务落盘）：每个沙箱命令一条 `CommandRecord` —— `seq`、`stage`（执行时任务状态：editing / verifying / committing …）、`kind`、完整 `argv`、stdin 字节数、开始时刻、耗时、退出码、超时标记、**stdout 与 stderr 分开存档**（单流上限 64 KB，超限保留头尾并标 `truncated`/`total_bytes`），最多保留最近 200 条。由 `fix` 里的 `auditingSandbox` 包住 `sandbox.Exec` 自动捕获（git apply/commit/diff/rev-parse、Maven/Gradle 验证…）。

界面详情页以**执行图谱（思维导图式 SVG）**呈现：中心是任务（仓库 + 修复/扫描），第一圈是阶段（准备 → 编辑 → 验证 → 重扫 → 提交），第二圈是叶子——每个沙箱命令一个节点（成功绿 ✓ / 失败红 ✗ / 告警琥珀 / 日志证据蓝），连线流动、节点按结果着色；**点击任意节点**右侧检查器显示该命令的 argv、stdout、stderr、退出码、耗时、输出字节数，可一键复制；下方另有可点击的**命令级审计表**（# / 阶段 / 命令 / 退出 / 耗时 / 输出）与折叠的文本时间线。旧任务（命令表上线前）自动回退为日志证据叶子。

已知边界：重扫（本地 semgrep/trivy 适配器）与沙箱 `Prepare` 的 git clone/checkout 暂时不走 `sandbox.Exec`，因此**不在命令表内**（在上线与时间线里以日志/阶段体现）。

**命令级审计表**（`task.commands`，随任务落盘）：每个沙箱命令一条 `CommandRecord` —— `seq`、`stage`（执行时任务状态：editing / verifying / committing …）、`kind`、完整 `argv`、stdin 字节数、开始时刻、耗时、退出码、超时标记、**stdout 与 stderr 分开存档**（单流上限 64 KB，超限保留头尾并标 `truncated`/`total_bytes`），最多保留最近 200 条。由 `fix` 里的 `auditingSandbox` 包住 `sandbox.Exec` 自动捕获（git apply/commit/diff/rev-parse、Maven/Gradle 验证…）。

界面详情页以**执行图谱（思维导图式 SVG）**呈现：中心是任务（仓库 + 修复/扫描），第一圈是阶段（准备 → 编辑 → 验证 → 重扫 → 提交），第二圈是叶子——每个沙箱命令一个节点（成功绿 ✓ / 失败红 ✗ / 告警琥珀 / 日志证据蓝），连线流动、节点按结果着色；**点击任意节点**右侧检查器显示该命令的 argv、stdout、stderr、退出码、耗时、输出字节数，可一键复制；下方另有可点击的**命令级审计表**（# / 阶段 / 命令 / 退出 / 耗时 / 输出）与折叠的文本时间线。旧任务（命令表上线前）自动回退为日志证据叶子。

已知边界：重扫（本地 semgrep/trivy 适配器）与沙箱 `Prepare` 的 git clone/checkout 暂时不走 `sandbox.Exec`，因此**不在命令表内**（在上线与时间线里以日志/阶段体现）。

界面上的"每一步"不是拼出来的，是**修复流程写进任务的日志**（`task.Logs`，每次状态变化都随任务落盘）：

| 步骤 | 日志证据（示例） |
| --- | --- |
| 准备沙箱 | `sandbox at 659a44c2` · `isolation: netns (no network) · mem 1024Mi · swap 128Mi · cpu 1 · cgroup v2` · `toolchain jdk25` |
| 生成补丁 | `edited [src/.../SqlInjectionLesson5a.java]`（界面再算补丁规模 N 文件 +a/-d） |
| 验证 | `mvn_offline_compile exit 0 in 11.5s` 或 `failed: ...` 带退出码与耗时 |
| 重扫 | `clean: target absent, no new findings` 或 `target vulnerability is still reported` |
| 提交 | `commit 2d7f9e66` · `branch fix/CWE-89-e98ef820` · `merge request <url>` |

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
2. 适配器会把 Ratchet 算出的变更集作为 `files` 传给网关：**SAST 只扫这些文件，SCA 仍扫整树**（见上文限制）。所以"只扫变更文件"对 semgrep 成立，对 trivy 不成立——SCA 的耗时仍与仓库大小相关。

联调记录（2026-11-29）：

| 扫描范围 | 结果 | 耗时 |
| --- | --- | --- |
| 整仓 `/opt/demo-java` | 2 条（CWE-78 L18、CWE-89 L26） | 7 s |
| 只给 `UserRepository.java` | 1 条（CWE-89 L26） | 8 s |

过滤后另一个文件的 CWE-78 不再出现，路径也全部落在请求的文件内——这条由 `TestLiveGateway` 在设置了 `RATCHET_SCAN_FILE` 时自动核对。
