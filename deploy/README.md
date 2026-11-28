# 本地 Docker 环境

这套东西的目的是：**用开源扫描器把链路跑通**，等内部 Fortify/Mend 到位后只换 adapter。

## 你需要做的（只有两步）

1. **启动 Docker Desktop**，等托盘图标变绿。验证：

   ```bash
   docker info --format '{{.ServerVersion}}'
   ```

   没输出或报 `dockerDesktopLinuxEngine`，就是守护进程还没起来。

2. **允许拉取镜像**（首次合计约 1.2 GB）：

   ```bash
   make pull-scanners     # semgrep/semgrep + aquasec/trivy
   make docker-up         # postgres:16-alpine
   ```

> 公司网络需要代理的话，在 Docker Desktop → Settings → Resources → Proxies 里配，
> 不要配到 WSL 里，两者不共享。

## 起来之后跑什么

```bash
make test-pg      # 真实 PostgreSQL 集成测试（队列语义只有真库能验）
make scan-demo    # semgrep + trivy 扫 examples/demo-java
make scan-pg      # 同样的扫描，任务落 PostgreSQL
```

`examples/demo-java` 的实测结果（2026-11-26，semgrep `p/java`+`p/secrets`，trivy `--scanners vuln`）：

| 文件/位置 | 实测 | 由谁发现 |
|---|---|---|
| `ExportController.export` | **CWE-78** high（命令注入） | semgrep |
| `UserRepository.findByName` | **CWE-89** high（SQL 注入） | semgrep |
| `pom.xml` log4j-core 2.14.1 | CVE-2021-44228 / -45046 / -45105，critical | trivy |
| `pom.xml` commons-collections 3.2.1 | CVE-2015-7501，high | trivy |
| `UserRepository.ADMIN_PASSWORD` | **未检出** | — |

最后一行不是 bug：`p/secrets` 靠 token 格式与熵判断，`admin123` 这种低熵口令本来就不在规则覆盖内。
真实的凭据检测需要内部规则或额外工具。

`examples/oss-java`（log4j-core 2.14.1 真实源码，678 个 .java）实测 3 条：

```
high   CWE-611  XmlConfiguration.java:191      XXE
medium CWE-319  TcpSocketManager.java:401      明文传输
medium CWE-328  NameUtil.java:43               弱哈希
```

注意它**没有**报出 Log4Shell（CVE-2021-44228）——那是 CVE 编号，不是 SAST 规则能识别的模式；
这类"逻辑型"漏洞要靠 SCA 或人工规则。真实工具的能力边界，只有跑过才知道。

## 端口与命名

- PostgreSQL 映射到宿主机 **5433**，避免和本机已装的 5432 冲突
- 容器名 `ratchet-postgres`，卷 `ratchet_pgdata`（`make docker-down` 会连卷一起删）

## 扫描器怎么被调用

`deploy/engines.docker.json` 里的 `argv` 就是原样的命令行，`{dir}` 会被替换成仓库的
绝对路径（Windows 下自动转成正斜杠，否则 bind mount 不可靠）：

```json
["docker","run","--rm","-v","{dir}:/src","semgrep/semgrep",
 "semgrep","--config","p/java","--sarif","-o","/src/semgrep.sarif","/src"]
```

注意 `-o` 写的是**容器内路径** `/src/semgrep.sarif`，而 `"out": "semgrep.sarif"` 是宿主机上的
相对文件名。两者指向同一个文件，因为 `/src` 就是挂载点。

## 实跑中修掉的三个问题（都是真实工具才暴露的）

1. **URI 是容器内绝对路径**
   semgrep 对绝对目标 `/src` 返回 `/src/src/main/java/...`，我们剥掉前导 `/` 后变成 `src/src/...`。
   修法：容器加 `-w /src`，扫描目标改成 `.`，URI 才会是仓库相对路径。

2. **semgrep 的 SARIF 不带 `ruleIndex` 和 `level`**
   零值 `0` 被当成"第一条规则"，于是所有结果都拿到别的规则的 CWE 和严重度
   （命令注入被标成 CWE-798、严重度全变 info）。修法：`ruleIndex` 改成指针，并且读
   `rule.defaultConfiguration.level`。

3. **`-v {dir}:/src` 在 Windows 上要用正斜杠**
   适配层现在统一做 `filepath.ToSlash`，否则 bind mount 时灵时不灵。

## 已知限制

- **ratchet 跑在宿主机**，不在容器里。容器化它需要把 docker socket 和宿主机路径都映射进去，
  那是另一套复杂问题（docker-outside-of-docker 的路径映射），等 K8s 沙箱那步一起解决。
- **镜像没有固定 digest**，第一次联调够用；要进 CI 就必须钉到 `@sha256:`。
- **trivy 首次运行会下载漏洞库**（约 60 MB），内网环境要提前离线打包。
