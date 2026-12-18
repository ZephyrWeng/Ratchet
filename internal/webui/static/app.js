/* Ratchet audit UI — read-only view over GET /api/tasks and /api/tasks/{id}. */
(function () {
  "use strict";

  const STATE = {
    completed: { label: "已完成", cls: "s-completed" },
    need_human: { label: "转人工", cls: "s-need_human" },
    failed: { label: "失败", cls: "s-failed" },
    partial: { label: "部分覆盖", cls: "s-partial" },
    cancelled: { label: "已取消", cls: "s-idle" },
    skipped: { label: "跳过", cls: "s-idle" },
    queued: { label: "排队", cls: "s-running" },
    scoping: { label: "解析范围", cls: "s-running" },
    scanning: { label: "扫描中", cls: "s-running" },
    aggregating: { label: "聚合中", cls: "s-running" },
    preparing: { label: "准备沙箱", cls: "s-running" },
    editing: { label: "编辑中", cls: "s-running" },
    verifying: { label: "验证中", cls: "s-running" },
    rescanning: { label: "重扫中", cls: "s-running" },
    committing: { label: "提交中", cls: "s-running" },
  };

  const STEPS = [
    { id: "preparing", label: "准备沙箱", hint: "克隆到指定提交 · 加载 toolchain · 隔离生效" },
    { id: "editing", label: "生成补丁", hint: "阅读、修改源码（只允许源码文件）" },
    { id: "verifying", label: "编译 / 测试验证", hint: "按项目声明的命令执行" },
    { id: "rescanning", label: "定向重扫", hint: "确认目标消失，且没有引入新问题" },
    { id: "committing", label: "提交", hint: "分支 · commit · 推送 / MR" },
  ];

  let allTasks = [];
  let currentId = null;

  const $ = (sel) => document.querySelector(sel);

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function statePill(state) {
    const m = STATE[state] || { label: state, cls: "s-idle" };
    return `<span class="pill ${m.cls}"><span class="dot"></span>${esc(m.label)}</span>`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  }
  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    const p = (n) => String(n).padStart(2, "0");
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  function fmtDur(sec) {
    if (sec == null || isNaN(sec)) return "";
    if (sec < 1) return `${(sec * 1000).toFixed(0)}ms`;
    if (sec < 60) return `${sec.toFixed(1)}s`;
    const m = Math.floor(sec / 60);
    return `${m}m ${Math.round(sec - m * 60)}s`;
  }
  function shortSha(s) {
    return s ? String(s).slice(0, 12) : "";
  }
  function taskDuration(t) {
    const a = t.started_at || t.created_at;
    const b = t.finished_at;
    if (!a || !b) return null;
    return (new Date(b) - new Date(a)) / 1000;
  }

  function taskTitle(t) {
    if (t.type === "fix") {
      const target = t.target || {};
      const fname = (target.path || "").split("/").pop();
      return fname ? `${fname}${target.start_line ? ":" + target.start_line : ""}` : "修复";
    }
    return `${(t.findings || []).length} 条发现`;
  }

  async function getJSON(url) {
    const res = await fetch(url, { headers: { "Accept": "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  // ---------- list ----------

  function renderStats(tasks) {
    const by = (s) => tasks.filter((t) => t.state === s).length;
    const parts = [
      `共 <b>${tasks.length}</b>`,
      `已完成 <b>${by("completed")}</b>`,
      `转人工 <b>${by("need_human")}</b>`,
      `失败 <b>${by("failed")}</b>`,
    ];
    $("#stats").innerHTML = parts.map((p) => `<span class="stat">${p}</span>`).join("");
  }

  function renderList() {
    const q = ($("#search").value || "").trim().toLowerCase();
    const items = allTasks.filter((t) => {
      if (!q) return true;
      return [t.id, t.repo, t.cwe, t.path, t.branch, t.state].some((v) => String(v || "").toLowerCase().includes(q));
    });
    if (!items.length) {
      $("#list").innerHTML = `<div class="empty small">没有匹配的任务</div>`;
      return;
    }
    $("#list").innerHTML = items.map((t) => {
      const target = t.type === "fix"
        ? `${t.cwe || "漏洞"} · ${(t.path || "").split("/").pop() || ""}${t.line ? ":" + t.line : ""}`
        : `${t.findings || 0} 条发现`;
      const extra = t.patched && t.commit
        ? `commit ${esc(shortSha(t.commit))}`
        : (t.reason || t.error_msg || "").slice(0, 40);
      return `
      <div class="task-item ${t.id === currentId ? "active" : ""}" data-id="${esc(t.id)}">
        <div class="row1">${statePill(t.state)}<span class="tid">${esc(t.id.replace(/^(fix|scan)_/, "$1 · ").slice(0, 20))}</span></div>
        <div class="repo">${esc(t.repo || "—")} <span style="font-weight:400;color:var(--muted-2)">· ${t.type === "fix" ? "修复" : "扫描"}</span></div>
        <div class="target">${esc(target)}</div>
        <div class="meta">${esc(fmtDate(t.created_at))}${extra ? " · " + esc(extra) : ""}</div>
      </div>`;
    }).join("");
    document.querySelectorAll(".task-item").forEach((el) => {
      el.addEventListener("click", () => { location.hash = "#/task/" + el.dataset.id; });
    });
  }

  // ---------- detail ----------

  function stepTimeline(t) {
    const logs = t.logs || [];
    const byStage = {};
    logs.forEach((l) => { (byStage[l.stage] || (byStage[l.stage] = [])).push(l); });

    const steps = STEPS.map((s) => ({ ...s, logs: (byStage[s.id] || []).slice().sort((a, b) => new Date(a.at) - new Date(b.at)) }));
    const lastLogTime = logs.length ? new Date(logs[logs.length - 1].at).getTime() : null;
    const starts = steps.map((s) => s.logs.length ? new Date(s.logs[0].at).getTime() : null);

    return steps.map((s, i) => {
      const has = s.logs.length > 0;
      const bad = s.logs.some((l) => l.level === "warn" || l.level === "error");
      const cls = !has ? "todo" : (bad ? "warn" : "done");
      const mark = !has ? String(i + 1) : (bad ? "!" : "✓");

      let timeText = "";
      if (has && starts[i] != null) {
        let end = null;
        for (let j = i + 1; j < steps.length; j++) {
          if (starts[j] != null) { end = starts[j]; break; }
        }
        if (end == null) end = t.finished_at ? new Date(t.finished_at).getTime() : lastLogTime;
        const d = end != null ? (end - starts[i]) / 1000 : null;
        timeText = `${fmtTime(s.logs[0].at)}${d != null && d >= 0 ? " · " + fmtDur(d) : ""}`;
      }

      const evidence = s.logs.map((l) => {
        const w = (l.level === "warn" || l.level === "error") ? " warn" : "";
        return `<div class="ev${w}">${esc(l.message)}</div>`;
      }).join("");

      // derived evidence that is not a log line
      let note = "";
      if (s.id === "editing" && t.result && t.result.diff) {
        const lines = t.result.diff.split("\n");
        const add = lines.filter((x) => x.startsWith("+") && !x.startsWith("+++")).length;
        const del = lines.filter((x) => x.startsWith("-") && !x.startsWith("---")).length;
        const files = new Set(lines.filter((x) => x.startsWith("+++ ")).map((x) => x.slice(6))).size;
        note = `<div class="ev note">补丁规模：${files} 个文件，+${add} / -${del} 行</div>`;
      }

      return `
      <div class="step ${cls}">
        <div class="step-rail"><div class="step-dot">${mark}</div><div class="step-line"></div></div>
        <div class="step-body">
          <div class="step-head">
            <span class="step-name">${esc(s.label)}</span>
            <span class="step-hint">${esc(s.hint)}</span>
            <span class="step-time">${esc(timeText)}</span>
          </div>
          <div class="step-evidence">${evidence}${note}</div>
        </div>
      </div>`;
    }).join("");
  }

  function renderDiff(diff) {
    const lines = (diff || "").split("\n");
    return `<div class="diff">` + lines.map((l) => {
      let cls = "";
      if (l.startsWith("+++") || l.startsWith("---") || l.startsWith("diff ") || l.startsWith("index ")) cls = "meta";
      else if (l.startsWith("@@")) cls = "hunk";
      else if (l.startsWith("+")) cls = "add";
      else if (l.startsWith("-")) cls = "del";
      return `<div class="${cls}">${esc(l) || " "}</div>`;
    }).join("") + `</div>`;
  }

  function renderDetail(t) {
    const isFix = t.type === "fix";
    const repo = (t.repo_url || t.repo_dir || "").replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "—";
    const [stLabel, stCls] = (function () {
      const m = STATE[t.state] || { label: t.state, cls: "s-idle" };
      return [m.label, m.cls];
    })();
    const dur = taskDuration(t);

    // banner
    let banner = "";
    if (isFix) {
      if (t.state === "completed") {
        let msg = `沙箱内修复完成：分支 ${t.result?.branch || "?"}`;
        if (t.result?.commit_sha) msg += `，commit ${shortSha(t.result.commit_sha)}`;
        if (t.result?.pr_url) msg += `，已创建 MR（未自动合并）`;
        banner = `<div class="reason ok">${esc(msg)}</div>`;
      } else {
        const why = t.error_msg || (t.result && t.result.reason) || "尚未完成";
        banner = `<div class="reason ${t.state === "failed" ? "err" : ""}">${esc(stLabel)}：${esc(why)}</div>`;
      }
    }

    const isoLog = (t.logs || []).find((l) => /^isolation:/.test(l.message || ""));

    // target block
    let targetBlock = "";
    if (isFix && t.target) {
      const tg = t.target;
      targetBlock = `
      <div class="card">
        <h2>目标漏洞</h2>
        <dl class="kv">
          <dt>类型</dt><dd class="mono">${esc(tg.cwe || "—")}</dd>
          <dt>严重度</dt><dd>${esc(tg.severity || "—")}</dd>
          <dt>文件</dt><dd class="mono">${esc(tg.path || "—")}${tg.start_line ? ":" + tg.start_line : ""}</dd>
          <dt>符号</dt><dd class="mono">${esc(tg.symbol || "—")}</dd>
          <dt>Sink</dt><dd class="mono">${esc(tg.sink || "—")}</dd>
          <dt>漏洞 ID</dt><dd class="mono">${esc(tg.vuln_id || "—")}</dd>
        </dl>
      </div>`;
    }

    // scan findings block
    let findingsBlock = "";
    if (!isFix && (t.findings || []).length) {
      const rows = (t.findings || []).slice(0, 12).map((f) => `
        <tr>
          <td class="mono">${esc(f.cwe || "—")}</td>
          <td class="${f.severity === "high" || f.severity === "critical" ? "sev-high" : ""}">${esc(f.severity || "")}</td>
          <td class="mono">${esc((f.path || "").split("/").pop())}${f.start_line ? ":" + f.start_line : ""}</td>
        </tr>`).join("");
      findingsBlock = `
      <div class="card">
        <h2>扫描发现（共 ${t.findings.length} 条，显示前 ${Math.min(12, t.findings.length)} 条）</h2>
        <table class="findings">${rows}</table>
      </div>`;
    }

    // meta block
    const verify = (t.verify_commands || []);
    const meta = `
      <div class="card">
        <h2>执行环境与参数</h2>
        <dl class="kv">
          <dt>仓库</dt><dd>${esc(repo)} <span class="mono" style="color:var(--muted)">${esc(t.repo_url || t.repo_dir || "")}</span></dd>
          <dt>提交</dt><dd class="mono">${esc(t.ref || "—")}</dd>
          ${isoLog ? `<dt>隔离</dt><dd class="mono">${esc(String(isoLog.message).replace(/^isolation:\s*/, ""))}</dd>` : ""}
          ${isFix ? `<dt>验证命令</dt><dd class="mono">${esc(verify.join(" ") || "部署默认（mvn_offline_compile）")}</dd>` : ""}
          ${isFix ? `<dt>轮次</dt><dd>${t.iteration || 0} / ${t.max_iterations || "—"}</dd>` : ""}
          ${isFix ? `<dt>提交模式</dt><dd>${esc(t.commit_mode || "branch")}</dd>` : ""}
          ${t.mode ? `<dt>扫描模式</dt><dd>${esc(t.mode)}</dd>` : ""}
        </dl>
      </div>`;

    // diff block
    let diffBlock = "";
    if (t.result && t.result.diff) {
      diffBlock = `<div class="card"><h2>补丁（沙箱内 git diff）</h2>${renderDiff(t.result.diff)}</div>`;
    }

    // all logs
    const logRows = (t.logs || []).map((l) => {
      const cls = (l.level === "warn" || l.level === "error") ? l.level : "";
      return `<tr class="${cls}"><td class="t">${esc(fmtTime(l.at))}</td><td class="st">${esc(l.stage || "")}</td><td class="msg">${esc(l.message)}</td></tr>`;
    }).join("");

    const typeName = isFix ? "修复" : "扫描";

    $("#detail").innerHTML = `
      <div class="card">
        <div class="hero">
          <div>
            <h1>${esc(repo)} <span style="font-weight:400;color:var(--muted)">· ${typeName} · ${esc(taskTitle(t))}</span></h1>
            <div class="sub mono">${esc(t.id)}</div>
          </div>
          <div class="spacer"></div>
          ${statePill(t.state)}
        </div>
        <div class="chips">
          <span class="chip">开始 <b>${esc(fmtDate(t.started_at || t.created_at))}</b></span>
          ${dur != null ? `<span class="chip">耗时 <b>${esc(fmtDur(dur))}</b></span>` : ""}
          ${isFix && t.iteration ? `<span class="chip">轮次 <b>${t.iteration}</b></span>` : ""}
          ${t.result && t.result.branch ? `<span class="chip">分支 <b class="mono">${esc(t.result.branch)}</b></span>` : ""}
          ${t.result && t.result.commit_sha ? `<span class="chip">commit <b class="mono">${esc(shortSha(t.result.commit_sha))}</b></span>` : ""}
          ${t.result && t.result.pr_url ? `<span class="chip">MR <a href="${esc(t.result.pr_url)}" target="_blank" rel="noreferrer">打开</a></span>` : ""}
        </div>
        <div style="margin-top:12px">${banner}</div>
      </div>

      ${isFix ? `
      <div class="card">
        <h2>沙箱内执行时间线</h2>
        <div class="timeline">${stepTimeline(t)}</div>
      </div>` : ""}

      ${targetBlock}
      ${meta}
      ${diffBlock}
      ${findingsBlock}

      <div class="card">
        <h2>全部审计日志（${(t.logs || []).length} 条，按时间顺序落盘）</h2>
        <table class="logs">${logRows || '<tr><td class="msg" style="color:var(--muted)">（无日志）</td></tr>'}</table>
      </div>

      <div class="card">
        <details class="raw"><summary>查看原始任务 JSON（磁盘上的记录）</summary><pre>${esc(JSON.stringify(t, null, 2))}</pre></details>
      </div>`;
  }

  async function route() {
    const m = location.hash.match(/^#\/task\/(.+)$/);
    if (!m) {
      currentId = null;
      renderList();
      return;
    }
    currentId = decodeURIComponent(m[1]);
    renderList();
    $("#detail").innerHTML = `<div class="empty small">加载任务 ${esc(currentId)}…</div>`;
    try {
      const t = await getJSON("/api/tasks/" + encodeURIComponent(currentId));
      if (currentId === t.id) renderDetail(t);
    } catch (e) {
      $("#detail").innerHTML = `<div class="empty small">无法加载该任务：${esc(e.message)}</div>`;
    }
  }

  async function init() {
    try {
      const data = await getJSON("/api/tasks");
      allTasks = data.tasks || [];
      renderStats(allTasks);
    } catch (e) {
      $("#list").innerHTML = `<div class="empty small">加载失败：${esc(e.message)}</div>`;
    }
    $("#search").addEventListener("input", renderList);
    window.addEventListener("hashchange", route);
    renderList();
    route();
    // Refresh the header counts slowly so an open dashboard notices new tasks.
    setInterval(async () => {
      try {
        const data = await getJSON("/api/tasks");
        allTasks = data.tasks || [];
        renderStats(allTasks);
        renderList();
      } catch (_) { /* keep previous */ }
    }, 15000);
  }

  init();
})();
