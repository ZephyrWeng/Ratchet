/* Ratchet audit UI — read-only view over GET /api/tasks and /api/tasks/{id}.
 * Detail view renders an execution graph: task at the centre, one branch per
 * stage, one leaf per sandbox command (or log line for older tasks). */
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

  const KIND_LABEL = {
    git_apply_check: "git apply --check",
    git_apply: "git apply",
    git_checkout_branch: "git checkout -b",
    git_checkout_detach: "git checkout --detach",
    git_commit: "git commit",
    git_revert_worktree: "git revert",
    git_diff: "git diff",
    git_rev_parse: "git rev-parse",
    mvn_offline_compile: "Maven 编译",
    mvn_offline_test: "Maven 测试",
    gradle_test: "Gradle 测试",
  };

  let allTasks = [];
  let currentId = null;
  let activeGroups = [];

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
    return new Date(iso).toLocaleTimeString("zh-CN", { hour12: false });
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
  function shortSha(s) { return s ? String(s).slice(0, 12) : ""; }
  function taskDuration(t) {
    const a = t.started_at || t.created_at, b = t.finished_at;
    if (!a || !b) return null;
    return (new Date(b) - new Date(a)) / 1000;
  }
  function repoOf(t) {
    const src = (t.repo_url || t.repo_dir || "").replace(/[\\/]+$/, "");
    return src.split(/[\\/]/).pop() || "—";
  }
  function taskTitle(t) {
    if (t.type === "fix") {
      const tg = t.target || {};
      const f = (tg.path || "").split("/").pop();
      return f ? `${f}${tg.start_line ? ":" + tg.start_line : ""}` : "修复";
    }
    return `${(t.findings || []).length} 条发现`;
  }
  function cmdLabel(rec) { return KIND_LABEL[rec.kind] || rec.kind || "命令"; }
  function shortCmd(rec) {
    if (KIND_LABEL[rec.kind]) return KIND_LABEL[rec.kind];
    const a = (rec.argv || []).join(" ");
    return a.length > 18 ? a.slice(0, 17) + "…" : (a || rec.kind || "");
  }

  async function getJSON(url) {
    const res = await fetch(url, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  // ---------- list ----------

  function renderStats(tasks) {
    const by = (s) => tasks.filter((t) => t.state === s).length;
    $("#stats").innerHTML = [
      `共 <b>${tasks.length}</b>`,
      `已完成 <b>${by("completed")}</b>`,
      `转人工 <b>${by("need_human")}</b>`,
      `失败 <b>${by("failed")}</b>`,
    ].map((p) => `<span class="stat">${p}</span>`).join("");
  }

  function renderList() {
    const q = ($("#search").value || "").trim().toLowerCase();
    const items = allTasks.filter((t) => !q || [t.id, t.repo, t.cwe, t.path, t.branch, t.state]
      .some((v) => String(v || "").toLowerCase().includes(q)));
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
        <div class="row1">${statePill(t.state)}<span class="tid">${esc(t.id.slice(0, 18))}</span></div>
        <div class="repo">${esc(t.repo || "—")} <span style="font-weight:400;color:var(--muted-2)">· ${t.type === "fix" ? "修复" : "扫描"}</span></div>
        <div class="target">${esc(target)}</div>
        <div class="meta">${esc(fmtDate(t.created_at))}${extra ? " · " + esc(extra) : ""}</div>
      </div>`;
    }).join("");
    document.querySelectorAll(".task-item").forEach((el) => {
      el.addEventListener("click", () => { location.hash = "#/task/" + el.dataset.id; });
    });
  }

  // ---------- graph model ----------

  function buildGroups(t) {
    const cmds = (t.commands || []).slice();
    const logs = t.logs || [];
    const ids = STEPS.map((s) => s.id);
    const groups = STEPS.map((s) => ({
      id: s.id, label: s.label, hint: s.hint,
      cmds: cmds.filter((c) => (c.stage || "") === s.id),
      logs: logs.filter((l) => l.stage === s.id),
    }));
    const rest = cmds.filter((c) => !ids.includes(c.stage || ""));
    if (rest.length) groups.push({ id: "other", label: "其它", hint: "其它沙箱命令", cmds: rest, logs: [] });
    groups.forEach((g) => {
      if (g.cmds.length) {
        g.leaves = g.cmds.map((c) => ({
          type: "cmd", cmd: c,
          status: c.timed_out ? "warn" : (c.exit_code === 0 ? "ok" : "fail"),
          label: shortCmd(c),
        }));
      } else {
        g.leaves = g.logs.slice(0, 4).map((l) => ({
          type: "log", log: l,
          status: (l.level === "warn" || l.level === "error") ? "warn" : "info",
          label: "日志证据",
        }));
      }
    });
    return groups.filter((g) => g.leaves.length > 0);
  }

  function buildSvg(t, groups) {
    const W = 980, H = 640, cx = W / 2, cy = H / 2;
    const SR = 148, LR = 268;
    const n = Math.max(groups.length, 1);
    const P = (r, deg) => {
      const a = (deg * Math.PI) / 180;
      return [cx + r * Math.sin(a), cy - r * Math.cos(a)];
    };

    const out = [];
    out.push(`<svg viewBox="0 0 ${W} ${H}" class="graph-svg" id="graphSvg" role="img" aria-label="执行图谱">`);
    out.push(`<defs>
      <radialGradient id="gRoot" cx="38%" cy="32%" r="75%">
        <stop offset="0%" stop-color="#60a5fa"/><stop offset="100%" stop-color="#1d4ed8"/>
      </radialGradient>
    </defs>`);

    const edges = [], nodes = [];

    groups.forEach((g, gi) => {
      const deg = (360 * gi) / n;
      const [sx, sy] = P(SR, deg);
      const stageStatus = g.leaves.every((l) => l.status === "ok")
        ? "ok" : (g.leaves.some((l) => l.status === "fail") ? "fail" : "warn");
      edges.push(`<path class="edge ${stageStatus}" d="M ${cx} ${cy} L ${sx.toFixed(1)} ${sy.toFixed(1)}"/>`);

      nodes.push(`<g class="gnode stage ${stageStatus}" data-node="stage" data-gi="${gi}">
        <circle cx="${sx.toFixed(1)}" cy="${sy.toFixed(1)}" r="27"/>
        <text class="stage-ico" x="${sx.toFixed(1)}" y="${(sy + 4).toFixed(1)}" text-anchor="middle">${gi + 1}</text>
        <text class="stage-label" x="${sx.toFixed(1)}" y="${(sy + 45).toFixed(1)}" text-anchor="middle">${esc(g.label)}</text>
        <text class="leaf-count" x="${sx.toFixed(1)}" y="${(sy + 59).toFixed(1)}" text-anchor="middle">${g.leaves.length} 项</text>
      </g>`);

      const k = g.leaves.length;
      const span = k === 1 ? 0 : Math.min(76, 22 * (k - 1));
      g.leaves.forEach((lf, li) => {
        const ld = deg - span / 2 + (k === 1 ? 0 : (span * li) / (k - 1));
        const [lx, ly] = P(LR, ld);
        // curved fan-out from the stage to the leaf
        const midDeg = (deg + ld) / 2;
        const [qx, qy] = P(SR + (LR - SR) * 0.62, midDeg);
        edges.push(`<path class="edge leaf ${lf.status}" d="M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${qx.toFixed(1)} ${qy.toFixed(1)} ${lx.toFixed(1)} ${ly.toFixed(1)}"/>`);
        const icon = lf.status === "ok" ? "✓" : (lf.status === "fail" ? "✗" : (lf.type === "log" ? "•" : "!"));
        const label = lf.label.length > 15 ? lf.label.slice(0, 14) + "…" : lf.label;
        nodes.push(`<g class="gnode leaf ${lf.status}" data-node="leaf" data-gi="${gi}" data-li="${li}">
          <circle cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="13"/>
          <text class="leaf-ico" x="${lx.toFixed(1)}" y="${(ly + 4).toFixed(1)}" text-anchor="middle">${icon}</text>
          <text class="leaf-label" x="${lx.toFixed(1)}" y="${(ly + 29).toFixed(1)}" text-anchor="middle">${esc(label)}</text>
        </g>`);
      });
    });

    out.push(`<g class="edges">${edges.join("")}</g>`);
    const repo = repoOf(t).length > 12 ? repoOf(t).slice(0, 11) + "…" : repoOf(t);
    out.push(`<g class="gnode root" data-node="root">
      <circle cx="${cx}" cy="${cy}" r="48" fill="url(#gRoot)"/>
      <text class="root-title" x="${cx}" y="${cy - 2}" text-anchor="middle">${esc(repo)}</text>
      <text class="root-sub" x="${cx}" y="${cy + 17}" text-anchor="middle">${t.type === "fix" ? "修复任务" : "扫描任务"}</text>
    </g>`);
    out.push(`<g class="nodes">${nodes.join("")}</g>`);
    out.push(`</svg>`);
    return out.join("");
  }

  // ---------- inspector ----------

  function badgeForCmd(rec) {
    let cls = "ok", text = "exit 0";
    if (rec.timed_out) { cls = "warn"; text = "超时"; }
    else if (rec.exit_code !== 0) { cls = "fail"; text = "exit " + rec.exit_code; }
    return `<span class="ins-badge ${cls}">${text}</span>`;
  }

  function block(title, text, cls) {
    const body = text && text.length
      ? `<pre class="${cls || ""}">${esc(text)}</pre>`
      : `<pre class="nil">（空）</pre>`;
    return `<div class="ins-block"><div class="ins-cap">${esc(title)}</div>${body}</div>`;
  }

  function cmdInspector(rec) {
    const argv = (rec.argv && rec.argv.length) ? rec.argv.join(" ") : rec.kind;
    const meta = [
      ["命令", cmdLabel(rec)],
      ["阶段", rec.stage || "—"],
      ["序号", "#" + rec.seq],
      ["开始", fmtTime(rec.started_at)],
      ["耗时", (rec.duration_ms / 1000).toFixed(2) + "s"],
      ["标准输入", (rec.stdin_bytes || 0) + " 字节"],
      ["输出总量", (rec.total_bytes || 0) + " 字节" + (rec.truncated ? "（已截断存档）" : "")],
    ];
    return `
      <div class="ins-head"><span class="ins-kind">${esc(cmdLabel(rec))}</span>${badgeForCmd(rec)}</div>
      <dl class="ins-kv">${meta.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
      ${block("argv", argv, "argv")}
      ${block("stdout", rec.stdout || "", "out")}
      ${block("stderr", rec.stderr || "", "err")}
      <div class="ins-actions"><button type="button" class="copy-btn" id="copyCmd">复制命令与输出</button></div>`;
  }

  function logInspector(log) {
    return `
      <div class="ins-head"><span class="ins-kind">日志证据</span><span class="ins-badge ${log.level === "warn" || log.level === "error" ? "warn" : "ok"}">${esc(log.level || "info")}</span></div>
      <dl class="ins-kv">
        <dt>阶段</dt><dd>${esc(log.stage || "—")}</dd>
        <dt>时间</dt><dd>${esc(fmtTime(log.at))}</dd>
      </dl>
      ${block("message", log.message || "", "out")}`;
  }

  function stageInspector(g) {
    const gi = activeGroups.indexOf(g);
    const rows = g.leaves.map((lf, i) => `<button type="button" class="pick-row" data-node="leaf" data-gi="${gi}" data-li="${i}">
      <span class="pick-dot ${lf.status}"></span>${esc(lf.type === "cmd" ? cmdLabel(lf.cmd) : "日志证据")}</button>`).join("");
    return `
      <div class="ins-head"><span class="ins-kind">阶段 · ${esc(g.label)}</span></div>
      <div class="ins-hint">${esc(g.hint || "")}</div>
      <div class="pick-list">${rows}</div>`;
  }

  function defaultInspector(t) {
    const n = (t.commands || []).length;
    return `
      <div class="ins-head"><span class="ins-kind">检查器</span></div>
      <div class="ins-hint">${n ? `本任务记录了 <b>${n}</b> 条沙箱命令。` : "旧任务没有命令级审计，图中以日志证据呈现。"}
      点击图谱中的任意节点，或下方审计表中的行，查看该命令的完整 argv、stdout / stderr、退出码与耗时。</div>
      <div class="legend">
        <span><i class="lg ok"></i>成功</span><span><i class="lg fail"></i>失败</span><span><i class="lg warn"></i>告警 / 超限</span><span><i class="lg info"></i>证据</span>
      </div>`;
  }

  function inspectNode(gi, li) {
    const g = activeGroups[gi];
    if (!g) return;
    const ins = $("#inspector");
    let html;
    if (li == null) html = stageInspector(g);
    else {
      const lf = g.leaves[li];
      html = lf.type === "cmd" ? cmdInspector(lf.cmd) : logInspector(lf.log);
    }
    ins.innerHTML = html;
    ins.scrollTop = 0;
    document.querySelectorAll(".gnode.selected").forEach((el) => el.classList.remove("selected"));
    const sel = document.querySelector(`.gnode[data-gi="${gi}"]${li == null ? '[data-node="stage"]' : `[data-node="leaf"][data-li="${li}"]`}`);
    if (sel) sel.classList.add("selected");
    const copy = $("#copyCmd");
    if (copy) {
      copy.addEventListener("click", () => {
        const lf = g.leaves[li];
        const txt = `$ ${(lf.cmd.argv || [lf.cmd.kind]).join(" ")}\n--- stdout ---\n${lf.cmd.stdout || ""}\n--- stderr ---\n${lf.cmd.stderr || ""}\nexit ${lf.cmd.exit_code}`;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(txt).then(() => {
            copy.textContent = "已复制";
            setTimeout(() => { copy.textContent = "复制命令与输出"; }, 1200);
          });
        }
      });
    }
  }

  function bindGraph(t) {
    const svg = $("#graphSvg");
    if (!svg) return;
    svg.addEventListener("click", (ev) => {
      const g = ev.target.closest("[data-node]");
      if (!g) return;
      const gi = Number(g.dataset.gi);
      if (g.dataset.node === "stage") inspectNode(gi, null);
      else if (g.dataset.node === "leaf") inspectNode(gi, Number(g.dataset.li));
      else if (g.dataset.node === "root") $("#inspector").innerHTML = defaultInspector(t);
    });
    document.querySelectorAll(".cmd-row").forEach((row) => {
      row.addEventListener("click", () => {
        inspectNode(Number(row.dataset.gi), Number(row.dataset.li));
        const card = document.querySelector(".graph-card");
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });
  }

  // ---------- detail pieces ----------

  function stepTimeline(t) {
    const logs = t.logs || [];
    const byStage = {};
    logs.forEach((l) => { (byStage[l.stage] || (byStage[l.stage] = [])).push(l); });
    const steps = STEPS.map((s) => ({ ...s, logs: (byStage[s.id] || []).slice().sort((a, b) => new Date(a.at) - new Date(b.at)) }));
    const lastLogTime = logs.length ? new Date(logs[logs.length - 1].at).getTime() : null;
    const starts = steps.map((s) => (s.logs.length ? new Date(s.logs[0].at).getTime() : null));

    return steps.map((s, i) => {
      const has = s.logs.length > 0;
      const bad = s.logs.some((l) => l.level === "warn" || l.level === "error");
      const cls = !has ? "todo" : (bad ? "warn" : "done");
      const mark = !has ? String(i + 1) : (bad ? "!" : "✓");
      let timeText = "";
      if (has && starts[i] != null) {
        let end = null;
        for (let j = i + 1; j < steps.length; j++) if (starts[j] != null) { end = starts[j]; break; }
        if (end == null) end = t.finished_at ? new Date(t.finished_at).getTime() : lastLogTime;
        const d = end != null ? (end - starts[i]) / 1000 : null;
        timeText = `${fmtTime(s.logs[0].at)}${d != null && d >= 0 ? " · " + fmtDur(d) : ""}`;
      }
      const evidence = s.logs.map((l) => `<div class="ev${(l.level === "warn" || l.level === "error") ? " warn" : ""}">${esc(l.message)}</div>`).join("");
      return `
      <div class="step ${cls}">
        <div class="step-rail"><div class="step-dot">${mark}</div><div class="step-line"></div></div>
        <div class="step-body">
          <div class="step-head"><span class="step-name">${esc(s.label)}</span><span class="step-hint">${esc(s.hint)}</span><span class="step-time">${esc(timeText)}</span></div>
          <div class="step-evidence">${evidence}</div>
        </div>
      </div>`;
    }).join("");
  }

  function renderDiff(diff) {
    return `<div class="diff">` + (diff || "").split("\n").map((l) => {
      let cls = "";
      if (l.startsWith("+++") || l.startsWith("---") || l.startsWith("diff ") || l.startsWith("index ")) cls = "meta";
      else if (l.startsWith("@@")) cls = "hunk";
      else if (l.startsWith("+")) cls = "add";
      else if (l.startsWith("-")) cls = "del";
      return `<div class="${cls}">${esc(l) || " "}</div>`;
    }).join("") + `</div>`;
  }

  function commandTable(t, groups) {
    const cmds = t.commands || [];
    if (!cmds.length) return "";
    const rows = cmds.map((c) => {
      const g = groups.find((gr) => gr.cmds.includes(c));
      const gi = g ? groups.indexOf(g) : -1;
      const li = g ? g.leaves.findIndex((lf) => lf.cmd === c) : -1;
      const status = c.timed_out ? "warn" : (c.exit_code === 0 ? "ok" : "fail");
      const icon = status === "ok" ? "✓" : (status === "fail" ? "✗" : "!");
      return `<tr class="cmd-row" data-gi="${gi}" data-li="${li}">
        <td class="mono">${c.seq}</td>
        <td>${esc((STEPS.find((s) => s.id === c.stage) || { label: c.stage || "—" }).label)}</td>
        <td class="mono">${esc((c.argv || []).join(" ") || cmdLabel(c))}</td>
        <td><span class="ins-badge ${status}">${icon} ${c.timed_out ? "超时" : "exit " + c.exit_code}</span></td>
        <td class="mono">${(c.duration_ms / 1000).toFixed(2)}s</td>
        <td class="mono">${(c.total_bytes || 0).toLocaleString()} B</td>
      </tr>`;
    }).join("");
    return `<div class="card">
      <h2>命令级审计表（${cmds.length} 条 · 点击任意行查看 stdout / stderr）</h2>
      <div class="cmd-table-wrap"><table class="cmd-table">
        <thead><tr><th>#</th><th>阶段</th><th>命令</th><th>退出</th><th>耗时</th><th>输出</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>
    </div>`;
  }

  function renderDetail(t) {
    const isFix = t.type === "fix";
    const repo = repoOf(t);
    const dur = taskDuration(t);

    let banner = "";
    if (isFix) {
      if (t.state === "completed") {
        let msg = `沙箱内修复完成：分支 ${t.result?.branch || "?"}`;
        if (t.result?.commit_sha) msg += `，commit ${shortSha(t.result.commit_sha)}`;
        if (t.result?.pr_url) msg += `，已创建 MR（未自动合并）`;
        banner = `<div class="reason ok">${esc(msg)}</div>`;
      } else {
        const why = t.error_msg || (t.result && t.result.reason) || "尚未完成";
        banner = `<div class="reason ${t.state === "failed" ? "err" : ""}">${esc((STATE[t.state] || {}).label || t.state)}：${esc(why)}</div>`;
      }
    }

    const isoLog = (t.logs || []).find((l) => /^isolation:/.test(l.message || ""));
    const groups = buildGroups(t);
    activeGroups = groups;

    const graphCard = isFix ? `
      <div class="card graph-card">
        <h2>执行图谱 · 命令级审计${(t.commands || []).length ? `（${(t.commands || []).length} 条命令）` : ""}</h2>
        <div class="graph-layout">
          <div class="graph-canvas">${buildSvg(t, groups)}</div>
          <div class="inspector" id="inspector">${defaultInspector(t)}</div>
        </div>
      </div>` : "";

    let targetBlock = "";
    if (isFix && t.target) {
      const tg = t.target;
      targetBlock = `<div class="card"><h2>目标漏洞</h2><dl class="kv">
        <dt>类型</dt><dd class="mono">${esc(tg.cwe || "—")}</dd>
        <dt>严重度</dt><dd>${esc(tg.severity || "—")}</dd>
        <dt>文件</dt><dd class="mono">${esc(tg.path || "—")}${tg.start_line ? ":" + tg.start_line : ""}</dd>
        <dt>符号</dt><dd class="mono">${esc(tg.symbol || "—")}</dd>
        <dt>Sink</dt><dd class="mono">${esc(tg.sink || "—")}</dd>
      </dl></div>`;
    }

    let findingsBlock = "";
    if (!isFix && (t.findings || []).length) {
      const rows = (t.findings || []).slice(0, 12).map((f) => `<tr>
        <td class="mono">${esc(f.cwe || "—")}</td>
        <td class="${f.severity === "high" || f.severity === "critical" ? "sev-high" : ""}">${esc(f.severity || "")}</td>
        <td class="mono">${esc((f.path || "").split("/").pop())}${f.start_line ? ":" + f.start_line : ""}</td></tr>`).join("");
      findingsBlock = `<div class="card"><h2>扫描发现（共 ${t.findings.length} 条，显示前 ${Math.min(12, t.findings.length)} 条）</h2><table class="findings">${rows}</table></div>`;
    }

    const meta = `<div class="card"><h2>执行环境与参数</h2><dl class="kv">
      <dt>仓库</dt><dd>${esc(repo)} <span class="mono" style="color:var(--muted)">${esc(t.repo_url || t.repo_dir || "")}</span></dd>
      <dt>提交</dt><dd class="mono">${esc(t.ref || "—")}</dd>
      ${isoLog ? `<dt>隔离</dt><dd class="mono">${esc(String(isoLog.message).replace(/^isolation:\s*/, ""))}</dd>` : ""}
      ${isFix ? `<dt>验证命令</dt><dd class="mono">${esc((t.verify_commands || []).join(" ") || "部署默认")}</dd>` : ""}
      ${isFix ? `<dt>轮次</dt><dd>${t.iteration || 0} / ${t.max_iterations || "—"}</dd>` : ""}
    </dl></div>`;

    const diffBlock = (t.result && t.result.diff)
      ? `<div class="card"><h2>补丁（沙箱内 git diff）</h2>${renderDiff(t.result.diff)}</div>` : "";

    const logRows = (t.logs || []).map((l) => `<tr class="${(l.level === "warn" || l.level === "error") ? l.level : ""}">
      <td class="t">${esc(fmtTime(l.at))}</td><td class="st">${esc(l.stage || "")}</td><td class="msg">${esc(l.message)}</td></tr>`).join("");

    $("#detail").innerHTML = `
      <div class="card">
        <div class="hero">
          <div><h1>${esc(repo)} <span style="font-weight:400;color:var(--muted)">· ${isFix ? "修复" : "扫描"} · ${esc(taskTitle(t))}</span></h1>
            <div class="sub mono">${esc(t.id)}</div></div>
          <div class="spacer"></div>${statePill(t.state)}
        </div>
        <div class="chips">
          <span class="chip">开始 <b>${esc(fmtDate(t.started_at || t.created_at))}</b></span>
          ${dur != null ? `<span class="chip">耗时 <b>${esc(fmtDur(dur))}</b></span>` : ""}
          ${isFix && t.iteration ? `<span class="chip">轮次 <b>${t.iteration}</b></span>` : ""}
          ${t.result && t.result.branch ? `<span class="chip">分支 <b class="mono">${esc(t.result.branch)}</b></span>` : ""}
          ${t.result && t.result.commit_sha ? `<span class="chip">commit <b class="mono">${esc(shortSha(t.result.commit_sha))}</b></span>` : ""}
        </div>
        <div style="margin-top:12px">${banner}</div>
      </div>
      ${graphCard}
      ${isFix ? commandTable(t, groups) : ""}
      ${isFix ? `<div class="card"><details class="fold"><summary>步骤时间线与耗时（文本视图）</summary><div class="timeline" style="margin-top:12px">${stepTimeline(t)}</div></details></div>` : ""}
      ${targetBlock}${meta}${diffBlock}${findingsBlock}
      <div class="card"><h2>全部审计日志（${(t.logs || []).length} 条）</h2>
        <table class="logs">${logRows || '<tr><td class="msg" style="color:var(--muted)">（无日志）</td></tr>'}</table></div>
      <div class="card"><details class="raw"><summary>查看原始任务 JSON</summary><pre>${esc(JSON.stringify(t, null, 2))}</pre></details></div>`;

    bindGraph(t);
  }

  async function route() {
    const m = location.hash.match(/^#\/task\/(.+)$/);
    if (!m) {
      currentId = null; renderList();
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
