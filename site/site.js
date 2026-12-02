const root = document.documentElement;
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
const hero = document.querySelector(".hero");
const sectionLinks = [...document.querySelectorAll(".header-in nav a")];

function trackLinks(links) {
  return links.map(link => ({ link, target: document.querySelector(link.hash) }));
}

const chapters = trackLinks(sectionLinks);
function markCurrent(items, marker) {
  let current = null;
  for (const item of items) {
    if (item.target.getBoundingClientRect().top <= marker) current = item;
  }
  for (const item of items) {
    if (item === current) item.link.setAttribute("aria-current", "location");
    else item.link.removeAttribute("aria-current");
  }
}

let scheduled = false;
function updateScroll() {
  scheduled = false;
  const scrolled = Math.max(0, window.scrollY);
  const travel = root.scrollHeight - window.innerHeight;
  const heroHeight = hero.offsetHeight;
  const part = Math.min(1, scrolled / heroHeight);
  root.style.setProperty("--progress", travel > 0 ? Math.min(1, scrolled / travel) : 0);
  if (!reducedMotion.matches) {
    hero.style.setProperty("--drift", (part * 72) + "px");
    hero.style.setProperty("--scale", 1 + part * .1);
  }
  const marker = Math.min(window.innerHeight * .35, 245);
  markCurrent(chapters, marker);
}

function scheduleScroll() {
  if (scheduled) return;
  scheduled = true;
  requestAnimationFrame(updateScroll);
}
window.addEventListener("scroll", scheduleScroll, { passive: true });
window.addEventListener("resize", scheduleScroll);
window.addEventListener("pageshow", scheduleScroll);
new ResizeObserver(scheduleScroll).observe(document.body);
updateScroll();

let address = "";
let bearerAuth = false;
const endpoint = document.querySelector("#mcp-endpoint");
const command = document.querySelector("#connect-command");
const copyCommand = document.querySelector('[data-copy="connect-command"]');
const feedback = document.querySelector("#feedback");
const clients = document.querySelectorAll(".client-options button");

function selectClient(client) {
  for (const button of clients) {
    button.setAttribute("aria-pressed", String(button === client));
  }
  const isConfig = client.dataset.format === "workbuddy";
  let snippet = "";
  if (address && isConfig) {
    const config = { type: "streamableHttp", url: address };
    if (bearerAuth) config.headers = { Authorization: "Bearer <你的 MCP 令牌>" };
    snippet = JSON.stringify({ mcpServers: { ratchet: config } }, null, 2);
  } else if (address) {
    snippet = client.dataset.command + " '" + address.replaceAll("'", "%27") + "'";
    if (bearerAuth) {
      const option = client.dataset.authOption || "--header";
      snippet += option === "--bearer-token-env-var"
        ? " --bearer-token-env-var RATCHET_MCP_TOKEN"
        : " " + option + ' "Authorization: Bearer ${RATCHET_MCP_TOKEN:?请先设置令牌}"';
    }
  }
  const hint = document.querySelector("#auth-hint");
  hint.hidden = !bearerAuth;
  hint.textContent = isConfig ? "将占位符替换为你的 MCP 令牌。" : "先在客户端所在机器设置环境变量 RATCHET_MCP_TOKEN。";
  command.textContent = snippet;
  document.querySelector("#config-location").hidden = !isConfig;
  copyCommand.title = isConfig ? "复制配置" : "复制命令";
  copyCommand.setAttribute("aria-label", copyCommand.title);
  copyCommand.classList.remove("copied");
  feedback.classList.remove("copy-error");
  feedback.textContent = "";
}

for (const client of clients) {
  client.addEventListener("click", () => selectClient(client));
}
selectClient(clients[0]);

for (const button of document.querySelectorAll("[data-copy]")) {
  let resetTimer;
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    const value = source.textContent;
    clearTimeout(resetTimer);
    button.classList.remove("copied");
    feedback.classList.remove("copy-error");
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(value);
      } else {
        // The public HTTP site lacks the secure-context clipboard API.
        const range = document.createRange();
        range.selectNodeContents(source);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        if (!document.execCommand("copy")) throw new Error("Copy unavailable");
        selection.removeAllRanges();
      }
      if (source.textContent !== value) return;
      button.classList.add("copied");
      resetTimer = setTimeout(() => button.classList.remove("copied"), 1400);
      feedback.textContent = button.title.replace("复制", "") + "已复制";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(source);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      feedback.classList.add("copy-error");
      feedback.textContent = "内容已选中，可手动复制。";
    }
  });
}

const filters = document.querySelectorAll(".filters button");
const reportFindings = document.querySelector("#report-findings");
const matchCount = document.querySelector("#match-count");
function filterReport(active) {
  const severity = active.dataset.severity;
  let visible = 0;
  for (const finding of reportFindings.children) {
    finding.hidden = severity !== "all" && severity !== finding.dataset.level;
    if (!finding.hidden) visible++;
  }
  for (const button of filters) button.setAttribute("aria-pressed", String(button === active));
  matchCount.textContent = visible + " 条漏洞记录";
}
for (const filter of filters) {
  filter.addEventListener("click", () => filterReport(filter));
}

async function loadSampleReport() {
  try {
    const response = await fetch(document.querySelector(".report-download").href);
    if (!response.ok) throw new Error("Sample report unavailable");
    const report = await response.json();
    document.querySelector("#report-new").textContent = report.summary.new;
    document.querySelector("#report-selected").textContent = report.coverage.files_selected;
    document.querySelector("#report-skipped").textContent = report.coverage.files_skipped;
    const template = document.querySelector("#report-finding");
    const titles = { "CWE-89": "SQL 注入", "CWE-798": "硬编码密码" };
    const levels = { high: "高危", medium: "中危" };
    for (const item of report.items) {
      const row = template.content.firstElementChild.cloneNode(true);
      row.dataset.level = item.severity;
      row.querySelector(".severity").textContent = levels[item.severity] || item.severity;
      row.querySelector("strong").textContent = titles[item.cwe] || item.rule_family;
      row.querySelector("summary code").textContent = item.path.split("/").pop() + ":" + item.start_line;
      row.querySelector(".finding-path").textContent = item.path + ":" + item.start_line;
      row.querySelector("pre code").textContent = item.sink;
      row.querySelector(".finding-rule").textContent = [item.cwe, ...item.sources.map(s => s.engine_rule_id)].join(" · ");
      reportFindings.append(row);
    }
    filterReport(filters[0]);
    document.querySelector(".report-sheet").hidden = false;
  } catch {
    document.querySelector("#report-error").hidden = false;
  }
}
loadSampleReport();

const list = document.querySelector(".tool-list");
const rowTemplate = document.querySelector("#tool-row");
const catalogStatus = document.querySelector("#catalog-status");
const reloadTools = document.querySelector("#reload-tools");
const toolCount = document.querySelector("#tool-count");

function renderTools(definitions) {
  const openName = list.querySelector(".tool-entry[open]")?.id;
  list.replaceChildren();
  for (const tool of definitions) {
    const row = rowTemplate.content.firstElementChild.cloneNode(true);
    row.id = document.getElementById(tool.name) ? "tool-" + tool.name : tool.name;
    row.open = row.id === openName;
    row.querySelector(".method").textContent = tool.name;
    const schema = tool.inputSchema;
    const fields = Object.entries(schema?.properties || {});
    row.querySelector(".arity").textContent = fields.length + " 个参数";
    row.querySelector(".tool-description").textContent = [tool.title || tool.annotations?.title, tool.description].filter(Boolean).join(" · ");
    const parameters = row.querySelector(".fields");
    for (const [name, field] of fields) {
      const key = document.createElement("dt");
      key.textContent = name;
      const value = document.createElement("dd");
      const type = Array.isArray(field?.type) ? field.type.join(" | ") : field?.type;
      const required = schema.required?.includes(name) ? "必填" : "";
      const metadata = document.createElement("code");
      metadata.textContent = [type, required].filter(Boolean).join(" · ");
      value.append(metadata);
      if (field?.description) value.append(document.createTextNode(field.description));
      parameters.append(key, value);
    }
    row.querySelector(".raw-schema code").textContent = JSON.stringify(schema, null, 2);
    list.append(row);
  }
  toolCount.textContent = definitions.length;
  toolCount.hidden = false;
  scheduleScroll();
}

function openLinkedTool() {
  const row = Array.from(list.children).find(item => "#" + encodeURIComponent(item.id) === location.hash);
  if (row) {
    row.open = true;
    row.scrollIntoView({ behavior: "instant" });
  }
}
window.addEventListener("hashchange", openLinkedTool);

async function loadTools(event) {
  reloadTools.disabled = true;
  catalogStatus.textContent = "正在读取 MCP…";
  try {
    const response = await fetch("./api/tools", { cache: "no-store" });
    const catalog = await response.json();
    // An absolute path resolves against the public website origin behind a reverse proxy.
    if (!catalog.endpoint) throw new Error("Missing MCP endpoint");
    const url = new URL(catalog.endpoint, location.href);
    address = catalog.endpoint === url.origin ? url.origin : url.href;
    bearerAuth = catalog.bearerAuth === true;
    endpoint.textContent = address;
    for (const button of document.querySelectorAll("[data-copy]")) button.disabled = false;
    selectClient(document.querySelector('.client-options [aria-pressed="true"]'));
    if (!response.ok || !Array.isArray(catalog.tools)) throw new Error("Could not list tools");
    renderTools(catalog.tools);
    if (!event) openLinkedTool();
    const identity = [catalog.server?.name, catalog.server?.version].filter(Boolean).join(" ");
    catalogStatus.textContent = [identity, catalog.protocol && "MCP " + catalog.protocol].filter(Boolean).join(" · ");
  } catch {
    renderTools([]);
    toolCount.hidden = true;
    catalogStatus.textContent = "工具列表暂不可用，请重试。";
    if (!address) endpoint.textContent = "暂不可用";
  } finally {
    reloadTools.disabled = false;
  }
}
reloadTools.addEventListener("click", loadTools);
loadTools();
