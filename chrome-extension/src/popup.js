import { buildReport } from "./rules.js";

// 所有来自页面的文字（URL、字段名等）一律用 textContent 写入，绝不使用 innerHTML。
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

const params = new URLSearchParams(location.search);
let tabId;
let state = { pageUrl: "", findings: [], requests: [], forms: [] };
let current = "findings";

async function getTabId() {
  if (params.has("tabId")) return Number(params.get("tabId")); // 供调试：在独立标签页里查看指定标签页
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  return t?.id;
}

async function refresh() {
  const k = `tab:${tabId}`;
  const r = await chrome.storage.session.get(k);
  state = r[k] ?? { pageUrl: "", findings: [], requests: [], forms: [] };
  render();
}

function render() {
  $("page").textContent = state.pageUrl || "（当前页面没有数据，可能不在监控范围内）";
  $("n-findings").textContent = state.findings.length ? `(${state.findings.length})` : "";
  $("n-requests").textContent = state.requests.length ? `(${state.requests.length})` : "";
  $("n-forms").textContent = state.forms.length ? `(${state.forms.length})` : "";
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("on", b.dataset.tab === current));

  const view = $("view");
  view.replaceChildren();
  if (current === "findings") renderFindings(view);
  else if (current === "requests") renderRequests(view);
  else renderForms(view);
}

function renderFindings(view) {
  if (!state.findings.length) return view.append(el("div", "empty", "暂未发现风险"));
  view.append(el("div", "note", "这里列出的是“疑似风险”：插件只能看到浏览器端的迹象，且只识别常见的 token 名称。标有“待确认”的条目需要人工核实。"));
  const order = { high: 0, medium: 1, low: 2 };
  for (const f of [...state.findings].sort((a, b) => order[a.severity] - order[b.severity])) {
    const box = el("div", `item ${f.severity}`);
    const head = el("div");
    head.append(el("span", "tag", f.ruleId), el("span", "tag", `${f.severity} / 置信度 ${f.confidence}`));
    if (f.confidence !== "high") head.append(el("span", "tag pending", "待确认"));
    head.append(document.createTextNode(f.title));
    box.append(head, el("div", "ev", f.evidence));
    if (f.hint) box.append(el("div", "hint", f.hint));
    if (f.fixTemplateId) box.append(el("div", "hint muted", `建议参考模板：${f.fixTemplateId}`));
    view.append(box);
  }
}

function renderRequests(view) {
  if (!state.requests.length) return view.append(el("div", "empty", "还没有捕获到请求"));
  const t = el("table");
  const head = el("tr");
  for (const h of ["方法", "地址", "Cookie", "token", "次数"]) head.append(el("th", "", h));
  t.append(head);
  for (const r of [...state.requests].reverse()) {
    const tr = el("tr");
    const risky = r.cookie && !r.token && ["POST", "PUT", "PATCH", "DELETE"].includes(r.method);
    tr.append(el("td", "", r.method), el("td", "", r.url), el("td", "", r.cookie ? "有" : "无"), el("td", risky ? "bad" : "", r.token ? "有" : "无"), el("td", "", String(r.count)));
    t.append(tr);
  }
  view.append(t);
}

function renderForms(view) {
  if (!state.forms.length) return view.append(el("div", "empty", "当前页面没有表单"));
  for (const f of state.forms) {
    const box = el("div", "item low");
    box.append(el("div", "", `${f.method.toUpperCase()} ${f.action}`));
    box.append(el("div", "ev", f.fields.map((x) => `${x.name}:${x.type}`).join(", ") || "（无命名字段）"));
    view.append(box);
  }
}

document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    current = b.dataset.tab;
    render();
  }),
);

$("export").addEventListener("click", () => {
  let target = state.pageUrl;
  try {
    target = new URL(state.pageUrl).origin;
  } catch {
    /* 保持原样 */
  }
  const blob = new Blob([JSON.stringify(buildReport(state.findings, target), null, 2)], { type: "application/json" });
  const a = el("a");
  a.href = URL.createObjectURL(blob);
  a.download = `csrf-guard-report-${Date.now()}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

$("clear").addEventListener("click", async () => {
  await chrome.storage.session.remove(`tab:${tabId}`);
  chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
  refresh();
});

$("settings").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && changes[`tab:${tabId}`]) refresh();
});

tabId = await getTabId();
await refresh();
