// 后台服务：被动观察网络请求并调用规则。只观察，不拦截、不修改、不主动发请求。
import { analyzeRequest, analyzeSetCookie, analyzeForm, extractKeys, summarizeRequest, STATE_METHODS, hasCsrfToken } from "./rules.js";

const MAX_REQUESTS = 200;
const MAX_FORMS = 50;
const RECORD_TYPES = new Set(["main_frame", "sub_frame", "xmlhttprequest", "ping", "other"]);
const LOCAL_ORIGINS = ["http://127.0.0.1/*", "http://localhost/*"];
const URLS = { urls: ["<all_urls>"] }; // 只有已授权的主机才会收到事件

// ---------- 设置：使用者自定义的 token 名称（storage.local，改动后自动刷新缓存）----------

let customNames = null;
async function getCustomNames() {
  if (customNames === null) {
    const r = await chrome.storage.local.get("customTokenNames");
    customNames = Array.isArray(r.customTokenNames) ? r.customTokenNames.slice(0, 50) : [];
  }
  return customNames;
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.customTokenNames) customNames = null;
});

// ---------- 按标签页保存状态（storage.session：浏览器关闭即清空）----------

const key = (tabId) => `tab:${tabId}`;
const empty = () => ({ pageUrl: "", findings: [], requests: [], forms: [] });

async function load(tabId) {
  const r = await chrome.storage.session.get(key(tabId));
  return r[key(tabId)] ?? empty();
}

async function save(tabId, st) {
  await chrome.storage.session.set({ [key(tabId)]: st });
  const n = st.findings.length;
  chrome.action.setBadgeText({ tabId, text: n ? String(n) : "" }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#c0392b" }).catch(() => {});
}

// Service Worker 里多个事件会并发，读-改-写必须串行
let chain = Promise.resolve();
const enqueue = (fn) => {
  chain = chain.then(fn).catch((e) => console.error("[csrf-guard]", e));
  return chain;
};

function addFindings(st, findings) {
  for (const f of findings) {
    if (!st.findings.some((x) => x.fingerprint === f.fingerprint)) st.findings.push({ ...f, firstSeen: Date.now() });
  }
}

function addRequest(st, summary) {
  const k = `${summary.method} ${summary.url} ${summary.type} ${summary.cookie} ${summary.token}`;
  const hit = st.requests.find((r) => r.k === k);
  if (hit) {
    hit.count++;
    return;
  }
  st.requests.push({ ...summary, k, count: 1 });
  if (st.requests.length > MAX_REQUESTS) st.requests.shift();
}

// ---------- 请求体：只取键名 ----------

const pending = new Map(); // requestId -> { at, formKeys, bodyKeys }

function bodyInfo(rb) {
  if (!rb) return {};
  if (rb.formData) return { formKeys: Object.keys(rb.formData).slice(0, 100) };
  if (rb.raw) {
    const parts = rb.raw.filter((p) => p.bytes).slice(0, 4);
    const text = parts.map((p) => new TextDecoder().decode(p.bytes)).join("");
    return { bodyKeys: extractKeys(text) };
  }
  return {};
}

function prunePending() {
  const now = Date.now();
  for (const [id, v] of pending) if (now - v.at > 30000) pending.delete(id);
}

chrome.webRequest.onBeforeRequest.addListener(
  (d) => {
    if (d.tabId < 0 || !STATE_METHODS.has(d.method)) return;
    prunePending();
    pending.set(d.requestId, { at: Date.now(), ...bodyInfo(d.requestBody) });
  },
  URLS,
  ["requestBody"],
);

// ---------- 请求头：D1 / D4 ----------

chrome.webRequest.onBeforeSendHeaders.addListener(
  (d) => {
    if (d.tabId < 0) return;
    const body = pending.get(d.requestId) ?? {};
    pending.delete(d.requestId);
    const names = (d.requestHeaders ?? []).map((h) => h.name.toLowerCase());
    const info = {
      method: d.method,
      url: d.url,
      type: d.type,
      hasCookie: names.includes("cookie"),
      headerNames: names.filter((n) => n !== "cookie" && n !== "authorization"),
      formKeys: body.formKeys ?? [],
      bodyKeys: body.bodyKeys ?? [],
    };
    const isNav = d.type === "main_frame" && d.method === "GET";
    const record = isNav || RECORD_TYPES.has(d.type) || d.method !== "GET";
    // 先用默认名称快速过滤掉与风险无关的请求（图片、脚本等）；自定义名称只会减少检出
    if (!record && !analyzeRequest(info).length) return;

    enqueue(async () => {
      const custom = await getCustomNames();
      const findings = analyzeRequest(info, { customTokenNames: custom });
      const st = await load(d.tabId);
      if (isNav) {
        st.pageUrl = d.url;
        st.forms = []; // 新页面的表单会由内容脚本重新上报
      }
      addFindings(st, findings);
      addRequest(st, summarizeRequest(info, hasCsrfToken(info, custom)));
      await save(d.tabId, st);
    });
  },
  URLS,
  ["requestHeaders", "extraHeaders"],
);

// ---------- 响应头：D2 ----------

chrome.webRequest.onHeadersReceived.addListener(
  (d) => {
    if (d.tabId < 0) return;
    const findings = (d.responseHeaders ?? [])
      .filter((h) => h.name.toLowerCase() === "set-cookie" && h.value)
      .flatMap((h) => analyzeSetCookie({ url: d.url, setCookie: h.value }));
    if (!findings.length) return;
    enqueue(async () => {
      const st = await load(d.tabId);
      addFindings(st, findings);
      await save(d.tabId, st);
    });
  },
  URLS,
  ["responseHeaders", "extraHeaders"],
);

// ---------- 表单：D3（内容脚本上报）----------

const str = (v, n) => String(v ?? "").slice(0, n);

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type !== "csrf-guard:forms" || !sender.tab || !Array.isArray(msg.forms)) return;
  const tabId = sender.tab.id;
  // 来自页面的数据一律当作不可信：限制数量与长度，只保留需要的字段
  const forms = msg.forms.slice(0, MAX_FORMS).map((f) => ({
    action: str(f.action, 500),
    method: str(f.method, 10).toLowerCase(),
    hasPassword: Boolean(f.hasPassword),
    fields: (Array.isArray(f.fields) ? f.fields : []).slice(0, 100).map((x) => ({ name: str(x?.name, 80), type: str(x?.type, 20) })),
  }));
  enqueue(async () => {
    const custom = await getCustomNames();
    const st = await load(tabId);
    st.pageUrl = str(msg.pageUrl, 500) || st.pageUrl;
    st.forms = forms;
    for (const f of forms) addFindings(st, analyzeForm({ pageUrl: st.pageUrl, ...f }, { customTokenNames: custom }));
    await save(tabId, st);
  });
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove(key(tabId)));

// ---------- 用户在设置页额外授权的站点：同步内容脚本 ----------

async function syncContentScripts() {
  const { origins = [] } = await chrome.permissions.getAll();
  const extra = origins.filter((o) => !LOCAL_ORIGINS.includes(o));
  try {
    await chrome.scripting.unregisterContentScripts({ ids: ["csrf-guard-forms"] });
  } catch {
    /* 尚未注册 */
  }
  if (extra.length) {
    await chrome.scripting.registerContentScripts([
      { id: "csrf-guard-forms", js: ["src/content.js"], matches: extra, runAt: "document_idle" },
    ]);
  }
}
chrome.runtime.onInstalled.addListener(syncContentScripts);
chrome.runtime.onStartup.addListener(syncContentScripts);
chrome.permissions.onAdded.addListener(syncContentScripts);
chrome.permissions.onRemoved.addListener(syncContentScripts);
