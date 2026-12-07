// 动态检测规则（纯函数，不依赖 chrome.* API，方便用 node 直接测试）。
//
// 隐私约束：这里只处理“名称”（请求头名、表单字段名、Cookie 名），
// 不接收、不输出任何值。Cookie、密码、token 的内容不会进入规则，更不会被存储。
//
// 输出的 Finding 与 packages/core 的结构一致（见 docs/design.md §2.1）。

export const STATE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// 常见框架的 token 名：csrf / xsrf、Django csrfmiddlewaretoken、Rails authenticity_token、
// Laravel _token、ASP.NET __RequestVerificationToken、WordPress _wpnonce
export const TOKEN_NAME =
  /csrf|xsrf|authenticity[_-]?token|^_token$|requestverificationtoken|anti-?forgery|_wpnonce/i;

// 明确的会话特征。靶场的会话 Cookie 叫 csrf_lab_session，名字里有 "csrf"，
// 所以“像会话”要优先于“像 token”判断，否则会被误排除。
const SESSION_STRONG = /sess|sid$|^sid|login|jwt|(^|[_-])auth([_-]|$)/i;
const STATE_VERB =
  /(^|[/_-])(delete|remove|destroy|logout|signout|sign-out|unsubscribe|transfer|withdraw|deactivate|disable|reset|update|change)([/_.-]|$)/i;
const STATIC_FILE = /\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map)$/i;
const NON_NAV_TYPES = new Set(["script", "stylesheet", "font", "media"]);

// ---------- 工具函数 ----------

function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** 把路径里的数字 / uuid / 长十六进制段换成 :id，避免 /users/1、/users/2 被当成不同接口 */
export function normalizePath(path) {
  return path
    .split("/")
    .map((seg) =>
      /^\d+$/.test(seg) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(seg) || /^[0-9a-f]{24,}$/i.test(seg) ? ":id" : seg,
    )
    .join("/");
}

function fp(ruleId, ...parts) {
  return `${ruleId}-${hash([ruleId, ...parts].join("|"))}`;
}

function make(ruleId, severity, confidence, title, url, evidence, fingerprint, extra = {}) {
  return {
    ruleId,
    severity,
    confidence,
    source: "dynamic",
    fingerprint,
    title,
    location: { url },
    evidence,
    ...extra,
  };
}

function queryKeys(url) {
  try {
    return [...new URL(url).searchParams.keys()];
  } catch {
    return [];
  }
}

/** 从请求体文本里只取“键名”：JSON（最多两层）或 urlencoded。永远不返回值。 */
export function extractKeys(text) {
  const keys = new Set();
  const t = (text || "").slice(0, 65536).trim();
  if (!t) return [];
  const collect = (v, depth) => {
    if (depth > 2 || v === null || typeof v !== "object") return;
    if (Array.isArray(v)) {
      v.slice(0, 20).forEach((x) => collect(x, depth + 1));
      return;
    }
    for (const k of Object.keys(v).slice(0, 100)) {
      keys.add(k);
      collect(v[k], depth + 1);
    }
  };
  if (t[0] === "{" || t[0] === "[") {
    try {
      collect(JSON.parse(t), 0);
    } catch {
      /* 不是合法 JSON，忽略 */
    }
  } else if (t.includes("=")) {
    try {
      for (const k of new URLSearchParams(t).keys()) keys.add(k);
    } catch {
      /* 忽略 */
    }
  }
  return [...keys].slice(0, 100);
}

// ---------- D1 / D4：网络请求 ----------

/**
 * @param {{method:string,url:string,type?:string,hasCookie:boolean,
 *          headerNames?:string[],bodyKeys?:string[],formKeys?:string[]}} info
 */
/** 名称是否像 token：先看常见框架的写法，再看使用者在设置页里补充的自定义名称 */
export function isTokenName(name, customNames = []) {
  const n = String(name || "");
  if (TOKEN_NAME.test(n)) return true;
  const lower = n.toLowerCase();
  return customNames.some((c) => String(c).toLowerCase() === lower);
}

export function hasCsrfToken(info, customNames = []) {
  const names = [
    ...(info.headerNames || []),
    ...(info.bodyKeys || []),
    ...(info.formKeys || []),
    ...queryKeys(info.url),
  ];
  return names.some((n) => isTokenName(n, customNames));
}

/** opts.customTokenNames：使用者在设置页里添加的 token 名称 */
export function analyzeRequest(info, opts = {}) {
  let u;
  try {
    u = new URL(info.url);
  } catch {
    return [];
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return [];
  const method = info.method.toUpperCase();
  const where = `${u.origin}${u.pathname}`;

  // D1：带着 Cookie 发出的状态变更请求，没有任何 CSRF token
  if (STATE_METHODS.has(method)) {
    if (!info.hasCookie || hasCsrfToken(info, opts.customTokenNames)) return [];
    const headers = (info.headerNames || []).slice(0, 12).join(", ") || "（无）";
    const fields = [...new Set([...(info.formKeys || []), ...(info.bodyKeys || [])])].slice(0, 12).join(", ");
    return [
      make(
        "D1",
        "high",
        "medium",
        `状态变更请求疑似缺少 CSRF token，需确认：${method} ${u.pathname}`,
        where,
        `${method} ${where} | 已携带 Cookie | 请求头：${headers}${fields ? ` | 提交字段：${fields}` : ""}`,
        fp("D1", method, u.origin + normalizePath(u.pathname)),
        {
          fixTemplateId: "synchronizer-token",
          hint: "插件只检查常见的 token 名称（可在设置页添加自定义名称），也无法判断服务端是否真的校验了它。若服务端靠 Origin/Referer 校验或 SameSite 防护，这里可能是误报，可与静态扫描结果（S1）对账。",
        },
      ),
    ];
  }

  // D4：带 Cookie 的 GET 请求，路径却像在改状态（启发式，置信度低）
  if (
    method === "GET" &&
    info.hasCookie &&
    STATE_VERB.test(u.pathname) &&
    !STATIC_FILE.test(u.pathname) &&
    !NON_NAV_TYPES.has(info.type)
  ) {
    return [
      make(
        "D4",
        "low",
        "low",
        `GET 请求疑似改变状态：${u.pathname}`,
        where,
        `GET ${where} | 已携带 Cookie | 路径含状态变更动词`,
        fp("D4", "GET", u.origin + normalizePath(u.pathname)),
        { hint: "GET 应当是安全方法。改状态的操作应改为 POST 等并加 CSRF 防护。" },
      ),
    ];
  }
  return [];
}

// ---------- D2：Set-Cookie ----------

export function parseSetCookie(str) {
  const [nv, ...attrs] = str.split(";").map((s) => s.trim());
  const eq = nv.indexOf("=");
  const name = eq >= 0 ? nv.slice(0, eq) : nv;
  const flags = {};
  for (const a of attrs) {
    const i = a.indexOf("=");
    flags[(i >= 0 ? a.slice(0, i) : a).toLowerCase()] = i >= 0 ? a.slice(i + 1) : true;
  }
  return {
    name,
    sameSite: typeof flags.samesite === "string" ? flags.samesite.toLowerCase() : null,
    secure: "secure" in flags,
    httpOnly: "httponly" in flags,
    expired: flags["max-age"] === "0",
  };
}

export function analyzeSetCookie({ url, setCookie }) {
  const c = parseSetCookie(setCookie);
  if (!c.name || c.expired) return [];
  const strong = SESSION_STRONG.test(c.name);
  if (!strong && TOKEN_NAME.test(c.name)) return []; // csrf_token、XSRF-TOKEN 这类是防护用的，不是会话
  if (!(strong || /token/i.test(c.name) || c.httpOnly)) return [];
  let u;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  const flagsText = `Secure=${c.secure ? "是" : "否"}, HttpOnly=${c.httpOnly ? "是" : "否"}`;
  const key = fp("D2", u.origin, c.name);

  if (c.sameSite === "none") {
    return [
      make(
        "D2",
        "high",
        "high",
        `会话 Cookie ${c.name} 设为 SameSite=None`,
        `${u.origin}/`,
        `Set-Cookie: ${c.name}; SameSite=None; ${flagsText}`,
        key,
        { fixTemplateId: "samesite-origin", hint: "SameSite=None 会让跨站请求也携带该 Cookie。建议改为 Lax 或 Strict。" },
      ),
    ];
  }
  if (c.sameSite === null) {
    return [
      make(
        "D2",
        "low",
        "high",
        `会话 Cookie ${c.name} 未显式设置 SameSite`,
        `${u.origin}/`,
        `Set-Cookie: ${c.name}; （无 SameSite）; ${flagsText}`,
        key,
        { fixTemplateId: "samesite-origin", hint: "Chrome 默认按 Lax 处理，但其他浏览器可能不同，建议显式设置。" },
      ),
    ];
  }
  return [];
}

// ---------- D3：表单 ----------

/**
 * @param {{pageUrl:string,action:string,method:string,
 *          fields:{name:string,type:string}[],hasPassword?:boolean}} form
 */
export function analyzeForm(form, opts = {}) {
  const method = (form.method || "get").toLowerCase();
  if (method === "get" || method === "dialog") return [];
  if (/^javascript:/i.test(form.action || "")) return [];
  if ((form.fields || []).some((f) => isTokenName(f.name, opts.customTokenNames))) return [];
  let u;
  try {
    u = new URL(form.action || form.pageUrl);
  } catch {
    return [];
  }
  const names = (form.fields || []).map((f) => f.name).filter(Boolean).slice(0, 12).join(", ") || "（无命名字段）";
  const high = Boolean(form.hasPassword);
  return [
    make(
      "D3",
      high ? "high" : "medium",
      "medium",
      `表单以 ${method.toUpperCase()} 提交但没有 CSRF token 字段：${u.pathname}`,
      `${u.origin}${u.pathname}`,
      `<form method=${method} action=${u.origin}${u.pathname}> 字段：${names}${high ? " | 含密码输入" : ""}`,
      fp("D3", method, u.origin + normalizePath(u.pathname)),
      {
        fixTemplateId: "synchronizer-token",
        hint: "若 token 由脚本在提交时才加入，或服务端靠 Origin 校验，这里可能是误报。",
      },
    ),
  ];
}

// ---------- 请求摘要（给弹窗展示，不含查询串和任何值）----------

export function summarizeRequest(info, token) {
  let url = info.url;
  try {
    const u = new URL(info.url);
    url = `${u.origin}${u.pathname}`;
  } catch {
    /* 保持原样 */
  }
  return { method: info.method.toUpperCase(), url, type: info.type || "other", cookie: !!info.hasCookie, token: !!token };
}

const ORDER = { high: 0, medium: 1, low: 2 };

export function buildReport(findings, target) {
  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    target,
    findings: [...findings].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]),
  };
}
