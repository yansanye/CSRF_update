import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeRequest, analyzeSetCookie, analyzeForm, extractKeys, normalizePath, summarizeRequest, buildReport,
} from "../src/rules.js";

const post = (extra = {}) => ({
  method: "POST", url: "http://127.0.0.1:5000/api/change-password", type: "xmlhttprequest",
  hasCookie: true, headerNames: ["content-type", "origin"], formKeys: ["new_password"], ...extra,
});

// ---------- D1 ----------
test("D1：带 Cookie 的 POST 且没有 token → 报", () => {
  const f = analyzeRequest(post());
  assert.equal(f.length, 1);
  assert.equal(f[0].ruleId, "D1");
  assert.equal(f[0].severity, "high");
  assert.equal(f[0].source, "dynamic");
  assert.equal(f[0].location.url, "http://127.0.0.1:5000/api/change-password");
});

test("D1：请求头带 X-CSRF-Token 不报", () => {
  assert.deepEqual(analyzeRequest(post({ headerNames: ["x-csrf-token", "content-type"] })), []);
});

test("D1：表单字段 / JSON 键里有 token 不报", () => {
  assert.deepEqual(analyzeRequest(post({ formKeys: ["csrfmiddlewaretoken", "a"] })), []);
  assert.deepEqual(analyzeRequest(post({ formKeys: [], bodyKeys: ["csrfToken", "a"] })), []);
  assert.deepEqual(analyzeRequest(post({ formKeys: ["authenticity_token"] })), []);
});

test("D1：没带 Cookie 不报（没有可被借用的会话）", () => {
  assert.deepEqual(analyzeRequest(post({ hasCookie: false })), []);
});

test("D1：GET 不按 D1 处理", () => {
  assert.deepEqual(analyzeRequest(post({ method: "GET", url: "http://127.0.0.1:5000/api/me" })), []);
});

test("D1：同一接口、不同 id 指纹相同", () => {
  const a = analyzeRequest(post({ url: "http://127.0.0.1:5000/api/users/12/password" }))[0];
  const b = analyzeRequest(post({ url: "http://127.0.0.1:5000/api/users/99/password" }))[0];
  assert.equal(a.fingerprint, b.fingerprint);
  assert.equal(normalizePath("/a/123/b/550e8400-e29b-41d4-a716-446655440000"), "/a/:id/b/:id");
});

test("D1：非 http(s) 协议忽略", () => {
  assert.deepEqual(analyzeRequest(post({ url: "chrome-extension://abc/x" })), []);
});

// ---------- D4 ----------
test("D4：带 Cookie 的 GET /api/logout → 低置信度", () => {
  const f = analyzeRequest({ method: "GET", url: "http://127.0.0.1:5000/api/logout", type: "xmlhttprequest", hasCookie: true });
  assert.equal(f[0].ruleId, "D4");
  assert.equal(f[0].severity, "low");
  assert.equal(f[0].confidence, "low");
});

test("D4：普通 GET、静态资源、脚本类型不报", () => {
  const base = { method: "GET", hasCookie: true, type: "xmlhttprequest" };
  assert.deepEqual(analyzeRequest({ ...base, url: "http://127.0.0.1:5000/api/me" }), []);
  assert.deepEqual(analyzeRequest({ ...base, url: "http://127.0.0.1:5000/static/update.js" }), []);
  assert.deepEqual(analyzeRequest({ ...base, type: "script", url: "http://127.0.0.1:5000/delete" }), []);
  assert.deepEqual(analyzeRequest({ ...base, hasCookie: false, url: "http://127.0.0.1:5000/api/logout" }), []);
});

// ---------- D2 ----------
const sc = (s) => analyzeSetCookie({ url: "http://127.0.0.1:5000/api/login", setCookie: s });

test("D2：SameSite=None → high", () => {
  const f = sc("csrf_lab_session=SECRETVALUE; Path=/; HttpOnly; SameSite=None; Secure");
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, "high");
  assert.match(f[0].evidence, /SameSite=None/);
});

test("D2：未设置 SameSite → low", () => {
  const f = sc("sessionid=SECRETVALUE; Path=/; HttpOnly");
  assert.equal(f[0].severity, "low");
});

test("D2：Lax / Strict 不报", () => {
  assert.deepEqual(sc("csrf_lab_session=v; HttpOnly; SameSite=Lax"), []);
  assert.deepEqual(sc("csrf_lab_session=v; HttpOnly; SameSite=Strict"), []);
});

test("D2：token 命名的 Cookie、非会话 Cookie、删除 Cookie 不报", () => {
  assert.deepEqual(sc("csrf_token=v; Path=/"), []);
  assert.deepEqual(sc("theme=dark; Path=/"), []);
  assert.deepEqual(sc("csrf_lab_session=; Max-Age=0; Path=/"), []);
});

test("隐私：Cookie 的值不会出现在 Finding 里", () => {
  const f = sc("csrf_lab_session=TOP_SECRET_COOKIE_VALUE; HttpOnly; SameSite=None");
  assert.equal(JSON.stringify(f).includes("TOP_SECRET_COOKIE_VALUE"), false);
});

// ---------- D3 ----------
const form = (extra = {}) => ({
  pageUrl: "http://127.0.0.1:8000/", action: "http://127.0.0.1:5000/api/change-password", method: "post",
  fields: [{ name: "new_password", type: "password" }], hasPassword: true, ...extra,
});

test("D3：POST 表单无 token → 报；含密码输入为 high", () => {
  const f = analyzeForm(form());
  assert.equal(f[0].ruleId, "D3");
  assert.equal(f[0].severity, "high");
  assert.equal(analyzeForm(form({ hasPassword: false, fields: [{ name: "q", type: "text" }] }))[0].severity, "medium");
});

test("D3：有隐藏 token 字段不报；GET 表单不报；javascript: 不报", () => {
  assert.deepEqual(analyzeForm(form({ fields: [{ name: "csrf_token", type: "hidden" }] })), []);
  assert.deepEqual(analyzeForm(form({ method: "get" })), []);
  assert.deepEqual(analyzeForm(form({ action: "javascript:void(0)" })), []);
});

// ---------- 请求体键名提取 ----------
test("extractKeys：JSON 与 urlencoded 只取键名", () => {
  assert.deepEqual(extractKeys('{"csrfToken":"abc","a":{"b":1}}').sort(), ["a", "b", "csrfToken"]);
  assert.deepEqual(extractKeys("a=1&_csrf=zzz").sort(), ["_csrf", "a"]);
  assert.deepEqual(extractKeys("plain text"), []);
  assert.equal(JSON.stringify(extractKeys('{"password":"hunter2"}')).includes("hunter2"), false);
});

// ---------- 摘要与报告 ----------
test("summarizeRequest 去掉查询串", () => {
  const s = summarizeRequest({ method: "post", url: "http://x.test/a?secret=1", hasCookie: true, type: "xmlhttprequest" }, false);
  assert.equal(s.url, "http://x.test/a");
  assert.equal(s.token, false);
});

test("buildReport：version 1，按严重度排序", () => {
  const r = buildReport([{ severity: "low" }, { severity: "high" }], "http://127.0.0.1:5173");
  assert.equal(r.version, 1);
  assert.equal(r.findings[0].severity, "high");
});

test("D2：名字里带 csrf 的会话 Cookie（csrf_lab_session）仍要检查", () => {
  assert.equal(sc("csrf_lab_session=v; HttpOnly; SameSite=None").length, 1);
  assert.deepEqual(sc("XSRF-TOKEN=v; Path=/"), []);
  assert.deepEqual(sc("__RequestVerificationToken=v; HttpOnly"), []);
  assert.equal(sc("access_token=v; HttpOnly; SameSite=None").length, 1);
});

// ---------- 措辞与自定义 token 名 ----------
test("D1 标题：疑似缺少 CSRF token，需确认，并带方法和路径", () => {
  const f = analyzeRequest(post())[0];
  assert.equal(f.title, "状态变更请求疑似缺少 CSRF token，需确认：POST /api/change-password");
  assert.equal(f.confidence, "medium");
});

test("自定义 token 名：请求头、请求体、表单字段都按名称识别（不区分大小写）", () => {
  assert.equal(analyzeRequest(post({ headerNames: ["x-request-key"] })).length, 1); // 默认不认识
  const opts = { customTokenNames: ["X-Request-Key", "k"] };
  assert.deepEqual(analyzeRequest(post({ headerNames: ["x-request-key"] }), opts), []);
  assert.deepEqual(analyzeRequest(post({ formKeys: ["K"] }), opts), []);
  assert.deepEqual(analyzeRequest(post({ formKeys: [], bodyKeys: ["k"] }), opts), []);
  assert.equal(analyzeRequest(post({ headerNames: ["x-other"] }), opts).length, 1); // 其他名称仍然报
});

test("自定义 token 名：对表单同样生效", () => {
  const fields = [{ name: "k", type: "hidden" }, { name: "new_password", type: "password" }];
  assert.equal(analyzeForm(form({ fields })).length, 1);
  assert.deepEqual(analyzeForm(form({ fields }), { customTokenNames: ["k"] }), []);
});
