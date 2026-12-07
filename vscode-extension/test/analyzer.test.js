"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { scan } = require("../src/index.js");

const LAB = path.join(__dirname, "../../packages/core/test/fixtures");
const EXTRA = path.join(__dirname, "fixtures/extra");
const read = (dir, f) => ({ path: f, content: fs.readFileSync(path.join(dir, f), "utf8") });
const ids = (r) => r.findings.map((f) => f.ruleId).sort();
const count = (r, id) => r.findings.filter((f) => f.ruleId === id).length;

async function lab(name) {
  return scan([read(path.join(LAB, name), "app.py"), read(path.join(LAB, name), "App.jsx")]);
}

test("靶场 main：4 个 S1、1 个 S4、1 个 S6", async () => {
  const r = await lab("main");
  assert.deepEqual(ids(r), ["S1", "S1", "S1", "S1", "S4", "S6"]);
  assert.equal(r.warnings.length, 0);
});

for (const name of ["synchronizer-token", "double-submit", "samesite-origin"]) {
  test(`修复版 ${name}：只剩 S6 提示`, async () => {
    assert.deepEqual(ids(await lab(name)), ["S6"]);
  });
}

test("Flask 风险样例：S2/S3/S5/S7/S8 与豁免路由", async () => {
  const r = await scan([read(EXTRA, "risky.py")]);
  assert.equal(count(r, "S2"), 1);
  assert.equal(r.findings.find((f) => f.ruleId === "S2").severity, "high");
  assert.equal(count(r, "S3"), 2); // CORS(...) 与反射 Origin
  assert.equal(count(r, "S5"), 1);
  assert.equal(count(r, "S7"), 2); // exempt + WTF_CSRF_ENABLED=False
  assert.equal(count(r, "S8"), 1);
  assert.equal(count(r, "S1"), 0); // 有 CSRFProtect；被豁免的路由归 S7，不重复报 S1
  const s6 = r.findings.filter((f) => f.ruleId === "S6");
  assert.equal(s6.length, 1, "reset_token 视为已有二次校验，只有 /api/pay 报 S6");
  assert.match(s6[0].title, /\/api\/pay/);
});

test("路由内自写校验：未声明自定义名称时报 S1，声明后不报", async () => {
  assert.deepEqual(ids(await scan([read(EXTRA, "safe_local.py")])), ["S1"]);
  const r = await scan([read(EXTRA, "safe_local.py")], { customTokenNames: ["X-My-Guard"] });
  assert.deepEqual(ids(r), []);
});

test("语法错误的 Python 文件只产生告警，不影响其它文件", async () => {
  const r = await scan([read(EXTRA, "broken.py"), read(EXTRA, "safe_local.py")]);
  assert.equal(r.warnings.length, 1);
  assert.match(r.warnings[0].message, /语法错误/);
});

test("React：变量选项、三目方法、headers.set、跨域/只读请求", async () => {
  const r = await scan([read(EXTRA, "Risky.jsx")]);
  const s4 = r.findings.filter((f) => f.ruleId === "S4");
  // /api/save（变量选项 + 三目方法）与 /api/safe（自定义名称未声明）；其余请求都不应报
  assert.deepEqual(s4.map((f) => f.route.path).sort(), ["/api/safe", "/api/save"]);
  const s9 = r.findings.filter((f) => f.ruleId === "S9");
  assert.equal(s9.length, 1);
  assert.match(s9[0].title, /\/login/);
});

test("React：headers.set 的自定义名称需在设置里声明", async () => {
  const r = await scan([read(EXTRA, "Risky.jsx")], { customTokenNames: ["X-Custom-Guard"] });
  assert.equal(r.findings.filter((f) => f.ruleId === "S4").length, 1);
  const r2 = await scan([{ path: "a.js", content: 'fetch("/api/x",{method:"POST",credentials:"include",headers:{"X-Custom-Guard":"t"}})' }], { customTokenNames: ["x-custom-guard"] });
  assert.equal(r2.findings.length, 0);
  const r3 = await scan([{ path: "a.js", content: 'fetch("/api/x",{method:"POST",credentials:"include",headers:{"X-Custom-Guard":"t"}})' }]);
  assert.equal(r3.findings.length, 1);
});

test("TSX 能解析；后端要求 token 时 S4 升为 high", async () => {
  const r = await scan([read(EXTRA, "Typed.tsx"), read(path.join(LAB, "synchronizer-token"), "app.py")]);
  const s4 = r.findings.filter((f) => f.ruleId === "S4");
  assert.equal(s4.length, 1);
  assert.equal(s4[0].severity, "high");
});

test("指纹稳定：改动行号不改变指纹", async () => {
  const a = await scan([{ path: "a.py", content: 'from flask import Flask\napp=Flask(__name__)\n@app.post("/x")\ndef x(): pass\n' }]);
  const b = await scan([{ path: "a.py", content: 'from flask import Flask\n\n\napp=Flask(__name__)\n@app.post("/x")\ndef x(): pass\n' }]);
  assert.equal(a.findings[0].fingerprint, b.findings[0].fingerprint);
  assert.notEqual(a.findings[0].location.line, b.findings[0].location.line);
});

test("中文行内容的列偏移按 UTF-16 换算", async () => {
  const r = await scan([{ path: "a.py", content: 'from flask import Flask\napp=Flask(__name__)\n# 中文注释\n@app.post("/x")\ndef x(): pass\n' }]);
  const f = r.findings.find((x) => x.ruleId === "S1");
  assert.equal(f.range.startCol, 0);
  assert.equal(f.range.startLine, 5);
});

test("非 Flask 的 Python 文件被忽略", async () => {
  const r = await scan([{ path: "u.py", content: "def post(x):\n    return x\n" }]);
  assert.deepEqual(r.findings, []);
});
