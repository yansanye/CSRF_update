"use strict";
// 用假的 vscode 模块测试外壳逻辑（命令注册、诊断写入、导出）。真实 VS Code 里的表现需在 F5 中确认。
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function makeVscode(dir, files) {
  const commands = {};
  const diagSets = [];
  const written = {};
  const uri = (p) => ({ fsPath: p, toString: () => `file://${p}` });
  const docs = [];
  return {
    commands, diagSets, written,
    api: {
      DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
      StatusBarAlignment: { Left: 1 },
      CodeActionKind: { QuickFix: "quickfix" },
      Range: class { constructor(a, b, c, d) { Object.assign(this, { a, b, c, d }); } },
      Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
      CodeAction: class { constructor(title, kind) { Object.assign(this, { title, kind }); } },
      Uri: { file: uri, joinPath: (b, ...p) => uri(path.join(b.fsPath, ...p)) },
      languages: {
        createDiagnosticCollection: () => ({ clear() { diagSets.length = 0; }, set: (u, l) => diagSets.push([u.fsPath, l]), dispose() {} }),
        registerCodeActionsProvider: () => ({ dispose() {} }),
      },
      window: {
        createStatusBarItem: () => ({ show() {}, hide() {}, dispose() {} }),
        createOutputChannel: () => ({ clear() {}, appendLine() {}, dispose() {} }),
        showWarningMessage: () => {}, showInformationMessage: () => {},
      },
      workspace: {
        workspaceFolders: [{ uri: uri(dir) }],
        textDocuments: docs,
        getConfiguration: () => ({ get: (k) => ({ scanOnSave: true, exclude: [], customTokenNames: [] })[k] }),
        findFiles: async () => files.map((f) => uri(path.join(dir, f))),
        asRelativePath: (u) => path.relative(dir, u.fsPath).split(path.sep).join("/"),
        fs: {
          readFile: async (u) => fs.readFileSync(u.fsPath),
          writeFile: async (u, b) => { written[u.fsPath] = Buffer.from(b).toString("utf8"); },
        },
        onDidSaveTextDocument: () => ({ dispose() {} }),
      },
      commands: { registerCommand: (n, f) => { commands[n] = f; return { dispose() {} }; }, executeCommand: async () => {} },
    },
  };
}

test("扫描后诊断写入对应文件，导出的报告符合 Report v1", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "csrfg-"));
  const lab = path.join(__dirname, "../../packages/core/test/fixtures/main");
  fs.copyFileSync(path.join(lab, "app.py"), path.join(dir, "app.py"));
  fs.copyFileSync(path.join(lab, "App.jsx"), path.join(dir, "App.jsx"));
  const v = makeVscode(dir, ["app.py", "App.jsx"]);
  const ext = require("../extension.js");
  const ctx = { subscriptions: [] };
  const api = ext.activate(ctx, v.api);
  assert.ok(["csrfGuard.scanWorkspace", "csrfGuard.exportReport", "csrfGuard.clear", "csrfGuard.openTemplate"].every((c) => v.commands[c]));

  await v.commands["csrfGuard.scanWorkspace"]();
  const byFile = Object.fromEntries(v.diagSets.map(([f, l]) => [path.basename(f), l]));
  assert.equal(byFile["app.py"].filter((d) => d.code === "S1").length, 4);
  assert.equal(byFile["App.jsx"].length, 1);
  assert.equal(byFile["app.py"][0].source, "CSRF Guard");
  assert.equal(byFile["app.py"].find((d) => d.code === "S1").severity, 0);

  await v.commands["csrfGuard.exportReport"]();
  const report = JSON.parse(v.written[path.join(dir, "csrf-report.json")]);
  assert.equal(report.version, 1);
  assert.equal(report.findings.length, 6);
  assert.ok(report.findings.every((f) => f.source === "static" && f.fingerprint && !("range" in f)));
  assert.equal(report.findings[0].severity, "high");

  v.commands["csrfGuard.clear"]();
  assert.equal(v.diagSets.length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});
