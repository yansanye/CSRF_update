"use strict";
// VS Code 外壳：收集文件 → 调用 src/index.js → 写入“问题”面板。
// 分析逻辑都在 src/，这里只做编辑器相关的事，便于用假的 vscode 模块做单元测试。
const path = require("node:path");
const { scan, buildReport, TEMPLATE_FILES } = require("./src/index.js");

const EXT_GLOB = "**/*.{py,js,jsx,ts,tsx,mjs,cjs}";
const MAX_BYTES = 1024 * 1024;
const SEV = { high: "Error", medium: "Warning", low: "Information" };
const CONF = { high: "高", medium: "中", low: "低" };

function activate(context, vscodeApi) {
  const vscode = vscodeApi ?? require("vscode");
  const diags = vscode.languages.createDiagnosticCollection("csrf-guard");
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  const output = vscode.window.createOutputChannel("CSRF Guard");
  let last = null;
  let timer = null;
  let running = Promise.resolve();

  const cfg = () => vscode.workspace.getConfiguration("csrfGuard");
  const root = () => vscode.workspace.workspaceFolders?.[0]?.uri;

  async function collect() {
    const exclude = `{${(cfg().get("exclude") ?? []).join(",")}}`;
    const uris = await vscode.workspace.findFiles(EXT_GLOB, exclude);
    const open = new Map(vscode.workspace.textDocuments.map((d) => [d.uri.fsPath, d]));
    const files = [];
    for (const uri of uris) {
      const doc = open.get(uri.fsPath);
      let content;
      if (doc) content = doc.getText(); // 未保存的改动也参与扫描
      else {
        const bytes = await vscode.workspace.fs.readFile(uri);
        if (bytes.byteLength > MAX_BYTES) continue;
        content = Buffer.from(bytes).toString("utf8");
      }
      files.push({ path: vscode.workspace.asRelativePath(uri, false), uri, content });
    }
    return files;
  }

  function show(res, files) {
    diags.clear();
    const byPath = new Map(files.map((f) => [f.path, f.uri]));
    const grouped = new Map();
    for (const f of res.findings) {
      const uri = byPath.get(f.location.file);
      if (!uri) continue;
      const r = f.range;
      const d = new vscode.Diagnostic(
        new vscode.Range(r.startLine - 1, r.startCol, r.endLine - 1, r.endCol),
        `${f.title}\n${f.hint ?? ""}（置信度：${CONF[f.confidence]}）`.trim(),
        vscode.DiagnosticSeverity[SEV[f.severity]],
      );
      d.source = "CSRF Guard";
      d.code = f.ruleId;
      d.fixTemplateId = f.fixTemplateId;
      (grouped.get(uri.toString()) ?? grouped.set(uri.toString(), { uri, list: [] }).get(uri.toString())).list.push(d);
    }
    for (const { uri, list } of grouped.values()) diags.set(uri, list);
    status.text = `$(shield) CSRF ${res.findings.length}`;
    status.tooltip = res.warnings.length ? `有 ${res.warnings.length} 个文件/环境告警，见输出面板` : "CSRF Guard 静态扫描";
    status.command = "csrfGuard.scanWorkspace";
    status.show();
    output.clear();
    output.appendLine(`发现 ${res.findings.length} 项；Python：${res.python ?? "未使用"}`);
    for (const w of res.warnings) output.appendLine(`[告警] ${w.file}：${w.message}`);
  }

  function scanWorkspace() {
    running = running.then(async () => {
      if (!root()) return vscode.window.showWarningMessage("请先打开一个文件夹再扫描。");
      status.text = "$(sync~spin) CSRF 扫描中";
      status.show();
      try {
        const files = await collect();
        const res = await scan(files.map(({ path: p, content }) => ({ path: p, content })), {
          pythonPath: cfg().get("pythonPath") || undefined,
          customTokenNames: cfg().get("customTokenNames") ?? [],
        });
        last = { res, root: root().fsPath };
        show(res, files);
        const np = res.warnings.find((w) => w.code === "NOPYTHON");
        if (np) vscode.window.showWarningMessage(`${np.message}。可在设置 csrfGuard.pythonPath 中指定。`);
      } catch (e) {
        output.appendLine(`扫描失败：${e.stack ?? e}`);
        status.text = "$(error) CSRF 扫描失败";
      }
    });
    return running;
  }

  const schedule = (doc) => {
    if (!cfg().get("scanOnSave") || !/\.(py|jsx?|tsx?|mjs|cjs)$/i.test(doc.fileName)) return;
    clearTimeout(timer);
    timer = setTimeout(scanWorkspace, 600);
  };

  async function exportReport() {
    if (!last) await scanWorkspace();
    if (!last) return;
    const report = buildReport(
      last.res.findings.map(({ range, ...rest }) => rest),
      { kind: "workspace", name: path.basename(last.root) },
    );
    const target = vscode.Uri.file(path.join(last.root, "csrf-report.json"));
    await vscode.workspace.fs.writeFile(target, Buffer.from(JSON.stringify(report, null, 2), "utf8"));
    vscode.window.showInformationMessage(`已导出 ${report.findings.length} 项到 csrf-report.json`);
  }

  async function openTemplate(id) {
    const file = TEMPLATE_FILES[id];
    const base = root();
    if (!file || !base) return;
    const uri = vscode.Uri.joinPath(base, "templates", file);
    try {
      await vscode.commands.executeCommand("markdown.showPreview", uri);
    } catch {
      vscode.window.showWarningMessage(`工作区里没有 templates/${file}`);
    }
  }

  const provider = {
    provideCodeActions(_doc, _range, ctx) {
      return ctx.diagnostics
        .filter((d) => d.source === "CSRF Guard" && d.fixTemplateId)
        .map((d) => {
          const a = new vscode.CodeAction(`查看修复模板（${d.fixTemplateId}）`, vscode.CodeActionKind.QuickFix);
          a.command = { command: "csrfGuard.openTemplate", title: "打开修复模板", arguments: [d.fixTemplateId] };
          a.diagnostics = [d];
          return a;
        });
    },
  };

  context.subscriptions.push(
    diags, status, output,
    vscode.commands.registerCommand("csrfGuard.scanWorkspace", scanWorkspace),
    vscode.commands.registerCommand("csrfGuard.exportReport", exportReport),
    vscode.commands.registerCommand("csrfGuard.clear", () => { diags.clear(); status.hide(); }),
    vscode.commands.registerCommand("csrfGuard.openTemplate", openTemplate),
    vscode.languages.registerCodeActionsProvider(
      [{ language: "python" }, { language: "javascript" }, { language: "javascriptreact" }, { language: "typescript" }, { language: "typescriptreact" }],
      provider, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
    ),
    vscode.workspace.onDidSaveTextDocument(schedule),
  );
  return { scanWorkspace, _state: () => last };
}

function deactivate() {}
module.exports = { activate, deactivate };
