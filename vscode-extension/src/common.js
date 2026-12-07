"use strict";
// 分析器的公共部分：token 名称判断、Finding 结构、位置换算。
// Finding 的字段与 docs/design.md §2.1 以及 chrome-extension 保持一致（source 为 "static"）。

// 常见框架的 token 名：csrf / xsrf、Django csrfmiddlewaretoken、Rails authenticity_token、
// Laravel _token、ASP.NET __RequestVerificationToken、WordPress _wpnonce
const TOKEN_NAME =
  /csrf|xsrf|authenticity[_-]?token|^_token$|requestverificationtoken|anti-?forgery|_wpnonce/i;

const STATE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** 名称是否像 token：先看常见写法，再看使用者在设置里补充的自定义名称（不区分大小写） */
function isTokenName(name, custom = []) {
  const n = String(name ?? "");
  if (TOKEN_NAME.test(n)) return true;
  const lower = n.toLowerCase();
  return custom.some((c) => String(c).toLowerCase() === lower);
}

function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** 指纹只取“规则 + 文件 + 稳定的键（如 方法 路径）”，不含行号，改动代码行号变了也不会变 */
function fingerprint(ruleId, ...parts) {
  return `${ruleId}-${hash([ruleId, ...parts].join("|"))}`;
}

/** 与 templates/ 目录下的修复模板文件一一对应 */
const TEMPLATE_FILES = {
  "synchronizer-token": "A-synchronizer-token.md",
  "double-submit": "B-double-submit.md",
  "samesite-origin": "C-samesite-origin.md",
  "login-freshness": "D-login-freshness.md",
};

const splitLines = (src) => src.split(/\r\n|\r|\n/);

function lineText(source, lineno) {
  return (splitLines(source)[lineno - 1] || "").trim().slice(0, 200);
}

/** Python 的 col_offset 是 UTF-8 字节偏移，VS Code 要的是 UTF-16 字符偏移，这里换算 */
function pyCol(lines, lineno, byteCol) {
  const line = lines[lineno - 1] ?? "";
  return Buffer.from(line, "utf8").subarray(0, byteCol).toString("utf8").length;
}

function rangeOfPy(node, lines) {
  const endLine = node.end_lineno ?? node.lineno;
  return {
    startLine: node.lineno,
    startCol: pyCol(lines, node.lineno, node.col_offset),
    endLine,
    endCol: pyCol(lines, endLine, node.end_col_offset ?? node.col_offset),
  };
}

function rangeOfBabel(node) {
  return {
    startLine: node.loc.start.line,
    startCol: node.loc.start.column,
    endLine: node.loc.end.line,
    endCol: node.loc.end.column,
  };
}

function makeFinding({ ruleId, severity, confidence, title, file, range, evidence, hint, fixTemplateId, route, key }) {
  const k = key ?? (route ? `${route.method} ${route.path}` : String(range.startLine));
  return {
    ruleId,
    severity,
    confidence,
    source: "static",
    fingerprint: fingerprint(ruleId, file, k),
    title,
    location: { file, line: range.startLine },
    range,
    evidence,
    ...(hint ? { hint } : {}),
    ...(fixTemplateId ? { fixTemplateId } : {}),
    ...(route ? { route } : {}),
  };
}

const ORDER = { high: 0, medium: 1, low: 2 };

function buildReport(findings, target) {
  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    target,
    findings: [...findings].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]),
  };
}

module.exports = {
  TOKEN_NAME, STATE_METHODS, TEMPLATE_FILES, ORDER,
  isTokenName, fingerprint, splitLines, lineText, rangeOfPy, rangeOfBabel, makeFinding, buildReport,
};
