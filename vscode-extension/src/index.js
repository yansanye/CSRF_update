"use strict";
// 与 VS Code 无关的扫描入口：给文件列表，返回 Finding 与解析告警。
const C = require("./common.js");
const { parsePython } = require("./pybridge.js");
const flask = require("./flask.js");
const react = require("./react.js");

const PY = /\.py$/i;
const JS = /\.(jsx?|tsx?|mjs|cjs)$/i;
const SKIP = /\.d\.ts$|\.min\.js$/i;

/**
 * @param {{path:string, content:string}[]} files  path 为报告里显示的路径（建议相对工作区）
 * @param {{pythonPath?:string, customTokenNames?:string[]}} opts
 */
async function scan(files, opts = {}) {
  const warnings = [];
  const findings = [];
  const pyFiles = files.filter((f) => PY.test(f.path));
  const jsFiles = files.filter((f) => JS.test(f.path) && !SKIP.test(f.path));

  let protection = { token: false, origin: false };
  let pythonUsed = null;
  if (pyFiles.length) {
    try {
      const { results, python } = await parsePython(pyFiles, opts);
      pythonUsed = python;
      const parsed = [];
      for (const f of pyFiles) {
        const r = results[f.path];
        if (r?.ok) parsed.push({ file: f.path, source: f.content, ast: r.ast });
        else warnings.push({ file: f.path, message: r?.error ?? "未解析" });
      }
      const res = flask.analyze(parsed, opts);
      findings.push(...res.findings);
      protection = res.protection;
    } catch (e) {
      warnings.push({ file: "(python)", message: e.message, code: e.code });
    }
  }

  const parsedJs = [];
  for (const f of jsFiles) {
    const r = react.parseJs(f.path, f.content);
    if (r.ok) parsedJs.push({ file: f.path, source: f.content, ast: r.ast });
    else warnings.push({ file: f.path, message: r.error });
  }
  findings.push(...react.analyze(parsedJs, protection, opts).findings);

  // 同一指纹只留一条
  const seen = new Set();
  const unique = findings.filter((f) => (seen.has(f.fingerprint) ? false : seen.add(f.fingerprint)));
  return { findings: unique, warnings, protection, python: pythonUsed };
}

module.exports = { scan, buildReport: C.buildReport, TEMPLATE_FILES: C.TEMPLATE_FILES };
