"use strict";
// 启动 Python 子进程，把一批源码解析成 JSON 语法树。
// 安全：不经过 shell；源码从 stdin 传入；用 -I 隔离模式运行，不读取当前目录和用户环境里的模块。
const { spawn } = require("node:child_process");
const path = require("node:path");

const SCRIPT = path.join(__dirname, "pyast.py");

function candidates(pythonPath) {
  const list = [];
  if (pythonPath) list.push([pythonPath, []]);
  if (process.platform === "win32") list.push(["py", ["-3"]], ["python", []], ["python3", []]);
  else list.push(["python3", []], ["python", []]);
  return list;
}

function runOnce(cmd, pre, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(cmd, [...pre, "-I", SCRIPT], {
        shell: false,
        windowsHide: true,
        env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
      });
    } catch (e) {
      return reject(e);
    }
    const out = [];
    const err = [];
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("Python 解析超时"));
    }, timeoutMs);
    child.stdout.on("data", (d) => out.push(d));
    child.stderr.on("data", (d) => err.push(d));
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const stdout = Buffer.concat(out).toString("utf8");
      if (code !== 0 || !stdout) {
        const e = new Error(`Python 退出码 ${code}：${Buffer.concat(err).toString("utf8").slice(0, 300)}`);
        e.code = "PYFAIL";
        return reject(e);
      }
      try {
        resolve(JSON.parse(stdout));
      } catch {
        const e = new Error("Python 输出不是合法 JSON");
        e.code = "PYFAIL";
        reject(e);
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}

/**
 * @param {{path:string, content:string}[]} files
 * @returns {Promise<{results: Record<string, {ok:boolean, ast?:object, error?:string}>, python:string}>}
 */
async function parsePython(files, opts = {}) {
  const payload = { files: files.map((f) => ({ path: f.path, source: f.content })) };
  const tried = [];
  for (const [cmd, pre] of candidates(opts.pythonPath)) {
    try {
      const results = await runOnce(cmd, pre, payload, opts.timeoutMs ?? 30000);
      return { results, python: [cmd, ...pre].join(" ") };
    } catch (e) {
      tried.push(`${cmd}：${e.code === "ENOENT" ? "找不到" : e.message}`);
    }
  }
  const e = new Error(`找不到可用的 Python，Flask 代码无法做 AST 分析。已尝试：${tried.join("；")}`);
  e.code = "NOPYTHON";
  throw e;
}

module.exports = { parsePython };
