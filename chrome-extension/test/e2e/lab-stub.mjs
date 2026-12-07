// 模拟靶场的最小服务器，只用于扩展的端到端测试（不是真实靶场）。
// mode: vuln = 无防护；token = 要求 X-CSRF-Token；origin = 只校验 Origin、不用 token；
//       custom = 要求自定义头 X-Request-Key（插件默认认不出它是 token）
import http from "node:http";

export const SESSION_VALUE = "SESSIONSECRET123"; // 测试里用来确认“Cookie 值不会被存储”
export const PASSWORD_VALUE = "Hunter2Pass!";

const page = (mode) => `<!doctype html><meta charset="utf-8"><title>lab</title>
<form id="f1" method="post" action="/api/change-password-form">
  <input type="password" name="new_password">
  <input name="&lt;img src=x onerror=window.__pwn=1&gt;">
  ${mode === "token" ? '<input type="hidden" name="csrf_token" value="abc">' : ""}
</form>
<script>
(async () => {
  const MODE = ${JSON.stringify(mode)};
  const post = (path, data, headers = {}) => fetch(path, {
    method: "POST", credentials: "include",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(data),
  });
  const h = {};
  if (MODE === "token" || MODE === "custom") {
    const t = await (await fetch("/api/csrf-token", { credentials: "include" })).json();
    h[MODE === "custom" ? "X-Request-Key" : "X-CSRF-Token"] = t.csrf_token;
  }
  await fetch("/api/me", { credentials: "include" });
  await post("/api/login", { username: "alice", password: ${JSON.stringify(PASSWORD_VALUE)} }, h);
  await post("/api/change-password", { new_password: "NewSecret456!" }, h);
  await fetch("/api/delete-account", { credentials: "include" });
  await post("/api/logout", {}, h);
  const f = document.createElement("form");
  f.method = "post"; f.action = "/api/dynamic"; f.innerHTML = '<input name="x">';
  document.body.append(f);
  setTimeout(() => { document.title = "done"; }, 1200);
})();
</script>`;

export function startLab({ mode = "vuln", sameSite = "Lax", port = 5000 } = {}) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    req.resume();
    const json = (code, body, headers = {}) => {
      res.writeHead(code, { "Content-Type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(page(mode));
    }
    if (req.method === "GET" && url.pathname === "/api/csrf-token") return json(200, { csrf_token: "TOKEN123" });
    if (req.method === "GET") return json(200, { ok: true });

    // 状态变更请求：按模式做校验
    if (mode === "token" && req.headers["x-csrf-token"] !== "TOKEN123" && url.pathname !== "/api/login") {
      return json(403, { error: "CSRF token 无效" });
    }
    if (mode === "custom" && req.headers["x-request-key"] !== "TOKEN123" && url.pathname !== "/api/login") {
      return json(403, { error: "缺少 X-Request-Key" });
    }
    if (mode === "origin" && req.headers.origin !== `http://127.0.0.1:${port}`) {
      return json(403, { error: "来源不被允许" });
    }
    if (url.pathname === "/api/login") {
      const attr = sameSite ? `; SameSite=${sameSite}${sameSite === "None" ? "; Secure" : ""}` : "";
      return json(200, { message: "登录成功" }, { "Set-Cookie": `csrf_lab_session=${SESSION_VALUE}; Path=/; HttpOnly${attr}` });
    }
    return json(200, { message: "ok" });
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}
