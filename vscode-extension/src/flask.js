"use strict";
// Flask 静态分析：输入 Python AST（由 pyast.py 生成），输出 Finding。
// 只看代码结构，不执行代码。规则编号见 docs/design.md。
const C = require("./common.js");

const HTTP = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE" };
const SENSITIVE = /change[-_]?pass|password|passwd|reset|email|delete[-_]?account|transfer|withdraw|pay(ment)?\b/i;
const REAUTH = /old_?pass|current_?pass|otp|totp|verification|verify_code|reset_token|login_at|fresh|reauth|recent_login/i;
const LOCAL_CHECK_CALL = /csrf|verify_?token|check_?token|validate_?token|check_?origin|verify_?origin|validate_?origin/i;
const WRITE_SQL = /^\s*(insert|update|delete|drop|alter|replace)\b/i;

// ---------- AST 小工具 ----------
const isNode = (x) => x && typeof x === "object" && typeof x._t === "string";

function walk(node, fn) {
  if (Array.isArray(node)) return node.forEach((n) => walk(n, fn));
  if (!isNode(node)) return;
  if (fn(node) === false) return;
  for (const k of Object.keys(node)) {
    const v = node[k];
    if (v && typeof v === "object") walk(v, fn);
  }
}

function dotted(e) {
  if (!isNode(e)) return "";
  if (e._t === "Name") return e.id;
  if (e._t === "Attribute") return `${dotted(e.value)}.${e.attr}`;
  if (e._t === "Call") return `${dotted(e.func)}()`;
  return "";
}
const lastName = (e) => dotted(e).split(".").pop();
const str = (e) => (isNode(e) && e._t === "Constant" && typeof e.value === "string" ? e.value : null);
const kw = (call, name) => (call.keywords || []).find((k) => k.arg === name)?.value;
const sliceOf = (s) => (isNode(s) && s._t === "Index" ? s.value : s);

/** 子树里出现的所有名字、属性名、关键字参数名、字符串常量，小写后拼在一起，用来做“信号”匹配 */
function signals(node) {
  const out = [];
  walk(node, (n) => {
    if (n._t === "Name") out.push(n.id);
    else if (n._t === "Attribute") out.push(n.attr);
    else if (n._t === "keyword" && n.arg) out.push(n.arg);
    else if (n._t === "arg") out.push(n.arg);
    else if (n._t === "Constant" && typeof n.value === "string") out.push(n.value);
  });
  return out.join(" ").toLowerCase();
}

function hasCompare(node) {
  let r = false;
  walk(node, (n) => {
    if (n._t === "Compare" || (n._t === "Call" && /compare_digest|hmac/i.test(dotted(n.func)))) r = true;
  });
  return r;
}

function hasReject(node) {
  let r = false;
  walk(node, (n) => {
    if (n._t === "Raise") r = true;
    if (n._t === "Call" && /(^|\.)abort$/.test(dotted(n.func))) r = true;
    if (n._t === "Return" && isNode(n.value) && n.value._t === "Tuple") {
      const c = n.value.elts?.[1];
      if (isNode(c) && c._t === "Constant" && typeof c.value === "number" && c.value >= 400) r = true;
    }
  });
  return r;
}

/** 一段代码是否在“校验 token / Origin 并拒绝”。返回 {token, origin}（都为 false 表示不是） */
function protectionOf(node, custom) {
  const s = signals(node);
  if (!hasCompare(node) || !hasReject(node)) return { token: false, origin: false };
  const customHit = custom.some((c) => s.includes(String(c).toLowerCase()));
  return {
    token: /csrf|xsrf|token/.test(s) || customHit,
    origin: /origin|referer/.test(s),
  };
}

// ---------- 单文件提取 ----------
function importsFlask(ast) {
  let r = false;
  walk(ast, (n) => {
    if (n._t === "Import" && n.names.some((a) => /^flask(\b|_)/.test(a.name))) r = true;
    if (n._t === "ImportFrom" && /^flask(\b|_)/.test(n.module || "")) r = true;
  });
  return r;
}

function routeInfo(fn) {
  const found = [];
  for (const d of fn.decorator_list || []) {
    if (d._t !== "Call" || d.func._t !== "Attribute") continue;
    const attr = d.func.attr;
    const p = str(d.args?.[0]) ?? str(kw(d, "rule")) ?? "";
    if (HTTP[attr]) found.push({ method: HTTP[attr], path: p, deco: d });
    else if (attr === "route") {
      const ms = kw(d, "methods");
      const list = ms && ms.elts ? ms.elts.map(str).filter(Boolean) : ["GET"];
      for (const m of list) found.push({ method: m.toUpperCase(), path: p, deco: d });
    }
  }
  return found;
}

function exemptDecorator(fn) {
  return (fn.decorator_list || []).find((d) => /(^|\.)(exempt|csrf_exempt)$/.test(dotted(d._t === "Call" ? d.func : d)));
}

function extract(file, source, ast, custom) {
  const lines = C.splitLines(source);
  const R = (n) => C.rangeOfPy(n, lines);
  const info = {
    file, source, lines, R,
    routes: [], config: [], hasConfigLoader: false, flaskCalls: [],
    cors: [], globalProt: { token: false, origin: false }, localProt: { token: false, origin: false },
    exemptFlags: [], usesSession: false, acaoReflect: [], blueprints: new Set(),
  };
  const funcs = new Map();
  walk(ast, (n) => {
    if (n._t === "FunctionDef" || n._t === "AsyncFunctionDef") funcs.set(n.name, n);
    if (n._t === "Assign" && n.value?._t === "Call" && lastName(n.value.func) === "Blueprint")
      for (const t of n.targets) if (t._t === "Name") info.blueprints.add(t.id);
  });

  const addProt = (p, isGlobal) => {
    const t = isGlobal ? info.globalProt : info.localProt;
    t.token ||= p.token;
    t.origin ||= p.origin;
  };
  const hookFn = (fn, objName, attr) => {
    const p = protectionOf(fn, custom);
    if (!p.token && !p.origin) return;
    const isGlobal = attr === "before_app_request" || !info.blueprints.has(objName);
    addProt(p, isGlobal);
  };

  walk(ast, (n) => {
    if (n._t === "Name" && n.id === "session") info.usesSession = true;
    if (n._t === "Name" && /^(login_user|current_user|login_required)$/.test(n.id)) info.usesSession = true;

    if (n._t === "FunctionDef" || n._t === "AsyncFunctionDef") {
      const rs = routeInfo(n);
      if (rs.length) {
        const exempt = exemptDecorator(n);
        const local = protectionOf(n, custom);
        let localCall = false;
        walk(n.body, (m) => {
          if (m._t === "Call" && LOCAL_CHECK_CALL.test(lastName(m.func))) localCall = true;
        });
        for (const r of rs) {
          info.routes.push({
            ...r, fn: n, name: n.name, exempt,
            localProtected: !exempt && (local.token || local.origin || localCall),
            localKind: local.origin && !local.token ? "origin" : "token",
          });
        }
      }
      for (const d of n.decorator_list || []) {
        const callee = d._t === "Call" ? d.func : d;
        if (callee._t === "Attribute" && /^before_(app_)?request$/.test(callee.attr))
          hookFn(n, dotted(callee.value), callee.attr);
      }
    }
    if (n._t === "Call") {
      const fname = lastName(n.func);
      if (fname === "Flask") info.flaskCalls.push(n);
      if (fname === "CSRFProtect") info.globalProt.token = true;
      if (fname === "CORS") info.cors.push(n);
      if (/^(from_object|from_pyfile|from_envvar|from_prefixed_env|from_file)$/.test(fname)) info.hasConfigLoader = true;
      if (n.func._t === "Attribute" && /^before_(app_)?request$/.test(n.func.attr) && n.args?.[0]?._t === "Name") {
        const fn = funcs.get(n.args[0].id);
        if (fn) hookFn(fn, dotted(n.func.value), n.func.attr);
      }
      // app.config.update(KEY=...) / from_mapping(...) / update({...})
      if (n.func._t === "Attribute" && /config$/.test(dotted(n.func.value)) && /^(update|from_mapping)$/.test(n.func.attr)) {
        for (const k of n.keywords || []) if (k.arg) info.config.push({ key: k.arg, value: k.value, node: n });
        for (const a of n.args || [])
          if (a._t === "Dict") a.keys.forEach((k, i) => str(k) && info.config.push({ key: str(k), value: a.values[i], node: n }));
      }
    }
    // app.config["KEY"] = value
    if (n._t === "Assign") {
      for (const t of n.targets) {
        if (t._t === "Subscript" && /config$/.test(dotted(t.value))) {
          const k = str(sliceOf(t.slice));
          if (k) info.config.push({ key: k, value: n.value, node: n });
        }
        // resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
        if (t._t === "Subscript" && /access-control-allow-origin/i.test(str(sliceOf(t.slice)) || "")) {
          if (/origin/.test(signals(n.value)) && /request/.test(signals(n.value))) info.acaoReflect.push(n);
        }
      }
    }
  });
  info.hasCredHeader = /access-control-allow-credentials/i.test(source);
  return info;
}

// ---------- 规则 ----------
function analyze(parsed, opts = {}) {
  const custom = opts.customTokenNames || [];
  const findings = [];
  const infos = [];
  for (const p of parsed) {
    if (!p.ast || !importsFlask(p.ast)) continue;
    infos.push(extract(p.file, p.source, p.ast, custom));
  }
  const prot = { token: false, origin: false };
  for (const i of infos) {
    prot.token ||= i.globalProt.token;
    prot.origin ||= i.globalProt.origin;
  }
  const anyConfigLoader = infos.some((i) => i.hasConfigLoader);

  for (const i of infos) {
    const { file, source, R } = i;
    const ev = (n) => C.lineText(source, n.lineno);
    const fileProt = { token: prot.token || i.localProt.token, origin: prot.origin || i.localProt.origin };

    for (const r of i.routes) {
      const route = { method: r.method, path: r.path };
      const where = `${r.method} ${r.path || "(动态路径)"}`;
      const conf = i.usesSession ? "high" : "medium";

      if (C.STATE_METHODS.has(r.method)) {
        if (r.exempt) {
          findings.push(C.makeFinding({
            ruleId: "S7", severity: "high", confidence: "high", file, route, range: R(r.exempt),
            title: `状态变更路由被显式豁免 CSRF 校验：${where}`, evidence: ev(r.exempt),
            hint: "去掉 exempt 装饰器；若是纯 token 鉴权的 API（不依赖 cookie），请在注释里写明原因。",
            fixTemplateId: "synchronizer-token",
          }));
        } else if (!fileProt.token && !fileProt.origin && !r.localProtected) {
          findings.push(C.makeFinding({
            ruleId: "S1", severity: "high", confidence: conf, file, route, range: R(r.fn),
            title: `状态变更路由未发现 CSRF 校验：${where}`, evidence: ev(r.fn.decorator_list?.[0] ?? r.fn),
            hint: "没有找到全局 CSRFProtect，也没有校验 token / Origin 的 before_request 钩子或路由内校验。",
            fixTemplateId: "synchronizer-token",
          }));
        }

        // S5：不看 Content-Type 强行解析 JSON，跨站 text/plain 表单就能带过来
        walk(r.fn.body, (n) => {
          if (n._t !== "Call") return;
          const f = lastName(n.func);
          const forced = f === "get_json" && kw(n, "force")?.value === true;
          const rawJson = /(^|\.)loads$/.test(dotted(n.func)) && /request/.test(signals(n.args || [])) && /\b(data|get_data)\b/.test(signals(n.args || []));
          if (forced || rawJson)
            findings.push(C.makeFinding({
              ruleId: "S5", severity: "medium", confidence: "medium", file, route, range: R(n),
              key: `${where}#${n.lineno}`,
              title: `不校验 Content-Type 就解析 JSON：${where}`, evidence: ev(n),
              hint: "force=True 会让 text/plain 的跨站表单也能提交 JSON，从而绕过“JSON 必有预检”的假设。",
              fixTemplateId: "synchronizer-token",
            }));
        });

        // S6：敏感操作没有二次校验
        if (SENSITIVE.test(`${r.path} ${r.name}`) && !REAUTH.test(signals(r.fn))) {
          findings.push(C.makeFinding({
            ruleId: "S6", severity: "low", confidence: "low", file, route, range: R(r.fn),
            title: `敏感操作未发现二次校验：${where}`, evidence: ev(r.fn.decorator_list?.[0] ?? r.fn),
            hint: "未发现旧密码、验证码、重置 token 或“最近登录时间”之类的信号；仅为提示。",
            fixTemplateId: "login-freshness",
          }));
        }
      }

      // S8：GET 路由里有写操作
      if (r.method === "GET") {
        let w = null;
        walk(r.fn.body, (n) => {
          if (w || n._t !== "Call") return;
          const d = dotted(n.func);
          const f = lastName(n.func);
          if (f === "execute" && (n.args || []).some((a) => {
            let hit = false;
            walk(a, (m) => { if (m._t === "Constant" && typeof m.value === "string" && WRITE_SQL.test(m.value)) hit = true; });
            return hit;
          })) w = n;
          else if (f === "commit" || /^(db\.)?session\.(add|delete|merge)$/.test(d) || f === "logout_user" || (d === "session.clear" && /logout|signout|sign-out/i.test(`${r.path} ${r.name}`))) w = n;
        });
        if (w)
          findings.push(C.makeFinding({
            ruleId: "S8", severity: "medium", confidence: "medium", file, route, range: R(w),
            title: `GET 路由里发现写操作：${where}`, evidence: ev(w),
            hint: "GET 不会触发预检，SameSite=Lax 还允许顶层跳转带 cookie；有副作用的操作应改为 POST 并校验。",
            fixTemplateId: "synchronizer-token",
          }));
      }
    }

    // S2 / S7(配置)
    const cfg = (k) => i.config.filter((c) => c.key === k).pop();
    const same = cfg("SESSION_COOKIE_SAMESITE");
    const sv = same && (same.value?._t === "Constant" ? same.value.value : undefined);
    if (same && typeof sv === "string" && sv.toLowerCase() === "none") {
      findings.push(C.makeFinding({
        ruleId: "S2", severity: "high", confidence: "high", file, key: "samesite-none", range: R(same.node),
        title: "Session cookie 的 SameSite 被设为 None", evidence: ev(same.node),
        hint: "None 表示跨站请求也会带 cookie，需要配合 CSRF token 或 Origin 校验，否则等于没有这一层防护。",
        fixTemplateId: "samesite-origin",
      }));
    } else if (!same && i.flaskCalls.length && (i.usesSession || cfg("SECRET_KEY")) && !anyConfigLoader && i.routes.some((r) => C.STATE_METHODS.has(r.method))) {
      findings.push(C.makeFinding({
        ruleId: "S2", severity: "low", confidence: "low", file, key: "samesite-unset", range: R(i.flaskCalls[0]),
        title: "未设置 SESSION_COOKIE_SAMESITE", evidence: ev(i.flaskCalls[0]),
        hint: "Flask 默认不写 SameSite，是否带 cookie 取决于浏览器默认值；建议显式设为 Lax 或 Strict。",
        fixTemplateId: "samesite-origin",
      }));
    }
    const wtf = cfg("WTF_CSRF_ENABLED");
    if (wtf && wtf.value?._t === "Constant" && wtf.value.value === false)
      findings.push(C.makeFinding({
        ruleId: "S7", severity: "high", confidence: "high", file, key: "wtf-off", range: R(wtf.node),
        title: "WTF_CSRF_ENABLED 被设为 False", evidence: ev(wtf.node),
        hint: "全局关闭了 Flask-WTF 的 CSRF 校验。", fixTemplateId: "synchronizer-token",
      }));

    // S3：CORS 放行任意来源且允许带凭据
    for (const c of i.cors) {
      const cred = kw(c, "supports_credentials")?.value === true;
      const o = kw(c, "origins") ?? kw(c, "resources");
      const wide = !o || str(o) === "*" || (o.elts || []).some((e) => str(e) === "*") || /\*/.test(signals(o)) && o._t === "Dict";
      if (cred && wide)
        findings.push(C.makeFinding({
          ruleId: "S3", severity: "high", confidence: "high", file, key: `cors#${c.lineno}`, range: R(c),
          title: "CORS 允许任意来源并带凭据", evidence: ev(c),
          hint: "supports_credentials=True 时应把 origins 限定为明确的可信来源列表。", fixTemplateId: "samesite-origin",
        }));
    }
    for (const n of i.acaoReflect)
      if (i.hasCredHeader)
        findings.push(C.makeFinding({
          ruleId: "S3", severity: "high", confidence: "medium", file, key: `acao#${n.lineno}`, range: R(n),
          title: "Access-Control-Allow-Origin 反射请求的 Origin 且允许凭据", evidence: ev(n),
          hint: "反射任意 Origin 再允许凭据，等于对所有网站开放；请改成白名单比对。", fixTemplateId: "samesite-origin",
        }));
  }
  return { findings, protection: prot };
}

module.exports = { analyze };
