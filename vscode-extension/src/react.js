"use strict";
// React / JS 静态分析（Babel AST）：fetch 调用与 JSX 表单。
const C = require("./common.js");

const isNode = (x) => x && typeof x.type === "string";

function walk(node, fn, parents = []) {
  if (Array.isArray(node)) return node.forEach((n) => walk(n, fn, parents));
  if (!isNode(node)) return;
  if (fn(node, parents) === false) return;
  const next = parents.concat(node);
  for (const k of Object.keys(node)) {
    if (k === "loc" || k === "start" || k === "end" || k === "extra" || k === "leadingComments" || k === "trailingComments") continue;
    const v = node[k];
    if (v && typeof v === "object") walk(v, fn, next);
  }
}

const keyName = (k) => (!k ? null : k.type === "Identifier" ? k.name : k.type === "StringLiteral" ? k.value : null);
const strVal = (n) => (n && n.type === "StringLiteral" ? n.value : n && n.type === "TemplateLiteral" && n.expressions.length === 0 ? n.quasis[0].value.cooked : null);

/** 方法可能取值：字面量、三目表达式的两个分支；无法确定时返回 null */
function methodsOf(n) {
  if (!n) return null;
  const s = strVal(n);
  if (s !== null) return [s.toUpperCase()];
  if (n.type === "ConditionalExpression") {
    const a = methodsOf(n.consequent);
    const b = methodsOf(n.alternate);
    return a && b ? [...a, ...b] : null;
  }
  return null;
}

/**
 * 把 fetch 第二个参数展开成一个“选项摘要”。
 * 支持：对象字面量；Identifier（找同一函数里的 const x = {...} 以及之后的 x.prop = value / x.headers = {...}）。
 */
function resolveOptions(arg, fnBody) {
  const o = { props: new Map(), unknown: false, spread: false };
  const addObject = (obj) => {
    for (const p of obj.properties) {
      if (p.type === "SpreadElement") { o.spread = true; continue; }
      const k = keyName(p.key);
      if (k) o.props.set(k, p.value);
    }
  };
  if (!arg) return o;
  if (arg.type === "ObjectExpression") { addObject(arg); return o; }
  if (arg.type === "Identifier" && fnBody) {
    let found = false;
    walk(fnBody, (n) => {
      if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && n.id.name === arg.name && n.init?.type === "ObjectExpression") {
        addObject(n.init); found = true;
      }
    });
    walk(fnBody, (n) => {
      if (n.type === "AssignmentExpression" && n.left.type === "MemberExpression" && n.left.object.type === "Identifier" && n.left.object.name === arg.name) {
        const k = n.left.computed ? strVal(n.left.property) : n.left.property.name;
        if (k) { o.props.set(k, n.right); found = true; }
      }
    });
    if (!found) o.unknown = true;
    return o;
  }
  o.unknown = true;
  return o;
}

/** 收集一个对象 / 变量里“键名”，用于判断 token 是否出现在请求头、请求体里 */
function namesIn(node, fnBody, custom, depth = 0) {
  const names = [];
  if (!node || depth > 3) return names;
  const push = (n) => n && names.push(n);
  if (node.type === "ObjectExpression") {
    for (const p of node.properties) {
      if (p.type === "SpreadElement") names.push(...namesIn(p.argument, fnBody, custom, depth + 1));
      else push(keyName(p.key));
    }
  } else if (node.type === "NewExpression" || node.type === "CallExpression") {
    for (const a of node.arguments) names.push(...namesIn(a, fnBody, custom, depth + 1));
  } else if (node.type === "Identifier" && fnBody) {
    walk(fnBody, (n) => {
      if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && n.id.name === node.name && n.init)
        names.push(...namesIn(n.init, fnBody, custom, depth + 1));
      // headers.set("X-CSRF-Token", ...) / headers.append(...) / headers["X"] = ...
      if (n.type === "CallExpression" && n.callee.type === "MemberExpression" && n.callee.object.type === "Identifier" &&
          n.callee.object.name === node.name && /^(set|append)$/.test(n.callee.property.name)) push(strVal(n.arguments[0]));
      if (n.type === "AssignmentExpression" && n.left.type === "MemberExpression" && n.left.object.type === "Identifier" && n.left.object.name === node.name)
        push(n.left.computed ? strVal(n.left.property) : n.left.property.name);
    });
  } else if (node.type === "TemplateLiteral" || node.type === "StringLiteral") {
    // JSON.stringify 之类被拆开时无法得知键名；字符串里直接带 name=value 的也算
    const s = strVal(node) ?? node.quasis.map((q) => q.value.cooked).join(" ");
    for (const m of String(s).matchAll(/([A-Za-z_][\w-]*)=/g)) names.push(m[1]);
  }
  return names;
}

function urlOf(arg) {
  if (!arg) return { text: "", relative: false };
  const s = strVal(arg);
  if (s !== null) return { text: s, relative: !/^[a-z][a-z0-9+.-]*:|^\/\//i.test(s) };
  if (arg.type === "TemplateLiteral") {
    const head = arg.quasis[0].value.cooked || "";
    return { text: `${head}…`, relative: !/^[a-z][a-z0-9+.-]*:|^\/\//i.test(head) && head !== "" };
  }
  return { text: "(动态地址)", relative: false };
}

function analyze(parsed, backend = {}, opts = {}) {
  const custom = opts.customTokenNames || [];
  const findings = [];
  for (const { file, source, ast } of parsed) {
    if (!ast) continue;
    const text = (n) => source.split(/\r\n|\r|\n/)[n.loc.start.line - 1]?.trim().slice(0, 200) ?? "";

    walk(ast.program ?? ast, (node, parents) => {
      // ---------- S4：fetch ----------
      if (node.type === "CallExpression" && node.callee.type === "Identifier" && node.callee.name === "fetch") {
        const fnBody = [...parents].reverse().find((p) => /Function/.test(p.type))?.body ?? ast.program;
        const opt = resolveOptions(node.arguments[1], fnBody);
        const m = opt.props.has("method") ? methodsOf(opt.props.get("method")) : ["GET"];
        const methods = m ?? ["POST"]; // 方法无法确定时按“可能是 POST”处理，置信度会下调
        const uncertainMethod = m === null || (opt.unknown && !opt.props.has("method"));
        const mayChange = methods.some((x) => C.STATE_METHODS.has(x));
        if (!mayChange) return;
        if (opt.unknown && !opt.props.has("method")) return; // 看不到选项，不下结论

        const url = urlOf(node.arguments[0]);
        const cred = opt.props.get("credentials");
        const credV = strVal(cred);
        const withCookie = credV === "include" || (credV !== "omit" && url.relative);
        if (!withCookie) return;

        const names = [
          ...namesIn(opt.props.get("headers"), fnBody, custom),
          ...namesIn(opt.props.get("body"), fnBody, custom),
        ];
        if (names.some((n) => C.isTokenName(n, custom))) return;
        if (url.text.match(/[?&](csrf|xsrf)/i)) return;

        const uncertain = uncertainMethod || opt.spread;
        const route = { method: methods.find((x) => C.STATE_METHODS.has(x)), path: url.text };
        let severity = "medium";
        let title = `带 cookie 的状态变更请求没有携带 CSRF token：${route.method} ${url.text}`;
        let hint = "请求带了 cookie 却没有看到 token（请求头、请求体、地址参数均未发现）。";
        // 后端已用 Origin/Referer 校验且不要求 token：前端不带 token 是正常的，不报
        if (backend.origin && !backend.token) return;
        if (backend.token) {
          severity = "high";
          title = `后端要求 CSRF token，但该请求没有携带：${route.method} ${url.text}`;
          hint = "后端发现了 token 校验，这个请求大概率会被拒绝（403），请补上 token。";
        }
        findings.push(C.makeFinding({
          ruleId: "S4", severity, confidence: uncertain ? "low" : "medium", file,
          range: C.rangeOfBabel(node), key: `${route.method} ${url.text}`,
          route, title, evidence: text(node), hint,
          fixTemplateId: "synchronizer-token",
        }));
      }

      // ---------- S9：JSX 表单 ----------
      if (node.type === "JSXElement" && node.openingElement.name.name === "form") {
        const attrs = node.openingElement.attributes;
        const m = attrs.find((a) => a.type === "JSXAttribute" && a.name.name?.toLowerCase() === "method");
        const method = strVal(m?.value) ?? (m?.value?.expression ? strVal(m.value.expression) : null);
        if (!method || method.toUpperCase() !== "POST") return;
        let hasToken = false;
        walk(node.children, (n) => {
          if (n.type === "JSXOpeningElement") {
            const nm = n.name.name || "";
            if (/csrf|xsrf|token/i.test(nm)) hasToken = true;
            if (nm === "input")
              for (const a of n.attributes)
                if (a.type === "JSXAttribute" && a.name.name === "name" && C.isTokenName(strVal(a.value) ?? strVal(a.value?.expression) ?? "", custom)) hasToken = true;
          }
        });
        if (hasToken) return;
        const act = attrs.find((a) => a.type === "JSXAttribute" && a.name.name === "action");
        const where = strVal(act?.value) ?? strVal(act?.value?.expression) ?? "(未写 action)";
        findings.push(C.makeFinding({
          ruleId: "S9", severity: "medium", confidence: "medium", file,
          range: C.rangeOfBabel(node.openingElement), key: `form ${where}`,
          title: `JSX 表单以 POST 提交，但没有 CSRF token 字段：${where}`, evidence: text(node.openingElement),
          hint: "表单里没有名称像 csrf / token 的隐藏字段或 <Csrf*/> 组件。",
          fixTemplateId: "synchronizer-token",
        }));
      }
    });
  }
  return { findings };
}

const PLUGINS = (file) => {
  const p = [];
  if (/\.tsx?$/i.test(file)) p.push("typescript");
  if (!/\.ts$/i.test(file)) p.push("jsx");
  return p;
};

function parseJs(file, source) {
  const parser = require("@babel/parser");
  try {
    const ast = parser.parse(source, {
      sourceType: "unambiguous", plugins: PLUGINS(file), errorRecovery: true, allowReturnOutsideFunction: true,
    });
    return { ok: true, ast, recovered: (ast.errors || []).length };
  } catch (e) {
    return { ok: false, error: `语法错误：${e.message}` };
  }
}

module.exports = { analyze, parseJs };
