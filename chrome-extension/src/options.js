const LOCAL = ["http://127.0.0.1/*", "http://localhost/*"];
const $ = (id) => document.getElementById(id);

async function renderList() {
  const { origins = [] } = await chrome.permissions.getAll();
  const list = $("list");
  list.replaceChildren();
  const extra = origins.filter((o) => !LOCAL.includes(o));
  if (!extra.length) {
    const li = document.createElement("li");
    li.textContent = "（无）";
    list.append(li);
  }
  for (const o of extra) {
    const li = document.createElement("li");
    li.textContent = `${o} `;
    const b = document.createElement("button");
    b.textContent = "移除";
    b.addEventListener("click", async () => {
      await chrome.permissions.remove({ origins: [o] });
      renderList();
    });
    li.append(b);
    list.append(li);
  }
}

$("add").addEventListener("click", async () => {
  const msg = $("msg");
  let u;
  try {
    u = new URL($("origin").value.trim());
    if (!/^https?:$/.test(u.protocol) || u.hostname.includes("*")) throw new Error();
  } catch {
    msg.textContent = "请输入完整的站点地址，例如 https://test.example.com（不支持通配符）";
    return;
  }
  const granted = await chrome.permissions.request({ origins: [`${u.origin}/*`] });
  msg.textContent = granted ? `已授权 ${u.origin}` : "未授权";
  $("origin").value = "";
  renderList();
});

renderList();

// ---------- 自定义 token 名称 ----------
const NAME_OK = /^[A-Za-z0-9_.-]{1,60}$/;

async function loadNames() {
  const r = await chrome.storage.local.get("customTokenNames");
  return Array.isArray(r.customTokenNames) ? r.customTokenNames : [];
}

async function renderNames() {
  const names = await loadNames();
  const ul = $("names");
  ul.replaceChildren();
  if (!names.length) {
    const li = document.createElement("li");
    li.textContent = "（无）";
    ul.append(li);
  }
  for (const n of names) {
    const li = document.createElement("li");
    li.textContent = `${n} `;
    const b = document.createElement("button");
    b.textContent = "移除";
    b.addEventListener("click", async () => {
      await chrome.storage.local.set({ customTokenNames: names.filter((x) => x !== n) });
      renderNames();
    });
    li.append(b);
    ul.append(li);
  }
}

$("addName").addEventListener("click", async () => {
  const msg = $("nameMsg");
  const v = $("nameInput").value.trim();
  if (!NAME_OK.test(v)) {
    msg.textContent = "名称只能包含字母、数字、下划线、点和连字符，长度 1 到 60。";
    return;
  }
  const names = await loadNames();
  if (names.length >= 50) {
    msg.textContent = "最多添加 50 个。";
    return;
  }
  if (!names.some((x) => x.toLowerCase() === v.toLowerCase())) names.push(v);
  await chrome.storage.local.set({ customTokenNames: names });
  $("nameInput").value = "";
  msg.textContent = `已添加 ${v}。已捕获的结果不会重算，请在弹窗里点“清空”并刷新页面。`;
  renderNames();
});

renderNames();
