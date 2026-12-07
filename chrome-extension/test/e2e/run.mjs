// 端到端测试：在真实 Chromium 里加载扩展，对模拟靶场的几种模式检查检出结果。
// 需要 playwright（不属于项目依赖，只在这里手动运行）：node test/e2e/run.mjs
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { startLab, SESSION_VALUE, PASSWORD_VALUE } from "./lab-stub.mjs";

const { chromium } = createRequire(import.meta.url)("playwright");
const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const scenarios = [
  {
    name: "无防护 + SameSite=Lax",
    lab: { mode: "vuln", sameSite: "Lax" },
    check(f, ids) {
      const d1 = f.filter((x) => x.ruleId === "D1").map((x) => x.location.url.split("/").pop()).sort();
      assert.deepEqual(d1, ["change-password", "logout"], "D1 应只报 change-password 和 logout（login 发出时还没有 Cookie）");
      assert.ok(ids.includes("D4"), "GET /api/delete-account 应报 D4");
      assert.equal(f.filter((x) => x.ruleId === "D3").length, 2, "静态表单 + 动态插入的表单都应报 D3");
      assert.equal(f.find((x) => x.ruleId === "D3" && /change-password-form/.test(x.location.url)).severity, "high");
      assert.ok(!ids.includes("D2"), "Lax 不应报 D2");
    },
  },
  {
    name: "token 防护",
    lab: { mode: "token", sameSite: "Lax" },
    check(f, ids) {
      assert.ok(!ids.includes("D1"), "请求头带 X-CSRF-Token 不应报 D1");
      const d3 = f.filter((x) => x.ruleId === "D3");
      assert.equal(d3.length, 1, "带 csrf_token 隐藏字段的表单不报，只剩动态表单");
      assert.match(d3[0].location.url, /dynamic/);
    },
  },
  {
    name: "仅 Origin 校验（已知会误报 D1，需带提示）",
    lab: { mode: "origin", sameSite: "Lax" },
    check(f) {
      const d1 = f.filter((x) => x.ruleId === "D1");
      assert.equal(d1.length, 2);
      assert.match(d1[0].hint, /Origin/);
    },
  },
  {
    name: "自定义 token 名（未配置 → 默认认不出，报 D1 待确认）",
    lab: { mode: "custom", sameSite: "Lax" },
    check(f) {
      const d1 = f.filter((x) => x.ruleId === "D1");
      assert.equal(d1.length, 2);
      assert.match(d1[0].title, /疑似缺少 CSRF token，需确认/);
    },
  },
  {
    name: "自定义 token 名（已在设置里添加 → 不报 D1）",
    lab: { mode: "custom", sameSite: "Lax" },
    customNames: ["X-Request-Key"],
    check(f, ids) {
      assert.ok(!ids.includes("D1"), "配置了自定义名称后不应报 D1");
    },
  },
  {
    name: "SameSite=None → D2 high",
    lab: { mode: "vuln", sameSite: "None" },
    check(f) {
      const d2 = f.find((x) => x.ruleId === "D2");
      assert.ok(d2, "应报 D2");
      assert.equal(d2.severity, "high");
      assert.match(d2.title, /csrf_lab_session/);
    },
  },
  {
    name: "未设置 SameSite → D2 low",
    lab: { mode: "vuln", sameSite: null },
    check(f) {
      assert.equal(f.find((x) => x.ruleId === "D2")?.severity, "low");
    },
  },
];

let failed = 0;
for (const sc of scenarios) {
  const server = await startLab(sc.lab);
  const ctx = await chromium.launchPersistentContext(mkdtempSync(path.join(tmpdir(), "csrfguard-")), {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  });
  try {
    let [sw] = ctx.serviceWorkers();
    if (!sw) sw = await ctx.waitForEvent("serviceworker");
    // 刚加载扩展时，后台服务可能还没注册好监听器；此时打开页面会漏掉最前面的请求。
    // 所以先等监听器就绪。（真实使用中，扩展装好后刷新一次页面即可。）
    await sw.evaluate(
      () =>
        new Promise((res) => {
          const ok = () =>
            chrome.webRequest.onBeforeRequest.hasListeners() &&
            chrome.webRequest.onBeforeSendHeaders.hasListeners() &&
            chrome.webRequest.onHeadersReceived.hasListeners() &&
            chrome.runtime.onMessage.hasListeners();
          const t = () => (ok() ? res() : setTimeout(t, 50));
          t();
        }),
    );
    if (sc.customNames) await sw.evaluate((n) => chrome.storage.local.set({ customTokenNames: n }), sc.customNames);
    const page = await ctx.newPage();
    await page.goto("http://127.0.0.1:5000/");
    await page.waitForFunction(() => document.title === "done", null, { timeout: 15000 });
    await page.waitForTimeout(1500); // 等内容脚本上报与存储写入

    const all = await sw.evaluate(() => chrome.storage.session.get(null));
    const tabs = Object.entries(all).filter(([k]) => k.startsWith("tab:"));
    assert.equal(tabs.length, 1, "应只有一个标签页的数据");
    const [key, st] = tabs[0];
    const ids = st.findings.map((x) => x.ruleId);

    sc.check(st.findings, ids);

    // 隐私：存储里不能出现 Cookie 值和密码
    const dump = JSON.stringify(all);
    assert.ok(!dump.includes(SESSION_VALUE), "存储里不应出现 Cookie 值");
    assert.ok(!dump.includes(PASSWORD_VALUE) && !dump.includes("NewSecret456!"), "存储里不应出现密码");

    // 弹窗安全：恶意字段名不能被当成 HTML 执行（只在第一个场景里测）
    if (sc === scenarios[0]) {
      const extId = new URL(sw.url()).host;
      const popup = await ctx.newPage();
      await popup.goto(`chrome-extension://${extId}/src/popup.html?tabId=${key.slice(4)}`);
      await popup.waitForSelector(".item");
      assert.ok((await popup.textContent("main")).includes("D1"), "弹窗应展示 D1");
      await popup.click('nav button[data-tab="forms"]');
      assert.ok((await popup.textContent("main")).includes("<img src=x onerror"), "字段名应作为文字显示");
      assert.equal(await popup.locator("main img").count(), 0, "字段名不能变成真正的 img 元素");
      assert.equal(await popup.evaluate(() => window.__pwn), undefined, "不能执行页面提供的脚本");
    }
    console.log(`通过  ${sc.name}  （${ids.join(",")}）`);
  } catch (e) {
    failed++;
    console.log(`失败  ${sc.name}\n      ${e.message.split("\n")[0]}（实际=${JSON.stringify(e.actual)}，期望=${JSON.stringify(e.expected)}）`);
  } finally {
    await ctx.close();
    server.close();
  }
}
console.log(failed ? `\n${failed} 个场景失败` : "\n全部通过");
process.exit(failed ? 1 : 0);
