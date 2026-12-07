// 内容脚本：只收集表单的“结构”（action、method、字段名和类型）。
// 不读取、不发送任何字段的值（密码、令牌、输入内容都不会离开页面）。
(() => {
  let last = "";
  let timer = null;

  function collect() {
    const forms = [...document.forms].slice(0, 50).map((f) => {
      const attr = f.getAttribute("action");
      let action = location.href;
      try {
        action = new URL(attr || "", location.href).href;
      } catch {
        /* 保持页面地址 */
      }
      const fields = [...f.elements]
        .filter((e) => e.name)
        .slice(0, 100)
        .map((e) => ({ name: String(e.name).slice(0, 80), type: String(e.type || e.tagName).toLowerCase() }));
      return {
        action,
        method: (f.getAttribute("method") || "get").toLowerCase(),
        fields,
        hasPassword: fields.some((x) => x.type === "password"),
      };
    });
    const snapshot = JSON.stringify(forms);
    if (snapshot === last) return;
    last = snapshot;
    chrome.runtime.sendMessage({ type: "csrf-guard:forms", pageUrl: location.href, forms }).catch(() => {});
  }

  const schedule = () => {
    clearTimeout(timer);
    timer = setTimeout(collect, 600);
  };

  collect();
  new MutationObserver(schedule).observe(document.documentElement, { childList: true, subtree: true });
})();
