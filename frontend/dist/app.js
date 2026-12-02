(() => {
  const api = () => window.go && window.go.main && window.go.main.App;
  const $ = (id) => document.getElementById(id);

  const LOG_KEY = "netmedic-logs";
  const LOG_MAX = 500;
  const RING_C = 2 * Math.PI * 37;

  let currentReport = null;
  let activeCategory = "all";
  let busy = false;
  let logs = loadLogs();

  const svg = (body, sw = 1.8) =>
    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;

  const categories = [
    { id: "proxy", label: "系统代理", icon: svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>') },
    { id: "adapter", label: "虚拟网卡与路由", icon: svg('<rect x="9" y="2.5" width="6" height="5" rx="1.2"/><rect x="2.5" y="16.5" width="6" height="5" rx="1.2"/><rect x="15.5" y="16.5" width="6" height="5" rx="1.2"/><path d="M12 7.5v4.5M5.5 16.5V14a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v2.5"/>') },
    { id: "dns", label: "DNS 与网络栈", icon: svg('<rect x="3" y="3.5" width="18" height="7" rx="2"/><rect x="3" y="13.5" width="18" height="7" rx="2"/><path d="M7 7h.01M7 17h.01"/>', 2) },
    { id: "connectivity", label: "连通性", icon: svg('<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><path d="M12 20h.01"/>', 2) },
  ];
  const catMap = Object.fromEntries(categories.map((c) => [c.id, c]));

  const statusText = { ok: "正常", warn: "警告", error: "错误" };
  const rank = { ok: 0, warn: 1, error: 2 };
  const norm = (s) => (s === "info" ? "ok" : s);

  const statusIcons = {
    ok: svg('<polyline points="20 6 9 17 4 12"/>', 2.6),
    warn: svg('<line x1="12" y1="7" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>', 2.6),
    error: svg('<line x1="17" y1="7" x2="7" y2="17"/><line x1="7" y1="7" x2="17" y2="17"/>', 2.6),
  };
  const chevron = svg('<polyline points="9 18 15 12 9 6"/>', 2.2);

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  // ---------- Theme ----------
  function initTheme() {
    const saved = localStorage.getItem("netmedic-theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.setAttribute("data-theme", saved || (prefersDark ? "dark" : "light"));
  }
  function toggleTheme() {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("netmedic-theme", next);
  }

  // ---------- Toast ----------
  function showToast(msg, type = "info") {
    const t = el("div", `toast toast-${type}`, msg);
    $("toastContainer").appendChild(t);
    setTimeout(() => t.remove(), 3400);
  }

  // ---------- Confirm dialog ----------
  function confirmDialog(title, message, okText = "删除") {
    return new Promise((resolve) => {
      $("confirmTitle").textContent = title;
      $("confirmMessage").textContent = message;
      $("confirmOk").textContent = okText;
      const dlg = $("confirmDialog");
      dlg.hidden = false;
      const done = (v) => {
        dlg.hidden = true;
        $("confirmOk").onclick = $("confirmCancel").onclick = dlg.onclick = null;
        document.removeEventListener("keydown", onKey);
        resolve(v);
      };
      const onKey = (e) => {
        if (e.key === "Escape") done(false);
        if (e.key === "Enter") done(true);
      };
      $("confirmOk").onclick = () => done(true);
      $("confirmCancel").onclick = () => done(false);
      dlg.onclick = (e) => { if (e.target === dlg) done(false); };
      document.addEventListener("keydown", onKey);
      $("confirmCancel").focus();
    });
  }

  // ---------- Logs (persisted) ----------
  function loadLogs() {
    try {
      const v = JSON.parse(localStorage.getItem(LOG_KEY) || "[]");
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  }
  function saveLogs() {
    try { localStorage.setItem(LOG_KEY, JSON.stringify(logs)); } catch { /* ignore quota */ }
  }
  function fmtTime(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, "0");
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }
  function appendLog(msg, level = "info") {
    logs.push({ t: Date.now(), level, msg });
    if (logs.length > LOG_MAX) logs = logs.slice(-LOG_MAX);
    saveLogs();
    renderLog();
  }
  function logsAsText() {
    return logs.map((l) => `[${fmtTime(l.t)}] ${l.msg}`).join("\n");
  }
  function renderLog() {
    $("logCount").textContent = logs.length;
    $("btnCopyLog").disabled = logs.length === 0;
    $("btnClearLog").disabled = logs.length === 0;

    const box = $("logContent");
    box.innerHTML = "";
    if (logs.length === 0) {
      box.appendChild(el("div", "log-empty", "暂无日志"));
      return;
    }
    const frag = document.createDocumentFragment();
    logs.forEach((l) => {
      const line = el("div", `log-line lvl-${l.level}`);
      line.appendChild(el("span", "log-time", fmtTime(l.t)));
      line.appendChild(el("span", "log-msg", l.msg));
      frag.appendChild(line);
    });
    box.appendChild(frag);
    box.scrollTop = box.scrollHeight;
  }
  async function clearLogs() {
    if (logs.length === 0) return;
    const ok = await confirmDialog("删除全部日志？", `将清空 ${logs.length} 条已保存的运行与修复记录，此操作无法恢复。`);
    if (!ok) return;
    logs = [];
    saveLogs();
    renderLog();
    showToast("日志已删除", "success");
  }

  // ---------- Busy state ----------
  function setBusy(state, label) {
    busy = state;
    $("btnScan").disabled = state;
    $("btnFixAll").disabled = state;
    $("btnScanText").textContent = state ? label || "检测中…" : "重新体检";
    const spin = $("btnScan").querySelector(".spin-target");
    if (spin) spin.classList.toggle("spinning", state);
    document.querySelectorAll(".js-fix").forEach((b) => (b.disabled = state));
  }

  // ---------- Diagnosis ----------
  async function init() {
    initTheme();
    renderLog();
    if (!api()) {
      $("envMeta").textContent = "预览模式";
      return;
    }
    try {
      const info = await api().GetAppInfo();
      if (info.version) currentVersion = info.version;
      if (info.os === "darwin") document.body.classList.add("is-macos");
      const osName = info.os === "darwin" ? "macOS" : info.os === "windows" ? "Windows" : info.os;
      $("envMeta").textContent = `${osName} ${info.arch} · v${info.version}`;
    } catch {
      $("envMeta").textContent = "";
    }
    await runScan();
    setTimeout(() => checkForUpdates(true), 1200);
  }

  let latestUpdate = null;
  let currentVersion = "67.1.5";
  let updateChecking = false;
  let updateInstalling = false;
  let updateError = "";

  async function checkForUpdates(silent = false) {
    if (!api() || !api().CheckForUpdate || updateChecking) return;
    updateChecking = true;
    updateError = "";
    if (activeCategory === "update") renderItems();
    if (!silent) showToast("正在检查更新…");
    try {
      const info = await api().CheckForUpdate();
      latestUpdate = info || null;
      if (info && info.currentVersion) currentVersion = info.currentVersion;
      if (info && info.hasUpdate) {
        $("updateTitle").textContent = `发现新版本 v${info.latestVersion}`;
        const firstLine = (info.notes || "").split("\n").map((s) => s.replace(/^[#*\-\s]+/, "").trim()).find(Boolean);
        $("updateDesc").textContent = firstLine || `当前版本 v${info.currentVersion}，点击一键更新并重启`;
        $("updateBanner").hidden = false;
        $("tabUpdateDot").hidden = false;
        appendLog(`检测到新版本 v${info.latestVersion}（当前 v${info.currentVersion}）`, "section");
      } else {
        $("tabUpdateDot").hidden = true;
        if (!silent) {
          const cur = (info && info.currentVersion) || currentVersion;
          showToast(`当前已是最新版本 v${cur}`, "success");
        }
      }
    } catch (err) {
      updateError = String(err || "检查更新失败，请检查网络连接");
      if (!silent) showToast("检查更新失败，请检查网络连接", "error");
    } finally {
      updateChecking = false;
      if (activeCategory === "update") renderItems();
    }
  }

  async function installUpdate() {
    if (!api() || !api().InstallUpdate || updateInstalling) return;
    updateInstalling = true;
    updateError = "";
    $("btnUpdateDownload").disabled = true;
    $("btnUpdateDownload").textContent = "正在更新…";
    if (activeCategory === "update") renderItems();
    appendLog("开始下载并安装新版本…", "section");
    showToast("正在下载更新包，完成后将自动重启…");
    try {
      if (latestUpdate && !latestUpdate.canInstall && latestUpdate.releaseUrl) {
        await api().OpenURL(latestUpdate.releaseUrl);
        return;
      }
      await api().InstallUpdate();
      appendLog("更新包已校验，正在重启 NetMedic…");
      showToast("更新包已校验，正在重启…");
    } catch (err) {
      updateError = String(err || "自动更新失败");
      appendLog(`自动更新失败：${updateError}`, "error");
      showToast("自动更新失败，可前往发布页手动下载", "error");
    } finally {
      updateInstalling = false;
      $("btnUpdateDownload").disabled = false;
      $("btnUpdateDownload").textContent = "一键更新";
      if (activeCategory === "update") renderItems();
    }
  }

  async function runScan() {
    if (busy || !api()) return;
    setBusy(true, "体检中…");
    appendLog("开始全面体检", "section");
    $("heroTitle").textContent = "正在排查网络环境";
    $("heroDesc").textContent = "检测系统代理端口、虚拟网卡路由、DNS 解析与直连连通性…";

    try {
      currentReport = await api().RunDiagnosis();
      const s = currentReport.stats;
      appendLog(`体检完成 · 健康分 ${currentReport.healthScore} · 错误 ${s.error} / 警告 ${s.warn} / 正常 ${s.ok + s.info}`,
        s.error > 0 ? "error" : s.warn > 0 ? "warn" : "success");
      (currentReport.items || []).forEach((it) => {
        const st = norm(it.status);
        if (st !== "ok") appendLog(`  [${statusText[st]}] ${it.title}：${it.summary}`, st);
      });
      renderReport(currentReport);
    } catch (err) {
      appendLog(`体检失败：${err}`, "error");
      showToast("诊断出错：" + err, "error");
    } finally {
      setBusy(false);
    }
  }

  function renderReport(report) {
    $("btnCopyReport").disabled = false;
    $("btnExportReport").disabled = false;

    const score = Math.max(0, Math.min(100, report.healthScore || 0));
    $("scoreValue").textContent = score;
    const ring = $("ringProgress");
    ring.style.strokeDashoffset = RING_C * (1 - score / 100);
    ring.setAttribute("class", "ring-progress " + (score >= 85 ? "score-good" : score >= 60 ? "score-warn" : "score-bad"));

    const s = report.stats;
    const state = s.error > 0 ? "error" : s.warn > 0 ? "warn" : "ok";
    $("heroCard").dataset.state = state;
    $("heroTitle").textContent =
      state === "error" ? `发现 ${s.error} 项网络异常` : state === "warn" ? `存在 ${s.warn} 项潜在隐患` : "网络状态良好";
    $("heroDesc").textContent = report.conclusion;

    const admin = $("adminBadge");
    admin.textContent = report.isAdmin ? "管理员" : "标准权限";
    admin.className = "badge " + (report.isAdmin ? "badge-ok" : "badge-neutral");

    $("statsBar").hidden = false;
    $("statError").textContent = s.error;
    $("statWarn").textContent = s.warn;
    $("statOK").textContent = s.ok + s.info;
    $("scanTime").textContent = new Date(report.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

    $("btnFixAll").hidden = !(report.items || []).some(
      (i) => i.autoFixable
    );

    renderItems();
  }

  // ---------- Help popover ----------
  let activePopover = null;
  let activeHelpBtn = null;

  function closeHelpPopover() {
    if (activePopover) activePopover.remove();
    if (activeHelpBtn) activeHelpBtn.classList.remove("active");
    activePopover = activeHelpBtn = null;
  }
  function toggleHelpPopover(btn, text) {
    const same = activeHelpBtn === btn;
    closeHelpPopover();
    if (same) return;
    const pop = el("div", "help-popover", text);
    document.body.appendChild(pop);
    const r = btn.getBoundingClientRect();
    const pr = pop.getBoundingClientRect();
    const left = Math.max(12, Math.min(window.innerWidth - pr.width - 12, r.left + r.width / 2 - pr.width / 2));
    let top = r.bottom + 8;
    if (top + pr.height > window.innerHeight - 12) top = r.top - pr.height - 8;
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;
    btn.classList.add("active");
    activePopover = pop;
    activeHelpBtn = btn;
  }
  document.addEventListener("click", (e) => {
    if (!activePopover) return;
    if (activePopover.contains(e.target) || (activeHelpBtn && activeHelpBtn.contains(e.target))) return;
    closeHelpPopover();
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeHelpPopover(); });
  window.addEventListener("scroll", closeHelpPopover, true);
  window.addEventListener("resize", closeHelpPopover);

  // ---------- Items ----------
  function selectCategory(cat) {
    activeCategory = cat;
    document.querySelectorAll(".seg-btn").forEach((t) => t.classList.toggle("active", t.dataset.cat === cat));
    $("logSection").hidden = cat !== "all";
    renderItems();
    if (cat === "update" && !latestUpdate && !updateChecking) {
      checkForUpdates(true);
    }
  }

  function renderUpdatePanel() {
    const group = el("div", "items-group");
    const panel = el("div", "update-panel");

    const head = el("div", "update-panel-head");
    const left = el("div");
    let title = `当前版本 v${currentVersion}`;
    let sub = "点击「检查更新」获取 GitHub 最新版本。";
    if (updateInstalling) {
      title = "正在下载并安装更新…";
      sub = "下载完成后将自动替换并重启 NetMedic，请稍候。";
    } else if (updateChecking) {
      title = "正在检查更新…";
      sub = `当前版本 v${currentVersion}，正在连接 GitHub Releases…`;
    } else if (latestUpdate && latestUpdate.hasUpdate) {
      title = `发现新版本 v${latestUpdate.latestVersion}`;
      sub = `当前版本 v${latestUpdate.currentVersion}，支持一键下载、自动替换并重启。`;
    } else if (latestUpdate && !latestUpdate.hasUpdate) {
      title = `已是最新版本 v${latestUpdate.currentVersion || currentVersion}`;
      sub = "无需更新。";
    } else if (updateError) {
      title = `当前版本 v${currentVersion}`;
      sub = `检查更新失败：${updateError}`;
    }
    left.appendChild(el("div", "update-panel-title", title));
    left.appendChild(el("div", "update-panel-sub", sub));
    head.appendChild(left);

    const actions = el("div", "update-panel-actions");
    const btnCheck = el("button", "btn btn-subtle btn-sm", updateChecking ? "检查中…" : "检查更新");
    btnCheck.type = "button";
    btnCheck.disabled = updateChecking || updateInstalling;
    btnCheck.addEventListener("click", () => checkForUpdates(false));
    actions.appendChild(btnCheck);

    if (latestUpdate && latestUpdate.hasUpdate) {
      const btnInstall = el("button", "btn btn-primary btn-sm", updateInstalling ? "正在更新…" : "一键更新并重启");
      btnInstall.type = "button";
      btnInstall.disabled = updateInstalling || updateChecking;
      btnInstall.addEventListener("click", installUpdate);
      actions.appendChild(btnInstall);
    }

    const releaseUrl = (latestUpdate && latestUpdate.releaseUrl) || "https://github.com/giornomarino/netmedic/releases/latest";
    const btnOpen = el("button", "btn btn-subtle btn-sm", "打开发布页");
    btnOpen.type = "button";
    btnOpen.addEventListener("click", () => { if (api()) api().OpenURL(releaseUrl); });
    actions.appendChild(btnOpen);

    head.appendChild(actions);
    panel.appendChild(head);

    if (updateError) {
      panel.appendChild(el("pre", "update-notes-box", updateError));
    } else if (latestUpdate && latestUpdate.notes) {
      panel.appendChild(el("pre", "update-notes-box", latestUpdate.notes));
    }

    group.appendChild(panel);
    return group;
  }

  function renderItems() {
    closeHelpPopover();
    const host = $("itemsList");
    host.innerHTML = "";
    if (activeCategory === "update") {
      host.appendChild(renderUpdatePanel());
      return;
    }
    const items = (currentReport && currentReport.items) || [];

    if (items.length === 0) {
      const g = el("div", "items-group");
      g.appendChild(el("div", "empty-state", "暂无检测项"));
      host.appendChild(g);
      return;
    }

    if (activeCategory === "all") {
      host.appendChild(renderOverview(items));
      return;
    }

    const filtered = items.filter((i) => i.category === activeCategory);
    const group = el("div", "items-group");
    if (filtered.length === 0) {
      group.appendChild(el("div", "empty-state", "当前分类下没有检测项"));
    } else {
      filtered.forEach((item) => group.appendChild(renderDetailRow(item)));
    }
    host.appendChild(group);
  }

  function renderOverview(items) {
    const grid = el("div", "overview-grid");
    categories.forEach((cat) => {
      const catItems = items.filter((i) => i.category === cat.id);
      if (catItems.length === 0) return;
      const worst = catItems.map((i) => norm(i.status)).reduce((a, b) => (rank[b] > rank[a] ? b : a), "ok");

      const tile = el("button", `ov-tile st-${worst}`);
      tile.type = "button";
      tile.title = `查看「${cat.label}」详情`;
      tile.addEventListener("click", () => selectCategory(cat.id));

      const head = el("div", "ov-head");
      const icon = el("div", "ov-icon");
      icon.innerHTML = cat.icon;
      head.appendChild(icon);
      head.appendChild(el("div", "ov-name", cat.label));
      head.appendChild(el("span", `badge badge-${worst}`, statusText[worst]));
      tile.appendChild(head);

      const ul = el("ul", "ov-items");
      catItems.forEach((it) => {
        const st = norm(it.status);
        const li = el("li");
        li.appendChild(el("span", `dot st-${st}`));
        li.appendChild(el("span", "ov-item-title", it.title));
        li.appendChild(el("span", `ov-item-status st-${st}`, statusText[st]));
        ul.appendChild(li);
      });
      tile.appendChild(ul);
      grid.appendChild(tile);
    });
    return grid;
  }

  function renderDetailRow(item) {
    const st = norm(item.status);
    const row = el("article", "check-row");

    const icon = el("div", `status-icon st-${st}`);
    icon.innerHTML = statusIcons[st];
    row.appendChild(icon);

    const body = el("div", "check-body");
    const head = el("div", "check-head");
    const titleGroup = el("div", "check-title-group");
    titleGroup.appendChild(el("div", "check-title", item.title));

    if (item.suggestion) {
      const help = el("button", "help-btn", "?");
      help.type = "button";
      help.setAttribute("aria-label", "说明");
      help.addEventListener("click", (e) => {
        e.stopPropagation();
        toggleHelpPopover(help, item.suggestion);
      });
      titleGroup.appendChild(help);
    }
    head.appendChild(titleGroup);

    if (item.fixable && item.fixId) {
      const fix = el("button", `btn btn-sm js-fix ${st === "error" ? "btn-danger" : "btn-subtle"}`, item.fixLabel || "修复");
      fix.disabled = busy;
      fix.addEventListener("click", () => runSingleFix(item.fixId, item.fixLabel));
      head.appendChild(fix);
    }
    body.appendChild(head);
    body.appendChild(el("p", "check-summary", item.summary));

    if (item.detail) {
      const footer = el("div", "check-footer");
      const toggle = el("button", "detail-toggle");
      toggle.innerHTML = `${chevron}<span>详情</span>`;
      const box = el("pre", "detail-box", item.detail);
      box.hidden = true;
      toggle.addEventListener("click", () => {
        box.hidden = !box.hidden;
        toggle.classList.toggle("open", !box.hidden);
        toggle.querySelector("span").textContent = box.hidden ? "详情" : "收起";
      });
      footer.appendChild(toggle);
      footer.appendChild(box);
      body.appendChild(footer);
    }

    row.appendChild(body);
    return row;
  }

  // ---------- Fixes ----------
  async function runSingleFix(fixID, label) {
    if (busy || !api()) return;
    setBusy(true, "读取待修复的配置…");
    try {
      const preview = await api().PrepareFix(fixID);
      const ok = await confirmDialog(label || "确认修复", preview, "执行修复");
      if (!ok) {
        setBusy(false);
        return;
      }
    } catch (err) {
      showToast(String(err), "error");
      setBusy(false);
      return;
    }
    setBusy(true, "修复中…");
    appendLog(`执行修复：${label || fixID}`, "section");
    try {
      const res = await api().ExecuteFix(fixID);
      if (res && res.backupPath) appendLog(`  修复前配置已保存：${res.backupPath}`);
      if (res && res.success) {
        appendLog(`  成功：${res.message}`, "success");
        showToast(res.message, "success");
      } else {
        appendLog(`  失败：${res ? res.message : "未知错误"}`, "error");
        showToast(res ? res.message : "修复失败", "error");
      }
    } catch (err) {
      appendLog(`  异常：${err}`, "error");
      showToast("修复失败：" + err, "error");
    }
    setBusy(false);
    await runScan();
  }

  async function runFixAll() {
    if (busy || !api()) return;
    setBusy(true, "修复中…");
    appendLog("执行一键修复", "section");
    try {
      const results = await api().FixAllSafe();
      if (!results || results.length === 0) {
        appendLog("  没有需要自动修复的项目");
        showToast("没有需要自动修复的项目");
      } else {
        results.forEach((r) => appendLog(`  ${r.success ? "成功" : "失败"}：${r.title || r.fixId} · ${r.message}`, r.success ? "success" : "error"));
        results.filter((r) => r.backupPath).forEach((r) => appendLog(`  修复前配置已保存：${r.backupPath}`));
        const okCount = results.filter((r) => r.success).length;
        showToast(`已完成 ${okCount}/${results.length} 项修复`, okCount > 0 ? "success" : "error");
      }
    } catch (err) {
      appendLog(`  一键修复失败：${err}`, "error");
      showToast("一键修复失败：" + err, "error");
    }
    setBusy(false);
    await runScan();
  }

  // ---------- Bindings ----------
  $("btnTheme").addEventListener("click", toggleTheme);
  $("btnScan").addEventListener("click", runScan);
  $("btnFixAll").addEventListener("click", runFixAll);

  $("btnCopyReport").addEventListener("click", async () => {
    if (!api()) return;
    try {
      await navigator.clipboard.writeText(await api().GetReportMarkdown());
      showToast("诊断报告已复制", "success");
    } catch (err) {
      showToast("复制失败：" + err, "error");
    }
  });

  $("btnExportReport").addEventListener("click", async () => {
    if (!api()) return;
    try {
      const path = await api().ExportReport($("includeRawReport").checked);
      if (path) {
        appendLog(`导出诊断报告：${path}`, "success");
        showToast("报告已保存", "success");
      }
    } catch (err) {
      showToast("导出失败：" + err, "error");
    }
  });

  $("categoryTabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (btn) selectCategory(btn.dataset.cat);
  });

  $("btnToggleLog").addEventListener("click", () => {
    const open = $("logPanel").classList.toggle("open");
    $("btnToggleLog").setAttribute("aria-expanded", String(open));
    if (open) $("logContent").scrollTop = $("logContent").scrollHeight;
  });

  $("btnCopyLog").addEventListener("click", async () => {
    if (logs.length === 0) return;
    try {
      await navigator.clipboard.writeText(logsAsText());
      showToast("日志已复制", "success");
    } catch (err) {
      showToast("复制失败：" + err, "error");
    }
  });

  $("btnClearLog").addEventListener("click", clearLogs);
  $("envMeta").addEventListener("click", () => checkForUpdates(false));
  $("btnUpdateDownload").addEventListener("click", () => {
    installUpdate();
  });
  $("btnUpdateNotes").addEventListener("click", () => {
    if (latestUpdate && api()) api().OpenURL(latestUpdate.releaseUrl);
  });
  $("btnUpdateDismiss").addEventListener("click", () => {
    $("updateBanner").hidden = true;
  });

  window.addEventListener("DOMContentLoaded", init);
})();
