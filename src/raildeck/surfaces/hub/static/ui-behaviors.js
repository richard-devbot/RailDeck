// Zero-Node vanilla ESM behaviors distilled from Apache-2.0 @ui-sdk/core patterns:
// Cmd+K palette, Escape/outside-click overlay dismiss + focus recovery, shortcuts, roving tabs,
// cross-tab localStorage theme sync, click-to-copy, mobile rail drawer & connection watch.
const THEME_KEY = "rdk_theme";
const APPROVE_KEY = "rdk_approve_token";
const overlayStack = [];

function isTypingTarget(el) {
  return Boolean(el instanceof Element && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable));
}

export function activeRunId() {
  const sp = new URLSearchParams(window.location.search).get("run_id");
  const raw = (sp || document.body?.dataset?.runId || "").trim();
  return raw && raw !== "none" ? raw : "";
}

export function withRunQuery(href, runId = activeRunId()) {
  if (!href || !runId || runId === "none" || href.includes("run_id=")) return href;
  const sep = href.includes("?") ? "&" : "?";
  return `${href}${sep}run_id=${encodeURIComponent(runId)}`;
}

export function getAuthHeaders() {
  const headers = { "Content-Type": "application/json" };
  try {
    const tok = sessionStorage.getItem(APPROVE_KEY);
    if (tok) headers["X-Raildeck-Approve-Token"] = tok;
  } catch (_) {}
  const csrf = document.querySelector('meta[name="rdk-csrf-hint"]')?.getAttribute("content") || document.body?.dataset?.csrfHint || "";
  if (csrf) headers["X-Raildeck-CSRF"] = csrf;
  return headers;
}

function readStoredTheme() {
  try {
    const val = localStorage.getItem(THEME_KEY) || sessionStorage.getItem(THEME_KEY);
    if (val === "light" || val === "dark") return val;
  } catch (_) {}
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

export function setTheme(mode, { persist = true } = {}) {
  const light = mode === "light";
  const next = light ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  if (persist) {
    try { localStorage.setItem(THEME_KEY, next); } catch (_) {}
    try { sessionStorage.setItem(THEME_KEY, next); } catch (_) {}
  }
  const btn = document.getElementById("theme-toggle");
  if (btn) {
    btn.textContent = light ? "Dark" : "Light";
    btn.setAttribute("aria-pressed", String(light));
    btn.setAttribute("data-ui-state", next);
  }
  return next;
}

export function createOverlayDismiss(overlayEl, options = {}) {
  const { onClose, returnFocusTo, backdropClose = true } = options;
  let opener = returnFocusTo || null;
  let open = false;
  const entry = {
    el: overlayEl,
    close() {
      if (!open) return;
      open = false;
      const idx = overlayStack.indexOf(entry);
      if (idx !== -1) overlayStack.splice(idx, 1);
      overlayEl.setAttribute("data-ui-state", "closed");
      if (overlayEl.tagName === "DIALOG" && overlayEl.open) overlayEl.close();
      else overlayEl.hidden = true;
      if (typeof onClose === "function") onClose();
      const target = returnFocusTo || opener;
      if (target && typeof target.focus === "function" && target.isConnected) target.focus();
    },
  };
  const onPointerDown = (ev) => {
    if (!open || !backdropClose) return;
    if (overlayEl.tagName === "DIALOG") {
      const r = overlayEl.getBoundingClientRect();
      if (ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom) entry.close();
    } else if (!overlayEl.contains(ev.target)) entry.close();
  };
  const onKeyDown = (ev) => {
    if (open && ev.key === "Escape" && overlayStack[overlayStack.length - 1] === entry) {
      ev.preventDefault();
      entry.close();
    }
  };
  const onCancel = (ev) => { ev.preventDefault(); entry.close(); };
  document.addEventListener("pointerdown", onPointerDown);
  document.addEventListener("keydown", onKeyDown);
  if (overlayEl.tagName === "DIALOG") overlayEl.addEventListener("cancel", onCancel);
  return {
    open(triggerEl) {
      if (open) return;
      opener = triggerEl || document.activeElement || returnFocusTo || null;
      open = true;
      overlayStack.push(entry);
      overlayEl.setAttribute("data-ui-state", "open");
      if (overlayEl.tagName === "DIALOG") {
        if (!overlayEl.open && typeof overlayEl.showModal === "function") overlayEl.showModal();
      } else overlayEl.hidden = false;
    },
    close: entry.close,
    isOpen: () => open,
    destroy() {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
      overlayEl.removeEventListener("cancel", onCancel);
      entry.close();
    },
  };
}

export function createShortcuts() {
  const entries = [];
  const onKeyDown = (ev) => {
    if (ev.defaultPrevented || ev.isComposing) return;
    const typing = isTypingTarget(ev.target);
    const hasOverlay = overlayStack.length > 0;
    const mod = ev.metaKey || ev.ctrlKey;
    const key = ev.key.toLowerCase();
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const it = entries[i];
      if (it.mod !== mod || it.key !== key) continue;
      if (!it.mod && (ev.altKey || ev.metaKey || ev.ctrlKey)) continue;
      if ((typing && !it.allowInInput && !it.mod) || (hasOverlay && !it.allowInOverlay)) continue;
      ev.preventDefault();
      it.handler(ev);
      return;
    }
  };
  document.addEventListener("keydown", onKeyDown);
  return {
    register(spec, handler, opts = {}) {
      const parts = String(spec).toLowerCase().split("+");
      const rec = {
        mod: parts.includes("mod") || parts.includes("cmd") || parts.includes("ctrl"),
        key: parts[parts.length - 1],
        handler,
        allowInInput: Boolean(opts.allowInInput),
        allowInOverlay: Boolean(opts.allowInOverlay),
      };
      entries.push(rec);
      return () => { const i = entries.indexOf(rec); if (i !== -1) entries.splice(i, 1); };
    },
    destroy() { entries.length = 0; document.removeEventListener("keydown", onKeyDown); },
  };
}

export function wireTabs(tablistEl, options = {}) {
  if (!tablistEl) return () => {};
  const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
  if (!tabs.length) return () => {};
  const tabKey = (tab) => tab.dataset.tab || tab.getAttribute("aria-controls") || tab.id || "";
  const syncUrl = options.syncUrl !== false;
  const activate = (target, focusTab, updateUrl) => {
    for (const tab of tabs) {
      const sel = tab === target;
      tab.setAttribute("aria-selected", String(sel));
      tab.setAttribute("tabindex", sel ? "0" : "-1");
      tab.setAttribute("data-ui-state", sel ? "active" : "inactive");
      const pane = tab.getAttribute("aria-controls") ? document.getElementById(tab.getAttribute("aria-controls")) : null;
      if (pane) { pane.hidden = !sel; pane.setAttribute("data-ui-state", sel ? "open" : "closed"); }
    }
    if (focusTab) target.focus();
    const key = tabKey(target);
    if (syncUrl && updateUrl && key && typeof window !== "undefined" && window.history?.replaceState) {
      try {
        const u = new URL(window.location.href);
        u.searchParams.set("tab", key);
        window.history.replaceState(null, "", `${u.pathname}${u.search}${u.hash}`);
      } catch (_) {}
    }
    if (typeof options.onSelect === "function") options.onSelect(key, target);
  };
  let initial = null;
  if (syncUrl && typeof window !== "undefined") {
    const qTab = new URLSearchParams(window.location.search).get("tab") || window.location.hash.replace(/^#/, "");
    if (qTab) initial = tabs.find((t) => tabKey(t) === qTab || t.id === qTab || t.getAttribute("aria-controls") === qTab) || null;
  }
  activate(initial || tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0], false, false);
  const onClick = (ev) => {
    const tab = ev.target instanceof Element ? ev.target.closest('[role="tab"]') : null;
    if (tab && tabs.includes(tab)) activate(tab, false, true);
  };
  const onKeyDown = (ev) => {
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    const map = { ArrowRight: (idx + 1) % tabs.length, ArrowLeft: (idx - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 };
    if (!(ev.key in map)) return;
    ev.preventDefault();
    activate(tabs[map[ev.key]], true, true);
  };
  tablistEl.addEventListener("click", onClick);
  tablistEl.addEventListener("keydown", onKeyDown);
  return () => { tablistEl.removeEventListener("click", onClick); tablistEl.removeEventListener("keydown", onKeyDown); };
}

export function wireCommandPalette(dialogEl, options = {}) {
  if (!dialogEl) return null;
  const input = dialogEl.querySelector("#rdk-cmdk-input");
  const list = dialogEl.querySelector("#rdk-cmdk-list");
  if (!input || !list) return null;
  const allItems = () => Array.from(list.querySelectorAll("[data-cmdk-item]"));
  const visibleItems = () => allItems().filter((el) => !el.hidden);
  let activeIdx = 0;
  const dismiss = createOverlayDismiss(dialogEl, { returnFocusTo: options.triggerEl || null });
  const highlight = (nextIdx) => {
    const items = visibleItems();
    if (!items.length) return;
    activeIdx = ((nextIdx % items.length) + items.length) % items.length;
    items.forEach((el, i) => {
      el.setAttribute("data-ui-state", i === activeIdx ? "highlighted" : "idle");
      el.setAttribute("aria-selected", String(i === activeIdx));
    });
  };
  const filter = (q) => {
    const needle = String(q || "").trim().toLowerCase();
    for (const it of allItems()) {
      it.hidden = Boolean(needle && !(it.dataset.cmdkSearch || it.textContent || "").toLowerCase().includes(needle));
    }
    highlight(0);
  };
  const execute = (item) => {
    if (!item) return;
    dismiss.close();
    const { cmdkHref: href = "", cmdkAction: action = "" } = item.dataset;
    if (typeof options.onSelect === "function") options.onSelect({ href, action, item });
    if (href) window.location.href = withRunQuery(href);
    else if (action === "theme") setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    else if (action === "unlock") document.getElementById("approver-modal")?.showModal?.();
    else if (action === "os-decisions") window.dispatchEvent(new CustomEvent("rdk:open-os-drawer", { detail: { section: "decisions" } }));
    else if (action === "os-guardrails") window.dispatchEvent(new CustomEvent("rdk:open-os-drawer", { detail: { section: "guardrails" } }));
  };
  input.addEventListener("input", () => filter(input.value));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") { ev.preventDefault(); highlight(activeIdx + 1); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); highlight(activeIdx - 1); }
    else if (ev.key === "Enter") { ev.preventDefault(); execute(visibleItems()[activeIdx]); }
  });
  list.addEventListener("click", (ev) => {
    const item = ev.target instanceof Element ? ev.target.closest("[data-cmdk-item]") : null;
    if (item) { ev.preventDefault(); execute(item); }
  });
  return {
    open(triggerEl) { input.value = ""; filter(""); dismiss.open(triggerEl); input.focus(); },
    close: dismiss.close,
  };
}

function wireCopyHelper() {
  document.addEventListener("click", async (ev) => {
    const btn = ev.target instanceof Element ? ev.target.closest("[data-copy-text]") : null;
    if (!btn) return;
    const text = btn.getAttribute("data-copy-text") || "";
    if (!text) return;
    const prev = btn.textContent || "Copy";
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
      window.setTimeout(() => { btn.textContent = prev; }, 1400);
    } catch (_) {
      btn.textContent = "Copy failed";
      window.setTimeout(() => { btn.textContent = prev; }, 1400);
    }
  });
}

function wireMobileRail() {
  const btn = document.getElementById("rdk-rail-toggle");
  const rail = document.getElementById("rdk-nav-rail");
  if (!btn || !rail) return;
  const setOpen = (isOpen) => {
    rail.dataset.mobileOpen = isOpen ? "true" : "false";
    btn.setAttribute("aria-expanded", String(isOpen));
    if (!isOpen && document.activeElement && rail.contains(document.activeElement)) btn.focus();
  };
  btn.addEventListener("click", () => setOpen(rail.dataset.mobileOpen !== "true"));
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && rail.dataset.mobileOpen === "true") setOpen(false); });
  document.addEventListener("pointerdown", (ev) => {
    if (rail.dataset.mobileOpen === "true" && !rail.contains(ev.target) && !btn.contains(ev.target)) setOpen(false);
  });
}

function wirePipOverlay() {
  const modal = document.getElementById("pip-expand-modal");
  if (!modal || modal.dataset.uiOverlay) return;
  modal.dataset.uiOverlay = "wired";
  const ctrl = createOverlayDismiss(modal);
  const closeBtn = document.getElementById("pip-modal-close");
  if (closeBtn) closeBtn.addEventListener("click", () => ctrl.close());
  document.addEventListener("click", (ev) => {
    const btn = ev.target instanceof Element ? ev.target.closest("[data-pip-expand]") : null;
    if (!btn) return;
    const mImg = document.getElementById("pip-modal-img");
    if (mImg) {
      const src = btn.dataset.frameSrc || "";
      mImg.hidden = !src;
      if (src) mImg.src = src;
    }
    ctrl.open(btn);
  }, true);
}

function wireConnectionMonitor(in3d) {
  if (in3d || window.__rdkLiveWsActive || document.getElementById("studio-2d") || window.location.pathname === "/") return;
  if (typeof WebSocket === "undefined") return;
  const root = document.getElementById("raildeck-app");
  if (!root) return;
  let ws = null, retryTimer = null, attempt = 0;
  const setConn = (connected, why) => {
    root.dataset.connection = connected ? "connected" : "disconnected";
    root.dataset.frozen = connected ? "false" : "true";
    const statusEl = document.getElementById("connection-status");
    if (statusEl) {
      statusEl.textContent = connected ? "Connected" : `Disconnected (${why || "offline"})`;
      statusEl.classList.toggle("pill-ok", connected);
      statusEl.classList.toggle("pill-critical", !connected);
    }
    const bannerTxt = document.getElementById("freeze-banner-text");
    if (bannerTxt && !connected) bannerTxt.textContent = `Connection lost (${why || "offline"}) — Hub server unreachable.`;
  };
  const connect = () => {
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    const rid = activeRunId();
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = rid ? `${proto}//${location.host}/ws/events?run_id=${encodeURIComponent(rid)}` : `${proto}//${location.host}/ws/events`;
    try { ws = new WebSocket(url); } catch (_) { setConn(false, "offline"); return; }
    ws.onopen = () => { attempt = 0; setConn(true, ""); };
    ws.onerror = () => setConn(false, "error");
    ws.onclose = () => {
      setConn(false, "closed");
      const delay = Math.min(10000, 1500 * (2 ** Math.min(attempt, 4)));
      attempt += 1;
      retryTimer = setTimeout(connect, delay);
    };
  };
  document.getElementById("freeze-retry-btn")?.addEventListener("click", () => {
    attempt = 0;
    try { ws?.close(); } catch (_) {}
    connect();
  });
  connect();
}

export function initHubChrome() {
  if (window.__rdkChromeWired) return;
  window.__rdkChromeWired = true;
  setTheme(readStoredTheme(), { persist: false });
  window.addEventListener("storage", (ev) => {
    if (ev.key === THEME_KEY && (ev.newValue === "light" || ev.newValue === "dark")) {
      setTheme(ev.newValue, { persist: false });
    }
  });
  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn && !themeBtn.onclick) themeBtn.addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"));
  const runSel = document.getElementById("run-selector");
  if (runSel && !runSel.onchange) runSel.addEventListener("change", () => {
    if (!runSel.value) return;
    const u = new URL(window.location.href);
    u.searchParams.set("run_id", runSel.value);
    window.location.href = `${u.pathname}${u.search}${u.hash}`;
  });
  document.querySelectorAll('[role="tablist"]').forEach((tl) => wireTabs(tl));
  wireCopyHelper();
  wireMobileRail();
  wirePipOverlay();
  const cmdkTrigger = document.getElementById("cmdk-trigger");
  const palette = wireCommandPalette(document.getElementById("rdk-cmdk-dialog"), { triggerEl: cmdkTrigger });
  if (cmdkTrigger && palette) cmdkTrigger.addEventListener("click", () => palette.open(cmdkTrigger));
  const modal = document.getElementById("approver-modal");
  const unlockBtn = document.getElementById("unlock-approver-btn");
  const unlockForm = document.getElementById("approver-unlock-form");
  if (modal && !modal.dataset.uiOverlay) {
    modal.dataset.uiOverlay = "wired";
    const ctrl = createOverlayDismiss(modal, { returnFocusTo: unlockBtn });
    if (unlockBtn && !unlockBtn.onclick) unlockBtn.addEventListener("click", () => ctrl.open(unlockBtn));
    const closeBtn = document.getElementById("close-approver-btn");
    if (closeBtn && !closeBtn.onclick) closeBtn.addEventListener("click", () => ctrl.close());
    if (unlockForm && !unlockForm.onsubmit) {
      unlockForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const fd = new FormData(unlockForm);
        const res = await fetch("/api/approver-session", {
          method: "POST",
          headers: getAuthHeaders(),
          body: JSON.stringify({ principal_id: String(fd.get("principal_id") || ""), secret: String(fd.get("secret") || "") }),
        });
        const data = await res.json().catch(() => ({}));
        const st = document.getElementById("approver-status");
        if (res.ok && data.token) {
          try { sessionStorage.setItem(APPROVE_KEY, String(data.token)); } catch (_) {}
          if (st) st.textContent = "Approver session unlocked (30m).";
          ctrl.close();
        } else if (st) st.textContent = `Unlock failed (${res.status}): ${data.error || "denied"}`;
      });
    }
  }
  const sc = createShortcuts();
  const in3d = window.location.pathname === "/studio3d" || Boolean(document.getElementById("studio3d-canvas"));
  if (palette) sc.register("mod+k", () => palette.open(cmdkTrigger), { allowInInput: true, allowInOverlay: true });
  const nav = { "1": "/", "2": "/inbox", "3": "/agents", "4": "/workspace", "5": "/audit", "6": "/spend", "7": "/evals" };
  Object.entries(nav).forEach(([k, href]) => {
    if (in3d && ["1", "2", "3", "4"].includes(k)) return;
    sc.register(k, () => { if (window.location.pathname !== href) window.location.href = withRunQuery(href); });
  });
  if (!in3d) sc.register("t", () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"));
  sc.register("v", () => {
    const s3d = document.getElementById("studio3d-toggle");
    if (window.location.pathname === "/studio3d") window.location.href = withRunQuery("/");
    else if (s3d?.getAttribute("href")) window.location.href = withRunQuery(s3d.getAttribute("href"));
  });
  sc.register("/", () => {
    const target = document.getElementById("whisper-body") || document.getElementById("agent-filter-input");
    if (target) target.focus();
    else if (palette) palette.open(cmdkTrigger);
  });
  wireConnectionMonitor(in3d);
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initHubChrome);
  else initHubChrome();
}
