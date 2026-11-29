// Zero-Node vanilla ESM behaviors distilled from Apache-2.0 @ui-sdk/core patterns:
// Cmd+K palette, Escape/outside-click overlay dismiss + focus recovery, shortcuts, roving tabs.
const THEME_KEY = "rdk_theme";
const APPROVE_KEY = "rdk_approve_token";
const overlayStack = [];

function isTypingTarget(el) {
  return Boolean(el instanceof Element && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable));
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

export function setTheme(mode) {
  const light = mode === "light";
  const next = light ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { sessionStorage.setItem(THEME_KEY, next); } catch (_) {}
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
  const activate = (target, focusTab) => {
    for (const tab of tabs) {
      const sel = tab === target;
      tab.setAttribute("aria-selected", String(sel));
      tab.setAttribute("tabindex", sel ? "0" : "-1");
      tab.setAttribute("data-ui-state", sel ? "active" : "inactive");
      const pane = tab.getAttribute("aria-controls") ? document.getElementById(tab.getAttribute("aria-controls")) : null;
      if (pane) { pane.hidden = !sel; pane.setAttribute("data-ui-state", sel ? "open" : "closed"); }
    }
    if (focusTab) target.focus();
    if (typeof options.onSelect === "function") options.onSelect(target.dataset.tab || target.id, target);
  };
  activate(tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0], false);
  const onClick = (ev) => {
    const tab = ev.target instanceof Element ? ev.target.closest('[role="tab"]') : null;
    if (tab && tabs.includes(tab)) activate(tab, false);
  };
  const onKeyDown = (ev) => {
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    const map = { ArrowRight: (idx + 1) % tabs.length, ArrowLeft: (idx - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 };
    if (!(ev.key in map)) return;
    ev.preventDefault();
    activate(tabs[map[ev.key]], true);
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
    if (href) window.location.href = href;
    else if (action === "theme") setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    else if (action === "unlock") document.getElementById("approver-modal")?.showModal?.();
  };
  input.addEventListener("input", () => filter(input.value));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") { ev.preventDefault(); highlight(activeIdx + 1); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); highlight(activeIdx - 1); }
    else if (ev.key === "Enter") { ev.preventDefault(); execute(visibleItems()[activeIdx]); }
  });
  list.addEventListener("click", (ev) => {
    const item = ev.target instanceof Element ? ev.target.closest("[data-cmdk-item]") : null;
    if (item) execute(item);
  });
  return {
    open(triggerEl) { input.value = ""; filter(""); dismiss.open(triggerEl); input.focus(); },
    close: dismiss.close,
  };
}

export function initHubChrome() {
  if (window.__rdkChromeWired) return;
  window.__rdkChromeWired = true;
  try { setTheme(sessionStorage.getItem(THEME_KEY) || "dark"); } catch (_) { setTheme("dark"); }
  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn && !themeBtn.onclick) themeBtn.addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"));
  const runSel = document.getElementById("run-selector");
  if (runSel && !runSel.onchange) runSel.addEventListener("change", () => {
    if (runSel.value) window.location.href = `${window.location.pathname || "/"}?run_id=${encodeURIComponent(runSel.value)}`;
  });
  document.querySelectorAll('[role="tablist"]').forEach((tl) => wireTabs(tl));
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
  const nav = { "1": "/", "2": "/agents", "3": "/decisions", "4": "/workspace", "5": "/timeline", "6": "/arena", "7": "/pip", "8": "/security", "9": "/ops" };
  Object.entries(nav).forEach(([k, href]) => {
    if (in3d && ["1", "2", "3", "4"].includes(k)) return;
    sc.register(k, () => { if (window.location.pathname !== href) window.location.href = href; });
  });
  if (!in3d) sc.register("t", () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"));
  sc.register("v", () => {
    const s3d = document.getElementById("studio3d-toggle");
    if (window.location.pathname === "/studio3d") window.location.href = "/";
    else if (s3d?.getAttribute("href")) window.location.href = s3d.getAttribute("href");
  });
  sc.register("/", () => {
    const target = document.getElementById("whisper-body") || document.getElementById("agent-filter-input");
    if (target) target.focus();
    else if (palette) palette.open(cmdkTrigger);
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initHubChrome);
  else initHubChrome();
}
