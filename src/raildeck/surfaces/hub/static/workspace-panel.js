/**
 * Raildeck Workspace Panel ESM Island (Zero-Node, Zero-innerHTML, <=350 LOC).
 * File tree -> /api/workspace/{file,diff} + inline comment/whisper/reject composer
 * posting with X-Raildeck-Approve-Token to POST /api/workspace/comment.
 */

const TOKEN_KEY = "rdk_approve_token";
const THEME_KEY = "rdk_theme";
const HUNK_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") node.className = String(v);
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c !== null && c !== undefined) node.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

export function parseUnifiedDiff(diffText) {
  const rows = [];
  let curFile = "", oldLine = 0, newLine = 0;
  for (const raw of String(diffText || "").split(/\r?\n/)) {
    if (raw.startsWith("+++ ")) {
      curFile = raw.slice(4).replace(/^b\//, "").trim();
      rows.push({ kind: "meta", file: curFile, side: "new", line: 0, text: raw });
    } else if (raw.startsWith("diff --git ") || raw.startsWith("--- ") || raw.startsWith("index ")) {
      rows.push({ kind: "meta", file: curFile, side: "new", line: 0, text: raw });
    } else if (HUNK_RE.test(raw)) {
      const m = HUNK_RE.exec(raw);
      oldLine = Number(m[1]);
      newLine = Number(m[2]);
      rows.push({ kind: "hunk", file: curFile, side: "new", line: newLine, text: raw });
    } else if (raw.startsWith("+")) {
      rows.push({ kind: "add", file: curFile, side: "new", line: newLine++, text: raw.slice(1) });
    } else if (raw.startsWith("-")) {
      rows.push({ kind: "del", file: curFile, side: "old", line: oldLine++, text: raw.slice(1) });
    } else if (raw.startsWith(" ")) {
      rows.push({ kind: "ctx", file: curFile, side: "new", line: newLine++, text: raw.slice(1) });
      oldLine += 1;
    } else if (raw.length > 0) {
      rows.push({ kind: "meta", file: curFile, side: "new", line: 0, text: raw });
    }
  }
  return rows;
}

const getStored = (k, fb = "") => { try { return sessionStorage.getItem(k) || fb; } catch { return fb; } };
const setStored = (k, v) => { try { sessionStorage.setItem(k, v); } catch { /* restricted */ } };

export function initWorkspacePanel(root = document.getElementById("raildeck-workspace")) {
  if (!root) return null;
  const state = {
    runId: root.dataset.runId || "",
    csrfHint: root.dataset.csrfHint || "",
    activePath: "",
    mode: "diff",
    staged: false,
    diffText: "",
    fileData: null,
    comments: [],
    draft: null,
  };
  const byId = (id) => document.getElementById(id);
  const bootEl = byId("rdk-workspace-boot");
  if (bootEl?.textContent) {
    try {
      const boot = JSON.parse(bootEl.textContent);
      state.diffText = String(boot.diff_text || "");
      state.comments = Array.isArray(boot.comments) ? boot.comments : [];
    } catch { /* keep defaults */ }
  }

  const viewerEl = byId("ws-viewer");
  const pathTitleEl = byId("ws-active-path");
  const statusEl = byId("ws-status");
  const commentsListEl = byId("ws-comments-list");
  const approverModal = byId("approver-modal");

  const setStatus = (msg, isErr = false) => {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = isErr ? "pill pill-critical" : "pill pill-ok";
  };

  const authHeaders = (json = false) => {
    const hdrs = json ? { "Content-Type": "application/json" } : {};
    const token = getStored(TOKEN_KEY);
    if (token) hdrs["X-Raildeck-Approve-Token"] = token;
    if (state.csrfHint) hdrs["X-Raildeck-CSRF"] = state.csrfHint;
    return hdrs;
  };

  function wireThemeAndApprover() {
    const docEl = document.documentElement;
    const themeBtn = byId("theme-toggle");
    const applyTheme = (t) => {
      const light = t === "light";
      docEl.dataset.theme = light ? "light" : "dark";
      setStored(THEME_KEY, docEl.dataset.theme);
      if (themeBtn) {
        themeBtn.textContent = light ? "Dark" : "Light";
        themeBtn.setAttribute("aria-pressed", String(light));
      }
    };
    applyTheme(getStored(THEME_KEY, "dark"));
    themeBtn?.addEventListener("click", () => applyTheme(docEl.dataset.theme === "light" ? "dark" : "light"));

    byId("unlock-approver-btn")?.addEventListener("click", () => approverModal?.showModal());
    byId("close-approver-btn")?.addEventListener("click", () => approverModal?.close());
    const form = byId("approver-unlock-form"), msgEl = byId("approver-status");
    form?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      const res = await fetch("/api/approver-session", {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify({
          principal_id: String(fd.get("principal_id") || ""),
          secret: String(fd.get("secret") || ""),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.token) {
        setStored(TOKEN_KEY, String(data.token));
        if (msgEl) msgEl.textContent = "Approver unlocked (30m).";
        approverModal?.close();
        setStatus("Approver ready");
      } else if (msgEl) msgEl.textContent = String(data.error || `Unlock failed (${res.status})`);
    });
  }

  function renderSidebarComments() {
    if (!commentsListEl) return;
    commentsListEl.replaceChildren();
    if (!state.comments.length) {
      commentsListEl.append(el("p", { className: "muted", text: "No review comments yet." }));
      return;
    }
    for (const c of state.comments) {
      const cls = c.action === "whisper" ? "pill pill-tier" : c.action === "reject" ? "pill pill-critical" : "pill";
      commentsListEl.append(el("article", { className: "ws-comment-card", "data-comment-id": c.comment_id || "" },
        el("div", { className: "panel-head" },
          el("span", { className: "mono", text: `${c.file_path}:${c.line_number} (${c.side})` }),
          el("span", { className: cls, text: c.action || "comment" })),
        el("p", { text: c.body || "" }),
        el("span", { className: "muted mono", text: `by ${c.author || "reviewer"}` })));
    }
  }

  async function submitInlineComment(target, body, action) {
    if (!body.trim()) return;
    const res = await fetch("/api/workspace/comment", {
      method: "POST",
      headers: authHeaders(true),
      body: JSON.stringify({
        run_id: state.runId, file_path: target.file, line_number: target.line,
        side: target.side, quote: target.quote || "", body: body.trim(), action,
      }),
    });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      setStatus(String(out.error || "Approver token required"), true);
      approverModal?.showModal();
      return;
    }
    if (!res.ok) return setStatus(String(out.error || `Comment failed (${res.status})`), true);
    if (out.comment) state.comments.push(out.comment);
    state.draft = null;
    setStatus(action === "whisper" ? "Whisper sent to agent inbox" : "Comment saved");
    renderSidebarComments();
    renderViewer();
  }

  function buildComposer(target) {
    const textarea = el("textarea", {
      rows: "3", className: "ws-draft-input",
      placeholder: `Review ${target.file}:${target.line} (${target.side})...`,
      "aria-label": `Comment on line ${target.line}`,
    });
    const actionSel = el("select", { className: "ws-draft-action", "aria-label": "Review action" },
      el("option", { value: "comment", text: "Comment" }),
      el("option", { value: "whisper", text: "Whisper to Active Agent" }),
      el("option", { value: "reject", text: "Request Changes / Reject" }));
    return el("form", {
      className: "ws-inline-form",
      onSubmit: async (ev) => { ev.preventDefault(); await submitInlineComment(target, textarea.value, actionSel.value); },
    }, textarea, el("div", { className: "action-row" }, actionSel,
      el("button", { type: "submit", className: "btn btn-ok", text: "Post" }),
      el("button", { type: "button", className: "btn btn-ghost", text: "Cancel",
        onClick: () => { state.draft = null; renderViewer(); } })));
  }

  function appendLineNode(container, item) {
    const canComment = Boolean(item.file) && item.line > 0 && item.kind !== "meta" && item.kind !== "hunk";
    const sign = item.kind === "add" ? "+" : item.kind === "del" ? "-" : item.kind === "ctx" ? " " : "";
    const btn = canComment
      ? el("button", {
          type: "button", className: "ws-line-btn", title: `Comment on ${item.file}:${item.line}`,
          "aria-label": `Comment on line ${item.line}`, text: "+",
          onClick: () => { state.draft = { file: item.file, side: item.side, line: item.line, quote: item.text }; renderViewer(); },
        })
      : el("span", { className: "ws-line-pad", text: "" });
    container.append(el("div", { className: `ws-code-row ws-row-${item.kind}`, "data-line": String(item.line || "") },
      btn, el("span", { className: "ws-lnum mono", text: item.line > 0 ? String(item.line) : "" }),
      el("span", { className: "ws-sign mono", text: sign }), el("code", { className: "ws-code mono", text: item.text })));
    if (!canComment) return;
    for (const c of state.comments) {
      if (c.file_path === item.file && c.side === item.side && Number(c.line_number) === item.line) {
        container.append(el("div", { className: "ws-inline-comment" },
          el("strong", { className: "mono", text: `[${c.action}] ${c.author}: ` }), el("span", { text: c.body })));
      }
    }
    const d = state.draft;
    if (d && d.file === item.file && d.side === item.side && d.line === item.line) container.append(buildComposer(d));
  }

  function renderViewer() {
    if (!viewerEl) return;
    viewerEl.replaceChildren();
    if (pathTitleEl) pathTitleEl.textContent = state.activePath || (state.mode === "diff" ? "Working Tree Diff" : "Select a file");
    if (state.mode === "file") {
      if (!state.fileData) return viewerEl.append(el("p", { className: "muted", text: "Click a file in the tree to inspect." }));
      if (state.fileData.is_binary) return viewerEl.append(el("p", { className: "muted", text: `Binary file (${state.fileData.size} bytes).` }));
      String(state.fileData.content || "").split(/\r?\n/).forEach((text, idx) => {
        appendLineNode(viewerEl, { kind: "ctx", file: state.fileData.path, side: "new", line: idx + 1, text });
      });
      return;
    }
    const rows = parseUnifiedDiff(state.diffText);
    if (!rows.length) return viewerEl.append(el("p", { className: "muted", text: "No working-tree diff changes." }));
    for (const row of rows) appendLineNode(viewerEl, { ...row, file: row.file || state.activePath });
  }

  async function loadFile(relPath) {
    state.activePath = relPath; state.mode = "file"; setStatus(`Loading ${relPath}...`);
    const res = await fetch(`/api/workspace/file?path=${encodeURIComponent(relPath)}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return setStatus(String(data.error || `Failed (${res.status})`), true);
    state.fileData = data;
    setStatus(data.is_binary ? "Binary file" : `${data.path} (${data.size} B)`);
    renderViewer();
  }

  async function loadDiff(relPath = state.activePath) {
    state.mode = "diff";
    const qs = new URLSearchParams();
    if (state.staged) qs.set("staged", "true");
    if (relPath) qs.set("path", relPath);
    const res = await fetch(`/api/workspace/diff?${qs.toString()}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return setStatus(String(data.error || `Diff failed (${res.status})`), true);
    state.diffText = String(data.diff_text || "");
    setStatus(state.staged ? "Staged diff loaded" : "Working diff loaded");
    renderViewer();
  }

  root.querySelectorAll("[data-ws-file]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rel = btn.getAttribute("data-ws-file") || "";
      if (!rel) return;
      root.querySelectorAll("[data-ws-file]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      void loadFile(rel);
    });
  });

  byId("ws-mode-file")?.addEventListener("click", () => {
    if (state.activePath) void loadFile(state.activePath);
    else { state.mode = "file"; renderViewer(); }
  });
  byId("ws-mode-diff")?.addEventListener("click", () => void loadDiff(state.activePath));
  const stagedToggle = byId("ws-staged-toggle");
  stagedToggle?.addEventListener("change", () => { state.staged = Boolean(stagedToggle.checked); void loadDiff(state.activePath); });

  wireThemeAndApprover();
  renderSidebarComments();
  renderViewer();
  return state;
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => initWorkspacePanel());
  else initWorkspacePanel();
}
