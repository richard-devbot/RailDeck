/**
 * Raildeck Workspace IDE Panel ESM Island (Zero-Node, textContent only, <=350 LOC).
 * Hydrates /api/workspace/{tree,file,diff} + /api/guard, git status markers,
 * commit selector, clean-tree fallback preview, and auto-collapsed review drawer.
 */
import { getAuthHeaders } from "/static/ui-behaviors.js";

const TOKEN_KEY = "rdk_approve_token";
const HUNK_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") node.className = String(v);
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const c of children) if (c !== null && c !== undefined) node.append(typeof c === "string" ? document.createTextNode(c) : c);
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
      oldLine = Number(m[1]); newLine = Number(m[2]);
      rows.push({ kind: "hunk", file: curFile, side: "new", line: newLine, text: raw });
    } else if (raw.startsWith("+")) rows.push({ kind: "add", file: curFile, side: "new", line: newLine++, text: raw.slice(1) });
    else if (raw.startsWith("-")) rows.push({ kind: "del", file: curFile, side: "old", line: oldLine++, text: raw.slice(1) });
    else if (raw.startsWith(" ")) { rows.push({ kind: "ctx", file: curFile, side: "new", line: newLine++, text: raw.slice(1) }); oldLine += 1; }
    else if (raw.length > 0) rows.push({ kind: "meta", file: curFile, side: "new", line: 0, text: raw });
  }
  return rows;
}

function gitCode(raw) {
  const s = String(raw || "").trim();
  if (s === "??" || s.includes("?")) return ["?", "ws-git-U"];
  if (s.includes("D")) return ["D", "ws-git-D"];
  return s.includes("A") ? ["A", "ws-git-A"] : ["M", "ws-git-M"];
}

const getStored = (k, fb = "") => { try { return sessionStorage.getItem(k) || fb; } catch { return fb; } };

export function initWorkspacePanel(root = document.getElementById("raildeck-workspace")) {
  if (!root) return null;
  const rawRid = (root.dataset.runId || "").trim();
  const state = {
    runId: rawRid && rawRid !== "none" ? rawRid : "",
    csrfHint: document.querySelector('meta[name="rdk-csrf-hint"]')?.getAttribute("content")
      || document.body?.dataset?.csrfHint || root.dataset.csrfHint || "",
    activePath: "", mode: "diff", staged: false, changedOnly: false,
    diffText: "", fileData: null, comments: [], draft: null,
    entries: [], gitStatus: new Map(), branch: "", commits: [], selectedCommit: null, drawerCollapsed: true,
  };
  const byId = (id) => document.getElementById(id);
  try {
    const boot = JSON.parse(byId("rdk-workspace-boot")?.textContent || "{}");
    state.diffText = String(boot.diff_text || "");
    state.comments = Array.isArray(boot.comments) ? boot.comments : [];
    state.entries = Array.isArray(boot.entries) ? boot.entries : [];
    state.drawerCollapsed = state.comments.length === 0;
  } catch { /* keep defaults */ }

  const viewerEl = byId("ws-viewer"), pathTitleEl = byId("ws-active-path"), statusEl = byId("ws-status");
  const commentsListEl = byId("ws-comments-list"), drawerEl = byId("ws-comments-drawer"), approverModal = byId("approver-modal");

  const setStatus = (msg, isErr = false) => {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = isErr ? "pill pill-critical t-xs" : "pill pill-ok t-xs";
  };

  const setDrawerCollapsed = (collapsed) => {
    state.drawerCollapsed = Boolean(collapsed);
    if (drawerEl) drawerEl.dataset.collapsed = state.drawerCollapsed ? "true" : "false";
    const exp = String(!state.drawerCollapsed);
    byId("ws-comments-toggle")?.setAttribute("aria-expanded", exp);
    byId("ws-comments-rail-btn")?.setAttribute("aria-expanded", exp);
  };

  const authHeaders = (json = false) => {
    const hdrs = getAuthHeaders();
    if (!json) delete hdrs["Content-Type"];
    if (!hdrs["X-Raildeck-Approve-Token"]) { const t = getStored(TOKEN_KEY); if (t) hdrs["X-Raildeck-Approve-Token"] = t; }
    if (!hdrs["X-Raildeck-CSRF"]) {
      const c = document.querySelector('meta[name="rdk-csrf-hint"]')?.getAttribute("content")
        || document.body?.dataset?.csrfHint || state.csrfHint || root.dataset.csrfHint || "";
      if (c) hdrs["X-Raildeck-CSRF"] = c;
    }
    return hdrs;
  };

  function applyHeadGuard(hg, latest = null) {
    const badgeEl = byId("ws-guard-badge"), detEl = byId("ws-guard-detail");
    if (!badgeEl) return;
    const status = String(hg?.status || (latest ? (latest.verified ? (latest.matches_workspace_head ? (latest.self_signed_only ? "self_signed_head" : "verified_head") : "stale") : "invalid") : "no_receipt"));
    const sha7 = String(hg?.latest_commit_sha || latest?.commit_sha || "").slice(0, 7);
    const labelMap = {
      verified_head: [`PR Guard: Verified @ ${sha7 || "HEAD"}`, "pill badge pill-ok badge-ok t-xs"],
      self_signed_head: [`PR Guard: Self-Signed @ ${sha7 || "HEAD"}`, "pill badge pill-warn badge-warn t-xs"],
      stale: [`PR Guard: Stale (${sha7 || "?"} != HEAD)`, "pill badge pill-warn badge-warn t-xs"],
      invalid: [`PR Guard: Unverified @ ${sha7 || "?"}`, "pill badge pill-critical badge-critical t-xs"],
      no_receipt: ["PR Guard: No receipt", "pill badge badge-neutral t-xs"],
    };
    const [txt, cls] = labelMap[status] || [String(hg?.label || "PR Guard: No receipt"), "pill badge badge-neutral t-xs"];
    badgeEl.textContent = txt; badgeEl.className = cls; badgeEl.dataset.guardStatus = status;
    if (detEl && hg?.workspace_head) detEl.textContent = `HEAD ${String(hg.workspace_head).slice(0, 7)}`;
  }

  function renderSidebarComments() {
    const n = state.comments.length;
    if (byId("ws-comments-count")) byId("ws-comments-count").textContent = String(n);
    if (byId("ws-comments-toggle")) byId("ws-comments-toggle").textContent = `Comments (${n})`;
    if (byId("ws-comments-rail-btn")) byId("ws-comments-rail-btn").textContent = `Comments (${n})`;
    if (!commentsListEl) return;
    commentsListEl.replaceChildren();
    if (!n) return commentsListEl.append(el("p", { className: "muted t-xs", text: "No review comments yet. Click + on any line." }));
    for (const c of state.comments) {
      const cls = c.action === "whisper" ? "pill pill-tier t-xs" : c.action === "reject" ? "pill pill-critical t-xs" : "pill t-xs";
      commentsListEl.append(el("article", { className: "ws-comment-card", "data-comment-id": c.comment_id || "" },
        el("div", { className: "panel-head" },
          el("span", { className: "mono t-xs", translate: "no", text: `${c.file_path}:${c.line_number} (${c.side})` }),
          el("span", { className: cls, text: c.action || "comment" })),
        el("p", { className: "t-sm", text: c.body || "" }),
        el("span", { className: "muted mono t-xs", text: `by ${c.author || "reviewer"}` })));
    }
  }

  async function submitInlineComment(target, body, action) {
    if (!body.trim()) return;
    const res = await fetch("/api/workspace/comment", {
      method: "POST", headers: authHeaders(true),
      body: JSON.stringify({ run_id: state.runId, file_path: target.file, line_number: target.line, side: target.side, quote: target.quote || "", body: body.trim(), action }),
    });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) { setStatus(String(out.error || "Approver token required"), true); approverModal?.showModal(); return; }
    if (!res.ok) return setStatus(String(out.error || `Comment failed (${res.status})`), true);
    if (out.comment) state.comments.push(out.comment);
    state.draft = null; setDrawerCollapsed(false);
    setStatus(action === "whisper" ? "Whisper sent to agent inbox" : "Comment saved");
    renderSidebarComments(); renderViewer();
  }

  function buildComposer(target) {
    const textarea = el("textarea", { rows: "3", className: "ws-draft-input", placeholder: `Review ${target.file}:${target.line} (${target.side})...`, "aria-label": `Comment on line ${target.line}` });
    const actionSel = el("select", { className: "ws-draft-action", "aria-label": "Review action" },
      el("option", { value: "comment", text: "Comment" }),
      el("option", { value: "whisper", text: "Whisper to Active Agent" }),
      el("option", { value: "reject", text: "Request Changes / Reject" }));
    return el("form", { className: "ws-inline-form", onSubmit: async (ev) => { ev.preventDefault(); await submitInlineComment(target, textarea.value, actionSel.value); } },
      textarea, el("div", { className: "action-row" }, actionSel,
        el("button", { type: "submit", className: "btn btn-ok", text: "Post" }),
        el("button", { type: "button", className: "btn btn-ghost", text: "Cancel", onClick: () => { state.draft = null; renderViewer(); } })));
  }

  function appendLineNode(container, item) {
    const canComment = Boolean(item.file) && item.line > 0 && item.kind !== "meta" && item.kind !== "hunk";
    const sign = item.kind === "add" ? "+" : item.kind === "del" ? "-" : item.kind === "ctx" ? " " : "";
    const btn = canComment
      ? el("button", { type: "button", className: "ws-line-btn", title: `Comment on ${item.file}:${item.line}`, "aria-label": `Comment on line ${item.line}`, text: "+",
          onClick: () => { state.draft = { file: item.file, side: item.side, line: item.line, quote: item.text }; renderViewer(); } })
      : el("span", { className: "ws-line-pad", text: "" });
    container.append(el("div", { className: `ws-code-row ws-row-${item.kind}`, "data-line": String(item.line || "") },
      btn, el("span", { className: "ws-lnum mono", text: item.line > 0 ? String(item.line) : "" }),
      el("span", { className: "ws-sign mono", text: sign }), el("code", { className: "ws-code mono", text: item.text })));
    if (!canComment) return;
    for (const c of state.comments) {
      if (c.file_path === item.file && c.side === item.side && Number(c.line_number) === item.line) {
        container.append(el("div", { className: "ws-inline-comment" }, el("strong", { className: "mono", text: `[${c.action}] ${c.author}: ` }), el("span", { text: c.body })));
      }
    }
    const d = state.draft;
    if (d && d.file === item.file && d.side === item.side && d.line === item.line) container.append(buildComposer(d));
  }

  function renderFileLines(fileObj) {
    if (fileObj.is_binary) return viewerEl.append(el("p", { className: "muted", style: "padding:12px", text: `Binary file (${fileObj.size} bytes).` }));
    String(fileObj.content || "").split(/\r?\n/).forEach((text, idx) => appendLineNode(viewerEl, { kind: "ctx", file: fileObj.path, side: "new", line: idx + 1, text }));
  }

  function renderViewer() {
    if (!viewerEl) return;
    viewerEl.replaceChildren();
    if (state.selectedCommit) {
      const c = state.selectedCommit;
      if (pathTitleEl) pathTitleEl.textContent = `Commit ${c.short_sha || c.sha?.slice(0, 7) || ""}`;
      viewerEl.append(el("div", { className: "ws-clean-banner" },
        el("strong", { className: "t-sm", text: c.subject || "(no subject)" }),
        el("span", { className: "mono t-xs muted", translate: "no", text: `${c.sha || ""} · ${c.author || ""} · ${c.authored_at || ""}` }),
        el("button", { type: "button", className: "btn t-xs", text: "Back to Working Tree",
          onClick: () => { state.selectedCommit = null; if (byId("ws-commits-select")) byId("ws-commits-select").value = ""; renderViewer(); } })));
      if (state.fileData) renderFileLines(state.fileData);
      return;
    }
    if (pathTitleEl) pathTitleEl.textContent = state.activePath || (state.mode === "diff" ? "Working Tree Diff" : "Select a file");
    if (state.mode === "file") {
      if (!state.fileData) return viewerEl.append(el("p", { className: "muted", style: "padding:12px", text: "Click a file in the explorer to inspect." }));
      return renderFileLines(state.fileData);
    }
    const rows = parseUnifiedDiff(state.diffText);
    if (!rows.length) {
      const top = state.commits[0];
      viewerEl.append(el("div", { className: "ws-clean-banner" },
        el("strong", { className: "t-sm", text: `Clean working tree${state.branch ? ` on ${state.branch}` : ""}` }),
        el("span", { className: "muted t-xs", text: top ? `Latest commit ${top.short_sha}: ${top.subject} (${top.author})` : "No uncommitted changes in working tree." })));
      if (state.fileData) renderFileLines(state.fileData);
      return;
    }
    for (const row of rows) appendLineNode(viewerEl, { ...row, file: row.file || state.activePath });
  }

  function renderTree() {
    const treeEl = byId("ws-tree");
    if (!treeEl) return;
    const list = state.changedOnly ? state.entries.filter((e) => !e.is_dir && state.gitStatus.has(e.path)) : state.entries;
    if (byId("ws-file-count")) byId("ws-file-count").textContent = String(list.length);
    treeEl.replaceChildren();
    if (!list.length) return treeEl.append(el("p", { className: "muted t-xs", style: "padding:6px", text: state.changedOnly ? "No changed files." : "Workspace is empty." }));
    for (const entry of list) {
      const p = String(entry.path || ""), pad = `padding-left:${8 + (p.split("/").length - 1) * 10}px`;
      if (entry.is_dir) {
        treeEl.append(el("div", { className: "ws-tree-item ws-tree-dir", role: "treeitem", "aria-expanded": "true", style: pad, "data-ws-dir": p },
          el("span", { className: "ws-tree-name", text: `${entry.name}/` })));
        continue;
      }
      const st = state.gitStatus.get(p), active = state.activePath === p, meta = el("span", { className: "ws-tree-meta" });
      if (st) { const [ch, cls] = gitCode(st.status); meta.append(el("span", { className: `ws-git-mark ${cls}`, title: st.label || st.status, text: ch })); }
      meta.append(el("span", { className: "muted t-num", text: `${Number(entry.size || 0)}B` }));
      treeEl.append(el("button", {
        type: "button", className: active ? "ws-tree-item active" : "ws-tree-item",
        role: "treeitem", "aria-selected": active ? "true" : "false", style: pad, "data-ws-file": p,
        onClick: () => { state.selectedCommit = null; void loadFile(p); },
      }, el("span", { className: "ws-tree-name", text: String(entry.name || p) }), meta));
    }
  }

  async function loadFile(relPath, switchMode = true) {
    state.activePath = relPath;
    if (switchMode) state.mode = "file";
    renderTree(); setStatus(`Loading ${relPath}...`);
    const res = await fetch(`/api/workspace/file?path=${encodeURIComponent(relPath)}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return setStatus(String(data.error || `Failed (${res.status})`), true);
    state.fileData = data;
    setStatus(data.is_binary ? "Binary file" : `${data.path} (${data.size} B)`);
    renderViewer();
  }

  async function loadDiff(relPath = state.activePath) {
    state.mode = "diff"; state.selectedCommit = null;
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

  async function hydrateTreeAndGuard() {
    try {
      const [treeRes, guardRes] = await Promise.all([fetch("/api/workspace/tree"), fetch("/api/guard")]);
      if (treeRes.ok) {
        const td = await treeRes.json().catch(() => ({})), git = td.git || {};
        if (Array.isArray(td.entries)) state.entries = td.entries;
        state.gitStatus.clear(); state.branch = String(git.branch || "");
        for (const ge of (Array.isArray(git.entries) ? git.entries : [])) state.gitStatus.set(String(ge.path || ""), ge);
        if (byId("ws-branch-pill")) byId("ws-branch-pill").textContent = state.branch || (git.is_repo ? "HEAD" : "no-git");
        if (byId("ws-dirty-pill")) byId("ws-dirty-pill").textContent = state.gitStatus.size ? `${state.gitStatus.size} changed` : "clean";
        state.commits = Array.isArray(td.commits) ? td.commits : [];
        const sel = byId("ws-commits-select");
        if (sel) {
          sel.replaceChildren(el("option", { value: "", text: `Working Tree (${state.branch || "HEAD"})` }));
          for (const c of state.commits) sel.append(el("option", { value: c.sha, text: `${c.short_sha} · ${String(c.subject || "").slice(0, 42)}` }));
        }
        if (td.head_guard) applyHeadGuard(td.head_guard);
        renderTree();
        if (!parseUnifiedDiff(state.diffText).length && !state.fileData) {
          const first = state.entries.find((e) => !e.is_dir);
          if (first) await loadFile(first.path, false); else renderViewer();
        }
      }
      if (guardRes.ok) {
        const gd = await guardRes.json().catch(() => ({}));
        applyHeadGuard(gd.head_guard || null, Array.isArray(gd.receipts) ? gd.receipts[0] : null);
      } else if (byId("ws-guard-badge")?.dataset.guardStatus === "checking") {
        byId("ws-guard-badge").textContent = "PR Guard: Unavailable";
        byId("ws-guard-badge").className = "pill badge pill-warn badge-warn t-xs";
      }
    } catch (_) {
      if (byId("ws-guard-badge")) { byId("ws-guard-badge").textContent = "PR Guard: Unavailable"; byId("ws-guard-badge").className = "pill badge pill-warn badge-warn t-xs"; }
    }
  }

  byId("ws-mode-file")?.addEventListener("click", () => { state.selectedCommit = null; if (state.activePath) void loadFile(state.activePath); else { state.mode = "file"; renderViewer(); } });
  byId("ws-mode-diff")?.addEventListener("click", () => void loadDiff(state.activePath));
  byId("ws-staged-toggle")?.addEventListener("change", (ev) => { state.staged = Boolean(ev.target.checked); void loadDiff(state.activePath); });
  byId("ws-changed-only")?.addEventListener("change", (ev) => { state.changedOnly = Boolean(ev.target.checked); renderTree(); });
  byId("ws-commits-select")?.addEventListener("change", (ev) => {
    const sha = String(ev.target.value || "");
    state.selectedCommit = sha ? (state.commits.find((c) => c.sha === sha) || null) : null;
    renderViewer();
  });
  byId("ws-comments-toggle")?.addEventListener("click", () => setDrawerCollapsed(!state.drawerCollapsed));
  byId("ws-comments-rail-btn")?.addEventListener("click", () => setDrawerCollapsed(false));
  byId("ws-comments-collapse")?.addEventListener("click", () => setDrawerCollapsed(true));

  setDrawerCollapsed(state.drawerCollapsed); renderSidebarComments(); renderTree(); renderViewer();
  void hydrateTreeAndGuard();
  return state;
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => initWorkspacePanel());
  else initWorkspacePanel();
}
