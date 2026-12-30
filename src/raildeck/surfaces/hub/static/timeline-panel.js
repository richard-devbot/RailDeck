// Raildeck Time-Travel Timeline Scrubber & Forking Island (Zero-Node, strict CSP `script-src 'self'`).
import { getAuthHeaders } from "/static/ui-behaviors.js";

const TOKEN_KEY = "rdk_approve_token";

function appendColoredDiff(pre, unifiedDiff) {
  const lines = String(unifiedDiff || "").split(/\r?\n/);
  if (!lines.length || (lines.length === 1 && !lines[0])) {
    pre.textContent = "";
    return;
  }
  lines.forEach((ln) => {
    const span = document.createElement("span");
    if (ln.startsWith("@@")) span.className = "diff-line diff-hunk";
    else if (ln.startsWith("+") && !ln.startsWith("+++")) span.className = "diff-line diff-add";
    else if (ln.startsWith("-") && !ln.startsWith("---")) span.className = "diff-line diff-del";
    else span.className = "diff-line";
    span.textContent = ln;
    pre.appendChild(span);
  });
}

export function initTimelinePanel() {
  const bootEl = document.getElementById("rdk-timeline-boot");
  if (!bootEl || window.__rdkTimelineWired) return;
  window.__rdkTimelineWired = true;
  let boot = {};
  try { boot = JSON.parse(bootEl.textContent || "{}"); } catch (_) {}
  const nodes = Array.isArray(boot.checkpoints) ? boot.checkpoints : [];
  if (!nodes.length) return;
  const rawRid = String(boot.run_id || "").trim();
  const runId = rawRid && rawRid !== "none" ? rawRid : "";
  const bootCsrf = String(boot.csrf_hint || "");
  const scrubber = document.getElementById("timeline-scrubber");
  const readout = document.getElementById("scrubber-readout");
  const cpInput = document.getElementById("fork-checkpoint-id");
  const filesEl = document.getElementById("timeline-files");
  const diffsEl = document.getElementById("timeline-diffs");
  const metaEl = document.getElementById("selected-checkpoint-meta");
  const forkForm = document.getElementById("timeline-fork-form");
  const forkStatus = document.getElementById("fork-status");

  function authHeaders() {
    const h = getAuthHeaders();
    if (!h["X-Raildeck-Approve-Token"]) {
      try {
        const t = window.sessionStorage.getItem(TOKEN_KEY) || "";
        if (t) h["X-Raildeck-Approve-Token"] = t;
      } catch (_) {}
    }
    if (!h["X-Raildeck-CSRF"] && bootCsrf) h["X-Raildeck-CSRF"] = bootCsrf;
    return h;
  }

  function renderDetails(insp) {
    if (!insp || !insp.node) return;
    const n = insp.node;
    if (cpInput) cpInput.value = String(n.checkpoint_id || "");
    if (readout) readout.textContent = `Step ${n.step_seq} — ${String(n.label || n.checkpoint_id)}`;
    if (metaEl) {
      metaEl.textContent = "";
      const pill = document.createElement("span");
      pill.className = insp.verified ? "pill pill-ok" : "pill pill-critical";
      pill.textContent = insp.verified ? "SHA-256 Verified" : "Integrity Mismatch";
      const dig = document.createElement("span");
      dig.className = "pill mono truncate";
      dig.textContent = String(n.tree_digest || "");
      const copyBtn = n.tree_digest ? document.createElement("button") : null;
      if (copyBtn) {
        copyBtn.type = "button";
        copyBtn.className = "btn btn-ghost rdk-copy-btn";
        copyBtn.dataset.copyText = String(n.tree_digest);
        copyBtn.textContent = "Copy SHA";
      }
      const st = document.createElement("span");
      st.className = "pill pill-tier";
      st.textContent = String(n.strategy || "");
      if (copyBtn) metaEl.append(pill, dig, copyBtn, st);
      else metaEl.append(pill, dig, st);
    }
    if (filesEl) {
      filesEl.textContent = "";
      (insp.files || []).forEach((f) => {
        const li = document.createElement("li");
        li.className = "file-item mono";
        li.textContent = String(f);
        filesEl.appendChild(li);
      });
    }
    if (diffsEl) {
      diffsEl.textContent = "";
      const ds = insp.diffs || [];
      if (!ds.length) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = "No file changes from parent checkpoint.";
        diffsEl.appendChild(p);
        return;
      }
      ds.forEach((d) => {
        const art = document.createElement("article");
        art.className = "diff-card";
        const top = document.createElement("div");
        top.className = "receipt-top";
        const nm = document.createElement("strong");
        nm.className = "mono";
        nm.textContent = String(d.path || "");
        const b = document.createElement("span");
        b.className = "pill pill-tier";
        b.textContent = String(d.status || "");
        top.append(nm, b);
        const pre = document.createElement("pre");
        pre.className = "diff-block mono";
        appendColoredDiff(pre, d.unified_diff || "");
        art.append(top, pre);
        diffsEl.appendChild(art);
      });
    }
  }

  async function selectIdx(idx) {
    const node = nodes[idx];
    if (!node) return;
    if (scrubber) scrubber.value = String(idx);
    document.querySelectorAll(".step-chip").forEach((btn) => {
      const sel = btn.dataset.stepIndex === String(idx);
      btn.dataset.selected = sel ? "true" : "false";
      btn.setAttribute("aria-pressed", sel ? "true" : "false");
    });
    const q = runId
      ? `run_id=${encodeURIComponent(runId)}&checkpoint_id=${encodeURIComponent(String(node.checkpoint_id || ""))}`
      : `checkpoint_id=${encodeURIComponent(String(node.checkpoint_id || ""))}`;
    const r = await fetch(`/api/timeline?${q}`, { headers: authHeaders() }).catch(() => null);
    if (!r?.ok) {
      if (readout) readout.textContent = `Timeline fetch error (${r?.status || "network"})`;
      return;
    }
    const data = await r.json().catch(() => null);
    if (data && data.selected) renderDetails(data.selected);
  }

  if (scrubber) {
    scrubber.addEventListener("input", () => { void selectIdx(Number(scrubber.value || "0")); });
  }
  document.querySelectorAll(".step-chip").forEach((btn) => {
    btn.addEventListener("click", () => { void selectIdx(Number(btn.dataset.stepIndex || "0")); });
  });
  if (forkForm) {
    forkForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(forkForm);
      const payload = {};
      fd.forEach((v, k) => { payload[k] = String(v); });
      const r = await fetch("/api/timeline/fork", {
        method: "POST",
        credentials: "same-origin",
        headers: authHeaders(),
        body: JSON.stringify(payload),
      });
      const d = await r.json().catch(() => ({}));
      if (forkStatus) {
        forkStatus.textContent = r.ok && d.fork
          ? `Forked ${d.fork.new_run_id} at ${d.fork.fork_workspace_dir}`
          : `Fork failed (${r.status}): ${String(d.error || "unknown error")}`;
      }
    });
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initTimelinePanel, { once: true });
  else initTimelinePanel();
}
