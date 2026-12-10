// Raildeck Live Virtual-Desktop PiP Monitor & Reconciliation Island (Zero-Node, strict CSP).
import { getAuthHeaders } from "/static/ui-behaviors.js";

function pipAuthHeaders() {
  const headers = getAuthHeaders();
  if (!headers["X-Raildeck-Approve-Token"]) {
    try {
      const token = window.sessionStorage.getItem("rdk_approve_token") || "";
      if (token) headers["X-Raildeck-Approve-Token"] = token;
    } catch (_) {}
  }
  if (!headers["X-Raildeck-CSRF"]) {
    const csrfMeta = document.querySelector('meta[name="rdk-csrf-hint"]');
    const csrf = (csrfMeta && csrfMeta.getAttribute("content"))
      || (document.body && document.body.dataset && document.body.dataset.csrfHint)
      || "";
    if (csrf) headers["X-Raildeck-CSRF"] = csrf;
  }
  return headers;
}

export function initPipPanel() {
  if (window.__rdkPipWired) return;
  window.__rdkPipWired = true;
  const modal = document.getElementById("pip-expand-modal");
  const mTitle = document.getElementById("pip-modal-title");
  const mImg = document.getElementById("pip-modal-img");
  const mMeta = document.getElementById("pip-modal-meta");
  const closeBtn = document.getElementById("pip-modal-close");

  if (closeBtn && modal) {
    closeBtn.addEventListener("click", () => { modal.close(); });
  }
  document.querySelectorAll("[data-pip-expand]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!modal) return;
      if (mTitle) mTitle.textContent = `${btn.dataset.deskId || ""} — ${btn.dataset.activeApp || ""}`;
      if (mImg) mImg.src = btn.dataset.frameSrc || "";
      if (mMeta) mMeta.textContent = btn.dataset.meta || "";
      if (typeof modal.showModal === "function") modal.showModal();
    });
  });
  document.querySelectorAll(".reconcile-form").forEach((form) => {
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const entryId = form.dataset.entryId || "";
      const input = form.querySelector("input[name=resolution]");
      const res = input ? input.value.trim() : "";
      if (!res) return;
      const resp = await fetch("/api/pip/reconcile", {
        method: "POST",
        credentials: "same-origin",
        headers: pipAuthHeaders(),
        body: JSON.stringify({ entry_id: entryId, resolution: res }),
      });
      if (resp.ok) window.location.reload();
    });
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initPipPanel, { once: true });
  else initPipPanel();
}
