// Lean Command Deck (`/`) bootstrap island (Zero-Node, strict CSP `script-src 'self'`).
// Owns ONLY `/` deck-specific handlers: tab switching, room-to-steer fill,
// `#steer-{pause,whisper,autonomy}-form` submits, and `[data-verify-run]`.
// Shared chrome is owned by ui-behaviors.js; Action Center forms are owned by os-drawer.js.
import { getAuthHeaders } from "/static/ui-behaviors.js";

const APPROVE_KEY = "rdk_approve_token";
const $ = (id) => document.getElementById(id);
const qa = (sel) => document.querySelectorAll(sel);

function isTypingTarget(el) {
  return Boolean(
    el instanceof Element &&
      (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable),
  );
}

function deckAuthHeaders(root) {
  const h = getAuthHeaders();
  if (!h["X-Raildeck-CSRF"]) {
    const fallback = root?.dataset?.csrfHint || "";
    if (fallback) h["X-Raildeck-CSRF"] = fallback;
  }
  return h;
}

export function initDeckBoot() {
  const root = $("raildeck-app");
  if (!root || window.__rdkDeckBootWired) return;
  window.__rdkDeckBootWired = true;
  const ds = root.dataset;
  const rawRid = (ds.runId || "").trim();
  const rid = rawRid && rawRid !== "none" ? rawRid : "";
  const feed = $("live-outbox-feed");
  const modal = $("approver-modal");

  const selectTab = (name) => {
    qa("[data-tab]").forEach((btn) => btn.setAttribute("aria-selected", String(btn.dataset.tab === name)));
    qa("[data-pane]").forEach((pane) => { pane.hidden = pane.dataset.pane !== name; });
  };
  qa("[data-tab]").forEach((btn) => btn.addEventListener("click", () => selectTab(btn.dataset.tab || "")));

  qa(".studio-room").forEach((room) => {
    const pick = () => {
      selectTab("steering");
      const tid = room.dataset.taskId || "";
      if (!tid) return;
      if ($("pause-task-id")) $("pause-task-id").value = tid;
      if ($("whisper-task-id")) $("whisper-task-id").value = tid;
    };
    room.addEventListener("click", pick);
    room.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); }
    });
  });

  const appendEvent = (ev) => {
    if (!feed) return;
    const li = document.createElement("li");
    li.className = "mono";
    const seq = ev?.seq != null ? `#${ev.seq}` : "#?";
    li.textContent = `${seq} [${ev?.event_type || "ev"}] ${ev?.actor || ""}`;
    feed.prepend(li);
    while (feed.children.length > 20) feed.lastChild.remove();
  };

  for (const [kind, endpoint] of [
    ["pause", "/api/steer/pause"],
    ["whisper", "/api/steer/whisper"],
    ["autonomy", "/api/steer/autonomy"],
  ]) {
    const form = $(`steer-${kind}-form`);
    if (!form) continue;
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const payload = {
        run_id: rid,
        command_id: `cmd-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        expected_revision: Number(ds.revision || 0),
      };
      new FormData(form).forEach((val, key) => { payload[key] = String(val); });
      if (ev.submitter?.name) payload[ev.submitter.name] = ev.submitter.value;
      const res = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers: deckAuthHeaders(root),
        body: JSON.stringify(payload),
      });
      let hasTok = false;
      try { hasTok = Boolean(sessionStorage.getItem(APPROVE_KEY)); } catch (_) {}
      if (res.status === 401 || (res.status === 403 && !hasTok)) modal?.showModal?.();
      const out = await res.json().catch(() => ({}));
      if (!res.ok) {
        appendEvent({ seq: `ERR ${res.status}`, event_type: endpoint, actor: String(out.error || res.status) });
        return;
      }
      if (out.revision != null) root.dataset.revision = String(out.revision);
      appendEvent({ seq: out.seq ?? "ack", event_type: endpoint, actor: out.actor || "manager" });
    });
  }

  qa("[data-verify-run]").forEach((btn) => {
    btn.addEventListener("click", () => {
      appendEvent({ seq: "verify", event_type: "rdk attest verify", actor: btn.dataset.verifyRun || "" });
    });
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.defaultPrevented || ev.metaKey || ev.ctrlKey || ev.altKey || isTypingTarget(ev.target)) return;
    if (ev.key === "p") {
      ev.preventDefault();
      if ($("pause-task-id")) {
        selectTab("steering");
        $("pause-task-id")?.focus();
      } else {
        window.dispatchEvent(new CustomEvent("rdk:open-os-drawer", { detail: { section: "decisions" } }));
      }
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initDeckBoot, { once: true });
  else initDeckBoot();
}
