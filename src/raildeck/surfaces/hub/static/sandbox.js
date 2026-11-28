// Raildeck Hardened Iframe Sandbox Controller (<= 250 LOC, distilled from sh/generative_ui).
// Enforces opaque-origin sandbox="allow-scripts" (strictly opaque origin), CSP connect-src 'none',
// stripped boot closure token, and event.isTrusted 1-second human click gate + focus check.

const MIN_HEIGHT = 60;
const MAX_HEIGHT = 1600;
const CLICK_GATE_MS = 1000;
const SEND_GAP_MS = 1000;
const MAX_TEXT = 2000;

export const SANDBOX_CSP = [
  "default-src 'none'",
  "script-src 'unsafe-inline'",
  "style-src 'unsafe-inline'",
  "img-src data: blob:",
  "media-src data: blob:",
  "font-src data:",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

const THEME_VARS = [
  "--bg", "--s", "--c", "--c2", "--s2", "--b", "--bh",
  "--f", "--f2", "--m", "--ok", "--cy", "--wn", "--hi", "--cr",
];

const BASE_CSS = `
:where(*,*::before,*::after){box-sizing:border-box}
:where(h1,h2,h3,h4){margin:0 0 .5em;font-weight:600;line-height:1.25}
:where(p){margin:0 0 .75em}
:where(small,.muted){color:var(--m,#94a6be)}
:where(code,pre){font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}
:where(canvas,svg,img){display:block;max-width:100%}
:where(table){border-collapse:collapse;width:100%}
:where(th,td){padding:.375rem .5rem;border-bottom:1px solid var(--b,#1f2b3d);text-align:left}
:where(button){display:inline-flex;align-items:center;justify-content:center;min-height:26px;
  padding:4px 10px;font:600 12px system-ui;color:var(--f,#e8eef7);background:var(--c2,#0b111c);
  border:1px solid var(--cy,#38bdf8);border-radius:8px;cursor:pointer}
`;

// Boot script runs first, closes over the one-time token, strips itself from the DOM before
// untrusted markup runs, and gates outbound sends on event.isTrusted within CLICK_GATE_MS.
function bootScript(token) {
  return `(() => {
  const token = ${JSON.stringify(token)};
  document.currentScript.remove();
  const post = (msg) => parent.postMessage(msg, "*");
  let pressed = -Infinity;
  const press = (ev) => { if (ev.isTrusted) pressed = performance.now(); };
  for (const kind of ["pointerdown", "click", "keydown"]) addEventListener(kind, press, true);
  let lastH = 0;
  const report = () => {
    const body = document.body;
    if (!body) return;
    let bottom = body.getBoundingClientRect().bottom;
    for (const child of body.children) bottom = Math.max(bottom, child.getBoundingClientRect().bottom);
    const height = Math.ceil(bottom + scrollY);
    if (height !== lastH) { lastH = height; post({ rdk: "height", value: height }); }
  };
  addEventListener("DOMContentLoaded", () => {
    const ro = new ResizeObserver(report);
    const follow = () => { for (const c of document.body.children) ro.observe(c); report(); };
    ro.observe(document.body);
    follow();
    new MutationObserver(follow).observe(document.body, { childList: true });
  });
  addEventListener("load", report);
  const send = (text) => {
    if (performance.now() - pressed > ${CLICK_GATE_MS}) { post({ rdk: "refused" }); return false; }
    post({ rdk: "send", text: String(text), token });
    return true;
  };
  Object.defineProperty(window, "raildeckSandbox", { value: Object.freeze({ send }) });
})();`;
}

export const escapeScript = (text) =>
  String(text || "").replace(/<\/(script)/gi, "<\\/$1").replace(/<!--/g, "<\\!--");

export const escapeStyle = (text) =>
  String(text || "").replace(/<\/(style)/gi, "<\\/$1");

function copyThemeVars(element) {
  if (typeof getComputedStyle !== "function" || !element) return "";
  const styles = getComputedStyle(element);
  return THEME_VARS.map((name) => {
    const val = styles.getPropertyValue(name).trim();
    return val ? `${name}:${val};` : "";
  }).join("");
}

export function buildSandboxDocument(props, element, token) {
  const p = props || {};
  return `<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${SANDBOX_CSP}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>:root{${copyThemeVars(element)}color-scheme:light dark}
html,body{margin:0;background:transparent;color:var(--f,#e8eef7);font:14px/1.45 system-ui}
body{padding:12px 14px;overflow-x:auto}${BASE_CSS}${escapeStyle(p.css)}</style>
<script>${bootScript(token)}</script></head><body>${p.html || ""}<script>${escapeScript(p.script)}</script></body></html>`;
}

export function mountSandbox(element, props) {
  let current = props || {};
  let sentAt = -Infinity;
  let token = "";
  const frame = document.createElement("iframe");
  frame.className = "rdk-sandbox-frame";
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("referrerpolicy", "no-referrer");
  frame.setAttribute("allow", "");
  frame.title = current.title || "Sandboxed Raildeck Preview";
  frame.style.height = `${Math.min(Math.max(current.height || 260, MIN_HEIGHT), MAX_HEIGHT)}px`;

  function load() {
    element.dataset.state = "loading";
    token = typeof crypto !== "undefined" && crypto.randomUUID
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    frame.srcdoc = buildSandboxDocument(current, element, token);
  }

  function onMessage(event) {
    if (event.source !== frame.contentWindow || !event.data || typeof event.data !== "object") return;
    const { rdk } = event.data;
    if (rdk === "height" && Number.isFinite(event.data.value)) {
      frame.style.height = `${Math.min(Math.max(event.data.value, MIN_HEIGHT), MAX_HEIGHT)}px`;
      element.dataset.state = "ready";
    } else if (rdk === "refused") {
      element.dataset.refused = String(Number(element.dataset.refused || 0) + 1);
    } else if (rdk === "send" && typeof event.data.text === "string") {
      const now = performance.now();
      if (event.data.token !== token || document.activeElement !== frame || now - sentAt < SEND_GAP_MS) {
        element.dataset.refused = String(Number(element.dataset.refused || 0) + 1);
        return;
      }
      sentAt = now;
      const text = event.data.text.trim().slice(0, MAX_TEXT);
      if (text && typeof current.onSend === "function") current.onSend(text);
    }
  }

  addEventListener("message", onMessage);
  element.append(frame);
  load();

  return {
    frame,
    update(next) {
      const changed = ["html", "css", "script"].some((k) => (next || {})[k] !== current[k]);
      current = next || {};
      frame.title = current.title || "Sandboxed Raildeck Preview";
      if (changed) load();
    },
    unmount() {
      removeEventListener("message", onMessage);
      frame.remove();
    },
  };
}

export function autoMountSandboxes() {
  if (typeof document === "undefined") return [];
  const handles = [];
  document.querySelectorAll("[data-rdk-sandbox]").forEach((host) => {
    if (host.dataset.mounted === "true") return;
    host.dataset.mounted = "true";
    const tpl = host.querySelector("template[data-sandbox-html]");
    handles.push(mountSandbox(host, {
      title: host.dataset.sandboxTitle || "Sandboxed Preview",
      html: tpl ? tpl.innerHTML : "",
      height: Number(host.dataset.sandboxHeight || 260),
    }));
  });
  return handles;
}
