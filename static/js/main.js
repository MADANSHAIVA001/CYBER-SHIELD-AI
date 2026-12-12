/* Shared helpers used by every page. */
window.CS = {
  // POST/GET JSON and always return {ok, data}; never throws.
  async api(url, body) {
    try {
      const opts = body === undefined ? {} : {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      };
      const res = await fetch(url, opts);
      let data = {};
      try { data = await res.json(); } catch (_) { /* non-JSON error page */ }
      if (!res.ok) return { ok: false, data, error: data.error || `Request failed (${res.status}).` };
      return { ok: true, data };
    } catch (_) {
      return { ok: false, data: {}, error: "Could not reach the server. Is the Flask app still running?" };
    }
  },
  // Safe element builder: text is always set with textContent (prevents XSS).
  el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  },
  setBusy(btn, busy, label) {
    const span = btn.querySelector(".btn-label");
    btn.disabled = busy;
    if (busy) {
      btn.dataset.label = span.textContent;
      span.textContent = "";
      span.append(CS.el("span", "spinner-border spinner-border-sm me-2"), document.createTextNode("Analysing..."));
    } else {
      span.textContent = label || btn.dataset.label || "Submit";
    }
  },
};

// Count-up numbers on the home page (plain text if reduced motion is on).
document.addEventListener("DOMContentLoaded", () => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.querySelectorAll("[data-count]").forEach((n) => {
    const target = parseInt(n.dataset.count, 10) || 0;
    const suffix = n.dataset.suffix || "";
    if (reduce || target === 0) { n.textContent = target + suffix; return; }
    const start = performance.now();
    const tick = (t) => {
      const p = Math.min((t - start) / 900, 1);
      n.textContent = Math.round(target * (1 - Math.pow(1 - p, 3))) + suffix;
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
});
