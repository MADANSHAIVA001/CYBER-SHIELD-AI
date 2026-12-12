/* Message analysis (home quick scan, phishing page, AI scan page) and URL checker. */
(function () {
  const { api, el, setBusy } = CS;
  const result = document.getElementById("result");
  const clearBtn = document.getElementById("clearBtn");

  function meter(pct, cls) {
    const m = el("div", "meter"), s = el("span", cls);
    m.append(s);
    requestAnimationFrame(() => requestAnimationFrame(() => { s.style.width = pct + "%"; }));
    return m;
  }
  function showError(msg) {
    result.replaceChildren();
    const c = el("div", "cs-card result-card");
    const a = el("div", "text-danger"); a.setAttribute("role", "alert");
    a.append(el("i", "bi bi-exclamation-circle me-2"), document.createTextNode(msg));
    c.append(a); result.append(c);
  }
  function verdictHead(icon, cls, title, sub) {
    const v = el("div", "verdict");
    v.append(el("i", `bi ${icon} verdict-icon level-${cls}`));
    const d = el("div"); d.append(el("h3", `level-${cls}`, title), el("div", "text-muted small", sub));
    v.append(d); return v;
  }
  function section(card, label) { card.append(el("div", "result-label", label)); }

  /* ---------- message analysis ---------- */
  function renderMessage(r, mode, compact) {
    const lv = r.level;
    const icon = { danger: "bi-exclamation-triangle-fill", safe: "bi-shield-check", uncertain: "bi-question-circle-fill" }[lv];
    const barCls = { danger: "bg-danger-s", safe: "bg-safe-s", uncertain: "bg-warning-s" }[lv];
    const card = el("div", "cs-card result-card");
    card.append(verdictHead(icon, lv, r.verdict, `Model confidence ${r.confidence}%`));

    section(card, "Probability that this is phishing or a scam");
    const row = el("div", "d-flex justify-content-between small mb-1"); row.append(el("span", "", "Low"), el("span", "fw-bold", r.phishing_probability + "%"));
    card.append(row, meter(r.phishing_probability, barCls));

    if (mode === "scam") {
      section(card, `Closest category: ${r.category_name} (${r.category_confidence}%)`);
      Object.entries(r.category_probabilities).forEach(([name, p]) => {
        const pr = el("div", "prob-row");
        pr.append(el("span", "", name), el("span", "pct", p + "%"), meter(p, "bg-blue-s"));
        card.append(pr);
      });
    }

    section(card, "Explanation");
    card.append(el("p", "mb-0", r.explanation));

    if (r.top_terms.length && !compact) {
      section(card, "Words that influenced the model");
      const w = el("div");
      r.top_terms.forEach((t) => w.append(el("span", "term-chip" + (lv === "safe" ? " safe" : ""), t.term)));
      card.append(w);
    }
    if (r.cues.length && !compact) {
      section(card, "Common scam patterns found in the text");
      const ul = el("ul", "cue-list");
      r.cues.forEach((c) => {
        const li = el("li"); li.append(el("b", "", c.name + " "), el("small", "", "(" + c.examples.join(", ") + ")"));
        ul.append(li);
      });
      card.append(ul);
    }
    if (lv !== "safe" && !compact) {
      section(card, "What to do");
      const ul = el("ul", "rec-list");
      ["Do not click links, call back the number or reply.", "Never share OTPs, PINs, passwords or card details.",
       "Check with the organisation using its official website or app.", "If money is involved, call 1930."]
        .forEach((t) => ul.append(el("li", "", t)));
      card.append(ul);
    }
    if (compact) {
      const a = el("a", "btn btn-outline-cs btn-sm mt-3", "See full analysis"); a.href = mode === "scam" ? "/ai-scam-detection" : "/phishing-detector";
      card.append(a);
    }
    card.append(el("div", "disclaimer", "This prediction comes from a small machine-learning model and is not guaranteed to be correct. Use it as a hint, not as proof."));
    result.replaceChildren(card);
  }

  const msgForm = document.getElementById("messageForm");
  if (msgForm) {
    const host = msgForm.closest("[data-mode]");
    const mode = host.dataset.mode, compact = host.dataset.compact === "1";
    const input = document.getElementById("messageInput");
    const count = document.getElementById("charCount");
    if (count) input.addEventListener("input", () => { count.textContent = `${input.value.length} / 5000`; });
    msgForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = input.value.trim();
      if (text.length < 10) { showError("Please enter at least 10 characters."); return; }
      const btn = msgForm.querySelector("button[type=submit]");
      setBusy(btn, true);
      const res = await api("/api/analyze-message", { message: text });
      setBusy(btn, false);
      if (!res.ok) showError(res.error); else renderMessage(res.data, mode, compact);
    });
  }

  /* ---------- URL analysis ---------- */
  function renderUrl(r) {
    const lv = r.level;
    const icon = { danger: "bi-exclamation-triangle-fill", warning: "bi-exclamation-circle-fill", safe: "bi-shield-check" }[lv];
    const barCls = { danger: "bg-danger-s", warning: "bg-warning-s", safe: "bg-safe-s" }[lv];
    const card = el("div", "cs-card result-card");
    card.append(verdictHead(icon, lv, r.label, `Risk score ${r.risk_score} / 100`));
    card.append(el("div", "url-display", r.url));      // shown as text, never as a link
    section(card, "Risk score"); card.append(meter(r.risk_score, barCls));

    section(card, r.findings.length ? "Red flags found" : "Red flags found: none");
    if (r.findings.length) {
      const ul = el("ul", "finding-list");
      r.findings.forEach((f) => { const li = el("li"); li.append(el("span", "", "+" + f.points), document.createTextNode(f.text)); ul.append(li); });
      card.append(ul);
    }
    section(card, "Safety recommendations");
    const rec = el("ul", "rec-list"); r.recommendations.forEach((t) => rec.append(el("li", "", t))); card.append(rec);

    section(card, "Extracted features");
    const tbl = el("table", "feat-table"), tb = el("tbody");
    Object.entries(r.features).forEach(([k, v]) => {
      const tr = el("tr"); tr.append(el("td", "", k), el("td", "", String(v))); tb.append(tr);
    });
    tbl.append(tb); card.append(tbl);
    card.append(el("div", "disclaimer", r.note));
    result.replaceChildren(card);
  }

  const urlForm = document.getElementById("urlForm");
  if (urlForm) {
    const input = document.getElementById("urlInput");
    urlForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = urlForm.querySelector("button[type=submit]");
      setBusy(btn, true);
      const res = await api("/api/analyze-url", { url: input.value });
      setBusy(btn, false);
      if (!res.ok) showError(res.error); else renderUrl(res.data);
    });
  }

  /* ---------- shared: sample chips + clear ---------- */
  document.querySelectorAll("#samples [data-text]").forEach((b) =>
    b.addEventListener("click", () => {
      const input = document.getElementById("messageInput") || document.getElementById("urlInput");
      input.value = b.dataset.text; input.dispatchEvent(new Event("input")); input.focus();
    }));
  if (clearBtn) clearBtn.addEventListener("click", () => {
    const input = document.getElementById("messageInput") || document.getElementById("urlInput");
    input.value = ""; input.dispatchEvent(new Event("input")); result.replaceChildren(); input.focus();
  });
})();
