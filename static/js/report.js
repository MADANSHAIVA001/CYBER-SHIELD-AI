/* Scam report form + aggregate statistics. */
(function () {
  const { api, el, setBusy } = CS;
  const form = document.getElementById("reportForm");
  const msg = document.getElementById("reportMsg");
  const desc = document.getElementById("description");
  const TYPES = { phishing: "Phishing", digital_arrest: "Digital arrest", prize_job_scam: "Prize / job / investment", upi_fraud: "UPI fraud", other: "Other" };

  function say(text, ok) {
    msg.replaceChildren(el("div", ok ? "text-success" : "text-danger", text));
  }
  async function loadStats() {
    const box = document.getElementById("reportStats");
    const res = await api("/api/report/stats");
    if (!res.ok) { box.textContent = res.error; return; }
    box.replaceChildren(el("div", "fs-3 fw-bold text-white", String(res.data.total)));
    const entries = Object.entries(res.data.by_type);
    if (!entries.length) { box.append(el("div", "small", "No reports yet. Be the first to share what you saw.")); return; }
    entries.forEach(([k, n]) => box.append(el("div", "small", `${TYPES[k] || k}: ${n}`)));
  }

  desc.addEventListener("input", () => { document.getElementById("descCount").textContent = `${desc.value.length} / 1500`; });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      scam_type: document.getElementById("scamType").value,
      channel: document.getElementById("channel").value,
      incident_date: document.getElementById("incidentDate").value,
      description: desc.value.trim(),
    };
    if (!body.scam_type || !body.channel) return say("Please choose the scam type and how you were contacted.", false);
    if (body.description.length < 30) return say("Please describe what happened in at least 30 characters.", false);
    const btn = form.querySelector("button[type=submit]");
    setBusy(btn, true);
    const res = await api("/api/report", body);
    setBusy(btn, false, "Submit report");
    if (!res.ok) return say(res.error, false);
    say(res.data.message, true);
    form.reset(); document.getElementById("descCount").textContent = "0 / 1500";
    loadStats();
  });
  loadStats();
})();
