/* Quiz: questions come from /api/quiz; scoring is done on the server. */
(function () {
  const { api, el } = CS;
  let questions = [], idx = 0;
  const answers = {};
  const $ = (id) => document.getElementById(id);

  function renderQuestion() {
    const q = questions[idx];
    $("qCounter").textContent = `Question ${idx + 1} of ${questions.length}`;
    $("qAnswered").textContent = `${Object.keys(answers).length} answered`;
    $("qProgress").style.width = `${((idx + 1) / questions.length) * 100}%`;
    $("qText").textContent = q.question;
    $("quizError").textContent = "";
    const box = $("qOptions"); box.replaceChildren();
    q.options.forEach((opt, i) => {
      const b = el("button", "opt" + (answers[q.id] === i ? " selected" : ""), opt);
      b.type = "button"; b.setAttribute("role", "radio"); b.setAttribute("aria-checked", answers[q.id] === i);
      b.addEventListener("click", () => { answers[q.id] = i; renderQuestion(); });
      box.append(b);
    });
    $("prevBtn").disabled = idx === 0;
    $("nextBtn").textContent = idx === questions.length - 1 ? "Finish quiz" : "Next";
  }

  async function finish() {
    const missing = questions.filter((q) => answers[q.id] === undefined).length;
    if (missing) { $("quizError").textContent = `Please answer all questions (${missing} left).`; return; }
    const btn = $("nextBtn"); btn.disabled = true;
    const res = await api("/api/quiz/submit", { answers });
    btn.disabled = false;
    if (!res.ok) { $("quizError").textContent = res.error; return; }
    showResult(res.data);
  }

  function showResult(d) {
    $("quizBody").classList.add("d-none");
    const box = $("quizResult"); box.classList.remove("d-none"); box.replaceChildren();
    const pct = Math.round((d.score / d.total) * 100);
    const ring = el("div", "score-ring"); ring.style.setProperty("--p", pct); ring.append(el("span", "", `${d.score}/${d.total}`));
    const msg = pct >= 80 ? "Excellent. You can spot most scams." : pct >= 50 ? "Good start. Review the explanations below." : "Keep learning. Read the explanations carefully.";
    const head = el("div", "text-center mb-3"); head.append(ring, el("h2", "h4", msg));
    box.append(head);

    d.results.forEach((r, n) => {
      const q = questions.find((x) => x.id === r.id);
      const item = el("div", "review-item");
      item.append(el("div", "fw-semibold mb-2", `${n + 1}. ${q.question}`));
      q.options.forEach((o, i) => {
        let cls = "opt mb-1", prefix = "";
        if (i === r.correct_index) { cls += " right"; prefix = "Correct answer: "; }
        else if (i === r.chosen) { cls += " wrong"; prefix = "Your answer: "; }
        const row = el("div", cls, prefix + o); row.style.cursor = "default"; item.append(row);
      });
      const why = el("p", "text-muted small mt-2 mb-0"); why.append(el("b", "text-white", "Why: "), document.createTextNode(r.explanation));
      item.append(why); box.append(item);
    });
    const again = el("button", "btn btn-cs mt-3", "Try again"); again.type = "button";
    again.addEventListener("click", () => { Object.keys(answers).forEach((k) => delete answers[k]); idx = 0; box.classList.add("d-none"); $("quizBody").classList.remove("d-none"); renderQuestion(); });
    box.append(again);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function init() {
    const res = await api("/api/quiz");
    if (!res.ok) { $("quizLoading").textContent = res.error; return; }
    questions = res.data;
    $("quizLoading").classList.add("d-none"); $("quizBody").classList.remove("d-none");
    $("prevBtn").addEventListener("click", () => { if (idx > 0) { idx--; renderQuestion(); } });
    $("nextBtn").addEventListener("click", () => {
      if (idx < questions.length - 1) { idx++; renderQuestion(); } else finish();
    });
    renderQuestion();
  }
  init();
})();
