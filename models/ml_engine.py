"""Loads the trained models and produces predictions + explanations.

Every verdict comes from the trained Logistic Regression models.
Explanations use the model's own TF-IDF x coefficient contributions.
The regex "language cues" are shown as extra, human-readable hints only;
they never change the model's prediction.
"""
import json
import re
from pathlib import Path

import joblib
import numpy as np

MODEL_DIR = Path(__file__).resolve().parent
BINARY_PATH = MODEL_DIR / "message_model.joblib"
CATEGORY_PATH = MODEL_DIR / "category_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"

CATEGORY_NAMES = {
    "legitimate": "Legitimate message",
    "phishing": "Phishing (fake bank / account / KYC)",
    "digital_arrest": "Digital arrest scam (fake police / agency)",
    "prize_job_scam": "Lottery, prize or fake job/investment scam",
}
TOKEN_NAMES = {"urltoken": "[link]", "amounttoken": "[money amount]", "numtoken": "[number]"}
LOW_CONFIDENCE = 0.60

CUES = {
    "Urgency or pressure": r"\b(?:urgent(?:ly)?|immediately|within \d+ ?(?:hours?|hrs?|minutes?|mins?)|asap|last chance|expires? (?:today|tonight)|final notice|right now|act now|tonight)\b",
    "Authority impersonation": r"\b(?:cbi|police|enforcement directorate|customs|trai|rbi|narcotics|cyber ?crime|supreme court|income tax|inspector|officer|ministry|government)\b",
    "Threat of arrest or account loss": r"\b(?:arrest(?:ed)?|warrant|jail|fir|legal action|money laundering|custody|blocked|suspended|deactivated|disconnected|frozen|blacklisted)\b",
    "Request for money or fees": r"\b(?:safe account|secure account|processing fee|registration fee|service charge|refundable|deposit|transfer (?:the |all )?(?:money|amount|funds|your)|pay (?:a |the )?(?:fine|fee|penalty|tax))\b",
    "Request for sensitive data": r"\b(?:otp|upi pin|atm pin|cvv|password|aadhaar|pan (?:number|card)?|card number|kyc|verify your)\b",
    "Secrecy or isolation": r"\b(?:do not (?:tell|inform|disclose|share|disconnect)|don'?t (?:tell|disconnect)|keep (?:this )?(?:matter )?(?:confidential|secret)|stay on (?:the )?(?:video )?call|video call|skype|digital arrest)\b",
    "Link or download prompt": r"(?:https?://\S+|www\.\S+|\bbit\.ly\S*|\btinyurl\S*|click (?:here|the link|on)|\bapk\b|scan the qr)",
    "Too-good-to-be-true reward": r"\b(?:you (?:have )?won|lottery|lucky draw|prize|congratulations|cashback|guaranteed|double your money|work from home|earn rs\.? ?[\d,]+)\b",
}
_CUE_RE = {name: re.compile(p, re.I) for name, p in CUES.items()}


def find_cues(text):
    found = []
    for name, rx in _CUE_RE.items():
        hits = []
        for m in rx.finditer(text):
            s = m.group(0).strip().lower()
            if s not in hits:
                hits.append(s)
        if hits:
            found.append({"name": name, "examples": hits[:3]})
    return found


def _friendly(term):
    for tok, name in TOKEN_NAMES.items():
        term = term.replace(tok, name)
    return term


def _top_terms(pipe, X, target, k=6):
    """Terms that pushed the model towards `target` (TF-IDF value x coefficient)."""
    clf = pipe.named_steps["clf"]
    classes = list(clf.classes_)
    if len(classes) == 2:
        coef = clf.coef_[0] if target == classes[1] else -clf.coef_[0]
    else:
        coef = clf.coef_[classes.index(target)]
    contrib = X.toarray()[0] * coef
    names = pipe.named_steps["tfidf"].get_feature_names_out()
    out = []
    for i in np.argsort(contrib)[::-1][:k]:
        if contrib[i] > 0:
            out.append({"term": _friendly(names[i]), "weight": round(float(contrib[i]), 3)})
    return out


class MLEngine:
    def __init__(self):
        self.binary = joblib.load(BINARY_PATH)
        self.category = joblib.load(CATEGORY_PATH)
        self.metrics = {}
        if METRICS_PATH.exists():
            self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

    def analyze(self, text):
        vec = self.binary.named_steps["tfidf"]
        X = vec.transform([text])
        known_terms = int(X.nnz)

        b_probs = self.binary.predict_proba([text])[0]
        b_classes = list(self.binary.classes_)
        b_idx = int(np.argmax(b_probs))
        b_label, b_conf = b_classes[b_idx], float(b_probs[b_idx])
        phishing_prob = float(b_probs[b_classes.index("phishing")])

        c_probs = self.category.predict_proba([text])[0]
        c_classes = list(self.category.classes_)
        c_idx = int(np.argmax(c_probs))
        c_label, c_conf = c_classes[c_idx], float(c_probs[c_idx])

        if known_terms == 0 or b_conf < LOW_CONFIDENCE:
            verdict, level = "Uncertain", "uncertain"
        elif b_label == "phishing":
            verdict, level = "Potentially phishing or scam", "danger"
        else:
            verdict, level = "Likely legitimate", "safe"

        cues = find_cues(text)
        terms = _top_terms(self.binary, X, b_label) if known_terms else []

        return {
            "verdict": verdict,
            "level": level,
            "confidence": round(b_conf * 100, 1),
            "phishing_probability": round(phishing_prob * 100, 1),
            "category": c_label,
            "category_name": CATEGORY_NAMES[c_label],
            "category_confidence": round(c_conf * 100, 1),
            "category_probabilities": {
                CATEGORY_NAMES[c]: round(float(p) * 100, 1)
                for c, p in sorted(zip(c_classes, c_probs), key=lambda t: -t[1])
            },
            "top_terms": terms,
            "cues": cues,
            "explanation": self._explain(level, phishing_prob, b_conf, c_label, terms, cues, known_terms),
        }

    @staticmethod
    def _explain(level, phish_p, conf, cat, terms, cues, known):
        if known == 0:
            return ("None of the words in this message appear in the model's vocabulary, so it "
                    "cannot make a reliable prediction. Treat the message with caution and verify it independently.")
        parts = [f"The model estimates a {phish_p * 100:.0f}% probability that this message is phishing or a scam."]
        if level == "uncertain":
            parts.append("This is below the confidence threshold, so the result is shown as uncertain.")
        if terms:
            parts.append("Words and phrases that influenced the result most: "
                         + ", ".join(f"'{t['term']}'" for t in terms[:5]) + ".")
        if cues:
            parts.append("Common scam patterns found: " + ", ".join(c["name"].lower() for c in cues) + ".")
        if level != "safe" and cat != "legitimate":
            parts.append(f"The closest scam type is: {CATEGORY_NAMES[cat].lower()}.")
        return " ".join(parts)
