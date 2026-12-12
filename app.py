"""CyberShield AI - Flask application entry point.

Run:  python app.py   then open http://127.0.0.1:5000
"""
import logging

from flask import Flask, jsonify, render_template, request

from database.db import add_report, init_db, report_stats
from models import ml_engine
from models.url_analyzer import analyze_url
from utils.quiz_data import QUESTIONS, public_questions
from utils.validators import CHANNELS, SCAM_TYPES, validate_message, validate_report

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("cybershield")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024   # reject huge request bodies

init_db()

# ---- load (or train, on first run) the ML models ---------------------------
engine = None


def load_engine():
    global engine
    if not (ml_engine.BINARY_PATH.exists() and ml_engine.CATEGORY_PATH.exists()):
        log.info("Models not found - training them now...")
        from models.train_model import train_and_save
        train_and_save()
    engine = ml_engine.MLEngine()
    log.info("ML models loaded.")


try:
    load_engine()
except Exception:  # keep the website usable even if ML fails
    log.exception("Could not load ML models")


# ---- helpers ----------------------------------------------------------------
def json_body():
    """Require a JSON object body (also blocks simple cross-site form posts)."""
    if not request.is_json:
        raise ValueError("Request must be JSON.")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("Invalid JSON body.")
    return data


def error(msg, status=400):
    return jsonify({"error": msg}), status


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


# ---- pages ------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", metrics=engine.metrics if engine else {},
                           stats=report_stats())


@app.route("/phishing-detector")
def phishing_page():
    return render_template("phishing.html")


@app.route("/url-checker")
def url_page():
    return render_template("url_checker.html")


@app.route("/digital-arrest")
def digital_arrest_page():
    return render_template("digital_arrest.html")


@app.route("/ai-scam-detection")
def scam_page():
    return render_template("scam_detection.html", metrics=engine.metrics if engine else {})


@app.route("/quiz")
def quiz_page():
    return render_template("quiz.html", total=len(QUESTIONS))


@app.route("/report")
def report_page():
    return render_template("report.html", scam_types=SCAM_TYPES, channels=CHANNELS)


# ---- JSON APIs --------------------------------------------------------------
@app.post("/api/analyze-message")
def api_analyze_message():
    try:
        text = validate_message(json_body().get("message"))
    except ValueError as e:
        return error(str(e))
    if engine is None:
        return error("The ML model is not available. Run: python models/train_model.py", 503)
    try:
        return jsonify(engine.analyze(text))
    except Exception:
        log.exception("Prediction failed")
        return error("Something went wrong while analysing the message.", 500)


@app.post("/api/analyze-url")
def api_analyze_url():
    try:
        raw = json_body().get("url")
        if not isinstance(raw, str):
            raise ValueError("Please enter a URL.")
        return jsonify(analyze_url(raw))
    except ValueError as e:
        return error(str(e))
    except Exception:
        log.exception("URL analysis failed")
        return error("Something went wrong while analysing the URL.", 500)


@app.get("/api/quiz")
def api_quiz():
    return jsonify(public_questions())


@app.post("/api/quiz/submit")
def api_quiz_submit():
    try:
        answers = json_body().get("answers")
        if not isinstance(answers, dict):
            raise ValueError("Answers are missing.")
    except ValueError as e:
        return error(str(e))
    results, score = [], 0
    for q in QUESTIONS:
        chosen = answers.get(str(q["id"]))
        valid = isinstance(chosen, int) and not isinstance(chosen, bool) and 0 <= chosen < len(q["options"])
        correct = valid and chosen == q["answer"]
        score += int(correct)
        results.append({"id": q["id"], "chosen": chosen if valid else None, "correct": correct,
                        "correct_index": q["answer"], "explanation": q["explanation"]})
    return jsonify({"score": score, "total": len(QUESTIONS), "results": results})


@app.post("/api/report")
def api_report():
    try:
        scam_type, channel, desc, incident = validate_report(json_body())
    except ValueError as e:
        return error(str(e))
    try:
        rid = add_report(scam_type, channel, desc, incident)
        return jsonify({"message": "Thank you. Your report was saved anonymously.", "id": rid}), 201
    except Exception:
        log.exception("Could not save report")
        return error("Your report could not be saved. Please try again.", 500)


@app.get("/api/report/stats")
def api_report_stats():
    return jsonify(report_stats())


# ---- errors -----------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    if request.path.startswith("/api/"):
        return error("Not found.", 404)
    return render_template("error.html", code=404, message="That page does not exist."), 404


@app.errorhandler(405)
def bad_method(e):
    return error("Method not allowed.", 405)


@app.errorhandler(413)
def too_large(e):
    return error("Request is too large.", 413)


@app.errorhandler(500)
def server_error(e):
    if request.path.startswith("/api/"):
        return error("Internal server error.", 500)
    return render_template("error.html", code=500, message="Something went wrong on our side."), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
