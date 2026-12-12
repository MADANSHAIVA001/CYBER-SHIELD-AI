# CyberShield AI
An intelligent cybersecurity awareness platform for phishing and digital arrest scam detection
(Flask + scikit-learn + SQLite + Bootstrap 5).

## Folder structure
```
cybershield-ai/
├── app.py                  Flask app: page routes + JSON APIs
├── requirements.txt        Python dependencies
├── tests_smoke.py          End-to-end check of all pages/APIs
├── database/
│   └── db.py               SQLite schema + helpers (cybershield.db is created on first run)
├── models/
│   ├── dataset.csv         Sample training data (text, category)
│   ├── text_utils.py       Text cleaning used in training AND prediction
│   ├── train_model.py      Trains + evaluates + saves the models
│   ├── ml_engine.py        Loads models, predicts, explains
│   └── url_analyzer.py     Explainable URL feature analysis (never visits the URL)
├── utils/
│   ├── validators.py       Input validation + sensitive-data filter
│   └── quiz_data.py        Quiz questions, answers, explanations
├── templates/              base, index, phishing, url_checker, digital_arrest,
│                           scam_detection, quiz, report, error
└── static/
    ├── css/style.css       Dark navy theme
    └── js/                 main.js (helpers), analyzer.js, quiz.js, report.js
```

## Install and run (VS Code)
1. Install Python 3.9+ and VS Code (with the Python extension).
2. File > Open Folder > select `cybershield-ai`.
3. Terminal > New Terminal, then:
   ```
   python -m venv venv
   venv\Scripts\activate          (Windows)      source venv/bin/activate   (macOS/Linux)
   pip install -r requirements.txt
   python models/train_model.py   (optional: models retrain automatically on first run)
   python app.py
   ```
4. Open http://127.0.0.1:5000 . Stop with Ctrl+C.
5. Select the `venv` interpreter in VS Code (Ctrl+Shift+P > "Python: Select Interpreter").
An internet connection is needed only for Bootstrap and Google Fonts (loaded from CDNs).

## Limitations
The dataset is small and hand-written, so accuracy on real messages will be lower than the shown metrics.
Predictions are probabilities, not guarantees. The URL checker uses explainable rules and no live blacklists.
