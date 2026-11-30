# Digital Dignity - Scam Spotter
A web-based scam detection and awareness system (MCA Minor Project).

**Stack:** HTML/CSS/JavaScript, Python Flask, SQLite, rule-based detection.

## How to run (Windows)
1. Install Python 3.10+ from python.org (tick "Add Python to PATH").
2. Open a terminal in this folder and run:
   ```
   pip install -r requirements.txt
   python app.py
   ```
3. Open http://127.0.0.1:5000 in your browser.

## Run the tests
```
python -m pytest
```

## Files
| File | Purpose |
|------|---------|
| app.py | Flask routes (/, /analyze, /history, /tips) |
| detector.py | Rule-based scam detection and scoring |
| database.py | SQLite storage of checked messages |
| templates/ | HTML pages |
| static/ | CSS and JavaScript |
| tests/ | Automated tests |

## How scoring works
Each rule has a weight (e.g. asking for OTP = 45, urgent language = 15). Matched weights are added
(capped at 100). Two or more serious signs together add a +15 bonus.
Low Risk: 0-29, Suspicious: 30-59, High Risk: 60-100. (Low Risk never means 100% safe.)

## Features
- Rule-based scam detection in English, Hindi (Devanagari) and Hinglish
- Risk level, score, reasons and safety tips for every message
- History page (SQLite), Statistics page (charts), Report-a-scam page
- 26 automated tests (`python -m pytest`)
