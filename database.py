"""database.py - SQLite storage: checked messages (history + statistics) and user scam reports."""
import json
import sqlite3
import os
from datetime import date, timedelta

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scam_spotter.db")


def get_connection(path=None):
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path=None):
    """Create the tables if they do not exist (and upgrade an older database)."""
    with get_connection(path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators TEXT,
                language TEXT DEFAULT 'English',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")
        # Upgrade: databases made by the first version have no 'language' column
        columns = [row["name"] for row in conn.execute("PRAGMA table_info(checks)")]
        if "language" not in columns:
            conn.execute("ALTER TABLE checks ADD COLUMN language TEXT DEFAULT 'English'")
        # Upgrade: the first versions called the lowest level "Safe"; it is now "Low Risk"
        conn.execute("UPDATE checks SET risk_level = 'Low Risk' WHERE risk_level = 'Safe'")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                source TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")


# ---------------- checks (history) ----------------
def save_check(message, score, level, indicators, language="English", path=None):
    with get_connection(path) as conn:
        conn.execute(
            "INSERT INTO checks (message, score, risk_level, indicators, language) VALUES (?,?,?,?,?)",
            (message, score, level, json.dumps(indicators), language))


def get_history(limit=20, path=None):
    with get_connection(path) as conn:
        rows = conn.execute(
            "SELECT * FROM checks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    history = []
    for r in rows:
        item = dict(r)
        item["indicators"] = [i["description"] for i in json.loads(item["indicators"] or "[]")]
        history.append(item)
    return history


def clear_history(path=None):
    with get_connection(path) as conn:
        conn.execute("DELETE FROM checks")


# ---------------- reports ----------------
def save_report(message, source="Other", path=None):
    with get_connection(path) as conn:
        conn.execute("INSERT INTO reports (message, source) VALUES (?,?)", (message, source))


def get_reports(limit=5, path=None):
    with get_connection(path) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,))]


def count_reports(path=None):
    with get_connection(path) as conn:
        return conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]


# ---------------- statistics ----------------
def get_stats(path=None):
    """Collect every number the Statistics page needs, using simple SQL queries."""
    with get_connection(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
        avg = conn.execute("SELECT AVG(score) FROM checks").fetchone()[0] or 0

        levels = {"Low Risk": 0, "Suspicious": 0, "High Risk": 0}
        for r in conn.execute("SELECT risk_level, COUNT(*) c FROM checks GROUP BY risk_level"):
            levels[r["risk_level"]] = levels.get(r["risk_level"], 0) + r["c"]

        languages = {"English": 0, "Hinglish": 0, "Hindi": 0}
        for r in conn.execute("SELECT COALESCE(language,'English') lang, COUNT(*) c FROM checks GROUP BY lang"):
            languages[r["lang"]] = r["c"]

        # Most common warning signs: indicators are stored as JSON text, so count them in Python
        signs = {}
        for r in conn.execute("SELECT indicators FROM checks"):
            for ind in json.loads(r["indicators"] or "[]"):
                if ind["rule"] != "combination":
                    signs[ind["description"]] = signs.get(ind["description"], 0) + 1
        top_signs = sorted(signs.items(), key=lambda kv: kv[1], reverse=True)[:6]

        # Checks per day for the last 7 days (days with no checks show 0)
        per_day = {}
        for r in conn.execute("SELECT DATE(created_at) d, COUNT(*) c FROM checks GROUP BY d"):
            per_day[r["d"]] = r["c"]
    days = []
    for n in range(6, -1, -1):
        d = date.today() - timedelta(days=n)
        days.append({"label": d.strftime("%d %b"), "count": per_day.get(d.isoformat(), 0)})
    # created_at is stored in UTC by SQLite; if "today" differs, show the latest 7 stored days instead
    if total and sum(x["count"] for x in days) == 0:
        latest = sorted(per_day.items())[-7:]
        days = [{"label": k[5:], "count": v} for k, v in latest]

    return {"total": total, "avg": round(avg), "levels": levels, "languages": languages,
            "top_signs": top_signs, "days": days, "reports": count_reports(path)}
