import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database, app as app_module


def make_client(tmp_path):
    database.DB_PATH = str(tmp_path / "test.db")
    database.init_db()
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def test_pages_load(tmp_path):
    c = make_client(tmp_path)
    for url in ["/", "/history", "/tips"]:
        assert c.get(url).status_code == 200


def test_analyze_saves_to_history_and_clears(tmp_path):
    c = make_client(tmp_path)
    r = c.post("/analyze", json={"message": "You won a lottery! Send OTP now http://bit.ly/a"})
    assert r.status_code == 200 and r.get_json()["level"] == "High Risk"
    assert b"lottery" in c.get("/history").data
    c.post("/history/clear")
    assert b"No messages checked yet" in c.get("/history").data


def test_empty_message_rejected(tmp_path):
    c = make_client(tmp_path)
    assert c.post("/analyze", json={"message": ""}).status_code == 400


def test_stats_page_empty_and_with_data(tmp_path):
    c = make_client(tmp_path)
    assert b"No checks yet" in c.get("/stats").data
    c.post("/analyze", json={"message": "You won a lottery! Send OTP now http://bit.ly/a"})
    c.post("/analyze", json={"message": "Lunch at 1 pm?"})
    page = c.get("/stats").data
    assert b"Messages checked" in page and b"Risk levels" in page


def test_report_form_and_api(tmp_path):
    c = make_client(tmp_path)
    assert c.post("/report", data={"message": "", "source": "SMS"}).status_code == 200   # shows an error, no crash
    r = c.post("/report", data={"message": "Fake KYC SMS", "source": "SMS"}, follow_redirects=True)
    assert b"Thank you" in r.data and b"Fake KYC SMS" in r.data
    assert c.post("/api/report", json={"message": "Another scam"}).status_code == 200
    assert c.post("/api/report", json={"message": ""}).status_code == 400


def test_old_database_is_upgraded(tmp_path):
    import sqlite3
    path = str(tmp_path / "old.db")
    with sqlite3.connect(path) as conn:   # database made by the first version (no 'language' column)
        conn.execute("CREATE TABLE checks (id INTEGER PRIMARY KEY AUTOINCREMENT, message TEXT NOT NULL, "
                     "score INTEGER NOT NULL, risk_level TEXT NOT NULL, indicators TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
        conn.execute("INSERT INTO checks (message, score, risk_level, indicators) VALUES ('old', 10, 'Safe', '[]')")
    database.init_db(path)
    stats = database.get_stats(path)
    assert stats["total"] == 1 and stats["levels"]["Low Risk"] == 1   # old 'Safe' rows become 'Low Risk'
