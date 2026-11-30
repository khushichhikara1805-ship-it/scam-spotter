"""app.py - Flask web app for Digital Dignity - Scam Spotter."""
from flask import Flask, render_template, request, jsonify, redirect, url_for
import detector
import database

app = Flask(__name__)
database.init_db()

SOURCES = ["SMS", "WhatsApp", "Email", "Phone call", "Social media", "Other"]

EXAMPLES = [
    "You have won a prize. Click this link now and enter your bank details.",
    "Dear customer, your KYC expires today. Update now at bit.ly/xyz or your account will be blocked.",
    "Your OTP is 482913. Do not share it with anyone.",
    "Work from home and earn Rs 5000 daily! Pay a registration fee of Rs 500 to start.",
    "Hi, are we still meeting for lunch tomorrow at 1 pm?",
    "Congratulations! You've won a $500 Walmart gift card. Claim your coupon now before it expires.",
    "Aapne 10 lakh ka inaam jeeta hai! Abhi link par click karke apna bank khata number aur OTP bata dein.",
    "\u092c\u0927\u093e\u0908 \u0939\u094b! \u0906\u092a\u0928\u0947 \u0932\u0949\u091f\u0930\u0940 \u091c\u0940\u0924\u0940 \u0939\u0948\u0964 \u0924\u0941\u0930\u0902\u0924 \u0907\u0938 \u0932\u093f\u0902\u0915 \u092a\u0930 \u0915\u094d\u0932\u093f\u0915 \u0915\u0930\u0947\u0902 \u0914\u0930 \u0905\u092a\u0928\u093e OTP \u092c\u0924\u093e\u090f\u0902\u0964",
]


@app.route("/")
def home():
    return render_template("index.html", examples=EXAMPLES)


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "Please paste a message to check."}), 400
    if len(message) > 5000:
        return jsonify({"error": "Message is too long (max 5000 characters)."}), 400
    result = detector.analyze(message)
    database.save_check(message, result["score"], result["level"], result["indicators"], result["language"])
    return jsonify(result)


@app.route("/history")
def history():
    return render_template("history.html", history=database.get_history(20))


@app.route("/history/clear", methods=["POST"])
def clear():
    database.clear_history()
    return redirect(url_for("history"))


@app.route("/stats")
def stats():
    data = database.get_stats()
    # Build the CSS gradient for the doughnut chart (percentage of each risk level)
    total = data["total"] or 1
    safe = data["levels"]["Low Risk"] * 100 / total
    susp = data["levels"]["Suspicious"] * 100 / total
    donut = ("conic-gradient(#13b981 0 %.1f%%, #ff9f1c %.1f%% %.1f%%, #ef3b5c %.1f%% 100%%)"
             % (safe, safe, safe + susp, safe + susp)) if data["total"] else "#ece9fb"
    return render_template("stats.html", s=data, donut=donut)


@app.route("/report", methods=["GET", "POST"])
def report():
    error = None
    if request.method == "POST":
        message = (request.form.get("message") or "").strip()
        source = request.form.get("source") or "Other"
        if source not in SOURCES:
            source = "Other"
        if not message:
            error = "Please paste the scam message you want to report."
        elif len(message) > 5000:
            error = "Message is too long (max 5000 characters)."
        else:
            database.save_report(message, source)
            return redirect(url_for("report", done=1))
    return render_template("report.html", sources=SOURCES, error=error,
                           done=request.args.get("done"), recent=database.get_reports(5),
                           total=database.count_reports())


@app.route("/api/report", methods=["POST"])
def api_report():
    """Used by the 'Report this scam' button on the result card."""
    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()
    if not message or len(message) > 5000:
        return jsonify({"error": "Nothing to report."}), 400
    database.save_report(message, "Checked in Scam Spotter")
    return jsonify({"ok": True})


@app.route("/tips")
def tips():
    return render_template("tips.html")


if __name__ == "__main__":
    app.run(debug=True)
