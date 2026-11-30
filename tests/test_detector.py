import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from detector import analyze


@pytest.mark.parametrize("msg,expected", [
    ("You have won a prize. Click this link now and enter your bank details.", "High Risk"),
    ("Dear customer, your KYC expires today. Update now at bit.ly/xyz or your account will be blocked.", "High Risk"),
    ("Please share your OTP and password immediately to verify your account.", "High Risk"),
    ("Work from home and earn Rs 5000 daily! Pay a registration fee to start.", "High Risk"),
    ("Your OTP is 482913. Do not share it with anyone.", "Low Risk"),
    ("Hi, are we still meeting for lunch tomorrow at 1 pm?", "Low Risk"),
    ("Your parcel is delayed, track here: https://example.com/track", "Low Risk"),
    ("Congratulations, claim your free gift at http://win-big.xyz", "High Risk"),
])
def test_risk_levels(msg, expected):
    assert analyze(msg)["level"] == expected


def test_empty_message_is_safe():
    r = analyze("   ")
    assert r["score"] == 0 and r["level"] == "Low Risk"


def test_score_is_capped_at_100():
    msg = ("urgent! you have won a lottery prize, share otp and password, pay a registration fee, "
           "click bit.ly/x, account will be blocked, work from home easy money")
    assert analyze(msg)["score"] == 100


def test_indicators_have_reasons_and_tips():
    r = analyze("Urgent! Send your OTP at http://192.168.1.5/login")
    names = [i["rule"] for i in r["indicators"]]
    assert "urgent_language" in names and "sensitive_request" in names and "suspicious_link" in names
    assert len(r["tips"]) > 0


# ---------- Hindi and Hinglish ----------
def test_hinglish_scam_is_high_risk():
    r = analyze("Aapne 10 lakh ka inaam jeeta hai! Abhi link par click karke apna bank khata number aur OTP bata dein.")
    assert r["level"] == "High Risk" and r["language"] == "Hinglish"


def test_hindi_devanagari_scam_is_high_risk():
    r = analyze("बधाई हो! आपने लॉटरी जीती है। तुरंत इस लिंक पर क्लिक करें और अपना OTP बताएं।")
    assert r["level"] == "High Risk" and r["language"] == "Hindi"


def test_normal_hinglish_chat_is_safe():
    assert analyze("Kal shaam 5 baje milte hain, theek hai?")["level"] == "Low Risk"


def test_whole_word_matching():
    # 'pin' must not be found inside 'shipping', nor 'otp' inside 'photo'
    assert analyze("Your shipping photo is ready")["score"] == 0


# ---------- prize / coupon / brand messages (a real Walmart-style scam was marked Safe before) ----------
@pytest.mark.parametrize("msg", [
    "Congratulations! You've won a $500 Walmart gift card. Claim your coupon now at http://walmart-rewards.top",
    "Walmart prize coupon: you are selected for a free $1000 voucher. Click here to claim.",
    "WALMART: You\u2019ve been selected to receive a reward coupon. Tap to claim before it expires.",
])
def test_brand_prize_messages_are_high_risk(msg):
    assert analyze(msg)["level"] == "High Risk"


def test_normal_brand_message_is_low_risk():
    assert analyze("Your Amazon order has shipped and will arrive tomorrow.")["level"] == "Low Risk"


def test_low_risk_always_has_a_caution_tip():
    tips = analyze("Hi, lunch tomorrow?")["tips"]
    assert "100% sure" in tips[0]


def test_generic_scams_not_low_risk():
    """Scams with brands/wording the rules never saw must still be flagged."""
    from samples import SCAMS_A, SCAMS_B
    missed = [m for m in SCAMS_A + SCAMS_B if analyze(m)["score"] < 30]
    assert len(missed) == 0, missed


def test_genuine_messages_not_flagged():
    from samples import GENUINE_A, GENUINE_B, GENUINE_C
    wrong = [m for m in GENUINE_A + GENUINE_B + GENUINE_C if analyze(m)["score"] >= 30]
    assert wrong == [], wrong


def test_action_floor():
    # asks to act (link) + problem sign => never Low Risk, even for an unknown brand
    assert analyze("Your Zorbo account has unusual activity. Check here: zorbo-help.top")["score"] >= 30
