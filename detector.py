"""
detector.py - Rule-based scam detection for Digital Dignity - Scam Spotter.

Each rule is a small function that looks at the message text and returns
True/False. Every rule has a weight (points) and a safety tip.
The final score is the sum of the weights of the rules that matched
(capped at 100) and is converted into a risk level.
"""
import re

# ---------- Keyword lists (easy to extend) ----------
URGENT_WORDS = [
    "urgent", "immediately", "act now", "right now", "expires today",
    "last chance", "within 24 hours", "hurry", "final notice",
    "today only", "limited time", "asap", "verify now",
]
SENSITIVE_WORDS = [
    "otp", "pin", "cvv", "password", "passcode", "aadhaar", "aadhar",
    "pan card", "bank details", "account number", "card number",
    "card details", "upi pin", "net banking", "login details",
]
PAYMENT_WORDS = [
    "send money", "transfer", "pay now", "registration fee", "processing fee",
    "pay a fee", "deposit", "advance payment", "pay rs", "pay ₹",
    "refundable fee", "security deposit", "scan the qr",
]
PRIZE_WORDS = [
    "you have won", "you won", "you've won", "youve won", "winner", "lottery", "prize", "congratulations",
    "congrats", "lucky draw", "cashback", "free gift", "reward points", "claim your",
    "gift card", "coupon", "voucher", "giveaway", "lucky", "reward coupon", "cash reward",
    "you are selected", "you have been selected", "you've been selected", "been selected", "selected to receive",
    "claim now", "claim it", "to claim", "claim before", "claim within",
]

# Well-known brands that scammers pretend to be (a brand together with an offer or request is a warning sign)
BRANDS = [
    "walmart", "amazon", "flipkart", "paytm", "phonepe", "google pay", "gpay", "netflix", "apple", "microsoft",
    "facebook", "instagram", "whatsapp", "paypal", "myntra", "jio", "airtel", "irctc", "dhl", "fedex",
    "bluedart", "india post", "sbi", "hdfc", "icici", "axis bank", "kbc", "lic",
]
BRAND_OFFER_WORDS = [
    "won", "prize", "gift card", "coupon", "voucher", "reward", "selected", "refund", "claim", "verify",
    "suspended", "blocked", "kyc", "update your", "lucky",
]
JOB_WORDS = [
    "work from home", "easy money", "earn daily", "part time job",
    "earn rs", "earn ₹", "no experience needed", "guaranteed income",
    "hiring urgently", "data entry job",
]
THREAT_WORDS = [
    "account will be blocked", "account blocked", "account suspended",
    "kyc", "legal action", "arrest", "sim will be deactivated",
    "electricity will be cut", "your account has been locked", "suspended",
]
# ---------- General signs (work for any brand or wording, not just known examples) ----------
MONEY_LURE_WORDS = [
    "invest", "guaranteed return", "guaranteed returns", "double your money", "3x", "profit", "high returns",
    "stock tips", "trading tips", "crypto", "pre-approved", "instant loan", "loan of rs", "no documents needed",
    "earn rs", "per week", "per hour", "high pay", "online task", "task work", "like youtube",
    "usd", "million", "bitcoin", "btc", "double your", "double your bitcoin", "inheritance", "beneficiary",
]
FEE_WORDS = [
    "fee", "fine", "penalty", "late charge", "late charges", "charge", "charges", "challan", "customs",
    "clearance", "unpaid", "overdue", "pending amount", "outstanding", "redelivery",
]
ACCOUNT_PROBLEM_WORDS = [
    "disconnected", "deactivated", "frozen", "will be stopped", "will be cut", "power will be cut",
    "will be deleted", "on hold", "held", "violates", "illegal", "used in a crime", "cyber police", "police", "unusual activity", "wallet closure",
    "has been used", "not you", "could not be delivered", "could not process", "failed", "expiring",
    "expired", "will expire", "court notice", "freeze", "restricted", "limited access",
]
GOOD_NEWS_WORDS = [
    "eligible", "approved", "shortlisted", "chosen", "randomly chosen", "bonus", "grant", "scholarship",
    "refund", "waiting for you", "special offer", "exclusive offer",
]
CONTACT_WORDS = [
    "call", "whatsapp", "telegram", "reply with", "message us", "dm us", "contact us", "send your details",
    "customer care", "helpline", "join our", "register now", "apply now", "apply here", "fill the",
]
INFO_REQUEST_WORDS = [
    "your full name", "send your details", "your details", "bank account", "policy number", "your bank",
    "debit card", "credit card details", "date of birth", "selfie", "id proof", "your address",
]
PERSONAL_PLEA_WORDS = [
    "new number", "is this still your number", "i lost my phone", "in trouble", "need money", "need rs",
    "accidentally sent", "sent by mistake", "return it", "will explain later", "hi mom", "hi dad",
    "gift parcel", "stationed overseas", "send me money",
]
PHONE_PATTERN = re.compile(r"(\+?\d[\d x]{8,}\d|\b\d{10}\b|9x{4,}|\d{2}x{6,})", re.I)
SHORTENERS = ["bit.ly", "tinyurl", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl"]
ODD_TLDS = [".xyz", ".top", ".click", ".info", ".online", ".site", ".buzz", ".work", ".tk", ".ml"]

# ---------- Hindi (Devanagari) and Hinglish (Hindi in English letters) keywords ----------
HI_URGENT = ["turant", "jaldi", "abhi click", "aaj hi", "aakhri mauka", "24 ghante",
             "\u0924\u0941\u0930\u0902\u0924", "\u091c\u0932\u094d\u0926\u0940", "\u0906\u0916\u093c\u093f\u0930\u0940 \u092e\u094c\u0915\u093e", "\u0906\u091c \u0939\u0940"]
HI_SENSITIVE = ["otp bata", "otp share", "otp do", "pin bata", "password bata", "cvv bata", "card number bata",
                "khata number", "bank khata", "aadhaar number bata",
                "\u0913\u091f\u0940\u092a\u0940", "\u092a\u093e\u0938\u0935\u0930\u094d\u0921", "\u092a\u093f\u0928 \u0928\u0902\u092c\u0930", "\u0916\u093e\u0924\u093e \u0928\u0902\u092c\u0930", "\u0906\u0927\u093e\u0930 \u0928\u0902\u092c\u0930", "\u092c\u0948\u0902\u0915 \u0935\u093f\u0935\u0930\u0923"]
HI_PAYMENT = ["paise bhejo", "paisa bhejo", "rupaye bhejo", "fees bharo", "fee bharo", "fees jama", "registration fees",
              "\u092a\u0948\u0938\u0947 \u092d\u0947\u091c\u0947\u0902", "\u0930\u0941\u092a\u092f\u0947 \u092d\u0947\u091c\u0947\u0902", "\u092b\u0940\u0938 \u091c\u092e\u093e", "\u0936\u0941\u0932\u094d\u0915 \u091c\u092e\u093e"]
HI_PRIZE = ["inaam", "jeet liya", "jeeta hai", "jeete hain", "badhai ho", "lucky winner", "muft gift",
            "\u0907\u0928\u093e\u092e", "\u092c\u0927\u093e\u0908 \u0939\u094b", "\u0932\u0949\u091f\u0930\u0940", "\u091c\u0940\u0924\u093e \u0939\u0948", "\u092e\u0941\u092b\u094d\u0924 \u0909\u092a\u0939\u093e\u0930"]
HI_JOB = ["ghar baithe kamao", "ghar baithe paise", "ghar baithe kamaye", "rozana kamao", "kaam ghar se",
          "\u0918\u0930 \u092c\u0948\u0920\u0947 \u0915\u092e\u093e\u090f\u0902", "\u0930\u094b\u091c\u093c \u0915\u092e\u093e\u090f\u0902", "\u0906\u0938\u093e\u0928 \u0915\u092e\u093e\u0908"]
HI_THREAT = ["khata band", "account band", "khata block", "account block", "sim band", "giraftar", "kanooni karwai",
             "\u0916\u093e\u0924\u093e \u092c\u0902\u0926", "\u0916\u093e\u0924\u093e \u092c\u094d\u0932\u0949\u0915", "\u0917\u093f\u0930\u092b\u094d\u0924\u093e\u0930", "\u0915\u093e\u0928\u0942\u0928\u0940 \u0915\u093e\u0930\u094d\u0930\u0935\u093e\u0908"]
HI_LINK = ["link par click", "link pe click", "click karein", "click kijiye", "\u0932\u093f\u0902\u0915 \u092a\u0930 \u0915\u094d\u0932\u093f\u0915", "\u0932\u093f\u0902\u0915 \u092a\u0930 \u091f\u0948\u092a"]

# Merge: every rule now understands English + Hindi + Hinglish
URGENT_WORDS += HI_URGENT
SENSITIVE_WORDS += HI_SENSITIVE
PAYMENT_WORDS += HI_PAYMENT
PRIZE_WORDS += HI_PRIZE
JOB_WORDS += HI_JOB
THREAT_WORDS += HI_THREAT
HINDI_WORDS = HI_URGENT + HI_SENSITIVE + HI_PAYMENT + HI_PRIZE + HI_JOB + HI_THREAT + HI_LINK
DEVANAGARI = re.compile(r"[\u0900-\u097F]")

URL_PATTERN = re.compile(r"(https?://[^\s]+|www\.[^\s]+|\b[\w-]+\.(?:com|in|net|org|xyz|top|click|info|online|site|buzz|work|tk|ml|co|ly|gl)\b/?[^\s]*)", re.I)
LINK_PHRASES = ["click this link", "click the link", "click here", "tap the link", "tap here", "open this link"]
LINK_PHRASES += HI_LINK   # Hindi/Hinglish "click" phrases
IP_URL_PATTERN = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}")
# An OTP the bank itself sent: "Your OTP is 1234. Do not share" -> not a scam
SAFE_OTP_PATTERN = re.compile(r"do not share|don't share|never share", re.I)


def _has_word(text, word):
    """True if `word` appears in `text` as a whole word/phrase (so 'pin' is not found in 'shipping')."""
    pattern = re.escape(word)
    if word[0].isascii() and word[0].isalnum():
        pattern = r"(?<![a-z0-9])" + pattern
    if word[-1].isascii() and word[-1].isalnum():
        pattern = pattern + r"(?![a-z0-9])"
    return re.search(pattern, text) is not None


def _has_any(text, words):
    """Return the list of words from `words` found in `text`."""
    return [w for w in words if _has_word(text, w)]


def _host(url):
    """Return just the domain part of a URL, e.g. 'http://a.xyz/path' -> 'a.xyz'."""
    url = re.sub(r"^https?://", "", url)
    return re.split(r"[/?#:]", url)[0].rstrip(".,")


def find_urls(text):
    return URL_PATTERN.findall(text)


# ---------- Rules ----------
def rule_urgent(text):
    found = _has_any(text, URGENT_WORDS)
    return bool(found), found


def rule_link(text):
    urls = find_urls(text)
    phrases = _has_any(text, LINK_PHRASES)
    return bool(urls or phrases), urls + phrases


def rule_bad_link(text):
    """Shortened links, IP-address links or unusual domain endings."""
    reasons = []
    for u in find_urls(text):
        low = u.lower()
        if any(s in low for s in SHORTENERS):
            reasons.append(low)
        elif IP_URL_PATTERN.search(low):
            reasons.append(low)
        elif any(_host(low).endswith(t) for t in ODD_TLDS):
            reasons.append(low)
    return bool(reasons), reasons


def rule_sensitive(text):
    found = _has_any(text, SENSITIVE_WORDS)
    # Bank-style "Your OTP is 123456. Do not share it." is a warning, not a request.
    if found and SAFE_OTP_PATTERN.search(text):
        asks = re.search(r"(send|share|enter|tell|give|provide|reply|submit|confirm|update).{0,40}"
                         r"(otp|pin|cvv|password|aadhaar|aadhar|card|account)", text, re.I)
        if not asks:
            return False, []
    return bool(found), found


def rule_payment(text):
    found = _has_any(text, PAYMENT_WORDS)
    return bool(found), found


def rule_prize(text):
    found = _has_any(text, PRIZE_WORDS)
    return bool(found), found


def rule_job(text):
    found = _has_any(text, JOB_WORDS)
    return bool(found), found


def rule_brand(text):
    """A famous brand name together with an offer or a request can be a fake message pretending to be that brand."""
    brands = _has_any(text, BRANDS)
    offers = _has_any(text, BRAND_OFFER_WORDS)
    return bool(brands and offers), brands[:2] + offers[:2]


def rule_threat(text):
    found = _has_any(text, THREAT_WORDS)
    return bool(found), found


def rule_money_lure(text):
    found = _has_any(text, MONEY_LURE_WORDS)
    return bool(found), found


def rule_fee(text):
    found = _has_any(text, FEE_WORDS)
    money = re.search(r"(rs\.?|\u20b9|\$|usd|inr)\s?\d", text) or "pay" in text
    return bool(found and money), found


def rule_account_problem(text):
    found = _has_any(text, ACCOUNT_PROBLEM_WORDS)
    return bool(found), found


def rule_good_news(text):
    found = _has_any(text, GOOD_NEWS_WORDS)
    return bool(found), found


def rule_contact(text):
    found = _has_any(text, CONTACT_WORDS)
    phone = PHONE_PATTERN.search(text)
    if phone:
        found = found + [phone.group(0).strip()]
    return bool(found), found


def rule_info_request(text):
    found = _has_any(text, INFO_REQUEST_WORDS)
    return bool(found), found


def rule_personal_plea(text):
    found = _has_any(text, PERSONAL_PLEA_WORDS)
    return bool(found), found


# name: (function, weight, description, tip)
RULES = {
    "urgent_language": (rule_urgent, 15,
        "Urgent or pressuring language",
        "Scammers rush you so you do not think. Pause and verify before acting."),
    "contains_link": (rule_link, 10,
        "Contains a link",
        "Do not click links in unexpected messages. Type the official website yourself."),
    "suspicious_link": (rule_bad_link, 25,
        "Suspicious link (shortened, IP-based or unusual domain)",
        "Shortened or odd-looking links often hide fake websites."),
    "sensitive_request": (rule_sensitive, 45,
        "Asks for sensitive information (OTP, PIN, password, bank details)",
        "Never share your OTP, PIN, CVV or password with anyone, even if they claim to be from the bank."),
    "payment_request": (rule_payment, 25,
        "Unexpected payment or fee request",
        "Genuine jobs, banks and prizes never ask you to pay a fee first."),
    "prize_claim": (rule_prize, 25,
        "Prize, lottery or reward claim",
        "You cannot win a contest you never entered. Ignore such messages."),
    "fake_job": (rule_job, 30,
        "Too-good-to-be-true job offer",
        "Verify the company on its official website and never pay to get a job."),
    "brand_offer": (rule_brand, 20,
        "Famous brand name used with an offer or request (may be a fake pretending to be that brand)",
        "Check the offer on the brand's real website or app. Never use the link in the message."),
    "threat_impersonation": (rule_threat, 25,
        "Threat or impersonation (account blocked, KYC, legal action)",
        "Banks do not threaten you by message. Call the number on your card or visit the branch."),
    "money_lure": (rule_money_lure, 30,
        "Easy money, investment, loan or big-money offer",
        "Real investments never guarantee profit and real jobs never pay huge money for simple tasks."),
    "fee_or_penalty": (rule_fee, 15,
        "Asks you to pay a fee, fine or charge",
        "Check any bill, fine or parcel charge in the official app or website, not through the message."),
    "account_problem": (rule_account_problem, 15,
        "Says something will stop, be blocked or is stuck unless you act",
        "Scammers invent a problem so you panic. Check directly with the company."),
    "good_news": (rule_good_news, 10,
        "Unexpected good news (eligible, approved, refund, free)",
        "Unexpected good news that needs action from you is a classic bait."),
    "contact_request": (rule_contact, 10,
        "Asks you to call, message or join someone you do not know",
        "Do not call numbers or join groups from unexpected messages."),
    "info_request": (rule_info_request, 25,
        "Asks for personal or bank details",
        "Never send personal or bank details to someone who contacted you first."),
    "personal_plea": (rule_personal_plea, 30,
        "Looks like a 'new number' / 'in trouble' / 'sent by mistake' money story",
        "Call the real person on their old number before sending any money."),
}

GENERAL_TIPS = [
    "When unsure, contact the organisation using its official website or phone number.",
    "Report scams at cybercrime.gov.in or call the cyber crime helpline 1930 (India).",
]


def risk_level(score):
    if score >= 60:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Low Risk"


def detect_language(text):
    """Very simple language guess: Hindi (Devanagari script), Hinglish (Hindi words in English letters) or English."""
    if DEVANAGARI.search(text):
        return "Hindi"
    if any(_has_word(text, w) for w in HINDI_WORDS if w.isascii()):
        return "Hinglish"
    return "English"


def analyze(message):
    """Analyze a message. Returns a dictionary with score, level, indicators, tips."""
    text = (message or "").lower().strip()
    # phones often type curly quotes: make them plain so "you\u2019ve won" matches "you've won"
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    result = {"score": 0, "level": "Low Risk", "indicators": [], "tips": [], "language": "English"}
    if not text:
        return result

    result["language"] = detect_language(text)

    score = 0
    for name, (func, weight, description, tip) in RULES.items():
        matched, evidence = func(text)
        if matched:
            score += weight
            shown = ", ".join(dict.fromkeys(str(e) for e in evidence))[:80]
            result["indicators"].append({"rule": name, "description": description,
                                         "evidence": shown, "points": weight})
            result["tips"].append(tip)

    # Combination bonus: two or more "serious" signs together are much more likely a scam.
    serious = {"sensitive_request", "payment_request", "prize_claim", "fake_job", "threat_impersonation", "brand_offer"}
    if len(serious & {i["rule"] for i in result["indicators"]}) >= 2:
        score += 15
        result["indicators"].append({"rule": "combination", "description":
            "Several serious warning signs appear together", "evidence": "", "points": 15})

    # Action floor: a message that asks you to DO something (link / call / pay / reply) AND shows a
    # pressure, money or problem sign can never be called Low Risk, whatever the wording.
    rules_hit = {i["rule"] for i in result["indicators"]}
    ask = rules_hit & {"contains_link", "suspicious_link", "contact_request", "fee_or_penalty", "info_request"}
    bait = rules_hit - {"contains_link", "contact_request", "combination"}
    if ask and bait and score < 30:
        score = 30
        result["indicators"].append({"rule": "action_floor", "description":
            "Asks you to act and also shows a warning sign", "evidence": "", "points": 0})
    if len(rules_hit & {"money_lure", "fee_or_penalty", "account_problem", "good_news", "info_request",
                        "personal_plea", "urgent_language"}) >= 3:
        score += 10

    result["score"] = min(score, 100)
    result["level"] = risk_level(result["score"])
    if result["level"] == "Low Risk":
        # A checker can never be 100% sure, so even a clean result carries a caution
        result["tips"] = ["No common scam signs were found, but no checker is 100% sure. "
                          "Check who sent the message before you click, pay or share anything."] + result["tips"]
    result["tips"] += GENERAL_TIPS
    return result
