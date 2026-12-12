
import re
import joblib
import ipaddress

from pathlib import Path
from urllib.parse import urlsplit


# =====================================
# PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "message_model.pkl"


# =====================================
# LOAD TRAINED MODEL
# =====================================

def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Run train_model.py first."
        )

    return joblib.load(MODEL_PATH)


message_model = load_model()


# =====================================
# MESSAGE DETECTION
# =====================================

def analyze_message(message):

    message = message.strip()

    if not message:
        raise ValueError("Please enter a message.")

    # Reject messages containing only symbols or punctuation
    if not any(char.isalnum() for char in message):
        raise ValueError(
            "Please enter a meaningful message containing letters or numbers."
        )

    # Get ML model prediction
    probabilities = message_model.predict_proba([message])[0]
    classes = [str(label).lower() for label in message_model.classes_]

    probability_map = dict(zip(classes, probabilities))

    # Support common dataset labels
    spam_probability = 0.0

    for label in ("spam", "scam", "fraud"):
        if label in probability_map:
            spam_probability = max(
                spam_probability,
                float(probability_map[label])
            )

    if not any(
        label in probability_map
        for label in ("spam", "scam", "fraud")
    ):
        for label in ("safe", "ham", "legitimate"):
            if label in probability_map:
                spam_probability = 1 - float(probability_map[label])
                break

    spam_probability = max(0.0, min(spam_probability, 1.0))

    reasons = []
    strong_scam_detected = False

    # ---------------------------------
    # STRONG SCAM PATTERNS
    # ---------------------------------

    strong_scam_patterns = [

        (
            r"\b(?:you\s+)?(?:have\s+)?won\b.{0,60}"
            r"(?:\b(?:prize|cash|reward|lottery|lakh|lakhs|rupees?)\b"
            r"|\b\d[\d,]*(?:\.\d+)?\s*(?:lakh|lakhs|crore|crores)?\b"
            r"|₹|\brs\.?\s*\d)",
            "Claims that you have won money or a prize"
        ),

        (
            r"\b(?:congratulations|congrats)\b.{0,80}"
            r"\b(?:winner|won|selected|reward|prize|lottery)\b",
            "Uses a prize-winning or reward announcement"
        ),

        (
            r"\b(?:claim|collect|receive)\b.{0,50}"
            r"\b(?:prize|reward|cash|lottery|winnings)\b",
            "Asks you to claim a prize or reward"
        ),

        (
            r"\b(?:pay|send|deposit)\b.{0,40}"
            r"\b(?:fee|tax|processing fee|registration fee)\b",
            "Requests payment of a fee"
        ),

        (
            r"\b(?:share|send|tell|provide)\b.{0,40}"
            r"\b(?:otp|password|pin|cvv)\b",
            "Requests sensitive authentication information"
        )
    ]

    for pattern, explanation in strong_scam_patterns:
        if re.search(pattern, message, re.IGNORECASE):
            strong_scam_detected = True
            reasons.append(explanation)

    # ---------------------------------
    # GENERAL SUSPICIOUS PATTERNS
    # ---------------------------------

    suspicious_patterns = [

        (
            r"\b(otp|password|pin|cvv)\b",
            "Mentions sensitive credentials"
        ),

        (
            r"\b(urgent|immediately|expires today|act now)\b",
            "Uses urgency or pressure"
        ),

        (
            r"\b(prize|lottery|winner|reward|free gift|winnings)\b",
            "Contains reward or prize-related claims"
        ),

        (
            r"\b(verify|blocked|suspended|kyc)\b",
            "Mentions account verification or suspension"
        ),

        (
            r"\b(click here|claim now|limited time)\b",
            "Uses suspicious action phrases"
        ),

        (
            r"\b(bank details|card details|personal information)\b",
            "Mentions sensitive personal or financial information"
        ),

        (
            r"\b(bit\.ly|tinyurl|cutt\.ly)\b",
            "Contains a shortened link"
        )
    ]

    for pattern, explanation in suspicious_patterns:
        if re.search(pattern, message, re.IGNORECASE):
            if explanation not in reasons:
                reasons.append(explanation)

    # ---------------------------------
    # FINAL MESSAGE CLASSIFICATION
    # ---------------------------------

    # Strong scam patterns override a low ML score.
    if strong_scam_detected:

        risk_score = max(
            round(spam_probability * 100),
            90
        )

        prediction = "Scam"
        risk_level = "High Risk"

    elif spam_probability >= 0.70:

        risk_score = round(spam_probability * 100)

        prediction = "Scam"
        risk_level = "High Risk"

        reasons.append(
            "The ML model detected strong similarities "
            "to spam or suspicious messages."
        )

    elif spam_probability >= 0.50:

        risk_score = round(spam_probability * 100)

        prediction = "Suspicious"
        risk_level = "Suspicious"

        reasons.append(
            "The ML model detected suspicious similarities."
        )

    else:

        risk_score = round(spam_probability * 100)

        prediction = "Safe"
        risk_level = "Safe"

        reasons.append(
            "The ML model detected fewer suspicious patterns."
        )

    safe_percentage = 100 - risk_score

    return {
        "type": "Message",
        "prediction": prediction,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "safe_percentage": safe_percentage,
        "scam_percentage": risk_score,
        "reasons": reasons
    }


# =====================================
# URL DETECTION
# =====================================

def analyze_url(url):

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if any(char.isspace() or ord(char) < 32 for char in url):
        raise ValueError(
            "URL must not contain spaces or control characters."
        )

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        raise ValueError("Invalid URL format or port.")

    if (
        parsed.scheme.lower() not in ("http", "https")
        or not hostname
        or not parsed.netloc
    ):
        raise ValueError(
            "Please enter a valid HTTP or HTTPS URL."
        )

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Invalid domain name.")

    # =================================
    # IP ADDRESS VALIDATION
    # =================================

    try:
        ipaddress.ip_address(hostname)
        is_ip = True

    except ValueError:
        is_ip = False

    # =================================
    # DOMAIN VALIDATION
    # =================================

    if not is_ip:

        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")

        except UnicodeError:
            raise ValueError("Invalid domain name.")

        labels = ascii_hostname.split(".")

        if (
            len(labels) < 2
            or any(
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label
                )
                for label in labels
            )
        ):
            raise ValueError("Please enter a valid domain name.")

    # =================================
    # RISK ANALYSIS
    # =================================

    reasons = []
    score = 0

    # 1. IP address instead of domain
    if is_ip:

        score += 3

        reasons.append(
            "Uses an IP address instead of a domain name"
        )

    # 2. Embedded credentials
    if parsed.username is not None or parsed.password is not None:

        score += 3

        reasons.append(
            "Contains embedded login credentials"
        )

    # 3. URL shorteners
    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly"
    }

    if hostname in shorteners:

        score += 2

        reasons.append(
            "Uses a URL shortening service"
        )

    # 4. Suspicious keywords
    suspicious_words = [
        "login",
        "verify",
        "secure",
        "update",
        "account",
        "bank",
        "password",
        "wallet",
        "free",
        "claim",
        "prize",
        "signin",
        "confirm",
        "recovery"
    ]

    full_url = (
        hostname + parsed.path + parsed.query
    ).lower()

    found_words = [
        word for word in suspicious_words
        if re.search(
            r"(?<![a-z0-9])"
            + re.escape(word)
            + r"(?![a-z0-9])",
            full_url
        )
    ]

    if found_words:

        score += 1

        reasons.append(
            "Contains suspicious terms: "
            + ", ".join(found_words)
        )

    # 5. Excessive subdomains
    if len(hostname.split(".")) > 4:

        score += 1

        reasons.append(
            "Contains an unusually large number of subdomains"
        )

    # 6. Very long URL
    if len(url) > 100:

        score += 1

        reasons.append(
            "URL is unusually long"
        )

    # 7. Punycode domain
    if "xn--" in hostname:

        score += 2

        reasons.append(
            "Contains an internationalized punycode domain"
        )

    # 8. HTTP instead of HTTPS
    if parsed.scheme.lower() == "http":

        score += 1

        reasons.append(
            "Does not use HTTPS encryption"
        )

    # 9. Multiple hyphens
    if hostname.count("-") >= 3:

        score += 1

        reasons.append(
            "Domain contains multiple hyphens"
        )

    # =================================
    # FINAL URL CLASSIFICATION
    # =================================

    if score >= 4:

        risk_level = "High Risk"

    elif score >= 2:

        risk_level = "Suspicious"

    else:

        risk_level = "Safe"

    risk_score = min(score * 15, 100)
    safe_percentage = 100 - risk_score

    if not reasons:

        reasons.append(
            "No suspicious patterns were detected "
            "by basic URL checks."
        )

    return {
        "type": "URL",
        "risk_level": risk_level,
        "risk_score": risk_score,
        "safe_percentage": safe_percentage,
        "scam_percentage": risk_score,
        "reasons": reasons
    }
