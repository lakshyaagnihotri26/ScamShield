
import re
import joblib
import ipaddress

from pathlib import Path
from urllib.parse import urlsplit


# Project paths
BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "message_model.pkl"


# Load trained ML model
def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Run train_model.py first."
        )

    return joblib.load(MODEL_PATH)


# Load model once when application starts
message_model = load_model()


# --------------------------------
# MESSAGE DETECTION
# --------------------------------

def analyze_message(message):

    message = message.strip()

    if not message:
        raise ValueError("Please enter a message.")

    prediction = message_model.predict([message])[0]

    probabilities = message_model.predict_proba([message])[0]

    classes = list(message_model.classes_)
    scam_probability = float(probabilities[classes.index("scam")])

    reasons = []

    suspicious_patterns = [
        (r"\b(otp|password|pin)\b",
         "Requests sensitive credentials"),

        (r"\b(urgent|immediately|expires today)\b",
         "Uses urgency or pressure"),

        (r"\b(prize|lottery|winner|reward|free gift)\b",
         "Contains reward or prize claims"),

        (r"\b(verify|blocked|suspended|kyc)\b",
         "Mentions account verification or suspension"),

        (r"\b(click here|claim now|limited time)\b",
         "Uses suspicious action phrases"),

        (r"\b(bank details|card details|personal information)\b",
         "Requests sensitive personal or financial information")
    ]

    for pattern, explanation in suspicious_patterns:
        if re.search(pattern, message, re.IGNORECASE):
            reasons.append(explanation)

    # Classification based on model probability
    if scam_probability >= 0.75:
        risk_level = "High Risk"

    elif scam_probability >= 0.40:
        risk_level = "Suspicious"

    else:
        risk_level = "Safe"

    return {
        "type": "Message",
        "prediction": prediction,
        "risk_level": risk_level,
        "risk_score": round(scam_probability * 100, 2),
        "reasons": reasons
    }


# --------------------------------
# URL DETECTION
# --------------------------------

def analyze_url(url):

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if any(char.isspace() or ord(char) < 32 for char in url):
        raise ValueError("URL must not contain spaces or control characters.")

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname

        # Validate port if supplied
        port = parsed.port

    except ValueError:
        raise ValueError("Invalid URL format or port.")

    if (
        parsed.scheme.lower() not in ("http", "https")
        or not hostname
        or not parsed.netloc
    ):
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Invalid domain name.")

    # Check IP address
    try:
        ip_address = ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        ip_address = None
        is_ip = False

    # Validate domain labels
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

    reasons = []
    score = 0

    # 1. IP-based URL
    if is_ip:
        score += 3
        reasons.append("Uses an IP address instead of a domain name")

        if isinstance(ip_address, ipaddress.IPv4Address):
            if any(int(part) > 255 for part in hostname.split(".")):
                raise ValueError("Invalid IP address.")

    # 2. Embedded username or password
    if parsed.username is not None or parsed.password is not None:
        score += 3
        reasons.append("Contains embedded login credentials")

    # 3. URL shorteners
    shorteners = {
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "rb.gy",
        "shorturl.at", "rebrand.ly"
    }

    if hostname in shorteners:
        score += 2
        reasons.append("Uses a URL shortening service")

    # 4. Suspicious keywords
    suspicious_words = [
        "login", "verify", "secure",
        "update", "account", "bank",
        "password", "wallet", "free",
        "claim", "prize", "signin",
        "confirm", "recovery"
    ]

    full_url = (hostname + parsed.path + parsed.query).lower()

    found_words = [
        word for word in suspicious_words
        if re.search(
            r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])",
            full_url
        )
    ]

    if found_words:
        score += 1
        reasons.append(
            "Contains suspicious terms: " + ", ".join(found_words)
        )

    # 5. Excessive subdomains
    if len(hostname.split(".")) > 4:
        score += 1
        reasons.append("Contains an unusually large number of subdomains")

    # 6. Very long URL
    if len(url) > 100:
        score += 1
        reasons.append("URL is unusually long")

    # 7. Punycode domain
    if "xn--" in hostname:
        score += 2
        reasons.append("Contains an internationalized punycode domain")

    # 8. HTTP instead of HTTPS
    if parsed.scheme.lower() == "http":
        score += 1
        reasons.append("Does not use HTTPS encryption")

    # 9. Unusual number of hyphens in hostname
    if hostname.count("-") >= 3:
        score += 1
        reasons.append("Domain contains multiple hyphens")

    # Final risk classification
    if score >= 4:
        risk_level = "High Risk"

    elif score >= 2:
        risk_level = "Suspicious"

    else:
        risk_level = "Safe"

    risk_score = min(score * 15, 100)

    if not reasons:
        reasons.append(
            "No suspicious patterns were detected by basic URL checks"
        )

    return {
        "type": "URL",
        "risk_level": risk_level,
        "risk_score": risk_score,
        "reasons": reasons
    }

    # Suspicious IP-based domain
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
        score += 2
        reasons.append("Uses an IP address instead of a domain name")

    # URL contains @ symbol
    if "@" in parsed.netloc:
        score += 2
        reasons.append("Contains an unusual @ symbol")

    # URL shorteners
    shorteners = {
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "rb.gy"
    }

    if hostname.lower() in shorteners:
        score += 2
        reasons.append("Uses a URL shortening service")

    # Suspicious words
    suspicious_words = [
        "login", "verify", "secure",
        "update", "account", "bank",
        "password", "wallet", "free",
        "claim", "prize"
    ]

    found_words = [
        word for word in suspicious_words
        if word in (hostname + parsed.path).lower()
    ]

    if found_words:
        score += 1
        reasons.append(
            "Contains suspicious terms: " + ", ".join(found_words)
        )

    # Excessive subdomains
    if len(hostname.split(".")) > 4:
        score += 1
        reasons.append("Contains an unusually large number of subdomains")

    # Very long URL
    if len(url) > 100:
        score += 1
        reasons.append("URL is unusually long")

    # Punycode domain
    if "xn--" in hostname.lower():
        score += 2
        reasons.append("Contains an internationalized punycode domain")

    # No HTTPS
    if parsed.scheme == "http":
        score += 1
        reasons.append("Does not use HTTPS encryption")

    # Final classification
    if score >= 4:
        risk_level = "High Risk"

    elif score >= 2:
        risk_level = "Suspicious"

    else:
        risk_level = "Safe"

    risk_score = min(score * 15, 100)

    if not reasons:
        reasons.append(
            "No suspicious patterns were detected by the basic checks"
        )

    return {
        "type": "URL",
        "risk_level": risk_level,
        "risk_score": risk_score,
        "reasons": reasons
    }
