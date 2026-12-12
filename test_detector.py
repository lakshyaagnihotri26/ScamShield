
from detector import analyze_message, analyze_url


import joblib

message_model = joblib.load("models/message_model.pkl")


def analyze_message(message):
    message = message.strip()

    if not message:
        raise ValueError("Please enter a message.")

    probabilities = message_model.predict_proba([message])[0]
    classes = message_model.classes_

    probability_map = dict(zip(classes, probabilities))

    safe_percentage = round(
        probability_map.get("safe", 0) * 100
    )

    scam_percentage = 100 - safe_percentage

    if scam_percentage >= 70:
        prediction = "Scam"
        risk_level = "High Risk"
        reasons = [
            "The message contains patterns associated with spam or suspicious messages.",
            "Do not share OTP, passwords or banking details."
        ]

    elif scam_percentage >= 40:
        prediction = "Suspicious"
        risk_level = "Medium Risk"
        reasons = [
            "The message has some suspicious patterns.",
            "Verify the sender before taking any action."
        ]

    else:
        prediction = "Safe"
        risk_level = "Low Risk"
        reasons = [
            "The model found fewer suspicious patterns.",
            "Always verify the sender before sharing personal information."
        ]

    return {
        "prediction": prediction,
        "risk_level": risk_level,
        "risk_score": scam_percentage,
        "safe_percentage": safe_percentage,
        "scam_percentage": scam_percentage,
        "reasons": reasons
    }



print("\n========== URL TEST ==========")

url = "http://example.com/login/verify"

result = analyze_url(url)

print(result)

print("\n===== IMPROVED URL TESTS =====")

test_urls = [
    "https://example.com",
    "http://example.com/login/verify",
    "https://bit.ly/abc123",
    "https://example.com:99999",
    "https://192.168.1.1/login",
    "https://example.com/path with spaces",
]

for test_url in test_urls:
    try:
        print("\nURL:", test_url)
        print(analyze_url(test_url))
    except ValueError as error:
        print("Validation Error:", error)