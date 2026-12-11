
from detector import analyze_message, analyze_url


def run_test(name, function, value, expected=None):

    try:
        result = function(value)

        assert isinstance(result, dict)
        assert result["risk_level"] in [
            "Safe", "Suspicious", "High Risk"
        ]

        if expected:
            assert result["risk_level"] == expected, (
                f"Expected {expected}, got {result['risk_level']}"
            )

        print(f"PASS: {name}")
        print("Result:", result["risk_level"])

    except Exception as error:
        print(f"FAIL: {name}")
        print("Reason:", error)

    print("-" * 45)


# Message tests
run_test(
    "Scam message",
    analyze_message,
    "URGENT! Verify your bank OTP immediately."
)

run_test(
    "Normal message",
    analyze_message,
    "Please send me the college assignment notes."
)


# URL tests
run_test(
    "Normal HTTPS URL",
    analyze_url,
    "https://example.com",
    "Safe"
)

run_test(
    "Suspicious URL",
    analyze_url,
    "http://example.com/login/verify",
    "Suspicious"
)

run_test(
    "Shortened URL",
    analyze_url,
    "https://bit.ly/abc123",
    "Suspicious"
)


# Invalid input test
try:
    analyze_url("not a valid url")
    print("FAIL: Invalid URL validation")
except ValueError:
    print("PASS: Invalid URL validation")
