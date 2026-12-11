
from detector import analyze_message, analyze_url


print("\n========== MESSAGE TEST ==========")

message = "URGENT! Your bank account is blocked. Verify your OTP immediately."

result = analyze_message(message)

print(result)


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