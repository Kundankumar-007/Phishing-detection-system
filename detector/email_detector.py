import re


def check_email(email_text):
    if not isinstance(email_text, str):
        return 0, ["Email content must be text"]

    score = 0
    reasons = []

    email_text = email_text.strip().lower()

    # 1. Suspicious keywords
    suspicious_keywords = {
        "urgent": 10,
        "verify your account": 15,
        "password": 10,
        "click here": 10,
        "login immediately": 15,
        "account suspended": 15,
        "winner": 10,
        "claim your prize": 15,
        "bank account": 10,
        "update your information": 10,
        "confirm your account": 10,
        "security alert": 10
    }

    for keyword, points in suspicious_keywords.items():
        if keyword in email_text:
            score += points
            reasons.append(
                f"Suspicious phrase detected: '{keyword}'"
            )

    # 2. Check for links
    links = re.findall(r"https?://\S+", email_text)

    if links:
        score += 20
        reasons.append("Email contains a link")

    # 3. Check for excessive exclamation marks
    if email_text.count("!") >= 3:
        score += 10
        reasons.append("Too many exclamation marks detected")

    # 4. Check for urgency
    urgency_words = [
        "immediately",
        "within 24 hours",
        "act now",
        "last chance",
        "do not ignore"
    ]

    found_urgency = []

    for word in urgency_words:
        if word in email_text:
            found_urgency.append(word)

    if found_urgency:
        score += 10
        reasons.append(
            "Urgency-related language detected"
        )

    # 5. Check for requests for sensitive information
    sensitive_words = [
        "credit card",
        "otp",
        "pin",
        "cvv",
        "bank details"
    ]

    found_sensitive = []

    for word in sensitive_words:
        if word in email_text:
            found_sensitive.append(word)

    if found_sensitive:
        score += 15
        reasons.append(
            "Email requests sensitive information"
        )

    # Limit score to 100
    score = min(score, 100)

    # Safe message
    if score == 0:
        reasons.append(
            "No major phishing indicators detected"
        )

    return score, reasons