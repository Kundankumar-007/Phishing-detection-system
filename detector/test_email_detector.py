import unittest

try:
    from .email_detector import check_email
except ImportError:
    from email_detector import check_email


class EmailDetectorTests(unittest.TestCase):
    def test_normal_email_is_safe(self):
        score, reasons = check_email(
            "Hi Sam, the team meeting is scheduled for Tuesday at 10 AM."
        )
        self.assertEqual(score, 0)
        self.assertIn("No major phishing indicators detected", reasons)

    def test_suspicious_phrase_uses_configured_weight(self):
        score, reasons = check_email(
            "Please verify your account immediately."
        )
        self.assertGreaterEqual(score, 25)
        self.assertTrue(any("Suspicious phrase detected" in reason for reason in reasons))

    def test_sensitive_request_is_detected(self):
        score, reasons = check_email(
            "Send your credit card OTP and PIN to confirm your identity."
        )
        self.assertGreaterEqual(score, 15)
        self.assertIn("Email requests sensitive information", reasons)


if __name__ == "__main__":
    unittest.main()
