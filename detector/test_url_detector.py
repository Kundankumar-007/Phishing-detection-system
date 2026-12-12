import unittest

try:
    from .url_detector import check_url
except ImportError:
    from url_detector import check_url


class UrlDetectorTests(unittest.TestCase):
    def test_https_normal_url_is_safe(self):
        score, reasons = check_url("https://www.example.com/products")
        self.assertLess(score, 40)
        self.assertIn("No major phishing indicators detected", reasons)

    def test_http_url_is_suspicious(self):
        score, reasons = check_url("http://example.com")
        self.assertGreaterEqual(score, 25)
        self.assertIn("Website does not use HTTPS", reasons)

    def test_ip_address_is_detected(self):
        score, reasons = check_url("https://192.168.1.1/login")
        self.assertGreaterEqual(score, 30)
        self.assertIn("URL uses an IP address instead of a domain name", reasons)

    def test_brand_impersonation_is_detected(self):
        score, reasons = check_url("https://paypal-security.example.com")
        self.assertGreaterEqual(score, 20)
        self.assertIn("Domain resembles a protected brand name", reasons)

    def test_login_keyword_in_hostname_is_weighted(self):
        score, reasons = check_url("https://login.example.com/account")
        self.assertGreaterEqual(score, 8)
        self.assertIn("Suspicious words found in hostname: login", reasons)

    def test_malformed_url_is_invalid(self):
        score, reasons = check_url("https://")
        self.assertEqual(score, 100)
        self.assertIn("Invalid or unsupported URL scheme", reasons)


if __name__ == "__main__":
    unittest.main()
