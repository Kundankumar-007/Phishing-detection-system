import ipaddress
import re
from urllib.parse import unquote, urlparse


SUSPICIOUS_TLDs = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz",
    "club", "work", "click", "link", "info", "zip", "mov",
}

SHORTENING_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
}

OFFICIAL_BRAND_DOMAINS = {
    "google": ("google.com", "google.co"),
    "microsoft": ("microsoft.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.co"),
    "netflix": ("netflix.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "meta": ("meta.com",),
}


def _is_official_brand_domain(hostname, brand):
    official_suffixes = OFFICIAL_BRAND_DOMAINS[brand]
    return any(
        hostname == suffix or hostname.endswith("." + suffix)
        for suffix in official_suffixes
    )


def check_url(url):
    if not isinstance(url, str):
        return 100, ["Invalid URL"]

    score = 0
    reasons = []

    url = url.strip()
    if not url:
        return 100, ["Invalid URL"]

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except (ValueError, UnicodeError):
        return 100, ["Invalid or malformed URL"]

    if parsed.scheme not in ("http", "https") or not hostname:
        return 100, ["Invalid or unsupported URL scheme"]

    try:
        hostname.encode("ascii")
        ascii_hostname = hostname
    except UnicodeEncodeError:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()

    if parsed.scheme != "https":
        score += 25
        reasons.append("Website does not use HTTPS")

    # Length is stronger for full URLs and very long hostnames.
    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long")
    if len(hostname) > 75:
        score += 10
        reasons.append("Hostname is unusually long")

    # Detect IPv4 and IPv6 literals.
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False
    if is_ip_address:
        score += 30
        reasons.append("URL uses an IP address instead of a domain name")

    # Userinfo makes the visible host ambiguous to users.
    if "@" in url:
        score += 35
        reasons.append("URL contains '@' symbol")

    suspicious_host_words = [
        "login",
        "verify",
        "verification",
        "secure",
        "account",
        "update",
        "password",
        "signin",
        "bank",
        "confirm",
        "webscr",
    ]
    host_words = [
        word for word in suspicious_host_words
        if re.search(r"(?:^|[^a-z])" + re.escape(word) + r"(?:[^a-z]|$)", hostname)
    ]
    if host_words:
        score += min(8 * len(host_words), 20)
        reasons.append("Suspicious words found in hostname: " + ", ".join(host_words))

    suspicious_path_words = {"free", "winner", "claim", "prize", "gift", "bonus"}
    try:
        decoded_path = unquote(parsed.path).lower()
    except (UnicodeDecodeError, UnicodeError):
        decoded_path = parsed.path.lower()
    found_path_words = sorted(word for word in suspicious_path_words if word in decoded_path)
    if found_path_words:
        score += min(4 * len(found_path_words), 12)
        reasons.append("Suspicious words found in URL path: " + ", ".join(found_path_words))

    hyphen_count = hostname.count("-")
    if hyphen_count >= 6:
        score += 10
        reasons.append("Domain contains many hyphens")
    elif hyphen_count >= 3:
        score += 5
        reasons.append("Domain contains several hyphens")

    if hostname.count(".") >= 5:
        score += 10
        reasons.append("Hostname has an unusually high number of subdomains")

    if ascii_hostname.startswith("xn--") or ".xn--" in ascii_hostname:
        score += 15
        reasons.append("Domain uses Punycode, which can disguise characters")

    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDs:
        score += 10
        reasons.append("Domain uses a commonly abused top-level domain")

    if any(hostname == domain or hostname.endswith("." + domain) for domain in SHORTENING_DOMAINS):
        score += 20
        reasons.append("URL uses a URL-shortening service")

    for brand, suffixes in OFFICIAL_BRAND_DOMAINS.items():
        if brand in hostname.replace("-", "") and not _is_official_brand_domain(hostname, brand):
            score += 20
            reasons.append("Domain resembles a protected brand name")
            break

    redirect_markers = (
        "redirect=", "url=", "next=", "dest=", "destination=", "continue="
    )
    query_lower = unquote(parsed.query).lower()
    if any(marker in query_lower for marker in redirect_markers):
        score += 8
        reasons.append("URL contains an external redirect parameter")

    if re.search(r"%(?:25)?[0-9a-f]{2}", url, re.IGNORECASE):
        score += 5
        reasons.append("URL contains encoded characters")

    try:
        port = parsed.port
    except ValueError:
        return 100, ["Invalid or malformed URL port"]
    if port is not None and port not in (80, 443):
        score += 10
        reasons.append("URL uses a non-standard port")

    score = min(score, 100)

    if score == 0:
        reasons.append("No major phishing indicators detected")

    return score, reasons