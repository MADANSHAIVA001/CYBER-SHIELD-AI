"""Rule-based URL feature analysis.

The URL is only *parsed as text* - it is never opened, resolved or
requested. Each check adds risk points that are shown to the user, so
the final score is always explainable.
"""
import ipaddress
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly",
              "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly"}
RISKY_TLDS = {"xyz", "top", "click", "link", "work", "support", "zip", "mov", "gq", "tk",
              "ml", "cf", "ga", "buzz", "country", "icu", "rest", "cam"}
KEYWORDS = ["login", "signin", "verify", "secure", "update", "account", "banking", "kyc",
            "otp", "upi", "refund", "reward", "claim", "suspend", "unlock", "confirm", "prize"]
TWO_PART_SUFFIXES = {"co.in", "gov.in", "ac.in", "org.in", "net.in", "nic.in", "res.in",
                     "co.uk", "com.au"}
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com"}, "icici": {"icicibank.com"}, "axis": {"axisbank.com"},
    "paytm": {"paytm.com"}, "phonepe": {"phonepe.com"}, "google": {"google.com", "google.co.in"},
    "amazon": {"amazon.in", "amazon.com"}, "flipkart": {"flipkart.com"},
    "paypal": {"paypal.com"}, "microsoft": {"microsoft.com"}, "netflix": {"netflix.com"},
    "instagram": {"instagram.com"}, "facebook": {"facebook.com"}, "whatsapp": {"whatsapp.com"},
    "irctc": {"irctc.co.in"}, "uidai": {"uidai.gov.in"}, "incometax": {"incometax.gov.in"},
    "apple": {"apple.com"},
}
_HOST_OK = re.compile(r"^[^\s/?#@:]+$")


def normalize(raw):
    """Validate and normalise user input. Raises ValueError with a friendly message."""
    url = (raw or "").strip()
    if not url:
        raise ValueError("Please enter a URL.")
    if len(url) > 2048:
        raise ValueError("The URL is too long (maximum 2048 characters).")
    if re.search(r"\s", url) or any(ord(c) < 32 for c in url):
        raise ValueError("A URL cannot contain spaces or control characters.")
    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if had_scheme and not url.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// and https:// URLs can be analysed.")
    parsed_url = url if had_scheme else "http://" + url
    try:
        p = urlparse(parsed_url)
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port
    except ValueError:
        raise ValueError("This does not look like a valid URL.")
    if not host or not _HOST_OK.match(host):
        raise ValueError("This does not look like a valid URL.")
    is_ip = _is_ip(host)
    if not is_ip and "." not in host:
        raise ValueError("Enter a full domain name such as example.com.")
    return url, p, host, port, had_scheme, is_ip


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host):
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def analyze_url(raw):
    url, p, host, port, had_scheme, is_ip = normalize(raw)
    reg = host if is_ip else registered_domain(host)
    labels = host.split(".")
    tld = labels[-1]
    path_query = (p.path or "") + ("?" + p.query if p.query else "")
    findings = []   # (points, text)

    def flag(points, text):
        findings.append({"points": points, "text": text})

    if is_ip:
        flag(30, "Uses a raw IP address instead of a domain name.")
    if "@" in p.netloc:
        flag(25, "Contains '@', which can hide the real destination of the link.")
    if host.startswith("xn--") or ".xn--" in host or not host.isascii():
        flag(25, "Uses internationalised (punycode) characters that can imitate a real brand.")
    if reg in SHORTENERS:
        flag(20, "Is a link shortener, so the final destination is hidden.")
    if tld in RISKY_TLDS:
        flag(15, f"Uses the '.{tld}' ending, which is frequently abused in scam campaigns.")
    if had_scheme and p.scheme == "http":
        flag(10, "Does not use HTTPS, so the connection is not encrypted.")
    if not is_ip and len(labels) - len(reg.split(".")) >= 3:
        flag(15, "Has many subdomains, a trick used to make a fake site look genuine.")
    if host.count("-") >= 2:
        flag(10, "Has several hyphens in the domain name.")
    digits = sum(c.isdigit() for c in host)
    if not is_ip and digits / max(len(host), 1) > 0.25:
        flag(10, "The domain contains an unusually high number of digits.")
    if len(url) > 75:
        flag(10, f"Is very long ({len(url)} characters).")
    if port and port not in (80, 443):
        flag(10, f"Uses an unusual port number ({port}).")
    if "//" in path_query or path_query.lower().count("%") >= 3:
        flag(10, "Has redirect-like or heavily encoded text in the path.")
    hits = sorted({k for k in KEYWORDS if k in (host + path_query).lower()})
    if len(hits) >= 2:
        flag(15, "Contains several sensitive words: " + ", ".join(hits[:5]) + ".")
    elif len(hits) == 1:
        flag(5, f"Contains the sensitive word '{hits[0]}'.")
    if not is_ip:
        for brand, legit in BRANDS.items():
            if brand in host and reg not in legit:
                flag(35, f"The domain mentions '{brand}' but is not an official {brand} domain "
                         f"(official: {', '.join(sorted(legit))}).")
                break

    score = min(sum(f["points"] for f in findings), 100)
    if score >= 45:
        level, label = "danger", "High risk"
    elif score >= 20:
        level, label = "warning", "Suspicious"
    else:
        level, label = "safe", "No obvious red flags"

    return {
        "url": url,
        "risk_score": score,
        "level": level,
        "label": label,
        "findings": findings,
        "features": {
            "Host": host,
            "Registered domain": reg,
            "Scheme": p.scheme if had_scheme else "not given",
            "Length": len(url),
            "Subdomains": 0 if is_ip else max(len(labels) - len(reg.split(".")), 0),
            "Digits in host": digits,
            "Hyphens in host": host.count("-"),
            "Uses IP address": is_ip,
        },
        "recommendations": _recommendations(level),
        "note": "This is a text-only analysis. The link was NOT opened, and the score is not a guarantee of safety.",
    }


def _recommendations(level):
    common = ["Do not enter passwords, OTPs, UPI PINs or card details on pages reached through unexpected links.",
              "Type the official website address yourself, or use the official app."]
    if level == "danger":
        return ["Do not open this link.", "Do not reply to the sender; delete or report the message."] + common
    if level == "warning":
        return ["Avoid opening this link unless you can confirm the sender through another channel."] + common
    return ["Even without red flags, check the spelling of the domain carefully.",
            "A clean result does not prove a site is safe."] + common
