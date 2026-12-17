import os
import re
import socket
import ipaddress
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import requests
import whois
from bs4 import BeautifulSoup

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "banking",
    "password", "signin", "confirm", "wallet", "recover"
}
TIMEOUT = 7
MAX_REDIRECTS = 4
MAX_BODY = 500_000

def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Enter a URL.")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise ValueError("Only valid HTTP or HTTPS URLs are supported.")
    if p.username or p.password:
        raise ValueError("URLs containing username/password credentials are not allowed.")
    if len(raw) > 2000:
        raise ValueError("URL is too long.")
    try:
        port = p.port
    except ValueError:
        raise ValueError("Invalid port in URL.")
    if port not in (None, 80, 443):
        raise ValueError("Only standard HTTP/HTTPS ports are allowed.")
    return raw

def public_host(host):
    """Reject localhost, private, loopback, link-local and reserved destinations."""
    try:
        addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    if not addresses:
        return False
    for item in addresses:
        ip = ipaddress.ip_address(item[4][0].split("%")[0])
        if not ip.is_global:
            return False
    return True

def safe_fetch(start_url):
    """Fetch with manual redirects so each destination is checked before connecting."""
    current = start_url
    session = requests.Session()
    session.headers.update({"User-Agent": "PhishingURLStudentProject/1.0"})
    history = []
    for _ in range(MAX_REDIRECTS + 1):
        p = urlparse(current)
        if not public_host(p.hostname):
            raise ValueError("The URL resolves to a private, local, or non-public address and was blocked.")
        response = session.get(
            current, timeout=TIMEOUT, allow_redirects=False,
            stream=True, verify=True
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                break
            history.append(current)
            current = normalize_url(urljoin(current, location))
            continue
        chunks = []
        total = 0
        for chunk in response.iter_content(8192):
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_BODY:
                break
            chunks.append(chunk)
        body = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
        final_url = response.url
        status = response.status_code
        response.close()
        return final_url, history, status, body
    raise ValueError("Too many redirects.")

def check_url_structure(url):
    p = urlparse(url)
    host = p.hostname or ""
    score, reasons = 0, []
    if "@" in p.netloc:
        score += 2; reasons.append("Contains @ symbol")
    if len(url) > 100:
        score += 1; reasons.append("Unusually long URL")
    try:
        ipaddress.ip_address(host)
        score += 2; reasons.append("Uses an IP address instead of a domain")
    except ValueError:
        pass
    if host.count("-") >= 3:
        score += 1; reasons.append("Multiple hyphens in hostname")
    if host.startswith("xn--") or ".xn--" in host:
        score += 1; reasons.append("Internationalized/punycode hostname")
    found = sorted(w for w in SUSPICIOUS_WORDS if w in url.lower())
    if found:
        score += 1; reasons.append("Contains login/verification-related keywords")
    return score, ("; ".join(reasons) if reasons else "No obvious suspicious URL patterns")

def check_domain_age(host):
    try:
        data = whois.whois(host)
        created = data.creation_date
        if isinstance(created, list):
            created = next((x for x in created if x), None)
        if not created:
            return "Unknown", "Domain registration date unavailable", 0
        if isinstance(created, str):
            created = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if created.tzinfo:
            created = created.astimezone(timezone.utc).replace(tzinfo=None)
        age = (datetime.utcnow() - created).days
        if age < 30:
            return "Suspicious", f"Domain is very new ({max(age, 0)} days)", 2
        if age < 180:
            return "Review", f"Domain is relatively new ({age} days)", 1
        return "Good", f"Domain age: {age} days", 0
    except Exception:
        return "Unknown", "WHOIS lookup unavailable", 0

def check_connection(host, scheme):
    if scheme != "https":
        return "Suspicious", "Website uses HTTP rather than HTTPS", 1
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                expiry = cert.get("notAfter", "not provided")
        return "Good", f"TLS certificate validated (expires: {expiry})", 0
    except Exception:
        return "Suspicious", "TLS certificate validation/connection failed", 2

def check_threat_intelligence(url):
    key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return "Unknown", "Google Safe Browsing API key is not configured", 0
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {
        "client": {"clientId": "student-phishing-detector", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        r = requests.post(endpoint, params={"key": key}, json=payload, timeout=TIMEOUT)
        r.raise_for_status()
        if r.json().get("matches"):
            return "Suspicious", "URL matched a Google Safe Browsing threat list", 5
        return "Good", "No match returned by Google Safe Browsing", 0
    except Exception:
        return "Unknown", "Threat intelligence service unavailable", 0

def check_page_behavior(html, page_url):
    soup = BeautifulSoup(html, "html.parser")
    forms = soup.find_all("form")
    passwords = soup.find_all("input", {"type": re.compile("^password$", re.I)})
    external_forms = 0
    for form in forms:
        action = form.get("action", "").strip()
        if action:
            target = urlparse(urljoin(page_url, action)).hostname
            if target and target.lower() != (urlparse(page_url).hostname or "").lower():
                external_forms += 1
    if external_forms:
        return "Suspicious", f"{external_forms} form(s) submit to a different hostname", 3
    if passwords:
        return "Review", f"Page contains {len(passwords)} password field(s); verify site legitimacy", 1
    return "Good", "No external form submission or password field detected", 0

def analyze_url(raw_url):
    url = normalize_url(raw_url)
    p = urlparse(url)
    host = p.hostname
    structure_score, structure_detail = check_url_structure(url)

    # Do not make outbound requests to private/local/reserved destinations.
    if not public_host(host):
        raise ValueError("This hostname does not resolve to a public IP address; scan blocked for safety.")

    threat_status, threat_detail, threat_score = check_threat_intelligence(url)
    age_status, age_detail, age_score = check_domain_age(host)
    conn_status, conn_detail, conn_score = check_connection(host, p.scheme)

    final_url, redirects, http_status, html = safe_fetch(url)
    nav_count = len(redirects)
    if nav_count > 2:
        nav_status, nav_detail, nav_score = "Suspicious", f"{nav_count} redirects observed", 2
    elif urlparse(final_url).hostname != host:
        nav_status, nav_detail, nav_score = "Suspicious", "Final page is on a different hostname", 2
    else:
        nav_status, nav_detail, nav_score = "Good", f"{nav_count} redirect(s); HTTP status {http_status}", 0

    page_status, page_detail, page_score = check_page_behavior(html, final_url)
    results = {
        "Threat Intelligence": [threat_status, threat_detail],
        "Domain Age": [age_status, age_detail],
        "Page Behaviour": [page_status, page_detail],
        "Navigation": [nav_status, nav_detail],
        "Connection Security": [conn_status, conn_detail],
        "URL Structure": [
            "Suspicious" if structure_score >= 2 else ("Review" if structure_score else "Good"),
            structure_detail
        ]
    }
    score = min(100, threat_score * 10 + age_score * 8 + conn_score * 8 +
                nav_score * 8 + page_score * 8 + structure_score * 8)
    if threat_score >= 5 or score >= 35:
        verdict = "PHISHING RISK"
    elif score >= 12 or any(v[0] in ("Suspicious", "Review") for v in results.values()):
        verdict = "SUSPICIOUS"
    else:
        verdict = "NO OBVIOUS THREATS FOUND"
    return {
        "url": url, "final_url": final_url, "verdict": verdict,
        "score": score, "results": results,
        "redirect_count": nav_count, "http_status": http_status
    }
