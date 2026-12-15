"""
phishing_scanner.py - Phishing URL & Link Scanner
Scans suspicious URLs from SMS, WhatsApp, Email for phishing/malware.
"""

import requests
import socket
import re
import base64
from datetime import datetime

# ============================================================
# ⚠️  PASTE YOUR GOOGLE SAFE BROWSING API KEY HERE ⚠️
# Get free key at: https://developers.google.com/safe-browsing
GOOGLE_API_KEY = "PASTE_YOUR_GOOGLE_API_KEY_HERE"
# ============================================================

# Known phishing/malware domains database (common in India)
KNOWN_MALICIOUS_DOMAINS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co",  # URL shorteners (suspicious)
    "free-recharge.in", "jio-offer.com", "airtel-free.com",
    "sbi-kyc-update.com", "paytm-kyc.in", "uidai-update.com",
    "income-tax-refund.in", "pm-kisan-yojana.com",
    "covid-relief-fund.in", "lottery-winner.in",
]

# Suspicious keywords in URLs (common phishing patterns in India)
SUSPICIOUS_KEYWORDS = [
    "free-recharge", "kyc-update", "account-verify", "otp-verify",
    "bank-update", "win-prize", "lottery", "lucky-draw",
    "covid-relief", "pm-yojana", "income-tax-refund",
    "aadhar-update", "pan-update", "uidai-verify",
    "free-data", "jio-free", "airtel-offer", "vi-offer",
    "click-here-win", "claim-prize", "verify-account",
    "update-kyc", "suspended-account", "urgent-action",
]

# Suspicious TLDs (top level domains) commonly used in phishing
SUSPICIOUS_TLDS = [
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".club", ".online", ".site", ".fun"
]


def extract_urls(text: str) -> list:
    """Extract all URLs from a text message."""
    url_pattern = re.compile(
        r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|'
        r'(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    )
    urls = url_pattern.findall(text)

    # Also find URLs without http
    domain_pattern = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
        r'+[a-zA-Z]{2,6}\b'
    )
    raw_domains = domain_pattern.findall(text)
    for d in raw_domains:
        if not any(d in u for u in urls):
            urls.append("http://" + d)

    return list(set(urls))


def check_google_safe_browsing(url: str) -> dict:
    """Check URL against Google Safe Browsing API."""
    if GOOGLE_API_KEY == "PASTE_YOUR_GOOGLE_API_KEY_HERE":
        return {"checked": False, "reason": "No Google API key provided"}

    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"

    payload = {
        "client": {"clientId": "droidshield", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANDROID", "ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(api_url, json=payload, timeout=5)
        data = response.json()
        matches = data.get("matches", [])
        if matches:
            threat_type = matches[0].get("threatType", "UNKNOWN")
            return {
                "checked": True,
                "is_malicious": True,
                "threat_type": threat_type,
                "source": "Google Safe Browsing"
            }
        return {"checked": True, "is_malicious": False}
    except Exception as e:
        return {"checked": False, "reason": str(e)}


def check_domain_suspicious(url: str) -> list:
    """Check URL for suspicious patterns."""
    reasons = []
    url_lower = url.lower()

    # Check known malicious domains
    for domain in KNOWN_MALICIOUS_DOMAINS:
        if domain in url_lower:
            reasons.append(f"Known suspicious domain: {domain}")

    # Check suspicious keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            reasons.append(f"Suspicious keyword detected: '{keyword}'")

    # Check suspicious TLDs
    for tld in SUSPICIOUS_TLDS:
        if url_lower.endswith(tld) or f"{tld}/" in url_lower:
            reasons.append(f"Suspicious domain extension: {tld}")

    # Check for IP address instead of domain (phishing trick)
    ip_pattern = re.compile(r'https?://(\d{1,3}\.){3}\d{1,3}')
    if ip_pattern.match(url):
        reasons.append("URL uses IP address instead of domain name — major red flag!")

    # Check for too many subdomains (phishing trick: sbi.fake-site.com)
    try:
        domain_part = url.split("//")[-1].split("/")[0]
        subdomain_count = domain_part.count(".")
        if subdomain_count >= 3:
            reasons.append(f"Too many subdomains ({subdomain_count}) — possible phishing!")
    except:
        pass

    # Check for lookalike domains (e.g. paypa1.com, g00gle.com)
    lookalikes = {
        "sbi": ["sb1", "sb-i", "sbl"],
        "paytm": ["pay-tm", "paytm-", "p4ytm"],
        "google": ["g00gle", "googIe", "g-oogle"],
        "amazon": ["amaz0n", "amazom", "amzon"],
        "flipkart": ["fl1pkart", "flipkart-", "fIipkart"],
        "uidai": ["uidai-", "u1dai", "uid-ai"],
        "incometax": ["income-tax", "incometax-", "i-tax"],
    }
    for real, fakes in lookalikes.items():
        for fake in fakes:
            if fake in url_lower:
                reasons.append(f"Lookalike domain detected — impersonating '{real}'!")

    return reasons


def check_url_reachable(url: str) -> dict:
    """Check if URL is reachable and get basic info."""
    try:
        response = requests.head(url, timeout=5, allow_redirects=True)
        final_url = response.url
        redirected = final_url != url
        return {
            "reachable": True,
            "status_code": response.status_code,
            "redirected": redirected,
            "final_url": final_url if redirected else None,
            "https": url.startswith("https://")
        }
    except:
        return {"reachable": False, "https": url.startswith("https://")}


def scan_url(url: str) -> dict:
    """Scan a single URL for phishing/malware indicators."""
    result = {
        "url": url,
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "suspicious_reasons": [],
        "google_safe_browsing": {},
        "connection_info": {},
        "risk_level": "SAFE",
        "risk_score": 0
    }

    # Check suspicious patterns
    reasons = check_domain_suspicious(url)
    result["suspicious_reasons"] = reasons

    # Check Google Safe Browsing
    gsb = check_google_safe_browsing(url)
    result["google_safe_browsing"] = gsb

    # Check connectivity
    conn = check_url_reachable(url)
    result["connection_info"] = conn

    # Calculate risk score
    score = 0
    score += len(reasons) * 20

    if gsb.get("is_malicious"):
        score += 80

    if conn.get("redirected"):
        score += 15

    if not conn.get("https"):
        score += 10

    # Determine risk level
    score = min(score, 100)
    result["risk_score"] = score

    if score >= 70:
        result["risk_level"] = "CRITICAL"
    elif score >= 40:
        result["risk_level"] = "HIGH"
    elif score >= 20:
        result["risk_level"] = "MEDIUM"
    elif score > 0:
        result["risk_level"] = "LOW"
    else:
        result["risk_level"] = "SAFE"

    return result


def scan_message(message: str) -> dict:
    """Scan a full SMS/WhatsApp message for phishing links."""
    print(f"\n[*] Scanning message for suspicious links...")
    urls = extract_urls(message)

    if not urls:
        print(f"  [✓] No URLs found in message")
        return {
            "message": message,
            "urls_found": 0,
            "results": [],
            "overall_risk": "SAFE"
        }

    print(f"  [✓] Found {len(urls)} URL(s) — scanning each one...")
    results = []
    for url in urls:
        print(f"  [*] Scanning: {url[:50]}...")
        result = scan_url(url)
        results.append(result)
        print(f"  [✓] Result: {result['risk_level']} (Score: {result['risk_score']}/100)")

    # Overall risk = highest individual risk
    risk_order = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    overall = "SAFE"
    for r in results:
        if risk_order.index(r["risk_level"]) > risk_order.index(overall):
            overall = r["risk_level"]

    return {
        "message": message[:100] + "..." if len(message) > 100 else message,
        "urls_found": len(urls),
        "results": results,
        "overall_risk": overall
    }


def print_phishing_report(scan_results: dict):
    """Print formatted phishing scan report."""
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

    RISK_COLORS = {
        "CRITICAL": RED, "HIGH": RED,
        "MEDIUM": YELLOW, "LOW": YELLOW, "SAFE": GREEN
    }

    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}{CYAN}  🔗 PHISHING LINK SCAN RESULTS{RESET}")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}")

    if "results" in scan_results:
        # Message scan results
        print(f"  URLs Found: {scan_results['urls_found']}")
        print()

        for r in scan_results["results"]:
            color = RISK_COLORS.get(r["risk_level"], GREEN)
            print(f"  URL: {r['url'][:55]}...")
            print(f"  Risk: {BOLD}{color}[{r['risk_level']}]{RESET} Score: {r['risk_score']}/100")

            if r["suspicious_reasons"]:
                print(f"  {RED}⚠️  Suspicious Indicators:{RESET}")
                for reason in r["suspicious_reasons"]:
                    print(f"    {RED}[!]{RESET} {reason}")

            gsb = r.get("google_safe_browsing", {})
            if gsb.get("is_malicious"):
                print(f"  {RED}🚨 Google Safe Browsing: {gsb['threat_type']}{RESET}")
            elif gsb.get("checked"):
                print(f"  {GREEN}[✓] Google Safe Browsing: CLEAN{RESET}")

            conn = r.get("connection_info", {})
            if conn.get("redirected"):
                print(f"  {YELLOW}[!] Redirects to: {conn['final_url']}{RESET}")
            if not conn.get("https"):
                print(f"  {YELLOW}[!] No HTTPS — connection is NOT secure{RESET}")
            print()

        overall = scan_results["overall_risk"]
        color = RISK_COLORS.get(overall, GREEN)
        print(f"  {BOLD}Overall Risk: {color}[{overall}]{RESET}")

    else:
        # Single URL scan
        color = RISK_COLORS.get(scan_results["risk_level"], GREEN)
        print(f"  URL        : {scan_results['url']}")
        print(f"  Risk Level : {BOLD}{color}[{scan_results['risk_level']}]{RESET}")
        print(f"  Score      : {scan_results['risk_score']}/100")

        if scan_results["suspicious_reasons"]:
            print(f"\n  {RED}⚠️  Suspicious Indicators:{RESET}")
            for reason in scan_results["suspicious_reasons"]:
                print(f"    {RED}[!]{RESET} {reason}")
        else:
            print(f"\n  {GREEN}[✓] No suspicious patterns detected{RESET}")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        input_text = " ".join(sys.argv[1:])
        results = scan_message(input_text)
        print_phishing_report(results)
    else:
        # Demo test
        test_messages = [
            "Congratulations! You won Rs.50,000. Click here: http://free-recharge.in/claim-prize?id=123",
            "Your SBI account is suspended. Update KYC: http://sbi-kyc-update.com/verify",
            "Normal message from friend: Let's meet tomorrow at 5pm",
        ]
        print("\n🧪 RUNNING DEMO TESTS...\n")
        for msg in test_messages:
            print(f"📱 Message: {msg[:60]}...")
            results = scan_message(msg)
            print_phishing_report(results)
            print("\n" + "─"*60 + "\n")