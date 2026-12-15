"""
virustotal.py - VirusTotal API Integration
Scans APK files against 70+ antivirus engines using VirusTotal API v3.
"""

import requests
import hashlib
import time
import os
from datetime import datetime

# ============================================================
# ⚠️  PASTE YOUR VIRUSTOTAL API KEY HERE ⚠️
API_KEY = "b3beb1ba089307617f98861e8ea82507e7371102ce5ea7a7aa7f5e88f3d26383"
# ============================================================

BASE_URL = "https://www.virustotal.com/api/v3"

HEADERS = {
    "x-apikey": API_KEY
}


def get_file_hash(file_path: str) -> str:
    """Calculate SHA256 hash of the APK file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def check_existing_report(file_hash: str) -> dict:
    """Check if VirusTotal already has a report for this file."""
    url = f"{BASE_URL}/files/{file_hash}"
    response = requests.get(url, headers=HEADERS)

    if response.status_code == 200:
        return response.json()
    return None


def upload_file(file_path: str) -> str:
    """Upload APK file to VirusTotal for scanning."""
    file_size = os.path.getsize(file_path)

    # Use large file upload URL if file > 32MB
    if file_size > 32 * 1024 * 1024:
        url_response = requests.get(
            f"{BASE_URL}/files/upload_url",
            headers=HEADERS
        )
        upload_url = url_response.json().get("data")
    else:
        upload_url = f"{BASE_URL}/files"

    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f, "application/octet-stream")}
        response = requests.post(upload_url, headers=HEADERS, files=files)

    if response.status_code == 200:
        return response.json().get("data", {}).get("id")
    return None


def get_analysis_result(analysis_id: str) -> dict:
    """Poll VirusTotal for analysis results."""
    url = f"{BASE_URL}/analyses/{analysis_id}"

    print(f"  [*] Waiting for VirusTotal analysis", end="", flush=True)
    for _ in range(20):  # Wait max 60 seconds
        response = requests.get(url, headers=HEADERS)
        data = response.json()
        status = data.get("data", {}).get("attributes", {}).get("status")

        if status == "completed":
            print(" ✓")
            return data
        print(".", end="", flush=True)
        time.sleep(3)

    print(" timeout")
    return None


def parse_results(vt_data: dict) -> dict:
    """Parse VirusTotal results into clean format."""
    try:
        attrs = vt_data.get("data", {}).get("attributes", {})

        # Handle both file report and analysis result formats
        stats = attrs.get("last_analysis_stats") or attrs.get("stats", {})
        results = attrs.get("last_analysis_results") or attrs.get("results", {})

        malicious   = stats.get("malicious", 0)
        suspicious  = stats.get("suspicious", 0)
        undetected  = stats.get("undetected", 0)
        total       = malicious + suspicious + undetected + stats.get("harmless", 0)

        # Get list of engines that flagged it
        flagged_by = []
        for engine, result in results.items():
            if result.get("category") in ("malicious", "suspicious"):
                flagged_by.append({
                    "engine": engine,
                    "result": result.get("result", "Malware"),
                    "category": result.get("category")
                })

        # Calculate risk
        if total == 0:
            detection_rate = 0
        else:
            detection_rate = round((malicious + suspicious) / total * 100, 1)

        if detection_rate >= 50:
            risk_level = "CRITICAL"
        elif detection_rate >= 20:
            risk_level = "HIGH"
        elif detection_rate >= 5:
            risk_level = "MEDIUM"
        elif detection_rate > 0:
            risk_level = "LOW"
        else:
            risk_level = "CLEAN"

        return {
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_engines": total,
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "detection_rate": detection_rate,
            "risk_level": risk_level,
            "flagged_by": flagged_by[:10],  # Top 10 detections
            "errors": []
        }

    except Exception as e:
        return {
            "errors": [f"Failed to parse results: {str(e)}"],
            "risk_level": "UNKNOWN"
        }


def scan_with_virustotal(file_path: str) -> dict:
    """Main function — scan APK with VirusTotal."""

    if API_KEY == "PASTE_YOUR_API_KEY_HERE":
        return {
            "errors": ["⚠️  Please add your VirusTotal API key in virustotal.py"],
            "risk_level": "UNKNOWN"
        }

    print(f"\n[*] Starting VirusTotal scan for: {file_path}")

    # Step 1: Check if we already have a report (saves API quota)
    print(f"  [*] Calculating file hash...")
    file_hash = get_file_hash(file_path)
    print(f"  [✓] SHA256: {file_hash[:32]}...")

    print(f"  [*] Checking existing VirusTotal reports...")
    existing = check_existing_report(file_hash)

    if existing:
        print(f"  [✓] Found existing report — no upload needed!")
        results = parse_results(existing)
    else:
        # Step 2: Upload file for fresh scan
        print(f"  [*] No existing report — uploading file to VirusTotal...")
        analysis_id = upload_file(file_path)

        if not analysis_id:
            return {"errors": ["Failed to upload file to VirusTotal"], "risk_level": "UNKNOWN"}

        print(f"  [✓] File uploaded! Analysis ID: {analysis_id[:20]}...")

        # Step 3: Wait for results
        vt_data = get_analysis_result(analysis_id)
        if not vt_data:
            return {"errors": ["Analysis timed out"], "risk_level": "UNKNOWN"}

        results = parse_results(vt_data)

    print(f"  [✓] VirusTotal scan complete — {results.get('malicious', 0)}/{results.get('total_engines', 0)} engines detected threat")
    return results


def print_virustotal_report(vt_results: dict):
    """Print formatted VirusTotal report to terminal."""

    # Color codes
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}{CYAN}  🌐 VIRUSTOTAL SCAN RESULTS{RESET}")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}")

    if vt_results.get("errors"):
        for err in vt_results["errors"]:
            print(f"  {YELLOW}[!] {err}{RESET}")
        return

    rate  = vt_results["detection_rate"]
    level = vt_results["risk_level"]
    mal   = vt_results["malicious"]
    sus   = vt_results["suspicious"]
    total = vt_results["total_engines"]

    # Risk color
    if level in ("CRITICAL", "HIGH"):
        color = RED
    elif level == "MEDIUM":
        color = YELLOW
    elif level == "LOW":
        color = YELLOW
    else:
        color = GREEN

    print(f"  Scanned At      : {vt_results['scanned_at']}")
    print(f"  Total Engines   : {total}")
    print(f"  Malicious       : {RED}{mal}{RESET}")
    print(f"  Suspicious      : {YELLOW}{sus}{RESET}")
    print(f"  Undetected      : {GREEN}{vt_results['undetected']}{RESET}")
    print(f"  Detection Rate  : {color}{rate}%{RESET}")
    print()

    flagged = vt_results.get("flagged_by", [])
    if flagged:
        print(f"  {BOLD}{RED}🚨 Detected by these engines:{RESET}")
        for f in flagged:
            cat_color = RED if f["category"] == "malicious" else YELLOW
            print(f"    {cat_color}[{f['category'].upper()}]{RESET} {f['engine']:20} → {f['result']}")
    else:
        print(f"  {GREEN}[✓] No engines detected any threat.{RESET}")

    print()
    print(f"  {BOLD}VirusTotal Risk: {color}[{level}]{RESET}{BOLD} | Detection Rate: {rate}%{RESET}")
