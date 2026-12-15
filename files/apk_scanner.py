"""
apk_scanner.py - APK Static Analyzer
Scans Android APK files for dangerous permissions commonly abused by RATs.
"""

import zipfile
import os
import re
from xml.etree import ElementTree as ET
from datetime import datetime

# High-risk permissions commonly used by RATs like AndroRAT
DANGEROUS_PERMISSIONS = {
    "android.permission.RECORD_AUDIO": {
        "risk": "CRITICAL",
        "reason": "Can secretly record microphone audio"
    },
    "android.permission.CAMERA": {
        "risk": "CRITICAL",
        "reason": "Can silently capture photos/video"
    },
    "android.permission.READ_SMS": {
        "risk": "HIGH",
        "reason": "Can read all SMS messages"
    },
    "android.permission.SEND_SMS": {
        "risk": "HIGH",
        "reason": "Can send SMS without user knowledge"
    },
    "android.permission.READ_CONTACTS": {
        "risk": "HIGH",
        "reason": "Can exfiltrate entire contacts list"
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "risk": "HIGH",
        "reason": "Can track precise GPS location"
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "risk": "MEDIUM",
        "reason": "Can track approximate location"
    },
    "android.permission.READ_CALL_LOG": {
        "risk": "HIGH",
        "reason": "Can access full call history"
    },
    "android.permission.PROCESS_OUTGOING_CALLS": {
        "risk": "HIGH",
        "reason": "Can intercept and redirect phone calls"
    },
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "risk": "HIGH",
        "reason": "Persists after device reboot — common RAT behavior"
    },
    "android.permission.INTERNET": {
        "risk": "MEDIUM",
        "reason": "Required for C2 (command & control) communication"
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "risk": "MEDIUM",
        "reason": "Can access all files on SD card"
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "risk": "MEDIUM",
        "reason": "Can write/plant files on device"
    },
    "android.permission.GET_ACCOUNTS": {
        "risk": "HIGH",
        "reason": "Can steal Google/email account credentials"
    },
    "android.permission.CHANGE_NETWORK_STATE": {
        "risk": "MEDIUM",
        "reason": "Can manipulate network settings"
    },
    "android.permission.DISABLE_KEYGUARD": {
        "risk": "CRITICAL",
        "reason": "Can unlock device screen remotely"
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "risk": "HIGH",
        "reason": "Can display overlays — used for phishing/keylogging"
    },
    "android.permission.BIND_ACCESSIBILITY_SERVICE": {
        "risk": "CRITICAL",
        "reason": "Full device control — used for advanced spyware"
    },
}

# RAT-specific permission combos (if seen together = very suspicious)
SUSPICIOUS_COMBOS = [
    (
        ["android.permission.RECORD_AUDIO", "android.permission.INTERNET"],
        "Can silently record and upload audio to remote server"
    ),
    (
        ["android.permission.CAMERA", "android.permission.INTERNET"],
        "Can silently take photos and upload them remotely"
    ),
    (
        ["android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"],
        "Can stream live GPS location to attacker"
    ),
    (
        ["android.permission.READ_SMS", "android.permission.INTERNET"],
        "Can exfiltrate all SMS messages to remote server"
    ),
    (
        ["android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.INTERNET"],
        "Starts silently on boot and connects to C2 server — classic RAT behavior"
    ),
]


class APKScanner:
    def __init__(self, apk_path: str):
        self.apk_path = apk_path
        self.results = {
            "file": apk_path,
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "valid": False,
            "package_name": None,
            "all_permissions": [],
            "dangerous_permissions": [],
            "suspicious_combos": [],
            "risk_score": 0,
            "risk_level": "LOW",
            "errors": []
        }

    def _extract_manifest(self):
        """Extract AndroidManifest.xml from APK (ZIP format)."""
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                if "AndroidManifest.xml" not in apk_zip.namelist():
                    self.results["errors"].append("AndroidManifest.xml not found in APK.")
                    return None
                return apk_zip.read("AndroidManifest.xml")
        except zipfile.BadZipFile:
            self.results["errors"].append("File is not a valid APK (bad ZIP format).")
            return None
        except FileNotFoundError:
            self.results["errors"].append(f"File not found: {self.apk_path}")
            return None

    def _parse_permissions_from_binary(self, manifest_data: bytes):
        """
        Extract permission strings from binary AndroidManifest.xml.
        Uses regex since binary XML needs special parsing without androguard.
        """
        permissions = []
        # Find all android.permission.* strings in binary
        matches = re.findall(rb'android\.permission\.[A-Z_]+', manifest_data)
        for m in matches:
            perm = m.decode("utf-8", errors="ignore")
            if perm not in permissions:
                permissions.append(perm)

        # Try to find package name
        pkg_match = re.search(rb'([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)', manifest_data)
        if pkg_match:
            self.results["package_name"] = pkg_match.group(1).decode("utf-8", errors="ignore")

        return permissions

    def _calculate_risk(self, dangerous_found: list, combos_found: list):
        """Calculate an overall risk score and level."""
        score = 0
        for p in dangerous_found:
            risk = p["risk"]
            if risk == "CRITICAL":
                score += 40
            elif risk == "HIGH":
                score += 20
            elif risk == "MEDIUM":
                score += 10

        score += len(combos_found) * 25  # Combos are extra suspicious

        if score >= 80:
            level = "CRITICAL"
        elif score >= 50:
            level = "HIGH"
        elif score >= 25:
            level = "MEDIUM"
        else:
            level = "LOW"

        return min(score, 100), level

    def scan(self):
        """Run the full APK scan."""
        print(f"\n[*] Scanning APK: {self.apk_path}")

        if not os.path.exists(self.apk_path):
            self.results["errors"].append("APK file does not exist.")
            print(f"[✗] Error: File not found.")
            return self.results

        if not self.apk_path.lower().endswith(".apk"):
            print(f"[!] Warning: File does not have .apk extension, proceeding anyway...")

        manifest_data = self._extract_manifest()
        if manifest_data is None:
            print(f"[✗] Failed to extract AndroidManifest.xml")
            return self.results

        self.results["valid"] = True
        print(f"[✓] APK opened successfully")
        print(f"[*] Extracting permissions from AndroidManifest.xml...")

        all_perms = self._parse_permissions_from_binary(manifest_data)
        self.results["all_permissions"] = all_perms
        print(f"[✓] Found {len(all_perms)} permissions")

        # Check each permission against the dangerous list
        dangerous_found = []
        for perm in all_perms:
            if perm in DANGEROUS_PERMISSIONS:
                entry = {
                    "permission": perm,
                    "risk": DANGEROUS_PERMISSIONS[perm]["risk"],
                    "reason": DANGEROUS_PERMISSIONS[perm]["reason"]
                }
                dangerous_found.append(entry)

        self.results["dangerous_permissions"] = dangerous_found

        # Check for suspicious combos
        combos_found = []
        for combo_perms, combo_reason in SUSPICIOUS_COMBOS:
            if all(p in all_perms for p in combo_perms):
                combos_found.append({
                    "permissions": combo_perms,
                    "reason": combo_reason
                })

        self.results["suspicious_combos"] = combos_found

        # Risk score
        score, level = self._calculate_risk(dangerous_found, combos_found)
        self.results["risk_score"] = score
        self.results["risk_level"] = level

        print(f"[✓] APK scan complete — Risk Level: {level} ({score}/100)")
        return self.results
