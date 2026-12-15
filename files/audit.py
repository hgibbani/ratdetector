"""
audit.py - Audit Log Management
Tracks all scans (APK, phishing links, network) with timestamps and results.
"""

import json
import os
from datetime import datetime
from pathlib import Path

AUDIT_FILE = "audit_logs.json"


class AuditManager:
    """Manages audit logs for all security scans."""

    def __init__(self, audit_file: str = AUDIT_FILE):
        self.audit_file = audit_file
        self._ensure_audit_file()

    def _ensure_audit_file(self):
        """Create audit file if it doesn't exist."""
        if not os.path.exists(self.audit_file):
            self._save_logs([])

    def _load_logs(self) -> list:
        """Load all audit logs from file."""
        try:
            if os.path.exists(self.audit_file):
                with open(self.audit_file, 'r') as f:
                    return json.load(f)
            return []
        except Exception as e:
            print(f"[!] Error loading audit logs: {e}")
            return []

    def _save_logs(self, logs: list):
        """Save audit logs to file."""
        try:
            with open(self.audit_file, 'w') as f:
                json.dump(logs, f, indent=2)
        except Exception as e:
            print(f"[!] Error saving audit logs: {e}")

    def log_apk_scan(self, filename: str, results: dict):
        """Log an APK scan."""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "type": "APK_SCAN",
            "filename": filename,
            "results": results,
            "risk_level": self._determine_apk_risk(results)
        }
        self._add_log(log_entry)
        return log_entry

    def log_phishing_scan(self, message: str, results: dict):
        """Log a phishing/link scan."""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "type": "PHISHING_SCAN",
            "message": message[:100],  # Truncate for display
            "results": results,
            "risk_level": results.get("overall_risk", "UNKNOWN")
        }
        self._add_log(log_entry)
        return log_entry

    def log_virustotal_scan(self, filename: str, hash_val: str, results: dict):
        """Log a VirusTotal scan."""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "type": "VIRUSTOTAL_SCAN",
            "filename": filename,
            "hash": hash_val,
            "results": results,
            "detections": results.get("positives", 0)
        }
        self._add_log(log_entry)
        return log_entry

    def _add_log(self, log_entry: dict):
        """Add a new log entry."""
        logs = self._load_logs()
        logs.insert(0, log_entry)  # Add to beginning (newest first)
        
        # Keep only last 1000 logs to prevent file from growing too large
        if len(logs) > 1000:
            logs = logs[:1000]
        
        self._save_logs(logs)

    def get_logs(self, limit: int = 100, scan_type: str = None) -> list:
        """Get audit logs with optional filtering."""
        logs = self._load_logs()
        
        if scan_type:
            logs = [log for log in logs if log.get("type") == scan_type]
        
        return logs[:limit]

    def get_stats(self) -> dict:
        """Get audit statistics."""
        logs = self._load_logs()
        
        stats = {
            "total_scans": len(logs),
            "apk_scans": len([l for l in logs if l.get("type") == "APK_SCAN"]),
            "phishing_scans": len([l for l in logs if l.get("type") == "PHISHING_SCAN"]),
            "virustotal_scans": len([l for l in logs if l.get("type") == "VIRUSTOTAL_SCAN"]),
            "critical_threats": len([l for l in logs if l.get("risk_level") == "CRITICAL"]),
            "high_threats": len([l for l in logs if l.get("risk_level") == "HIGH"]),
            "last_scan": logs[0].get("timestamp") if logs else None
        }
        
        return stats

    def _determine_apk_risk(self, results: dict) -> str:
        """Determine risk level from APK scan results."""
        if not results:
            return "UNKNOWN"
        
        permissions = results.get("dangerous_permissions", [])
        suspicious = results.get("suspicious_patterns", [])
        
        risk_score = len(permissions) * 10 + len(suspicious) * 5
        
        if risk_score >= 70:
            return "CRITICAL"
        elif risk_score >= 40:
            return "HIGH"
        elif risk_score >= 20:
            return "MEDIUM"
        elif risk_score > 0:
            return "LOW"
        else:
            return "SAFE"

    def clear_logs(self):
        """Clear all audit logs."""
        self._save_logs([])

    def export_logs(self, filename: str = "audit_export.json"):
        """Export audit logs to a file."""
        logs = self._load_logs()
        try:
            with open(filename, 'w') as f:
                json.dump(logs, f, indent=2)
            return True
        except Exception as e:
            print(f"[!] Error exporting logs: {e}")
            return False


# Global audit manager instance
audit_manager = AuditManager()
