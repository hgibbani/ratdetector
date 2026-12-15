"""
network_analyzer.py - Network Connection Analyzer
Monitors active network connections and flags suspicious RAT-like behavior.
"""

import psutil
import socket
import time
from datetime import datetime
from collections import defaultdict

# Known malicious/suspicious ports used by RATs
SUSPICIOUS_PORTS = {
    1604: "AndroRAT default C2 port",
    4444: "Metasploit/Meterpreter default port",
    5555: "Android ADB over network (often exploited)",
    6666: "Common RAT backdoor port",
    7777: "Common RAT backdoor port",
    8080: "HTTP proxy — often used for C2 tunneling",
    9999: "Common RAT C2 port",
    31337: "Elite hacker backdoor port",
    1337: "Common RAT/backdoor port",
    3333: "Common malware C2 port",
    54321: "Common reverse shell port",
    12345: "NetBus RAT port",
    20034: "NetBus RAT port",
}

# Suspicious private-range ports (ephemeral high ports used by RATs for evasion)
HIGH_PORT_THRESHOLD = 49152

# IPs to always flag
LOCALHOST = {"127.0.0.1", "::1", "0.0.0.0"}


def resolve_hostname(ip: str) -> str:
    """Try reverse DNS lookup."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def is_suspicious_connection(conn) -> tuple:
    """
    Evaluate a network connection and return (is_suspicious, reason).
    """
    reasons = []

    if conn.status not in ("ESTABLISHED", "LISTEN", "SYN_SENT"):
        return False, []

    raddr = conn.raddr
    if not raddr:
        return False, []

    ip = raddr.ip
    port = raddr.port

    # Check for known suspicious ports
    if port in SUSPICIOUS_PORTS:
        reasons.append(f"Port {port} — {SUSPICIOUS_PORTS[port]}")

    # Flag unknown processes making outbound connections
    if conn.pid:
        try:
            proc = psutil.Process(conn.pid)
            proc_name = proc.name()
            proc_exe = proc.exe() if hasattr(proc, 'exe') else "Unknown"

            # Flag connections from unknown/hidden processes
            if proc_name in ("", "unknown") or proc_exe in ("", "Unknown"):
                reasons.append(f"Connection from unknown/hidden process (PID {conn.pid})")

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            reasons.append(f"Cannot inspect process (PID {conn.pid}) — possible hiding")

    return len(reasons) > 0, reasons


class NetworkAnalyzer:
    def __init__(self, duration: int = 30):
        self.duration = duration
        self.results = {
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration_seconds": duration,
            "total_connections": 0,
            "suspicious_connections": [],
            "connection_summary": [],
            "risk_score": 0,
            "risk_level": "LOW",
            "errors": []
        }

    def _get_connections(self):
        """Retrieve all active TCP connections."""
        try:
            return psutil.net_connections(kind='tcp')
        except psutil.AccessDenied:
            self.results["errors"].append(
                "Access denied — try running with sudo for full network visibility."
            )
            return []

    def _get_process_name(self, pid):
        """Safely get process name from PID."""
        if not pid:
            return "N/A"
        try:
            return psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return f"PID {pid} (access denied)"

    def analyze(self):
        """Monitor network connections over the specified duration."""
        print(f"\n[*] Starting network analysis for {self.duration} seconds...")
        print(f"[*] Monitoring active TCP connections...")

        seen_connections = {}
        suspicious_found = []
        all_connections = []

        start_time = time.time()
        snapshot_count = 0

        while time.time() - start_time < self.duration:
            connections = self._get_connections()
            snapshot_count += 1

            for conn in connections:
                if not conn.raddr:
                    continue

                key = (conn.laddr, conn.raddr, conn.pid)
                if key in seen_connections:
                    continue

                seen_connections[key] = True
                ip = conn.raddr.ip
                port = conn.raddr.port
                proc_name = self._get_process_name(conn.pid)

                entry = {
                    "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                    "remote_ip": ip,
                    "remote_port": port,
                    "status": conn.status,
                    "pid": conn.pid,
                    "process": proc_name,
                    "hostname": resolve_hostname(ip)
                }
                all_connections.append(entry)

                is_sus, reasons = is_suspicious_connection(conn)
                if is_sus:
                    entry["reasons"] = reasons
                    suspicious_found.append(entry)
                    print(f"  [⚠️ ] Suspicious: {proc_name} → {ip}:{port} | {', '.join(reasons)}")

            remaining = int(self.duration - (time.time() - start_time))
            if remaining > 0 and snapshot_count % 5 == 0:
                print(f"  [*] {remaining}s remaining... ({len(seen_connections)} unique connections seen)")

            time.sleep(2)

        self.results["total_connections"] = len(all_connections)
        self.results["suspicious_connections"] = suspicious_found
        self.results["connection_summary"] = all_connections

        # Risk calculation
        count = len(suspicious_found)
        if count == 0:
            score, level = 0, "LOW"
        elif count <= 2:
            score, level = 35, "MEDIUM"
        elif count <= 5:
            score, level = 65, "HIGH"
        else:
            score, level = 90, "CRITICAL"

        self.results["risk_score"] = score
        self.results["risk_level"] = level

        print(f"[✓] Network analysis complete — {count} suspicious connection(s) found. Risk: {level}")
        return self.results
