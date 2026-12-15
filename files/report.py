"""
report.py - Terminal Report Generator
Prints a clean, color-coded summary of scan results to the terminal.
Optionally saves results to a text file.
"""

from datetime import datetime

# Terminal color codes
class Color:
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    WHITE   = "\033[97m"
    MAGENTA = "\033[95m"

RISK_COLORS = {
    "CRITICAL": Color.RED,
    "HIGH":     Color.RED,
    "MEDIUM":   Color.YELLOW,
    "LOW":      Color.GREEN,
}

def risk_badge(level: str) -> str:
    color = RISK_COLORS.get(level, Color.WHITE)
    return f"{Color.BOLD}{color}[{level}]{Color.RESET}"


def print_divider(char="─", width=60):
    print(char * width)


def print_apk_report(apk_results: dict, lines: list):
    def out(text=""):
        print(text)
        lines.append(text)

    out(f"\n{Color.BOLD}{Color.CYAN}{'═'*60}{Color.RESET}")
    out(f"{Color.BOLD}{Color.CYAN}  📦 APK SCAN RESULTS{Color.RESET}")
    out(f"{Color.BOLD}{Color.CYAN}{'═'*60}{Color.RESET}")

    if apk_results.get("errors"):
        for err in apk_results["errors"]:
            out(f"  {Color.RED}[✗] Error: {err}{Color.RESET}")
        return

    out(f"  File        : {apk_results['file']}")
    out(f"  Package     : {apk_results.get('package_name') or 'Could not determine'}")
    out(f"  Scanned At  : {apk_results['scanned_at']}")
    out(f"  Permissions : {len(apk_results['all_permissions'])} total found")
    out()

    # Dangerous permissions
    dangerous = apk_results.get("dangerous_permissions", [])
    if dangerous:
        out(f"  {Color.BOLD}⚠️  Dangerous Permissions Found ({len(dangerous)}):{Color.RESET}")
        for p in dangerous:
            badge = risk_badge(p["risk"])
            out(f"    {badge} {p['permission']}")
            out(f"         → {Color.YELLOW}{p['reason']}{Color.RESET}")
    else:
        out(f"  {Color.GREEN}[✓] No dangerous permissions detected.{Color.RESET}")

    out()

    # Suspicious combos
    combos = apk_results.get("suspicious_combos", [])
    if combos:
        out(f"  {Color.BOLD}{Color.RED}🚨 Suspicious Permission Combinations ({len(combos)}):{Color.RESET}")
        for combo in combos:
            out(f"    {Color.RED}[!]{Color.RESET} {' + '.join(combo['permissions'])}")
            out(f"         → {Color.RED}{combo['reason']}{Color.RESET}")
    else:
        out(f"  {Color.GREEN}[✓] No suspicious permission combinations found.{Color.RESET}")

    out()
    score = apk_results["risk_score"]
    level = apk_results["risk_level"]
    out(f"  {Color.BOLD}Overall APK Risk: {risk_badge(level)} Score: {score}/100{Color.RESET}")


def print_network_report(net_results: dict, lines: list):
    def out(text=""):
        print(text)
        lines.append(text)

    out(f"\n{Color.BOLD}{Color.CYAN}{'═'*60}{Color.RESET}")
    out(f"{Color.BOLD}{Color.CYAN}  🌐 NETWORK ANALYSIS RESULTS{Color.RESET}")
    out(f"{Color.BOLD}{Color.CYAN}{'═'*60}{Color.RESET}")

    if net_results.get("errors"):
        for err in net_results["errors"]:
            out(f"  {Color.YELLOW}[!] {err}{Color.RESET}")

    out(f"  Scanned At       : {net_results['scanned_at']}")
    out(f"  Duration         : {net_results['duration_seconds']} seconds")
    out(f"  Total Connections: {net_results['total_connections']}")
    out()

    suspicious = net_results.get("suspicious_connections", [])
    if suspicious:
        out(f"  {Color.BOLD}{Color.RED}🚨 Suspicious Connections ({len(suspicious)}):{Color.RESET}")
        for conn in suspicious:
            out(f"\n    Process  : {conn['process']} (PID {conn['pid']})")
            out(f"    Remote   : {conn['remote_ip']}:{conn['remote_port']} ({conn['hostname']})")
            out(f"    Status   : {conn['status']}")
            for reason in conn.get("reasons", []):
                out(f"    {Color.RED}[!]{Color.RESET} {reason}")
    else:
        out(f"  {Color.GREEN}[✓] No suspicious connections detected.{Color.RESET}")

    out()
    score = net_results["risk_score"]
    level = net_results["risk_level"]
    out(f"  {Color.BOLD}Overall Network Risk: {risk_badge(level)} Score: {score}/100{Color.RESET}")


def print_summary(apk_results, net_results, output_file=None):
    lines = []

    header = f"\n{'═'*60}\n  🛡️  RAT DETECTOR — FINAL REPORT\n  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n{'═'*60}"
    print(f"{Color.BOLD}{Color.MAGENTA}{header}{Color.RESET}")
    lines.append(header)

    if apk_results:
        print_apk_report(apk_results, lines)

    if net_results:
        print_network_report(net_results, lines)

    # Overall verdict
    scores = []
    if apk_results:
        scores.append(apk_results.get("risk_score", 0))
    if net_results:
        scores.append(net_results.get("risk_score", 0))

    if scores:
        avg = sum(scores) / len(scores)
        if avg >= 70:
            verdict = f"{Color.RED}{Color.BOLD}⛔ HIGH RISK — Possible RAT/Malware detected! Investigate immediately.{Color.RESET}"
        elif avg >= 40:
            verdict = f"{Color.YELLOW}{Color.BOLD}⚠️  MEDIUM RISK — Some suspicious indicators found. Review carefully.{Color.RESET}"
        else:
            verdict = f"{Color.GREEN}{Color.BOLD}✅ LOW RISK — No major threats detected.{Color.RESET}"

        footer = f"\n{'═'*60}"
        print(f"\n{footer}")
        print(f"  VERDICT: {verdict}")
        print(f"{footer}\n")
        lines.append(f"\nVERDICT: {verdict}")

    # Save to file
    if output_file:
        try:
            # Strip ANSI color codes for file output
            import re
            ansi_escape = re.compile(r'\x1B\[[0-9;]*m')
            clean_lines = [ansi_escape.sub('', line) for line in lines]
            with open(output_file, "w") as f:
                f.write("\n".join(clean_lines))
            print(f"  [✓] Report saved to: {output_file}")
        except Exception as e:
            print(f"  [✗] Could not save report: {e}")
