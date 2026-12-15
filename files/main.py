#!/usr/bin/env python3
"""
RAT Detector - Android RAT Detection Tool
Defensive security tool to detect Remote Access Trojans on Android devices.
"""

import argparse
import sys
from apk_scanner import APKScanner
from network_analyzer import NetworkAnalyzer
from report import print_summary

BANNER = """
╔══════════════════════════════════════════════════════╗
║          🛡️  Android RAT Detector Tool  🛡️            ║
║     Defensive Security | APK + Network Analysis      ║
╚══════════════════════════════════════════════════════╝
"""

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Detect signs of Android RAT malware via APK scanning and network monitoring.",
        formatter_class=argparse.RawTextHelpFormatter
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # APK scan command
    apk_parser = subparsers.add_parser("scan-apk", help="Scan an APK file for suspicious permissions")
    apk_parser.add_argument("apk_path", help="Path to the .apk file to scan")
    apk_parser.add_argument("--output", help="Save report to a file (optional)", default=None)

    # Network analysis command
    net_parser = subparsers.add_parser("scan-network", help="Monitor network connections for suspicious activity")
    net_parser.add_argument("--duration", type=int, default=30,
                            help="Duration in seconds to monitor (default: 30)")
    net_parser.add_argument("--output", help="Save report to a file (optional)", default=None)

    # Full scan (both)
    full_parser = subparsers.add_parser("full-scan", help="Run both APK scan and network analysis")
    full_parser.add_argument("apk_path", help="Path to the .apk file to scan")
    full_parser.add_argument("--duration", type=int, default=30,
                             help="Network monitoring duration in seconds (default: 30)")
    full_parser.add_argument("--output", help="Save report to a file (optional)", default=None)

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    apk_results = None
    net_results = None

    if args.command in ("scan-apk", "full-scan"):
        scanner = APKScanner(args.apk_path)
        apk_results = scanner.scan()

    if args.command in ("scan-network", "full-scan"):
        analyzer = NetworkAnalyzer(duration=args.duration)
        net_results = analyzer.analyze()

    print_summary(apk_results, net_results, output_file=args.output)


if __name__ == "__main__":
    main()
