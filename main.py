#!/usr/bin/env python3
"""
Linux Privilege Escalation Toolkit
Scans a Linux system for common privilege escalation vectors.

Usage:
    python main.py              # Run all modules
    python main.py --suid       # Run only SUID scan
    python main.py --no-report  # Skip report generation
    python main.py --help       # Show all options
"""

import argparse
import os
import platform
import sys

from config import TOOL_NAME, VERSION
from modules.system_info import SystemInfo
from modules.suid_scan import SUIDScanner
from modules.sudo_scan import SudoScanner
from modules.permission_scan import PermissionScanner
from modules.cron_scan import CronScanner
from modules.service_scan import ServiceScanner
from modules.report_generator import ReportGenerator


# ── Risk colour codes for terminal output ────────────────────────────────────

RISK_COLORS = {
    "CRITICAL": "\033[1;31m",   # bold red
    "HIGH":     "\033[0;31m",   # red
    "MEDIUM":   "\033[0;33m",   # yellow
    "LOW":      "\033[0;32m",   # green
    "INFO":     "\033[0;34m",   # blue
    "UNKNOWN":  "\033[0;37m",   # grey
}
RESET = "\033[0m"


def colorize(risk, text):
    return f"{RISK_COLORS.get(risk, '')}{text}{RESET}"


# ── Helpers ───────────────────────────────────────────────────────────────────

def banner():
    print("=" * 62)
    print(f"  {TOOL_NAME}")
    print(f"  Version {VERSION}")
    print("=" * 62)


def section(title):
    print(f"\n{'─' * 62}")
    print(f"  {title}")
    print(f"{'─' * 62}")


def print_findings(findings, key_field, extra_fields=None):
    extra_fields = extra_fields or []
    if not findings:
        print("  No findings.")
        return
    for i, item in enumerate(findings, 1):
        risk = item.get("risk", "INFO")
        print(f"  [{i}] {item.get(key_field, '')}")
        print(f"       Risk : {colorize(risk, risk)}")
        for field in extra_fields:
            print(f"       {field.title():12}: {item.get(field, '')}")
        print()


def check_linux():
    if platform.system() != "Linux":
        print(f"[!] This toolkit is designed for Linux. "
              f"Detected: {platform.system()}. Exiting.")
        sys.exit(1)


# ── Scan runners ─────────────────────────────────────────────────────────────

def run_system_info():
    section("SYSTEM INFORMATION")
    data = SystemInfo().get_info()
    width = max(len(k) for k in data) + 2
    for key, value in data.items():
        label = key.replace("_", " ").title()
        print(f"  {label:<{width}}: {value}")
    return data


def run_suid(scanner=None):
    section("SUID BINARIES")
    scanner = scanner or SUIDScanner()
    findings = scanner.find_suid_binaries()
    print_findings(findings, "path", ["description"])
    print(f"  Total SUID binaries found: {len(findings)}")
    return findings


def run_sudo(scanner=None):
    section("SUDO ANALYSIS")
    scanner = scanner or SudoScanner()
    findings = scanner.get_sudo_permissions()
    print_findings(findings, "finding", ["description"])
    return findings


def run_permissions(scanner=None):
    section("PERMISSION ANALYSIS")
    scanner = scanner or PermissionScanner()
    sensitive = scanner.check_sensitive_files()
    writable_dirs = scanner.find_world_writable_directories()
    ssh_keys = scanner.check_home_ssh_keys()
    findings = sensitive + ssh_keys + writable_dirs
    print_findings(findings, "path", ["description"])
    return sensitive + ssh_keys, writable_dirs, ssh_keys


def run_cron(scanner=None):
    section("CRON ANALYSIS")
    scanner = scanner or CronScanner()
    locations = scanner.scan_cron_locations()
    scripts = scanner.check_writable_cron_scripts()
    path_hijack = scanner.check_path_hijacking()
    findings = locations + scripts + path_hijack
    print_findings(findings, "path", ["description"])
    return findings


def run_services(scanner=None):
    section("SERVICE ANALYSIS")
    scanner = scanner or ServiceScanner()
    services = scanner.get_running_services()
    writable = scanner.check_writable_service_files()

    print(f"  Running services ({len(services)} total):\n")
    print_findings(services[:20], "service", ["note"])
    if len(services) > 20:
        print(f"  ... and {len(services) - 20} more (see full report)\n")

    if writable:
        print("\n  Writable unit files:")
        print_findings(writable, "path", ["description"])

    return services, writable


# ── Entry point ───────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run with no flags to execute all modules."
    )
    parser.add_argument("--suid",        action="store_true", help="Run SUID scan only")
    parser.add_argument("--sudo",        action="store_true", help="Run sudo scan only")
    parser.add_argument("--permissions", action="store_true", help="Run permission scan only")
    parser.add_argument("--cron",        action="store_true", help="Run cron scan only")
    parser.add_argument("--services",    action="store_true", help="Run service scan only")
    parser.add_argument("--no-report",   action="store_true", help="Skip report generation")
    return parser.parse_args()


def main():
    check_linux()

    args = parse_args()
    run_all = not any([args.suid, args.sudo, args.permissions, args.cron, args.services])

    banner()

    # ── Collect all results in one pass ──────────────────────────────────────
    sys_info = run_system_info()

    suid_findings = []
    sudo_findings = []
    perm_findings = []
    ssh_key_findings = []
    cron_findings = []
    service_findings = []
    writable_svc_findings = []

    if run_all or args.suid:
        suid_scanner = SUIDScanner()
        suid_findings = run_suid(suid_scanner)

    if run_all or args.sudo:
        sudo_findings = run_sudo()

    if run_all or args.permissions:
        perm_findings, _, ssh_key_findings = run_permissions()

    if run_all or args.cron:
        cron_findings = run_cron()

    if run_all or args.services:
        service_findings, writable_svc_findings = run_services()

    # ── Report ────────────────────────────────────────────────────────────────
    if not args.no_report and run_all:
        section("GENERATING REPORTS")

        report_data = {
            "system_info": sys_info,
            "summary": {
                "suid_findings":      len(suid_findings),
                "sudo_findings":      len(sudo_findings),
                "permission_findings":len(perm_findings),
                "cron_findings":      len(cron_findings),
                "running_services":   len(service_findings),
            },
            "findings": {
                "suid":              suid_findings,
                "sudo":              sudo_findings,
                "permissions":       perm_findings,
                "ssh_keys":          ssh_key_findings,
                "cron":              cron_findings,
                "services":          service_findings,
                "writable_services": writable_svc_findings,
            },
        }

        gen = ReportGenerator()
        gen.generate_json_report(report_data)
        gen.generate_html_report(report_data)

    print("\n" + "=" * 62)
    print("  Scan complete.")
    print("=" * 62 + "\n")


if __name__ == "__main__":
    main()
