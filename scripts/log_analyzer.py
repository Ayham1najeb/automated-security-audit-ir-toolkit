#!/usr/bin/env python3
"""
Automated Log Analyzer & Executive Risk Report Generator
Author: Ayham Najeb
"""

import glob
import os
import re
from collections import Counter
from datetime import datetime

REPORT_DIR = "reports"
AUTH_LOG = "/var/log/auth.log"
OUTPUT_MD = os.path.join(REPORT_DIR, "executive_security_report.md")


def get_latest_audit_file():
    files = sorted(glob.glob(os.path.join(REPORT_DIR, "audit_*.txt")))
    return files[-1] if files else None


def parse_audit_file(path):
    security_updates = 0
    open_ports = []
    sudo_group = "N/A"

    if not path or not os.path.exists(path):
        return security_updates, open_ports, sudo_group

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "security" in line and "[upgradable" in line:
                security_updates += 1
            if re.match(r"^\d+/(tcp|udp)\s+open", line.strip()):
                open_ports.append(line.strip())
            if line.startswith("sudo:"):
                sudo_group = line.strip()

    return security_updates, open_ports, sudo_group


def analyze_auth_log(log_path):
    failed_attempts = 0
    sudo_events = 0
    failed_ips = Counter()
    readable = True

    if not os.path.exists(log_path):
        return readable, failed_attempts, sudo_events, failed_ips

    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "Failed password" in line or "authentication failure" in line:
                    failed_attempts += 1
                    ip_match = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", line)
                    if ip_match:
                        failed_ips[ip_match.group(1)] += 1
                if "sudo:" in line and "COMMAND=" in line:
                    sudo_events += 1
    except PermissionError:
        readable = False

    return readable, failed_attempts, sudo_events, failed_ips


def risk_level(sec_updates, failed_attempts):
    if failed_attempts >= 10 or sec_updates >= 20:
        return "HIGH"
    if failed_attempts > 0 or sec_updates > 0:
        return "MEDIUM"
    return "LOW"


def generate_report():
    os.makedirs(REPORT_DIR, exist_ok=True)
    audit_file = get_latest_audit_file()
    sec_updates, open_ports, sudo_group = parse_audit_file(audit_file)
    readable, failed_attempts, sudo_events, failed_ips = analyze_auth_log(AUTH_LOG)
    overall_risk = risk_level(sec_updates, failed_attempts)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        "# Executive Cybersecurity Audit & Risk Report",
        "",
        f"- **Generated:** {now}",
        f"- **Host:** `ROS2` (Ubuntu Lab Environment)",
        f"- **Source Audit File:** `{audit_file or 'None'}`",
        f"- **Overall Risk Rating:** **{overall_risk}**",
        "",
        "## 1. Key Findings Summary",
        "",
        "| Category | Metric / Finding | Status |",
        "| :--- | :--- | :--- |",
        f"| **Pending Security Updates (Sampled)** | {sec_updates} packages | {'Action Required' if sec_updates > 0 else 'OK'} |",
        f"| **Open Network Ports Detected** | {len(open_ports)} services | {'Review Needed' if open_ports else 'Minimal'} |",
        f"| **Failed Authentication Events** | {failed_attempts if readable else 'Permission Denied (run with sudo)'} | {'Investigate' if failed_attempts > 0 else 'Normal'} |",
        f"| **Sudo Command Executions** | {sudo_events if readable else 'Permission Denied (run with sudo)'} | Monitored |",
        f"| **Privileged Group (`sudo`)** | `{sudo_group}` | Review Least Privilege |",
        "",
        "## 2. Open Ports & Services",
    ]

    if open_ports:
        for p in open_ports:
            lines.append(f"- `{p}`")
    else:
        lines.append("- No external open ports recorded in the latest Nmap summary.")

    if failed_ips:
        lines.extend(["", "## 3. Top Source IPs (Failed Logins)"])
        for ip, count in failed_ips.most_common(5):
            lines.append(f"- `{ip}`: {count} failed attempt(s)")

    lines.extend([
        "",
        "## 4. Recommended Remediation & Hardening",
        "1. **Patch Management:** Apply pending security updates (`sudo apt update && sudo apt upgrade -y`) and schedule recurring patch audits.",
        "2. **Access Control:** Verify all members in the `sudo` group follow the Principle of Least Privilege.",
        "3. **Brute-Force Protection:** Deploy `fail2ban` / enforce SSH key-based authentication and disable root SSH login.",
        "4. **Continuous Monitoring:** Forward authentication and audit events to the **Wazuh SIEM** manager for real-time alerting.",
        "",
        "---",
        "*Generated automatically by `Automated-Security-Audit-IR-Toolkit`.*",
    ])

    with open(OUTPUT_MD, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[DONE] Executive report generated: {OUTPUT_MD}")
    print(f"[INFO] Overall Risk Rating: {overall_risk}")


if __name__ == "__main__":
    generate_report()
