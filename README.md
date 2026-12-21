# Automated Security Audit & IR Toolkit

A practical Python & Bash automation toolkit for internal network/system auditing, authentication log analysis, executive risk reporting, and incident response documentation.

## Architecture & Integration
- **Host Audited:** `ROS2` (Ubuntu Lab Environment)
- **SIEM Correlation:** Designed to complement [wazuh-soc-siem-lab](https://github.com/Ayham1najeb/wazuh-soc-siem-lab) (monitoring `ROS2` and `SOC-Windowsss10`).

## Components
- `scripts/network_audit.sh` — Nmap subnet/service scan, listening sockets (`ss`), `sudo` membership check, and pending security update sampling.
- `scripts/log_analyzer.py` — Parses `/var/log/auth.log` and the latest audit output to generate `reports/executive_security_report.md` with risk ratings (`LOW` / `MEDIUM` / `HIGH`) and remediation steps.
- `docs/IR_PLAYBOOK.md` — Structured triage, containment, eradication, and recovery workflow.

## Usage
- `./scripts/network_audit.sh 10.0.2.0/24`
- `sudo python3 scripts/log_analyzer.py`

## Sample Output
See `reports/executive_security_report.md` for a live generated risk report.
