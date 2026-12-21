# Incident Response Playbook (Lab Reference)

## Scenario: Elevated Failed Logins & Pending Security Exposure
- **Trigger:** `log_analyzer.py` reports `HIGH` risk (`Failed Authentication Events` > 0 or critical pending security updates).
- **Affected Host:** `ROS2` (Ubuntu Lab) / correlated with `SOC-Windowsss10` in Wazuh.

### 1. Identification & Triage
- Verify whether failed logins originate from internal lab testing or unauthorized sources.
- Cross-check Wazuh alerts and MITRE ATT&CK mappings for brute-force or privilege escalation indicators.

### 2. Containment
- Block suspicious source IPs at the host firewall (`ufw` / `iptables`) if external or unauthorized.
- Disable compromised accounts or revoke active sessions if unauthorized access is confirmed.

### 3. Eradication & Hardening
- Apply pending security patches (`sudo apt update && sudo apt upgrade -y`).
- Review `/etc/group` (`sudo` members) to enforce Least Privilege.
- Harden SSH (key-based auth, disable root login, deploy `fail2ban`).

### 4. Recovery & Post-Incident Reporting
- Re-run `network_audit.sh` and `log_analyzer.py` to confirm risk reduction.
- Archive `reports/executive_security_report.md` and document lessons learned.
