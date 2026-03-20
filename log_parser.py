import re
from collections import defaultdict
from config import MALICIOUS_IPS, BRUTE_FORCE_THRESHOLD

def parse_auth_log(filepath):
    alerts = []
    failed_attempts = defaultdict(list)

    try:
        with open(filepath, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  [!] File not found: {filepath}")
        return alerts

    for line in lines:
        # Match: authentication failure with rhost IP
        m = re.search(r'([\w]+ \d+ [\d:]+).*authentication failure.*rhost=([\d\.\-\w]+)', line)
        if m:
            timestamp, rhost = m.groups()
            # Clean hostname to IP if possible
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', rhost)
            ip = ip_match.group(1) if ip_match else rhost

            failed_attempts[ip].append(timestamp)

            if ip in MALICIOUS_IPS:
                alerts.append({
                    "timestamp": timestamp,
                    "type":      "Malicious IP — Auth Failure",
                    "source_ip": ip,
                    "detail":    f"Known malicious IP failed authentication",
                    "severity":  "Critical",
                    "category":  "Threat Intel Hit",
                })
            continue

        # Session opened (successful login)
        m = re.search(r'([\w]+ \d+ [\d:]+).*session opened for user (\w+)', line)
        if m:
            timestamp, user = m.groups()
            alerts.append({
                "timestamp": timestamp,
                "type":      "Session Opened",
                "source_ip": "Internal",
                "detail":    f"Session opened for user '{user}'",
                "severity":  "Low",
                "category":  "Authentication",
            })

        # Logrotate / service alerts
        m = re.search(r'([\w]+ \d+ [\d:]+).*ALERT exited abnormally', line)
        if m:
            alerts.append({
                "timestamp": m.group(1),
                "type":      "Service Alert",
                "source_ip": "Internal",
                "detail":    "logrotate exited abnormally",
                "severity":  "Medium",
                "category":  "System Health",
            })

    # Brute force detection
    for ip, attempts in failed_attempts.items():
        count = len(attempts)
        if count >= BRUTE_FORCE_THRESHOLD:
            severity = "Critical" if ip in MALICIOUS_IPS else ("High" if count >= 5 else "Medium")
            alerts.append({
                "timestamp": attempts[0],
                "type":      "Brute Force Attack",
                "source_ip": ip,
                "detail":    f"{count} failed authentication attempts detected",
                "severity":  severity,
                "category":  "Authentication Attack",
            })

    return alerts


def parse_syslog(filepath):
    alerts = []
    try:
        with open(filepath, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  [!] File not found: {filepath}")
        return alerts

    for line in lines:
        m = re.search(r'([\w]+ \d+ [\d:]+).*ALERT exited abnormally', line)
        if m:
            alerts.append({
                "timestamp": m.group(1),
                "type":      "Service Crash",
                "source_ip": "Internal",
                "detail":    line.strip()[:120],
                "severity":  "Medium",
                "category":  "System Health",
            })

        m = re.search(r'([\w]+ \d+ [\d:]+).*authentication failure.*rhost=([\d\.\w\-]+)', line)
        if m:
            timestamp, rhost = m.groups()
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', rhost)
            ip = ip_match.group(1) if ip_match else rhost
            if ip in MALICIOUS_IPS:
                alerts.append({
                    "timestamp": timestamp,
                    "type":      "Malicious IP in Syslog",
                    "source_ip": ip,
                    "detail":    f"Known malicious IP seen in syslog",
                    "severity":  "High",
                    "category":  "Threat Intel Hit",
                })

    return alerts
