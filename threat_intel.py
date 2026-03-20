from config import MALICIOUS_IPS

THREAT_DB = {
    "218.188.2.4":       {"reputation": "Malicious",  "country": "HK", "isp": "PCCW",         "reports": 892,  "tags": ["Brute Force","SSH"],       "risk_score": 91},
    "220.135.151.1":     {"reputation": "Malicious",  "country": "TW", "isp": "Hinet",         "reports": 654,  "tags": ["Brute Force","SSH"],       "risk_score": 88},
    "221.204.246.72":    {"reputation": "Malicious",  "country": "CN", "isp": "ChinaNet",      "reports": 1200, "tags": ["Scanner","Brute Force"],   "risk_score": 95},
    "193.32.162.157":    {"reputation": "Malicious",  "country": "RU", "isp": "Selectel",      "reports": 450,  "tags": ["Brute Force","SSH"],       "risk_score": 90},
    "89.248.165.100":    {"reputation": "Malicious",  "country": "NL", "isp": "M247",          "reports": 2100, "tags": ["Botnet","C2"],             "risk_score": 99},
}

_UNKNOWN = {"reputation": "Unknown", "country": "N/A", "isp": "Unknown", "reports": 0, "tags": ["Unverified"], "risk_score": 0}

def lookup_ip(ip):
    info = THREAT_DB.get(ip, _UNKNOWN)
    print(f"  [TI] {ip:<22} Reputation: {info['reputation']:<12} Risk: {info['risk_score']:>3}/100")
    return info

def enrich_alerts(alerts):
    seen = {}
    for alert in alerts:
        ip = alert.get("source_ip", "")
        if ip not in seen:
            seen[ip] = lookup_ip(ip)
        alert["threat_intel"] = seen[ip]
    return alerts
