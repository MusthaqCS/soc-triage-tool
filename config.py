MALICIOUS_IPS = [
    "218.188.2.4",
    "220.135.151.1",
    "221.204.246.72",
    "193.32.162.157",
    "89.248.165.100",
]

BRUTE_FORCE_THRESHOLD = 3
PORT_SCAN_THRESHOLD   = 3
SEVERITY_LEVELS       = ["Low", "Medium", "High", "Critical"]
LOG_PATHS = {
    "auth":     "logs/auth.log",
    "syslog":   "logs/syslog.log",
}
REPORT_OUTPUT  = "reports/incident_report.html"
ANALYST_NAME   = "Musthaq Rasooldeen"
ORGANISATION   = "SOC Operations"
