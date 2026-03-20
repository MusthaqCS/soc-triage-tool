import os
from log_parser       import parse_auth_log, parse_syslog
from threat_intel     import enrich_alerts
from report_generator import generate_html_report
from config           import LOG_PATHS, REPORT_OUTPUT, SEVERITY_LEVELS, ANALYST_NAME

BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║          SOC Log Analysis & Alert Triage Tool  v2.0           ║
║                   by Musthaq Rasooldeen                       ║
║          BSc Cybersecurity — Wrexham Glyndwr University       ║
╚═══════════════════════════════════════════════════════════════╝"""

SEV_ICON = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🟢"}

def main():
    print(BANNER)
    all_alerts = []

    print("\n[1/4] Parsing log sources...")
    auth_alerts   = parse_auth_log(LOG_PATHS["auth"])
    syslog_alerts = parse_syslog(LOG_PATHS["syslog"])
    print(f"  ✓  Authentication   {len(auth_alerts):>4} alerts")
    print(f"  ✓  Syslog           {len(syslog_alerts):>4} alerts")
    all_alerts = auth_alerts + syslog_alerts

    print(f"\n[2/4] Enriching {len(all_alerts)} alerts with threat intelligence...")
    enriched = enrich_alerts(all_alerts)

    order = {s:i for i,s in enumerate(SEVERITY_LEVELS)}
    enriched.sort(key=lambda a: order.get(a.get("severity","Low"),99))

    print(f"\n[3/4] Alert Summary:")
    counts = {s:0 for s in SEVERITY_LEVELS}
    for a in enriched:
        s = a.get("severity","Low")
        if s in counts: counts[s] += 1
    for sev in SEVERITY_LEVELS:
        print(f"  {SEV_ICON[sev]}  {sev:<10} {counts[sev]:>4}")

    print(f"\n[4/4] Generating HTML report...")
    generate_html_report(enriched, REPORT_OUTPUT)
    print(f"\n  ✓ Done! Open: {os.path.abspath(REPORT_OUTPUT)}\n")

if __name__ == "__main__":
    main()
