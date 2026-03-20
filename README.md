# SOC Log Analysis & Alert Triage Tool

**Author:** Musthaq Rasooldeen  
**Degree:** BSc (Hons) Cybersecurity — Wrexham Glyndwr University  

## Overview
A Python-based SOC triage tool that ingests real Linux authentication logs,
detects security threats using rule-based detection and threat intelligence
enrichment, classifies alert severity, and generates professional HTML
incident reports — simulating a real SOC Level 1 analyst workflow.

## Features
- Multi-source log ingestion (auth, syslog)
- Brute force attack detection
- Malicious IP threat intelligence enrichment
- Severity classification: Low / Medium / High / Critical
- Automated HTML incident report generation
- Real-time file watcher using watchdog
- Email alerting for Critical threats

## Results
Detected **214 real alerts** from genuine OpenSSH server logs including:
- 🔴 15 Critical
- 🟠 47 High  
- 🟡 70 Medium
- 🟢 82 Low

## How to Run
```bash
# Install dependencies
pip3 install watchdog

# Run triage
python3 main.py

# Run real-time monitor
python3 watcher.py
```

## Project Structure
```
soc_triage_tool/
├── main.py              # Main entry point
├── config.py            # Configuration settings
├── log_parser.py        # Log parsing and threat detection
├── threat_intel.py      # IP threat intelligence lookup
├── report_generator.py  # HTML report generation
├── watcher.py           # Real-time file monitoring
├── alerting.py          # Email alert notifications
└── logs/                # Log files directory
```

## Tools & Technologies
- Python 3
- Linux (Ubuntu)
- Regex pattern matching
- Rule-based detection
- HTML/CSS report generation
