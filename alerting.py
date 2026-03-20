import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def send_alert(critical_count, report_path):
    if critical_count == 0:
        return

    sender    = "your_email@gmail.com"
    receiver  = "your_email@gmail.com"
    password  = "your_app_password"

    msg = MIMEMultipart()
    msg["Subject"] = f"🔴 SOC ALERT — {critical_count} Critical Threats Detected!"
    msg["From"]    = sender
    msg["To"]      = receiver

    body = f"""
    SOC Alert Triage Tool detected {critical_count} CRITICAL alerts.
    
    Please review the incident report immediately.
    Report location: {report_path}
    
    — SOC Monitoring System
    Analyst: Musthaq Rasooldeen
    """
    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender, password)
            server.sendmail(sender, receiver, msg.as_string())
        print("  [✓] Alert email sent!")
    except Exception as e:
        print(f"  [!] Email failed: {e}")
