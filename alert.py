import smtplib
from email.mime.text import MIMEText
import ssl
import os

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
EMAIL_ADDRESS = os.getenv("ALERT_EMAIL")
EMAIL_PASSWORD = os.getenv("ALERT_EMAIL_PASSWORD")

def send_alert_email(subject, body, to_email):
    msg = MIMEText(body)
    msg["Subject"] = " ".join(subject.split())
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = to_email

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=30) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            server.send_message(msg)
        print(f"[OK] Email alert sent to {to_email}")
        return True
    except Exception as e:
        print(f"[ERROR] Failed to send alert email: {e}")
        return False
