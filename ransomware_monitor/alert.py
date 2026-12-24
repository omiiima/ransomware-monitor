import logging
import os
import smtplib
import ssl
from email.mime.text import MIMEText
from email.utils import formataddr

log = logging.getLogger("alert")

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
EMAIL_ADDRESS = os.getenv("ALERT_EMAIL")
EMAIL_PASSWORD = os.getenv("ALERT_EMAIL_PASSWORD")
# Display name only: the address must stay the authenticated account (SPF, DKIM, DMARC)
SENDER_NAME = "Ransomware Monitor"


def send_alert_email(subject, body, to_email):
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = " ".join(subject.split())
    msg["From"] = formataddr((SENDER_NAME, EMAIL_ADDRESS or ""))
    msg["To"] = to_email

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=30) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            server.send_message(msg)
        return True
    except Exception as e:
        log.error(f"Failed to send alert email: {e}")
        return False
