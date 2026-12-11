import json
import time
from datetime import datetime, timedelta
from utils import extract_date, parse_date, save_last_checked
from api import search_by_name
from alert import send_alert_email
import os

LAST_CHECK_FILE = "last_checked.json"

def monitor_companies(names: list[str], start_date: datetime | None = None, interval: int = 600, limit: int = 50):
    
    if start_date is None:
        last_checked = datetime.now() - timedelta(days=1)
    else:
        last_checked = start_date
    print(f"Monitoring attacks since {last_checked.isoformat()}")

    try:
        
        while True:

            all_sent = True
            newest_timestamp = last_checked

            for name in names:
                
                try:
                    results = search_by_name(name, limit=limit)
                except Exception as e:
                    print(f"[Error] {name}: {e}")
                    all_sent = False
                    continue

                for item in results:
                    attack_date = parse_date(extract_date(item))
                    if attack_date > last_checked:
                        print("="*80)
                        print(f"NEW VICTIM for '{name}' — {attack_date}")
                        print(json.dumps(item, indent=2, ensure_ascii=False))
                        print("="*80)

                        # Send email alert
                        
                        victim = item.get("victim") or item.get("post_title", "unknown")
                        subject = f"New ransomware victim detected: {victim}"
                        body = json.dumps(item, indent=2, ensure_ascii=False)
                        if not send_alert_email(subject, body, to_email=os.getenv("ALERT_RECIPIENT")):
                            all_sent = False

                        # Track the most recent timestamp seen
                        if attack_date > newest_timestamp:
                            newest_timestamp = attack_date

            # If an email failed, keep last_checked so the next cycle retries
            # Save the most recent timestamp
            if all_sent:
                last_checked = newest_timestamp
            save_last_checked(LAST_CHECK_FILE, last_checked)


            time.sleep(interval)

    except KeyboardInterrupt:
        print("Monitor stopped.")

