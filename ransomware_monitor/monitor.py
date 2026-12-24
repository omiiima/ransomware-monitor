import time
from datetime import datetime, timedelta
from ransomware_monitor.utils import extract_date, parse_date, save_last_checked
from ransomware_monitor.api import search_by_name
from ransomware_monitor.alert import send_alert_email
from ransomware_monitor.report import build_alert, match_level, skip_reason
import logging
import os

LAST_CHECK_FILE = "last_checked.json"

# Terminal: one short line per event. Full alerts: only in the --log-file, if given.
log = logging.getLogger("monitor")
alert_log = logging.getLogger("alerts")
alert_log.setLevel(logging.INFO)
alert_log.propagate = False
alert_log.addHandler(logging.NullHandler())


def setup_logging(log_file: str | None = None):
    """Short lines in the terminal; the full text of each alert in log_file (optional)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    if log_file:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s\n%(message)s\n" + "=" * 80))
        alert_log.addHandler(handler)
        log.info(f"Full alerts are written to {log_file}")


def _printable(text) -> str:
    """Remove control characters (e.g. ANSI escapes) from API data before writing it to the terminal."""
    return "".join(c for c in str(text) if c.isprintable())


def monitor_companies(companies: list[dict], start_date: datetime | None = None, interval: int = 600, limit: int = 50):
    
    if start_date is None:
        last_checked = datetime.now() - timedelta(days=1)
    else:
        last_checked = start_date
    log.info(f"Monitoring {len(companies)} companies since {last_checked.isoformat()}")

    try:
        
        while True:

            all_sent = True
            newest_timestamp = last_checked
            sent = skipped = failed = 0

            for company in companies:
                name = company["name"]
                
                try:
                    results = search_by_name(name, limit=limit)
                except Exception as e:
                    log.error(f"API search failed for '{name}', will retry next cycle: {e}")
                    all_sent = False
                    continue

                for item in results:
                    attack_date = parse_date(extract_date(item))
                    if attack_date > last_checked:
                        # Substring matches ('FreeComp') and other companies ('James Free Jewelers') are skipped
                        victim = _printable(item.get("victim") or item.get("post_title") or "unknown")
                        reason = skip_reason(company, item)
                        if reason:
                            log.info(f"SKIP    '{victim}' for '{name}': {_printable(reason)}")
                            skipped += 1
                            continue

                        subject, body = build_alert(company, item)
                        alert_log.info(f"{subject}\n\n{body}")
                        level = match_level(company, item).split(" (")[0]
                        criticality = (company.get("criticality") or "-").upper()

                        # Send email alert
                        if send_alert_email(subject, body, to_email=os.getenv("ALERT_RECIPIENT")):
                            log.info(f"SENT    [{criticality}] {level}: '{victim}' for '{name}'")
                            sent += 1
                        else:
                            log.error(f"FAILED  [{criticality}] {level}: '{victim}' for '{name}', will retry next cycle")
                            failed += 1
                            all_sent = False

                        # Track the most recent timestamp seen
                        if attack_date > newest_timestamp:
                            newest_timestamp = attack_date

            # If an email failed, keep last_checked so the next cycle retries
            # Save the most recent timestamp
            if all_sent:
                last_checked = newest_timestamp
            save_last_checked(LAST_CHECK_FILE, last_checked)
            log.info(f"Cycle done: {sent} sent, {skipped} skipped, {failed} failed. Next check in {interval}s")

            time.sleep(interval)

    except KeyboardInterrupt:
        log.info("Monitor stopped.")

