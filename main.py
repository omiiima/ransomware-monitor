import argparse
from ransomware_monitor.api import search_by_name
from ransomware_monitor.utils import parse_date, load_last_checked, get_recent_attacks, save_attacks_to_txt
from ransomware_monitor.monitor import monitor_companies, setup_logging
from ransomware_monitor.report import build_alert
from ransomware_monitor.watchlist import load_watchlist
import json

def parse_cli_args():

    """Parse command line arguments and return args."""

    ap = argparse.ArgumentParser(description="ransomware.live search + monitoring helper")

    ap.add_argument("--search", help="Search company name")
    ap.add_argument("--recent", type=int, help="Return N most recent attacks")
    ap.add_argument("--out", help="Output TXT file for recent attacks")

    ap.add_argument("--monitor", help="File with list of companies to monitor (.csv or .txt)")
    ap.add_argument("--demo", action="store_true", help="Print an example alert (fictional data, no API key, no email)")
    ap.add_argument("--log-file", help="With --monitor: also write the full text of each alert to this file")
    ap.add_argument("--interval", type=int, default=600)
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--start_date", help="Start monitoring attacks from this date (ISO format: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS)"
    )

    return ap.parse_args(), ap

def run_search(args):

    if args.search and args.recent:
        attacks = get_recent_attacks(args.search, limit=args.recent)
        if args.out:
            save_attacks_to_txt(attacks, args.out)
        else:
            print(json.dumps(attacks, indent=2, ensure_ascii=False))
    else:
        results = search_by_name(args.search, limit=args.limit)
        print(json.dumps(results, indent=2, ensure_ascii=False))

def run_monitor(args):

    setup_logging(args.log_file)
    companies = load_watchlist(args.monitor)
    
    if args.start_date:
        start_date = parse_date(args.start_date)
    else:
        start_date = load_last_checked() 

    monitor_companies(
        companies,
        interval=args.interval,
        start_date=start_date,
        limit=args.limit
    )

def run_demo():

    company = {"name": "Example Corp", "domain": "example.com", "criticality": "high", "contact": "security@example.com"}
    item = {
        "victim": "Example Corp",
        "website": "https://www.example.com",
        "group": "example-group",
        "discovered": "2026-01-15T08:30:00",
        "url": "https://leak.example/example-corp",
        "description": "Fictional data. Files published at https://leak.example/example-corp/files",
    }
    subject, body = build_alert(company, item)
    print(f"Subject: {subject}\n")
    print(body)

def main():
    args, ap = parse_cli_args()

    if args.demo:
        run_demo()
    elif args.search:
        run_search(args)
    elif args.monitor:
        run_monitor(args)
    else:
        ap.print_help()

if __name__ == "__main__":
    main()
