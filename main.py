import argparse
from api import search_by_name
from utils import parse_date, load_last_checked, get_recent_attacks, save_attacks_to_txt
from monitor import monitor_companies
import json

def parse_cli_args():

    """Parse command line arguments and return args."""

    ap = argparse.ArgumentParser(description="ransomware.live search + monitoring helper")

    ap.add_argument("--search", help="Search company name")
    ap.add_argument("--recent", type=int, help="Return N most recent attacks")
    ap.add_argument("--out", help="Output TXT file for recent attacks")

    ap.add_argument("--monitor", help="File with list of companies to monitor")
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

    with open(args.monitor, "r", encoding="utf-8") as f:
        names = [line.strip() for line in f if line.strip()]
    
    if args.start_date:
        start_date = parse_date(args.start_date)
    else:
        start_date = load_last_checked() 

    monitor_companies(
        names,
        interval=args.interval,
        start_date=start_date,
        limit=args.limit
    )

def main():
    args, ap = parse_cli_args()

    if args.search:
        run_search(args)
    elif args.monitor:
        run_monitor(args)
    else:
        ap.print_help()

if __name__ == "__main__":
    main()
