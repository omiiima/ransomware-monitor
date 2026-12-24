import csv

COLUMNS = ("name", "domain", "criticality", "contact")
CRITICALITIES = ("", "low", "medium", "high", "critical")


def load_watchlist(path: str) -> list[dict]:
    """
    Load the companies to monitor.
    - .csv file: columns name, domain, criticality, contact (only name is required)
    - any other file: one company name per line (old companies.txt format)
    """
    if not path.lower().endswith(".csv"):
        with open(path, "r", encoding="utf-8") as f:
            return [{"name": line.strip()} for line in f if line.strip()]

    companies = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            company = {key: (row.get(key) or "").strip() for key in COLUMNS if key in row}
            if not company.get("name"):
                continue  # skip empty lines
            if "criticality" in company:
                company["criticality"] = company["criticality"].lower()
                if company["criticality"] not in CRITICALITIES:
                    raise ValueError(
                        f"Unknown criticality '{company['criticality']}' for {company['name']}: "
                        f"use low, medium, high or critical"
                    )
            companies.append(company)
    return companies
