# ransomware_monitor

## Description
`ransomware_monitor` is a tool for gathering intelligence on ransomware attacks targeting companies, using the **ransomware.live** API. It allows you to search past attacks, retrieve detailed victim information, and monitor companies to receive alerts when a new attack is detected.

It fetches data from the [RansomwareLive](https://ransomware.live/) API.

The tool is modular, and it is possible to add other intelligence sources such as MISP or OpenCTI.

## Project structure

```
.
├── alert.py             # Sends email alerts (optional)
├── api.py                # Functions to query the API and search for victims
├── last_checked.json      # Last check timestamp (created at runtime, not versioned)
├── main.py                # Main entry point, CLI argument handling
├── monitor.py             # Continuous attack-monitoring logic
├── companies.txt          # List of companies to monitor
├── output_attacks.txt     # Example output file (fictional data)
├── requirements.txt       # Pinned direct dependencies
├── .env.example           # Template for the environment variables
└── utils.py                # Utility functions: date parsing, field extraction, last-checked handling
```

## How it works

1. **Searching past attacks (`--search`)**

   The user can search for a company's past attacks by name. The program queries the **ransomware.live** API and returns the most recent results, or a limited number of results. Results can be saved to a text file for later review.

2. **Monitoring companies (`--monitor`)**

   The user can provide a list of companies in a file (`companies.txt`) to continuously monitor for new attacks.
   - The script keeps track of the last check timestamp (`last_checked.json`).
   - When an attack is detected after that date, an alert is triggered and victim information is displayed and/or sent by email.
   - This approach avoids re-notifying for attacks already present in the database.

3. **Modular structure**
   - `api.py` handles API communication and provides search/retrieval functions.
   - `utils.py` contains utility functions for date parsing, field extraction, last-checked handling, and saving results.
   - `monitor.py` contains the continuous monitoring logic with alert dispatch.
   - `alert.py` handles sending emails (optional).
   - `main.py` orchestrates everything and provides the command-line interface (CLI).

## Installation

1. Create a Python 3.12+ environment:

```bash
python -m venv mlwr
source mlwr/bin/activate
```

2. Install dependencies from requirements.txt:

```bash
pip install -r requirements.txt
```

3. Configure the API key environment variable:

```bash
export RANSOMWARELIVE_API_KEY="your_api_key"
```

4. Alert email configuration (never hardcoded — loaded from environment variables):

```bash
export ALERT_EMAIL="your_alert_email@example.com"
export ALERT_EMAIL_PASSWORD="your_app_password"
export ALERT_RECIPIENT="recipient@example.com"
```

## Usage

1. Search for a company's past attacks:

```bash
python main.py --search "nissan" --recent 5 --out results.txt
```

2. Monitor companies and receive alerts for new attacks:

```bash
python main.py --monitor companies.txt --interval 600 --start_date 2025-11-22T00:00:00
```

## Notes

- The `--search` option is intended for intelligence-gathering and does not trigger alerts.
- The `--monitor` option tracks new attacks and sends email notifications.
- `last_checked.json` is used to avoid duplicate alerts.