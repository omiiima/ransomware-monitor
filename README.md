# ransomware_monitor

[![CI](https://github.com/omiiima/ransomware-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/omiiima/ransomware-monitor/actions/workflows/ci.yml)

ransomware.live lists the companies ransomware groups claim to have hit; this tool emails you when one of them looks like your supplier, with how sure the match is and what to do first.

## Description

`ransomware_monitor` is a Python tool for ransomware threat intelligence, built on the [ransomware.live](https://www.ransomware.live/) Pro API. It searches past attacks against a company, and monitors a list of companies to send an email alert when a new victim is published.

The repository also contains a secured CI pipeline (GitHub Actions): unit tests, a dependency audit with **pip-audit** and a Docker image scan with **Trivy**, which **blocks the pipeline on critical vulnerabilities**.

## How it works

1. **Search past attacks (`--search`)**: queries `/victims/search` and prints the results, or saves the N most recent ones to a text file.
2. **Monitor companies (`--monitor`)**: every `--interval` seconds, searches each company in the list and sends an email for each matching victim discovered after the last check.
   - The API search matches substrings, so `free` also returns `FreeComp`. A result only triggers an alert if the supplier name is a whole word of the victim name, or if the victim's website is on the supplier's domain.
   - The last check time is stored in `last_checked.json`, so restarting the tool does not resend old alerts.
   - The check time only moves forward when **every** API call and email of the cycle succeeded. If one fails, the next cycle retries: an alert may be sent twice, but it is never lost (*at-least-once* delivery).
   - Dates come from the `discovered` field (when ransomware.live first saw the listing), so a victim published late is still detected.

## Project structure

```
.
├── main.py                    # Command-line interface (entry point)
├── ransomware_monitor/        # Application code
│   ├── api.py                 # ransomware.live API client
│   ├── watchlist.py           # Loads the watchlist (.csv, or .txt with one name per line)
│   ├── report.py              # Readable alert: match level, defanged links, actions
│   ├── alert.py               # Sends email alerts (SMTP), returns True or False
│   ├── monitor.py             # Monitoring loop and terminal output
│   └── utils.py               # Date parsing, last_checked.json, text export
├── tests/                     # pytest suite, one file per module (fake API and fake mail server)
├── docs/                      # DEMO.md (real run), CI-DEMO.md (blocked pipeline), screenshots
├── watchlist.example.csv      # Watchlist template (fictional suppliers)
├── .env.example               # Template for the environment variables
├── Dockerfile                 # python:3.12-slim image, non-root user
├── .dockerignore              # Allow-list of files sent to the Docker build
├── requirements.txt           # Runtime dependencies, all pinned
├── requirements-dev.txt       # Runtime dependencies + pytest
└── .github/                   # CI pipeline (tests -> pip-audit -> image build + Trivy) and Dependabot
```

## Installation

1. Create a Python 3.12 virtual environment and install the dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Copy the template and fill in your values. A free Pro API key is available at [ransomware.live/my](https://www.ransomware.live/my).

```bash
cp .env.example .env
```

| Variable | Purpose |
|---|---|
| `RANSOMWARELIVE_API_KEY` | ransomware.live Pro API key |
| `ALERT_EMAIL` | Sending account (Gmail SMTP). Emails show the fixed sender name `Ransomware Monitor` |
| `ALERT_EMAIL_PASSWORD` | App password of the sending account |
| `ALERT_RECIPIENT` | Who receives the alerts |


## Usage

A full walkthrough of a real run, with screenshots, is in [docs/DEMO.md](docs/DEMO.md).

Print an example alert, with fictional data (no API key, no email sent):

```bash
python main.py --demo
```

Search the 5 most recent attacks against a company:

```bash
python main.py --search "nissan" --recent 5 --out results.txt
```

Monitor the suppliers listed in `watchlist.csv` every 10 minutes (see [Watchlist format](#watchlist-format)):

```bash
python main.py --monitor watchlist.csv --interval 600 --start_date 2025-11-22T00:00:00
```

The terminal shows one short line per event, for example:

```
2026-12-24 13:08:22 INFO    Monitoring 1 companies since 2025-01-01T00:00:00
2026-12-24 13:08:22 INFO    SKIP    'FreeComp' for 'Free': name 'free' only found inside another word
2026-12-24 13:08:22 INFO    SKIP    'Free Jewelers' for 'Free': website jewelers.example is not on free.fr
2026-12-24 13:08:22 INFO    SENT    [HIGH] CONFIRMED: 'Free Mobile' for 'Free'
2026-12-24 13:08:22 INFO    Cycle done: 1 sent, 2 skipped, 0 failed. Next check in 600s
```

Each alert is a plain-text email: verdict first, then what to do, then the details from the leak site with defanged links.

![Alert email for a confirmed match](docs/alert-email.png)

To keep the full text of every alert, add `--log-file alerts.log`. The file contains your suppliers' names, so `*.log` is in `.gitignore`; with Docker, write it to the volume (`--log-file /data/alerts.log`).

### Watchlist format

`--monitor` takes a CSV file (a plain text file with one company name per line also works). Copy the template and add your suppliers:

```bash
cp watchlist.example.csv watchlist.csv
python main.py --monitor watchlist.csv
```

```
name,domain,criticality,contact
Example Corp,example.com,high,security@example.com
```

| Column | Required | Purpose |
|---|---|---|
| `name` | yes | Name searched on ransomware.live |
| `domain` | no | Supplier's domain, used to confirm the match. Several domains (subsidiaries) are separated by `;`, for example `nissan-global.com;nissancapital.com` |
| `criticality` | no | `low`, `medium`, `high` or `critical`, shown in the email subject; any other value is refused |
| `contact` | no | Who to call at the supplier, shown in the actions |

`criticality` is how much the supplier matters to you, that is the impact on your company if the supplier is compromised. It is shown in the email subject (`[HIGH] ...`) and does not change how the alert is sent.

| Criticality | Use it when the supplier... | Example |
|---|---|---|
| `critical` | has direct access to your systems, or your activity stops without it | IT outsourcer, VPN or identity provider |
| `high` | stores sensitive data or has accounts in your systems | payroll provider, CRM host |
| `medium` | has limited access or data of low sensitivity | marketing agency |
| `low` | has no access and no data | office supplies |

Each alert gets a match level:

- 🔴 **CONFIRMED**: the victim's website is on the supplier's domain (or one of its subdomains). This confirms the match, not the attack itself: the leak site is written by the attackers.
- 🟠 **PROBABLE**: no website to compare, but the supplier name appears as a whole word in the victim name.

Two kinds of results send **no email**: the monitor logs a `SKIP` line with the reason instead.

- The name is only part of another word: `free` inside `FreeComp` or `Freedom Corp` (the API search matches substrings).
- The supplier has a `domain`, the victim has a website, and the website is not on any of the supplier's domains. This removes companies that share a common word with the supplier, such as `free data` in a leak title or a family name used in another company's name.

On a real run with a demo watchlist, 16 results were skipped and 3 alerts sent: see [docs/DEMO.md](docs/DEMO.md).

## Run with Docker

```bash
docker build -t ransomware-monitor .

docker run -d --name ransomware-monitor \
  --env-file .env \
  -v ransomware-data:/data \
  --mount type=bind,source="$PWD/watchlist.csv",target=/app/watchlist.csv,readonly \
  ransomware-monitor --monitor /app/watchlist.csv --interval 600 --log-file /data/alerts.log

docker logs -f ransomware-monitor
```

- Secrets are passed at run time with `--env-file` (write `KEY=value` without quotes and without spaces: unlike python-dotenv, Docker keeps them in the value).
- `last_checked.json` is written to `/data`, a named volume that survives container restarts.
- The watchlist is your data: it is mounted read-only at run time and never copied into the image. The file must be readable by the container user (uid 10001).
- `--mount` is used instead of `-v` on purpose: if `watchlist.csv` does not exist, `--mount` refuses to start, while `-v` silently creates an empty directory owned by root and the tool fails with `IsADirectoryError`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests never call the real API and never send a real email: `requests`, SMTP and `time.sleep` are replaced by fakes. Each test name states the rule it checks. They cover four themes:

- **No alert is lost**: new victims are detected and old ones ignored; a failed email or API call is retried on the next cycle, even when a later alert succeeded; no duplicate once it is sent; `last_checked.json` and date parsing (`Z`, time zones, microseconds).
- **False positives are filtered**: `free` does not alert for `FreeComp`, `free data` or a homonym with another website; subsidiaries are matched through several domains; each skipped result is logged with its reason.
- **Attacker data is neutralized**: links, bare domains, `.onion` addresses and IPs are defanged; the subject stays on one line without control characters (no extra email header); the terminal never shows control codes or the full alert; a skipped result cannot be turned into an email.
- **Secrets and transport are protected**: the API key never appears in error messages, even when `requests` fails before sending (a real case found while testing with Docker); a malformed key is refused without being shown; the SMTP certificate and host name are verified (the test fails if the check is removed); the email is encoded correctly with a fixed sender name.

## CI pipeline

```mermaid
flowchart LR
    A[push to main<br/>or pull request] --> B[tests<br/>pytest]
    B --> C[pip-audit<br/>requirements.txt]
    C --> D[docker build]
    D --> E{Trivy<br/>CRITICAL?}
    E -- no --> F[pipeline green]
    E -- yes --> G[pipeline red<br/>exit-code 1]
```

The three jobs are chained with `needs`: a failing job stops the next ones.

| Job | What it checks | Fails when |
|---|---|---|
| `tests` | the monitoring logic | a test fails |
| `pip-audit` | the Python dependencies in `requirements.txt` | any known vulnerability is found |
| `docker-scan` | the whole image: Debian packages, Python, pip | a **CRITICAL** vulnerability is found |

Action versions checked on 2026-12-11, each pinned to a full commit SHA: `actions/checkout` v7.0.1, `actions/setup-python` v7.1.0, `pypa/gh-action-pip-audit` v1.1.0, `aquasecurity/trivy-action` v0.36.0 (Trivy v0.77.0).

### Why only CRITICAL?

On the first local scan, Trivy reported 0 CRITICAL but 56 HIGH findings, all in Debian packages of the `python:3.12-slim` base image (util-linux, openssl, sqlite, glibc...), and most of them had no fix available yet. Blocking on HIGH would keep the pipeline red for issues the project cannot fix, and a pipeline that is always red ends up being ignored. So the pipeline blocks on what is both severe and urgent, while HIGH findings are handled by rebuilding the image when Debian publishes fixes. Python dependencies stay strictly controlled: pip-audit fails on any known vulnerability, whatever its severity.

### Blocking demo

To prove the pipeline really blocks, a pull request added `pyyaml==5.3.1`, which has a known critical vulnerability (CVE-2020-14343, arbitrary code execution). Both Trivy and pip-audit failed, and the pull request was closed without merging: [pull request #1](https://github.com/omiiima/ransomware-monitor/pull/1). The details and screenshots of both failing jobs are in [docs/CI-DEMO.md](docs/CI-DEMO.md).

## Security choices

- **Slim base image**: `python:3.12-slim` ships fewer system packages than the full image, so fewer vulnerabilities to scan and fix (123 MB image).
- **Non-root user**: the tool runs as `appuser`. The code in `/app` belongs to root and cannot be modified by the process; it can only write to `/data`.
- **No secret in the image or in Git**: secrets are passed at run time; `.dockerignore` is an allow-list, so a new secret file cannot slip into the build.
- **API key in a header only**: the key is sent in `X-API-KEY`, never in the URL, so it does not end up in server logs or HTTP error messages.
- **API key masked in errors**: some `requests` errors quote the header value. Every network error is rewritten with the key replaced by `[REDACTED]`, and the original error is kept out of the traceback. A key with spaces or control characters is refused before any request is sent.
- **Pinned dependencies**: all 6 runtime packages are pinned, including the 4 indirect dependencies of `requests`, for reproducible builds and scans.
- **Verified SMTP certificate**: `starttls` uses `ssl.create_default_context()`, so the mail server's certificate and host name are checked, and the connection has a 30-second timeout.
- **Plain-text email on purpose**: no HTML, so nothing written by the attackers can be rendered (no hidden link, no tracking image, no fake button). The match level is shown with an emoji, in the subject and the body, always next to the word.
- **Non-clickable links**: links, bare domains and IPv4 addresses from the leak site are defanged (`hxxps://leak[.]example`, `www[.]evil[.]example`, `203[.]0[.]113[.]5`), and the email subject is forced onto one line without control characters, so data written by the attackers cannot add an email header.
- **Fixed sender name**: only the display name is changed (`Ransomware Monitor`); the address stays the authenticated Gmail account, so SPF, DKIM and DMARC still pass.
- **Clean terminal**: control characters (such as ANSI escape codes) are removed from API data before it is written to the terminal, so a victim name cannot clear or rewrite the screen.
- **Watchlist kept out of Git**: `watchlist.csv` lists your suppliers and their contacts, so it is in `.gitignore`; only the fictional `watchlist.example.csv` is committed.
- **Hardened workflow**: actions are pinned to commit SHAs (a tag can be moved, a SHA cannot), and the workflow token is read-only (`permissions: contents: read`).

## Known limitations

- **Victim listed under another name**: results are filtered on whole words, so a victim listed as `FreeTelecom` (name glued to another word) with no website on the supplier's domain sends no alert. Add the supplier's `domain` to the watchlist to reduce this risk.
- **Website from the leak site is trusted**: when the supplier has a `domain`, a victim whose website is elsewhere is skipped. A wrong website in the listing, or a subsidiary whose domain is missing from the watchlist, means a missed alert. List every domain of the supplier, and check the `SKIP` lines in the logs.
- **Name matching stays approximate**: without a domain in the watchlist, or a website in the API data, the match is only based on the name (PROBABLE). Two different companies with the same name are not told apart.
- **Possible duplicate alerts**: a failed email or API call makes the next cycle resend the alerts of that cycle (at-least-once delivery).
- **Email misconfigured**: if the SMTP login always fails, the check time never moves forward and a `FAILED` line is logged for the same victims at every cycle.
- **HIGH vulnerabilities in the base image**: Trivy reports HIGH vulnerabilities in Debian packages of `python:3.12-slim`, most of them without a fix yet. They do not block the pipeline and are fixed by rebuilding the image when Debian publishes updates.
