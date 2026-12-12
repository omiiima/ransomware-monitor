# ransomware_monitor

[![CI](https://github.com/omiiima/ransomware-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/omiiima/ransomware-monitor/actions/workflows/ci.yml)

## Description

`ransomware_monitor` is a Python tool for ransomware threat intelligence, built on the [ransomware.live](https://www.ransomware.live/) Pro API. It searches past attacks against a company, and monitors a list of companies to send an email alert when a new victim is published.

The repository also contains a secured CI pipeline (GitHub Actions): unit tests, a dependency audit with **pip-audit** and a Docker image scan with **Trivy**, which **blocks the pipeline on critical vulnerabilities**.

## How it works

1. **Search past attacks (`--search`)**: queries `/victims/search` and prints the results, or saves the N most recent ones to a text file.
2. **Monitor companies (`--monitor`)**: every `--interval` seconds, searches each company in the list and sends an email for each victim discovered after the last check.
   - The last check time is stored in `last_checked.json`, so restarting the tool does not resend old alerts.
   - The check time only moves forward when **every** API call and email of the cycle succeeded. If one fails, the next cycle retries: an alert may be sent twice, but it is never lost (*at-least-once* delivery).
   - Dates come from the `discovered` field (when ransomware.live first saw the listing), so a victim published late is still detected.

## Project structure

```
.
├── .github/workflows/ci.yml   # CI pipeline: tests -> pip-audit -> image build + Trivy
├── alert.py                   # Sends email alerts (SMTP), returns True or False
├── api.py                     # ransomware.live API client
├── main.py                    # Command-line interface
├── monitor.py                 # Monitoring loop
├── utils.py                   # Date parsing, last_checked.json, text export
├── tests/                     # pytest suite (fake API and fake mail server)
├── Dockerfile                 # python:3.12-slim image, non-root user
├── .dockerignore              # Allow-list of files sent to the Docker build
├── requirements.txt           # Runtime dependencies, all pinned
├── requirements-dev.txt       # Runtime dependencies + pytest
├── .env.example               # Template for the environment variables
├── companies.txt              # Companies to monitor
├── output_attacks.txt         # Example output (fictional data)
└── docs/                      # Screenshots of the CI blocking demo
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
| `ALERT_EMAIL` | Sending account (Gmail SMTP) |
| `ALERT_EMAIL_PASSWORD` | App password of the sending account |
| `ALERT_RECIPIENT` | Who receives the alerts |

`.env` is listed in `.gitignore` and `.dockerignore`: it never reaches Git or the Docker image.

## Usage

Search the 5 most recent attacks against a company:

```bash
python main.py --search "nissan" --recent 5 --out results.txt
```

Monitor the companies listed in `companies.txt` every 10 minutes:

```bash
python main.py --monitor companies.txt --interval 600 --start_date 2025-11-22T00:00:00
```

## Run with Docker

```bash
docker build -t ransomware-monitor .

docker run -d --name ransomware-monitor \
  --env-file .env \
  -v ransomware-data:/data \
  ransomware-monitor --monitor /app/companies.txt --interval 600

docker logs -f ransomware-monitor
```

- Secrets are passed at run time with `--env-file` (write `KEY=value` without quotes).
- `last_checked.json` is written to `/data`, a named volume that survives container restarts.
- To change the list without rebuilding: `-v "$PWD/companies.txt:/app/companies.txt:ro"`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests never call the real API and never send a real email: `requests`, SMTP and `time.sleep` are replaced by fakes. They cover:

- new victims are detected, old ones are ignored, no duplicate alert on the next cycle;
- an email that fails is retried on the next cycle, even when a later victim was sent;
- a victim is not lost when the API fails for one company;
- empty API responses, API errors, and the API key never appearing in error messages;
- date parsing (ISO dates with `Z`, time zones, microseconds) and `last_checked.json`.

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

## Blocking demo

To prove the pipeline really blocks, a pull request added `pyyaml==5.3.1`, which has a known critical vulnerability (CVE-2020-14343, arbitrary code execution). On that branch only, both scans ran in parallel so that each one could be seen failing. Both jobs failed and the pull request was closed without merging: [pull request #1](https://github.com/omiiima/ransomware-monitor/pull/1).

**Trivy** finds CVE-2020-14343 with severity CRITICAL and stops the job with exit code 1:

![Trivy blocking the pipeline](docs/ci-blocked-trivy.png)

**pip-audit** finds the same vulnerability under its PyPI identifier, PYSEC-2021-142:

![pip-audit blocking the pipeline](docs/ci-blocked-pip-audit.png)

## Security choices

- **Slim base image**: `python:3.12-slim` ships fewer system packages than the full image, so fewer vulnerabilities to scan and fix (123 MB image).
- **Non-root user**: the tool runs as `appuser`. The code in `/app` belongs to root and cannot be modified by the process; it can only write to `/data`.
- **No secret in the image or in Git**: secrets are passed at run time; `.dockerignore` is an allow-list, so a new secret file cannot slip into the build.
- **API key in a header only**: the key is sent in `X-API-KEY`, never in the URL, so it cannot leak into logs or error messages.
- **Pinned dependencies**: all 6 runtime packages are pinned, including the 4 indirect dependencies of `requests`, for reproducible builds and scans.
- **Hardened workflow**: actions are pinned to commit SHAs (a tag can be moved, a SHA cannot), and the workflow token is read-only (`permissions: contents: read`).

### Why only CRITICAL?

On the first local scan, Trivy reported 0 CRITICAL but 56 HIGH findings, all in Debian packages of the `python:3.12-slim` base image (util-linux, openssl, sqlite, glibc...), and most of them had no fix available yet. Blocking on HIGH would keep the pipeline red for issues the project cannot fix, and a pipeline that is always red ends up being ignored. So the pipeline blocks on what is both severe and urgent, while HIGH findings are handled by rebuilding the image when Debian publishes fixes. Python dependencies stay strictly controlled: pip-audit fails on any known vulnerability, whatever its severity.

## Known limitations

- **Substring search**: the API matches the company name as a substring, so `free` also matches `Freedom Corp`. This can create extra alerts, never missed ones.
- **Possible duplicate alerts**: a failed email or API call makes the next cycle resend the alerts of that cycle (at-least-once delivery).
- **Email misconfigured**: if the SMTP login always fails, the check time never moves forward and the same victims are printed at every cycle. The error stays visible in the logs.
- **HIGH vulnerabilities in the base image**: Trivy reports HIGH vulnerabilities in Debian packages of `python:3.12-slim`, most of them without a fix yet. They do not block the pipeline and are fixed by rebuilding the image when Debian publishes updates.
