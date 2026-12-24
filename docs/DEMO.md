# Demo: a real run

This page shows a real run of the monitor on 2026-12-24, against the live ransomware.live Pro API, with real emails sent to a Gmail inbox. Email addresses are hidden.

Results depend on what ransomware.live publishes, so running the same commands later will give different victims.

## 1. A demo watchlist

Free and Nissan are not real suppliers here. They were chosen because they test the two hard cases:

- **Free**: a short name that is also a common English word, so the API returns many false positives.
- **Nissan**: a company with real listings, one of them on its own domain `nissan-global.com`. The API's `press` field for that listing links to a BleepingComputer article reporting that Nissan confirmed the breach.

Create `watchlist.demo.csv` with the content below (the contacts are fictional):

```
name,domain,criticality,contact
Free,free.fr,high,soc@example.com
Nissan,nissan-global.com,critical,supplier-security@example.com
```

## 2. Look at what the API returns

```bash
python main.py --search free --recent 5
python main.py --search nissan --recent 5
```

The search matches substrings: the 5 most recent results for `free` were `Freedom Mortgage`, `FreedomSoft 303, LLC`, `FREELANCE.NL`, `FreedomTo` and `Grua, Freeman, Tupper & Young, PLC`. None of them is Free.

## 3. Run one monitoring cycle

`--start_date` goes back far enough to include the Nissan listings. The monitor rewrites `last_checked.json`, so it is saved first and restored after.

```bash
cp last_checked.json last_checked.json.bak
python main.py --monitor watchlist.demo.csv --start_date 2025-08-20 --log-file alerts.log
# Ctrl+C after the "Cycle done" line
mv last_checked.json.bak last_checked.json
```

The terminal shows one line per result. 16 results were skipped, each with its reason, and 3 alerts were sent:

![Terminal output: false positives skipped with their reason](monitor-skip.png)

- `name 'Free' only found inside another word`: substring matches such as `FreedomTo`.
- `website ... is not on free.fr`: the name contains the word `free`, but the victim's website is elsewhere.
- `Nissan Capital` is skipped too: its website `nissancapital.com` is not in the watchlist. Adding it (`nissan-global.com;nissancapital.com`) would turn it into an alert.

## 4. The alerts in the inbox

The emoji in the subject shows how sure the match is before the email is opened: 🔴 CONFIRMED (website on the supplier's domain), 🟠 PROBABLE (same name, no website to compare).

![Alerts in a Gmail inbox](alert-notification.png)

## 5. One alert

The email is plain text on purpose: verdict first, then what to do, then the details from the leak site. Links written by the attackers, including the `.onion` leak site, are defanged.

![Alert email for a confirmed match](alert-email.png)

## What this run changed in the code

A first run, with the same watchlist, sent 7 emails. 3 of them were for Free, and none of them was Free: a leak title containing `free data`, a sample listing named `SAMPLE-FREE`, and a jeweller whose family name is Free. In each case, the name matched as a whole word but the victim's website was not on `free.fr`.

Decision: when the supplier has a domain and the victim's website is elsewhere, the result is skipped. The watchlist accepts several domains for subsidiaries. The second run above sent 3 emails, all about Nissan.

The accepted risk is documented in the README ("Known limitations"): if a leak site lists a wrong website, or a subsidiary's domain is missing from the watchlist, the alert is missed.
