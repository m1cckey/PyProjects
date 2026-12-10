# LogWatch
![Python](https://img.shields.io/badge/python-3.10+-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Status](https://img.shields.io/badge/status-stable-brightgreen)


## Description

Console utility for detecting anomalies in website access and authentication logs. Guardian can analyze saved logs once or watch live logs and append periodic reports.

## Features
* Different anomalies type 
    - SQL injections
    - Suspect UA
    - XSS attacks
    - Scanners
    - Brute Force
    - Username enumeration
    - Error spikes
* colorful output
* Graphics With matplotlib
* using numpy and pandas
* periodic JSON Lines reports from live logs

## Install

* Clone repository
 - git clone https://github.com/m1cckey/PyProjects.git
 - cd PyProjects/LogWatch

* crating venv
    - python -m venv venv
    - source venv/bin/activate   # Mac/Linux

* install requirements
    - pip install -r Requirements.txt

## Using

Analyze saved logs once and show the report in the terminal:

```bash
python LogWatch.py --logs /path/to/access.log --auth-logs /path/to/auth.log
```

`--auth-logs` enables detection based on login results. Omit it to analyze the access log with the legacy HTTP-status brute-force rule.

Watch both logs and append a report every three minutes:

```bash
python LogWatch.py --follow \
  --logs /path/to/access.log \
  --auth-logs /path/to/auth.log \
  --report-file guardian-reports.jsonl
```

`--interval` sets the reporting period in seconds, with a default of `180`. Guardian starts at the end of existing logs, reads newly appended complete lines and appends one JSON object per interval. Reports include UTC interval boundaries, line and parsed-event counts, unique request IPs, IPs with alerts and alert counts by rule. An interval with no new events produces a report with zero counts. Each report analyzes its own batch. Stopping Guardian preserves completed reports. A partial interval is discarded on shutdown.

**Run with Secure Shop**

Create the `venv` and install the requirements in the LogWatch directory first. Then run the usual Django command from the Secure Shop repository:

```bash
cd web
SECURE_SHOP_LOGWATCH=/path/to/LogWatch python manage.py runserver
```

Secure Shop starts a single Guardian process using LogWatch's `venv/bin/python`. The process follows `access.log` and `auth.log` in the Secure Shop root. Django's autoreload keeps the parent Guardian running, and `Ctrl+C` stops both processes. Reports are written to `guardian-reports.jsonl` in the Secure Shop root. Set `SECURE_SHOP_GUARDIAN_REPORT` to use another file.


## Screenshots

![Examples of statistics](screenshots/scr1.png)
![Examples of pie graphic](screenshots/scr2.png)
![Examples of line graphic](screenshots/scr3.png)


## Tech Stack

Python, Matplotlib, NumPy, pandas, Rich


## Step-by-Step Work

1. Parse the access log and, when provided, the JSON Lines auth log. Ignore blank lines, warn about malformed records and continue with valid entries.
2. Run the detection rules.
   - **SQL injection and reflected XSS:** decode URL query parameters once, test each value and report at most one match per rule per request. These rules read the URL in the access log. POST bodies are outside that source's coverage.
   - **Suspicious User-Agent:** match the configured list of tool signatures. An ordinary `python-requests` User-Agent is excluded.
   - **Scanning:** group `404` responses by IP and alert when one IP hits at least five distinct configured suspicious paths in the analyzed log or live batch. Query variations do not count as distinct paths.
   - **Brute force:** with auth data, look for at least five `wrong_password` events from one IP within 60 seconds. Use auth outcomes even when the login page responds with HTTP `200`.
   - **Username enumeration:** look for at least five distinct usernames among `wrong_password` and `invalid_user` events from one IP within 60 seconds.
   - **Error spikes:** group selected server errors by minute and skip the z-score calculation for empty or constant samples.
3. Build the report from the parsed records and alerts. The one-shot command displays the report, and live mode appends it to the report file.


## Author

M1cckey https://github.com/m1cckey

