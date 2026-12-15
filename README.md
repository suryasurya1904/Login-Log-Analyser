# Login Log Analyser (Flask)

A lightweight, defensive security web application built with Python and Flask that analyses authentication log files in memory to detect suspicious login activity.

## Features

- **In-memory processing**: Uploaded `.log` and `.txt` files (up to 10 MB) are never saved to disk.
- **Brute-force detection**: Flags any source IP with at least **N** failed logins within **M** minutes (defaults: `N = 5`, `M = 5`, configurable in the form).
- **Possible compromise detection**: Flags a `SUCCESS` login from an IP that had a brute-force burst just before it.
- **Unusual-hour login detection**: Flags `SUCCESS` logins occurring between `00:00` and `05:00`.
- **Interactive dashboard**: Displays summary counts, an alerts table, and a Chart.js bar chart of the top 10 IPs by failed logins.
- **CSV export & Demo mode**: Download detected alerts as `login_alerts.csv` or test immediately with the bundled `sample.log`.

## Project Structure

```text
login-log-analyser/
├── app.py                  # Flask routes, upload validation, and CSV export
├── analyzer.py             # Log parsing and detection rules
├── templates/
│   ├── index.html          # Upload form, threshold settings, and demo button
│   └── results.html        # Summary cards, Chart.js bar chart, and alerts table
├── static/
│   └── style.css           # Application styling
├── sample.log              # Sample authentication log for demo/testing
├── requirements.txt        # Python dependencies (Flask)
└── README.md
```

## Setup & Running Locally

Requires **Python 3.10+**.

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Start the Flask development server:
   ```bash
   python app.py
   ```
3. Open `http://127.0.0.1:5000` in your browser.

## Expected Log Format

Each non-empty line (lines starting with `#` are treated as comments) should have four space-separated fields:

```text
YYYY-MM-DD HH:MM:SS STATUS username source_ip
```

- `timestamp`: `YYYY-MM-DD HH:MM:SS` or ISO-8601 `YYYY-MM-DDTHH:MM:SS`
- `status`: `FAILED` or `SUCCESS` (case-insensitive)
- `username`: account name (no spaces)
- `source_ip`: valid IPv4 or IPv6 address

Malformed lines are safely skipped and counted in the results summary.

## Detection Logic

1. **Parsing (`parse_log_lines`)**: Validates each line's format, timestamp, and IP address, then sorts events chronologically.
2. **Brute Force (`detect_brute_force`)**: Groups `FAILED` events by IP and scans them with a sliding window of length `M` minutes. Any IP reaching at least `N` failures inside a window is flagged, recording the burst's start/end timestamps, count, and targeted usernames.
3. **Possible Compromise (`detect_possible_compromise`)**: Checks whether any `SUCCESS` event from a brute-forcing IP occurred during or within `max(M, 15)` minutes after its burst window.
4. **Unusual-Hour Login (`detect_unusual_hours`)**: Flags `SUCCESS` events where `0 <= hour < 5` (`00:00` to `04:59:59`).
