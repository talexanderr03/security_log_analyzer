# Security Log Analyzer: Brute-Force Login Detection

## Overview
A beginner-friendly Python project that analyzes **simulated authentication logs** and flags IP addresses with repeated failed logins within a configurable rolling time window. It demonstrates basic SOC workflows: log review, detection logic, alert generation, testing, and documentation.

> Safety and scope: The included data is synthetic and uses documentation-only IP ranges. An alert is an indicator for investigation, not proof that an account or system was compromised.

## Features
- Reads and validates CSV authentication events.
- Counts successful and failed logins.
- Flags an IP address when it reaches a configurable number of failures in a rolling time window.
- Exports alerts to `alerts.csv`.
- Includes automated unit tests for core detection behavior.

## Requirements
- Windows 10/11
- Python 3.10 or later
- No third-party Python packages required

## Files
- `analyzer.py` — main log analyzer
- `sample_auth_logs.csv` — synthetic test data
- `test_analyzer.py` — unit tests
- `alerts.csv` — generated output after running the analyzer

## Setup on Windows
1. Install Python from https://www.python.org/downloads/ if needed. During installation, select **Add Python to PATH**.
2. Download or clone this repository.
3. Open the project folder in VS Code, or open Command Prompt in that folder.
4. Confirm Python is available:
   ```powershell
   py --version
   ```

## Run the analyzer
From the project folder:
```powershell
py analyzer.py
```

Optional custom threshold and window:
```powershell
py analyzer.py sample_auth_logs.csv --threshold 5 --window 2
```

The default rule flags an IP after 5 failed logins within 2 minutes. Tune the threshold for experimentation; real SOC detections should be validated against the environment and normal user behavior.

## Run tests
```powershell
py -m unittest -v
```

Expected: 4 tests pass. Tests cover a detected pattern, a below-threshold pattern, successful logins, and separate IP addresses.

## Detection logic
1. Load and validate each event.
2. Normalize event values to uppercase.
3. Group failed login events by IP address.
4. Use a rolling time window to count failures.
5. Flag an IP if the count reaches the threshold.
6. Export an alert with IP, count, time window, severity, and reason.

## Example investigation questions
For a flagged IP, an analyst might ask:
- Are the attempts targeting one account or many accounts?
- Are there successful logins near the failed attempts?
- Is the source IP expected for this environment?
- Do identity-provider or endpoint logs corroborate the pattern?
- Should the account or source be blocked under the organization's incident response process?

Do not automatically block an IP based only on this demo alert. Investigate and follow approved procedures.

## Limitations and future improvements
- Uses synthetic data, not live telemetry.
- IP-based thresholds can produce false positives (for example, a user mistyping a password).
- Does not correlate successful logins, geolocation, asset criticality, or known threat intelligence.
- Future work: add charts, a configurable YAML rule file, event IDs from Windows logs, and severity levels based on multiple signals.

## Project Outcomes 
- Developed a Python log-analysis tool that parses simulated authentication events and flags repeated failed logins using configurable rolling-window detection rules.
- Exported structured alert reports and validated detection behavior with automated unit tests for threshold, successful-login, and IP-separation scenarios.
