"""
Security Log Analyzer
Analyzes simulated authentication events and flags repeated failed logins.
Run: python analyzer.py
Optional: python analyzer.py sample_auth_logs.csv --threshold 5 --window 2
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
REQUIRED_COLUMNS = {"timestamp", "username", "ip_address", "event"}


def load_logs(file_path):
    """Load and validate CSV authentication events."""
    events = []
    with open(file_path, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
            raise ValueError(
                "CSV must contain these columns: timestamp, username, ip_address, event"
            )

        for line_number, row in enumerate(reader, start=2):
            try:
                timestamp = datetime.strptime(row["timestamp"].strip(), TIME_FORMAT)
                event = row["event"].strip().upper()
                if event not in {"SUCCESS", "FAILURE"}:
                    raise ValueError("event must be SUCCESS or FAILURE")
                if not row["username"].strip() or not row["ip_address"].strip():
                    raise ValueError("username and ip_address cannot be blank")

                events.append({
                    "timestamp": timestamp,
                    "username": row["username"].strip(),
                    "ip_address": row["ip_address"].strip(),
                    "event": event,
                })
            except (ValueError, AttributeError) as error:
                raise ValueError(f"Invalid row {line_number}: {error}") from error

    return sorted(events, key=lambda item: item["timestamp"])


def detect_suspicious_ips(events, threshold=5, window_minutes=2):
    """
    Flag IPs with at least `threshold` failures inside any rolling time window.
    Each IP is flagged once; the alert records the window's start/end and count.
    """
    failures_by_ip = defaultdict(list)
    for event in events:
        if event["event"] == "FAILURE":
            failures_by_ip[event["ip_address"]].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip_address, failures in failures_by_ip.items():
        left = 0
        for right, event in enumerate(failures):
            while event["timestamp"] - failures[left]["timestamp"] > window:
                left += 1
            count_in_window = right - left + 1
            if count_in_window >= threshold:
                alerts.append({
                    "ip_address": ip_address,
                    "failed_attempts": count_in_window,
                    "window_start": failures[left]["timestamp"],
                    "window_end": event["timestamp"],
                    "severity": "HIGH",
                    "reason": (
                        f"{count_in_window} failed logins within "
                        f"{window_minutes} minutes"
                    ),
                })
                break

    return sorted(alerts, key=lambda alert: alert["failed_attempts"], reverse=True)


def write_alerts(alerts, output_path):
    """Write alert details to a CSV file."""
    fieldnames = [
        "ip_address", "failed_attempts", "window_start",
        "window_end", "severity", "reason"
    ]
    with open(output_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            row = dict(alert)
            row["window_start"] = row["window_start"].strftime(TIME_FORMAT)
            row["window_end"] = row["window_end"].strftime(TIME_FORMAT)
            writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Analyze authentication logs for repeated failures.")
    parser.add_argument("input_file", nargs="?", default="sample_auth_logs.csv")
    parser.add_argument("--threshold", type=int, default=5, help="Failed attempts required for an alert (default: 5)")
    parser.add_argument("--window", type=int, default=2, help="Rolling window in minutes (default: 2)")
    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("--threshold and --window must be positive integers")

    input_path = Path(args.input_file)
    if not input_path.exists():
        parser.error(f"Input file not found: {input_path}")

    try:
        events = load_logs(input_path)
    except ValueError as error:
        parser.error(str(error))

    event_counts = Counter(event["event"] for event in events)
    unique_ips = len({event["ip_address"] for event in events})
    unique_users = len({event["username"] for event in events})
    alerts = detect_suspicious_ips(events, args.threshold, args.window)

    output_path = Path("alerts.csv")
    write_alerts(alerts, output_path)

    print("\n=== SECURITY LOG ANALYZER ===")
    print(f"Input file: {input_path}")
    print(f"Events analyzed: {len(events)}")
    print(f"Unique IP addresses: {unique_ips}")
    print(f"Unique usernames: {unique_users}")
    print(f"Successful logins: {event_counts['SUCCESS']}")
    print(f"Failed logins: {event_counts['FAILURE']}")
    print(f"Suspicious IPs flagged: {len(alerts)}")
    for alert in alerts:
        print(
            f"[{alert['severity']}] {alert['ip_address']} - "
            f"{alert['reason']} (window ending {alert['window_end']})"
        )
    print(f"Alert report saved to: {output_path.resolve()}")
    print("\nNote: Alerts indicate suspicious patterns, not proof of compromise.")


if __name__ == "__main__":
    main()
