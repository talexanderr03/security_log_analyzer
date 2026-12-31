import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from analyzer import detect_suspicious_ips, load_logs


class SecurityLogAnalyzerTests(unittest.TestCase):
    def make_event(self, time, ip="192.0.2.10", event="FAILURE", username="test.user"):
        return {
            "timestamp": datetime.strptime("2026-10-20 " + time, "%Y-%m-%d %H:%M:%S"),
            "username": username,
            "ip_address": ip,
            "event": event,
        }

    def test_flags_five_failures_within_two_minutes(self):
        events = [
            self.make_event("09:00:00"),
            self.make_event("09:00:15"),
            self.make_event("09:00:30"),
            self.make_event("09:00:45"),
            self.make_event("09:01:00"),
        ]
        self.assertEqual(len(detect_suspicious_ips(events, 5, 2)), 1)

    def test_does_not_flag_below_threshold(self):
        events = [self.make_event(t) for t in ["09:00:00", "09:00:15", "09:00:30", "09:00:45"]]
        self.assertEqual(detect_suspicious_ips(events, 5, 2), [])

    def test_successes_do_not_count_as_failures(self):
        events = [self.make_event(t, event="SUCCESS") for t in ["09:00:00", "09:00:15", "09:00:30", "09:00:45", "09:01:00"]]
        self.assertEqual(detect_suspicious_ips(events, 5, 2), [])

    def test_separate_ips_are_evaluated_separately(self):
        events = [self.make_event(t, ip="192.0.2.10") for t in ["09:00:00", "09:00:15", "09:00:30"]]
        events += [self.make_event(t, ip="198.51.100.24") for t in ["09:00:00", "09:00:15"]]
        self.assertEqual(detect_suspicious_ips(events, 5, 2), [])


if __name__ == "__main__":
    unittest.main()
