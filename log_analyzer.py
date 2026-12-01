#!/usr/bin/env python3
"""SSH brute-force detector for Linux auth.log files.

Flags source IPs with many failed logins inside a time window and
highlights any IP that logged in successfully AFTER failing (possible compromise).
"""
import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime, timedelta

FAILED = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8}).*Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8}).*Accepted \w+ for (\S+) from (\S+) port")


def parse_time(raw, year):
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def analyze(path, year, threshold, window_min):
    failed = defaultdict(list)    # ip -> [(time, user)]
    accepted = defaultdict(list)  # ip -> [(time, user)]
    with open(path, errors="ignore") as f:
        for line in f:
            m = FAILED.search(line)
            if m:
                failed[m.group(3)].append((parse_time(m.group(1), year), m.group(2)))
                continue
            m = ACCEPTED.search(line)
            if m:
                accepted[m.group(3)].append((parse_time(m.group(1), year), m.group(2)))

    findings = []
    window = timedelta(minutes=window_min)
    for ip, events in failed.items():
        events.sort()
        best = 0
        for i, (t0, _) in enumerate(events):
            count = sum(1 for t, _ in events[i:] if t - t0 <= window)
            best = max(best, count)
        if best >= threshold:
            users = sorted({u for _, u in events})
            last_fail = events[-1][0]
            success_after = [
                t for t, _ in accepted.get(ip, [])
                if t > last_fail
            ]
            findings.append({
                "ip": ip,
                "failed_attempts": len(events),
                "max_in_window": best,
                "users_targeted": ", ".join(users),
                "first_seen": events[0][0].isoformat(sep=" "),
                "last_seen": last_fail.isoformat(sep=" "),
                "success_after_failures": "YES - INVESTIGATE" if success_after else "no",
            })
    findings.sort(key=lambda x: x["failed_attempts"], reverse=True)
    return findings


def main():
    p = argparse.ArgumentParser(description="Detect SSH brute-force attempts in auth.log")
    p.add_argument("logfile")
    p.add_argument("--year", type=int, default=datetime.now().year, help="auth.log has no year; default current year")
    p.add_argument("--threshold", type=int, default=10, help="failed attempts within window to flag")
    p.add_argument("--window", type=int, default=5, help="window in minutes")
    p.add_argument("--csv", help="optional output CSV path")
    a = p.parse_args()

    findings = analyze(a.logfile, a.year, a.threshold, a.window)
    print(f"Rule: >= {a.threshold} failed logins from one IP within {a.window} minutes\n")
    if not findings:
        print("No suspicious IPs found.")
        return
    for f in findings:
        print(f"[ALERT] {f['ip']}: {f['failed_attempts']} failures "
              f"({f['max_in_window']} in window) | users: {f['users_targeted']} | "
              f"success after failures: {f['success_after_failures']}")
    if a.csv:
        with open(a.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=findings[0].keys())
            w.writeheader()
            w.writerows(findings)
        print(f"\nSaved report to {a.csv}")


if __name__ == "__main__":
    main()
