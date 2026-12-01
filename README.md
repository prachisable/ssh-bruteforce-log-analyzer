# SSH Brute-Force Log Analyzer (Python)

A small Python tool that reads a Linux `auth.log`, detects SSH brute-force behaviour and
flags any IP that **logged in successfully after repeated failures** (possible compromise).

## Objective
Practice SOC-style log analysis: turn raw authentication logs into a clear, prioritised alert.

## Detection logic
- **Rule 1 (brute force):** >= N failed SSH logins from one IP within M minutes (default 10 in 5).
- **Rule 2 (possible compromise):** same IP has an `Accepted` login after its failures.
- Related MITRE ATT&CK technique: T1110 (Brute Force).

## Tools used
Python 3 (standard library only), Linux auth.log format.

## How to run
```bash
python3 generate_sample_log.py                      # creates a SYNTHETIC sample_auth.log
python3 log_analyzer.py sample_auth.log --year 2026 --csv report.csv
```
Options: `--threshold`, `--window` (minutes), `--csv`.

## Example output
```
[ALERT] 203.0.113.45: 18 failures (18 in window) | users: admin, oracle, root, test, ubuntu | success after failures: YES - INVESTIGATE
```
(Add a screenshot of your own run in `screenshots/`.)

## Findings (sample data)
- 203.0.113.45 attempted 18 logins in about 90 seconds against common usernames and then
  succeeded as `root`. In a real SOC this would be a high-priority alert.
- 203.0.113.99 made only 3 slow attempts and stayed below the threshold, which shows how
  threshold tuning affects false negatives.

## Recommended response (what an analyst would do)
Block the source IP, force a password reset and review activity of the `root` account,
check for new users/keys/cron jobs, disable SSH password login and enable key-based auth / fail2ban.

## What I learned
<!-- Write 3-4 lines in YOUR OWN words, e.g. what you changed, what limits this has -->

## Limitations / next steps
- Only parses OpenSSH lines; no GeoIP or threat-intel lookups yet.
- Next: add JSON output, run it on logs from my own home lab, send alerts into Splunk/Wazuh.

> Note: all data in this repo is synthetic. IPs are from documentation ranges (RFC 5737).
