"""Generate a SYNTHETIC Linux auth.log for testing the analyzer.
All IPs are from documentation ranges (RFC 5737) - no real data."""
import random
from datetime import datetime, timedelta

random.seed(7)
start = datetime(2026, 11, 20, 9, 0, 0)
lines = []

def add(ts, msg):
    lines.append(f"{ts.strftime('%b %d %H:%M:%S')} server1 sshd[{random.randint(1000,9999)}]: {msg}")

# Normal activity
for i in range(25):
    ts = start + timedelta(minutes=random.randint(0, 240))
    user = random.choice(["alice", "bob", "carol"])
    add(ts, f"Accepted password for {user} from 198.51.100.{random.randint(10,20)} port {random.randint(40000,60000)} ssh2")

# Occasional normal typo
add(start + timedelta(minutes=30), "Failed password for bob from 198.51.100.12 port 51234 ssh2")

# Brute force from one IP (invalid users + root), then a successful login
attacker = "203.0.113.45"
t = start + timedelta(minutes=60)
for i in range(18):
    t += timedelta(seconds=random.randint(2, 9))
    user = random.choice(["admin", "root", "test", "oracle", "ubuntu"])
    kind = "invalid user " if user != "root" else ""
    add(t, f"Failed password for {kind}{user} from {attacker} port {random.randint(40000,60000)} ssh2")
t += timedelta(seconds=5)
add(t, f"Accepted password for root from {attacker} port 52111 ssh2")

# Slower scan from another IP (below threshold)
for i in range(3):
    add(start + timedelta(minutes=120 + i * 20), f"Failed password for invalid user guest from 203.0.113.99 port {random.randint(40000,60000)} ssh2")

lines.sort(key=lambda l: datetime.strptime("2026 " + l[:15], "%Y %b %d %H:%M:%S"))
open("sample_auth.log", "w").write("\n".join(lines) + "\n")
print(f"Wrote {len(lines)} lines to sample_auth.log")
