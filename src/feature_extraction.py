"""
feature_extraction.py
----------------------
Parses a Combined Log Format access log and computes behavioural features
per (IP, time-window) pair. These features are what the anomaly detector
will operate on -- the model never looks at raw URLs/IPs directly, only at
statistical behaviour, which keeps it generalisable across applications.

Features computed per (ip, window):
  - request_count        : total requests in the window
  - unique_paths         : number of distinct paths requested
  - error_rate           : fraction of 4xx/5xx responses
  - avg_request_interval  : average seconds between consecutive requests
  - post_ratio           : fraction of requests that are POST
  - suspicious_token_count: count of requests containing known
                            attack-signature substrings (SQL keywords,
                            path traversal sequences, etc.)
  - avg_path_length      : average length of requested path/query string
"""

import re
import pandas as pd
from collections import defaultdict
from datetime import datetime

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" '
    r'(?P<status>\d+) (?P<size>\S+) "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"'
)

# Substrings that commonly indicate probing / injection attempts in access
# logs. Used only for *counting occurrences* as a feature -- this module
# does not execute or construct any payloads.
SUSPICIOUS_TOKENS = [
    "union select", "' or '1'='1", "drop table", "../", "..%2f",
    "/etc/passwd", "/.env", "/.git", "/wp-admin", "/phpmyadmin",
    "select null", "%3b", "<script", "onerror=",
]

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
WINDOW_SECONDS = 60  # 1-minute windows


def parse_log_file(path):
    records = []
    with open(path) as f:
        for line in f:
            m = LOG_PATTERN.match(line.strip())
            if not m:
                continue
            d = m.groupdict()
            d["timestamp"] = datetime.strptime(d["time"], TIME_FORMAT)
            d["status"] = int(d["status"])
            records.append(d)
    return records


def extract_features(records):
    # Group records by (ip, window)
    groups = defaultdict(list)
    for r in records:
        window_start = int(r["timestamp"].timestamp() // WINDOW_SECONDS)
        groups[(r["ip"], window_start)].append(r)

    rows = []
    for (ip, window), reqs in groups.items():
        reqs_sorted = sorted(reqs, key=lambda r: r["timestamp"])
        n = len(reqs_sorted)

        unique_paths = len(set(r["path"] for r in reqs_sorted))
        error_count = sum(1 for r in reqs_sorted if r["status"] >= 400)
        post_count = sum(1 for r in reqs_sorted if r["method"] == "POST")

        intervals = []
        for i in range(1, n):
            delta = (reqs_sorted[i]["timestamp"] - reqs_sorted[i - 1]["timestamp"]).total_seconds()
            intervals.append(delta)
        avg_interval = sum(intervals) / len(intervals) if intervals else WINDOW_SECONDS

        suspicious_count = 0
        path_lengths = []
        for r in reqs_sorted:
            full_path = r["path"].lower()
            path_lengths.append(len(full_path))
            for token in SUSPICIOUS_TOKENS:
                if token in full_path:
                    suspicious_count += 1
                    break

        rows.append({
            "ip": ip,
            "window": window,
            "request_count": n,
            "unique_paths": unique_paths,
            "error_rate": error_count / n,
            "avg_request_interval": avg_interval,
            "post_ratio": post_count / n,
            "suspicious_token_count": suspicious_count,
            "avg_path_length": sum(path_lengths) / len(path_lengths),
        })

    return pd.DataFrame(rows)


def main():
    records = parse_log_file("data/access.log")
    df = extract_features(records)
    df.to_csv("data/features.csv", index=False)
    print(f"Parsed {len(records)} log lines into {len(df)} (ip, window) feature rows")
    print(f"Saved -> data/features.csv")
    print(df.describe())


if __name__ == "__main__":
    main()
