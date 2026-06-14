"""
generate_logs.py
-----------------
Generates a synthetic Apache/Nginx-style access log file containing a mix of
normal user traffic and several common attack patterns:

  - Brute-force login attempts (repeated POST /login from a single IP)
  - SQL injection probing (suspicious query parameters)
  - Directory traversal attempts
  - Automated scanner behaviour (rapid sequential requests, many 404s)

The output is a plain-text access log in Combined Log Format, plus a
ground-truth CSV (data/ground_truth.csv) labeling which (ip, window) pairs
are attacks. The detector itself NEVER sees the ground truth -- it is only
used afterwards to evaluate how well the unsupervised model performed.
"""

import random
import csv
from datetime import datetime, timedelta

random.seed(42)

NORMAL_PATHS = [
    "/", "/home", "/about", "/products", "/products/123", "/products/456",
    "/cart", "/checkout", "/contact", "/blog", "/blog/post-1",
    "/static/style.css", "/static/app.js", "/images/logo.png",
    "/api/v1/products", "/api/v1/user/profile", "/search?q=shoes",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Mobile",
]

SCANNER_AGENTS = [
    "Mozilla/5.0 (compatible; Nikto/2.5.0)",
    "sqlmap/1.7.2 (http://sqlmap.org)",
    "Mozilla/5.0 (compatible; ZmEu)",
]

# Common SQL injection probe strings seen in WAF logs (used here purely to
# generate *log entries* for detection -- no actual injection is performed
# against any system).
SQLI_PARAMS = [
    "id=1' OR '1'='1",
    "id=1 UNION SELECT NULL,NULL,NULL--",
    "id=1; DROP TABLE users",
    "search=%27%20OR%201%3D1",
]

TRAVERSAL_PATHS = [
    "/../../../../etc/passwd",
    "/images/../../../../etc/shadow",
    "/download?file=../../../../windows/win.ini",
]


def random_ip(subnet=None):
    if subnet:
        return f"{subnet}.{random.randint(1, 254)}"
    return f"{random.randint(1, 223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def log_line(ip, ts, method, path, status, size, agent):
    ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts_str}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def generate_normal_traffic(start_time, num_users=40, duration_minutes=60):
    lines = []
    for _ in range(num_users):
        ip = random_ip()
        agent = random.choice(USER_AGENTS)
        session_start = start_time + timedelta(minutes=random.uniform(0, duration_minutes))
        num_requests = random.randint(3, 15)
        t = session_start
        for _ in range(num_requests):
            path = random.choice(NORMAL_PATHS)
            method = "GET" if not path.startswith("/checkout") else random.choice(["GET", "POST"])
            status = random.choices([200, 200, 200, 304, 404], weights=[70, 15, 5, 5, 5])[0]
            size = random.randint(200, 15000)
            lines.append((t, log_line(ip, t, method, path, status, size, agent)))
            t += timedelta(seconds=random.uniform(2, 30))
    return lines


def generate_brute_force(start_time, target_ip=None):
    ip = target_ip or random_ip("203.0.113")
    agent = random.choice(USER_AGENTS)
    t = start_time + timedelta(minutes=random.uniform(5, 50))
    lines = []
    for _ in range(random.randint(40, 80)):
        status = random.choices([401, 401, 401, 200], weights=[80, 10, 5, 5])[0]
        lines.append((t, log_line(ip, t, "POST", "/login", status, 320, agent)))
        t += timedelta(seconds=random.uniform(0.5, 2))
    return ip, lines


def generate_sqli_probe(start_time, target_ip=None):
    ip = target_ip or random_ip("198.51.100")
    agent = random.choice(SCANNER_AGENTS)
    t = start_time + timedelta(minutes=random.uniform(5, 50))
    lines = []
    for _ in range(random.randint(15, 30)):
        param = random.choice(SQLI_PARAMS)
        path = f"/products?{param}"
        status = random.choices([200, 500, 404], weights=[40, 30, 30])[0]
        lines.append((t, log_line(ip, t, "GET", path, status, random.randint(100, 2000), agent)))
        t += timedelta(seconds=random.uniform(0.2, 1.5))
    return ip, lines


def generate_traversal_probe(start_time, target_ip=None):
    ip = target_ip or random_ip("192.0.2")
    agent = random.choice(SCANNER_AGENTS)
    t = start_time + timedelta(minutes=random.uniform(5, 50))
    lines = []
    for _ in range(random.randint(10, 20)):
        path = random.choice(TRAVERSAL_PATHS)
        status = random.choices([403, 404, 200], weights=[50, 40, 10])[0]
        lines.append((t, log_line(ip, t, "GET", path, status, random.randint(50, 500), agent)))
        t += timedelta(seconds=random.uniform(0.1, 1))
    return ip, lines


def generate_scanner_sweep(start_time, target_ip=None):
    ip = target_ip or random_ip("203.0.113")
    agent = random.choice(SCANNER_AGENTS)
    t = start_time + timedelta(minutes=random.uniform(5, 50))
    lines = []
    common_paths = [
        "/admin", "/wp-admin", "/.env", "/.git/config", "/phpmyadmin",
        "/backup.zip", "/config.php.bak", "/server-status", "/.aws/credentials",
        "/api/v1/admin", "/debug", "/console",
    ]
    for _ in range(random.randint(20, 40)):
        path = random.choice(common_paths)
        status = random.choices([404, 403, 200], weights=[80, 15, 5])[0]
        lines.append((t, log_line(ip, t, "GET", path, status, random.randint(150, 800), agent)))
        t += timedelta(seconds=random.uniform(0.05, 0.5))
    return ip, lines


def main():
    start_time = datetime(2026, 6, 10, 8, 0, 0)

    all_lines = generate_normal_traffic(start_time)

    ground_truth = []

    bf_ip, bf_lines = generate_brute_force(start_time)
    all_lines += bf_lines
    ground_truth.append((bf_ip, "brute_force"))

    sqli_ip, sqli_lines = generate_sqli_probe(start_time)
    all_lines += sqli_lines
    ground_truth.append((sqli_ip, "sqli_probe"))

    trav_ip, trav_lines = generate_traversal_probe(start_time)
    all_lines += trav_lines
    ground_truth.append((trav_ip, "path_traversal"))

    scan_ip, scan_lines = generate_scanner_sweep(start_time)
    all_lines += scan_lines
    ground_truth.append((scan_ip, "scanner_sweep"))

    # Sort all lines chronologically
    all_lines.sort(key=lambda x: x[0])

    with open("data/access.log", "w") as f:
        for _, line in all_lines:
            f.write(line + "\n")

    with open("data/ground_truth.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "attack_type"])
        writer.writerows(ground_truth)

    print(f"Generated {len(all_lines)} log lines -> data/access.log")
    print(f"Ground truth (for evaluation only) -> data/ground_truth.csv")


if __name__ == "__main__":
    main()
