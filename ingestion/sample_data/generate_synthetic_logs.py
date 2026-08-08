#!/usr/bin/env python3
"""Generate synthetic security logs for development and testing."""

import argparse
import csv
import json
import os
import random
from datetime import datetime, timedelta


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MALICIOUS_IPS = [
    "185.220.101.1",
    "91.121.87.34",
    "51.75.144.22",
    "192.168.1.105",
    "10.0.0.55",
    "203.0.113.42",
    "198.51.100.77",
]

BENIGN_IPS = [
    "192.168.1.1",
    "10.0.0.1",
    "172.16.0.1",
    "8.8.8.8",
    "1.1.1.1",
]

EVENT_TEMPLATES = [
    {
        "type": "ssh_failed_login",
        "severity": "medium",
        "syslog_template": "{timestamp} {host} sshd[{pid}]: Failed password for {user} from {src_ip} port {port} ssh2",
        "malicious_weight": 0.7,
    },
    {
        "type": "ssh_success",
        "severity": "low",
        "syslog_template": "{timestamp} {host} sshd[{pid}]: Accepted publickey for {user} from {src_ip} port {port} ssh2",
        "malicious_weight": 0.1,
    },
    {
        "type": "port_scan",
        "severity": "high",
        "syslog_template": "{timestamp} {host} kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC={src_ip} DST={dst_ip} PROTO=TCP DPT={port}",
        "malicious_weight": 0.9,
    },
    {
        "type": "web_attack",
        "severity": "critical",
        "syslog_template": "{timestamp} {host} apache2[{pid}]: {src_ip} - - [\"{date_str}] \"{method} {path} HTTP/1.1\" {status} {size}",
        "malicious_weight": 0.95,
    },
    {
        "type": "dns_query",
        "severity": "low",
        "syslog_template": "{timestamp} {host} dnsmasq[{pid}]: query[A] {domain} from {src_ip}",
        "malicious_weight": 0.0,
    },
    {
        "type": "firewall_drop",
        "severity": "medium",
        "syslog_template": "{timestamp} {host} kernel: [IPTABLES DROP] IN=eth0 SRC={src_ip} DST={dst_ip} PROTO={proto} SPT={sport} DPT={dport}",
        "malicious_weight": 0.5,
    },
    {
        "type": "brute_force",
        "severity": "critical",
        "syslog_template": "{timestamp} {host} sshd[{pid}]: error: maximum authentication attempts exceeded for {user} from {src_ip} port {port} ssh2",
        "malicious_weight": 1.0,
    },
]

USERS = ["root", "admin", "ubuntu", "deploy", "www-data", "test", "nobody"]
DOMAINS = ["evil.com", "malware.test", "example.com", "google.com", "internal.corp"]
PATHS = ["/wp-admin", "/admin.php", "/api/login", "/..%2f..%2f..%2fetc/passwd", "/shell.aspx", "/vulnerable.php"]
METHODS = ["GET", "POST", "HEAD", "OPTIONS"]


def _random_ip(malicious: bool) -> str:
    if malicious:
        return random.choice(MALICIOUS_IPS)
    return random.choice(BENIGN_IPS)


def _random_port() -> int:
    return random.choice([22, 80, 443, 3306, 8080, 8443, 2222, 1337])


def generate_syslog_events(num_events: int, malicious_ratio: float = 0.3) -> str:
    lines = []
    start = datetime.now() - timedelta(hours=num_events // 10 + 1)
    host = "argus-server"

    for i in range(num_events):
        cur_time = start + timedelta(seconds=i * random.randint(1, 60))
        ts = cur_time.strftime("%b %d %H:%M:%S")
        date_str = cur_time.strftime("%d/%b/%Y:%H:%M:%S +0000")
        pid = random.randint(1000, 9999)

        is_malicious = random.random() < malicious_ratio
        template = random.choice(EVENT_TEMPLATES)
        actual_weight = template["malicious_weight"]
        if is_malicious and actual_weight < 0.3:
            template = random.choice([t for t in EVENT_TEMPLATES if t["malicious_weight"] >= 0.5])

        src_ip = _random_ip(is_malicious)
        dst_ip = _random_ip(False)
        user = random.choice(USERS)
        port = _random_port()

        line = template["syslog_template"].format(
            timestamp=ts,
            host=host,
            pid=pid,
            user=user,
            src_ip=src_ip,
            dst_ip=dst_ip,
            port=port,
            sport=random.randint(30000, 60000),
            dport=port,
            proto=random.choice(["TCP", "UDP"]),
            path=random.choice(PATHS),
            method=random.choice(METHODS),
            domain=random.choice(DOMAINS),
            date_str=date_str,
            status=random.choice([200, 301, 401, 403, 404, 500]),
            size=random.randint(100, 50000),
        )
        lines.append(line)
    return "\n".join(lines)


def generate_cicids_csv(num_rows: int, malicious_ratio: float = 0.3) -> str:
    rows = []
    fieldnames = [
        " Destination Port", " Flow Duration", " Total Fwd Packets",
        " Total Backward Packets", " Fwd Packet Length Mean",
        " Bwd Packet Length Mean", " Timestamp", " Label",
        " Source IP", " Destination IP",
    ]
    rows.append(fieldnames)

    start = datetime.now() - timedelta(hours=num_rows // 10 + 1)
    for i in range(num_rows):
        cur_time = start + timedelta(seconds=i * 5 + random.randint(0, 10))
        label = "BENIGN"
        if random.random() < malicious_ratio:
            label = random.choice([
                "DoS Hulk", "DoS GoldenEye", "FTP-Patator", "SSH-Patator",
                "Web Attack Brute Force", "Web Attack XSS", "Bot",
            ])
        row = [
            str(random.choice([22, 80, 443, 8080, 3306])),
            str(random.randint(1000, 10000000)),
            str(random.randint(1, 100)),
            str(random.randint(1, 100)),
            str(round(random.uniform(20, 1000), 2)),
            str(round(random.uniform(20, 1000), 2)),
            cur_time.strftime("%d/%m/%Y %I:%M:%S %p"),
            label,
            random.choice(MALICIOUS_IPS) if label != "BENIGN" else random.choice(BENIGN_IPS),
            random.choice(BENIGN_IPS),
        ]
        rows.append(row)

    output = io.StringIO()
    writer = csv.writer(output)
    for row in rows:
        if isinstance(row, list):
            writer.writerow(row)
        else:
            pass
    return output.getvalue()


import io


def save_syslog(filepath: str, num_events: int = 100, malicious_ratio: float = 0.3):
    content = generate_syslog_events(num_events, malicious_ratio)
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    with open(filepath, "w") as f:
        f.write(content)
    print(f"Wrote {num_events} syslog events to {filepath}")


def save_cicids_csv(filepath: str, num_rows: int = 100, malicious_ratio: float = 0.3):
    content = generate_cicids_csv(num_rows, malicious_ratio)
    with open(filepath, "w") as f:
        f.write(content)
    print(f"Wrote {num_rows} CICIDS rows to {filepath}")


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic security logs")
    parser.add_argument("--format", choices=["syslog", "cicids", "all"], default="all")
    parser.add_argument("--count", type=int, default=200, help="Number of events to generate")
    parser.add_argument("--malicious-ratio", type=float, default=0.3, help="Ratio of malicious events")
    parser.add_argument("--output-dir", default=None, help="Output directory")
    args = parser.parse_args()

    out_dir = args.output_dir or BASE_DIR
    os.makedirs(out_dir, exist_ok=True)

    if args.format in ("syslog", "all"):
        save_syslog(
            os.path.join(out_dir, "synthetic_syslog.log"),
            args.count,
            args.malicious_ratio,
        )
    if args.format in ("cicids", "all"):
        save_cicids_csv(
            os.path.join(out_dir, "synthetic_cicids.csv"),
            args.count,
            args.malicious_ratio,
        )


if __name__ == "__main__":
    main()
