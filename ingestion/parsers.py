"""Log parsers that normalize various log formats into a common schema."""

import csv
import io
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field, asdict


@dataclass
class NormalizedEvent:
    timestamp: str
    source_ip: str
    dest_ip: str
    event_type: str
    raw_message: str
    severity_hint: str  # low, medium, high, critical
    source: str = ""
    dest_port: int = 0
    protocol: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


SYSLOG_PATTERN = re.compile(
    r"(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>\w+)(?:\[\d+\])?:\s*"
    r"(?P<message>.*)"
)

SEVERITY_KW_MAP = [
    (["maximum authentication", "brute force", "attack", "exploit"], "critical"),
    (["critical", "emerg", "panic"], "critical"),
    (["alert", "error", "err"], "high"),
    (["failed password", "denied", "blocked", "drop"], "medium"),
    (["warning", "warn"], "medium"),
    (["notice", "info", "accepted"], "low"),
    (["debug", "trace"], "low"),
]


def _infer_severity(message: str) -> str:
    lower = message.lower()
    for keywords, severity in SEVERITY_KW_MAP:
        if any(kw in lower for kw in keywords):
            return severity
    return "low"


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _extract_ips(message: str) -> List[str]:
    return IP_PATTERN.findall(message)


CICIDS_FIELD_MAP = {
    " Destination Port": "dest_port",
    " Protocol": "protocol",
    " Timestamp": "timestamp",
    " Flow Duration": "flow_duration",
    " Total Fwd Packets": "total_fwd_packets",
    " Total Backward Packets": "total_backward_packets",
    " Fwd Packet Length Mean": "fwd_packet_length_mean",
    " Bwd Packet Length Mean": "bwd_packet_length_mean",
    " Label": "label",
}


def parse_syslog_line(line: str) -> Optional[NormalizedEvent]:
    m = SYSLOG_PATTERN.match(line.strip())
    if not m:
        return None
    groups = m.groupdict()
    msg = groups["message"]
    ips = _extract_ips(msg)
    source_ip = ips[0] if len(ips) > 0 else "0.0.0.0"
    dest_ip = ips[1] if len(ips) > 1 else "0.0.0.0"
    severity = _infer_severity(msg)
    event_type = groups["service"] or "unknown"
    return NormalizedEvent(
        timestamp=groups["timestamp"],
        source_ip=source_ip,
        dest_ip=dest_ip,
        event_type=event_type,
        raw_message=line.strip(),
        severity_hint=severity,
        source="syslog",
    )


def parse_syslog(text: str) -> List[NormalizedEvent]:
    events = []
    for line in text.strip().split("\n"):
        ev = parse_syslog_line(line)
        if ev:
            events.append(ev)
    return events


def parse_cicids_csv(csv_content: str) -> List[NormalizedEvent]:
    events = []
    reader = csv.DictReader(io.StringIO(csv_content))
    for row in reader:
        label = row.get(" Label", row.get("label", "BENIGN")).strip()
        is_malicious = label != "BENIGN"
        timestamp = row.get(" Timestamp", row.get("timestamp", ""))
        dest_port = int(float(row.get(" Destination Port", 0)))

        src_ip = row.get(" Source IP", row.get("source_ip", "0.0.0.0"))
        dst_ip = row.get(" Destination IP", row.get("dest_ip", "0.0.0.0"))

        event_type = f"cicids_{label.lower()}" if is_malicious else "cicids_benign"
        raw = ", ".join(f"{k}={v}" for k, v in row.items())
        ev = NormalizedEvent(
            timestamp=timestamp,
            source_ip=src_ip,
            dest_ip=dst_ip,
            event_type=event_type,
            raw_message=raw,
            severity_hint="high" if is_malicious else "low",
            source="cicids2017",
            dest_port=dest_port,
        )
        events.append(ev)
    return events


def parse_csv_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r") as f:
        return parse_cicids_csv(f.read())


def parse_syslog_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r") as f:
        return parse_syslog(f.read())
