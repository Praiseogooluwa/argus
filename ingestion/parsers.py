"""Log parsers that normalize various log formats into a common schema.

Supported formats (auto-detected via :func:`parse_any_file`):
- syslog (RFC-style, `sshd[...]:`, `kernel:`, ...)
- Apache/Nginx combined access logs
- JSON-lines (one JSON object per line)
- CICIDS2017-style CSV
"""

import csv
import io
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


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


# ---------------------------------------------------------------------------
# syslog
# ---------------------------------------------------------------------------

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
    (["failed password", "denied", "blocked", "drop", "auth failure"], "medium"),
    (["warning", "warn", "invalid"], "medium"),
    (["notice", "info", "accepted", "started", "closed", "query"], "low"),
    (["debug", "trace"], "low"),
]

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _infer_severity(message: str) -> str:
    lower = message.lower()
    for keywords, severity in SEVERITY_KW_MAP:
        if any(kw in lower for kw in keywords):
            return severity
    return "low"


def _extract_ips(message: str) -> List[str]:
    return IP_PATTERN.findall(message)


def parse_syslog_line(line: str) -> Optional[NormalizedEvent]:
    m = SYSLOG_PATTERN.match(line.strip())
    if not m:
        return None
    groups = m.groupdict()
    msg = groups["message"]
    ips = _extract_ips(msg)
    source_ip = ips[0] if len(ips) > 0 else "0.0.0.0"
    dest_ip = ips[1] if len(ips) > 1 else "0.0.0.0"
    return NormalizedEvent(
        timestamp=groups["timestamp"],
        source_ip=source_ip,
        dest_ip=dest_ip,
        event_type=groups["service"] or "unknown",
        raw_message=line.strip(),
        severity_hint=_infer_severity(msg),
        source="syslog",
    )


def parse_syslog(text: str) -> List[NormalizedEvent]:
    return [
        ev for ev in (parse_syslog_line(l) for l in text.strip().split("\n"))
        if ev is not None
    ]


def parse_syslog_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        return parse_syslog(f.read())


# ---------------------------------------------------------------------------
# Apache / nginx combined log format
# ---------------------------------------------------------------------------

APACHE_COMBINED_PATTERN = re.compile(
    r"^(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<ident>\S+)\s+(?P<auth>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+HTTP/\d(?:\.\d)?"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
)

WEB_ATTACK_HINTS = (
    "..%2f", "etc/passwd", "wp-login", "login.php", "<script",
    "or%201%3d1", "%27", "shell", "cmd", ".exe", "web.config",
    "eval(", "base64", "wso", "c99", "rfishell", "phpinfo",
)


def parse_apache_line(line: str) -> Optional[NormalizedEvent]:
    m = APACHE_COMBINED_PATTERN.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    path = g["path"].lower()
    suspicious = any(kw in path for kw in WEB_ATTACK_HINTS)
    severity = "high" if suspicious else "low"
    return NormalizedEvent(
        timestamp=g["timestamp"],
        source_ip=g["src_ip"],
        dest_ip="",
        event_type=f"http_{g['method'].lower()}",
        raw_message=line.strip(),
        severity_hint=severity,
        source="apache",
        dest_port=80,
        protocol="HTTP",
        extra={
            "path": g["path"],
            "status": g["status"],
            "method": g["method"],
        },
    )


def parse_apache(text: str) -> List[NormalizedEvent]:
    return [
        ev for ev in (parse_apache_line(l) for l in text.strip().split("\n"))
        if ev is not None
    ]


def parse_apache_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        return parse_apache(f.read())


# ---------------------------------------------------------------------------
# JSON lines ("message : meaning one JSON object per line")
# ---------------------------------------------------------------------------

def parse_json_lines(text: str) -> List[NormalizedEvent]:
    events: List[NormalizedEvent] = []
    for line in text.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        event_type = str(obj.get("event_type", obj.get("type", obj.get("service", "json_event"))))
        severity = str(obj.get("severity", obj.get("level", "low"))).lower()
        if severity not in ("low", "medium", "high", "critical"):
            severity = "low"
        events.append(NormalizedEvent(
            timestamp=str(obj.get("timestamp", obj.get("time", obj.get("@timestamp", "")))),
            source_ip=str(obj.get("source_ip", obj.get("src_ip", obj.get("src", "0.0.0.0")))),
            dest_ip=str(obj.get("dest_ip", obj.get("dst_ip", obj.get("dst", "0.0.0.0")))),
            event_type=event_type,
            raw_message=line,
            severity_hint=severity,
            source=str(obj.get("source", "json")),
            dest_port=int(obj.get("dest_port", 0) or 0),
            protocol=str(obj.get("protocol", "")),
        ))
    return events


def parse_jsonl_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        return parse_json_lines(f.read())


# ---------------------------------------------------------------------------
# CICIDS2017-style CSV
# ---------------------------------------------------------------------------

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


def parse_cicids_csv(csv_content: str) -> List[NormalizedEvent]:
    events: List[NormalizedEvent] = []
    reader = csv.DictReader(io.StringIO(csv_content))
    for row in reader:
        label = row.get(" Label", row.get("label", "BENIGN")).strip()
        is_malicious = label.upper() != "BENIGN"
        timestamp = row.get(" Timestamp", row.get("timestamp", ""))
        src_ip = row.get(" Source IP", row.get("source_ip", "0.0.0.0"))
        dst_ip = row.get(" Destination IP", row.get("dest_ip", "0.0.0.0"))
        try:
            dest_port = int(float(row.get(" Destination Port", 0) or 0))
        except ValueError:
            dest_port = 0
        events.append(NormalizedEvent(
            timestamp=timestamp,
            source_ip=src_ip,
            dest_ip=dst_ip,
            event_type=f"cicids_{label.lower().replace(' ', '_')}" if is_malicious else "cicids_benign",
            raw_message=", ".join(f"{k}={v}" for k, v in row.items()),
            severity_hint="high" if is_malicious else "low",
            source="cicids2017",
            dest_port=dest_port,
        ))
    return events


def parse_csv_file(file_path: str) -> List[NormalizedEvent]:
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        return parse_cicids_csv(f.read())


# ---------------------------------------------------------------------------
# Auto-detection
# ---------------------------------------------------------------------------

def parse_any_file(file_path: str) -> List[NormalizedEvent]:
    """Parse a file; format chosen by suffix and, for logs, by line sampling.

    - `.json` / `.jsonl` -> JSON lines parser
    - `.csv`             -> CICIDS-style CSV parser
    - otherwise          -> both syslog and Apache combined parsers are tried;
                            whichever matches more lines wins. Unparseable input
                            returns an empty list (never raises).
    """
    suffix = file_path.rsplit(".", 1)[-1].lower() if "." in file_path else ""
    if suffix in ("json", "jsonl"):
        return parse_jsonl_file(file_path)
    if suffix == "csv":
        return parse_csv_file(file_path)

    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    lines = [l for l in text.strip().split("\n") if l.strip()]
    if not lines:
        return []

    syslog_hits = sum(1 for l in lines if parse_syslog_line(l) is not None)
    apache_hits = sum(1 for l in lines if parse_apache_line(l) is not None)

    if syslog_hits == 0 and apache_hits == 0:
        return []
    if apache_hits > syslog_hits:
        return parse_apache(text)
    return parse_syslog(text)