"""Tests for the ingestion parsers."""

import pytest
from ingestion.parsers import (
    parse_syslog,
    parse_syslog_line,
    parse_cicids_csv,
    NormalizedEvent,
)


class TestSyslogParser:
    def test_parse_ssh_failed_login(self):
        line = "Mar 10 08:22:15 argus-server sshd[12345]: Failed password for root from 185.220.101.1 port 22 ssh2"
        ev = parse_syslog_line(line)
        assert ev is not None
        assert ev.source_ip == "185.220.101.1"
        assert ev.event_type == "sshd"
        assert ev.severity_hint == "medium"

    def test_parse_ssh_success(self):
        line = "Mar 10 08:23:10 argus-server sshd[12346]: Accepted publickey for ubuntu from 192.168.1.1 port 22 ssh2"
        ev = parse_syslog_line(line)
        assert ev is not None
        assert ev.source_ip == "192.168.1.1"
        assert ev.event_type == "sshd"
        assert ev.severity_hint == "low"

    def test_parse_port_scan(self):
        line = "Mar 10 08:24:05 argus-server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=91.121.87.34 DST=192.168.1.100 PROTO=TCP DPT=22"
        ev = parse_syslog_line(line)
        assert ev is not None
        assert ev.source_ip == "91.121.87.34"
        assert ev.dest_ip == "192.168.1.100"

    def test_parse_critical_event(self):
        line = "Mar 10 08:25:30 argus-server sshd[12347]: error: maximum authentication attempts exceeded for root from 51.75.144.22 port 22 ssh2"
        ev = parse_syslog_line(line)
        assert ev is not None
        assert ev.severity_hint == "critical"

    def test_parse_multiple_lines(self):
        lines = (
            "Mar 10 08:22:15 host sshd[1]: Failed password for root from 10.0.0.1 port 22\n"
            "Mar 10 08:23:10 host sshd[2]: Accepted publickey for user from 10.0.0.2 port 22\n"
            "garbage line that should be skipped\n"
            "Mar 10 08:24:05 host kernel: IN=eth0 SRC=10.0.0.3 DST=10.0.0.4"
        )
        events = parse_syslog(lines)
        assert len(events) == 3

    def test_empty_input(self):
        assert parse_syslog("") == []
        assert parse_syslog_line("") is None


class TestCICIDSParser:
    def test_parse_benign_row(self):
        csv_data = " Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, Fwd Packet Length Mean, Bwd Packet Length Mean, Timestamp, Label, Source IP, Destination IP\n80,1000000,10,5,500,450,10/03/2023 08:22:15 AM,BENIGN,192.168.1.1,10.0.0.1\n"
        events = parse_cicids_csv(csv_data)
        assert len(events) == 1
        ev = events[0]
        assert ev.event_type == "cicids_benign"
        assert ev.severity_hint == "low"
        assert ev.source == "cicids2017"

    def test_parse_malicious_row(self):
        csv_data = " Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, Fwd Packet Length Mean, Bwd Packet Length Mean, Timestamp, Label, Source IP, Destination IP\n22,5000000,50,20,100,80,10/03/2023 08:23:10 AM,SSH-Patator,185.220.101.1,192.168.1.100\n"
        events = parse_cicids_csv(csv_data)
        assert len(events) == 1
        ev = events[0]
        assert ev.event_type == "cicids_ssh-patator"
        assert ev.severity_hint == "high"
        assert ev.source_ip == "185.220.101.1"

    def test_parse_multiple_rows(self):
        csv_data = " Destination Port, Label, Timestamp, Source IP, Destination IP, Flow Duration, Total Fwd Packets, Total Backward Packets, Fwd Packet Length Mean, Bwd Packet Length Mean\n80,BENIGN,10/03/2023 08:22:15 AM,192.168.1.1,10.0.0.1,100,1,1,1,1\n22,DoS Hulk,10/03/2023 08:23:10 AM,51.75.144.22,192.168.1.100,200,2,2,2,2\n"
        events = parse_cicids_csv(csv_data)
        assert len(events) == 2
        assert events[0].event_type == "cicids_benign"
        assert events[1].event_type == "cicids_dos_hulk"


class TestNormalizedEvent:
    def test_to_dict(self):
        ev = NormalizedEvent(
            timestamp="test",
            source_ip="1.2.3.4",
            dest_ip="5.6.7.8",
            event_type="test_event",
            raw_message="test message",
            severity_hint="high",
        )
        d = ev.to_dict()
        assert d["timestamp"] == "test"
        assert d["source_ip"] == "1.2.3.4"
        assert d["severity_hint"] == "high"

    def test_defaults(self):
        ev = NormalizedEvent(
            timestamp="t", source_ip="a", dest_ip="b",
            event_type="e", raw_message="r", severity_hint="low"
        )
        assert ev.dest_port == 0
        assert ev.protocol == ""
        assert ev.extra == {}
