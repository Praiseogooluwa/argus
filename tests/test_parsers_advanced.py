"""Tests for Apache, JSON-lines, and auto-detection parsers."""

from ingestion.parsers import (
    parse_apache_line,
    parse_apache,
    parse_json_lines,
    parse_any_file,
    parse_syslog_line,
)


class TestApacheParser:
    def test_parse_benign_apache(self):
        line = '127.0.0.1 - - [10/Mar/2023:08:26:00 +0000] "GET /index.html HTTP/1.1" 200 1000'
        ev = parse_apache_line(line)
        assert ev is not None
        assert ev.source_ip == "127.0.0.1"
        assert ev.event_type == "http_get"
        assert ev.severity_hint == "low"
        assert ev.source == "apache"

    def test_parse_malicious_apache(self):
        line = '203.0.113.42 - - [10/Mar/2023:08:26:00 +0000] "GET /..%2f..%2fetc/passwd HTTP/1.1" 403 5000'
        ev = parse_apache_line(line)
        assert ev is not None
        assert ev.severity_hint == "high"
        assert ev.extra["path"] == "/..%2f..%2fetc/passwd"

    def test_parse_sql_injection_apache(self):
        line = '51.75.144.22 - - [10/Mar/2023:08:26:00 +0000] "GET /search?q=1%20OR%201%3D1 HTTP/1.1" 200 8000'
        ev = parse_apache_line(line)
        assert ev is not None
        assert ev.severity_hint == "high"

    def test_unparseable_returns_none(self):
        assert parse_apache_line("garbage line") is None


class TestJSONLinesParser:
    def test_parse_json_events(self):
        text = (
            '{"timestamp": "2023-03-10T08:22:15Z", "source_ip": "10.0.0.1", '
            '"dest_ip": "10.0.0.2", "event_type": "ssh_failed", "severity": "high", "raw": "x"}\n'
            '{"timestamp": "2023-03-10T08:23:00Z", "source_ip": "10.0.0.3", '
            '"event_type": "login_ok", "level": "info"}\n'
        )
        events = parse_json_lines(text)
        assert len(events) == 2
        assert events[0].event_type == "ssh_failed"
        assert events[0].severity_hint == "high"
        assert events[1].severity_hint == "low"

    def test_ignores_bad_lines(self):
        text = '{"timestamp": "t", "event_type": "good"}\nnot-json\n{"broken": '
        events = parse_json_lines(text)
        assert len(events) == 1
        assert events[0].event_type == "good"


class TestAutoDetect:
    def test_syslog_wins_over_apache(self, tmp_path):
        content = (
            "Mar 10 08:22:15 host sshd[1]: Failed password for root from 10.0.0.1 port 22\n"
            "Mar 10 08:23:10 host sshd[2]: Accepted publickey for user from 10.0.0.2 port 22\n"
        )
        f = tmp_path / "auth.log"
        f.write_text(content)
        events = parse_any_file(str(f))
        assert len(events) == 2
        assert all(e.source == "syslog" for e in events)

    def test_apache_wins_when_more_lines_match(self, tmp_path):
        content = (
            '127.0.0.1 - - [10/Mar/2020:08:26:00 +0000] "GET /index.html HTTP/1.1" 200 1000\n'
            '203.0.113.42 - - [10/Mar/2020:08:26:01 +0000] "POST /login HTTP/1.1" 401 500\n'
        )
        f = tmp_path / "access.log"
        f.write_text(content)
        events = parse_any_file(str(f))
        assert len(events) == 2
        assert all(e.source == "apache" for e in events)

    def test_empty_input(self, tmp_path):
        f = tmp_path / "empty.log"
        f.write_text("")
        assert parse_any_file(str(f)) == []

    def test_json_suffix(self, tmp_path):
        f = tmp_path / "events.jsonl"
        f.write_text('{"timestamp": "t", "event_type": "e", "severity": "high"}\n')
        events = parse_any_file(str(f))
        assert len(events) == 1
        assert events[0].event_type == "e"

    def test_mixed_unparseable_returns_empty(self, tmp_path):
        f = tmp_path / "noise.log"
        f.write_text("just some noise\nmore noise\n")
        assert parse_any_file(str(f)) == []


class TestCrossFormat:
    def test_syslog_parsers_still_work(self):
        line = "Mar 10 08:22:15 host sshd[123]: Failed password for root from 185.220.101.1 port 22"
        assert parse_syslog_line(line).severity_hint == "medium"