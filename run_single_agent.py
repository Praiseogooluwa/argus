#!/usr/bin/env python3
"""Entry point for the single-agent baseline. Run against sample data."""

import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent))

from agents.single_agent import analyze_event  # noqa: E402
from ingestion.embedder import Embedder  # noqa: E402
from ingestion.parsers import parse_syslog_file  # noqa: E402


def main():
    sample_dir = Path("ingestion/sample_data")

    syslog_file = sample_dir / "synthetic_syslog.log"
    if not syslog_file.exists():
        print("No synthetic syslog found. Generating sample data...")
        from ingestion.sample_data.generate_synthetic_logs import save_syslog
        save_syslog(str(syslog_file), 20, 0.5)

    print("Parsing syslog events...")
    events = parse_syslog_file(str(syslog_file))
    print(f"  Found {len(events)} events")

    print("Embedding and storing events in Chroma...")
    embedder = Embedder()
    embedder.embed_and_store(events)
    print(f"  Stored {embedder.count()} events")

    critical_events = [e for e in events if e.severity_hint in ("high", "critical")]
    if not critical_events:
        critical_events = events[:3]

    for ev in critical_events[:3]:
        print("\n" + "=" * 70)
        print(f"Analyzing: {ev.event_type} | {ev.source_ip} -> {ev.dest_ip} | severity={ev.severity_hint}")
        print("=" * 70)
        report = analyze_event(ev)
        print(report)


if __name__ == "__main__":
    main()
