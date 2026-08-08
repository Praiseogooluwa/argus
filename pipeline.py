#!/usr/bin/env python3
"""Main pipeline: ingest -> plan -> investigate -> report -> store for approval.

Usage:
    python pipeline.py                      # bundled sample data
    python pipeline.py --path /var/log/auth.log
    python pipeline.py --dir /var/log/nginx
    python pipeline.py --dir /logs --max-reports 5
"""

import argparse
import os
import sys
from pathlib import Path
from typing import List, Tuple

from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent))

from ingestion.parsers import NormalizedEvent, parse_syslog, parse_syslog_line, parse_csv_file
from ingestion.embedder import Embedder
from agents.graph import run_pipeline
from agents.llm import has_llm_key
from dashboard.db import get_db


def ingest_sample_data() -> List[NormalizedEvent]:
    sample_dir = Path("ingestion/sample_data")
    syslog_file = sample_dir / "synthetic_syslog.log"
    csv_file = sample_dir / "synthetic_cicids.csv"
    cicids_subset = sample_dir / "cicids_subset.csv"

    all_events = []

    if syslog_file.exists():
        events = parse_syslog_file(str(syslog_file))
        all_events.extend(events)
        print(f"  Parsed {len(events)} syslog events")

    if csv_file.exists():
        events = parse_csv_file(str(csv_file))
        all_events.extend(events)
        print(f"  Parsed {len(events)} CICIDS CSV events")

    if cicids_subset.exists():
        events = parse_csv_file(str(cicids_subset))
        all_events.extend(events)
        print(f"  Parsed {len(events)} CICIDS subset events")

    return all_events


def parse_file(file_path: Path) -> Tuple[List[NormalizedEvent], int]:
    """Parse a single file, returning (events, total_lines)."""
    suffix = file_path.suffix.lower()
    if suffix == ".csv":
        events = parse_csv_file(str(file_path))
        return events, len(events) + 1
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = [l for l in f if l.strip()]
        events = parse_syslog("\n".join(lines))
        return events, len(lines)
    except Exception as e:
        print(f"  ! Skipped {file_path.name}: {e}")
        return [], 0


def ingest_real_path(path: Path) -> List[NormalizedEvent]:
    """Ingest a real log file or an entire directory of logs."""
    all_events = []

    if path.is_file():
        events, total = parse_file(path)
        all_events.extend(events)
        print(f"  {path.name}: {len(events)} events parsed from {total} lines "
              f"({total - len(events)} unparsed/skipped)")
        return all_events

    if path.is_dir():
        files = sorted(
            [p for p in path.iterdir()
             if p.is_file() and p.suffix.lower() in (".log", ".txt", ".csv") and not p.name.startswith(".")]
        )
        if not files:
            print(f"  ! No .log/.txt/.csv files found in {path}")
            return []
        for f in files:
            events, total = parse_file(f)
            if events:
                all_events.extend(events)
            print(f"  {f.name}: {len(events)} events parsed from {total} lines")
        return all_events

    print(f"  ! Path not found: {path}")
    return []


def embed_events(events: List[NormalizedEvent]) -> Embedder:
    embedder = Embedder()
    count = embedder.embed_and_store(events)
    print(f"  Stored {count} events in Chroma")
    return embedder


def process_events(events: List[NormalizedEvent], embedder: Embedder, max_reports: int = 25):
    db = get_db()
    high_severity = [e for e in events if e.severity_hint in ("high", "critical")]
    if not high_severity:
        high_severity = events[:3]

    if max_reports and len(high_severity) > max_reports:
        print(f"  Capping at {max_reports} reports (use --max-reports to change)")
        high_severity = high_severity[:max_reports]

    for ev in high_severity:
        print(f"\n  Processing: {ev.event_type} | {ev.source_ip} -> {ev.dest_ip} [{ev.severity_hint}]")
        result = run_pipeline(ev, embedder=embedder)
        report = result.get("report", "No report generated")
        report_id = db.add_report(report)
        print(f"  Report stored with ID: {report_id[:8]}...")

    print(f"\n  Total reports in DB: {len(db.get_all())}")
    print(f"  Pending approval: {len(db.get_pending())}")

    if db.get_pending():
        print(f"\n  View the dashboard to approve/reject reports.")
        print(f"  Dashboard: http://localhost:{os.getenv('API_PORT', '8000')}")


def main():
    parser = argparse.ArgumentParser(
        description="Argus: triage security logs and draft incident reports."
    )
    parser.add_argument("--path", type=str, help="Path to a single log file (syslog or CSV)")
    parser.add_argument("--dir", type=str, help="Directory of log files (.log/.txt/.csv)")
    parser.add_argument("--sample", action="store_true", help="Use bundled sample data (default when no --path/--dir)")
    parser.add_argument("--max-reports", type=int, default=25, help="Cap on reports generated per run")
    parser.add_argument("--ingest-only", action="store_true", help="Ingest and embed only; skip agent analysis")
    args = parser.parse_args()

    print("Argus Pipeline")
    print("=" * 60)

    if not has_llm_key():
        print("WARNING: No LLM API key set. Set GROQ_API_KEY (or OPENROUTER_API_KEY) in .env for LLM features.")
        print("Proceeding with ingestion only.\n")

    if args.path or args.dir:
        target = Path(args.path or args.dir)
        print(f"Ingesting real data from: {target}")
        events = ingest_real_path(target)
    else:
        print("Ingesting bundled sample data...")
        events = ingest_sample_data()
        if not events:
            print("No sample data found. Generating synthetic logs...")
            from ingestion.sample_data.generate_synthetic_logs import save_syslog, save_cicids_csv
            save_syslog(str(Path("ingestion/sample_data/synthetic_syslog.log")), 50, 0.3)
            save_cicids_csv(str(Path("ingestion/sample_data/synthetic_cicids.csv")), 50, 0.3)
            events = ingest_sample_data()

    print(f"Total events ingested: {len(events)}")
    if not events:
        print("Nothing to analyze. Point Argus at real logs with --path or --dir, or re-run without them.")
        return

    print("Embedding events in Chroma...")
    embedder = embed_events(events)

    if has_llm_key() and not args.ingest_only:
        print("Running agent pipeline...")
        process_events(events, embedder, max_reports=args.max_reports)
    else:
        print("\nSet GROQ_API_KEY (or OPENROUTER_API_KEY) in .env and re-run to "
              "process events through the agent pipeline.")

    print("\nDone.")


if __name__ == "__main__":
    main()