#!/usr/bin/env python3
"""Main pipeline: ingest -> plan -> investigate -> report -> store for approval."""

import json
import os
import sys
from pathlib import Path
from typing import List

from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent))

from ingestion.parsers import NormalizedEvent, parse_syslog_file, parse_csv_file
from ingestion.embedder import Embedder
from agents.graph import run_pipeline
from agents.llm import has_llm_key
from dashboard.db import get_db
from agents.guardrail import are_actions_enabled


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


def embed_events(events: List[NormalizedEvent]) -> Embedder:
    embedder = Embedder()
    count = embedder.embed_and_store(events)
    print(f"  Stored {count} events in Chroma")
    return embedder


def process_events(events: List[NormalizedEvent], embedder: Embedder):
    db = get_db()
    high_severity = [e for e in events if e.severity_hint in ("high", "critical")]
    if not high_severity:
        high_severity = events[:3]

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
    print("Argus Pipeline")
    print("=" * 60)

    if not has_llm_key():
        print("WARNING: No LLM API key set. Set GROQ_API_KEY (or OPENROUTER_API_KEY) in .env for LLM features.")
        print("Proceeding with sample data ingestion only.\n")

    print("Ingesting sample data...")
    events = ingest_sample_data()

    if not events:
        print("No sample data found. Generating synthetic logs...")
        from ingestion.sample_data.generate_synthetic_logs import save_syslog, save_cicids_csv
        save_syslog(str(Path("ingestion/sample_data/synthetic_syslog.log")), 50, 0.3)
        save_cicids_csv(str(Path("ingestion/sample_data/synthetic_cicids.csv")), 50, 0.3)
        events = ingest_sample_data()

    print(f"Total events ingested: {len(events)}")

    print("Embedding events in Chroma...")
    embedder = embed_events(events)

    if has_llm_key():
        print("Running agent pipeline...")
        process_events(events, embedder)
    else:
        print("\nSet GROQ_API_KEY (or OPENROUTER_API_KEY) in .env and re-run to process events through the agent pipeline.")

    print("\nDone.")


if __name__ == "__main__":
    main()
