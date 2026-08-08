#!/usr/bin/env python3
"""Evaluation harness: tests the agent pipeline against labeled events and reports accuracy metrics."""

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv

load_dotenv()

from ingestion.parsers import NormalizedEvent
from agents.planner import plan_event
from agents.guardrail import are_actions_enabled


LABELED_FILE = Path(__file__).parent / "labeled_events.jsonl"


def load_labeled_events(filepath: str = str(LABELED_FILE)) -> List[Dict[str, Any]]:
    events = []
    with open(filepath, "r") as f:
        for line in f:
            if line.strip():
                events.append(json.loads(line))
    return events


def event_from_dict(d: Dict[str, Any]) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=d.get("timestamp", ""),
        source_ip=d.get("source_ip", ""),
        dest_ip=d.get("dest_ip", ""),
        event_type=d.get("event_type", ""),
        raw_message=d.get("raw_message", ""),
        severity_hint=d.get("severity_hint", "low"),
        source=d.get("source", "eval"),
    )


def run_eval(
    events: List[Dict[str, Any]],
    dry_run: bool = False,
) -> Dict[str, Any]:
    results = []
    tp = tn = fp = fn = 0
    total_time = 0.0

    for i, item in enumerate(events):
        ev = event_from_dict(item)
        true_label = item.get("label", "unknown")
        expected = item.get("expected_action", "ignore")
        category = item.get("category", "unknown")
        is_attack = true_label in ("malicious", "suspicious")

        start = time.time()
        if dry_run:
            should_investigate = is_attack
        else:
            try:
                plan = plan_event(ev)
                should_investigate = plan.get("should_investigate", False)
            except Exception as e:
                print(f"  Error on event {i}: {e}", file=sys.stderr)
                should_investigate = False
        elapsed = time.time() - start
        total_time += elapsed

        predicted_label = "malicious" if should_investigate else "benign"

        if is_attack and should_investigate:
            tp += 1
        elif not is_attack and not should_investigate:
            tn += 1
        elif not is_attack and should_investigate:
            fp += 1
        elif is_attack and not should_investigate:
            fn += 1

        results.append({
            "index": i,
            "source_ip": ev.source_ip,
            "event_type": ev.event_type,
            "category": category,
            "true_label": true_label,
            "predicted_label": predicted_label,
            "correct": (is_attack and should_investigate) or (not is_attack and not should_investigate),
            "time_seconds": round(elapsed, 3),
        })

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    avg_time = total_time / total if total > 0 else 0.0

    return {
        "total_events": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "f1_score": round(f1, 4),
        "avg_time_per_event_seconds": round(avg_time, 3),
        "by_category": _category_breakdown(results),
        "results": results,
    }


def _category_breakdown(results: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    categories: Dict[str, Dict[str, Any]] = {}
    for r in results:
        cat = r.get("category", "unknown")
        entry = categories.setdefault(cat, {"total": 0, "correct": 0})
        entry["total"] += 1
        if r["correct"]:
            entry["correct"] += 1
    out = {}
    for cat, entry in categories.items():
        out[cat] = {
            "total": entry["total"],
            "correct": entry["correct"],
            "accuracy": round(entry["correct"] / entry["total"], 4) if entry["total"] else 0.0,
        }
    return out


def print_report(stats: Dict[str, Any]):
    print("=" * 60)
    print("Argus Evaluation Report")
    print("=" * 60)
    print(f"Total events:      {stats['total_events']}")
    print(f"True Positives:    {stats['true_positives']}")
    print(f"True Negatives:    {stats['true_negatives']}")
    print(f"False Positives:   {stats['false_positives']}")
    print(f"False Negatives:   {stats['false_negatives']}")
    print("-" * 60)
    print(f"Accuracy:          {stats['accuracy']:.2%}")
    print(f"Precision:         {stats['precision']:.2%}")
    print(f"Recall:            {stats['recall']:.2%}")
    print(f"False Positive Rate: {stats['false_positive_rate']:.2%}")
    print(f"F1 Score:          {stats['f1_score']:.2%}")
    print(f"Avg Time/Event:    {stats['avg_time_per_event_seconds']:.2f}s")
    if stats.get("by_category"):
        print("-" * 60)
        print("By category:")
        for cat, entry in sorted(stats["by_category"].items()):
            acc = f"{entry['accuracy']:.0%}"
            print(f"  {cat:<20} {entry['correct']}/{entry['total']} correct ({acc})")
    print("=" * 60)


def main():
    import argparse
    from datetime import datetime

    parser = argparse.ArgumentParser(description="Run evaluation on labeled events")
    parser.add_argument("--file", default=str(LABELED_FILE), help="Path to labeled events JSONL file")
    parser.add_argument("--dry-run", action="store_true", help="Skip LLM calls, use labels directly")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--out", default=str(Path(__file__).parent / "results.json"),
                        help="Write results to a JSON file")
    args = parser.parse_args()

    events = load_labeled_events(args.file)
    print(f"Loaded {len(events)} labeled events from {args.file}")

    stats = run_eval(events, dry_run=args.dry_run)
    stats["dry_run"] = args.dry_run
    stats["run_at"] = datetime.now().isoformat()
    stats["dataset"] = args.file

    with open(args.out, "w") as f:
        json.dump(stats, f, indent=2)
    print(f"Results written to {args.out}")

    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print_report(stats)


if __name__ == "__main__":
    main()
