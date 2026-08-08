"""Investigator agent: queries vector DB for related events, builds timeline, optionally checks threat intel."""

import json
import os
from typing import Optional

from agents.llm import call_llm
from ingestion.parsers import NormalizedEvent
from ingestion.embedder import Embedder


SYSTEM_PROMPT = """You are a security investigator. Given a flagged event and its related past events from a vector database, build a structured investigation summary.

Output a JSON object with:
- "timeline": list of related event timestamps and descriptions
- "evidence": key observations connecting the events
- "patterns": any attack patterns detected (e.g. brute force, port scan, data exfiltration)
- "threat_intel": any threat intel findings (IP reputation, known bad domains, etc.)
- "verdict": "malicious" | "suspicious" | "benign"
- "confidence": 0.0 to 1.0"""


def _check_abuseipdb(ip: str) -> Optional[dict]:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return None

    import requests
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "ip": ip,
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country": data.get("countryCode", ""),
                "is_whitelisted": data.get("isWhitelisted", False),
            }
    except Exception:
        return None
    return None


def investigate_event(
    event: NormalizedEvent,
    embedder: Optional[Embedder] = None,
    model: Optional[str] = None,
) -> dict:
    related = []
    if embedder:
        related = embedder.query_by_event(event, n_results=5)

    threat_intel_data = None
    if event.source_ip and event.source_ip not in ("0.0.0.0", "127.0.0.1"):
        threat_intel_data = _check_abuseipdb(event.source_ip)

    related_summary = ""
    if related:
        items = []
        for r in related:
            m = r.get("metadata", {})
            items.append(f"- [{m.get('severity_hint','?')}] {m.get('timestamp','?')} | {m.get('event_type','?')} | {r.get('document','')[:200]}")
        related_summary = "### Related Events from Vector DB:\n" + "\n".join(items)
    else:
        related_summary = "No related events found in vector database."

    threat_summary = ""
    if threat_intel_data:
        threat_summary = (
            f"### Threat Intel (AbuseIPDB):\n"
            f"- IP: {threat_intel_data['ip']}\n"
            f"- Abuse Confidence: {threat_intel_data['abuse_confidence_score']}%\n"
            f"- Total Reports: {threat_intel_data['total_reports']}\n"
            f"- Country: {threat_intel_data['country']}\n"
            f"- Whitelisted: {threat_intel_data['is_whitelisted']}"
        )
    else:
        threat_summary = "No threat intel data available (no API key configured or IP not checked)."

    prompt = f"""## Event Under Investigation

- **Timestamp**: {event.timestamp}
- **Source IP**: {event.source_ip}
- **Destination IP**: {event.dest_ip}
- **Event Type**: {event.event_type}
- **Severity**: {event.severity_hint}
- **Raw**:
```
{event.raw_message}
```

{related_summary}

{threat_summary}

Respond with your investigation findings as JSON."""

    result = call_llm(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=prompt,
        model=model or os.getenv("INVESTIGATOR_MODEL", "llama-3.3-70b-versatile"),
        max_tokens=2048,
    )

    result = result.strip()
    start = result.find("{")
    end = result.rfind("}")
    if start != -1 and end > start:
        result = result[start : end + 1]
    try:
        return json.loads(result.strip())
    except json.JSONDecodeError:
        return {
            "verdict": "suspicious",
            "confidence": 0.5,
            "evidence": result.strip()[:500],
            "patterns": ["LLM returned non-JSON; raw evidence captured"],
            "timeline": [],
            "threat_intel": None,
        }
