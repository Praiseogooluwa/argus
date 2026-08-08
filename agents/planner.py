"""Planner agent: reads incoming normalized events, assigns priority, decides whether to investigate."""

import os
from typing import Optional

from agents.llm import call_llm
from ingestion.parsers import NormalizedEvent


SYSTEM_PROMPT = """You are a security triage planner. Given a normalized security event, decide if it warrants a full investigation.

Output a JSON object with these fields:
- "priority": "low" | "medium" | "high" | "critical"
- "should_investigate": true | false
- "reasoning": brief justification
- "suggested_focus": what the investigator should look for

Only set should_investigate=true for events that are clearly malicious or suspicious.
Benign or low-severity events should be flagged as should_investigate=false."""


def plan_event(event: NormalizedEvent, model: Optional[str] = None) -> dict:
    prompt = f"""## Event to triage

- **Timestamp**: {event.timestamp}
- **Source IP**: {event.source_ip}
- **Destination IP**: {event.dest_ip}
- **Event Type**: {event.event_type}
- **Severity Hint**: {event.severity_hint}
- **Source**: {event.source}
- **Raw Message**:
```
{event.raw_message}
```

Respond with your triage decision as JSON."""

    result = call_llm(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=prompt,
        model=model or os.getenv("PLANNER_MODEL", "llama-3.1-8b-instant"),
        max_tokens=1024,
    )
    import json
    result = result.strip()
    start = result.find("{")
    end = result.rfind("}")
    if start != -1 and end > start:
        result = result[start : end + 1]
    try:
        return json.loads(result.strip())
    except json.JSONDecodeError:
        return {
            "priority": "medium",
            "should_investigate": False,
            "reasoning": "Planner returned non-JSON output; defaulting to no investigation.",
        }
