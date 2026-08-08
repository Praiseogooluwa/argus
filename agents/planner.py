"""Planner agent: reads incoming normalized events, assigns priority, decides whether to investigate."""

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


PLANNER_MODEL_KEY = "PLANNER_MODEL"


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
        model=model or PLANNER_MODEL_KEY,
        max_tokens=1024,
    )
    import json
    result = result.strip()
    if result.startswith("```json"):
        result = result[7:]
    if result.startswith("```"):
        result = result[3:]
    if result.endswith("```"):
        result = result[:-3]
    return json.loads(result.strip())
