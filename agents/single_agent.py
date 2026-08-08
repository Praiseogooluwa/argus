"""Single-agent baseline: reads a normalized event and produces a markdown incident report."""

from typing import Optional

from agents.llm import call_llm
from ingestion.parsers import NormalizedEvent


SYSTEM_PROMPT = """You are a SOC analyst. Given a security event, produce a concise incident report in Markdown.

The report must include these sections:
- **Summary**: 1-2 sentence overview
- **Event Details**: timestamp, source/dest IPs, event type, severity
- **Evidence**: key observations from the raw log
- **Confidence Level**: low / medium / high / critical
- **Recommended Action**: what a human should do (investigate, block, monitor, ignore)
- **False-Positive Likelihood**: low / medium / high (with brief reasoning)

Be factual and concise. Do not speculate beyond what the data supports."""


def analyze_event(event: NormalizedEvent, model: Optional[str] = None) -> str:
    prompt = f"""## Event to analyze

- **Timestamp**: {event.timestamp}
- **Source IP**: {event.source_ip}
- **Destination IP**: {event.dest_ip}
- **Event Type**: {event.event_type}
- **Severity Hint**: {event.severity_hint}
- **Source**: {event.source}
- **Destination Port**: {event.dest_port}
- **Raw Message**:
```
{event.raw_message}
```

Produce a markdown incident report for this event."""

    return call_llm(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=prompt,
        model=model,
    )
