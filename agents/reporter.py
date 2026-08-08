"""Reporter agent: turns investigation findings into a structured markdown incident report."""

import json
import os
from typing import Optional

from agents.llm import call_llm
from ingestion.parsers import NormalizedEvent


SYSTEM_PROMPT = """You are a security report writer. Given an event and investigation findings, produce a clear, structured markdown incident report.

The report must include:
- **Summary**: 1-2 sentence overview
- **Event Details**: timestamp, source/dest IPs, event type, severity
- **Investigation Findings**: timeline, evidence, patterns discovered
- **Threat Intelligence**: any external intel findings
- **Confidence Level**: low / medium / high / critical
- **Recommended Action**: specific action(s) for the human to consider
- **False-Positive Likelihood**: low / medium / high with reasoning

Be concise and evidence-based."""


REPORTER_MODEL_KEY = "REPORTER_MODEL"


def write_report(
    event: NormalizedEvent,
    investigation: dict,
    model: Optional[str] = None,
) -> str:
    prompt = f"""## Event

- **Timestamp**: {event.timestamp}
- **Source IP**: {event.source_ip}
- **Destination IP**: {event.dest_ip}
- **Event Type**: {event.event_type}
- **Severity**: {event.severity_hint}
- **Source**: {event.source}
- **Raw**:
```
{event.raw_message}
```

## Investigation Findings

```json
{json.dumps(investigation, indent=2)}
```

Produce a markdown incident report."""

    return call_llm(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=prompt,
        model=model or os.getenv("REPORTER_MODEL", "llama-3.3-70b-versatile"),
        temperature=0.3,
        max_tokens=4096,
    )
