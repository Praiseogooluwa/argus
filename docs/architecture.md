# Architecture

Argus is a multi-agent system for security log triage. The pipeline follows a linear flow through specialized agents, with a human-in-the-loop gate before any action is executed.

## High-Level Flow

```
Log Sources → Ingestion & Embedding → Planner → Investigator → Reporter → Human Approval → Action Executor
```

### 1. Ingestion & Embedding

- **Parsers** (`ingestion/parsers.py`): Normalize raw logs (syslog, CICIDS2017 CSV) into a common `NormalizedEvent` schema.
- **Embedder** (`ingestion/embedder.py`): Chunks normalized events and stores them as vector embeddings in Chroma (local, zero-infra vector DB) using sentence-transformers (default: `all-MiniLM-L6-v2`).

### 2. Planner Agent

- **File**: `agents/planner.py`
- **Role**: Reads a normalized event, assigns a priority score (low/medium/high/critical), and decides whether to open a full investigation.
- **Model**: Configurable via `PLANNER_MODEL` in `.env` (default: `llama-3.1-8b-instant`).

### 3. Investigator Agent

- **File**: `agents/investigator.py`
- **Role**: For flagged events, queries Chroma for similar past events, builds a timeline and evidence set. Optionally checks source IPs against AbuseIPDB for threat intelligence.
- **Model**: Configurable via `INVESTIGATOR_MODEL` in `.env` (default: `llama-3.3-70b-versatile`).
- **Graceful degradation**: If no AbuseIPDB API key is configured, the investigator proceeds without threat intel.

### 4. Reporter Agent

- **File**: `agents/reporter.py`
- **Role**: Converts the investigator's findings into a structured markdown incident report (summary, evidence, confidence level, recommended action, false-positive likelihood).
- **Model**: Configurable via `REPORTER_MODEL` in `.env` (default: `llama-3.3-70b-versatile`).

### 5. Orchestration

- **File**: `agents/graph.py`
- **Framework**: LangGraph manages state flow between planner → investigator → reporter nodes.
- State transitions: planner decides to investigate or skip; skipped events get a minimal report.

### 6. Guardrail

- **File**: `agents/guardrail.py`
- **Enforces**: The action allowlist from `config/action_allowlist.yaml`. No action can be executed unless it appears in this file and is marked `enabled: true`.
- **Kill switch**: `ACTIONS_ENABLED=false` (default) blocks all action execution regardless of allowlist.

### 7. Human Approval Gate

- **Dashboard**: FastAPI app at `dashboard/app.py` serving a single-page HTML dashboard.
- **Features**: Pending report queue, approve/edit/reject buttons, report history, stats.
- **Database**: Simple JSON file (`reports_db.json`) for zero-infra persistence.

### 8. Action Executor

- **File**: `executor/executor.py`
- **Safe defaults**: `write_to_alerts_log`, `post_to_webhook`, `post_to_slack`, `create_github_issue`.
- **Fires only**: After a human clicks "Approve" in the dashboard AND the action is in the allowlist AND `ACTIONS_ENABLED=true`.

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Agent pipeline | Python 3.11+, LangGraph |
| Vector DB | Chroma (embedded) |
| LLM access | Groq (free tier, default) or OpenRouter (configurable per agent) |
| Embeddings | sentence-transformers |
| Dashboard | FastAPI + HTML/JS |
| Packaging | Docker + docker-compose |
| Testing | pytest |

## Security Model

- **Report-only by default**: All action-capable code paths are off by default (`ACTIONS_ENABLED=false`).
- **No telemetry**: No phone-home, no analytics, no third-party calls except those explicitly configured by the user.
- **Allowlist-enforced**: Every executable action must be explicitly listed in `config/action_allowlist.yaml`.
- **Human approval required**: No action fires without explicit human approval via the dashboard.
- **No hardcoded secrets**: All configuration is via `.env` file (`.env.example` committed, `.env` gitignored).
