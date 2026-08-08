<div align="center">

# 🛰️ Argus

**Open-source, self-hostable multi-agent system that triages security logs and drafts incident reports.**

Free · No telemetry · No paid tier · Human approval required before any action.

[![CI](https://github.com/Praiseogooluwa/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/Praiseogooluwa/argus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![Docker](https://img.shields.io/badge/docker-ready-2496ED.svg)](docker-compose.yml)

</div>

> **Why Argus?** Enterprise SOC tools cost five figures and need a dedicated team. Argus brings SOC-style 24/7 log triage — planner, investigator, reporter agents backed by a vector store — to students, indie hackers, and homelabbers. Run it on a Raspberry Pi. Point it at your `nginx`, `auth`, or MS Defender logs. Get a prioritized incident queue with drafted, human-approvable reports. Everything local. Nothing phones home.

---

## ✨ Features

- **3-agent pipeline** — Planner → Investigator → Reporter orchestrated with LangGraph
- **Vector memory** — Chroma-backed similarity search surfaces related past events
- **Threat intelligence** — optional AbuseIPDB lookups enrich investigations; degrades to no-intel without a key
- **Human approval gate** — nothing acts until you approve in the dashboard; every action is allowlisted
- **Safe by default** — `ACTIONS_ENABLED=false`, default actions are only *"write to log / webhook / GitHub issue"*
- **Runs on free LLMs** — Groq free tier out of the box; OpenRouter supported, model per agent
- **Zero telemetry** — the only outbound calls are the ones *you* configure: your LLM, your intel key, your webhooks
- **Real log ingestion** — point it at a file or a whole directory; syslog, Apache, JSON-lines, CICIDS CSV; auto-detected
- **Eval harness** — precision / recall / false-positive numbers on a labeled dataset, `results.json` output

## 🚀 Quickstart (5 minutes)

```bash
git clone https://github.com/Praiseogooluwa/argus.git
cd argus
cp .env.example .env          # paste your free Groq key (console.groq.com/keys)
docker compose up --build
```

Open **http://localhost:8000** → pending incident reports → review → **Approve / Edit / Reject**.

**No Docker?**

```bash
pip install -r requirements.txt
python pipeline.py            # ingest & generate reports
uvicorn dashboard.app:app --port 8000
```

## 🔎 Use it on your own logs

```bash
# one file (syslog / Apache / JSON-lines / CICIDS CSV — auto-detected)
python pipeline.py --path /var/log/auth.log

# a whole directory
python pipeline.py --dir /var/log/nginx

# index only (build context in Chroma without LLM spend)
python pipeline.py --dir /var/log --ingest-only

# control LLM cost — stop after N reports
python pipeline.py --dir /var/log --max-reports 5
```

Argus prints how many lines it parsed per file and how many it skipped — honest coverage.

## 🏛 Architecture

```mermaid
flowchart LR
    L((Logs)) --> IN[Ingestion parsers]
    IN --> EM[Embedding · Chroma]
    EM --> P[Planner agent]
    P -->|inspect / skip| R1[low-priority memo]
    P -->|investigate| I[Investigator agent]
    I -->|similar events| EM
    I -->|optional| TI[AbuseIPDB]
    I --> RP[Reporter agent]
    RP --> G[Guardrail · allowlist]
    G --> Q[(Human approval queue)]
    Q -->|reject| X[✗ archived decision]
    Q -->|approve| E[Action executor<br>log / webhook / GitHub issue]
    X -.-> E
```

Full detail: [docs/architecture.md](docs/architecture.md)

## 📊 Evaluation

```bash
python eval/run_eval.py --dry-run   # no LLM required
python eval/run_eval.py             # live runner
```

Metrics: accuracy, precision, recall, false-positive rate, F1, throughput, per-category accuracy, written to `eval/results.json`.

## 🧱 Stack

| Layer | Tech |
|-------|------|
| Agents | Python 3.11+, **LangGraph** |
| Vector DB | **Chroma** (embedded — no infra) |
| Embeddings | `sentence-transformers` (local) |
| LLM | **Groq** (default, free) / OpenRouter — model overridden per agent via `.env` |
| Dashboard | FastAPI + no-build single-page app |
| Packaging | Docker Compose, `Makefile` for local dev |
| Quality | `ruff`, pytest, GitHub Actions CI incl. secret-leak gate |

## 🧪 Tests

```bash
pytest tests/ -v
```

## 🗺️ Roadmap (good first issues)

- More log parsers: Windows Event JSON, Suricata EVE, nginx by-format
- Webhook/queue adapters for alerting (ntfy, Discord) — still allowlist-gated
- Expand labeled eval set (`eval/labeled_events.jsonl`) — open PR whatchamacallit welcomed
- CI reporting: commit eval numbers to README automatically

## 📄 License

[MIT](LICENSE) — go build something.

Made for the homelab & self-host community.

---

> ⚠️ Argus is a *defensive triage aid*. It drafts reports and recommends actions — it never executes against your infrastructure unless you explicitly extend the allowlist, enable actions, and approve the action click. Review every report yourself.