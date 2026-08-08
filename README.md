# Argus

**An open-source, self-hostable multi-agent system that triages security logs and drafts incident reports.**

Free. No telemetry. No paid tier. Human approval required before any action.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

> **Why Argus?** Most SOC tools cost thousands and require a dedicated team. Argus brings SOC-style log triage to students, indie hackers, and homelab enthusiasts — no enterprise budget required.

## Features

- **Multi-agent pipeline** — Planner → Investigator → Reporter agents analyze security events
- **Vector search** — Chroma-based similarity search finds related past events
- **Threat intelligence** — Optional AbuseIPDB integration (degrades gracefully without a key)
- **Human approval gate** — Dashboard with approve/edit/reject workflow
- **Safe by default** — No actions taken without explicit human approval
- **Zero telemetry** — Everything runs locally or against services you explicitly configure
- **Docker-ready** — `docker compose up` to get started

## Quick Start

```bash
git clone https://github.com/Praiseogooluwa/argus.git
cd argus
cp .env.example .env
# Add your free Groq API key to .env (https://console.groq.com/keys)
docker compose up --build
```

Visit **http://localhost:8000** to see your dashboard with generated incident reports.

### Point it at your real logs

```bash
# Single log file (syslog-style or CICIDS-style CSV)
python pipeline.py --path /var/log/auth.log

# A whole directory of logs
python pipeline.py --dir /var/log/nginx

# Just index logs without burning LLM calls (bring your logs into Chroma first)
python pipeline.py --dir /var/log --ingest-only

# Control cost: stop after N incident reports
python pipeline.py --dir /var/log --max-reports 5
```

Argus parses what it can and tells you how many lines it skipped — no crashes on noisy logs.

See [docs/getting-started.md](docs/getting-started.md) for detailed setup instructions.

## Architecture

```
Log Sources → Ingestion & Embedding → Planner → Investigator → Reporter → Human Approval → Action Executor
```

- **Ingestion**: Parses syslog and CSV logs into normalized events, embeds them in Chroma
- **Planner**: Triages events and decides which to investigate
- **Investigator**: Queries vector DB for related events, optionally checks threat intel
- **Reporter**: Generates structured markdown incident reports
- **Dashboard**: Web UI for reviewing, editing, and approving/rejecting reports
- **Executor**: Only fires approved actions from the allowlist

## Example Report Output

```
# Incident Report

## Summary
SSH brute force attack detected from 185.220.101.1 targeting root account.

## Event Details
- **Timestamp**: Mar 10 08:22:15
- **Source IP**: 185.220.101.1
- **Destination IP**: 192.168.1.100
- **Event Type**: ssh_failed_login
- **Severity**: medium

## Evidence
- 3 failed password attempts within 60 seconds
- Multiple usernes targeted (root, admin, ubuntu)
- Source IP matches known scanning ranges

## Confidence Level
High

## Recommended Action
Block IP 185.220.101.1 at the firewall and review authentication logs.

## False-Positive Likelihood
Low — multiple failed attempts from a single external IP
```

## Evaluation

Argus includes a labeled evaluation set and harness:

```bash
python eval/run_eval.py --dry-run
```

Outputs precision, recall, false-positive rate, and average time-to-report.

## Project Structure

```
argus/
  agents/          # Planner, investigator, reporter, guardrail
  ingestion/       # Parsers, embedder, sample data generator
  dashboard/       # FastAPI dashboard with approval queue
  executor/        # Action executor with safe defaults
  eval/            # Labeled events and evaluation harness
  config/          # Action allowlist configuration
  docs/            # Architecture and getting-started docs
  tests/           # Pytest test suite
  pipeline.py      # Main entry point
```

## License

MIT — see [LICENSE](LICENSE).

Built for the homelab and self-host community. Contributions welcome!
