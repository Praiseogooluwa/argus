# Getting Started with Argus

## Prerequisites

- Python 3.11+
- Docker (optional, for containerized setup)
- A free Groq API key (https://console.groq.com/keys — free tier, no credit card)

## Quick Start (Docker)

```bash
# Clone the repo
git clone https://github.com/Praiseogooluwa/argus.git
cd argus

# Copy and edit environment config
cp .env.example .env
# Edit .env and add your free GROQ_API_KEY

# Start Argus
docker compose up --build
```

Visit http://localhost:8000 to see the dashboard.

## Quick Start (Local)

```bash
# Clone and enter directory
git clone https://github.com/Praiseogooluwa/argus.git
cd argus

# Set up Python environment
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env and add your free GROQ_API_KEY

# Run the pipeline
python pipeline.py

# Start the dashboard
uvicorn dashboard.app:app --host 0.0.0.0 --port 8000
```

## First Run

1. On first run, Argus generates synthetic security logs automatically.
2. The pipeline ingests, embeds, and processes events through the agent pipeline.
3. Generated incident reports appear in the dashboard at http://localhost:8000.
4. Review pending reports, edit if needed, and approve or reject.

## Configuration

All configuration is via `.env` file. Key settings:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `LLM_PROVIDER` | No | `groq` | `groq` (free) or `openrouter` |
| `GROQ_API_KEY` | Yes (groq) | - | Free LLM access key |
| `OPENROUTER_API_KEY` | Yes (openrouter) | - | Alternative provider key |
| `PLANNER_MODEL` | No | `llama-3.1-8b-instant` | Model for planning (cheap/fast) |
| `INVESTIGATOR_MODEL` | No | `llama-3.3-70b-versatile` | Model for investigation |
| `REPORTER_MODEL` | No | `llama-3.3-70b-versatile` | Model for report writing |
| `ABUSEIPDB_API_KEY` | No | - | Optional threat intel lookups |
| `ACTIONS_ENABLED` | No | `false` | Enable action execution (off by default) |

## Using Your Own Logs

```bash
# Single file (syslog-style or CICIDS-style CSV)
python pipeline.py --path /var/log/auth.log

# A directory of logs
python pipeline.py --dir /var/log/app/

# Ingest-only mode: embed logs without LLM analysis (handy for building context first)
python pipeline.py --dir /var/log --ingest-only

# Cap the number of incident reports generated per run
python pipeline.py --dir /var/log --max-reports 5
```

Argus reports how many lines it parsed vs skipped per file, so you always know its coverage.

## Running Tests

```bash
pytest tests/ -v
```

## Running Evaluation

```bash
# Dry-run (no LLM calls needed)
python eval/run_eval.py --dry-run

# Full eval (requires LLM)
python eval/run_eval.py
```

## Generating Synthetic Data

```bash
# Generate 500 syslog events (30% malicious)
python ingestion/sample_data/generate_synthetic_logs.py --format syslog --count 500

# Generate 200 CICIDS-style events (50% malicious)
python ingestion/sample_data/generate_synthetic_logs.py --format cicids --count 200 --malicious-ratio 0.5
```