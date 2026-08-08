# Contributing to Argus

Thanks for your interest in contributing! Argus is an open-source, community-driven project.

## Setup for Development

```bash
git clone https://github.com/Praiseogooluwa/argus.git
cd argus
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your free Groq API key (https://console.groq.com/keys)
```

## Development Workflow

1. Create a feature branch: `git checkout -b feature/my-feature`
2. Make changes and run tests: `pytest tests/ -v`
3. Run the evaluation harness: `python eval/run_eval.py --dry-run`
4. Submit a pull request

## Code Style

- Follow PEP 8
- Use type hints
- Write docstrings for public functions
- Keep functions small and focused

## Testing

- Write pytest tests for new functionality
- Place tests in the `tests/` directory
- Run all tests before submitting: `pytest tests/ -v`

## Good First Issues

- **Add a new log format parser**: Add a parser for Windows Event Log, JSON logs, or Apache/Nginx access logs.
- **Improve evaluation dataset**: Add more labeled events to `eval/labeled_events.jsonl`.
- **Dashboard enhancements**: Add filtering, sorting, search to the dashboard UI.
- **Action handlers**: Add new safe action handlers to `executor/actions.py`.
- **Documentation**: Improve docs, add examples, create video tutorials.

## Pull Request Guidelines

- Keep PRs focused on a single concern
- Add tests for new code
- Update documentation if changing behavior
- Ensure all tests pass

## Code of Conduct

Be respectful, inclusive, and constructive. Harassment and discrimination are not tolerated.

## Questions?

Open an issue at https://github.com/anomalyco/opencode/issues for general questions.
