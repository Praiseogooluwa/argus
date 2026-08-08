# Argus developer convenience targets

.PHONY: setup test lint eval dash docker-up docker-down clean

setup:
	pip install -r requirements.txt

test:
	pytest tests/ -v

lint:
	ruff check . --fix

eval:
	python eval/run_eval.py

eval-dry:
	python eval/run_eval.py --dry-run

dash:
	uvicorn dashboard.app:app --host 0.0.0.0 --port 8000

run:
	python pipeline.py

docker-up:
	docker compose up --build

docker-down:
	docker compose down

clean:
	rm -rf chroma_db reports_db.json alerts.log
	find . -name __pycache__ -type d -exec rm -rf {} +