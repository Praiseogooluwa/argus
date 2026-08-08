FROM python:3.11-slim

WORKDIR /app

# system deps for chromadb/sentence-transformers
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd -r -u 1001 argus \
    && mkdir -p chroma_db reports_db.json alerts.log \
    && chown -R argus:argus /app
USER argus

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3)" || exit 1

CMD ["sh", "-c", "python pipeline.py && uvicorn dashboard.app:app --host 0.0.0.0 --port ${API_PORT:-8000}"]