"""Embedding and vector store integration using Chroma and sentence-transformers."""

import os
from typing import List, Optional

import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer

from ingestion.parsers import NormalizedEvent


def _default_model_name() -> str:
    return os.getenv("EMBEDDING_MODEL_NAME", "all-MiniLM-L6-v2")


def _persist_dir() -> str:
    return os.getenv("CHROMA_PERSIST_DIR", "./chroma_db")


class Embedder:
    def __init__(self, model_name: Optional[str] = None):
        self.model_name = model_name or _default_model_name()
        self.model = SentenceTransformer(self.model_name)
        self.client = chromadb.PersistentClient(
            path=_persist_dir(),
            settings=Settings(anonymized_telemetry=False),
        )
        self.collection = self.client.get_or_create_collection(
            name="argus_events",
            metadata={"hnsw:space": "cosine"},
        )

    def _chunk_text(self, event: NormalizedEvent) -> str:
        return (
            f"Event: {event.event_type}\n"
            f"Timestamp: {event.timestamp}\n"
            f"Source: {event.source_ip}:{event.dest_port}\n"
            f"Destination: {event.dest_ip}\n"
            f"Severity: {event.severity_hint}\n"
            f"Raw: {event.raw_message}"
        )

    def embed_and_store(self, events: List[NormalizedEvent]) -> int:
        if not events:
            return 0

        texts = [self._chunk_text(e) for e in events]
        embeddings = self.model.encode(texts, show_progress_bar=False).tolist()

        ids = []
        metadatas = []
        for i, ev in enumerate(events):
            ids.append(f"ev_{hash(ev.raw_message) % (10**15)}_{i}")
            metadatas.append({
                "timestamp": ev.timestamp,
                "source_ip": ev.source_ip,
                "dest_ip": ev.dest_ip,
                "event_type": ev.event_type,
                "severity_hint": ev.severity_hint,
                "source": ev.source,
            })

        self.collection.add(
            ids=ids,
            embeddings=embeddings,
            metadatas=metadatas,
            documents=texts,
        )
        return len(events)

    def query_similar(
        self, query: str, n_results: int = 5
    ) -> List[dict]:
        query_embedding = self.model.encode([query]).tolist()[0]
        results = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=n_results,
        )
        output = []
        for i in range(len(results["ids"][0])):
            output.append({
                "id": results["ids"][0][i],
                "document": results["documents"][0][i],
                "metadata": results["metadatas"][0][i],
                "distance": results["distances"][0][i] if results.get("distances") else 0.0,
            })
        return output

    def query_by_event(self, event: NormalizedEvent, n_results: int = 5) -> List[dict]:
        query_text = self._chunk_text(event)
        return self.query_similar(query_text, n_results=n_results)

    def count(self) -> int:
        return self.collection.count()
