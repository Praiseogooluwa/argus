"""Tests for the ingestion embedder."""

import gc
import os
import tempfile
import time

import pytest

from ingestion.parsers import NormalizedEvent
from ingestion.embedder import Embedder


@pytest.fixture
def embedder():
    tmpdir = tempfile.mkdtemp()
    old_persist = os.environ.get("CHROMA_PERSIST_DIR")
    os.environ["CHROMA_PERSIST_DIR"] = tmpdir
    e = Embedder(model_name="all-MiniLM-L6-v2")
    yield e
    del e
    gc.collect()
    time.sleep(0.5)
    import shutil
    shutil.rmtree(tmpdir, ignore_errors=True)
    if old_persist:
        os.environ["CHROMA_PERSIST_DIR"] = old_persist
    else:
        del os.environ["CHROMA_PERSIST_DIR"]


class TestEmbedder:
    def test_embed_and_store(self, embedder):
        events = [
            NormalizedEvent(
                timestamp="Mar 10 08:22:15",
                source_ip="185.220.101.1",
                dest_ip="192.168.1.100",
                event_type="sshd_failed",
                raw_message="Failed password for root from 185.220.101.1",
                severity_hint="medium",
            ),
            NormalizedEvent(
                timestamp="Mar 10 08:23:10",
                source_ip="192.168.1.1",
                dest_ip="10.0.0.1",
                event_type="sshd_success",
                raw_message="Accepted publickey for ubuntu from 192.168.1.1",
                severity_hint="low",
            ),
        ]
        count = embedder.embed_and_store(events)
        assert count == 2
        assert embedder.count() == 2

    def test_embed_empty_list(self, embedder):
        count = embedder.embed_and_store([])
        assert count == 0

    def test_query_similar(self, embedder):
        events = [
            NormalizedEvent(
                timestamp="Mar 10 08:22:15",
                source_ip="185.220.101.1",
                dest_ip="192.168.1.100",
                event_type="ssh_brute_force",
                raw_message="Failed password for root from 185.220.101.1 port 22 ssh2",
                severity_hint="high",
            ),
            NormalizedEvent(
                timestamp="Mar 10 08:24:20",
                source_ip="51.75.144.22",
                dest_ip="192.168.1.100",
                event_type="ssh_brute_force",
                raw_message="Failed password for admin from 51.75.144.22 port 22 ssh2",
                severity_hint="high",
            ),
            NormalizedEvent(
                timestamp="Mar 10 09:00:00",
                source_ip="192.168.1.1",
                dest_ip="8.8.8.8",
                event_type="dns_query",
                raw_message="query[A] google.com from 192.168.1.1",
                severity_hint="low",
            ),
        ]
        embedder.embed_and_store(events)

        results = embedder.query_similar("Failed SSH login from suspicious IP", n_results=2)
        assert len(results) >= 1
        for r in results:
            assert "document" in r
            assert "metadata" in r

    def test_count_starts_at_zero(self, embedder):
        assert embedder.count() == 0
