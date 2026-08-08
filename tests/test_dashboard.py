"""Smoke tests for the dashboard API (pending queue, approve/edit/reject, stats)."""

import os
import tempfile

from fastapi.testclient import TestClient

from dashboard.app import app
from dashboard.db import ReportDB, get_db


def _fresh_db():
    tmp = tempfile.mkdtemp()
    db = ReportDB(os.path.join(tmp, "reports.json"))
    return db


def _reset_db(db):
    get_db._db = None


class TestDashboardAPI:
    def setup_method(self):
        self.db = _fresh_db()
        old_db = get_db
        import dashboard.app as app_mod
        self._orig_report_db = None
        # point app's module-level db to our fresh instance
        import dashboard.app as dash_app
        self._orig_get_db = dash_app.get_db
        dash_app.get_db = lambda: self.db

    def teardown_method(self):
        import dashboard.app as dash_app
        dash_app.get_db = self._orig_get_db

    def _client(self):
        return TestClient(app)

    def test_home_page(self):
        assert self._client().get("/").status_code == 200

    def test_empty_stats(self):
        r = self._client().get("/api/stats")
        assert r.status_code == 200
        assert r.json() == {"total": 0, "pending": 0, "approved": 0, "rejected": 0}

    def test_approve_flow(self):
        rid = self.db.add_report("# Report\n\nTest")
        c = self._client()

        pending = c.get("/api/reports/pending").json()
        assert len(pending) == 1

        assert c.post(f"/api/reports/{rid}/approve", json={"actions": ["write_to_alerts_log"]}).status_code == 200
        stats = c.get("/api/stats").json()
        assert stats["pending"] == 0 and stats["approved"] == 1
        assert c.get("/api/reports/pending").json() == []

    def test_reject_flow(self):
        rid = self.db.add_report("# Report")
        assert self._client().post(f"/api/reports/{rid}/reject").status_code == 200
        stats = self._client().get("/api/stats").json()
        assert stats["rejected"] == 1

    def test_edit_report(self):
        rid = self.db.add_report("# Original")
        assert self._client().put(f"/api/reports/{rid}", json={"report": "# Edited"}).status_code == 200
        assert self._client().get(f"/api/reports/{rid}").json()["report"] == "# Edited"

    def test_404_on_missing_report(self):
        assert self._client().get("/api/reports/nope").status_code == 404
        assert self._client().post("/api/reports/nope/approve").status_code == 404