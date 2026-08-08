"""Simple in-memory database for pending/approved/rejected reports."""

import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional


REPORTS_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "reports_db.json",
)


class ReportDB:
    def __init__(self, filepath: str = REPORTS_FILE):
        self.filepath = filepath
        self._reports: Dict[str, dict] = {}
        self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, "r") as f:
                    data = json.load(f)
                    self._reports = data.get("reports", {})
            except (json.JSONDecodeError, IOError):
                self._reports = {}

    def _save(self):
        os.makedirs(os.path.dirname(self.filepath) or ".", exist_ok=True)
        with open(self.filepath, "w") as f:
            json.dump({"reports": self._reports}, f, indent=2)

    def add_report(self, report: Dict[str, Any]) -> str:
        report_id = str(uuid.uuid4())
        now = time.time()
        entry = {
            "id": report_id,
            "report": report,
            "status": "pending",
            "created_at": now,
            "updated_at": now,
            "decision": None,
            "approved_actions": [],
        }
        self._reports[report_id] = entry
        self._save()
        return report_id

    def get_pending(self) -> List[Dict[str, Any]]:
        return [
            r for r in self._reports.values()
            if r["status"] == "pending"
        ]

    def get_all(self) -> List[Dict[str, Any]]:
        return sorted(
            self._reports.values(),
            key=lambda x: x["created_at"],
            reverse=True,
        )

    def get_by_id(self, report_id: str) -> Optional[Dict[str, Any]]:
        return self._reports.get(report_id)

    def approve(self, report_id: str, actions: Optional[List[str]] = None) -> bool:
        report = self._reports.get(report_id)
        if not report:
            return False
        report["status"] = "approved"
        report["updated_at"] = time.time()
        report["decision"] = "approved"
        report["approved_actions"] = actions or []
        self._save()
        return True

    def reject(self, report_id: str) -> bool:
        report = self._reports.get(report_id)
        if not report:
            return False
        report["status"] = "rejected"
        report["updated_at"] = time.time()
        report["decision"] = "rejected"
        report["approved_actions"] = []
        self._save()
        return True

    def edit_report(self, report_id: str, updated_report: str) -> bool:
        report = self._reports.get(report_id)
        if not report:
            return False
        report["report"] = updated_report
        report["updated_at"] = time.time()
        self._save()
        return True

    def get_stats(self) -> Dict[str, Any]:
        total = len(self._reports)
        pending = len(self.get_pending())
        approved = sum(1 for r in self._reports.values() if r["status"] == "approved")
        rejected = sum(1 for r in self._reports.values() if r["status"] == "rejected")
        return {
            "total": total,
            "pending": pending,
            "approved": approved,
            "rejected": rejected,
        }


_db = None


def get_db() -> ReportDB:
    global _db
    if _db is None:
        _db = ReportDB()
    return _db
