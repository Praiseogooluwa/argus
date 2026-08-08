"""Tests for the action executor + default actions."""

import os

import pytest

from executor.actions import ACTION_REGISTRY
from executor.executor import execute_action, execute_approved_actions


class TestExecutor:
    def test_actions_disabled_blocks_everything(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "false")
        result = execute_action("write_to_alerts_log", {"event_type": "x"}, "report")
        assert result["success"] is False
        assert "disabled" in result["message"].lower()

    def test_non_allowlisted_action_rejected(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "true")
        result = execute_action("delete_production", {"event_type": "x"}, "report")
        assert result["success"] is False
        assert "allowlist" in result["message"].lower()

    def test_write_to_alerts_log(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ACTIONS_ENABLED", "true")
        log_file = tmp_path / "alerts.log"
        monkeypatch.setenv("ALERTS_LOG_PATH", str(log_file))
        result = execute_action(
            "write_to_alerts_log",
            {"timestamp": "now", "event_type": "brute_force", "source_ip": "1.2.3.4"},
            "# Incident Report\n\nTest body",
        )
        assert result["success"] is True
        content = log_file.read_text()
        assert "brute_force" in content
        assert "Test body" in content

    def test_missing_handler(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "true")
        result = execute_action("imaginary_action", {}, "report")
        assert result["success"] is False

    def test_execute_approved_actions_skips_disabled(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "false")
        results = execute_approved_actions(["write_to_alerts_log"], {}, "report")
        assert len(results) == 1
        assert results[0]["success"] is False

    def test_registry_has_all_default_actions(self):
        assert set(ACTION_REGISTRY.keys()) >= {
            "write_to_alerts_log",
            "post_to_webhook",
            "post_to_slack",
            "create_github_issue",
        }