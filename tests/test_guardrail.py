"""Tests for the guardrail: allowlist enforcement and kill switch."""

import os

import pytest

from agents.guardrail import (
    load_allowlist,
    is_action_allowed,
    get_allowed_actions,
    are_actions_enabled,
)

DEFAULT_ALLOWLIST = [
    {"name": "write_to_alerts_log", "enabled": True},
    {"name": "post_to_webhook", "enabled": True},
    {"name": "post_to_slack", "enabled": True},
    {"name": "create_github_issue", "enabled": True},
]


class TestAllowlist:
    def test_load_allowlist_has_default_actions(self):
        allowlist = load_allowlist()
        names = [a["name"] for a in allowlist]
        for expected in ("write_to_alerts_log", "post_to_webhook", "post_to_slack", "create_github_issue"):
            assert expected in names

    def test_is_action_allowed(self):
        assert is_action_allowed("write_to_alerts_log", DEFAULT_ALLOWLIST)
        assert not is_action_allowed("block_ip_iptables", DEFAULT_ALLOWLIST)
        assert not is_action_allowed("write_to_alerts_log", [])
        assert not is_action_allowed("nonexistent", DEFAULT_ALLOWLIST)

    def test_disabled_action_not_allowed(self):
        allowlist = [{"name": "write_to_alerts_log", "enabled": False}]
        assert not is_action_allowed("write_to_alerts_log", allowlist)

    def test_get_allowed_actions_excludes_disabled(self):
        allowlist = [
            {"name": "a", "enabled": True},
            {"name": "b", "enabled": False},
        ]
        assert get_allowed_actions(allowlist) == ["a"]

    def test_allowlist_yaml_is_parseable(self):
        allowlist = load_allowlist()
        assert isinstance(allowlist, list)
        assert all("name" in a and "enabled" in a for a in allowlist)


class TestKillSwitch:
    def test_actions_disabled_by_default(self, monkeypatch):
        monkeypatch.delenv("ACTIONS_ENABLED", raising=False)
        assert are_actions_enabled() is False

    def test_actions_enabled_only_when_true(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "true")
        assert are_actions_enabled() is True

    def test_actions_disabled_for_garbage_value(self, monkeypatch):
        monkeypatch.setenv("ACTIONS_ENABLED", "yes-please")
        assert are_actions_enabled() is False