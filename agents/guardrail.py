"""Guardrail enforcing the action allowlist from config/action_allowlist.yaml."""

import os
from typing import Any, Dict, List, Optional

import yaml


def load_allowlist(path: Optional[str] = None) -> List[Dict[str, Any]]:
    if path is None:
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "config",
            "action_allowlist.yaml",
        )
    with open(path, "r") as f:
        data = yaml.safe_load(f)
    return data.get("actions", [])


def is_action_allowed(action_name: str, allowlist: Optional[List[Dict]] = None) -> bool:
    if allowlist is None:
        allowlist = load_allowlist()
    for action in allowlist:
        if action.get("name") == action_name and action.get("enabled", True):
            return True
    return False


def get_allowed_actions(allowlist: Optional[List[Dict]] = None) -> List[str]:
    if allowlist is None:
        allowlist = load_allowlist()
    return [a["name"] for a in allowlist if a.get("enabled", True)]


def validate_action_against_allowlist(
    action_name: str,
    report: Dict[str, Any],
    allowlist: Optional[List[Dict]] = None,
) -> Dict[str, Any]:
    if allowlist is None:
        allowlist = load_allowlist()

    allowed = is_action_allowed(action_name, allowlist)

    return {
        "action": action_name,
        "allowed": allowed,
        "report_id": report.get("id", "unknown"),
        "status": "approved" if allowed else "rejected_by_guardrail",
        "message": (
            f"Action '{action_name}' is allowed."
            if allowed
            else f"Action '{action_name}' is not in the allowlist and was rejected."
        ),
    }


ACTIONS_ENABLED_VAR = "ACTIONS_ENABLED"


def are_actions_enabled() -> bool:
    return os.getenv(ACTIONS_ENABLED_VAR, "false").lower() == "true"
