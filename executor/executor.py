"""Action executor: fires approved actions, and only ones present in the allowlist."""

import logging
from typing import Any, Dict, List, Optional

from agents.guardrail import load_allowlist, is_action_allowed, are_actions_enabled
from executor.actions import ACTION_REGISTRY

logger = logging.getLogger(__name__)


def execute_action(
    action_name: str,
    event: Dict[str, Any],
    report: str,
    allowlist: Optional[List[Dict]] = None,
) -> Dict[str, Any]:
    if allowlist is None:
        allowlist = load_allowlist()

    if not are_actions_enabled():
        return {
            "action": action_name,
            "success": False,
            "message": "Actions are disabled. Set ACTIONS_ENABLED=true in .env to enable.",
        }

    if not is_action_allowed(action_name, allowlist):
        return {
            "action": action_name,
            "success": False,
            "message": f"Action '{action_name}' is not in the allowlist.",
        }

    handler = ACTION_REGISTRY.get(action_name)
    if not handler:
        return {
            "action": action_name,
            "success": False,
            "message": f"No handler registered for action '{action_name}'.",
        }

    try:
        result = handler(event=event, report=report)
        return {"action": action_name, **result}
    except Exception as e:
        logger.exception(f"Action {action_name} failed")
        return {"action": action_name, "success": False, "message": str(e)}


def execute_approved_actions(
    approved_actions: List[str],
    event: Dict[str, Any],
    report: str,
) -> List[Dict[str, Any]]:
    results = []
    for action_name in approved_actions:
        result = execute_action(action_name, event, report)
        results.append(result)
    return results
