"""LangGraph orchestration: planner -> investigator -> reporter."""

from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import StateGraph, END

from agents.planner import plan_event
from agents.investigator import investigate_event
from agents.reporter import write_report
from ingestion.parsers import NormalizedEvent
from ingestion.embedder import Embedder


class AgentState(TypedDict):
    events: List[NormalizedEvent]
    current_event: Optional[NormalizedEvent]
    plan: Optional[dict]
    investigation: Optional[dict]
    report: Optional[str]
    errors: List[str]


def planner_node(state: AgentState) -> dict:
    event = state.get("current_event")
    if not event:
        return {"errors": ["No current event to plan"]}
    try:
        plan = plan_event(event)
        return {"plan": plan}
    except Exception as e:
        return {"plan": {"should_investigate": False, "priority": "low", "reasoning": f"Error: {e}"}, "errors": [str(e)]}


def should_investigate(state: AgentState) -> str:
    plan = state.get("plan", {})
    if plan and plan.get("should_investigate", False):
        return "investigate"
    return "skip"


def investigator_node(state: AgentState) -> dict:
    event = state.get("current_event")
    embedder = state.get("_embedder")
    if not event:
        return {"errors": ["No current event to investigate"]}
    try:
        investigation = investigate_event(event, embedder=embedder)
        return {"investigation": investigation}
    except Exception as e:
        return {"investigation": {"verdict": "error", "confidence": 0.0, "evidence": str(e)}, "errors": [str(e)]}


def reporter_node(state: AgentState) -> dict:
    event = state.get("current_event")
    investigation = state.get("investigation")
    if not event or not investigation:
        return {"errors": ["Missing event or investigation for report"]}
    try:
        report = write_report(event, investigation)
        return {"report": report}
    except Exception as e:
        return {"report": f"## Error Generating Report\n\nFailed to generate report: {e}", "errors": [str(e)]}


def skip_node(state: AgentState) -> dict:
    event = state.get("current_event")
    report = (
        f"## Skipped Report\n\n"
        f"Event {event.event_type} from {event.source_ip} was triaged as low priority "
        f"and did not warrant investigation.\n\n"
        f"**Planner reasoning**: {state.get('plan', {}).get('reasoning', 'N/A')}"
    )
    return {"report": report, "investigation": {"verdict": "skipped", "confidence": 0.0}}


def build_graph(embedder: Optional[Embedder] = None):
    workflow = StateGraph(AgentState)

    workflow.add_node("planner", planner_node)
    workflow.add_node("investigator", investigator_node)
    workflow.add_node("reporter", reporter_node)
    workflow.add_node("skip", skip_node)

    workflow.set_entry_point("planner")
    workflow.add_conditional_edges(
        "planner",
        should_investigate,
        {"investigate": "investigator", "skip": "skip"},
    )
    workflow.add_edge("investigator", "reporter")
    workflow.add_edge("reporter", END)
    workflow.add_edge("skip", END)

    graph = workflow.compile()
    if embedder:
        graph.set_state_keys({"_embedder": embedder})
    return graph


def run_pipeline(event: NormalizedEvent, embedder: Optional[Embedder] = None) -> AgentState:
    graph = build_graph(embedder)
    initial_state: AgentState = {
        "events": [event],
        "current_event": event,
        "plan": None,
        "investigation": None,
        "report": None,
        "errors": [],
    }
    if embedder:
        initial_state["_embedder"] = embedder
    result = graph.invoke(initial_state)
    return result
