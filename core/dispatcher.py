"""Model route selection. M0 records routes only; no model is called."""

from core.actions import ActionRequest
from core.ledger import Ledger

LOCAL_MODES = ("deterministic", "single_local", "pi_swarm_lead3")


class EscalationBlocked(Exception):
    pass


def dispatch(request: ActionRequest, ledger: Ledger, mode="single_local", model="local-default", cost_usd=0.0):
    """Record the chosen route, refusing cloud routes for local_only data."""
    classification = request.classification()
    entry = dict(
        run_id=request.action_id, task_name=request.task_name, connector=request.connector,
        operation="dispatch", tier=0, data_classification=classification, model_used=model,
        dispatch_mode=mode, cost_usd=cost_usd,
    )
    if mode == "cloud_escalated" and classification == "local_only":
        ledger.append(**entry, outcome="blocked", failure_code="cloud_escalation_blocked")
        raise EscalationBlocked("cloud_escalation_blocked")
    if mode in LOCAL_MODES and cost_usd:
        raise ValueError("local routes cannot carry a cost")
    ledger.append(**entry, outcome="ok")
    return mode
