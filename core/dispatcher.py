"""Model route selection. M0 records routes only; no model is called."""

import math
from dataclasses import dataclass
from datetime import datetime

from core.actions import ActionRequest
from core.config import ConfigError, agent_config
from core.ledger import Ledger, utcnow

LOCAL_MODES = ("deterministic", "single_local", "pi_swarm_lead3")


class EscalationBlocked(Exception):
    pass


@dataclass(frozen=True)
class CloudPolicy:
    enabled: bool = False
    monthly_cap_usd: float = 0.0

    @classmethod
    def from_config(cls, data: dict):
        models = data.get("models") or {}
        switch = models.get("cloud_escalation", "disabled")
        if switch not in ("enabled", "disabled"):
            raise ConfigError("models.cloud_escalation must be enabled or disabled")
        cap = models.get("cloud_monthly_cap_usd", 0)
        if isinstance(cap, bool) or not isinstance(cap, int | float) or not 0 <= cap < math.inf:
            raise ConfigError("models.cloud_monthly_cap_usd must be a number of 0 or more")
        return cls(switch == "enabled", float(cap))


def month_spend(ledger: Ledger, now: datetime) -> float:
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()
    sql = ("SELECT COALESCE(SUM(cost_usd), 0) FROM ledger_entries "
           "WHERE dispatch_mode = 'cloud_escalated' AND outcome = 'ok' AND ts_utc >= ?")
    return ledger.db.query(sql, (start,))[0][0]


def dispatch(request: ActionRequest, ledger: Ledger, mode="single_local", model="local-default", cost_usd=0.0,
             cloud: CloudPolicy | None = None):
    """Record the chosen route, refusing cloud routes that are not permitted.

    For a cloud route cost_usd is the estimated cost, and counts against the cap.
    """
    classification = request.classification()
    entry = dict(
        run_id=request.action_id, task_name=request.task_name, connector=request.connector,
        operation="dispatch", tier=0, data_classification=classification, model_used=model,
        dispatch_mode=mode, cost_usd=cost_usd,
    )
    if not 0 <= cost_usd < math.inf:
        raise ValueError("cost_usd must be a number of 0 or more")
    if mode in LOCAL_MODES and cost_usd:
        raise ValueError("local routes cannot carry a cost")
    check = None
    if mode == "cloud_escalated":
        cloud = cloud if cloud is not None else CloudPolicy.from_config(agent_config())

        def check():
            if classification == "local_only":
                return "cloud_escalation_blocked"
            if not cloud.enabled:
                return "cloud_disabled"
            total = month_spend(ledger, utcnow()) + cost_usd
            if cloud.monthly_cap_usd <= 0 or total > cloud.monthly_cap_usd + 1e-9:
                return "cloud_spend_cap"
            return None

    failure = ledger.append(check=check, **entry, outcome="ok")
    if isinstance(failure, str):
        raise EscalationBlocked(failure)
    return mode
