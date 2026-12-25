import pytest

from core.actions import ActionRequest
from core.dispatcher import CloudPolicy, EscalationBlocked, dispatch


def request(connector, operation, classification="cloud_ok", refs=()):
    return ActionRequest.new("a", connector, operation, {}, data_classification=classification, source_refs=refs)


@pytest.mark.parametrize(
    "item",
    [
        request("gmail", "read", refs=("web:1",)),
        request("calendar", "list_events", refs=("calendar:family",)),
        request("browser", "fetch_url", refs=("vault:x",)),
        request("browser", "fetch_url", refs=("memory:personal/notes",)),
        request("browser", "fetch_url"),
        request("browser", "fetch_url", classification="local_only", refs=("web:1",)),
    ],
)
def test_local_only_data_never_reaches_cloud(ledger, item):
    with pytest.raises(EscalationBlocked):
        dispatch(item, ledger, mode="cloud_escalated", model="paid-model", cost_usd=1.0)
    entry = ledger.entries()[-1]
    assert (entry["outcome"], entry["failure_code"]) == ("blocked", "cloud_escalation_blocked")


def test_cloud_ok_data_records_model_and_cost(ledger):
    item = request("browser", "fetch_url", refs=("web:1",))
    cloud = CloudPolicy(enabled=True, monthly_cap_usd=1.0)
    dispatch(item, ledger, mode="cloud_escalated", model="paid-model", cost_usd=0.5, cloud=cloud)
    assert ledger.entries()[-1]["cost_usd"] == 0.5


def test_local_route_cannot_carry_cost(ledger):
    with pytest.raises(ValueError):
        dispatch(request("gmail", "read"), ledger, cost_usd=1.0)
