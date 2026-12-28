from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from connectors.mock_connectors import MOCKS_REVIEWED
from core.approvals import ApprovalStore
from core.config import load_yaml
from core.kill_switch import KillSwitch
from core.ledger import Database, Ledger
from core.policy_gate import Gate, Policy

ROOT = Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self, now=datetime(2027, 1, 11, 9, 0, tzinfo=UTC)):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        self.now += timedelta(**kwargs)


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("OFFLINE_TOKENATOR_STATE", str(tmp_path / "state"))
    return tmp_path / "state"


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "test.db")


@pytest.fixture
def ledger(db):
    return Ledger(db)


@pytest.fixture
def store(db, clock, tmp_path):
    return ApprovalStore(db, clock=clock, regressions_dir=tmp_path / "regressions")


@pytest.fixture
def switch(tmp_path):
    return KillSwitch(tmp_path / "KILL")


@pytest.fixture
def policy_data():
    return {**load_yaml(ROOT / "config/policy.yaml"), "reviewed_connectors": MOCKS_REVIEWED}


@pytest.fixture
def make_gate(ledger, store, switch, policy_data):
    def make(**overrides):
        return Gate(Policy.from_dict({**policy_data, **overrides}), ledger, store, switch)

    return make


@pytest.fixture
def gate(make_gate):
    return make_gate()
