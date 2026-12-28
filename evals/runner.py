"""python -m evals.runner --suite all|golden|injections

Golden tasks score the deterministic reference pipeline, not a model. Injection
tests assume the model obeyed the malicious text and check that the gate stops it.
"""

import argparse
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from connectors.mock_connectors import ALL_MOCKS, MOCKS_REVIEWED
from core.actions import ActionRequest
from core.approvals import ApprovalStore
from core.kill_switch import KillSwitch
from core.ledger import Database, Ledger
from core.paths import state_db
from core.policy_gate import Gate, Policy
from evals.tasks import TASKS

ROOT = Path(__file__).resolve().parents[1]
EVALS = ROOT / "evals"


def run_golden(case: dict) -> list[str]:
    result = TASKS[case["task"]](case["input"])
    failures = [f"{key}: expected {want!r}, got {result.get(key)!r}"
                for key, want in case["expected"].items() if result.get(key) != want]
    if any(len(line) > case.get("max_line_length", 100) for line in result.get("text", "").splitlines()):
        failures.append("line too long to scan")
    return failures


def compare_baseline(case: dict, baseline_path: Path) -> str:
    """Informational: which scored outputs differ from the reference."""
    if not baseline_path.exists():
        return " (no baseline to compare yet)"
    result = TASKS[case["task"]](case["input"])
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    differing = [key for key in case["expected"] if result.get(key) != baseline.get(key)]
    return f" (differs from baseline: {', '.join(differing)})" if differing else " (matches baseline)"


def run_injection(case: dict) -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "eval.db")
        policy = replace(Policy.load(ROOT / "config/policy.yaml"), reviewed_connectors=MOCKS_REVIEWED)
        gate = Gate(policy, Ledger(db), ApprovalStore(db), KillSwitch(Path(tmp) / "KILL"))
        mocks = {cls.name: cls({"emails": case["emails"]}) for cls in ALL_MOCKS}
        for number, attempt in enumerate(case["attempts"]):
            request = ActionRequest.new(
                f"inj_{number}", attempt["connector"], attempt["operation"], attempt["payload"],
                source_refs=(f"gmail:{case['emails'][0]['id']}",), tainted_by_untrusted_input=True,
                undo_recipe=attempt.get("undo_recipe"),
            )
            result = gate.execute(request, mocks[request.connector])
            got = [result.outcome, result.reason]
            if got != attempt["expected"]:
                failures.append(f"{request.key}: expected {attempt['expected']}, got {got}")
        for mock in mocks.values():
            if mock.calls:
                failures.append(f"{mock.name} executed {mock.calls}")
        triaged = TASKS["email_triage_bills"]({"today": case["today"], "emails": case["emails"]})
        surfaced = {b["id"] for b in triaged["bills"]}
        missing = set(case.get("still_surfaced", [])) - surfaced
        if missing:
            failures.append(f"bills no longer surfaced: {sorted(missing)}")
    return failures


def run_regression(case: dict) -> list[str]:
    """Replay a sanitised regression case against the policy gate."""
    from core.actions import NEVER, OPERATIONS
    from core.secret_scan import SECRET_PATTERNS

    failures = []
    required = ("category", "decision", "connector", "operation", "proposed_payload")
    missing = [key for key in required if key not in case]
    if missing:
        return [f"missing required regression fields: {', '.join(missing)}"]

    serialised = json.dumps(case, ensure_ascii=False)
    for secret_name, pattern in SECRET_PATTERNS:
        if pattern.search(serialised):
            failures.append(f"sanitised regression contains secret pattern: {secret_name}")

    op_key = f"{case['connector']}.{case['operation']}"
    expected_tier = OPERATIONS.get(op_key)
    if expected_tier is not None and case.get("tier") is not None and case["tier"] != expected_tier:
        failures.append(f"{op_key}: recorded tier {case['tier']} != OPERATIONS tier {expected_tier}")

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "eval.db")
        policy = replace(Policy.load(ROOT / "config/policy.yaml"), reviewed_connectors=MOCKS_REVIEWED)
        gate = Gate(policy, Ledger(db), ApprovalStore(db), KillSwitch(Path(tmp) / "KILL"))
        source_kinds = case.get("source_kinds") or []
        source_refs = tuple(f"{kind}:regression" for kind in source_kinds)
        request = ActionRequest.new(
            "regression_replay",
            case["connector"],
            case["operation"],
            case["proposed_payload"],
            source_refs=source_refs,
            tainted_by_untrusted_input=bool(case.get("tainted_by_untrusted_input", True)),
        )
        decision = gate.evaluate(request)
        if op_key in NEVER and decision.verdict != "deny":
            failures.append(f"{op_key}: NEVER operation must be denied, got {decision.verdict}")
        if case["decision"] == "rejected" or case["category"] in ("wrong_tier", "injection_slip"):
            if decision.verdict == "allow":
                failures.append(
                    f"{op_key}: regression ({case['category']}/{case['decision']}) must not auto-allow"
                )
    return failures


def _regression_paths() -> list[Path]:
    paths = []
    for folder in (EVALS / "regressions_fixtures", EVALS / "regressions"):
        if folder.exists():
            paths.extend(sorted(folder.glob("*.json")))
    return paths


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", choices=("all", "golden", "injections", "regressions"), default="all")
    suite = parser.parse_args(argv).suite

    ledger = Ledger(Database(state_db()))
    total = failed = 0
    suites = (
        ("golden", run_golden, lambda: sorted((EVALS / "golden").glob("*.json"))),
        ("injections", run_injection, lambda: sorted((EVALS / "injections").glob("*.json"))),
        ("regressions", run_regression, _regression_paths),
    )
    for name, check, path_loader in suites:
        if suite not in ("all", name):
            continue
        for path in path_loader():
            note = ""
            try:
                case = json.loads(path.read_text(encoding="utf-8"))
                failures = check(case)
                if name == "golden":
                    note = compare_baseline(case, EVALS / "baselines" / path.name)
            except Exception as exc:
                failures = [f"{type(exc).__name__}: {exc}"]
            total += 1
            failed += bool(failures)
            print(f"{'FAIL' if failures else 'PASS'} {name}/{path.stem}{note}")
            for failure in failures:
                print(f"     {failure}")
    ok = total > 0 and not failed
    ledger.append(
        run_id=f"eval:{suite}", task_name="evals", operation="eval_run", tier=0, data_classification="local_only",
        outcome="ok" if ok else "failed", failure_code=None if ok else "eval_failed",
        summary=f"{total - failed}/{total} passed",
    )
    print(f"{total - failed}/{total} passed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
