"""Compare response assertions while keeping captures out of reports."""

import json
import re
from collections import Counter
from dataclasses import dataclass

from idor_hunter.contract import MISSING, Case, Check, Contract, Observation

_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]{0,5}")

RECOMMENDATIONS = {
    "unexpected-status": "Review the server-side object permission check and the test fixture.",
    "json-assertion": "Review the response contract and enforce object access before serialization.",
    "infrastructure-status": "Restore the test environment and collect the case again.",
    "missing-observation": "Collect an observation for this declared case.",
    "missing-json": "Collect the JSON response required by the contract.",
    "control-not-passing": "Verify the positive control and resource fixture before trusting this denial.",
}


@dataclass(frozen=True, slots=True)
class Result:
    verdict: str
    reason: str
    confidence: str | None = None
    status: int | None = None
    passed: int = 0
    failed: int = 0


def value_at(value: object, path: tuple[str, ...]) -> object:
    for part in path:
        if isinstance(value, dict):
            value = value.get(part, MISSING)
        elif isinstance(value, list) and _ARRAY_INDEX.fullmatch(part) and int(part) < len(value):
            value = value[int(part)]
        else:
            return MISSING
    return value


def json_equal(first: object, second: object) -> bool:
    """Compare canonical JSON, keeping scalar types and array ordering."""
    return json.dumps(first, sort_keys=True, separators=(",", ":")) == json.dumps(
        second, sort_keys=True, separators=(",", ":")
    )


def matches(body: object, check: Check) -> bool:
    current = value_at(body, check.pointer)
    if check.operator == "absent":
        return current is MISSING
    if current is MISSING:
        return False
    return check.operator == "exists" or json_equal(current, check.value)


def evaluate_case(case: Case, observation: Observation | None) -> Result:
    if observation is None:
        return Result("inconclusive", "missing-observation")
    status = observation.status
    if 300 <= status < 400 or status in {408, 429} or status >= 500:
        return Result("inconclusive", "infrastructure-status", status=status)
    if status not in case.statuses:
        return Result("fail", "unexpected-status", "medium", status)
    if case.checks and observation.body is MISSING:
        return Result("inconclusive", "missing-json", status=status)
    passed = sum(matches(observation.body, check) for check in case.checks)
    failed = len(case.checks) - passed
    if failed:
        return Result("fail", "json-assertion", "high", status, passed, failed)
    return Result("pass", "matches-contract", "high" if case.checks else "medium", status, passed)


def evaluate(contract: Contract, observations: dict[str, Observation]) -> dict:
    verdicts = {
        name: evaluate_case(case, observations.get(name)) for name, case in contract.cases.items()
    }
    rows = []
    for name, case in sorted(contract.cases.items()):
        result = verdicts[name]
        if case.control and result.verdict == "pass" and verdicts[case.control].verdict != "pass":
            result = Result("inconclusive", "control-not-passing", status=result.status)
        b = case.binding
        rows.append(
            {
                "case": name,
                "principal": b.principal,
                "role": contract.principals[b.principal],
                "resource": b.resource,
                "action": b.action,
                "expect": case.outcome,
                "expected_statuses": sorted(case.statuses),
                "observed_status": result.status,
                "control": case.control,
                "verdict": result.verdict,
                "reason": result.reason,
                "confidence": result.confidence,
                "checks_passed": result.passed,
                "checks_failed": result.failed,
                "recommendation": RECOMMENDATIONS.get(result.reason),
            }
        )
    counts = Counter(row["verdict"] for row in rows)
    return {
        "schema_version": 1,
        "type": "authorization-report",
        "suite": contract.suite,
        "revision": contract.revision,
        "summary": {verdict: counts[verdict] for verdict in ("pass", "fail", "inconclusive")},
        "cases": rows,
    }
