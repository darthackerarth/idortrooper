"""Validate explicit principal, resource, and action contracts."""

import re
from dataclasses import dataclass

from idor_hunter.files import InputError, fields, items, one_of

MAX_CASES = 2000
MAX_FILE = 8 * 1024 * 1024
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_POINTER_ESCAPE = re.compile(r"~(?![01])")
DENIAL_CODES = {401, 403, 404}
MISSING = object()


@dataclass(frozen=True, slots=True)
class Check:
    pointer: tuple[str, ...]
    operator: str
    value: object


@dataclass(frozen=True, slots=True)
class Binding:
    principal: str
    resource: str
    action: str


@dataclass(frozen=True, slots=True)
class Case:
    name: str
    binding: Binding
    outcome: str
    statuses: frozenset[int]
    checks: tuple[Check, ...]
    control: str | None


@dataclass(frozen=True, slots=True)
class Contract:
    suite: str
    revision: str
    principals: dict[str, str]
    resources: frozenset[str]
    actions: frozenset[str]
    cases: dict[str, Case]


def label(value: object) -> str:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise InputError("expected a short ASCII alias")
    return value


def pointer(value: object) -> tuple[str, ...]:
    if not isinstance(value, str) or len(value) > 512 or _POINTER_ESCAPE.search(value):
        raise InputError("invalid JSON Pointer")
    if value == "":
        return ()
    if not value.startswith("/") or value.count("/") > 24:
        raise InputError("invalid JSON Pointer")
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in value[1:].split("/"))


def http_status(value: object) -> int:
    if type(value) is not int or not 200 <= value <= 599:
        raise InputError("expected a final HTTP status")
    return value


def binding(data: dict) -> Binding:
    return Binding(label(data["principal"]), label(data["resource"]), label(data["action"]))


def parse_check(raw: object) -> Check:
    data = fields(raw, {"path", "operator"}, {"value"})
    operator = one_of(data["operator"], {"exists", "absent", "equals"})
    if (operator == "equals") != ("value" in data):
        raise InputError("exactly the equals operator requires a value")
    return Check(pointer(data["path"]), operator, data.get("value"))


def parse_case(raw: object) -> Case:
    data = fields(
        raw,
        {"id", "principal", "resource", "action", "expect", "statuses"},
        {"checks", "control"},
    )
    outcome = one_of(data["expect"], {"allow", "deny"})
    statuses = frozenset(map(http_status, items(data["statuses"], 12)))
    checks = tuple(map(parse_check, items(data.get("checks", []), 24)))
    control = label(data["control"]) if "control" in data else None
    if not statuses:
        raise InputError("each case must specify an expected status")
    successes = {status for status in statuses if 200 <= status < 300}
    if outcome == "allow" and (successes != statuses or control is not None):
        raise InputError("allow cases require 2xx statuses and cannot depend on controls")
    if outcome == "deny":
        if statuses - successes - DENIAL_CODES:
            raise InputError("deny cases support 401, 403, 404 or a checked 2xx denial")
        if successes and not any(check.operator == "equals" for check in checks):
            raise InputError("a 2xx denial requires an equals check")
        if 404 in statuses and control is None:
            raise InputError("an expected 404 requires a passing allow control")
    if 204 in statuses and checks:
        raise InputError("a 204 expectation cannot require JSON checks")
    return Case(label(data["id"]), binding(data), outcome, statuses, checks, control)


def version(data: dict) -> None:
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise InputError("unsupported schema version")


def aliases(raw: object) -> frozenset[str]:
    values = items(raw, MAX_CASES)
    result = frozenset(map(label, values))
    if not result or len(result) != len(values):
        raise InputError("aliases must be unique and non-empty")
    return result


def parse_contract(raw: object) -> Contract:
    data = fields(
        raw, {"schema_version", "suite", "revision", "principals", "resources", "actions", "cases"}
    )
    version(data)
    if not isinstance(data["principals"], dict) or not 1 <= len(data["principals"]) <= MAX_CASES:
        raise InputError("expected a bounded map of principal aliases to role aliases")
    principals = {label(name): label(role) for name, role in data["principals"].items()}
    resources = aliases(data["resources"])
    actions = aliases(data["actions"])
    cases: dict[str, Case] = {}
    bindings: set[Binding] = set()
    for index, entry in enumerate(items(data["cases"], MAX_CASES), start=1):
        try:
            case = parse_case(entry)
            b = case.binding
            if (
                b.principal not in principals
                or b.resource not in resources
                or b.action not in actions
            ):
                raise InputError("case references an undeclared alias")
            if case.name in cases or b in bindings:
                raise InputError("case ID and principal/resource/action combination must be unique")
        except InputError as exc:
            raise InputError(f"contract case {index}: {exc}") from exc
        cases[case.name] = case
        bindings.add(b)
    if not cases:
        raise InputError("include at least one case")
    for case in cases.values():
        if case.control is None:
            continue
        control = cases.get(case.control)
        if (
            control is None
            or control.outcome != "allow"
            or control.binding.principal == case.binding.principal
            or control.binding.resource != case.binding.resource
            or control.binding.action != case.binding.action
        ):
            raise InputError(
                "control must allow the same action and resource for a different principal"
            )
    return Contract(
        label(data["suite"]), label(data["revision"]), principals, resources, actions, cases
    )


@dataclass(frozen=True, slots=True)
class Observation:
    status: int
    body: object = MISSING


def parse_observations(contract: Contract, raw: object) -> dict[str, Observation]:
    data = fields(raw, {"schema_version", "suite", "revision", "observations"})
    version(data)
    if data["suite"] != contract.suite or data["revision"] != contract.revision:
        raise InputError("observations must match the contract suite and revision")
    result = {}
    for index, entry in enumerate(items(data["observations"], MAX_CASES), start=1):
        try:
            observation = fields(
                entry, {"case", "principal", "resource", "action", "status"}, {"json"}
            )
            name = label(observation["case"])
            case = contract.cases.get(name)
            if case is None or name in result or binding(observation) != case.binding:
                raise InputError(
                    "observation has an unknown, duplicate, or mismatched case binding"
                )
            status = http_status(observation["status"])
            if status == 204 and "json" in observation:
                raise InputError("a 204 observation cannot carry JSON")
            result[name] = Observation(status, observation.get("json", MISSING))
        except InputError as exc:
            raise InputError(f"observation {index}: {exc}") from exc
    return result
