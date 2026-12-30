"""A network-free regression demo using a small in-process access policy."""

from idor_hunter.contract import parse_contract, parse_observations

CATALOG = {"flight-plan": {"owner": "pilot", "shared_with": "reader", "state": "ready"}}


def read_resource(principal: str, resource: str) -> tuple[int, dict]:
    record = CATALOG.get(resource)
    if record is None or principal not in {record["owner"], record["shared_with"]}:
        return 404, {"message": "not-found"}
    return 200, {"state": record["state"]}


def demo_data():
    cases = [
        {
            "id": "owner-read",
            "principal": "pilot",
            "expect": "allow",
            "statuses": [200],
            "checks": [{"path": "/state", "operator": "equals", "value": "ready"}],
        },
        {
            "id": "shared-read",
            "principal": "reader",
            "expect": "allow",
            "statuses": [200],
            "checks": [{"path": "/state", "operator": "exists"}],
        },
        {
            "id": "guest-read",
            "principal": "guest",
            "expect": "deny",
            "statuses": [404],
            "control": "owner-read",
            "checks": [{"path": "/state", "operator": "absent"}],
        },
    ]
    for case in cases:
        case.update(resource="flight-plan", action="read")
    meta = {"schema_version": 1, "suite": "hangar-demo", "revision": "1"}
    contract = parse_contract(
        {
            **meta,
            "principals": {"pilot": "owner", "reader": "collaborator", "guest": "guest"},
            "resources": ["flight-plan"],
            "actions": ["read"],
            "cases": cases,
        }
    )
    observations = []
    for case in contract.cases.values():
        b = case.binding
        status, body = read_resource(b.principal, b.resource)
        observations.append(
            {
                "case": case.name,
                "principal": b.principal,
                "resource": b.resource,
                "action": b.action,
                "status": status,
                "json": body,
            }
        )
    return contract, parse_observations(contract, {**meta, "observations": observations})
