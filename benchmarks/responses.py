"""Measure local comparison of two synthetic responses."""

import argparse
import json
import platform
from statistics import median
from timeit import repeat

DATA = [{"id": i, "enabled": True} for i in range(100)]
BODIES = [{"data": DATA, "requestId": label} for label in ("left", "right")]


def original():
    # Set PYTHONPATH to the original checkout when selecting this mode.
    from idor_hunter.compare.similarity import compare_responses
    from idor_hunter.models.response import HttpResponse

    responses = tuple(
        HttpResponse(status_code=200, body=json.dumps(body), content_type="application/json")
        for body in BODIES
    )

    def run():
        assert compare_responses(*responses)["similarity"] >= 0.9

    return run


def current():
    from idor_hunter.contract import parse_contract, parse_observations
    from idor_hunter.evaluate import evaluate

    metadata = {"schema_version": 1, "suite": "benchmark", "revision": "1"}
    labels = ("left", "right")
    contract = parse_contract(
        {
            **metadata,
            "principals": dict.fromkeys(labels, "reader"),
            "resources": ["fleet"],
            "actions": ["read"],
            "cases": [
                {
                    "id": label,
                    "principal": label,
                    "resource": "fleet",
                    "action": "read",
                    "expect": "allow",
                    "statuses": [200],
                    "checks": [{"path": "/data", "operator": "equals", "value": DATA}],
                }
                for label in labels
            ],
        }
    )
    observations = parse_observations(
        contract,
        {
            **metadata,
            "observations": [
                {
                    "case": label,
                    "principal": label,
                    "resource": "fleet",
                    "action": "read",
                    "status": 200,
                    "json": body,
                }
                for label, body in zip(labels, BODIES, strict=True)
            ],
        },
    )

    def run():
        assert evaluate(contract, observations)["summary"]["pass"] == 2

    return run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", choices=("original", "current"))
    args = parser.parse_args()
    run = original() if args.revision == "original" else current()
    run()
    ms = median(repeat(run, number=100, repeat=7)) * 10
    print(f"{platform.python_version()} {platform.system()} {platform.machine()}")
    print(f"2 responses × 100 rows · 7 repeats of 100 · median {args.revision}={ms:.3f} ms")


if __name__ == "__main__":
    main()
