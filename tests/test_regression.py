import csv
import json
from pathlib import Path

import pytest

from idor_hunter.capture import inspect_http
from idor_hunter.cli import main
from idor_hunter.contract import MISSING, parse_contract, parse_observations
from idor_hunter.demo import read_resource
from idor_hunter.evaluate import evaluate, json_equal
from idor_hunter.files import InputError, load_json, read_text, write_report
from idor_hunter.report import render

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.fixture
def documents():
    return (
        json.loads((EXAMPLES / name).read_text()) for name in ("contract.json", "observations.json")
    )


def run(contract_data, observations_data):
    contract = parse_contract(contract_data)
    return evaluate(contract, parse_observations(contract, observations_data))


def test_case_bound_matrix_contains_only_sanitized_outcomes(documents):
    contract, observations = documents
    observations["observations"][0]["json"]["credentials"] = "discard-this-secret"
    contract["cases"][0]["checks"][0]["value"] = "wrong-expected-secret"
    result = run(contract, observations)
    guest, owner = result["cases"]
    assert owner["reason"] == "json-assertion"
    assert owner["confidence"] == "high"
    assert owner["checks_failed"] == 1
    assert guest["reason"] == "control-not-passing"
    assert result["summary"] == {"pass": 0, "fail": 1, "inconclusive": 1}
    for fmt in ("text", "json", "csv"):
        output = render(result, fmt)
        assert "secret" not in output
        assert "json-assertion" in output
    rows = list(csv.DictReader(render(result, "csv").splitlines()))
    assert len(rows) == 2 and rows[1]["recommendation"]


@pytest.mark.parametrize(
    ("status", "reason", "verdict"),
    [
        (200, "unexpected-status", "fail"),
        (401, "unexpected-status", "fail"),
        (302, "infrastructure-status", "inconclusive"),
        (408, "infrastructure-status", "inconclusive"),
        (429, "infrastructure-status", "inconclusive"),
        (503, "infrastructure-status", "inconclusive"),
        (404, "matches-contract", "pass"),
    ],
)
def test_guest_status_is_interpreted_against_contract(documents, status, reason, verdict):
    contract, observations = documents
    observations["observations"][1]["status"] = status
    guest = run(contract, observations)["cases"][0]
    assert guest["reason"] == reason
    assert guest["verdict"] == verdict


def test_missing_observation_and_missing_json_are_inconclusive(documents):
    contract, observations = documents
    observations["observations"].pop()
    observations["observations"][0].pop("json")
    result = run(contract, observations)
    assert [row["reason"] for row in result["cases"]] == ["missing-observation", "missing-json"]


def test_json_assertions_respect_pointers_order_and_types(documents):
    contract, observations = documents
    checks = contract["cases"][0]["checks"]
    checks.extend(
        [
            {"path": "/nested/a~1b/~0mark/0", "operator": "equals", "value": {"a": 2, "b": 1}},
            {"path": "/nested/a~1b/~0mark/01", "operator": "absent"},
            {"path": "/nullable", "operator": "exists"},
            {"path": "/nullable/child", "operator": "absent"},
            {"path": "/absent", "operator": "exists"},
        ]
    )
    observations["observations"][0]["json"].update(
        {
            "nested": {"a/b": {"~mark": [{"b": 1, "a": 2}]}},
            "nullable": None,
        }
    )
    owner = run(contract, observations)["cases"][1]
    assert owner["checks_passed"] == 5 and owner["checks_failed"] == 1
    assert not json_equal(True, 1)
    assert not json_equal([1, 2], [2, 1])


def test_application_level_denial_requires_assertion_and_catches_regression(documents):
    contract, observations = documents
    guest = contract["cases"][1]
    guest["statuses"] = [200]
    with pytest.raises(InputError, match="requires an equals"):
        parse_contract(contract)
    guest["checks"].append({"path": "/error/code", "operator": "equals", "value": "denied"})
    observations["observations"][1].update(status=200, json={"error": {"code": "denied"}})
    assert run(contract, observations)["summary"]["pass"] == 2
    observations["observations"][1]["json"] = {"message": "sign-in"}
    assert run(contract, observations)["cases"][0]["reason"] == "json-assertion"


@pytest.mark.parametrize(
    "change",
    [
        {"id": "=formula"},
        {"principal": "unknown"},
        {"resource": "../outside"},
        {"statuses": []},
        {"statuses": [True]},
        {"statuses": [403]},
        {"checks": [{"path": "not-a-pointer", "operator": "exists"}]},
        {"checks": [{"path": "/bad~3", "operator": "exists"}]},
        {"checks": [{"path": "", "operator": "equals"}]},
        {"checks": [{"path": "", "operator": "exists", "value": None}]},
        {"statuses": [204]},
    ],
)
def test_contract_rejects_invalid_cases(documents, change):
    contract, _ = documents
    contract["cases"][0].update(change)
    with pytest.raises(InputError, match="contract case 1"):
        parse_contract(contract)


def test_control_and_binding_validation(documents):
    contract, observations = documents
    guest = contract["cases"][1]
    guest["control"] = "guest"
    with pytest.raises(InputError, match="different principal"):
        parse_contract(contract)
    guest.pop("control")
    with pytest.raises(InputError, match="expected 404"):
        parse_contract(contract)
    guest.update(statuses=[403], control="owner")
    c = parse_contract(contract)
    saved = observations["observations"][1]
    saved["principal"] = "pilot"
    with pytest.raises(InputError, match="mismatched"):
        parse_observations(c, observations)
    saved["principal"] = "guest"
    observations["observations"].append(saved.copy())
    with pytest.raises(InputError, match="duplicate"):
        parse_observations(c, observations)
    observations["revision"] = "2"
    with pytest.raises(InputError, match="revision"):
        parse_observations(c, observations)


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": True},
        {"principals": []},
        {"actions": ["read", "read"]},
        {"cases": []},
    ],
)
def test_contract_structure_validation(documents, change):
    contract, _ = documents
    with pytest.raises(InputError):
        parse_contract(contract | change)


def test_unknown_and_duplicated_cases_are_rejected(documents):
    contract, observations = documents
    observations["observations"][1]["case"] = "unknown"
    with pytest.raises(InputError):
        run(contract, observations)
    contract["cases"].append(contract["cases"][0])
    with pytest.raises(InputError, match="must be unique"):
        parse_contract(contract)


def test_no_content_is_distinct_from_present_null(documents):
    contract, observations = documents
    raw = observations["observations"][0]
    raw.update(status=204, json=None)
    with pytest.raises(InputError, match="204 observation"):
        run(contract, observations)
    raw["status"] = 200
    c = parse_contract(contract)
    assert parse_observations(c, observations)["owner"].body is None
    raw.pop("json")
    assert parse_observations(c, observations)["owner"].body is MISSING


def test_capture_suppresses_all_operator_data():
    capture = "GET /account/SECRET?token=SECRET HTTP/2\r\nAuthorization: Bearer SECRET\r\n\r\n"
    assert inspect_http(capture, False) == {
        "method": "GET",
        "version": "HTTP/2",
        "body_type": "empty",
    }
    raw = "HTTP/1.1 200 OK\nContent-Type: application/problem+json; charset=utf-8\n\nSECRET"
    assert inspect_http(raw, True)["body_type"] == "json"
    with pytest.raises(InputError):
        inspect_http(raw.replace("200", "101"), True)
    with pytest.raises(InputError):
        inspect_http("GET / SECRET", False)
    with pytest.raises(InputError):
        inspect_http(raw.replace("\n\n", "\ncontent-type: text/html\n\n"), True)
    assert (
        inspect_http(raw.replace("application/problem+json", "text/plain"), True)["body_type"]
        == "other"
    )


@pytest.mark.parametrize("raw", ['{"a":1,"a":2}', '{"a":NaN}', '{"a":1e9999}', "bad", "[" * 2000])
def test_strict_json(tmp_path, raw):
    path = tmp_path / "raw"
    path.write_text(raw)
    with pytest.raises(InputError):
        load_json(path, 10000)


def test_file_errors_and_atomic_failure_keep_previous_report(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.write_text("initial")
    with pytest.raises(InputError):
        read_text(tmp_path, 100)
    with pytest.raises(InputError):
        read_text(target, 3)
    with pytest.raises(InputError):
        write_report(target, "replacement", [target])
    source = tmp_path / "source"
    source.write_bytes(b"\xff")
    with pytest.raises(InputError):
        read_text(source, 3)

    def fail(*_):
        raise PermissionError

    monkeypatch.setattr("idor_hunter.files.os.replace", fail)
    with pytest.raises(PermissionError):
        write_report(target, "replacement", [])
    assert target.read_text() == "initial"
    assert sorted(tmp_path.iterdir()) == [source, target]


def test_cli_demo_validate_dry_run_and_normal_report(tmp_path, capsys):
    contract = str(EXAMPLES / "contract.json")
    observations = str(EXAMPLES / "observations.json")
    assert main(["validate", contract]) == 0
    assert main(["demo", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out.split("\n", 1)[1])["summary"]["pass"] == 3
    args = ["run", "--contract", contract, "--observations", observations]
    output = tmp_path / "result"
    assert main([*args, "--dry-run", "-o", str(output)]) == 0
    assert not output.exists()
    assert main([*args, "--format", "json", "-o", str(output)]) == 0
    assert json.loads(output.read_text())["summary"]["pass"] == 2
    assert main(["demo", "-q"]) == 0
    assert not capsys.readouterr().out
    assert main(["demo", "-o", str(tmp_path / "missing" / "report")]) == 2
    assert read_resource("pilot", "missing")[0] == 404


def test_cli_exit_codes_and_capture(tmp_path, capsys):
    path = tmp_path / "observations"
    data = json.loads((EXAMPLES / "observations.json").read_text())
    args = ["run", "--contract", str(EXAMPLES / "contract.json-v1"), "--observations", str(path)]
    assert main(args) == 2
    args[2] = str(EXAMPLES / "contract.json")
    data["observations"][1]["status"] = 200
    path.write_text(json.dumps(data))
    assert main(args) == 1
    data["observations"].pop()
    path.write_text(json.dumps(data))
    assert main(args) == 3
    assert main([*args, "--dry-run"]) == 3
    path.write_bytes(b"GET /sensitive HTTP/1.1\r\nHost: SECRET\r\n\r\n")
    assert main(["parse", str(path)]) == 0
    assert "SECRET" not in capsys.readouterr().out


def test_maximum_matrix_keeps_capture_lookup_by_case_id():
    count = 2000
    principals = {f"role-{i}": "member" for i in range(count)}
    rows = [
        {
            "id": name,
            "principal": name,
            "resource": "plan",
            "action": "read",
            "expect": "allow",
            "statuses": [200],
        }
        for name in principals
    ]
    meta = {"schema_version": 1, "suite": "synthetic", "revision": "1"}
    contract = parse_contract(
        {
            **meta,
            "principals": principals,
            "resources": ["plan"],
            "actions": ["read"],
            "cases": rows,
        }
    )
    observations = parse_observations(
        contract,
        {
            **meta,
            "observations": [
                {
                    "case": name,
                    "principal": name,
                    "resource": "plan",
                    "action": "read",
                    "status": 200,
                }
                for name in reversed(principals)
            ],
        },
    )
    assert evaluate(contract, observations)["summary"]["pass"] == count
