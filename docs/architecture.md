# Architecture and authorization contracts

```mermaid
flowchart LR
  Contract[Declared test contract] --> Codec[Validate schema and case bindings]
  Harness[Application test harness] --> Observations[Local JSON observations]
  Observations --> Codec
  Codec --> Evaluate[Evaluate HTTP status and JSON assertions]
  Evaluate --> Controls[Check positive controls]
  Controls --> Report[Sanitized results and CI exit code]
  Demo[In-process synthetic policy] --> Codec
```

| Module | Responsibility |
| --- | --- |
| `cli.py` | CLI commands, progress logging and exit codes |
| `files.py` | Bounded UTF-8 reads, strict JSON and atomic file writes |
| `contract.py` | Schema validation, explicit case binding and control validation |
| `evaluate.py` | Status interpretation, typed JSON assertions and final verdicts |
| `capture.py` | Safe metadata inspection for a local raw HTTP file |
| `report.py` | Text, JSON and CSV representations |
| `demo.py` | A small in-process authorization policy used by the demo |

## Contract version 1

The contract has `schema_version: 1`, `suite`, `revision`, a `principals`
map from principal alias to role alias, the `resources` and `actions` alias
arrays and a `cases` array. Use short ASCII aliases from your test harness.
Keep credentials and sensitive resource identifiers in the harness. Update
the revision when the contract, fixture or binding changes.

Each case has `id`, `principal`, `resource`, `action`, `expect` and
`statuses`, with optional `checks` and `control`. The case ID and the
principal/resource/action combination must each be unique.

| Field | Interpretation |
| --- | --- |
| `expect: "allow"` | Accepts explicit final 2xx status codes |
| `expect: "deny"` | Accepts 401, 403, 404 or a 2xx with an application-level equals assertion |
| `checks` | List of assertions with `path` and `operator`. `equals` also takes a JSON `value` |
| `control` | ID of an allowed case for the same action and resource with a different principal. Required for an expected 404 |

The JSON Pointer in a check follows RFC 6901. Escape a slash as `~1` and a
tilde as `~0`. An empty pointer addresses the whole document. `exists`
accepts a present null. `absent` requires a missing path. `equals`
canonicalizes object key order while retaining array order and scalar types.
Select stable fields with precise paths to exclude volatile fields from the
assertion. A 204 response has no JSON.

## Observation version 1

The root contains `schema_version: 1`, the matching `suite` and
`revision`, and `observations`. Each row contains `case`, `principal`,
`resource`, `action`, `status` and an optional parsed `json` value.
An omitted JSON value represents a missing body. An explicit `null`
represents a valid JSON null.

Arrange for the application tests to export their own aliases and observed
status. Store the artifact in the application's private CI workspace. For JSON
assertions, supply only the fields needed by the contract and retain their
nested structure. Run IDORTrooper after collecting the observations and
preserve its sanitized report with the test job. The suite and revision
protect case association. Your harness is responsible for authenticity,
environment selection and test account setup.

Validation caps each input file at 8 MiB, the matrix at 2,000 cases and each
case at 24 checks. The evaluator indexes observations by case ID. Missing
cases, missing required JSON, redirects, timeouts, rate limiting, upstream
failures and nonpassing positive controls produce inconclusive results.
Unexpected application statuses yield medium-confidence contract failures.
Failed known JSON assertions yield high-confidence contract failures.
An expected rejection with a failing positive control remains inconclusive.
