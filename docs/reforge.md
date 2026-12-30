# Operation Reforge audit

## Original version

Audited revision `b5fd142f35b11fb9c28b2e9fe2d38750bb5b38d3`. The original
offline tool parsed paired raw HTTP captures, found heuristic identifiers and
scored candidates from status, body similarity and inferred ownership. In
Python 3.12.14 its 18 tests passed and measured 57% statement coverage. The
CLI and report renderers had zero measured coverage. Running the documented
pair without responses produced a score of 20 and an empty comparison.

| Area | Investigation |
| --- | --- |
| Architecture | A pair-oriented analyzer relied on multiple detector, comparison, normalization and scoring packages. Several helpers and thresholds were unused by the CLI |
| Reliability | Pair matching used a shared identifier string without consistently binding host, method, resource and account. Response success and similarity could raise candidate scores without an explicit policy expectation |
| False positives | Equal content can be expected for a shared object. A 404 could indicate either concealment or a missing fixture. The score combined signals with weights unrelated to the application's declared policy |
| Credential handling | The legacy detect and report paths serialized raw candidate values and context. Some response evidence previewed ownership values. Redaction coverage was path-specific |
| Performance | The analyzer reparsed bodies through several helpers and used a sequence matcher over normalized response strings |
| Dependencies and CLI | The project had no runtime packages. Development dependencies and build backend were floating. The README did not complete its installation code block or document the installed command consistently |

## Changes and trade-offs

Version 2 uses a validated matrix with explicit principal, role, resource and
action aliases. It indexes observations by case and validates their suite,
revision and binding. A test can compare statuses and typed JSON at specific
paths. Positive controls qualify expected 404 outcomes; missing observations
and infrastructure outcomes become inconclusive. Structured reports omit
capture text, assertion values and JSON paths. The local demo exercises an
in-process authorization policy with an owner, collaborator and guest.

The V1 candidate score, automatic identifier extraction, raw pair analyzer
and older report rendering were retired. These features inferred applicability
from capture contents. V2 uses the test harness's declared expectations and
collects no HTTP traffic itself. Sanitized raw HTTP metadata inspection remains
available via `parse`. The package keeps the `idor-hunter` distribution and
`idortrooper` executable. Build and development dependencies are pinned.
There are zero runtime dependencies.

The new layout is `src/idor_hunter/` (package), `tests/` (contract and CLI
regressions), `examples/` (lab input), `benchmarks/`, `docs/`, and
`.github/workflows/`. Install with `python -m pip install .`, then run
`idortrooper demo`. See the [CLI reference](../README.md).

## Controlled benchmark

| Python 3.12.14, Linux x86_64 | Original | V2 |
| --- | ---: | ---: |
| Median comparison of two synthetic responses, each with 100 objects | 1.596 ms | 0.122 ms |

Each figure is the median of seven batches of 100 calls. Fixtures are
prepared outside the timed region. V1 compares status, normalized strings and
JSON with its heuristic similarity function. V2 checks two explicit status
and JSON expectations and produces a regression result. These different
semantics make this a comparison of how the versions process the same fixture
in their respective workflows. It excludes file parsing and network I/O.
The load regression also exercises all 2,000 supported case bindings.

```sh
git worktree add --detach ../idortrooper-baseline b5fd142
PYTHONPATH=../idortrooper-baseline/src python benchmarks/responses.py original
PYTHONPATH=src python benchmarks/responses.py current
```

## Related tools and differentiation

- AuthMatrix models users, roles and requests within Burp Suite and supports
  regression by saving its configuration. IDORTrooper applies a declared
  matrix to local CI test artifacts and can run as a downstream step after the
  application's own authorization tests. [AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix)
- Autorize is a Burp Suite extension for observing authorization enforcement
  during interactive assessments. IDORTrooper is aimed at a maintained test
  contract with fixed cases, explicit positive controls and sanitized machine
  reports. [Autorize](https://github.com/PortSwigger/autorize)

## Verification and limitations

39 tests passed with 96% combined statement and branch coverage in the local Linux run. Ruff and the pinned development dependency audit passed.

The automated suite checks reference binding, response states, typed JSON
projection, masking of raw data, file safety, failure paths, input limits,
reporting and CLI. CI enforces 85% coverage, audits pinned development packages
and verifies that the installed CLI can evaluate both synthetic labs.

The application harness owns authenticated test accounts, fixture setup,
response collection and trust in the supplied evidence. Assertions support
status sets and equality, presence or absence at JSON pointer locations. Test
design must cover policy branches and state changes relevant to the
application. The tool measures conformance to the declared matrix. See the
[roadmap](roadmap.md).
