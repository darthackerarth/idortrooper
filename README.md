# IDORTrooper

> An authorization checkpoint for your test fleet.

IDORTrooper validates object-level authorization contracts in CI. Define the
accounts, roles, resources and actions your application test suite covers.
Supply their recorded outcomes as a local file and review exactly which cases
passed, failed or need fresh evidence. Evaluation runs offline.

## Install

Use Python 3.12 or newer. From a clone, create and activate an environment
before installing.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install .
```

In PowerShell, activate with `./.venv/Scripts/Activate.ps1`. The distribution
name is `idor-hunter`, and the executable is `idortrooper`. The module entry
point is `python -m idor_hunter`.

## Try the local lab

```sh
idortrooper demo
idortrooper validate examples/contract.json
idortrooper run --contract examples/contract.json --observations examples/observations.json --format json
```

The built-in demo evaluates a small access policy for a seeded flight plan
entirely in process. The checked-in JSON lab illustrates the contract used by
an application team and the observations exported by its own tests. Both use
synthetic data. Adapt them to a positive control and denied case in your
existing application tests. See the [contract and integration guide](docs/architecture.md).

## Reference

| Command | Purpose |
| --- | --- |
| `idortrooper --version` | Show the installed version |
| `idortrooper validate CONTRACT` | Validate the declared matrix and control references |
| `idortrooper run --contract FILE --observations FILE` | Evaluate recorded test observations against the matrix |
| `idortrooper demo` | Run the in-process example and report its outcomes |
| `idortrooper parse CAPTURE [--response]` | Summarize the method or status, HTTP version and body type of a local HTTP capture |

Run and demo accept `--format text|json|csv` and `-o/--output FILE`. Run accepts
`--dry-run` to validate files, case bindings and observation completeness
without evaluating statuses or JSON assertions. Per-command logging supports
`-v/--verbose`, `--debug` and `-q/--quiet`. Quiet mode suppresses default text
reports and preserves structured output. Use each subcommand's `--help` for
flag usage.

| Exit | Meaning |
| --- | --- |
| 0 | All evaluated cases passed, or validation succeeded |
| 1 | At least one case failed |
| 2 | Invalid input, arguments or file access error |
| 3 | Inconclusive results or missing observations in a dry run |
| 130 | Interrupted |

Use the JSON report to retain case aliases, status codes, assertion counts,
confidence and remediation suggestions. Reports omit captures, credentials,
response bodies and assertion values. Confidence describes the strength of
evidence for a contract outcome. Investigate the application policy, collector
and test fixture before drawing conclusions about a security flaw.

See [troubleshooting](docs/troubleshooting.md), the [roadmap](docs/roadmap.md)
and the [Reforge audit](docs/reforge.md).

## License and author

MIT. See [LICENSE](LICENSE). Original authorship is credited to the
idor-hunter contributors. The project is maintained by
[darthackerarth](https://github.com/darthackerarth).
