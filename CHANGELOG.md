# Changelog

## 2.0.0

- Added explicit authorization matrices with versioned, case-bound observations.
- Added positive controls for expected 404 responses, typed JSON assertions,
  actionable sanitized outcomes and pipeline exit codes.
- Added local demo, JSON and CSV reports, input validation and offline CI examples.
- Replaced heuristic `analyze`, `detect` and `report` with `validate` and
  `run`. The `parse` command now emits sanitized metadata.
- Added automated quality checks, dependency audit, installation validation and
  wheel reproducibility checks.
