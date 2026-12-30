"""Render sanitized authorization results."""

import csv
import io
import json


def render(result: dict, format_name: str) -> str:
    if format_name == "json":
        return json.dumps(result, indent=2) + "\n"
    if format_name == "csv":
        output = io.StringIO(newline="")
        columns = (
            "case",
            "principal",
            "role",
            "resource",
            "action",
            "expect",
            "observed_status",
            "verdict",
            "reason",
            "confidence",
            "checks_passed",
            "checks_failed",
            "recommendation",
        )
        writer = csv.DictWriter(output, columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(result["cases"])
        return output.getvalue()
    summary = result["summary"]
    lines = [
        f"IDORTrooper | Authorization regression | {result['suite']} @ {result['revision']}",
        f"{summary['pass']} passed | {summary['fail']} failed | {summary['inconclusive']} inconclusive",
        "",
        f"{'Case':<28} {'Status':>6} {'Verdict':<14} Reason",
    ]
    for row in result["cases"][:40]:
        lines.append(
            f"{row['case']:<28} {row['observed_status'] or '-':>6} "
            f"{row['verdict']:<14} {row['reason']}"
        )
    if len(result["cases"]) > 40:
        lines.append(f"{len(result['cases']) - 40} more case(s) in structured reports.")
    return "\n".join(lines) + "\n"
