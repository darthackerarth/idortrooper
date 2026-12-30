"""IDORTrooper command-line interface."""

import argparse
import json
import logging
import sys
from pathlib import Path

from idor_hunter import __version__
from idor_hunter.capture import inspect_http
from idor_hunter.contract import MAX_FILE, parse_contract, parse_observations
from idor_hunter.demo import demo_data
from idor_hunter.evaluate import evaluate
from idor_hunter.files import InputError, load_json, read_text, write_report
from idor_hunter.report import render

LOG = logging.getLogger("idortrooper")


def build_parser() -> argparse.ArgumentParser:
    app = argparse.ArgumentParser(
        prog="idortrooper", description="IDORTrooper | Authorization regression"
    )
    app.add_argument("--version", action="version", version=f"IDORTrooper {__version__}")
    commands = app.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Evaluate existing test observations against a contract")
    run.add_argument("--contract", type=Path, required=True)
    run.add_argument("--observations", type=Path, required=True)
    run.add_argument(
        "--dry-run", action="store_true", help="Validate inputs and bindings without evaluation"
    )
    validate = commands.add_parser(
        "validate", help="Validate a contract before collecting observations"
    )
    validate.add_argument("contract", type=Path)
    demo = commands.add_parser(
        "demo", help="Run a synthetic authorization suite entirely in process"
    )
    capture = commands.add_parser("parse", help="Show sanitized metadata from a local HTTP capture")
    capture.add_argument("capture", type=Path)
    capture.add_argument(
        "--response", action="store_true", help="Inspect a response instead of a request"
    )
    for command in (run, demo):
        command.add_argument("--format", choices=("text", "json", "csv"), default="text")
        command.add_argument(
            "-o", "--output", type=Path, help="Atomically replace this report file"
        )
    for command in (run, demo, validate, capture):
        verbosity = command.add_mutually_exclusive_group()
        verbosity.add_argument(
            "-v", "--verbose", action="store_const", dest="level", const=logging.INFO
        )
        verbosity.add_argument("--debug", action="store_const", dest="level", const=logging.DEBUG)
        verbosity.add_argument(
            "-q", "--quiet", action="store_const", dest="level", const=logging.ERROR
        )
    return app


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=args.level or logging.WARNING, format="%(levelname)s %(message)s")
    try:
        if args.command == "parse":
            print(json.dumps(inspect_http(read_text(args.capture, MAX_FILE), args.response)))
            return 0
        if args.command == "demo":
            contract, observations = demo_data()
            inputs = []
        else:
            LOG.info("Reading the authorization contract")
            contract = parse_contract(load_json(args.contract, MAX_FILE))
            if args.command == "validate":
                print(f"Valid contract with {len(contract.cases)} case(s).")
                return 0
            LOG.info("Reading case-bound observations")
            observations = parse_observations(contract, load_json(args.observations, MAX_FILE))
            if args.dry_run:
                print(
                    f"Validated {len(contract.cases)} case(s) and {len(observations)} observation(s).",
                    file=sys.stderr,
                )
                return 3 if len(contract.cases) != len(observations) else 0
            inputs = [args.contract, args.observations]
        LOG.debug("Evaluating %d configured cases", len(contract.cases))
        result = evaluate(contract, observations)
        output = render(result, args.format)
        if args.output:
            write_report(args.output, output, inputs)
        elif args.level != logging.ERROR or args.format != "text":
            sys.stdout.write(output)
        if result["summary"]["fail"]:
            return 1
        return 3 if result["summary"]["inconclusive"] else 0
    except InputError as exc:
        LOG.error("%s", exc)
        return 2
    except (OSError, RuntimeError):
        LOG.error(
            "Unable to process the input or report. Check paths, permissions and document depth."
        )
        return 2
    except KeyboardInterrupt:
        return 130
