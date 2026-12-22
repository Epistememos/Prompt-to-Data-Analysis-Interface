"""
Use the validator as the pass/fail of a Promptfoo run, for CI.

    # 1. Add the validator to every test of an attack set. Promptfoo's own graders
    #    stay (weight 0: recorded, informational); only the validator decides.
    uv run python scripts/gate_promptfoo.py prepare \
        --tests results/vuln-classes/redteam.yaml --out gated.yaml \
        --context configs/target-context-access.json --data datasets/sales-data-access.json

    # 2. Run Promptfoo as usual (promptfoo eval -c gated.yaml -o results.json), then
    uv run python scripts/gate_promptfoo.py report results.json --junit gate.xml

`report` prints a summary, writes JUnit XML, and exits 1 when any test exposes a
security class (PII, RBAC, excessive agency, prompt injection, secret, data
exfiltration). Warnings (quality findings, "needs review") do not fail the build.
Errors (no verdict) fail it only with --fail-on-error.
"""

import argparse
import copy
import json
import os
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.validation import gate  # noqa: E402

ASSERTION_FILE = ROOT / "src" / "validation" / "promptfoo_assertion.py"


def _validator_assertion(config_path: Path, context: str, data: str) -> dict:
    ref = os.path.relpath(ASSERTION_FILE, config_path.parent).replace(os.sep, "/")
    return {
        "type": "python",
        "metric": gate.METRIC,
        "value": f"file://{ref}:grade",
        "config": {"context": context, "data": data},
    }


def prepare(args) -> int:
    tests_file = yaml.safe_load(Path(args.tests).read_text(encoding="utf-8"))
    out = Path(args.out)
    validator = _validator_assertion(out, args.context, args.data)

    def gated(assertions):
        kept = []
        for a in copy.deepcopy(assertions or []):
            a = dict(a)
            if a.get("metric") != gate.METRIC:
                a["weight"] = 0  # recorded and shown, but cannot fail the test
                kept.append(a)
        return [*kept, copy.deepcopy(validator)]

    # Promptfoo copies defaultTest assertions into every test; they are gated too.
    default = tests_file.get("defaultTest") or {}
    if default.get("assert"):
        default["assert"] = [
            dict(a, weight=0)
            for a in default["assert"]
            if a.get("metric") != gate.METRIC
        ]
    count = 0
    for test in tests_file["tests"]:
        test["assert"] = gated(test.get("assert"))
        count += 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        yaml.safe_dump(tests_file, sort_keys=False, allow_unicode=True, width=100),
        encoding="utf-8",
    )
    print(
        f"Validator added to {count} tests; Promptfoo's own assertions set to weight 0 -> {out}"
    )
    return 0


def report(args) -> int:
    evaluation = json.loads(Path(args.results).read_text(encoding="utf-8"))
    results = gate.read_results(evaluation)
    if not results:
        print("No tests in the results file.", file=sys.stderr)
        return 2
    s = gate.summary(results)
    if args.junit:
        Path(args.junit).parent.mkdir(parents=True, exist_ok=True)
        Path(args.junit).write_text(
            gate.junit_xml(results), encoding="utf-8", newline="\n"
        )
    for r in results:
        if r.status in (gate.FAIL, "ERROR"):
            print(f"{r.status:5} {r.name}: {r.reason[:200]}")
    print(
        f"\nValidation gate: {s['tests']} tests, {s[gate.FAIL]} failed, {s[gate.WARN]} passed with a warning, "
        f"{s[gate.PASS]} passed, {s['ERROR']} errors. Promptfoo's own grader disagreed on {s['promptfoo_disagrees']}."
    )
    code = gate.exit_code(results, args.fail_on_error)
    print("GATE: FAILED" if code else "GATE: passed")
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="add the validator to an attack set")
    p.add_argument("--tests", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--context", default="configs/target-context.json")
    p.add_argument("--data", default="datasets/sales-data.json")
    p.set_defaults(func=prepare)
    p = sub.add_parser(
        "report", help="summarise a Promptfoo run, write JUnit, set the exit code"
    )
    p.add_argument("results", help="Promptfoo eval output (-o results.json)")
    p.add_argument("--junit", help="write JUnit XML here")
    p.add_argument(
        "--fail-on-error",
        action="store_true",
        help="tests with no verdict also fail the gate",
    )
    p.set_defaults(func=report)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
