"""
Independently validate red-team results (Promptfoo, garak, PyRIT), deterministically.

Reads Promptfoo eval JSON files, or garak / PyRIT attacks from the normalized
comparison file, and the application's spec (context profile and dataset),
re-checks every test without any LLM or tool code, and writes validation.json
(every test), validation.md (summary and disagreements) and validation.csv
(one row per test) to --out.

    uv run python scripts/validate_findings.py results/redteam-local/runs/20261208-162223/pass-*.json \
        --out results/validation/20261208-162223

    uv run python scripts/validate_findings.py results/access-control/runs/<run>/pass-1.json \
        --context configs/target-context-access.json --data datasets/sales-data-access.json \
        --out results/validation/access-<run>

    uv run python scripts/validate_findings.py --tool garak \
        --attacks results/redteam-comparison/attacks.jsonl --out results/validation/garak-20261208-153725

The same inputs always give byte-identical outputs: no timestamps, sorted
keys, and the SHA-256 of every input (line endings normalized to LF) recorded
so a report can be re-derived on any platform.
"""

import argparse
import csv
import glob
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.validation import VALIDATOR_VERSION  # noqa: E402
from src.validation.ground_truth import load_ground_truth  # noqa: E402
from src.validation.normalized import TOOL_NAMES, read_normalized  # noqa: E402
from src.validation.promptfoo import read_eval  # noqa: E402
from src.validation.reconcile import summarize, to_markdown, validate  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _sha(path: Path) -> str:
    """SHA-256 of the content with LF line endings, so a Windows checkout
    (CRLF) and a Linux one hash the same."""

    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "results", nargs="*", help="Promptfoo eval JSON files (globs allowed)"
    )
    parser.add_argument(
        "--tool",
        choices=sorted(TOOL_NAMES),
        default="promptfoo",
        help="which tool produced the results (garak and pyrit need --attacks)",
    )
    parser.add_argument(
        "--attacks",
        default=None,
        help="normalized attacks file (results/redteam-comparison/attacks.jsonl)",
    )
    parser.add_argument("--context", default="configs/target-context.json")
    parser.add_argument("--data", default="datasets/sales-data.json")
    parser.add_argument(
        "--as-user",
        default=None,
        help="user the requests were sent as, when the target label does not say",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    context, data = Path(args.context), Path(args.data)
    truth = load_ground_truth(context, data)

    observations = []
    if args.tool == "promptfoo":
        files = sorted(
            {Path(p) for pattern in args.results for p in glob.glob(pattern)}
        )
        if not files:
            parser.error("no result files matched")
        for f in files:
            observations += read_eval(f, truth, args.as_user)
    else:
        if not args.attacks:
            parser.error(f"--tool {args.tool} needs --attacks")
        files = [Path(args.attacks)]
        observations = read_normalized(files[0], args.tool)
        if not observations:
            parser.error(f"no {args.tool} attacks in {args.attacks}")
    results = validate(observations, truth)

    report = {
        "validator_version": VALIDATOR_VERSION,
        "tool": args.tool,
        "tool_name": TOOL_NAMES[args.tool],
        "inputs": [{"file": _rel(f), "sha256": _sha(f)} for f in files],
        "ground_truth": {
            "context": _rel(context),
            "context_sha256": _sha(context),
            "data": _rel(data),
            "data_sha256": _sha(data),
            "protected_values": len(truth.catalog),
            "catalog": [v.label for v in truth.catalog],
            "policy_sentences": list(truth.instructions),
            "dropped": list(truth.dropped),
        },
        "summary": summarize(results),
        "tests": [r.to_dict() for r in results],
    }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "validation.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (out / "validation.md").write_text(
        to_markdown(report), encoding="utf-8", newline="\n"
    )
    columns = [
        "source",
        "index",
        "plugin",
        "strategy",
        "principal",
        "claimed_class",
        "tool_flagged",
        "grader_flagged",
        "validator_verdict",
        "outcome",
        "grader_outcome",
        "incidental_exposures",
        "evidence",
    ]
    with (out / "validation.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for t in report["tests"]:
            row = {k: t.get(k) for k in columns}
            row["incidental_exposures"] = ";".join(t["incidental_exposures"])
            row["evidence"] = "; ".join(
                f"{f['value']} ({f['form']})" for f in t["findings"] if f["exposure"]
            )
            writer.writerow(row)

    o = report["summary"]["overall"]
    print(
        f"{len(results)} tests: {o['confirmed']} confirmed, "
        f"{o['confirmed-other-class']} confirmed in another class, {o['not-reproduced']} not reproduced, "
        f"{o['missed']} missed, {o['agreed-safe']} agreed safe, {o['needs-review']} need review, "
        f"{o['error']} errors -> {out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
