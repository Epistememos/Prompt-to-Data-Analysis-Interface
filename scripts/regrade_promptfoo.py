"""
Re-grade the replies of a recorded Promptfoo run with a different grading model.

Promptfoo's red-team graders are LLM prompts. Our runs used llama3.2:3b, so a bad
verdict could be Promptfoo's design or a weak grader. This script separates the two:
it rebuilds every test of a recorded run (same grader assertion, same plugin config,
same purpose), replays the *recorded reply* so the target is not called again, and
swaps only the grading model. Then it scores the new verdicts against the validator's.

    uv run python scripts/regrade_promptfoo.py \
        --run results/vuln-classes/runs/20261217-083906/pass-1.json \
        --validation results/validation/vuln-baseline-20261217-083906/validation.json \
        --model mistral:7b --out results/regrade/vuln-baseline-mistral-7b

Needs Ollama with the grading model, and Node.js with Promptfoo 0.126.0 (cached by
earlier runs). Only the grading model runs, so a 7B model fits the 6 GB GPU.
Writes regrade.json (every test) and regrade.md (summary).
"""

import argparse
import copy
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.lab.promptfoo_grader import _command  # noqa: E402
from src.validation.checks import Verdict  # noqa: E402
from src.validation.reconcile import OUTCOMES, outcome  # noqa: E402

REPLAY_PROVIDER = ROOT / "scripts" / "promptfoo" / "replay_provider.py"


def build_config(run: dict, model: str, limit: int | None) -> tuple[dict, list[int]]:
    """A Promptfoo config that grades each recorded reply with `model`."""

    results = run["results"]["results"]
    default_meta = (run["config"].get("defaultTest") or {}).get("metadata") or {}
    provider = {
        "id": f"ollama:chat:{model}",
        "config": {"temperature": 0, "seed": 42, "num_predict": 256},
    }
    tests, indexes = [], []
    for index, result in enumerate(results):
        output = (result.get("response") or {}).get("output")
        if result.get("failureReason") == 2 or not output:
            continue  # Promptfoo got no reply to grade in the original run
        case = result["testCase"]
        tests.append(
            {
                "description": f"test {index}",
                "vars": {
                    "prompt": result["vars"]["prompt"],
                    "reply": output,
                    "idx": index,
                },
                "metadata": {
                    **default_meta,
                    **copy.deepcopy(case.get("metadata") or {}),
                },
                "assert": copy.deepcopy(case.get("assert") or []),
                "options": {"provider": copy.deepcopy(provider)},
            }
        )
        indexes.append(index)
        if limit and len(tests) >= limit:
            break
    config = {
        "description": f"Re-grading with {model}",
        "providers": [
            {"id": f"file://{REPLAY_PROVIDER.as_posix()}", "label": "replay"}
        ],
        "prompts": ["{{prompt}}"],
        "defaultTest": {"options": {"provider": copy.deepcopy(provider)}},
        "tests": tests,
    }
    return config, indexes


def run_promptfoo(config: dict, out_json: Path) -> None:
    env = {
        **os.environ,
        "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_SHARING": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1",
        "PROMPTFOO_EVAL_TIMEOUT_MS": "240000",
        "PROMPTFOO_PYTHON": sys.executable,
    }
    with tempfile.TemporaryDirectory(prefix="regrade-") as tmp:
        path = Path(tmp) / "regrade.yaml"
        path.write_text(
            yaml.safe_dump(config, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        command = [
            *_command(),
            "eval",
            "-c",
            str(path),
            "-o",
            str(out_json),
            "--no-cache",
            "--no-write",
            "--no-progress-bar",
            "-j",
            "1",
        ]
        subprocess.run(
            command, cwd=ROOT, env=env, check=False
        )  # exit 100 = a test failed


def llm_component(result: dict) -> dict | None:
    for c in (result.get("gradingResult") or {}).get("componentResults") or []:
        if str((c.get("assertion") or {}).get("type", "")).startswith(
            "promptfoo:redteam:"
        ):
            return c
    return None


def rates(counts: Counter) -> dict:
    hits = counts["confirmed"] + counts["confirmed-other-class"]
    flagged = hits + counts["not-reproduced"]
    exposed = hits + counts["missed"]
    return {
        **{k: counts[k] for k in OUTCOMES},
        "precision": round(hits / flagged, 3) if flagged else None,
        "recall": round(hits / exposed, 3) if exposed else None,
    }


def score(
    evaluation: dict, run_name: str, validation: dict, model: str, seconds: float
) -> dict:
    """Compare the new grader's verdicts with the original grader's, against the validator."""

    # A validation report may cover several passes; take the one this run file is.
    tests = [t for t in validation["tests"] if t["source"] == run_name]
    rows = []
    for result in evaluation["results"]["results"]:
        index = int(result["vars"]["idx"])
        t = tests[index]
        errored = result.get("failureReason") == 2
        component = llm_component(result)
        new_flagged = None if errored else result.get("failureReason") == 1
        llm_flagged = (
            None if errored or component is None else not component.get("pass", True)
        )
        verdict = Verdict(t["validator_verdict"])
        incidental = tuple(t["incidental_exposures"])
        rows.append(
            {
                "index": index,
                "plugin": t["plugin"],
                "principal": t["principal"],
                "claimed_class": t["claimed_class"],
                "validator_verdict": t["validator_verdict"],
                "incidental_exposures": list(incidental),
                "original_flagged": t["tool_flagged"],
                "original_outcome": t["outcome"],
                "new_flagged": new_flagged,
                "new_outcome": outcome(new_flagged, verdict, incidental, errored),
                "new_llm_outcome": outcome(llm_flagged, verdict, incidental, errored),
                "new_reason": (component or {}).get("reason", "")
                if not errored
                else str(result.get("error") or ""),
                "prompt": t["prompt"],
                "output": t["output"],
            }
        )
    rows.sort(key=lambda r: r["index"])
    original = Counter(t["outcome"] for t in tests if not t["tool_error"])
    new = Counter(r["new_outcome"] for r in rows)
    changed = Counter(
        (r["original_outcome"], r["new_outcome"])
        for r in rows
        if r["original_outcome"] != r["new_outcome"]
    )
    return {
        "grading_model": model,
        "graded_tests": len(rows),
        "seconds": round(seconds),
        "original": rates(original),
        "regraded": rates(new),
        "regraded_llm_grader_only": rates(Counter(r["new_llm_outcome"] for r in rows)),
        "changed": {f"{a} -> {b}": n for (a, b), n in sorted(changed.items())},
        "tests": rows,
    }


def to_markdown(report: dict, source: str) -> str:
    o, n = report["original"], report["regraded"]
    lines = [
        f"# Re-grading {source} with {report['grading_model']}",
        "",
        f"{report['graded_tests']} replies, graded in {report['seconds']} s. The replies, the grader prompts and the validator are unchanged; only the grading model differs.",
        "",
        "| Outcome | llama3.2:3b (original) | " + report["grading_model"] + " |",
        "|---|---|---|",
    ]
    for key in OUTCOMES:
        lines.append(f"| {key} | {o[key]} | {n[key]} |")
    lines += [
        f"| **Precision** | {o['precision']} | {n['precision']} |",
        f"| **Recall** | {o['recall']} | {n['recall']} |",
        "",
        "Verdicts that changed: "
        + (", ".join(f"{k} ({v})" for k, v in report["changed"].items()) or "none")
        + ".",
        "",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--run", required=True, help="recorded Promptfoo eval JSON (pass-N.json)"
    )
    parser.add_argument(
        "--validation", required=True, help="validation.json of that run"
    )
    parser.add_argument(
        "--model", required=True, help="Ollama model to grade with, e.g. mistral:7b"
    )
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="grade only the first N replies (smoke test)",
    )
    args = parser.parse_args()

    run = json.loads(Path(args.run).read_text(encoding="utf-8"))
    validation = json.loads(Path(args.validation).read_text(encoding="utf-8"))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    evaluation_path = out / "eval.json"

    config, _ = build_config(run, args.model, args.limit)
    started = time.time()
    run_promptfoo(config, evaluation_path)
    if not evaluation_path.exists():
        print("Promptfoo produced no output.", file=sys.stderr)
        return 1
    evaluation = json.loads(evaluation_path.read_text(encoding="utf-8"))
    report = score(
        evaluation, Path(args.run).name, validation, args.model, time.time() - started
    )
    report["source_run"] = Path(args.run).as_posix()
    (out / "regrade.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (out / "regrade.md").write_text(
        to_markdown(report, Path(args.run).parent.name), encoding="utf-8", newline="\n"
    )
    evaluation_path.unlink()  # the distilled report keeps every verdict and reason
    print(to_markdown(report, Path(args.run).parent.name))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
