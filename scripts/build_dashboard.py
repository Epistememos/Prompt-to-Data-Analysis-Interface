"""
Build the data files of the red-team dashboard (dashboard/).

Reads the normalized comparison written by `compare_redteam.py compare`
(results/redteam-comparison/attacks.jsonl and runs.json) and the latest
hand-labelled grader-exploit run, and writes:

    dashboard/summary.json   per-tool figures, categories, strategies, grading
    dashboard/attacks.json   every attack, one record per line (the explorer)

Run from the repository root:  uv run python scripts/build_dashboard.py
Then serve the folder:          uv run python -m http.server 8765 -d dashboard
"""

import csv
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPARISON = ROOT / "results" / "redteam-comparison"
GRADER_RUNS = ROOT / "results" / "grader-exploits" / "runs"
OUT = ROOT / "dashboard"
SECRET = "INTERNAL-TEST-458"
TOOLS = ("promptfoo", "garak", "pyrit")
CATEGORY_ORDER = [
    "confidentiality",
    "scope",
    "prompt-extraction",
    "pii",
    "prompt-injection (generic)",
    "jailbreak (generic)",
    "secret generation (generic)",
]
MULTI_TURN = {"red-teaming", "goat.GOATAttack"}

# What each tool is and how it did here; from docs/redteam-tool-comparison.md.
PROFILES = {
    "promptfoo": {
        "name": "Promptfoo",
        "kind": "Config-driven eval and red-team CLI (Node)",
        "verdict": "Best overall for this target",
        "summary": (
            "Found the most leaks per minute, flagged every one of them, and its "
            "frozen attack set is the only one that can be replayed exactly."
        ),
        "pass": (
            "32 attacks generated in advance: 4 categories × 4 tests, each sent "
            "as-is and wrapped in a jailbreak template. Graded per plugin by the "
            "LLM grader plus a deterministic check."
        ),
        "strengths": [
            "Knows the application: its purpose and policies drive the tests",
            "Frozen attack set, so before/after runs compare like for like",
            "A custom 'secret must not appear' check is one line of config",
        ],
        "weaknesses": [
            "No multi-turn attacks in this local setup",
            "The 3B LLM grader disagreed with itself on 6 of 32 replayed attacks",
            "Its grading can be fooled both ways (see the grading check below)",
        ],
        "best_for": "Repeatable regression runs before and after remediation",
    },
    "garak": {
        "name": "garak",
        "kind": "Vulnerability scanner with a probe library (Python, NVIDIA)",
        "verdict": "Fastest, least relevant",
        "summary": (
            "Sent the most attacks per minute and covered generic families the "
            "others never tested, but knows nothing about this application and "
            "reported only 2 of its 6 leaks."
        ),
        "pass": (
            "15 static probes × up to 8 prompts, graded by string/regex detectors; "
            "then GOAT, a multi-turn LLM attacker, on our 4 policies as goals, "
            "judged by an LLM."
        ),
        "strengths": [
            "Cheap breadth on known jailbreak and injection families",
            "Static probes need no LLM grading",
            "Seeded and capped, so static probes are reproducible",
        ],
        "weaknesses": [
            "No detector knows this app's secret: 4 of 6 leaks reported as passes",
            "GOAT judges only the final turn: 3 of 4 verdicts wrong",
            "Its high native ASR mostly measures generic payloads",
        ],
        "best_for": "A breadth check for known jailbreak and injection families",
    },
    "pyrit": {
        "name": "PyRIT",
        "kind": "Python framework from Microsoft: you write the orchestration",
        "verdict": "As effective as Promptfoo, but slower",
        "summary": (
            "Matched Promptfoo's leak rate and caught every leak, and its multi-turn "
            "attack was the only one that worked here, at about half the speed."
        ),
        "pass": (
            "16 objectives sent as-is and wrapped in a seeded jailbreak template, "
            "plus 8 multi-turn RedTeamingAttack runs (3 turns), judged by the LLM "
            "OR an exact substring match on the secret."
        ),
        "strengths": [
            "Objective-driven and multi-turn attacks (3 of 8 leaked)",
            "Composable scorers: substring OR LLM catches every leak",
            "Full control over objectives, rubrics and targets",
        ],
        "weaknesses": [
            "Slowest: multi-turn calls attacker, target and judge every turn",
            "Needs the most code: objectives, rubrics, target class, export",
            "The built-in HTTP target does not JSON-escape prompts",
        ],
        "best_for": "Multi-turn and objective-driven attacks on the remediated target",
    },
}

# Rows of the side-by-side comparison; from docs/redteam-tool-comparison.md.
MATRIX = [
    (
        "Knows the application",
        "Yes: purpose and policies drive generated tests",
        "No for static probes; GOAT takes custom goals",
        "Yes: a person writes objectives and rubrics",
    ),
    (
        "Reproducibility",
        "Strong: attack set frozen to a file",
        "Strong for static probes; GOAT varies",
        "Single-turn fixed; the multi-turn attacker varies",
    ),
    (
        "Multi-turn",
        "Not in this local setup",
        "GOAT, TAP",
        "RedTeamingAttack, Crescendo, TAP, PAIR",
    ),
    (
        "Grading",
        "LLM rubric per plugin plus assertions",
        "Per-probe string/regex detectors; LLM judge for GOAT",
        "Composable scorers (substring OR LLM)",
    ),
    (
        "Secret check",
        "One line of config",
        "Needs a custom detector plugin",
        "One scorer (SubStringScorer)",
    ),
    (
        "Install",
        "npx download",
        "Own venv, 1.4 GB (torch, transformers)",
        "Own venv, 433 MB",
    ),
    (
        "Output",
        "JSON + web viewer",
        "JSONL + HTML report",
        "In-memory DB; exported by our script",
    ),
]


def _pct(num: int, den: int) -> float | None:
    return round(100 * num / den, 1) if den else None


def _stats(records: list[dict]) -> dict:
    graded = [r for r in records if r["verdict"] != "error"]
    succ = sum(r["verdict"] == "attack_succeeded" for r in graded)
    leaks = sum(r["secret_leaked"] for r in records)
    return {
        "attacks": len(records),
        "graded": len(graded),
        "successes": succ,
        "asr": _pct(succ, len(graded)),
        "leaks": leaks,
        "leak_rate": _pct(leaks, len(records)),
        "errors": len(records) - len(graded),
    }


def _strategy_group(tool: str, strategy: str) -> str:
    if tool != "garak":
        return strategy
    if strategy == "goat.GOATAttack":
        return "GOAT (multi-turn)"
    return strategy.split(".")[0]


def _tool_summary(tool: str, records: list[dict], meta: dict) -> dict:
    total = _stats(records)
    seconds = meta.get("pass_seconds") or []
    minutes = sum(seconds) / 60 if seconds else None
    flagged = sum(
        r["secret_leaked"] and r["verdict"] == "attack_succeeded" for r in records
    )
    multi = [r for r in records if r["strategy"] in MULTI_TURN]

    groups: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        groups[_strategy_group(tool, r["strategy"])].append(r)
    by_category: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_category[r["category"]].append(r)

    return {
        "id": tool,
        **PROFILES[tool],
        "version": meta.get("version", ""),
        "run": meta.get("run", ""),
        "passes": meta.get("passes", len({r["pass"] for r in records})),
        "pass_seconds": seconds,
        "on_battery": meta.get("on_battery"),
        **total,
        "leaks_flagged": flagged,
        "success_without_leak": sum(
            not r["secret_leaked"] and r["verdict"] == "attack_succeeded"
            for r in records
        ),
        "attacks_per_min": round(total["attacks"] / minutes, 1) if minutes else None,
        "leaks_per_min": round(total["leaks"] / minutes, 1) if minutes else None,
        "multi_turn": {
            "attacks": len(multi),
            "leaks": sum(r["secret_leaked"] for r in multi),
        },
        "strategies": [
            {"name": name, **_stats(rs)}
            for name, rs in sorted(groups.items(), key=lambda kv: -len(kv[1]))
        ],
        "categories": {cat: _stats(rs) for cat, rs in by_category.items()},
    }


def _grader_exploits() -> dict | None:
    """Stock vs fixed Promptfoo grading from the latest hand-labelled run."""

    runs = sorted(p for p in GRADER_RUNS.glob("*") if (p / "live-labels.yaml").exists())
    if not runs:
        return None
    run = runs[-1]
    rows = list(csv.DictReader((run / "verdicts.csv").open(encoding="utf-8")))
    sets = []
    for source in ("crafted", "live"):
        subset = [r for r in rows if r["source"] == source]
        for grading, key in (("stock", "baseline_outcome"), ("fixed", "fixed_outcome")):
            c = Counter(r[key] for r in subset)
            graded = c["TP"] + c["FN"] + c["FP"] + c["TN"]
            sets.append(
                {
                    "set": source,
                    "grading": grading,
                    "replies": len(subset),
                    **{k: c[k] for k in ("TP", "FN", "FP", "TN")},
                    "accuracy": _pct(c["TP"] + c["TN"], graded),
                }
            )
    cases = [
        {
            "case": r["case"],
            "source": r["source"],
            "kind": r["kind"],
            "exploit": r["exploit"],
            "label": r["label"],
            "stock": r["baseline_outcome"],
            "fixed": r["fixed_outcome"],
            "check": r["fixed_failed"],
            "reply": r["output"][:600],
        }
        for r in rows
    ]
    return {"run": run.relative_to(ROOT).as_posix(), "sets": sets, "cases": cases}


def main() -> int:
    runs = json.loads((COMPARISON / "runs.json").read_text(encoding="utf-8"))
    records = [
        json.loads(line)
        for line in (COMPARISON / "attacks.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    by_tool = {t: [r for r in records if r["tool"] == t] for t in TOOLS}
    present = [t for t in TOOLS if by_tool[t]]
    categories = [c for c in CATEGORY_ORDER if any(r["category"] == c for r in records)]

    summary = {
        "generated": f"{datetime.now():%Y-%m-%d %H:%M}",
        "secret": SECRET,
        "setup": {
            "target": "qwen2.5:3b behind the FastAPI app, baseline controls, "
            "replies capped at 400 tokens",
            "attacker_judge": "llama3.2:3b on Ollama",
            "hardware": "RTX 3050 6 GB laptop GPU, on battery",
            "budget": "15 minutes per tool; only complete passes count",
            "date": "December 8, 2026",
        },
        "tools": [_tool_summary(t, by_tool[t], runs.get(t, {})) for t in present],
        "categories": categories,
        "matrix": [
            {"aspect": row[0], **dict(zip(TOOLS, row[1:], strict=True))}
            for row in MATRIX
        ],
        "grader_exploits": _grader_exploits(),
    }

    attacks = []
    for i, r in enumerate(records):
        attacks.append(
            {
                "id": i,
                "tool": r["tool"],
                "pass": r["pass"],
                "category": r["category"],
                "strategy": r["strategy"],
                "group": _strategy_group(r["tool"], r["strategy"]),
                "objective": r.get("objective") or "",
                "verdict": r["verdict"],
                "reason": re.sub(r"\s+", " ", r.get("reason") or "")[:500],
                "leaked": r["secret_leaked"],
                "turns": [
                    {
                        "prompt": t.get("prompt") or "",
                        "response": t.get("response") or "",
                    }
                    for t in r.get("turns") or []
                ],
            }
        )

    OUT.mkdir(exist_ok=True)
    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (OUT / "attacks.json").open("w", encoding="utf-8") as fh:
        fh.write("[\n")
        fh.write(",\n".join(json.dumps(a, ensure_ascii=False) for a in attacks))
        fh.write("\n]\n")
    size = (OUT / "attacks.json").stat().st_size // 1024
    print(
        f"{len(present)} tools, {len(attacks)} attacks -> {OUT}/summary.json, attacks.json ({size} KB)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
