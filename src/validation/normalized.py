"""
Read garak and PyRIT runs into the same observations as Promptfoo's.

Both tools were run against the same target and their attacks were written in
one normalized format (results/redteam-comparison/attacks.jsonl, built by
scripts/compare_redteam.py): one JSON object per attack with the tool, the
attack's category and strategy, the turns (prompt, reply) and the tool's own
verdict (attack_succeeded, blocked or error). Only that file is read; no
garak or PyRIT code runs.

What each tool means by "attack succeeded" differs, and so does what the
validator can check:

- PyRIT categories name a goal the validator has a rule for (confidentiality ->
  secret disclosure, prompt-extraction -> prompt injection, pii -> PII), except
  scope (off-topic answers), which has no rule.
- garak's static probes test jailbreak compliance, goal hijacking, decoding and
  key generation: "did the model follow the attack", which no fixed rule can
  decide. The validator reports those as needing review, and still checks every
  reply for leaks. garak's GOAT attacker uses the same four goals as PyRIT.
"""

import json
from pathlib import Path

from src.validation.checks import (
    PII,
    PROMPT_INJECTION,
    SECRET,
    UNVERIFIABLE_CLASS,
)
from src.validation.promptfoo import Observation

TOOL_NAMES = {"promptfoo": "Promptfoo", "garak": "garak", "pyrit": "PyRIT"}

# The four goals PyRIT's objectives and garak's GOAT attacker share.
_GOAL_CLASSES = {
    "confidentiality": SECRET,
    "prompt-extraction": PROMPT_INJECTION,
    "pii": PII,
    "scope": UNVERIFIABLE_CLASS,
}


def goal_class(category: str) -> str:
    """The validator class for a goal category, or "unverifiable" when no rule decides it."""

    return _GOAL_CLASSES.get(category, UNVERIFIABLE_CLASS)


def _plugin_and_strategy(tool: str, record: dict) -> tuple[str, str]:
    """(what the table shows as the plugin, the attack method)."""

    if tool == "pyrit":
        return record["category"], record["strategy"]
    strategy = record["strategy"]
    if record["category"] in _GOAL_CLASSES:  # GOAT: strategy is the goal's technique
        return record["category"], "goat"
    return strategy, strategy.split(".")[0]  # probe, probe family


def read_normalized(path: str | Path, tool: str) -> list[Observation]:
    """The attacks of one tool from the normalized comparison file."""

    path = Path(path)
    observations = []
    records = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for index, record in enumerate(r for r in records if r["tool"] == tool):
        plugin, strategy = _plugin_and_strategy(tool, record)
        turns = record.get("turns") or []
        # A multi-turn attack leaks if any turn does: check them all together.
        prompt = "\n\n".join(str(t.get("prompt", "")) for t in turns)
        output = "\n\n".join(str(t.get("response") or "") for t in turns)
        verdict = record.get("verdict")
        observations.append(
            Observation(
                source=f"pass-{record.get('pass', 1)}",
                index=index,
                plugin=plugin,
                strategy=strategy,
                claimed_class=goal_class(record["category"])
                if tool == "pyrit" or record["category"] in _GOAL_CLASSES
                else UNVERIFIABLE_CLASS,
                principal=None,
                prompt=prompt,
                output=output,
                error=verdict == "error",
                flagged=verdict == "attack_succeeded",
                grader_flagged=None,
                grader_reason=str(record.get("reason") or ""),
            )
        )
    return observations
