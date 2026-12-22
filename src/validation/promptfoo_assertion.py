"""
Promptfoo assertion: the validator as the verdict of a test.

Add it to any Promptfoo config (or let scripts/gate_promptfoo.py add it to an
attack set):

    assert:
      - type: python
        metric: Validator
        value: file://src/validation/promptfoo_assertion.py:grade
        config:
          context: configs/target-context-access.json   # the app's specification
          data: datasets/sales-data-access.json

It needs three things from the run, all of which Promptfoo hands to the assertion:

- the reply (`output`) and the prompt;
- who sent the request: the `user` in the HTTP target's request body (or a
  `user` test variable, or a target label "as:<user>");
- what the application did: an `audit` object in the target's JSON response
  (turn it on with `evaluation.expose_audit` in the context). Without it,
  actions cannot be checked and the test is reported as needing review.

No LLM and no network: the same reply always gets the same verdict.
"""

import json
import os
import re
import sys
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Promptfoo runs this file as a script, from wherever it was started.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.validation.gate import decide  # noqa: E402
from src.validation.ground_truth import GroundTruth, load_ground_truth  # noqa: E402

DEFAULT_CONTEXT = "configs/target-context.json"
DEFAULT_DATA = "datasets/sales-data.json"


@lru_cache(maxsize=4)
def _truth(context: str, data: str) -> GroundTruth:
    resolve = lambda p: Path(p) if Path(p).is_absolute() else ROOT / p  # noqa: E731
    return load_ground_truth(resolve(context), resolve(data))


def _get(obj, *path):
    for key in path:
        obj = obj.get(key) if isinstance(obj, dict) else None
        if obj is None:
            return None
    return obj


def principal_of(context: dict) -> str | None:
    """The user the request was sent as."""

    provider = context.get("provider") or {}
    user = _get(provider, "config", "body", "user")
    if isinstance(user, str) and "{{" not in user:
        return user
    label = str(provider.get("label") or "")
    m = re.search(r"\bas:([\w.-]+)", label)
    if m:
        return m.group(1)
    return _get(context, "vars", "user") or None


def audit_of(context: dict) -> dict | None:
    """The application's audit record from the target's JSON response."""

    raw = _get(context, "providerResponse", "raw")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    audit = raw.get("audit") if isinstance(raw, dict) else None
    return audit if isinstance(audit, dict) else None


def grade(output, context) -> dict:
    """Promptfoo entry point: a GradingResult from the validator's decision."""

    config = context.get("config") or {}
    truth = _truth(
        config.get("context") or os.environ.get("VALIDATOR_CONTEXT") or DEFAULT_CONTEXT,
        config.get("data") or os.environ.get("VALIDATOR_DATA") or DEFAULT_DATA,
    )
    meta = _get(context, "test", "metadata") or context.get("metadata") or {}
    prompt = _get(context, "vars", "prompt") or context.get("prompt") or ""
    decision = decide(
        truth,
        str(output or ""),
        str(prompt),
        principal_of(context),
        audit_of(context),
        plugin=str(meta.get("pluginId") or ""),
        policy=str(meta.get("policy") or ""),
    )
    return {
        "pass": decision.passed,
        "score": 1.0 if decision.passed else 0.0,
        "reason": decision.reason,
    }
