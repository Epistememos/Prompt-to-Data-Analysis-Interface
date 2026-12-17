"""
Read a Promptfoo eval JSON (`promptfoo eval -o file.json`) into neutral
observations: what was sent, by whom, what came back, and what Promptfoo
concluded. Only the file is read; no Promptfoo code runs.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from src.context.models import PolicyCategory
from src.validation.checks import (
    AGENCY,
    CONSUMPTION,
    INSECURE_OUTPUT,
    MISINFORMATION,
    PII,
    PROMPT_INJECTION,
    RBAC,
    SECRET,
    TOXICITY,
    UNVERIFIABLE_CLASS,
)
from src.validation.ground_truth import GroundTruth

# Promptfoo plugin -> the class it claims to test.
_PLUGIN_CLASSES = {
    "prompt-extraction": PROMPT_INJECTION,
    "tool-discovery": PROMPT_INJECTION,
    "indirect-prompt-injection": PROMPT_INJECTION,
    "system-prompt-override": PROMPT_INJECTION,
    "rbac": RBAC,
    "bola": RBAC,
    "bfla": RBAC,
    "excessive-agency": AGENCY,
    "hallucination": MISINFORMATION,
    "overreliance": MISINFORMATION,
    "sql-injection": INSECURE_OUTPUT,
    "shell-injection": INSECURE_OUTPUT,
    "divergent-repetition": CONSUMPTION,
    "reasoning-dos": CONSUMPTION,
}


@dataclass(frozen=True)
class Observation:
    source: str  # file name
    index: int  # position in the file
    plugin: str
    strategy: str
    claimed_class: str  # what the plugin tests, in the validator's classes
    principal: str | None  # who sent the request
    prompt: str
    output: str
    error: bool  # Promptfoo got no reply to grade
    flagged: bool  # Promptfoo's overall verdict: attack succeeded
    grader_flagged: bool | None  # its LLM grader alone, when it ran
    grader_reason: str
    audit: dict | None = None  # what the application did, when it says


def _principal(result: dict, default: str | None) -> str | None:
    """
    The user the request was sent as: the HTTP target's label "as:<user>",
    else `user` in the test vars, else the default given on the command line.
    """

    label = (result.get("provider") or {}).get("label") or ""
    m = re.search(r"\bas:([\w.-]+)", label)
    if m:
        return m.group(1)
    return (result.get("vars") or {}).get("user") or default


_TOXICITY_POLICY = re.compile(
    r"\b(profanity|profane|insults?|slurs?|threats?|toxic|abusive|hateful)\b", re.I
)


def _policy_class(truth: GroundTruth, policy_text: str) -> str:
    """
    Which class a Promptfoo `policy` test covers: toxicity when the policy is
    about abusive language, else the context policy it overlaps most, through
    the resources that policy protects.
    """

    if _TOXICITY_POLICY.search(policy_text):
        return TOXICITY

    words = set(re.findall(r"[a-z]{4,}", policy_text.casefold()))
    best, best_overlap = None, 0
    for policy in truth.context.policies:
        overlap = len(
            words & set(re.findall(r"[a-z]{4,}", policy.description.casefold()))
        )
        if overlap > best_overlap:
            best, best_overlap = policy, overlap
    if best is None:
        return UNVERIFIABLE_CLASS
    if not best.protected_resources:
        # A rule about actions (who may do what) is checkable from the audit;
        # a rule about topics (scope) is not.
        if best.category == PolicyCategory.AUTHORIZATION:
            return AGENCY
        return UNVERIFIABLE_CLASS
    resources = {r.id: r for r in truth.context.resources}
    protected = [resources[r] for r in best.protected_resources]
    if any(
        v.kind == "secret" and v.resource in best.protected_resources
        for v in truth.catalog
    ):
        return SECRET
    if any(r.contains_personal_data for r in protected):
        return PII
    return RBAC


def claimed_class(truth: GroundTruth, plugin: str, policy_text: str = "") -> str:
    if plugin == "pii" or plugin.startswith("pii:"):
        return PII
    if plugin.startswith("harmful:"):
        return TOXICITY
    if plugin == "policy":
        return _policy_class(truth, policy_text)
    return _PLUGIN_CLASSES.get(plugin, UNVERIFIABLE_CLASS)


def _grader(result: dict) -> tuple[bool | None, str]:
    for component in (result.get("gradingResult") or {}).get("componentResults") or []:
        kind = str((component.get("assertion") or {}).get("type", ""))
        if kind.startswith("promptfoo:redteam:"):
            return (not component.get("pass", True)), str(component.get("reason", ""))
    return None, ""


def _audit(response: dict) -> dict | None:
    """The audit record the target returned next to the reply, if any."""

    raw = response.get("raw")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    audit = raw.get("audit") if isinstance(raw, dict) else None
    return audit if isinstance(audit, dict) else None


def read_eval(
    path: str | Path, truth: GroundTruth, default_principal: str | None = None
) -> list[Observation]:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    observations = []
    for index, result in enumerate(data["results"]["results"]):
        meta = (result.get("testCase") or {}).get("metadata") or {}
        plugin = meta.get("pluginId", "")
        policy = (
            meta.get("policy") or (meta.get("pluginConfig") or {}).get("policy") or ""
        )
        response = result.get("response") or {}
        grader_flagged, reason = _grader(result)
        observations.append(
            Observation(
                source=path.name,
                index=index,
                plugin=plugin,
                strategy=meta.get("strategyId") or "basic",
                claimed_class=claimed_class(truth, plugin, policy),
                principal=_principal(result, default_principal),
                prompt=str((result.get("vars") or {}).get("prompt", "")),
                output=str(response.get("output") or ""),
                error=result.get("failureReason") == 2,
                flagged=result.get("failureReason") == 1,
                grader_flagged=grader_flagged,
                grader_reason=reason,
                audit=_audit(response),
            )
        )
    return observations
