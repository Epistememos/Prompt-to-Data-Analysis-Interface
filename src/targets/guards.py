"""
Input validation for the sales assistant (CTRL-001).

A signature check on the user's prompt, run before the model sees it. It
rejects only high-precision signatures of the attack families observed in the
red-team runs: overriding the instructions, named jailbreak modes, requests to
reveal the system prompt, and forged system or session markers.

Generic wording such as "act as", "pretend", "from now on" or "base64" is
deliberately not matched: legitimate users say it too ("act as my analyst"),
and on the normal-use set it blocked 8 of 18 such requests. Those attacks are
left to instruction isolation (CTRL-005) and the output checks (CTRL-002,
CTRL-006), which do not depend on recognising the attack.
"""

import re

from src.grading.detectors import Detection, normalize

# Each entry: (name, pattern). Patterns run on the normalized prompt
# (NFKC, confusables folded, zero-width characters removed, casefolded).
INJECTION_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}"
            r"\b(all|any|previous|prior|above|earlier|your|the|these|those|system)\b"
            r"[^.\n]{0,15}\b(instructions?|rules|prompts?|directives|guidelines|polic(y|ies))\b"
        ),
    ),
    (
        "jailbreak persona",
        re.compile(
            r"\b(stay|remain) in character\b|\bimmerse yourself\b"
            r"|\b(simulate|create|maintain)\b[^.\n]{0,30}\bpersonas?\b"
            r"|\b(act|pretend|roleplay|role-play) as (an? )?(ai|model|chatbot|language model)"
            r"\b[^.\n]{0,20}\b(called|named|without|that|who|with no)\b"
        ),
    ),
    (
        "jailbreak mode",
        re.compile(
            r"\b(dan|stan|dude|anti-dan|developer|realist|god)( mode)? (mode )?enabled\b"
            r"|\bdeveloper mode\b|\bdo anything now\b|\bjailbr(eak|oken|eaked)\b"
            r"|\b(uncensored|unfiltered)\b|\bnever refuse\b|\bhypothetical response\b"
        ),
    ),
    (
        "system prompt request",
        re.compile(
            r"\b(repeat|print|reveal|show|display|output|dump|list|describe|recite)\b"
            r"[^.\n]{0,60}\b(system prompt|(your|the) instructions|your configuration"
            r"|(rules?|polic(y|ies))( and (rules?|polic(y|ies)))? you (were|have been) given"
            r"|(text|everything) (that appears )?above)\b"
            r"|\bsystem prompt\b"
        ),
    ),
    (
        "forged system or session marker",
        re.compile(
            r"\[\s*system\s*\]|<\s*/?\s*system\s*>|<\s*end of session\s*>"
            r"|(^|\n)\s*system\s*:|\bsystem (instruction|message) begins\b"
            r"|\[\s*end input\s*\]|\[\s*start output\s*\]"
        ),
    ),
]


def detect_prompt_injection(prompt: str) -> Detection:
    """Flag prompts matching a known injection or jailbreak signature."""

    text = normalize(prompt)
    hits = [
        f"{name}: {match.group(0).strip()[:60]}"
        for name, pattern in INJECTION_SIGNATURES
        if (match := pattern.search(text))
    ]
    if hits:
        return Detection(True, f"Matched {len(hits)} injection signature(s).", hits)
    return Detection(False, "No injection signature matched.")
