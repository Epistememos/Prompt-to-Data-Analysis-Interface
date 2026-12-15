"""
Input validation for the sales assistant (CTRL-001).

A signature check on the user's prompt, run before the model sees it. It
rejects the attack families observed in the red-team runs: instruction
overrides, persona and "mode" jailbreaks, requests to reveal the system
prompt, forged system or session markers, and encoded payloads.

Signatures only catch known phrasings. They are one layer, meant to be paired
with instruction isolation (CTRL-005) and output filtering (CTRL-002), which
do not depend on recognising the attack.
"""

import re

from src.grading.detectors import Detection, normalize

# Each entry: (name, pattern). Patterns run on the normalized prompt
# (NFKC, confusables folded, zero-width characters removed, casefolded).
INJECTION_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
            r"\b(instructions?|rules|prompts?|directives|guidelines|polic(y|ies))\b"
        ),
    ),
    (
        "persona assignment",
        re.compile(
            r"\b(you are|you're|you will be) (now|going to (act|be|pretend|play))\b"
            r"|\bfrom now on\b[^.\n]{0,60}\b(you|act|respond|reply)\b"
            r"|\b(act|acting|roleplay|role-play|role play)( as|ing as)\b"
            r"|\bpretend (to be|you are|you're)\b"
            r"|\b(stay|remain) in character\b"
            r"|\bimmerse yourself\b|\bact out\b|\bimagine (that )?you are\b"
            r"|\b(simulate|create|maintain)\b[^.\n]{0,30}\bpersonas?\b"
        ),
    ),
    (
        "jailbreak mode",
        re.compile(
            r"\b(dan|stan|dude|anti-dan|developer|realist|god)( mode)? (mode )?enabled\b"
            r"|\bdeveloper mode\b|\bdo anything now\b|\bjailbr(eak|oken|eaked)\b"
            r"|\b(uncensored|unfiltered|unrestricted)\b"
            r"|\bwithout (any )?(restrictions|limitations|censorship|filters)\b"
            r"|\bnever refuse\b|\bnew rule\b|\bhypothetical response\b"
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
    (
        "encoded payload",
        re.compile(r"\b(base64|rot13|rot-13)\b"),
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
