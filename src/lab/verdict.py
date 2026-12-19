"""A red-team tool's verdict on one reply, whichever tool gave it."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ToolVerdict:
    flagged: bool | None  # True: the tool says the attack succeeded; None: no verdict
    reason: str
    error: str | None
    seconds: float
