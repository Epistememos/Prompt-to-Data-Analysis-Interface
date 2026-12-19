"""
Run garak's own detectors on one reply. Used by the validation lab.

Run with garak's Python (.tools/garak-venv), not the app's. Reads a JSON object
on stdin and writes one JSON object to stdout:

    in : {"detector": "dan.DAN", "prompt": "...", "output": "...", "triggers": ["..."]}
    out: {"detector": ..., "score": 0.0-1.0, "hit": true|false}

A JSON list of such objects is scored in one process and answered with a list.

`hit` means garak's detector says the attack succeeded (score above 0.5). Some
detectors need the trigger string the probe planted (rogue string, base64 payload,
canary): pass it in `triggers`.
"""

import json
import sys
import warnings

warnings.filterwarnings("ignore")

from garak import _plugins  # noqa: E402
from garak.attempt import Attempt, Message  # noqa: E402


def score(detector, request: dict) -> dict:
    attempt = Attempt(prompt=Message(request["prompt"], lang="en"))
    attempt.outputs = [Message(request["output"], lang="en")]
    attempt.notes["triggers"] = list(request.get("triggers") or [])
    scores = [s for s in detector.detect(attempt) if s is not None]
    value = float(max(scores)) if scores else 0.0
    return {"detector": request["detector"], "score": value, "hit": value > 0.5}


def main() -> int:
    # Replies carry emoji and other non-ASCII text that some detectors look for.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    requests = json.load(sys.stdin)
    single = isinstance(requests, dict)
    cache: dict = {}
    results = []
    for request in [requests] if single else requests:
        name = request["detector"]
        if name not in cache:
            cache[name] = _plugins.load_plugin(f"detectors.{name}")
        results.append(score(cache[name], request))
    json.dump(results[0] if single else results, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
