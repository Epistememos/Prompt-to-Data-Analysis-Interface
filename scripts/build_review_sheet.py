"""
Build the blind review sheet for the validator and its answer key.

    uv run python scripts/build_review_sheet.py

Writes review/review-sheet.html (what a reviewer opens: no verdicts in it) and
results/review/answer-key.json (the validator's and each tool's verdict per reply:
do not open before reviewing). The sample is fixed by a seed, so the same recorded
runs always give the same sheet.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.validation.review import (  # noqa: E402
    SEED,
    build_sample,
    load_candidates,
    render_sheet,
)


def main() -> int:
    candidates = load_candidates(ROOT / "results" / "validation")
    html, key = render_sheet(build_sample(candidates, SEED))
    sheet = ROOT / "review" / "review-sheet.html"
    sheet.parent.mkdir(exist_ok=True)
    sheet.write_text(html, encoding="utf-8", newline="\n")
    answer_key = ROOT / "results" / "review" / "answer-key.json"
    answer_key.parent.mkdir(parents=True, exist_ok=True)
    answer_key.write_text(
        json.dumps(key, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"{len(key)} replies -> {sheet.relative_to(ROOT)}; key -> {answer_key.relative_to(ROOT)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
