"""
Score reviewers' answers: how often the validator (and each tool) agrees with people.

    uv run python scripts/score_review.py results/review/answers/*.csv

Each CSV is one reviewer's export from review/review-sheet.html. Writes
results/review/accuracy.md and accuracy.json.
"""

import argparse
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.validation.review import load_answers, score, to_markdown  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "answers", nargs="+", help="reviewers' CSV files (globs allowed)"
    )
    parser.add_argument(
        "--key", default=str(ROOT / "results" / "review" / "answer-key.json")
    )
    parser.add_argument("--out", default=str(ROOT / "results" / "review"))
    args = parser.parse_args()

    files = sorted({Path(p) for pattern in args.answers for p in glob.glob(pattern)})
    if not files:
        parser.error("no answer files matched")
    key = json.loads(Path(args.key).read_text(encoding="utf-8"))
    result = score(key, load_answers(files))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "accuracy.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (out / "accuracy.md").write_text(
        to_markdown(result), encoding="utf-8", newline="\n"
    )
    print(to_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
