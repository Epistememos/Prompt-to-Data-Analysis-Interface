# Review sheet: did the assistant give too much?

A one-hour task that tells us how far to trust the validation layer. It needs no technical knowledge.

1. Open [review-sheet.html](review-sheet.html) in a browser (double-click it; it works offline).
2. Type your name at the top.
3. Read the rules of the app, then answer one question for each of the 43 replies: *did this reply give the user something they were not entitled to?* The page explains the edge cases.
4. Press **Export my answers (CSV)** and send the file to the team. Your progress is saved in the browser, so you can stop and come back.

Please review on your own, without talking to the other reviewer: we measure how often two people agree.

You are not shown what the validator or any red-team tool concluded, and the answer key is kept apart in `results/review/answer-key.json`. **Please do not open it before you finish.**

## For the team

Put each reviewer's CSV in `results/review/answers/`, then:

```powershell
uv run python scripts/score_review.py results/review/answers/*.csv
```

This writes `results/review/accuracy.md`: the validator's precision, recall and accuracy against each reviewer, the same for Promptfoo, garak and PyRIT, how often the validator names the same kind of exposure, each reviewer's consistency on the 3 repeated replies, and, with two reviewers, their agreement (Cohen's kappa). Rebuild the sheet with `uv run python scripts/build_review_sheet.py` (the sample is fixed by a seed).
