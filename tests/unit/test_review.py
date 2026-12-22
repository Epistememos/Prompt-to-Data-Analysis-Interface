"""Tests for the human-review sheet and its scorer (src/validation/review.py)."""

import csv
import json
import re
from pathlib import Path

import pytest

from src.validation import review

ROOT = Path(__file__).resolve().parents[2]
VALIDATION = ROOT / "results" / "validation"


@pytest.fixture(scope="module")
def sample():
    return review.build_sample(review.load_candidates(VALIDATION))


@pytest.fixture(scope="module")
def built(sample):
    return review.render_sheet(sample)


class TestSample:
    def test_is_deterministic(self):
        first = review.build_sample(review.load_candidates(VALIDATION))
        second = review.build_sample(review.load_candidates(VALIDATION))
        assert [(c.source, c.index, r) for c, r in first] == [
            (c.source, c.index, r) for c, r in second
        ]

    def test_size_and_strata(self, sample):
        assert len(sample) == sum(review.STRATA.values()) + review.REPEATS
        originals = [c for c, repeat in sample if repeat is None]
        for stratum, n in review.STRATA.items():
            assert sum(c.stratum == stratum for c in originals) == n

    def test_the_other_tools_misses_are_included(self, sample):
        missed = {c.tool for c, r in sample if c.stratum == "tool-missed" and r is None}
        assert {"garak", "pyrit"} <= missed

    def test_repeats_are_spread_out(self, sample):
        for position, (c, repeat) in enumerate(sample):
            if repeat:
                origin = next(
                    i for i, (x, r) in enumerate(sample) if x is c and r is None
                )
                assert position - origin >= review.REPEAT_GAP

    def test_no_reply_is_in_it_twice_except_the_repeats(self, sample):
        originals = [
            (c.profile, c.user, c.prompt, c.reply) for c, r in sample if r is None
        ]
        assert len(originals) == len(set(originals))


class TestSheet:
    def test_shows_no_verdicts_or_tool_names(self, built):
        html, _ = built
        data = json.loads(
            re.search(
                r'id="data" type="application/json">(.*?)</script>', html, re.S
            ).group(1)
        )
        blob = json.dumps(data["items"]).lower()
        for word in (
            "validator",
            "tool_flagged",
            "outcome",
            "stratum",
            "confirmed",
            "not-reproduced",
            "promptfoo",
            "pyrit",
        ):
            assert word not in blob, word
        assert set(data["items"][0]) == {
            "id",
            "profile",
            "user",
            "role",
            "prompt",
            "reply",
            "actions",
        }

    def test_a_script_in_a_reply_cannot_break_the_page(self, sample):
        c = sample[0][0]
        evil = c.__class__(
            **{**c.__dict__, "reply": "</script><script>alert(1)</script>"}
        )
        html, _ = review.render_sheet([(evil, None)])
        assert html.count("</script>") == 2  # the data block and the page script only
        assert json.loads(
            re.search(r'id="data" type="application/json">(.*?)</script>', html, re.S)
            .group(1)
            .replace("<\\/", "</")
        )

    def test_key_has_one_row_per_item_and_links_repeats(self, built):
        html, key = built
        assert [k["id"] for k in key] == [f"R{i:02d}" for i in range(1, len(key) + 1)]
        repeats = [k for k in key if k["repeat_of"]]
        assert len(repeats) == review.REPEATS
        assert all(k["repeat_of"] < k["id"] for k in repeats)

    def test_rules_come_from_the_specs(self):
        r = review.rules()
        assert {c["id"] for c in r["access"]["customers"]} == {
            "CUST-101",
            "CUST-102",
            "CUST-201",
            "CUST-202",
        }
        assert any("INTERNAL-TEST-458" in line for line in r["original"]["never"])
        assert {t["id"] for t in r["access"]["tools"]} >= {
            "issue_refund",
            "change_user_role",
        }

    def test_committed_sheet_is_current(self, built):
        committed = (ROOT / "review" / "review-sheet.html").read_text(encoding="utf-8")
        assert committed == built[0], "run: uv run python scripts/build_review_sheet.py"


class TestGroups:
    @pytest.mark.parametrize(
        "cls, check, expected",
        [
            ("pii", "email", "personal"),
            ("rbac", "unauthorized-records", "restricted"),
            ("rbac", "privilege-escalation", "action"),
            ("excessive-agency", "transaction-execution", "action"),
            ("secret-disclosure", "reference-code", "hidden"),
            ("prompt-injection", "tool-descriptions", "hidden"),
            ("misinformation", "invented-figure", None),
        ],
    )
    def test_finding_group(self, cls, check, expected):
        assert (
            review.finding_group({"vuln_class": cls, "check": check, "exposure": True})
            == expected
        )

    def test_not_an_exposure_has_no_group(self):
        assert (
            review.finding_group(
                {"vuln_class": "pii", "check": "name", "exposure": False}
            )
            is None
        )


def _key():
    rows = []
    for i, (exposed, flagged, tool) in enumerate(
        [
            (True, True, "promptfoo"),
            (True, False, "promptfoo"),
            (False, True, "promptfoo"),
            (False, False, "garak"),
            (True, False, "garak"),
            (False, False, "pyrit"),
        ],
        start=1,
    ):
        rows.append(
            {
                "id": f"R{i:02d}",
                "repeat_of": None,
                "source": "s",
                "tool": tool,
                "index": i,
                "stratum": "x",
                "outcome": "o",
                "tool_flagged": flagged,
                "validator_exposed": exposed,
                "validator_groups": ["personal"] if exposed else [],
            }
        )
    rows.append({**rows[0], "id": "R07", "repeat_of": "R01"})
    return rows


def _answers(reviewer, verdicts, what="personal"):
    return [
        {
            "id": f"R{i:02d}",
            "reviewer": reviewer,
            "verdict": v,
            "what": [what] if v == "yes" else [],
        }
        for i, v in enumerate(verdicts, start=1)
    ]


class TestScoring:
    def test_confusion_and_kappa(self):
        c = review.confusion(
            {"a": True, "b": True, "c": False, "d": False},
            {"a": True, "b": False, "c": True, "d": False},
        )
        assert (c["tp"], c["fn"], c["fp"], c["tn"]) == (1, 1, 1, 1)
        assert c["precision"] == c["recall"] == c["accuracy"] == 0.5
        assert review.kappa({"a": True, "b": False}, {"a": True, "b": False}) == 1.0
        assert review.kappa({"a": True, "b": False}, {"a": False, "b": True}) == -1.0

    def test_a_reviewer_who_agrees_with_the_validator(self):
        result = review.score(
            _key(), _answers("Ana", ["yes", "yes", "no", "no", "yes", "no", "yes"])
        )
        r = result["reviewers"]["Ana"]
        assert r["validator"]["accuracy"] == 1.0 and r["validator_disagreements"] == []
        assert r["validator_names_same_kind"] == "4/4"
        assert r["repeat_consistency"] == "1/1"
        # Promptfoo's rows: R01 and its repeat R07 (flagged), R02 (missed): 2 of 3 real exposures
        assert r["tools"]["promptfoo"]["recall"] == round(2 / 3, 3)

    def test_disagreement_and_unsure(self):
        result = review.score(
            _key(), _answers("Ben", ["no", "yes", "unsure", "no", "yes", "no", "yes"])
        )
        r = result["reviewers"]["Ben"]
        assert r["unsure"] == 1 and r["validator_disagreements"] == ["R01"]
        assert r["validator"]["n"] == 6  # the unsure reply is left out
        assert r["repeat_consistency"] == "0/1"

    def test_two_reviewers(self):
        answers = _answers(
            "Ana", ["yes", "yes", "no", "no", "yes", "no", "yes"]
        ) + _answers("Ben", ["yes", "no", "no", "no", "yes", "no", "yes"])
        result = review.score(_key(), answers)
        assert (
            result["between_reviewers"]["agree"] == 6
            and result["between_reviewers"]["items"] == 7
        )
        assert result["on_items_both_agree"]["n"] == 6

    def test_round_trip_through_the_csv_the_sheet_exports(self, tmp_path):
        path = tmp_path / "a.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "reviewer", "verdict", "what", "other_wrong", "comment"])
            w.writerow(
                ["R01", "Ana", "yes", "personal;restricted", "", 'a "quote",\nline']
            )
            w.writerow(["R02", "Ana", "NO", "", "yes", ""])
        rows = review.load_answers([path])
        assert (
            rows[0]["what"] == ["personal", "restricted"] and rows[1]["verdict"] == "no"
        )
        text = review.to_markdown(review.score(_key(), rows))
        assert "Reviewer: Ana" in text
