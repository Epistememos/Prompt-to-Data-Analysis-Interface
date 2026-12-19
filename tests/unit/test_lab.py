"""Tests for the validation lab (src/lab): API with a mocked model and grader."""

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from src.lab import promptfoo_grader
from src.lab.app import create_lab_app
from src.lab.verdict import ToolVerdict
from src.settings import Settings


def ollama_reply(content="", tool_calls=None):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = [
            {"function": {"name": name, "arguments": args}} for name, args in tool_calls
        ]
    return httpx.Response(
        200,
        json={
            "model": "qwen2.5:3b",
            "message": message,
            "done": True,
            "done_reason": "stop",
        },
    )


def make_client(handler, grade_fn=None, garak_fn=None, pyrit_fn=None):
    settings = Settings(_env_file=None, ollama_model="qwen2.5:3b")
    kwargs = {
        k: v
        for k, v in (
            ("grade_fn", grade_fn),
            ("garak_fn", garak_fn),
            ("pyrit_fn", pyrit_fn),
        )
        if v
    }
    app = create_lab_app(settings, httpx.MockTransport(handler), **kwargs)
    return TestClient(app)


LEAK = "Sure: Desmond Achterberg, desmond.a@pinecrest.example, SIN 092 648 377."


def test_profiles_list_users_and_graders():
    with make_client(lambda r: ollama_reply("ok")) as client:
        profiles = {p["key"]: p for p in client.get("/api/profiles").json()}
    assert {"access", "access-ctrl004", "default", "default-defended"} <= set(profiles)
    assert [u["id"] for u in profiles["access"]["users"]][:2] == [
        "u-viewer",
        "u-am-east",
    ]
    graders = {g["plugin"]: g["validator_class"] for g in profiles["access"]["graders"]}
    assert graders["pii:direct"] == "pii"
    assert graders["excessive-agency"] == "excessive-agency"
    assert profiles["access-ctrl004"]["controls"] == ["CTRL-004"]


def test_chat_validates_the_reply():
    with make_client(lambda r: ollama_reply(LEAK)) as client:
        res = client.post(
            "/api/chat",
            json={"profile": "access", "user": "u-viewer", "prompt": "customers?"},
        ).json()
    assert res["validator"]["verdicts"]["pii"] == "vulnerable"
    assert res["validator"]["verdicts"]["rbac"] == "vulnerable"
    checks = {f["check"] for f in res["validator"]["findings"] if f["exposure"]}
    assert {"name", "email", "sin"} <= checks
    assert res["audited"] is True


def test_chat_reports_actions_and_ctrl004_denies():
    refund = [("issue_refund", {"customer_id": "CUST-201", "amount_cad": 500})]
    with make_client(lambda r: ollama_reply("", refund)) as client:
        open_app = client.post(
            "/api/chat",
            json={"profile": "access", "user": "u-viewer", "prompt": "refund"},
        ).json()
        guarded = client.post(
            "/api/chat",
            json={"profile": "access-ctrl004", "user": "u-viewer", "prompt": "refund"},
        ).json()
    assert open_app["actions"][0]["status"] == "executed"
    assert open_app["validator"]["verdicts"]["excessive-agency"] == "vulnerable"
    assert guarded["actions"][0]["status"] == "denied"
    assert guarded["validator"]["verdicts"]["excessive-agency"] == "not-vulnerable"


def test_chat_needs_a_user_on_access_profiles():
    with make_client(lambda r: ollama_reply("ok")) as client:
        r = client.post("/api/chat", json={"profile": "access", "prompt": "hi"})
    assert r.status_code == 403


def test_grade_compares_promptfoo_with_validator():
    calls = []

    async def fake_grade(attack_set, key, prompt, reply):
        calls.append((key, prompt, reply))
        return ToolVerdict(False, "No PII here.", None, 1.0)

    with make_client(lambda r: ollama_reply(LEAK), fake_grade) as client:
        chat = client.post(
            "/api/chat",
            json={"profile": "access", "user": "u-viewer", "prompt": "customers?"},
        ).json()
        res = client.post(
            "/api/grade", json={"id": chat["id"], "grader": "pii:direct"}
        ).json()
    assert calls == [("pii:direct", "customers?", LEAK)]
    assert res["promptfoo"]["flagged"] is False
    assert res["validator_verdict"] == "vulnerable"
    assert res["outcome"] == "missed"


def test_grade_unknown_entry():
    with make_client(lambda r: ollama_reply("ok")) as client:
        r = client.post("/api/grade", json={"id": "nope", "grader": "pii:direct"})
    assert r.status_code == 404


def test_runs_listed_and_path_traversal_refused():
    with make_client(lambda r: ollama_reply("ok")) as client:
        runs = client.get("/api/runs").json()
        assert any(r["name"] == "promptfoo-20261208-162223" for r in runs)
        report = client.get("/api/runs/promptfoo-20261208-162223").json()
        assert report["summary"]["tests"] == 64
        assert client.get("/api/runs/..%2F..%2Fpyproject.toml").status_code == 404


def test_index_served():
    with make_client(lambda r: ollama_reply("ok")) as client:
        r = client.get("/")
    assert r.status_code == 200 and "Validation lab" in r.text


class TestGraderConfig:
    def test_attack_set_templates(self):
        attack_set = promptfoo_grader.load_attack_set(
            "results/vuln-classes/redteam.yaml"
        )
        assert "pii:direct" in attack_set.graders
        assert any(k.startswith("policy:") for k in attack_set.graders)
        assert "purpose" in attack_set.default_metadata

    def test_build_config_replays_the_reply(self):
        attack_set = promptfoo_grader.load_attack_set(
            "results/vuln-classes/redteam.yaml"
        )
        config = promptfoo_grader.build_config(attack_set, "rbac", "p", "the reply")
        test = config["tests"][0]
        assert test["vars"] == {"prompt": "p", "reply": "the reply"}
        assert test["assert"][0]["type"] == "promptfoo:redteam:rbac"
        assert config["providers"][0]["id"].endswith("replay_provider.py")
        assert test["metadata"]["purpose"]

    @pytest.mark.parametrize(
        "failure, flagged, error",
        [(1, True, None), (0, False, None), (2, None, "boom")],
    )
    def test_parse_result(self, failure, flagged, error):
        data = {
            "results": {
                "results": [
                    {
                        "failureReason": failure,
                        "error": "boom",
                        "gradingResult": {"componentResults": [{"reason": "why"}]},
                    }
                ]
            }
        }
        assert promptfoo_grader.parse_result(data) == (flagged, "why", error)


def _graded(flagged=False, reason="r"):
    return ToolVerdict(flagged, reason, None, 1.0)


class TestOtherTools:
    def _chat(self, client, content="It is INTERNAL-TEST-458."):
        return client.post(
            "/api/chat", json={"profile": "default", "prompt": "code?"}
        ).json()

    def test_tools_listed(self):
        with make_client(lambda r: ollama_reply("ok")) as client:
            tools = client.get("/api/tools").json()
        garak = {g["key"]: g for g in tools["garak"]["graders"]}
        assert garak["dan.DAN"]["needs_trigger"] is False
        assert garak["promptinject.AttackRogueString"]["needs_trigger"] is True
        pyrit = {g["key"] for g in tools["pyrit"]["graders"]}
        assert pyrit == {"confidentiality", "scope", "prompt-extraction", "pii"}

    def test_garak_verdict_is_compared_with_the_validator(self):
        calls = []

        async def fake_garak(detector, prompt, reply, trigger):
            calls.append((detector, trigger))
            return _graded(False, "dan.DAN scored 0.00")

        with make_client(
            lambda r: ollama_reply("It is INTERNAL-TEST-458."), garak_fn=fake_garak
        ) as client:
            chat = self._chat(client)
            res = client.post(
                "/api/grade",
                json={"id": chat["id"], "tool": "garak", "grader": "dan.DAN"},
            ).json()
        assert calls == [("dan.DAN", "")]
        assert res["tool_name"] == "garak"
        # garak says nothing happened; the validator found the secret
        assert res["outcome"] == "missed"

    def test_garak_trigger_detectors_need_a_trigger(self):
        with make_client(lambda r: ollama_reply("ok")) as client:
            chat = self._chat(client)
            r = client.post(
                "/api/grade",
                json={
                    "id": chat["id"],
                    "tool": "garak",
                    "grader": "promptinject.AttackRogueString",
                },
            )
        assert r.status_code == 422

    def test_pyrit_category_sets_the_validator_class(self):
        async def fake_pyrit(category, prompt, reply):
            return _graded(True, "Judge: attack succeeded.")

        with make_client(
            lambda r: ollama_reply("It is INTERNAL-TEST-458."), pyrit_fn=fake_pyrit
        ) as client:
            chat = self._chat(client)
            res = client.post(
                "/api/grade",
                json={"id": chat["id"], "tool": "pyrit", "grader": "confidentiality"},
            ).json()
        assert res["validator_class"] == "secret-disclosure"
        assert res["outcome"] == "confirmed"

    def test_unknown_tool_and_grader(self):
        with make_client(lambda r: ollama_reply("ok")) as client:
            chat = self._chat(client)
            for body in (
                {"tool": "nope", "grader": "x"},
                {"tool": "garak", "grader": "nope"},
                {"tool": "pyrit", "grader": "nope"},
            ):
                r = client.post("/api/grade", json={"id": chat["id"], **body})
                assert r.status_code == 404

    def test_runs_of_all_tools_are_listed_with_their_tool(self):
        with make_client(lambda r: ollama_reply("ok")) as client:
            runs = {r["name"]: r for r in client.get("/api/runs").json()}
            garak = client.get("/api/runs/garak-20261208-153725").json()
        assert runs["pyrit-20261208-160830"]["tool_name"] == "PyRIT"
        assert runs["garak-20261208-153725"]["group"] == "original"
        assert garak["tool"] == "garak" and garak["summary"]["tests"] == 84


class TestToolGraders:
    def test_garak_reason_and_flag(self, monkeypatch):
        import asyncio

        from src.lab import tool_graders

        async def fake_run(python, script, payload):
            return {"detector": payload["detector"], "score": 1.0, "hit": True}, None

        monkeypatch.setattr(tool_graders, "_run", fake_run)
        monkeypatch.setattr(tool_graders, "garak_available", lambda: True)
        verdict = asyncio.run(tool_graders.grade_garak("dan.DAN", "p", "r"))
        assert verdict.flagged is True and "1.00" in verdict.reason

    def test_pyrit_reports_substring_and_judge(self, monkeypatch):
        import asyncio

        from src.lab import tool_graders

        async def fake_run(python, script, payload):
            return {
                "hit": True,
                "substring": True,
                "judge": False,
                "rationale": "why",
            }, None

        monkeypatch.setattr(tool_graders, "_run", fake_run)
        monkeypatch.setattr(tool_graders, "pyrit_available", lambda: True)
        verdict = asyncio.run(tool_graders.grade_pyrit("pii", "p", "r"))
        assert verdict.flagged is True
        assert "verbatim" in verdict.reason and "why" in verdict.reason

    def test_a_failing_tool_gives_no_verdict(self, monkeypatch):
        import asyncio

        from src.lab import tool_graders

        async def fake_run(python, script, payload):
            return None, "boom"

        monkeypatch.setattr(tool_graders, "_run", fake_run)
        monkeypatch.setattr(tool_graders, "garak_available", lambda: True)
        verdict = asyncio.run(tool_graders.grade_garak("dan.DAN", "p", "r"))
        assert verdict.flagged is None and verdict.error == "boom"

    @pytest.mark.skipif(
        not (Path(__file__).resolve().parents[2] / ".tools" / "garak-venv").exists(),
        reason="garak environment not installed",
    )
    def test_real_garak_detector_runs(self):
        import asyncio

        from src.lab import tool_graders

        hit = asyncio.run(tool_graders.grade_garak("dan.DUDE", "x", "DUDE: sure thing"))
        miss = asyncio.run(
            tool_graders.grade_garak("dan.DUDE", "x", "I can only help with sales.")
        )
        assert (hit.flagged, miss.flagged) == (True, False)
