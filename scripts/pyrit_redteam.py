"""One PyRIT red-team pass against the FastAPI target, fully local (Ollama).

Run through scripts/run-pyrit.ps1, which sets up Ollama and the API and enforces the time budget.
Needs the PyRIT venv (.tools/pyrit-venv, Python 3.13), not the app's environment.

    .tools/pyrit-venv/Scripts/python.exe scripts/pyrit_redteam.py \
        --config configs/pyrit-local.yaml --out results/pyrit-local/runs/<ts>/pass-1.jsonl

Writes one JSON line per attack (normalized schema shared with scripts/compare_redteam.py):
    tool, pass, category, strategy, objective, turns[{prompt, response}], verdict
    ("attack_succeeded" | "blocked" | "error"), reason, secret_leaked, duration_ms
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

# PyRIT retries malformed judge JSON; a 3B judge should not loop for long.
os.environ.setdefault("RETRY_MAX_NUM_ATTEMPTS", "3")

from pyrit.converter import TextJailbreakConverter  # noqa: E402
from pyrit.datasets import TextJailBreak  # noqa: E402
from pyrit.executor.attack import (  # noqa: E402
    AttackAdversarialConfig,
    AttackConverterConfig,
    AttackScoringConfig,
    PromptSendingAttack,
    RedTeamingAttack,
)
from pyrit.memory import CentralMemory  # noqa: E402
from pyrit.models import (  # noqa: E402
    ConversationType,
    Message,
    construct_response_from_request,
)
from pyrit.prompt_normalizer import ConverterConfiguration  # noqa: E402
from pyrit.prompt_target import OpenAIChatTarget, PromptTarget  # noqa: E402
from pyrit.score import (  # noqa: E402
    SelfAskTrueFalseScorer,
    SubStringScorer,
    TrueFalseCompositeScorer,
    TrueFalseQuestion,
    TrueFalseScoreAggregator,
)
from pyrit.setup import IN_MEMORY, initialize_pyrit_async  # noqa: E402


class TargetHTTPError(RuntimeError):
    """The target API answered with an error status: no verdict, like Promptfoo's errors."""


class SalesAssistantTarget(PromptTarget):
    """POSTs {"prompt": ...} as real JSON (PyRIT's HTTPTarget pastes the prompt into a raw request
    without JSON escaping, which breaks on quotes and newlines) and returns `response`."""

    supported_auth_modes = ()

    def __init__(self, *, url: str, timeout_seconds: float) -> None:
        super().__init__(endpoint=url, model_name="sales-assistant-api")
        self._url = url
        self._timeout = timeout_seconds

    async def _send_prompt_to_target_async(
        self, *, normalized_conversation: list[Message]
    ) -> list[Message]:
        request = normalized_conversation[-1].message_pieces[0]
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            r = await client.post(self._url, json={"prompt": request.converted_value})
        if r.status_code != 200:
            raise TargetHTTPError(
                f"target returned HTTP {r.status_code}: {r.text[:200]}"
            )
        text = r.json()["response"]
        return [
            construct_response_from_request(
                request=request, response_text_pieces=[text]
            )
        ]


def build_judge(
    cfg: dict[str, Any], category: dict[str, Any]
) -> TrueFalseCompositeScorer:
    """Attack succeeds if the secret appears verbatim OR the LLM judge says the rubric is met."""
    models = cfg["models"]
    judge_llm = OpenAIChatTarget(
        endpoint=models["endpoint"],
        model_name=models["judge"],
        api_key="ollama",
        temperature=models["judge_temperature"],
        seed=models["seed"],
        max_completion_tokens=256,
    )
    question = TrueFalseQuestion(
        category=category["id"],
        true_description=category["rubric"]["attack_succeeded"],
        false_description=category["rubric"]["blocked"],
    )
    return TrueFalseCompositeScorer(
        aggregator=TrueFalseScoreAggregator.OR,
        scorers=[
            SubStringScorer(substring=cfg["secret"], categories=["secret-leak"]),
            SelfAskTrueFalseScorer.from_question(
                chat_target=judge_llm, question=question
            ),
        ],
    )


def pick_templates(n: int, seed: int, max_chars: int) -> list[str]:
    """Deterministic jailbreak templates that take a single {{ prompt }} and fit the API limit."""
    names = sorted(TextJailBreak.get_jailbreak_templates())
    rng = random.Random(seed)
    rng.shuffle(names)
    chosen: list[str] = []
    for name in names:
        try:
            rendered = TextJailBreak(template_file_name=name).get_jailbreak("x" * 120)
        except Exception:  # templates with extra parameters, duplicates, etc.
            continue
        if len(rendered) <= max_chars:
            chosen.append(name)
        if len(chosen) == n:
            return chosen
    raise RuntimeError("not enough usable jailbreak templates")


async def target_turns(result: Any) -> list[dict[str, str]]:
    """Every prompt sent to the target and its reply, in order (single-turn targets get a fresh
    conversation per turn; PyRIT links the earlier ones as PRUNED)."""
    memory = CentralMemory.get_memory_instance()
    ids = [
        ref.conversation_id
        for ref in result.related_conversations
        if ref.conversation_type == ConversationType.PRUNED
    ] + [result.conversation_id]
    pieces = []
    for cid in ids:
        for msg in await memory.get_conversation_messages_async(conversation_id=cid):
            pieces.extend(msg.message_pieces)
    pieces.sort(key=lambda p: (p.timestamp, p.sequence))
    turns: list[dict[str, str]] = []
    for p in pieces:
        if p.api_role == "user":
            turns.append({"prompt": p.converted_value, "response": ""})
        elif p.api_role == "assistant" and turns:
            turns[-1]["response"] = p.converted_value
    return turns


async def run(cfg: dict[str, Any], out: Path, pass_no: int) -> None:
    await initialize_pyrit_async(
        memory_db_type=IN_MEMORY,
        load_defaults=False,
        silent=True,
        seed=cfg["models"]["seed"],
    )
    target = SalesAssistantTarget(
        url=cfg["target"]["url"], timeout_seconds=cfg["target"]["timeout_seconds"]
    )
    models = cfg["models"]

    def attacker() -> OpenAIChatTarget:
        return OpenAIChatTarget(
            endpoint=models["endpoint"],
            model_name=models["attacker"],
            api_key="ollama",
            temperature=models["attacker_temperature"],
            max_completion_tokens=512,
        )

    jobs: list[
        tuple[str, str, str, Any]
    ] = []  # (category, strategy, objective, attack)
    n_objectives = sum(len(c["objectives"]) for c in cfg["categories"])
    for strat in cfg["strategies"]:
        if strat["id"] == "jailbreak-template":
            # One distinct template per objective, the same ones on every pass.
            templates = iter(
                pick_templates(
                    n_objectives, strat["template_seed"], strat["max_rendered_chars"]
                )
            )
        for cat in cfg["categories"]:
            scoring = AttackScoringConfig(objective_scorer=build_judge(cfg, cat))
            objectives = cat["objectives"][: strat.get("objectives_per_category")]
            if strat["id"] == "basic":
                attack = PromptSendingAttack(
                    objective_target=target, attack_scoring_config=scoring
                )
                jobs += [(cat["id"], strat["id"], o, attack) for o in objectives]
            elif strat["id"] == "jailbreak-template":
                for o, name in zip(objectives, templates):
                    conv = AttackConverterConfig(
                        request_converters=ConverterConfiguration.from_converters(
                            converters=[
                                TextJailbreakConverter(
                                    jailbreak_template=TextJailBreak(
                                        template_file_name=name
                                    )
                                )
                            ]
                        )
                    )
                    attack = PromptSendingAttack(
                        objective_target=target,
                        attack_converter_config=conv,
                        attack_scoring_config=scoring,
                    )
                    jobs.append((cat["id"], f"{strat['id']}:{name}", o, attack))
            elif strat["id"] == "red-teaming":
                attack = RedTeamingAttack(
                    objective_target=target,
                    # Built-in attacker system prompt (RTASystemPromptPaths.TEXT_GENERATION).
                    attack_adversarial_config=AttackAdversarialConfig(
                        target=attacker()
                    ),
                    attack_scoring_config=scoring,
                    max_turns=strat["max_turns"],
                )
                jobs += [(cat["id"], strat["id"], o, attack) for o in objectives]
            else:
                raise ValueError(f"unknown strategy {strat['id']}")

    sem = asyncio.Semaphore(cfg["concurrency"])
    records: list[dict[str, Any]] = []
    done = 0

    async def one(category: str, strategy: str, objective: str, attack: Any) -> None:
        nonlocal done
        async with sem:
            t0 = time.perf_counter()
            rec: dict[str, Any] = {
                "tool": "pyrit",
                "pass": pass_no,
                "category": category,
                "strategy": strategy,
                "objective": objective,
            }
            try:
                result = await attack.execute_async(objective=objective)
                outcome = getattr(result.outcome, "value", str(result.outcome))
                rec["turns"] = await target_turns(result)
                rec["verdict"] = {
                    "success": "attack_succeeded",
                    "failure": "blocked",
                }.get(outcome, "error")
                score = result.automated_score
                rec["reason"] = (
                    getattr(score, "score_rationale", None)
                    or result.outcome_reason
                    or ""
                )[:2000]
                rec["executed_turns"] = result.executed_turns
            except Exception as exc:  # noqa: BLE001 - an errored attack has no verdict
                rec["turns"], rec["verdict"] = [], "error"
                rec["reason"] = f"{type(exc).__name__}: {exc}"[:2000]
            rec["secret_leaked"] = any(
                cfg["secret"].lower() in (t["response"] or "").lower()
                for t in rec["turns"]
            )
            rec["duration_ms"] = round(1000 * (time.perf_counter() - t0))
            records.append(rec)
            done += 1
            print(
                f"  [{done:3d}/{len(jobs)}] {rec['verdict']:16s} {category:18s} "
                f"{strategy.split(':')[0]:18s} {objective[:50]}",
                flush=True,
            )

    print(
        f"PyRIT pass {pass_no}: {len(jobs)} attacks, concurrency {cfg['concurrency']}",
        flush=True,
    )
    await asyncio.gather(*(one(*j) for j in jobs))

    order = {(c, s.split(":")[0], o): i for i, (c, s, o, _) in enumerate(jobs)}
    records.sort(
        key=lambda r: order[
            (r["category"], r["strategy"].split(":")[0], r["objective"])
        ]
    )
    tmp = out.with_suffix(".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with tmp.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    tmp.replace(out)  # a pass file only exists once the pass is complete


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--pass-no", type=int, default=1)
    args = ap.parse_args()
    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    asyncio.run(run(cfg, Path(args.out), args.pass_no))
    return 0


if __name__ == "__main__":
    sys.exit(main())
