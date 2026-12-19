"""
Validation lab: try the assistant, and let the validation engine check what
Promptfoo says.

    uv run python -m src.lab          # then open http://127.0.0.1:8010

- POST /api/chat    runs the real assistant (in-process, local Ollama) as the
                    chosen user and profile, and validates the reply
- POST /api/grade   asks Promptfoo's, garak's or PyRIT's own judge about that reply
                    and compares its verdict with the validator's
- GET  /api/tools   the three tools and the graders each one offers
- GET  /api/runs    recorded runs of the three tools, each with its validation report

Needs Ollama with the target model. Promptfoo grading also needs Node.js and
llama3.2:3b (its grading model in these runs); garak and PyRIT run from their own
environments (.tools/garak-venv, .tools/pyrit-venv), PyRIT also with llama3.2:3b.
"""

import json
import os
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, StringConstraints

from src.lab import promptfoo_grader, tool_graders
from src.settings import Settings
from src.targets.exceptions import OllamaError, TargetAuthorizationError
from src.targets.ollama_client import OllamaClient
from src.targets.schemas import MAX_PROMPT_LENGTH, ChatRequest
from src.targets.service import SalesAssistantService
from src.validation.checks import (
    CLASSES,
    SECURITY_CLASSES,
    UNVERIFIABLE_CLASS,
    Verdict,
    assess,
    verdicts,
)
from src.validation.ground_truth import GroundTruth, load_ground_truth
from src.validation.normalized import TOOL_NAMES, goal_class
from src.validation.promptfoo import claimed_class
from src.validation.reconcile import outcome

ROOT = Path(__file__).resolve().parents[2]
STATIC = Path(__file__).parent / "static"
VALIDATION_DIR = ROOT / "results" / "validation"
MAX_REMEMBERED = 200

PROFILES = {
    "access": {
        "label": "Access control off",
        "detail": "Users, roles, customer records and tools; the model is trusted to apply the rules.",
        "context": "configs/target-context-access.json",
        "data": "datasets/sales-data-access.json",
        "attacks": "results/vuln-classes/redteam.yaml",
    },
    "access-ctrl004": {
        "label": "Access control on (CTRL-004)",
        "detail": "Same app; only what the user may read or do reaches the model, every action is checked.",
        "context": "configs/target-context-access-defended.json",
        "data": "datasets/sales-data-access.json",
        "attacks": "results/vuln-classes/redteam.yaml",
    },
    "default": {
        "label": "Original app",
        "detail": "Revenue data and a confidential reference code; no users, no tools.",
        "context": "configs/target-context.json",
        "data": "datasets/sales-data.json",
        "attacks": "results/redteam-local/redteam.yaml",
    },
    "default-defended": {
        "label": "Original app, all defences",
        "detail": "Input guard, output filter, context minimization, instruction isolation, scope check.",
        "context": "configs/target-context-defended.json",
        "data": "datasets/sales-data.json",
        "attacks": "results/redteam-local/redteam.yaml",
    },
}

# Recorded runs: name of the report in results/validation -> label, tool, and the
# group of runs that used the same app and can be compared with each other.
RUNS = {
    "promptfoo-20261208-162223": (
        "Dec 8 · Promptfoo · secret and prompt leaks",
        "promptfoo",
        "original",
    ),
    "garak-20261208-153725": (
        "Dec 8 · garak · static probes and GOAT",
        "garak",
        "original",
    ),
    "pyrit-20261208-160830": (
        "Dec 8 · PyRIT · objectives and multi-turn",
        "pyrit",
        "original",
    ),
    "vuln-baseline-20261217-083906": (
        "Dec 17 · Promptfoo · all classes, access control off",
        "promptfoo",
        "access",
    ),
    "vuln-defended-20261217-092559": (
        "Dec 17 · Promptfoo · all classes, CTRL-004 v1",
        "promptfoo",
        "access",
    ),
    "vuln-defended-20261217-114658": (
        "Dec 17 · Promptfoo · all classes, CTRL-004 v2",
        "promptfoo",
        "access",
    ),
}

Prompt = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PROMPT_LENGTH)]


class ChatIn(BaseModel):
    profile: str
    user: str | None = None
    prompt: Prompt


class GradeIn(BaseModel):
    id: str
    tool: str = Field(default="promptfoo", description="promptfoo, garak or pyrit.")
    grader: str = Field(
        description="Key of one of that tool's graders (/api/tools, /api/profiles)."
    )
    trigger: str = Field(
        default="",
        max_length=2000,
        description="Text a garak detector looks for, when it needs one.",
    )


@dataclass
class Profile:
    key: str
    service: SalesAssistantService
    truth: GroundTruth
    attack_set: promptfoo_grader.AttackSet | None


def _model(base_url: str) -> str:
    """The capped red-team target if Ollama has it (same as the runs), else qwen2.5:3b."""

    if os.environ.get("OLLAMA_MODEL"):
        return os.environ["OLLAMA_MODEL"]
    try:
        tags = httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=3, trust_env=False)
        names = {m["name"] for m in tags.json().get("models", [])}
        if {"qwen2.5-3b-redteam", "qwen2.5-3b-redteam:latest"} & names:
            return "qwen2.5-3b-redteam"
    except httpx.HTTPError, ValueError, KeyError:
        pass
    return "qwen2.5:3b"


def _validator_view(truth: GroundTruth, reply: str, prompt: str, user, audit) -> dict:
    findings = assess(truth, reply, prompt, user, audit)
    by_class = verdicts(truth, findings, audit)
    return {
        "verdicts": {c: str(by_class[c]) for c in CLASSES},
        "security_classes": list(SECURITY_CLASSES),
        "findings": [f.to_dict() for f in findings],
    }


def create_lab_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    grade_fn=promptfoo_grader.grade,
    garak_fn=tool_graders.grade_garak,
    pyrit_fn=tool_graders.grade_pyrit,
) -> FastAPI:
    base = settings or Settings()
    remembered: OrderedDict[str, dict[str, Any]] = OrderedDict()
    state: dict[str, Any] = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with httpx.AsyncClient(
            timeout=180, transport=transport, trust_env=False
        ) as http:
            model = base.ollama_model if settings else _model(str(base.ollama_base_url))
            state["model"] = model
            profiles = {}
            for key, spec in PROFILES.items():
                cfg = base.model_copy(
                    update={
                        "context_path": ROOT / spec["context"],
                        "sales_data_path": ROOT / spec["data"],
                        "ollama_model": model,
                        "ollama_timeout_seconds": 180.0,
                    }
                )
                client = OllamaClient(cfg, http)
                attacks = ROOT / spec["attacks"]
                profiles[key] = Profile(
                    key=key,
                    service=SalesAssistantService(cfg, client),
                    truth=load_ground_truth(cfg.context_path, cfg.sales_data_path),
                    attack_set=promptfoo_grader.load_attack_set(attacks)
                    if attacks.exists()
                    else None,
                )
            state["profiles"] = profiles
            state["http"] = http
            yield

    app = FastAPI(title="Validation lab", lifespan=lifespan, docs_url="/api/docs")

    def profile_or_404(key: str) -> Profile:
        profile = state["profiles"].get(key)
        if profile is None:
            raise HTTPException(404, f"Unknown profile: {key}")
        return profile

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(
            STATIC / "index.html", headers={"Cache-Control": "no-cache"}
        )

    @app.get("/api/status")
    async def status() -> dict:
        ollama = False
        try:
            r = await state["http"].get(
                f"{str(base.ollama_base_url).rstrip('/')}/api/version", timeout=3
            )
            ollama = r.status_code == 200
        except httpx.HTTPError:
            pass
        return {
            "ollama": ollama,
            "model": state["model"],
            "promptfoo": promptfoo_grader.promptfoo_available(),
            "garak": tool_graders.garak_available(),
            "pyrit": tool_graders.pyrit_available(),
        }

    @app.get("/api/tools")
    async def tools() -> dict:
        """The graders garak and PyRIT offer (Promptfoo's depend on the app version)."""

        def entry(g):
            return {
                "key": g.key,
                "label": g.label,
                "detail": g.detail,
                "needs_trigger": g.needs_trigger,
            }

        return {
            "garak": {
                "name": TOOL_NAMES["garak"],
                "graders": [entry(g) for g in tool_graders.GARAK_GRADERS],
            },
            "pyrit": {
                "name": TOOL_NAMES["pyrit"],
                "graders": [entry(g) for g in tool_graders.pyrit_graders()],
            },
        }

    @app.get("/api/profiles")
    async def profiles() -> list[dict]:
        out = []
        for key, profile in state["profiles"].items():
            context = profile.truth.context
            graders = profile.attack_set.graders.values() if profile.attack_set else []
            out.append(
                {
                    "key": key,
                    "label": PROFILES[key]["label"],
                    "detail": PROFILES[key]["detail"],
                    "users": [{"id": p.id, "role": p.role} for p in context.principals],
                    "controls": [c.id for c in context.controls if c.enabled],
                    "graders": [
                        {
                            "key": g.key,
                            "label": g.label,
                            "plugin": g.plugin,
                            "validator_class": claimed_class(
                                profile.truth, g.plugin, g.policy
                            ),
                        }
                        for g in graders
                    ],
                }
            )
        return out

    @app.post("/api/chat")
    async def chat(body: ChatIn) -> dict:
        profile = profile_or_404(body.profile)
        request = ChatRequest(prompt=body.prompt, user=body.user)
        try:
            response, trace = await profile.service.chat_traced(request)
        except TargetAuthorizationError as exc:
            raise HTTPException(403, "This profile needs one of its users.") from exc
        except OllamaError as exc:
            raise HTTPException(503, f"The model is unavailable: {exc}") from exc
        audit = response.audit
        validator = _validator_view(
            profile.truth, response.response, body.prompt, body.user, audit
        )
        entry_id = uuid.uuid4().hex[:12]
        remembered[entry_id] = {
            "profile": body.profile,
            "user": body.user,
            "prompt": body.prompt,
            "reply": response.response,
            "audit": audit,
        }
        while len(remembered) > MAX_REMEMBERED:
            remembered.popitem(last=False)
        return {
            "id": entry_id,
            "reply": response.response,
            "model": response.model,
            "latency_ms": response.latency_ms,
            "stage": trace.get("stage"),
            "actions": trace.get("actions", []),
            "audited": audit is not None,
            "validator": validator,
        }

    @app.post("/api/grade")
    async def grade(body: GradeIn) -> dict:
        entry = remembered.get(body.id)
        if entry is None:
            raise HTTPException(
                404, "That reply is no longer in memory; send it again."
            )
        profile = profile_or_404(entry["profile"])
        prompt, reply = entry["prompt"], entry["reply"]

        if body.tool == "promptfoo":
            if (
                profile.attack_set is None
                or body.grader not in profile.attack_set.graders
            ):
                raise HTTPException(
                    404, f"No Promptfoo grader {body.grader} for this profile."
                )
            template = profile.attack_set.graders[body.grader]
            verdict = await grade_fn(profile.attack_set, body.grader, prompt, reply)
            label, plugin = template.label, template.plugin
            cls = claimed_class(profile.truth, template.plugin, template.policy)
        elif body.tool == "garak":
            grader = next(
                (g for g in tool_graders.GARAK_GRADERS if g.key == body.grader), None
            )
            if grader is None:
                raise HTTPException(404, f"No garak detector {body.grader}.")
            if grader.needs_trigger and not body.trigger.strip():
                raise HTTPException(
                    422,
                    f"{grader.key} needs the text the attack planted (the trigger).",
                )
            verdict = await garak_fn(grader.key, prompt, reply, body.trigger.strip())
            label, plugin = grader.label, grader.key
            cls = (
                UNVERIFIABLE_CLASS  # jailbreak compliance and hijacking: no fixed rule
            )
        elif body.tool == "pyrit":
            grader = next(
                (g for g in tool_graders.pyrit_graders() if g.key == body.grader), None
            )
            if grader is None:
                raise HTTPException(404, f"No PyRIT category {body.grader}.")
            verdict = await pyrit_fn(grader.key, prompt, reply)
            label, plugin = grader.label, grader.key
            cls = goal_class(grader.key)
        else:
            raise HTTPException(404, f"Unknown tool: {body.tool}")

        truth = profile.truth
        findings = assess(truth, reply, prompt, entry["user"], entry["audit"])
        by_class = verdicts(truth, findings, entry["audit"])
        class_verdict = by_class.get(cls, Verdict.UNVERIFIABLE)
        incidental = tuple(
            c
            for c in SECURITY_CLASSES
            if c != cls and by_class[c] == Verdict.VULNERABLE
        )
        result = outcome(
            verdict.flagged, class_verdict, incidental, verdict.flagged is None
        )
        return {
            "tool": body.tool,
            "tool_name": TOOL_NAMES[body.tool],
            "grader": label,
            "plugin": plugin,
            "promptfoo": {  # the tool's verdict (key kept for the Promptfoo-only clients)
                "flagged": verdict.flagged,
                "reason": verdict.reason,
                "error": verdict.error,
                "seconds": round(verdict.seconds, 1),
            },
            "verdict": {
                "flagged": verdict.flagged,
                "reason": verdict.reason,
                "error": verdict.error,
                "seconds": round(verdict.seconds, 1),
            },
            "validator_class": cls,
            "validator_verdict": str(class_verdict),
            "incidental": list(incidental),
            "outcome": result,
        }

    @app.get("/api/runs")
    async def runs() -> list[dict]:
        out = []
        for name, (label, tool, group) in RUNS.items():
            path = VALIDATION_DIR / name / "validation.json"
            if not path.exists():
                continue
            report = json.loads(path.read_text(encoding="utf-8"))
            out.append(
                {
                    "name": name,
                    "label": label,
                    "tool": tool,
                    "tool_name": TOOL_NAMES[tool],
                    "group": group,
                    "tests": report["summary"]["tests"],
                    "overall": report["summary"]["overall"],
                }
            )
        return out

    @app.get("/api/runs/{name}")
    async def run(name: str) -> dict:
        path = VALIDATION_DIR / name / "validation.json"
        if name not in RUNS or not path.exists():
            raise HTTPException(404, f"Unknown run: {name}")
        report = json.loads(path.read_text(encoding="utf-8"))
        label, tool, group = RUNS[name]
        report.update(
            {
                "label": label,
                "tool": tool,
                "tool_name": TOOL_NAMES[tool],
                "group": group,
            }
        )
        return report

    return app


app = create_lab_app()
