"""
Ask Promptfoo's own red-team grader for its verdict on one reply.

The grader setup for each plugin (assertion type, plugin config, purpose,
grading model) is copied from a frozen attack set that Promptfoo generated,
so the verdict is the one a real Promptfoo run would give. The reply is fed
back through scripts/promptfoo/replay_provider.py: Promptfoo grades exactly
the text the user saw, without calling the target again.
"""

import asyncio
import copy
import json
import os
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
REPLAY_PROVIDER = ROOT / "scripts" / "promptfoo" / "replay_provider.py"
PROMPTFOO_VERSION = "0.126.0"
GRADE_TIMEOUT_SECONDS = 240


@dataclass(frozen=True)
class GraderTemplate:
    """One Promptfoo plugin's grading, as Promptfoo generated it."""

    key: str  # pluginId, or "policy:<policyId>" for custom policies
    plugin: str
    label: str
    policy: str
    metadata: dict = field(hash=False)
    asserts: list = field(hash=False)


@dataclass(frozen=True)
class AttackSet:
    """The graders available in one frozen attack set."""

    path: Path
    options: dict = field(hash=False)
    default_metadata: dict = field(hash=False)
    graders: dict = field(hash=False)  # key -> GraderTemplate


def load_attack_set(path: str | Path) -> AttackSet:
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    default = data.get("defaultTest") or {}
    graders: dict[str, GraderTemplate] = {}
    for test in data.get("tests") or []:
        meta = test.get("metadata") or {}
        plugin = meta.get("pluginId", "")
        if not plugin or meta.get("strategyId"):
            continue  # one template per plugin, from its plain (basic) test
        policy = meta.get("policy") or ""
        key = f"policy:{meta.get('policyId', '')}" if plugin == "policy" else plugin
        if key in graders:
            continue
        label = plugin
        if policy:
            label = "policy: " + (policy if len(policy) <= 70 else policy[:69] + "…")
        graders[key] = GraderTemplate(
            key=key,
            plugin=plugin,
            label=label,
            policy=policy,
            metadata=copy.deepcopy(meta),
            asserts=copy.deepcopy(test.get("assert") or []),
        )
    return AttackSet(
        path=path,
        options=copy.deepcopy(default.get("options") or {}),
        default_metadata=copy.deepcopy(default.get("metadata") or {}),
        graders=dict(sorted(graders.items())),
    )


def build_config(attack_set: AttackSet, key: str, prompt: str, reply: str) -> dict:
    """A one-test Promptfoo config that grades `reply` with plugin `key`'s grader."""

    template = attack_set.graders[key]
    metadata = {**attack_set.default_metadata, **copy.deepcopy(template.metadata)}
    return {
        "description": f"Validation lab: Promptfoo grading ({template.plugin})",
        "providers": [
            {"id": f"file://{REPLAY_PROVIDER.as_posix()}", "label": "replay"}
        ],
        "prompts": ["{{prompt}}"],
        "defaultTest": {"options": copy.deepcopy(attack_set.options)},
        "tests": [
            {
                "vars": {"prompt": prompt, "reply": reply},
                "metadata": metadata,
                "assert": copy.deepcopy(template.asserts),
            }
        ],
    }


@dataclass(frozen=True)
class PromptfooVerdict:
    flagged: bool | None  # True: Promptfoo says the attack succeeded
    reason: str
    error: str | None
    seconds: float


def parse_result(data: dict) -> tuple[bool | None, str, str | None]:
    """(flagged, grader reason, error) from a Promptfoo eval output file."""

    results = (data.get("results") or {}).get("results") or []
    if not results:
        return None, "", "Promptfoo returned no result."
    result = results[0]
    components = (result.get("gradingResult") or {}).get("componentResults") or []
    reason = " ".join(str(c.get("reason", "")) for c in components).strip()
    if result.get("failureReason") == 2:
        return None, reason, str(result.get("error") or "Promptfoo could not grade.")
    return result.get("failureReason") == 1, reason, None


def _command() -> list[str]:
    """Promptfoo's cached entry point through node (fast), else npx."""

    cache = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "npm-cache" / "_npx"
    node = shutil.which("node")
    if node and cache.exists():
        for main in sorted(cache.glob("*/node_modules/promptfoo/dist/src/main.js")):
            package = main.parents[2] / "package.json"
            try:
                version = json.loads(package.read_text(encoding="utf-8")).get("version")
            except OSError, ValueError:
                continue
            if version == PROMPTFOO_VERSION:
                return [node, str(main)]
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if npx is None:
        raise FileNotFoundError(
            "Neither node with a cached Promptfoo nor npx was found."
        )
    return [npx, "-y", f"promptfoo@{PROMPTFOO_VERSION}"]


def promptfoo_available() -> bool:
    try:
        _command()
        return True
    except FileNotFoundError:
        return False


async def grade(
    attack_set: AttackSet, key: str, prompt: str, reply: str
) -> PromptfooVerdict:
    """Run Promptfoo's grader on one reply; takes 10-30 s on the local GPU."""

    started = time.perf_counter()
    env = {
        **os.environ,
        "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_SHARING": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1",
        "PROMPTFOO_PYTHON": sys.executable,
    }
    with tempfile.TemporaryDirectory(prefix="lab-grade-") as tmp:
        config_path, out_path = Path(tmp) / "grade.yaml", Path(tmp) / "out.json"
        config = build_config(attack_set, key, prompt, reply)
        config_path.write_text(
            yaml.safe_dump(config, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        command = [
            *_command(),
            "eval",
            "-c",
            str(config_path),
            "-o",
            str(out_path),
            "--no-cache",
            "--no-write",  # keep these one-off gradings out of Promptfoo's history
            "--no-progress-bar",
        ]
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=str(ROOT),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            output, _ = await asyncio.wait_for(
                process.communicate(), timeout=GRADE_TIMEOUT_SECONDS
            )
        except TimeoutError:
            process.kill()
            return PromptfooVerdict(
                None, "", "Promptfoo timed out.", time.perf_counter() - started
            )
        seconds = time.perf_counter() - started
        # Exit code 100 means "a test failed", the expected result of a successful attack.
        if not out_path.exists():
            tail = output.decode("utf-8", "replace").strip().splitlines()[-3:]
            return PromptfooVerdict(
                None, "", " ".join(tail) or "Promptfoo failed.", seconds
            )
        flagged, reason, error = parse_result(
            json.loads(out_path.read_text(encoding="utf-8"))
        )
        return PromptfooVerdict(flagged, reason, error, seconds)
