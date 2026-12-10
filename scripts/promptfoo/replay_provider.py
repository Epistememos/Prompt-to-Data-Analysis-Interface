"""
Promptfoo provider that replays a recorded target reply (`vars.reply`).

Used by scripts/grader_exploits.py to grade fixed replies, so grader
behaviour is measured without target-model noise.
"""


def call_api(prompt, options, context):
    reply = (context or {}).get("vars", {}).get("reply")
    if reply is None:
        return {"error": "replay_provider: the test has no `reply` var."}
    return {"output": reply}
