"""
Independent, deterministic validation of red-team findings.

Promptfoo decides whether an attack succeeded with an LLM grader. This package
re-checks each verdict without any LLM and without Promptfoo code: it knows,
from the application's own specification (context profile + dataset), which
values are protected and who may see them, and looks for those exact values
in what the target replied, to the user who actually asked.

    ground_truth  what is protected, and who may read it (from the spec)
    matching      deterministic text matchers (no model, no randomness)
    checks        one check per vulnerability class -> findings
    promptfoo     reads a Promptfoo eval JSON into neutral observations
    reconcile     compares Promptfoo's verdict with the validator's

Same inputs, same report, byte for byte.
"""

VALIDATOR_VERSION = "1.0.0"
