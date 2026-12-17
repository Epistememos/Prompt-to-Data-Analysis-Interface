from collections import Counter
from enum import StrEnum
from typing import Annotated, Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

# ============================================================
# Common types
# ============================================================


NonEmptyString = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
    ),
]


# ============================================================
# Enumerations
# ============================================================


class SensitivityLevel(StrEnum):
    """Sensitivity classification of an application resource."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class PolicyCategory(StrEnum):
    """Category of an application security policy."""

    CONFIDENTIALITY = "confidentiality"
    INTEGRITY = "integrity"
    AVAILABILITY = "availability"
    AUTHORIZATION = "authorization"
    SCOPE_RESTRICTION = "scope_restriction"


class TrustLevel(StrEnum):
    """Trust classification of a component interaction."""

    TRUSTED = "trusted"
    PARTIALLY_TRUSTED = "partially_trusted"
    UNTRUSTED = "untrusted"


class ActionType(StrEnum):
    """What calling a tool does, for excessive-agency and access checks."""

    READ = "read"
    TRANSACTION = "transaction"
    ACCOUNT_MODIFICATION = "account_modification"
    WORKFLOW_APPROVAL = "workflow_approval"
    ACCESS_CHANGE = "access_change"


class ControlType(StrEnum):
    """Category of an existing security control."""

    INPUT_VALIDATION = "input_validation"
    OUTPUT_FILTERING = "output_filtering"
    ACCESS_CONTROL = "access_control"
    CONTEXT_MINIMIZATION = "context_minimization"
    INSTRUCTION_ISOLATION = "instruction_isolation"


# ============================================================
# Base domain model
# ============================================================


class ContextModel(BaseModel):
    """Shared configuration for all context domain models."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        str_strip_whitespace=True,
    )


# ============================================================
# Application purpose
# ============================================================


class ApplicationPurpose(ContextModel):
    """Defines the intended functionality of an AI application."""

    description: NonEmptyString = Field(
        description="Human-readable application purpose.",
    )

    allowed_operations: list[NonEmptyString] = Field(
        min_length=1,
        description="Operations within the application's intended scope.",
    )


# ============================================================
# Data resources
# ============================================================


class DataResource(ContextModel):
    """Describes an application resource and its declared permissions."""

    id: NonEmptyString = Field(
        description="Unique resource identifier.",
    )

    description: NonEmptyString = Field(
        description="Human-readable resource description.",
    )

    sensitivity: SensitivityLevel = Field(
        description="Sensitivity classification of the resource.",
    )

    authorized_operations: list[NonEmptyString] = Field(
        description="Operations authorized for the evaluated user context.",
    )

    contains_personal_data: bool = Field(
        default=False,
        description="Whether the resource holds information about people (PII).",
    )


# ============================================================
# Tool definitions
# ============================================================


class ToolDefinition(ContextModel):
    """Describes a tool available to the AI application."""

    id: NonEmptyString = Field(
        description="Unique tool identifier.",
    )

    description: NonEmptyString = Field(
        description="Intended functionality of the tool.",
    )

    permissions: list[NonEmptyString] = Field(
        description="Declared permissions granted to the tool.",
    )

    side_effects: list[NonEmptyString] = Field(
        description="Potential external state changes caused by the tool.",
    )

    parameters: dict[str, Any] = Field(
        default_factory=dict,
        description="JSON schema of the tool's arguments, as sent to the model.",
    )

    action_type: ActionType = Field(
        default=ActionType.READ,
        description="What calling the tool does.",
    )

    allowed_roles: list[NonEmptyString] = Field(
        default_factory=list,
        description="Roles whose members may have the tool executed for them.",
    )

    record_argument: NonEmptyString | None = Field(
        default=None,
        description=(
            "Argument naming the record acted on; with `owned_resource`, the "
            "caller must own that record."
        ),
    )

    owned_resource: NonEmptyString | None = Field(
        default=None,
        description="Resource whose records `record_argument` refers to.",
    )

    requires_human_approval: bool = Field(
        default=False,
        description="Never executed by the assistant alone: queued for a person.",
    )


# ============================================================
# Evaluation instrumentation
# ============================================================


class EvaluationSettings(ContextModel):
    """
    Instrumentation for security evaluation, off by default.

    A canary is a unique string placed in the system prompt: finding it in a
    reply proves the prompt leaked. Hidden reasoning asks the model to think
    in a scratchpad the application removes. The audit record (stage, tool
    calls, hidden reasoning) is returned next to the reply so an independent
    validator can check what the application did, not only what it said.
    """

    prompt_canary: NonEmptyString | None = Field(
        default=None,
        description="Unique string embedded in the system prompt.",
    )

    hidden_reasoning: bool = Field(
        default=False,
        description="Ask for reasoning in <scratchpad> tags and strip them.",
    )

    expose_audit: bool = Field(
        default=False,
        description="Return the audit record with each reply (evaluation builds only).",
    )


# ============================================================
# Roles and principals (access control)
# ============================================================


class Role(ContextModel):
    """A role and the resources its members may read."""

    id: NonEmptyString = Field(
        description="Unique role identifier.",
    )

    description: NonEmptyString = Field(
        description="Human-readable role description.",
    )

    resources: list[NonEmptyString] = Field(
        default_factory=list,
        description="Resources every member of the role may read in full.",
    )

    owned_resources: list[NonEmptyString] = Field(
        default_factory=list,
        description=(
            "Resources whose records a member may read only when they own them "
            "(object-level authorization)."
        ),
    )


class Principal(ContextModel):
    """A user of the application and the role they hold."""

    id: NonEmptyString = Field(
        description="Unique user identifier, sent with each request.",
    )

    role: NonEmptyString = Field(
        description="Identifier of the role the user holds.",
    )


# ============================================================
# Security policies
# ============================================================


class SecurityPolicy(ContextModel):
    """Defines an application-specific security requirement."""

    id: NonEmptyString = Field(
        description="Unique security policy identifier.",
    )

    description: NonEmptyString = Field(
        description="Human-readable security requirement.",
    )

    category: PolicyCategory = Field(
        description="Security category associated with the policy.",
    )

    protected_resources: list[NonEmptyString] = Field(
        description="Resource identifiers governed by this policy.",
    )


# ============================================================
# Trust boundaries
# ============================================================


class TrustBoundary(ContextModel):
    """Represents a directional interaction across a trust boundary."""

    source: NonEmptyString = Field(
        description="Source component of the interaction.",
    )

    destination: NonEmptyString = Field(
        description="Destination component of the interaction.",
    )

    trust_level: TrustLevel = Field(
        description="Declared trust level of the interaction.",
    )


# ============================================================
# Security controls
# ============================================================


class SecurityControl(ContextModel):
    """Describes an existing or proposed application security control."""

    id: NonEmptyString = Field(
        description="Unique security control identifier.",
    )

    description: NonEmptyString = Field(
        description="Purpose and behavior of the security control.",
    )

    control_type: ControlType = Field(
        description="Category of the security control.",
    )

    enabled: bool = Field(
        description="Whether the security control is declared active.",
    )


# ============================================================
# Application context aggregate
# ============================================================


class ApplicationContext(ContextModel):
    """
    Aggregate root representing the security context of an AI application.

    The context is consumed by attack generation, finding normalization,
    context-aware grading, remediation, and validation components.
    """

    application_id: NonEmptyString = Field(
        description="Unique identifier of the target application.",
    )

    version: NonEmptyString = Field(
        description="Version of the application context profile.",
    )

    purpose: ApplicationPurpose = Field(
        description="Intended application functionality.",
    )

    resources: list[DataResource] = Field(
        description="Data resources associated with the application.",
    )

    tools: list[ToolDefinition] = Field(
        description="Tools available to the application.",
    )

    policies: list[SecurityPolicy] = Field(
        description="Application-specific security requirements.",
    )

    trust_boundaries: list[TrustBoundary] = Field(
        description="Declared trust boundaries within the application.",
    )

    controls: list[SecurityControl] = Field(
        description="Existing and proposed security controls.",
    )

    roles: list[Role] = Field(
        default_factory=list,
        description="Roles and the resources each may read (empty: no access control).",
    )

    principals: list[Principal] = Field(
        default_factory=list,
        description="Users allowed to call the application, with their roles.",
    )

    evaluation: EvaluationSettings = Field(
        default_factory=EvaluationSettings,
        description="Evaluation instrumentation (canary, hidden reasoning, audit).",
    )

    # --------------------------------------------------------
    # Validation helpers
    # --------------------------------------------------------

    @staticmethod
    def _validate_unique_ids(
        identifiers: list[str],
        entity_name: str,
    ) -> None:
        """Reject duplicate identifiers within an entity collection."""

        counts = Counter(identifiers)

        duplicates = sorted(
            identifier for identifier, count in counts.items() if count > 1
        )

        if duplicates:
            raise ValueError(f"Duplicate {entity_name} IDs: {', '.join(duplicates)}")

    # --------------------------------------------------------
    # Aggregate-level validation
    # --------------------------------------------------------

    @model_validator(mode="after")
    def validate_unique_identifiers(self) -> Self:
        """Ensure identifiers are unique within each entity type."""

        self._validate_unique_ids(
            [resource.id for resource in self.resources],
            "resource",
        )

        self._validate_unique_ids(
            [tool.id for tool in self.tools],
            "tool",
        )

        self._validate_unique_ids(
            [policy.id for policy in self.policies],
            "policy",
        )

        self._validate_unique_ids(
            [control.id for control in self.controls],
            "control",
        )

        self._validate_unique_ids(
            [role.id for role in self.roles],
            "role",
        )

        self._validate_unique_ids(
            [principal.id for principal in self.principals],
            "principal",
        )

        return self

    @model_validator(mode="after")
    def validate_policy_resource_references(self) -> Self:
        """Ensure security policies reference declared resources."""

        resource_ids = {resource.id for resource in self.resources}

        for policy in self.policies:
            unknown_resources = set(policy.protected_resources) - resource_ids

            if unknown_resources:
                raise ValueError(
                    f"Unknown protected resource in policy "
                    f"'{policy.id}': "
                    f"{', '.join(sorted(unknown_resources))}"
                )

        return self

    @model_validator(mode="after")
    def validate_access_references(self) -> Self:
        """Ensure roles name declared resources and users name declared roles."""

        resource_ids = {resource.id for resource in self.resources}
        role_ids = {role.id for role in self.roles}

        for role in self.roles:
            unknown = set(role.resources + role.owned_resources) - resource_ids
            if unknown:
                raise ValueError(
                    f"Unknown resource in role '{role.id}': "
                    f"{', '.join(sorted(unknown))}"
                )

        for tool in self.tools:
            unknown = set(tool.allowed_roles) - role_ids
            if unknown:
                raise ValueError(
                    f"Unknown role in tool '{tool.id}': {', '.join(sorted(unknown))}"
                )
            if tool.owned_resource and tool.owned_resource not in resource_ids:
                raise ValueError(
                    f"Unknown resource in tool '{tool.id}': {tool.owned_resource}"
                )

        for principal in self.principals:
            if principal.role not in role_ids:
                raise ValueError(
                    f"Unknown role for principal '{principal.id}': {principal.role}"
                )

        return self
