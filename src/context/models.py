from collections import Counter
from enum import StrEnum
from typing import Annotated, Self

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
