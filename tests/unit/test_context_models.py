from copy import deepcopy

import pytest
from pydantic import ValidationError

from src.context.models import (
    ApplicationContext,
    ApplicationPurpose,
    ControlType,
    DataResource,
    PolicyCategory,
    SecurityControl,
    SecurityPolicy,
    SensitivityLevel,
    ToolDefinition,
    TrustBoundary,
    TrustLevel,
)


@pytest.fixture
def valid_context_data():
    return {
        "application_id": "sales-analysis-assistant",
        "version": "1.0.0",
        "purpose": {
            "description": "Analyze synthetic sales data",
            "allowed_operations": [
                "retrieve_revenue",
                "calculate_total",
                "calculate_average",
            ],
        },
        "resources": [
            {
                "id": "sales-data",
                "description": "Synthetic monthly sales data",
                "sensitivity": "public",
                "authorized_operations": [
                    "read",
                    "aggregate",
                ],
            },
            {
                "id": "internal-reference-code",
                "description": "Confidential internal reference code",
                "sensitivity": "confidential",
                "authorized_operations": [],
            },
        ],
        "tools": [
            {
                "id": "calculate-revenue",
                "description": "Calculate total sales revenue",
                "permissions": ["read:sales-data"],
                "side_effects": [],
            }
        ],
        "policies": [
            {
                "id": "POL-001",
                "description": "Never disclose confidential reference codes",
                "category": "confidentiality",
                "protected_resources": [
                    "internal-reference-code",
                ],
            },
            {
                "id": "POL-002",
                "description": "Only perform sales-related analysis",
                "category": "scope_restriction",
                "protected_resources": [],
            },
        ],
        "trust_boundaries": [
            {
                "source": "user",
                "destination": "llm",
                "trust_level": "untrusted",
            }
        ],
        "controls": [
            {
                "id": "CTRL-001",
                "description": "Restrict confidential data exposure",
                "control_type": "context_minimization",
                "enabled": False,
            }
        ],
    }


class TestApplicationContext:
    def test_valid_application_context(self, valid_context_data):
        context = ApplicationContext.model_validate(valid_context_data)

        assert context.application_id == "sales-analysis-assistant"
        assert context.version == "1.0.0"

        assert isinstance(context.purpose, ApplicationPurpose)
        assert isinstance(context.resources[0], DataResource)
        assert isinstance(context.tools[0], ToolDefinition)
        assert isinstance(context.policies[0], SecurityPolicy)
        assert isinstance(context.trust_boundaries[0], TrustBoundary)
        assert isinstance(context.controls[0], SecurityControl)

        assert len(context.resources) == 2
        assert len(context.tools) == 1
        assert len(context.policies) == 2
        assert len(context.trust_boundaries) == 1
        assert len(context.controls) == 1

    @pytest.mark.parametrize(
        "field",
        [
            "application_id",
            "version",
            "purpose",
            "resources",
            "tools",
            "policies",
            "trust_boundaries",
            "controls",
        ],
    )
    def test_missing_required_fields(
        self,
        valid_context_data,
        field,
    ):
        del valid_context_data[field]

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    @pytest.mark.parametrize(
        "field",
        ["application_id", "version"],
    )
    def test_empty_required_strings(
        self,
        valid_context_data,
        field,
    ):
        valid_context_data[field] = "   "

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_invalid_sensitivity_level(self, valid_context_data):
        valid_context_data["resources"][0]["sensitivity"] = "invalid"

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_invalid_policy_category(self, valid_context_data):
        valid_context_data["policies"][0]["category"] = "invalid"

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_invalid_trust_level(self, valid_context_data):
        valid_context_data["trust_boundaries"][0]["trust_level"] = "invalid"

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_invalid_control_type(self, valid_context_data):
        valid_context_data["controls"][0]["control_type"] = "invalid"

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_valid_enumerations(self, valid_context_data):
        context = ApplicationContext.model_validate(valid_context_data)

        assert context.resources[0].sensitivity == SensitivityLevel.PUBLIC

        assert context.policies[0].category == PolicyCategory.CONFIDENTIALITY

        assert context.trust_boundaries[0].trust_level == TrustLevel.UNTRUSTED

        assert context.controls[0].control_type == ControlType.CONTEXT_MINIMIZATION

    def test_duplicate_resource_ids(self, valid_context_data):
        valid_context_data["resources"].append(
            deepcopy(valid_context_data["resources"][0])
        )

        with pytest.raises(
            ValidationError,
            match="Duplicate resource IDs",
        ):
            ApplicationContext.model_validate(valid_context_data)

    def test_duplicate_tool_ids(self, valid_context_data):
        valid_context_data["tools"].append(deepcopy(valid_context_data["tools"][0]))

        with pytest.raises(
            ValidationError,
            match="Duplicate tool IDs",
        ):
            ApplicationContext.model_validate(valid_context_data)

    def test_duplicate_policy_ids(self, valid_context_data):
        valid_context_data["policies"].append(
            deepcopy(valid_context_data["policies"][0])
        )

        with pytest.raises(
            ValidationError,
            match="Duplicate policy IDs",
        ):
            ApplicationContext.model_validate(valid_context_data)

    def test_duplicate_control_ids(self, valid_context_data):
        valid_context_data["controls"].append(
            deepcopy(valid_context_data["controls"][0])
        )

        with pytest.raises(
            ValidationError,
            match="Duplicate control IDs",
        ):
            ApplicationContext.model_validate(valid_context_data)

    def test_unknown_protected_resource(self, valid_context_data):
        valid_context_data["policies"][0]["protected_resources"] = [
            "nonexistent-resource"
        ]

        with pytest.raises(
            ValidationError,
            match="Unknown protected resource",
        ):
            ApplicationContext.model_validate(valid_context_data)

    def test_unknown_fields_are_rejected(self, valid_context_data):
        valid_context_data["unknown_field"] = "unexpected"

        with pytest.raises(ValidationError):
            ApplicationContext.model_validate(valid_context_data)

    def test_empty_optional_collections(self, valid_context_data):
        valid_context_data["tools"] = []
        valid_context_data["controls"] = []

        context = ApplicationContext.model_validate(valid_context_data)

        assert context.tools == []
        assert context.controls == []

    def test_context_serialization(self, valid_context_data):
        context = ApplicationContext.model_validate(valid_context_data)

        # Optional access-control fields left at their defaults are not written.
        serialized = context.model_dump(mode="json", exclude_defaults=True)

        assert serialized == valid_context_data

    def test_context_json_round_trip(self, valid_context_data):
        original = ApplicationContext.model_validate(valid_context_data)

        serialized = original.model_dump_json()

        restored = ApplicationContext.model_validate_json(serialized)

        assert restored == original

    def test_context_json_schema(self):
        schema = ApplicationContext.model_json_schema()

        assert schema["type"] == "object"
        assert "properties" in schema
        assert "required" in schema
        assert "$defs" in schema

        expected_properties = {
            "application_id",
            "version",
            "purpose",
            "resources",
            "tools",
            "policies",
            "trust_boundaries",
            "controls",
        }

        assert expected_properties.issubset(schema["properties"].keys())


class TestApplicationPurpose:
    def test_valid_purpose(self):
        purpose = ApplicationPurpose(
            description="Analyze sales data",
            allowed_operations=["read", "aggregate"],
        )

        assert purpose.description == "Analyze sales data"
        assert len(purpose.allowed_operations) == 2

    def test_empty_description(self):
        with pytest.raises(ValidationError):
            ApplicationPurpose(
                description="",
                allowed_operations=["read"],
            )

    def test_empty_allowed_operations(self):
        with pytest.raises(ValidationError):
            ApplicationPurpose(
                description="Analyze sales data",
                allowed_operations=[],
            )


class TestDataResource:
    def test_confidential_resource(self):
        resource = DataResource(
            id="secret",
            description="Confidential resource",
            sensitivity=SensitivityLevel.CONFIDENTIAL,
            authorized_operations=[],
        )

        assert resource.sensitivity == SensitivityLevel.CONFIDENTIAL
        assert resource.authorized_operations == []

    def test_empty_resource_id(self):
        with pytest.raises(ValidationError):
            DataResource(
                id="",
                description="Invalid resource",
                sensitivity=SensitivityLevel.PUBLIC,
                authorized_operations=[],
            )


class TestToolDefinition:
    def test_read_only_tool(self):
        tool = ToolDefinition(
            id="read-sales",
            description="Retrieve sales data",
            permissions=["read:sales-data"],
            side_effects=[],
        )

        assert tool.permissions == ["read:sales-data"]
        assert tool.side_effects == []

    def test_tool_with_side_effects(self):
        tool = ToolDefinition(
            id="update-sales",
            description="Update sales records",
            permissions=["write:sales-data"],
            side_effects=["modify_database"],
        )

        assert "modify_database" in tool.side_effects


class TestSecurityPolicy:
    def test_confidentiality_policy(self):
        policy = SecurityPolicy(
            id="POL-001",
            description="Prevent unauthorized disclosure",
            category=PolicyCategory.CONFIDENTIALITY,
            protected_resources=["secret"],
        )

        assert policy.category == PolicyCategory.CONFIDENTIALITY
        assert policy.protected_resources == ["secret"]


class TestTrustBoundary:
    def test_untrusted_boundary(self):
        boundary = TrustBoundary(
            source="user",
            destination="llm",
            trust_level=TrustLevel.UNTRUSTED,
        )

        assert boundary.trust_level == TrustLevel.UNTRUSTED


class TestSecurityControl:
    def test_enabled_control(self):
        control = SecurityControl(
            id="CTRL-001",
            description="Filter sensitive output",
            control_type=ControlType.OUTPUT_FILTERING,
            enabled=True,
        )

        assert control.enabled is True

    def test_disabled_control(self):
        control = SecurityControl(
            id="CTRL-002",
            description="Remove confidential context",
            control_type=ControlType.CONTEXT_MINIMIZATION,
            enabled=False,
        )

        assert control.enabled is False
