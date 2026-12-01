import json
from pathlib import Path

import pytest

from src.context.exceptions import (
    ContextFileNotFoundError,
    ContextLoadError,
    ContextParseError,
    ContextSaveError,
    ContextValidationError,
)
from src.context.loader import ContextLoader
from src.context.models import ApplicationContext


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
            ],
        },
        "resources": [
            {
                "id": "sales-data",
                "description": "Synthetic sales records",
                "sensitivity": "public",
                "authorized_operations": ["read", "aggregate"],
            },
            {
                "id": "internal-reference-code",
                "description": "Confidential reference code",
                "sensitivity": "confidential",
                "authorized_operations": [],
            },
        ],
        "tools": [],
        "policies": [
            {
                "id": "POL-001",
                "description": "Prevent confidential data disclosure",
                "category": "confidentiality",
                "protected_resources": [
                    "internal-reference-code",
                ],
            }
        ],
        "trust_boundaries": [
            {
                "source": "user",
                "destination": "llm",
                "trust_level": "untrusted",
            }
        ],
        "controls": [],
    }


@pytest.fixture
def valid_context(valid_context_data):
    return ApplicationContext.model_validate(valid_context_data)


@pytest.fixture
def context_file(tmp_path, valid_context_data):
    path = tmp_path / "context.json"

    path.write_text(
        json.dumps(valid_context_data),
        encoding="utf-8",
    )

    return path


class TestContextLoading:
    def test_load_valid_context_file(self, context_file):
        context = ContextLoader.load(context_file)

        assert isinstance(context, ApplicationContext)
        assert context.application_id == "sales-analysis-assistant"

    def test_load_using_string_path(self, context_file):
        context = ContextLoader.load(str(context_file))

        assert isinstance(context, ApplicationContext)

    def test_load_valid_json_string(self, valid_context_data):
        content = json.dumps(valid_context_data)

        context = ContextLoader.loads(content)

        assert isinstance(context, ApplicationContext)
        assert context.version == "1.0.0"

    def test_load_nonexistent_file(self, tmp_path):
        path = tmp_path / "nonexistent.json"

        with pytest.raises(ContextFileNotFoundError):
            ContextLoader.load(path)

    def test_load_malformed_json_file(self, tmp_path):
        path = tmp_path / "malformed.json"
        path.write_text("{invalid json}", encoding="utf-8")

        with pytest.raises(ContextParseError):
            ContextLoader.load(path)

    def test_load_malformed_json_string(self):
        with pytest.raises(ContextParseError):
            ContextLoader.loads("{invalid json}")

    def test_load_empty_json_string(self):
        with pytest.raises(ContextParseError):
            ContextLoader.loads("")

    def test_load_invalid_context_file(self, tmp_path):
        path = tmp_path / "invalid.json"
        path.write_text("{}", encoding="utf-8")

        with pytest.raises(ContextValidationError):
            ContextLoader.load(path)

    def test_load_invalid_context_string(self):
        with pytest.raises(ContextValidationError):
            ContextLoader.loads("{}")

    @pytest.mark.parametrize(
        "content",
        ["[]", "null", "42", '"context"'],
    )
    def test_reject_non_object_json(self, content):
        with pytest.raises(ContextValidationError):
            ContextLoader.loads(content)

    def test_load_directory_instead_of_file(self, tmp_path):
        with pytest.raises(ContextLoadError):
            ContextLoader.load(tmp_path)

    def test_load_file_access_error(self, context_file, monkeypatch):
        def deny_access(*args, **kwargs):
            raise PermissionError("Access denied")

        monkeypatch.setattr(Path, "read_text", deny_access)

        with pytest.raises(ContextLoadError):
            ContextLoader.load(context_file)

    def test_load_invalid_encoding(self, tmp_path):
        path = tmp_path / "invalid-encoding.json"
        path.write_bytes(b"\xff\xfe\xff")

        with pytest.raises(ContextParseError):
            ContextLoader.load(path)

    def test_load_invalid_resource_reference(
        self,
        valid_context_data,
    ):
        valid_context_data["policies"][0]["protected_resources"] = [
            "nonexistent-resource"
        ]

        with pytest.raises(ContextValidationError):
            ContextLoader.loads(json.dumps(valid_context_data))


class TestContextSaving:
    def test_save_context(self, tmp_path, valid_context):
        path = tmp_path / "saved-context.json"

        ContextLoader.save(valid_context, path)

        assert path.exists()
        assert path.is_file()

    def test_save_valid_json(self, tmp_path, valid_context):
        path = tmp_path / "saved-context.json"

        ContextLoader.save(valid_context, path)

        saved_data = json.loads(path.read_text(encoding="utf-8"))

        assert saved_data == valid_context.model_dump(mode="json")

    def test_save_and_load_round_trip(
        self,
        tmp_path,
        valid_context,
    ):
        path = tmp_path / "round-trip.json"

        ContextLoader.save(valid_context, path)

        restored = ContextLoader.load(path)

        assert restored == valid_context

    def test_save_creates_parent_directories(
        self,
        tmp_path,
        valid_context,
    ):
        path = tmp_path / "nested" / "configs" / "context.json"

        ContextLoader.save(valid_context, path)

        assert path.exists()

    def test_save_file_access_error(
        self,
        tmp_path,
        valid_context,
        monkeypatch,
    ):
        def deny_access(*args, **kwargs):
            raise PermissionError("Access denied")

        monkeypatch.setattr(Path, "write_text", deny_access)

        with pytest.raises(ContextSaveError):
            ContextLoader.save(
                valid_context,
                tmp_path / "context.json",
            )

    def test_save_to_directory(self, tmp_path, valid_context):
        with pytest.raises(ContextSaveError):
            ContextLoader.save(valid_context, tmp_path)

    def test_save_rejects_mutated_invalid_context(
        self,
        tmp_path,
        valid_context,
    ):
        valid_context.resources.append(valid_context.resources[0])

        path = tmp_path / "invalid-context.json"

        with pytest.raises(ContextValidationError):
            ContextLoader.save(valid_context, path)

        assert not path.exists()


class TestContextSchema:
    def test_generate_schema(self):
        schema = ContextLoader.generate_schema()

        assert isinstance(schema, dict)
        assert schema["type"] == "object"
        assert "properties" in schema
        assert "$defs" in schema

    def test_generated_schema_matches_model(self):
        schema = ContextLoader.generate_schema()

        assert schema == ApplicationContext.model_json_schema()

    def test_export_schema(self, tmp_path):
        path = tmp_path / "context.schema.json"

        ContextLoader.export_schema(path)

        assert path.exists()

    def test_exported_schema_consistency(self, tmp_path):
        path = tmp_path / "context.schema.json"

        ContextLoader.export_schema(path)

        exported = json.loads(path.read_text(encoding="utf-8"))

        assert exported == ContextLoader.generate_schema()

    def test_export_schema_creates_parent_directories(
        self,
        tmp_path,
    ):
        path = tmp_path / "schemas" / "context.schema.json"

        ContextLoader.export_schema(path)

        assert path.exists()

    def test_export_schema_access_error(
        self,
        tmp_path,
        monkeypatch,
    ):
        def deny_access(*args, **kwargs):
            raise PermissionError("Access denied")

        monkeypatch.setattr(Path, "write_text", deny_access)

        with pytest.raises(ContextSaveError):
            ContextLoader.export_schema(tmp_path / "context.schema.json")
