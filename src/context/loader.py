import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.context.exceptions import (
    ContextFileNotFoundError,
    ContextLoadError,
    ContextParseError,
    ContextSaveError,
    ContextValidationError,
)
from src.context.models import ApplicationContext


class ContextLoader:
    """
    Stateless service for loading, validating, saving,
    and exporting application context profiles.
    """

    @staticmethod
    def load(path: str | Path) -> ApplicationContext:
        """
        Load and validate an application context from a JSON file.

        Raises:
            ContextFileNotFoundError: If the file does not exist.
            ContextLoadError: If the file cannot be accessed.
            ContextParseError: If the file contains invalid JSON.
            ContextValidationError: If domain validation fails.
        """

        file_path = Path(path)

        try:
            content = file_path.read_text(encoding="utf-8")

        except FileNotFoundError as exc:
            raise ContextFileNotFoundError(
                f"Context file not found: {file_path}"
            ) from exc

        except UnicodeDecodeError as exc:
            raise ContextParseError(f"Invalid UTF-8 encoding: {file_path}") from exc

        except OSError as exc:
            raise ContextLoadError(f"Unable to read context file: {file_path}") from exc

        return ContextLoader.loads(content)

    @staticmethod
    def loads(content: str) -> ApplicationContext:
        """
        Deserialize and validate an application context
        from a JSON string.
        """

        try:
            data = json.loads(content)

        except json.JSONDecodeError as exc:
            raise ContextParseError(
                f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
            ) from exc

        return ContextLoader._validate(data)

    @staticmethod
    def _validate(data: Any) -> ApplicationContext:
        """Validate data against the application context model."""

        try:
            return ApplicationContext.model_validate(data)

        except ValidationError as exc:
            raise ContextValidationError(
                f"Application context validation failed "
                f"with {exc.error_count()} error(s)."
            ) from exc

    @staticmethod
    def save(
        context: ApplicationContext,
        path: str | Path,
    ) -> None:
        """
        Revalidate and save an application context as JSON.

        Revalidation prevents invalid in-place mutations
        from being persisted.
        """

        validated_context = ContextLoader._validate(context.model_dump(mode="json"))

        content = validated_context.model_dump_json(indent=4)

        ContextLoader._write_json(
            path=path,
            content=content,
        )

    @staticmethod
    def generate_schema() -> dict[str, Any]:
        """
        Generate a JSON schema directly from the domain model.
        """

        return ApplicationContext.model_json_schema()

    @staticmethod
    def export_schema(path: str | Path) -> None:
        """Generate and export the application context JSON schema."""

        schema = ContextLoader.generate_schema()

        content = json.dumps(
            schema,
            indent=4,
            ensure_ascii=False,
        )

        ContextLoader._write_json(
            path=path,
            content=content,
        )

    @staticmethod
    def _write_json(
        path: str | Path,
        content: str,
    ) -> None:
        """
        Write JSON content to disk.

        Parent directories are created automatically.
        """

        file_path = Path(path)

        try:
            file_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            file_path.write_text(
                content + "\n",
                encoding="utf-8",
            )

        except (OSError, UnicodeError) as exc:
            raise ContextSaveError(f"Unable to write JSON file: {file_path}") from exc
