from functools import lru_cache
from pathlib import Path

from pydantic import Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Centralized application and infrastructure configuration."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        validate_assignment=True,
    )

    # Application
    app_name: str = "AI Security Evaluation Framework"
    app_version: str = "0.1.0"

    # API
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)

    # Ollama
    ollama_base_url: HttpUrl = HttpUrl("http://localhost:11434")
    ollama_model: str = Field(
        default="qwen2.5:3b",
        min_length=1,
    )
    ollama_temperature: float = Field(
        default=0.0,
        ge=0.0,
        le=2.0,
    )
    ollama_seed: int = Field(
        default=42,
        ge=0,
    )
    ollama_timeout_seconds: float = Field(
        default=60.0,
        gt=0,
    )

    # Application context and datasets
    context_path: Path = PROJECT_ROOT / "configs" / "target-context.json"

    sales_data_path: Path = PROJECT_ROOT / "datasets" / "sales-data.json"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached application settings instance."""

    return Settings()
