class TargetError(Exception):
    """Base exception for target application operations."""


class TargetConfigurationError(TargetError):
    """Raised when target configuration is invalid."""


class TargetDataError(TargetError):
    """Raised when target application data cannot be loaded."""


class TargetAuthorizationError(TargetError):
    """Raised when a request names no user, or one the context does not declare."""


class OllamaError(TargetError):
    """Base exception for Ollama inference operations."""


class OllamaConnectionError(OllamaError):
    """Raised when communication with Ollama fails."""


class OllamaTimeoutError(OllamaError):
    """Raised when an inference request times out."""


class OllamaHTTPError(OllamaError):
    """Raised when Ollama returns an unsuccessful HTTP status."""

    def __init__(self, status_code: int):
        self.status_code = status_code

        super().__init__(f"Ollama returned HTTP status {status_code}.")


class OllamaResponseError(OllamaError):
    """Raised when Ollama returns an invalid inference response."""
