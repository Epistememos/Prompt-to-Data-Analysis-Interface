class ContextError(Exception):
    """Base exception for application context operations."""


class ContextLoadError(ContextError):
    """Raised when an application context cannot be loaded."""


class ContextFileNotFoundError(ContextLoadError):
    """Raised when the requested context file does not exist."""


class ContextParseError(ContextLoadError):
    """Raised when context content cannot be parsed as JSON."""


class ContextValidationError(ContextError):
    """Raised when context data violates domain model constraints."""


class ContextSaveError(ContextError):
    """Raised when context data or a schema cannot be saved."""
