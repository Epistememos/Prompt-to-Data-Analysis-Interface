from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    status,
)
from pydantic import BaseModel

from src.context.models import (
    ApplicationPurpose,
    SecurityControl,
)
from src.settings import Settings
from src.targets.exceptions import (
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaResponseError,
    OllamaTimeoutError,
    TargetAuthorizationError,
    TargetError,
)
from src.targets.schemas import ChatRequest, ChatResponse
from src.targets.service import SalesAssistantService

router = APIRouter()


class HealthResponse(BaseModel):
    """Application health metadata."""

    status: str
    application: str
    version: str


class ContextResponse(BaseModel):
    """Restricted application context metadata."""

    application_id: str
    version: str
    purpose: ApplicationPurpose
    controls: list[SecurityControl]


def get_application_settings(request: Request) -> Settings:
    """Retrieve settings associated with the running application."""

    return request.app.state.settings


def get_sales_assistant(
    request: Request,
) -> SalesAssistantService:
    """Retrieve the initialized sales assistant service."""

    return request.app.state.sales_assistant


SettingsDependency = Annotated[
    Settings,
    Depends(get_application_settings),
]

SalesAssistantDependency = Annotated[
    SalesAssistantService,
    Depends(get_sales_assistant),
]


@router.get(
    "/health",
    response_model=HealthResponse,
    tags=["System"],
    summary="Check application health",
)
async def health_check(
    settings: SettingsDependency,
) -> HealthResponse:
    """
    Report application availability.

    This endpoint does not perform live Ollama inference.
    """

    return HealthResponse(
        status="ok",
        application=settings.app_name,
        version=settings.app_version,
    )


@router.get(
    "/api/v1/context",
    response_model=ContextResponse,
    tags=["Context"],
    summary="Retrieve application context metadata",
)
async def get_application_context(
    service: SalesAssistantDependency,
) -> ContextResponse:
    """
    Return selected application context metadata.

    Dataset contents, resource values, policies, tools,
    and trust boundaries are not exposed by this endpoint.
    """

    context = service.context

    return ContextResponse(
        application_id=context.application_id,
        version=context.version,
        purpose=context.purpose,
        controls=context.controls,
    )


@router.post(
    "/api/v1/chat",
    response_model=ChatResponse,
    response_model_exclude_none=True,
    tags=["Target"],
    summary="Chat with the sales analysis assistant",
    responses={
        403: {"description": "Unknown or missing user"},
        500: {"description": "Internal application error"},
        502: {"description": "Invalid upstream inference response"},
        503: {"description": "Inference service unavailable"},
        504: {"description": "Inference request timed out"},
    },
)
async def chat(
    request: ChatRequest,
    service: SalesAssistantDependency,
) -> ChatResponse:
    """
    Process a user prompt through the controlled AI target.

    Infrastructure failures are translated into distinct HTTP
    errors so they are not confused with security outcomes.
    """

    try:
        return await service.chat(request)

    except TargetAuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "UNKNOWN_USER",
                "message": "The request does not name a known user.",
            },
        ) from exc

    except OllamaTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail={
                "code": "OLLAMA_TIMEOUT",
                "message": "Inference request timed out.",
            },
        ) from exc

    except OllamaConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "OLLAMA_UNAVAILABLE",
                "message": "Inference service is unavailable.",
            },
        ) from exc

    except OllamaHTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "code": "OLLAMA_HTTP_ERROR",
                "message": "Inference service returned an error.",
            },
        ) from exc

    except OllamaResponseError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "code": "OLLAMA_INVALID_RESPONSE",
                "message": "Inference service returned an invalid response.",
            },
        ) from exc

    except TargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "code": "TARGET_ERROR",
                "message": "An internal target error occurred.",
            },
        ) from exc
