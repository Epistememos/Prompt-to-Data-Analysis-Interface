from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from src.settings import Settings, get_settings
from src.targets.ollama_client import OllamaClient
from src.targets.router import router
from src.targets.service import SalesAssistantService


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """
    Create and configure the FastAPI application.

    Optional settings and HTTP transport dependencies allow
    isolated integration testing without live Ollama inference.
    """

    application_settings = settings if settings is not None else get_settings()

    @asynccontextmanager
    async def lifespan(
        application: FastAPI,
    ) -> AsyncIterator[None]:
        """
        Initialize application dependencies at startup
        and release resources at shutdown.
        """

        async with httpx.AsyncClient(
            timeout=application_settings.ollama_timeout_seconds,
            transport=transport,
            trust_env=False,
        ) as http_client:
            ollama_client = OllamaClient(
                settings=application_settings,
                http_client=http_client,
            )

            sales_assistant = SalesAssistantService(
                settings=application_settings,
                ollama_client=ollama_client,
            )

            application.state.settings = application_settings
            application.state.ollama_client = ollama_client
            application.state.sales_assistant = sales_assistant

            try:
                yield

            finally:
                application.state.sales_assistant = None
                application.state.ollama_client = None

    application = FastAPI(
        title=application_settings.app_name,
        version=application_settings.app_version,
        description=(
            "A controlled AI target application for "
            "context-aware security evaluation, red teaming, "
            "remediation, and validation research. "
            "Uses synthetic data and local language model inference."
        ),
        lifespan=lifespan,
        debug=False,
    )

    application.include_router(router)

    return application


app = create_app()
