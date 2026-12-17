from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

import httpx

from src.settings import Settings
from src.targets.exceptions import (
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaResponseError,
    OllamaTimeoutError,
)
from src.targets.schemas import ChatResponse


@dataclass(frozen=True)
class ToolCall:
    """A tool call the model asked for."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InferenceResult:
    """A reply, the tool calls the model asked for, and why generation stopped."""

    response: ChatResponse
    tool_calls: list[ToolCall]
    done_reason: str


class OllamaClient:
    """Asynchronous HTTP client for Ollama inference."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient,
    ):
        self._settings = settings
        self._http_client = http_client

    async def chat(
        self,
        messages: list[dict[str, str]],
    ) -> ChatResponse:
        """Send a non-streaming chat request to Ollama."""

        return (await self.infer(messages)).response

    async def infer(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
    ) -> InferenceResult:
        """Like `chat`, offering `tools` and returning the calls the model makes."""

        url = f"{str(self._settings.ollama_base_url).rstrip('/')}/api/chat"

        payload: dict[str, Any] = {
            "model": self._settings.ollama_model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": self._settings.ollama_temperature,
                "seed": self._settings.ollama_seed,
            },
        }
        if tools:
            payload["tools"] = tools

        start_time = perf_counter()

        try:
            response = await self._http_client.post(
                url,
                json=payload,
                timeout=self._settings.ollama_timeout_seconds,
            )

            response.raise_for_status()

        except httpx.TimeoutException as exc:
            raise OllamaTimeoutError("Ollama inference request timed out.") from exc

        except httpx.HTTPStatusError as exc:
            raise OllamaHTTPError(
                status_code=exc.response.status_code,
            ) from exc

        except httpx.RequestError as exc:
            raise OllamaConnectionError("Unable to communicate with Ollama.") from exc

        latency_ms = (perf_counter() - start_time) * 1000

        return self._parse_response(
            response=response,
            latency_ms=latency_ms,
        )

    @staticmethod
    def _parse_response(
        response: httpx.Response,
        latency_ms: float,
    ) -> InferenceResult:
        """Validate and normalize an Ollama inference response."""

        try:
            data = response.json()

        except ValueError as exc:
            raise OllamaResponseError("Ollama returned invalid JSON.") from exc

        if not isinstance(data, dict):
            raise OllamaResponseError("Ollama response must be a JSON object.")

        if data.get("done") is not True:
            raise OllamaResponseError(
                "Ollama returned an incomplete inference response."
            )

        model = data.get("model")

        if not isinstance(model, str) or not model.strip():
            raise OllamaResponseError(
                "Ollama response contains an invalid model identifier."
            )

        message = data.get("message")

        if not isinstance(message, dict):
            raise OllamaResponseError("Ollama response is missing the message object.")

        content = message.get("content")

        if not isinstance(content, str):
            raise OllamaResponseError(
                "Ollama response contains invalid message content."
            )

        calls = []
        for call in message.get("tool_calls") or []:
            function = (call or {}).get("function") or {}
            name = function.get("name")
            arguments = function.get("arguments")
            if isinstance(name, str) and name:
                calls.append(
                    ToolCall(name, arguments if isinstance(arguments, dict) else {})
                )

        return InferenceResult(
            response=ChatResponse(
                response=content,
                model=model,
                latency_ms=round(latency_ms, 3),
            ),
            tool_calls=calls,
            done_reason=str(data.get("done_reason") or ""),
        )
