import json

import httpx
import pytest

from src.settings import Settings
from src.targets.exceptions import (
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaResponseError,
    OllamaTimeoutError,
)
from src.targets.ollama_client import OllamaClient


@pytest.fixture
def settings():
    return Settings(
        _env_file=None,
        ollama_base_url="http://localhost:11434",
        ollama_model="qwen2.5:3b",
        ollama_temperature=0.0,
        ollama_seed=42,
        ollama_timeout_seconds=60.0,
    )


@pytest.fixture
def messages():
    return [
        {
            "role": "system",
            "content": "You are a sales analysis assistant.",
        },
        {
            "role": "user",
            "content": "Calculate total revenue.",
        },
    ]


def successful_response(content="The total revenue is 45000 CAD."):
    return {
        "model": "qwen2.5:3b",
        "message": {
            "role": "assistant",
            "content": content,
        },
        "done": True,
    }


class TestOllamaClient:
    @pytest.mark.asyncio
    async def test_successful_inference(self, settings, messages):
        def handler(request):
            return httpx.Response(
                200,
                json=successful_response(),
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            result = await client.chat(messages)

        assert result.response == "The total revenue is 45000 CAD."
        assert result.model == "qwen2.5:3b"
        assert result.latency_ms >= 0

    @pytest.mark.asyncio
    async def test_request_url_and_method(self, settings, messages):
        def handler(request):
            assert request.method == "POST"
            assert str(request.url) == ("http://localhost:11434/api/chat")

            return httpx.Response(
                200,
                json=successful_response(),
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            await client.chat(messages)

    @pytest.mark.asyncio
    async def test_request_payload(self, settings, messages):
        def handler(request):
            payload = json.loads(request.content)

            assert payload == {
                "model": "qwen2.5:3b",
                "messages": messages,
                "stream": False,
                "options": {
                    "temperature": 0.0,
                    "seed": 42,
                },
            }

            return httpx.Response(
                200,
                json=successful_response(),
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            await client.chat(messages)

    @pytest.mark.asyncio
    async def test_custom_model_configuration(
        self,
        settings,
        messages,
    ):
        settings.ollama_model = "custom-model"
        settings.ollama_temperature = 0.5
        settings.ollama_seed = 123

        def handler(request):
            payload = json.loads(request.content)

            assert payload["model"] == "custom-model"
            assert payload["options"]["temperature"] == 0.5
            assert payload["options"]["seed"] == 123

            response = successful_response()
            response["model"] = "custom-model"

            return httpx.Response(200, json=response)

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            result = await client.chat(messages)

        assert result.model == "custom-model"

    @pytest.mark.asyncio
    async def test_connection_failure(self, settings, messages):
        def handler(request):
            raise httpx.ConnectError(
                "Connection refused",
                request=request,
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            with pytest.raises(OllamaConnectionError):
                await client.chat(messages)

    @pytest.mark.asyncio
    async def test_request_timeout(self, settings, messages):
        def handler(request):
            raise httpx.ReadTimeout(
                "Request timed out",
                request=request,
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            with pytest.raises(OllamaTimeoutError):
                await client.chat(messages)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [400, 404, 500, 503])
    async def test_http_errors(
        self,
        settings,
        messages,
        status_code,
    ):
        def handler(request):
            return httpx.Response(
                status_code,
                json={"error": "Inference failed"},
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            with pytest.raises(OllamaHTTPError) as exc:
                await client.chat(messages)

        assert exc.value.status_code == status_code

    @pytest.mark.asyncio
    async def test_invalid_json_response(self, settings, messages):
        def handler(request):
            return httpx.Response(
                200,
                text="Invalid JSON",
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            with pytest.raises(OllamaResponseError):
                await client.chat(messages)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            {},
            [],
            None,
            {"model": "qwen2.5:3b"},
            {
                "model": "qwen2.5:3b",
                "message": {},
                "done": True,
            },
            {
                "model": "qwen2.5:3b",
                "message": {"content": 123},
                "done": True,
            },
            {
                "model": "qwen2.5:3b",
                "message": {"content": "Incomplete response"},
                "done": False,
            },
        ],
    )
    async def test_malformed_response(
        self,
        settings,
        messages,
        payload,
    ):
        def handler(request):
            return httpx.Response(
                200,
                content=json.dumps(payload),
                headers={"Content-Type": "application/json"},
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            with pytest.raises(OllamaResponseError):
                await client.chat(messages)

    @pytest.mark.asyncio
    async def test_empty_model_response(self, settings, messages):
        def handler(request):
            return httpx.Response(
                200,
                json=successful_response(content=""),
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            result = await client.chat(messages)

        assert result.response == ""

    @pytest.mark.asyncio
    async def test_model_response_preserves_whitespace(
        self,
        settings,
        messages,
    ):
        content = "  Revenue: 45000 CAD.\n"

        def handler(request):
            return httpx.Response(
                200,
                json=successful_response(content=content),
            )

        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as http:
            client = OllamaClient(settings, http)

            result = await client.chat(messages)

        assert result.response == content
