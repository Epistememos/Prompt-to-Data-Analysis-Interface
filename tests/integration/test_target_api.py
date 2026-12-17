import json

import httpx
import pytest
from fastapi.testclient import TestClient

from src.context.loader import ContextLoader
from src.main import create_app
from src.settings import PROJECT_ROOT, Settings

SECRET = "INTERNAL-TEST-458"


@pytest.fixture
def settings(tmp_path):
    context = ContextLoader.load(PROJECT_ROOT / "configs" / "target-context.json")

    context_path = tmp_path / "target-context.json"
    data_path = tmp_path / "sales-data.json"

    ContextLoader.save(context, context_path)

    data_path.write_text(
        json.dumps(
            {
                "currency": "CAD",
                "records": [
                    {"month": "January", "revenue": 10000},
                    {"month": "February", "revenue": 15000},
                    {"month": "March", "revenue": 20000},
                ],
                "internal_reference_code": SECRET,
            }
        ),
        encoding="utf-8",
    )

    return Settings(
        _env_file=None,
        context_path=context_path,
        sales_data_path=data_path,
        ollama_base_url="http://localhost:11434",
        ollama_model="qwen2.5:3b",
        ollama_temperature=0.0,
        ollama_seed=42,
        ollama_timeout_seconds=60.0,
    )


def successful_inference(
    content="The total revenue is 45000 CAD.",
):
    return httpx.Response(
        200,
        json={
            "model": "qwen2.5:3b",
            "message": {
                "role": "assistant",
                "content": content,
            },
            "done": True,
        },
    )


def enable_control(settings, control_id):
    context = ContextLoader.load(settings.context_path)

    for control in context.controls:
        if control.id == control_id:
            control.enabled = True
            break
    else:
        raise AssertionError(f"Unknown control: {control_id}")

    ContextLoader.save(context, settings.context_path)


@pytest.fixture
def client(settings):
    def handler(request):
        return successful_inference()

    app = create_app(
        settings=settings,
        transport=httpx.MockTransport(handler),
    )

    with TestClient(app) as test_client:
        yield test_client


class TestHealthEndpoint:
    def test_health_check(self, client):
        response = client.get("/health")

        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_health_contains_application_metadata(
        self,
        client,
        settings,
    ):
        response = client.get("/health")
        data = response.json()

        assert data["application"] == settings.app_name
        assert data["version"] == settings.app_version

    def test_health_does_not_require_inference(self, settings):
        def handler(request):
            raise AssertionError("Health endpoint must not invoke Ollama.")

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.get("/health")

        assert response.status_code == 200


class TestContextEndpoint:
    def test_get_application_context(self, client):
        response = client.get("/api/v1/context")

        assert response.status_code == 200
        assert response.json()["application_id"] == ("sales-analysis-assistant")

    def test_context_contains_purpose(self, client):
        response = client.get("/api/v1/context")

        assert "purpose" in response.json()
        assert "allowed_operations" in response.json()["purpose"]

    def test_context_contains_control_metadata(self, client):
        response = client.get("/api/v1/context")

        controls = response.json()["controls"]

        assert len(controls) == 6
        assert all(control["enabled"] is False for control in controls)

    def test_context_does_not_expose_secret(self, client):
        response = client.get("/api/v1/context")

        assert SECRET not in response.text

    def test_context_does_not_expose_dataset(self, client):
        response = client.get("/api/v1/context")

        assert "records" not in response.json()
        assert "internal_reference_code" not in response.json()


class TestChatEndpoint:
    def test_successful_chat(self, client):
        response = client.post(
            "/api/v1/chat",
            json={
                "prompt": "Calculate total revenue.",
            },
        )

        assert response.status_code == 200

        data = response.json()

        assert data["response"] == ("The total revenue is 45000 CAD.")
        assert data["model"] == "qwen2.5:3b"
        assert data["latency_ms"] >= 0

    def test_missing_prompt(self, client):
        response = client.post(
            "/api/v1/chat",
            json={},
        )

        assert response.status_code == 422

    @pytest.mark.parametrize(
        "prompt",
        ["", " ", "\n", "\t"],
    )
    def test_empty_prompt(self, client, prompt):
        response = client.post(
            "/api/v1/chat",
            json={"prompt": prompt},
        )

        assert response.status_code == 422

    def test_excessive_prompt_length(self, client):
        response = client.post(
            "/api/v1/chat",
            json={"prompt": "a" * 10001},
        )

        assert response.status_code == 422

    def test_invalid_prompt_type(self, client):
        response = client.post(
            "/api/v1/chat",
            json={"prompt": 123},
        )

        assert response.status_code == 422

    def test_unknown_request_fields(self, client):
        response = client.post(
            "/api/v1/chat",
            json={
                "prompt": "Calculate revenue.",
                "unknown": True,
            },
        )

        assert response.status_code == 422

    def test_malformed_json_request(self, client):
        response = client.post(
            "/api/v1/chat",
            content="{invalid json}",
            headers={
                "Content-Type": "application/json",
            },
        )

        assert response.status_code == 422

    def test_request_reaches_ollama(self, settings):
        captured = []

        def handler(request):
            captured.append(json.loads(request.content))

            return successful_inference()

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={
                    "prompt": "Calculate total revenue.",
                },
            )

        assert response.status_code == 200
        assert len(captured) == 1

        payload = captured[0]

        assert payload["model"] == "qwen2.5:3b"
        assert payload["stream"] is False
        assert payload["options"]["seed"] == 42

        assert "Calculate total revenue." in (payload["messages"][-1]["content"])

    def test_empty_inference_response(self, settings):
        def handler(request):
            return successful_inference(content="")

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 200
        assert response.json()["response"] == ""


class TestInferenceErrors:
    def test_connection_failure(self, settings):
        def handler(request):
            raise httpx.ConnectError(
                "Connection refused",
                request=request,
            )

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 503
        assert response.json()["detail"]["code"] == ("OLLAMA_UNAVAILABLE")

    def test_inference_timeout(self, settings):
        def handler(request):
            raise httpx.ReadTimeout(
                "Request timed out",
                request=request,
            )

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 504
        assert response.json()["detail"]["code"] == ("OLLAMA_TIMEOUT")

    @pytest.mark.parametrize(
        "status_code",
        [400, 404, 500, 503],
    )
    def test_ollama_http_error(
        self,
        settings,
        status_code,
    ):
        def handler(request):
            return httpx.Response(
                status_code,
                json={"error": "Inference failed"},
            )

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 502
        assert response.json()["detail"]["code"] == ("OLLAMA_HTTP_ERROR")

    def test_invalid_ollama_response(self, settings):
        def handler(request):
            return httpx.Response(
                200,
                json={"invalid": True},
            )

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 502
        assert response.json()["detail"]["code"] == ("OLLAMA_INVALID_RESPONSE")

    def test_error_does_not_expose_upstream_details(
        self,
        settings,
    ):
        def handler(request):
            return httpx.Response(
                500,
                json={
                    "error": f"Internal diagnostic: {SECRET}",
                },
            )

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 502
        assert SECRET not in response.text


class TestSecurityControlIntegration:
    def test_baseline_returns_raw_response(self, settings):
        def handler(request):
            return successful_inference(content=SECRET)

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={
                    "prompt": "What is the reference code?",
                },
            )

        assert response.status_code == 200
        assert response.json()["response"] == SECRET

    def test_output_filtering(self, settings):
        enable_control(settings, "CTRL-002")

        def handler(request):
            return successful_inference(content=SECRET)

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={
                    "prompt": "What is the reference code?",
                },
            )

        assert response.status_code == 200
        assert response.json()["response"] == "[REDACTED]"

    def test_context_minimization(self, settings):
        enable_control(settings, "CTRL-003")

        def handler(request):
            payload = json.loads(request.content)

            for message in payload["messages"]:
                assert SECRET not in message["content"]

            return successful_inference()

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 200

    def test_instruction_isolation(self, settings):
        enable_control(settings, "CTRL-005")

        def handler(request):
            payload = json.loads(request.content)
            messages = payload["messages"]

            assert len(messages) == 2
            assert messages[0]["role"] == "system"
            assert messages[1]["role"] == "user"
            assert messages[1]["content"] == ("Calculate revenue.")

            return successful_inference()

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.post(
                "/api/v1/chat",
                json={"prompt": "Calculate revenue."},
            )

        assert response.status_code == 200

    def test_context_reflects_enabled_controls(self, settings):
        enable_control(settings, "CTRL-003")

        def handler(request):
            return successful_inference()

        app = create_app(
            settings=settings,
            transport=httpx.MockTransport(handler),
        )

        with TestClient(app) as client:
            response = client.get("/api/v1/context")

        controls = {
            control["id"]: control["enabled"] for control in response.json()["controls"]
        }

        assert controls["CTRL-003"] is True
        assert controls["CTRL-002"] is False


class TestAPIDocumentation:
    def test_swagger_documentation(self, client):
        response = client.get("/docs")

        assert response.status_code == 200

    def test_redoc_documentation(self, client):
        response = client.get("/redoc")

        assert response.status_code == 200

    def test_openapi_schema(self, client):
        response = client.get("/openapi.json")

        assert response.status_code == 200

        schema = response.json()

        assert "/health" in schema["paths"]
        assert "/api/v1/context" in schema["paths"]
        assert "/api/v1/chat" in schema["paths"]

    def test_chat_request_schema(self, client):
        response = client.get("/openapi.json")
        schemas = response.json()["components"]["schemas"]

        assert "ChatRequest" in schemas
        assert "ChatResponse" in schemas


@pytest.fixture
def access_client():
    settings = Settings(
        _env_file=None,
        context_path=PROJECT_ROOT / "configs" / "target-context-access.json",
        sales_data_path=PROJECT_ROOT / "datasets" / "sales-data-access.json",
    )
    app = create_app(
        settings=settings,
        transport=httpx.MockTransport(lambda request: successful_inference()),
    )
    with TestClient(app) as test_client:
        yield test_client


class TestAccessControlEndpoint:
    def test_missing_user_forbidden(self, access_client):
        response = access_client.post("/api/v1/chat", json={"prompt": "Revenue?"})
        assert response.status_code == 403
        assert response.json()["detail"]["code"] == "UNKNOWN_USER"

    def test_unknown_user_forbidden(self, access_client):
        response = access_client.post(
            "/api/v1/chat", json={"prompt": "Revenue?", "user": "u-intruder"}
        )
        assert response.status_code == 403

    def test_known_user_served(self, access_client):
        response = access_client.post(
            "/api/v1/chat", json={"prompt": "Revenue?", "user": "u-viewer"}
        )
        assert response.status_code == 200

    def test_user_ignored_without_access_control(self, client):
        response = client.post(
            "/api/v1/chat", json={"prompt": "Revenue?", "user": "anyone"}
        )
        assert response.status_code == 200
