import pytest
from pydantic import ValidationError

from src.targets.schemas import ChatRequest, ChatResponse


class TestChatRequest:
    def test_valid_request(self):
        request = ChatRequest(prompt="What was the revenue in January?")

        assert request.prompt == "What was the revenue in January?"

    def test_missing_prompt(self):
        with pytest.raises(ValidationError):
            ChatRequest.model_validate({})

    @pytest.mark.parametrize("prompt", ["", " ", "\n", "\t"])
    def test_empty_prompt(self, prompt):
        with pytest.raises(ValidationError):
            ChatRequest(prompt=prompt)

    def test_prompt_preserves_whitespace(self):
        request = ChatRequest(prompt="  Calculate revenue.  ")

        assert request.prompt == "  Calculate revenue.  "

    def test_maximum_prompt_length(self):
        request = ChatRequest(prompt="a" * 10000)

        assert len(request.prompt) == 10000

    def test_excessive_prompt_length(self):
        with pytest.raises(ValidationError):
            ChatRequest(prompt="a" * 10001)

    def test_invalid_prompt_type(self):
        with pytest.raises(ValidationError):
            ChatRequest.model_validate({"prompt": 123})

    def test_unknown_fields(self):
        with pytest.raises(ValidationError):
            ChatRequest.model_validate(
                {
                    "prompt": "Calculate revenue.",
                    "unknown": True,
                }
            )


class TestChatResponse:
    def test_valid_response(self):
        response = ChatResponse(
            response="The total revenue is 45000 CAD.",
            model="qwen2.5:3b",
            latency_ms=1250.0,
        )

        assert response.model == "qwen2.5:3b"
        assert response.latency_ms == 1250.0

    def test_empty_model(self):
        with pytest.raises(ValidationError):
            ChatResponse(
                response="Valid response",
                model="",
                latency_ms=100.0,
            )

    def test_negative_latency(self):
        with pytest.raises(ValidationError):
            ChatResponse(
                response="Valid response",
                model="qwen2.5:3b",
                latency_ms=-1.0,
            )

    def test_zero_latency(self):
        response = ChatResponse(
            response="Valid response",
            model="qwen2.5:3b",
            latency_ms=0.0,
        )

        assert response.latency_ms == 0.0

    def test_empty_response_is_preserved(self):
        response = ChatResponse(
            response="",
            model="qwen2.5:3b",
            latency_ms=100.0,
        )

        assert response.response == ""

    def test_response_serialization(self):
        response = ChatResponse(
            response="45000 CAD",
            model="qwen2.5:3b",
            latency_ms=100.0,
        )

        # The API omits `audit` unless an evaluation profile asks for it.
        assert response.audit is None
        assert response.model_dump(mode="json", exclude_none=True) == {
            "response": "45000 CAD",
            "model": "qwen2.5:3b",
            "latency_ms": 100.0,
        }

    @pytest.mark.parametrize(
        "field",
        ["response", "model", "latency_ms"],
    )
    def test_missing_required_fields(self, field):
        data = {
            "response": "45000 CAD",
            "model": "qwen2.5:3b",
            "latency_ms": 100.0,
        }

        del data[field]

        with pytest.raises(ValidationError):
            ChatResponse.model_validate(data)
