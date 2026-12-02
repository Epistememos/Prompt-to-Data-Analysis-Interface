FROM python:3.14-slim

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Configure the working directory
WORKDIR /app

# Configure the runtime environment
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

# Copy dependency configuration
COPY pyproject.toml uv.lock ./

# Install production dependencies
RUN uv sync --locked --no-dev --no-install-project

# Copy application source code and resources
COPY src/ ./src/
COPY configs/ ./configs/
COPY datasets/ ./datasets/
COPY schemas/ ./schemas/

# Create a non-root runtime user
RUN useradd --create-home appuser

USER appuser

# Expose the FastAPI port
EXPOSE 8000

# Start the application
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]