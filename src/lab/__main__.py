"""Run the validation lab: uv run python -m src.lab, then open http://127.0.0.1:8010."""

import uvicorn

if __name__ == "__main__":
    uvicorn.run("src.lab.app:app", host="127.0.0.1", port=8010)
