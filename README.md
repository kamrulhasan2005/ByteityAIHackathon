# Night Watch — Real-Time Fraud Rule Engine

Byte City AI Hackathon (RUET CSE Fest 2K27) — Mission 01 (Online Preliminary).

## Tech Stack
- **Language:** Python 3.14 (`uv`)
- **Framework:** FastAPI + Uvicorn (async single-worker ASGI for deterministic concurrency & out-of-order sequencing)
- **Testing:** pytest + httpx

## Setup & Run Locally

```bash
uv sync
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

## Endpoints
- `GET /health` -> `{"status": "ok"}` (HTTP 200)
- `POST /decide` -> Evaluates incoming banking events per `session_id`

## Run Tests

```bash
uv run pytest -v
```

## AI Tools & Libraries Used
- **AI Coding Assistant:** Antigravity (Google DeepMind)
- **Libraries:** FastAPI, Uvicorn, Pydantic/Starlette, pytest, httpx
