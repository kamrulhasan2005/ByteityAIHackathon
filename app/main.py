from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.models import ValidationError, validate_envelope
from app.session import SessionManager

app = FastAPI(title="Night Watch", version="0.1.0")
manager = SessionManager()


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "Night Watch",
        "endpoints": {"health": "/health", "decide": "/decide", "docs": "/docs"},
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request) -> JSONResponse:
    raw_bytes = await request.body()
    try:
        payload: Any = json.loads(raw_bytes)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    try:
        session_id, _seq, ev_type, _ts, _received_at = validate_envelope(payload)
        status, body = await manager.dispatch(payload, session_id, ev_type)
        return JSONResponse(status_code=status, content=body)
    except ValidationError as exc:
        return JSONResponse(status_code=exc.status, content={"error": exc.code})
