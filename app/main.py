from __future__ import annotations

import json
from typing import Any

from fastapi import Body, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.models import ValidationError, validate_envelope
from app.schemas import DecideEventRequest, DecideResponse, ErrorResponse, HealthResponse
from app.session import SessionManager

app = FastAPI(
    title="Night Watch",
    description="Real-time fraud rule engine for Byte City AI Hackathon (RUET CSE Fest 2K27).",
    version="0.1.0",
)
manager = SessionManager()


async def _process_raw_payload(raw_bytes: bytes) -> JSONResponse:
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


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, _exc: RequestValidationError) -> JSONResponse:
    raw_bytes = await request.body()
    return await _process_raw_payload(raw_bytes)


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "Night Watch",
        "endpoints": {"health": "/health", "decide": "/decide", "docs": "/docs"},
    }


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok")


@app.post(
    "/decide",
    response_model=DecideResponse,
    response_model_exclude_none=True,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid event payload or unknown session/account"},
        409: {"model": ErrorResponse, "description": "Payload mismatch or stale sequence number"},
        422: {"model": ErrorResponse, "description": "Ruleset compilation failed"},
    },
)
async def decide(
    request: Request,
    event: DecideEventRequest = Body(...),
) -> JSONResponse:
    _ = event  # Validated for OpenAPI / Swagger UI schema; process exact raw JSON payload below.
    raw_bytes = await request.body()
    return await _process_raw_payload(raw_bytes)
