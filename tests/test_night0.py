from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from app.main import app, manager

FIXTURE = Path(__file__).parent / "fixtures" / "Night_Watch_Night_0.json"


@pytest.fixture(autouse=True)
def reset_state():
    manager.reset()
    yield
    manager.reset()


async def test_health():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
        assert r.status_code == 200
        assert r.json() == {"status": "ok"}


async def test_openapi_has_request_and_response_schemas():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/openapi.json")
        assert r.status_code == 200
        schema = r.json()
        post_decide = schema["paths"]["/decide"]["post"]
        assert "requestBody" in post_decide
        assert "application/json" in post_decide["requestBody"]["content"]
        schemas = schema["components"]["schemas"]
        assert "DecideEventRequest" in schemas
        assert "DecideResponse" in schemas
        assert "ErrorResponse" in schemas


async def test_night_0_exact_replay():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    deliveries = data["deliveries"]

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Group consecutive OOO waves to send concurrently just like the grader does
        i = 0
        while i < len(deliveries):
            d = deliveries[i]
            if d["wave"] == "ooo":
                block_id = d.get("block")
                wave_items = []
                while i < len(deliveries) and deliveries[i]["wave"] == "ooo" and deliveries[i].get("block") == block_id:
                    wave_items.append(deliveries[i])
                    i += 1

                async def _send(item, delay_s):
                    await asyncio.sleep(delay_s)
                    return await client.post("/decide", json=item["event"])

                results = await asyncio.gather(*[
                    _send(item, idx * 0.03) for idx, item in enumerate(wave_items)
                ])
                for item, resp in zip(wave_items, results):
                    assert resp.status_code == item["status"]
                    assert resp.json() == item["body"]
            else:
                resp = await client.post("/decide", json=d["event"])
                assert resp.status_code == d["status"]
                body = resp.json()
                expected = d["body"]
                for key in ("decision", "reason_codes", "matched_rules", "actions"):
                    assert body[key] == expected[key]
                if "balance_after" in expected:
                    assert body["balance_after"] == expected["balance_after"]
                if "facts" in expected:
                    assert body["facts"] == expected["facts"]
                if "explanation" in expected:
                    assert isinstance(body["explanation"], str) and len(body["explanation"]) > 0
                i += 1
