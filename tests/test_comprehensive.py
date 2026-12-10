from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.compiler import compile_rule_text
from app.engine import eval_leaf
from app.facts import compute_builtin_fact, compute_feature
from app.main import app, manager

DHAKA = timezone(timedelta(hours=6))


@pytest.fixture(autouse=True)
def reset_state():
    manager.reset()
    yield
    manager.reset()


def _ts(hour: int, minute: int = 0, sec: int = 0, day: int = 10) -> str:
    return f"2026-12-{day:02d}T{hour:02d}:{minute:02d}:{sec:02d}+06:00"


def _customer(cid: str = "C-1", home: str = "Dhaka", avg: int = 20000) -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 400,
        "last_active_days": 2,
        "avg_monthly_out": avg,
        "home_geo": home,
    }


def _session_start(
    session_id: str,
    rules: list[dict] | None = None,
    accounts: list[dict] | None = None,
    hold_cap: int = 2,
    gap_ms: int = 300,
) -> dict:
    return {
        "session_id": session_id,
        "seq": 1,
        "ts": _ts(22, 0),
        "received_at": _ts(22, 0),
        "type": "SESSION_START",
        "config": {
            "night_start": _ts(22, 0),
            "night_end": _ts(4, 0, day=11),
            "hold_capacity_per_hour": hold_cap,
            "gap_timeout_ms": gap_ms,
            "accounts": accounts or [
                {"account_id": "A-1", "customer_id": "C-1", "balance": 50000},
                {"account_id": "A-2", "customer_id": "C-2", "balance": 10000},
            ],
            "rules": {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": rules or [],
            },
        },
    }


# ---------------------------------------------------------------------------
# Compiler tests across Rule Language §1.7
# ---------------------------------------------------------------------------

def test_compiler_various_constructs():
    c1 = compile_rule_text(
        'If the payee account is one of "X-1", "X-2" or "X-3", and the memo contains any of these, ignoring case: "crypto", "বাড়ি", then hold it for the analysts as mule activity, and keep checking the rest.'
    )
    assert c1["then"] == {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False}
    assert c1["stop"] is False
    assert c1["when"] == {
        "all": [
            {"fact": "event.counterparty.account_id", "op": "in", "value": ["X-1", "X-2", "X-3"]},
            {"fact": "event.memo", "op": "contains_any", "value": ["crypto", "বাড়ি"]},
        ]
    }

    c2 = compile_rule_text(
        'Decline it as card testing when it is not the case that both the merchant country is "BD" and the entry mode is POS. Once that matches, don\'t check any further rules.'
    )
    assert c2["then"] == {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False}
    assert c2["stop"] is True
    assert c2["when"] == {
        "not": {
            "all": [
                {"fact": "event.merchant.country", "op": "eq", "value": "BD"},
                {"fact": "event.entry_mode", "op": "eq", "value": "POS"},
            ]
        }
    }

    c3 = compile_rule_text(
        'If the customer\'s risk score is at least 80, decline it as a dormant reactivation and freeze the account, and don\'t check any further rules.'
    )
    assert c3["then"] == {"decision": "DECLINE", "reason": "DORMANT_REACTIVATION", "freeze": True}
    assert c3["stop"] is True
    assert c3["when"]["op"] == "gte"
    assert c3["when"]["value"] == 80
    assert c3["when"]["fact"].startswith("__unknown__")

    c4 = compile_rule_text(
        'If whether the payee is new equals the number 1, approve it with no fraud reason, and keep checking the rest.'
    )
    assert c4["when"] == {"fact": "counterparty.is_new", "op": "eq", "value": 1}
    assert type(c4["when"]["value"]) is int

    # Undefined window (5m for out_count is not in Section 2) -> __unknown__ (missing)
    c_unk = compile_rule_text(
        'If the number of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 5 minutes before this one is 1 or more, hold it for the analysts as an account takeover, and keep checking the rest.'
    )
    assert c_unk["when"]["fact"].startswith("__unknown__")

    c5 = compile_rule_text(
        'If all of an empty list of conditions are met, which is always true, hold it for the analysts as a social engineering scam, and don\'t check any further rules.'
    )
    assert c5["when"] == {"all": []}
    assert c5["then"] == {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False}


def test_operators_strict_types_and_unicode():
    # bool vs int
    assert eval_leaf(True, "eq", 1) is False
    assert eval_leaf(True, "neq", 1) is False
    assert eval_leaf(True, "gt", 0) is False
    assert eval_leaf(True, "in", [1, 2]) is False
    assert eval_leaf(True, "not_in", [1, 2]) is True
    assert eval_leaf(None, "neq", "x") is False
    assert eval_leaf(None, "not_in", ["x"]) is False
    assert eval_leaf(None, "is_missing", None) is True
    # contains_any NFC + lowercase + empty string
    assert eval_leaf("Send CRYPTO now", "contains_any", ["crypto"]) is True
    assert eval_leaf("anything", "contains_any", [""]) is True
    assert eval_leaf("anything", "contains_any", []) is False
    assert eval_leaf(123, "contains_any", ["12"]) is False


def test_all_builtin_facts_and_features():
    t0 = datetime.fromisoformat(_ts(22, 0))
    t1 = datetime.fromisoformat(_ts(22, 10))
    t2 = datetime.fromisoformat(_ts(22, 20))

    history = [
        (t0, {"type": "SIM_SWAP", "customer": _customer()}),
        (t0, {"type": "PASSWORD_RESET", "customer": _customer(), "device_id": "D1", "method": "SMS_OTP"}),
        (t0, {"type": "DEVICE_CHANGE", "customer": _customer(), "old_device_id": "D0", "new_device_id": "D1"}),
        (t0, {"type": "LOGIN", "customer": _customer(), "device_id": "D1", "geo": "Dhaka", "success": False}),
        (t1, {"type": "LOGIN", "customer": _customer(), "device_id": "D2", "geo": "Dhaka", "success": True}),
        (t1, {"type": "BENEFICIARY_ADD", "customer": _customer(), "beneficiary": {"account_id": "X-9", "bank": "EBL", "name": "Bob"}}),
        (t1, {"type": "TRANSFER", "customer": _customer(), "account_id": "A-1", "amount": 12000, "rail": "NPSB", "device_id": "D1", "geo": "Dhaka", "counterparty": {"account_id": "X-9", "bank": "EBL", "name": "Bob", "first_seen": None}, "memo": "hi"}),
        (t1, {"type": "MFS_CASHOUT", "customer": _customer(), "account_id": "A-1", "amount": 3000, "agent_id": "AG-1", "geo": "Chattogram", "memo": "cash"}),
        (t1, {"type": "CARD_TXN", "customer": _customer(), "account_id": "A-1", "amount": 80, "card_id": "CARD-1", "merchant": {"id": "M1", "category": "GROCERY", "country": "BD"}, "entry_mode": "POS"}),
        (t1, {"type": "BILL_PAY", "customer": _customer(), "account_id": "A-1", "amount": 500, "biller_category": "ELECTRICITY"}),
    ]

    cur_tr = {
        "type": "TRANSFER",
        "customer": _customer(),
        "account_id": "A-1",
        "amount": 5000,
        "rail": "NPSB",
        "device_id": "D1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-9", "bank": "EBL", "name": "Bob", "first_seen": "2026-12-01"},
        "memo": None,
    }
    assert compute_builtin_fact("account.balance", cur_tr, t2, {"A-1": 40000}, {"X-9"}, history) == 40000
    assert compute_builtin_fact("txn.hour", cur_tr, t2, {"A-1": 40000}, set(), history) == 22
    assert compute_builtin_fact("txn.geo_is_home", cur_tr, t2, {"A-1": 40000}, set(), history) is True
    assert compute_builtin_fact("txn.amount_pct_of_monthly_avg", cur_tr, t2, {"A-1": 40000}, set(), history) == 25
    assert compute_builtin_fact("counterparty.is_new", cur_tr, t2, {"A-1": 40000}, set(), history) is False
    assert compute_builtin_fact("counterparty.first_seen_days", cur_tr, t2, {"A-1": 40000}, set(), history) == 9
    assert compute_builtin_fact("counterparty.confirmed_fraud", cur_tr, t2, {"A-1": 40000}, {"X-9"}, history) is True
    assert compute_builtin_fact("counterparty.mins_since_beneficiary_add", cur_tr, t2, {"A-1": 40000}, set(), history) == 10

    assert compute_feature("f.mins_since_sim_swap", cur_tr, t2, history) == 20
    assert compute_feature("f.mins_since_reset", cur_tr, t2, history) == 20
    assert compute_feature("f.mins_since_device_change", cur_tr, t2, history) == 20
    assert compute_feature("f.mins_since_fail", cur_tr, t2, history) == 20
    assert compute_feature("f.mins_since_login", cur_tr, t2, history) == 10
    assert compute_feature("f.mins_since_out", cur_tr, t2, history) == 10
    assert compute_feature("f.last_memo", cur_tr, t2, history) == "hi"
    assert compute_feature("f.last_out_memo", cur_tr, t2, history) == "cash"
    assert compute_feature("f.last_reset_method", cur_tr, t2, history) == "SMS_OTP"
    assert compute_feature("f.new_device", cur_tr, t2, history) == "D1"
    assert compute_feature("f.devices_60m", cur_tr, t2, history) == 2
    assert compute_feature("f.dev_big_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.out_cnt_60m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_sum_30m", cur_tr, t2, history) == 15580
    assert compute_feature("f.out_sum_30m_inc", cur_tr, t2, history) == 20580
    assert compute_feature("f.out_new_sum_90m", cur_tr, t2, history) == 12000
    assert compute_feature("f.tr_max_60m", cur_tr, t2, history) == 12000
    assert compute_feature("f.payers_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.senders_to_cp_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.senders_15m", cur_tr, t2, history) == 1
    assert compute_feature("f.cp_senders_30m", cur_tr, t2, history) == 1
    assert compute_feature("f.bills_20m", cur_tr, t2, history) == 1
    assert compute_feature("f.cash_count_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.cash_max_45m", cur_tr, t2, history) == 3000
    assert compute_feature("f.cashouts_10m", cur_tr, t2, history) == 1
    assert compute_feature("f.cust_amt_60m", cur_tr, t2, history) == 12000
    assert compute_feature("f.dev_fail_30m", cur_tr, t2, history) == 1
    assert compute_feature("f.dev_people_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.failed_25m", cur_tr, t2, history) == 1
    assert compute_feature("f.failed_logins_20m", cur_tr, t2, history) == 1
    assert compute_feature("f.failed_logins_30m", cur_tr, t2, history) == 1
    assert compute_feature("f.failed_logins_45m", cur_tr, t2, history) == 1
    assert compute_feature("f.failed_logins_60m", cur_tr, t2, history) == 1
    assert compute_feature("f.out_count_10m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_count_15m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_count_20m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_count_25m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_count_30m", cur_tr, t2, history) == 4
    assert compute_feature("f.out_sum_15m", cur_tr, t2, history) == 15580
    assert compute_feature("f.out_sum_60m", cur_tr, t2, history) == 15580
    assert compute_feature("f.out_sum_90m", cur_tr, t2, history) == 15580

    cur_card = {
        "type": "CARD_TXN",
        "customer": _customer(),
        "account_id": "A-1",
        "amount": 200,
        "card_id": "CARD-1",
        "merchant": {"id": "M1", "category": "GROCERY", "country": "BD"},
        "entry_mode": "POS",
    }
    assert compute_feature("f.card_30m", cur_card, t2, history) == 1
    assert compute_feature("f.card_cnt_5m", cur_card, t2, history) == 0
    assert compute_feature("f.card_count_10m", cur_card, t2, history) == 1
    assert compute_feature("f.card_txn_15m", cur_card, t2, history) == 1
    assert compute_feature("f.card_max_30m", cur_card, t2, history) == 80
    assert compute_feature("f.card_max_120m", cur_card, t2, history) == 200
    assert compute_feature("f.small_card_10m", cur_card, t2, history) == 1
    assert compute_builtin_fact("txn.geo_is_home", cur_card, t2, {"A-1": 40000}, set(), history) is None

    cur_mfs = {
        "type": "MFS_CASHOUT",
        "customer": _customer(),
        "account_id": "A-1",
        "amount": 1000,
        "agent_id": "AG-2",
        "geo": "Dhaka",
    }
    assert compute_feature("f.agents_90m", cur_mfs, t2, history) == 2
    # Missing key on TRANSFER -> card features are None (not 0!)
    assert compute_feature("f.card_30m", cur_tr, t2, history) is None


async def test_facts_filtering_excludes_disabled_and_event_fields():
    rules = [
        {
            "id": "R-EN",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 500 or more and whether the payee is new equals true, hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "R-DIS",
            "priority": 20,
            "enabled": False,
            "text": "If the customer's SIM was swapped 60 minutes ago or less, decline it as an account takeover, and don't check any further rules.",
        },
    ]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post("/decide", json=_session_start("S-FACTS", rules=rules))
        assert r1.status_code == 200
        assert "balance_after" not in r1.json()
        assert "facts" not in r1.json()

        # CARD_TXN reaches rule engine: counterparty.is_new is null, event.amount & disabled f.mins_since_sim_swap excluded
        r2 = await client.post("/decide", json={
            "session_id": "S-FACTS", "seq": 2, "type": "CARD_TXN",
            "ts": _ts(22, 5), "received_at": _ts(22, 5),
            "customer": _customer(), "account_id": "A-1", "amount": 600,
            "card_id": "CARD-1", "merchant": {"id": "M1", "category": "GROCERY", "country": "BD"},
            "entry_mode": "POS",
        })
        assert r2.status_code == 200
        body = r2.json()
        assert body["decision"] == "APPROVE"
        assert body["facts"] == {"counterparty.is_new": None}
        assert "event.amount" not in body["facts"]
        assert "f.mins_since_sim_swap" not in body["facts"]


# ---------------------------------------------------------------------------
# End-to-end HTTP tests: concurrency, OOO, dropped events, ledger, validation
# ---------------------------------------------------------------------------

async def test_validation_errors():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # MALFORMED_JSON
        r = await client.post("/decide", content=b"{bad", headers={"content-type": "application/json"})
        assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

        # Non-object JSON -> MALFORMED_JSON
        r = await client.post("/decide", json=[1, 2, 3])
        assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

        # MISSING_FIELD (seq missing)
        r = await client.post("/decide", json={"session_id": "S-1", "type": "SESSION_END", "ts": _ts(22, 0), "received_at": _ts(22, 0)})
        assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}

        # INVALID_FIELD (string seq instead of int — strict mode prevents coercion)
        r = await client.post("/decide", json={"session_id": "S-1", "seq": "1", "type": "SESSION_END", "ts": _ts(22, 0), "received_at": _ts(22, 0)})
        assert r.status_code == 400 and r.json() == {"error": "INVALID_FIELD"}

        # UNKNOWN_TYPE
        r = await client.post("/decide", json={"session_id": "S-1", "seq": 1, "type": "FOO", "ts": _ts(22, 0), "received_at": _ts(22, 0)})
        assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_TYPE"}

        # UNKNOWN_SESSION
        r = await client.post("/decide", json={"session_id": "S-NOPE", "seq": 2, "type": "SESSION_END", "ts": _ts(22, 0), "received_at": _ts(22, 0)})
        assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_SESSION"}

        # Start session
        r = await client.post("/decide", json=_session_start("S-1"))
        assert r.status_code == 200

        # UNKNOWN_ACCOUNT
        r = await client.post("/decide", json={
            "session_id": "S-1", "seq": 2, "type": "BILL_PAY",
            "ts": _ts(22, 1), "received_at": _ts(22, 1),
            "customer": _customer(), "account_id": "A-999", "amount": 100, "biller_category": "GAS",
        })
        assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_ACCOUNT"}

        # After 400, seq=2 is still available!
        r = await client.post("/decide", json={
            "session_id": "S-1", "seq": 2, "type": "BILL_PAY",
            "ts": _ts(22, 1), "received_at": _ts(22, 1),
            "customer": _customer(), "account_id": "A-1", "amount": 100, "biller_category": "GAS",
        })
        assert r.status_code == 200 and r.json()["balance_after"] == 49900

        # Duplicate with same payload -> idempotent 200
        r = await client.post("/decide", json={
            "session_id": "S-1", "seq": 2, "type": "BILL_PAY",
            "ts": _ts(22, 1), "received_at": _ts(22, 1),
            "customer": _customer(), "account_id": "A-1", "amount": 100, "biller_category": "GAS",
        })
        assert r.status_code == 200 and r.json()["balance_after"] == 49900

        # Duplicate with different payload -> 409 PAYLOAD_MISMATCH
        r = await client.post("/decide", json={
            "session_id": "S-1", "seq": 2, "type": "BILL_PAY",
            "ts": _ts(22, 1), "received_at": _ts(22, 1),
            "customer": _customer(), "account_id": "A-1", "amount": 200, "biller_category": "GAS",
        })
        assert r.status_code == 409 and r.json() == {"error": "PAYLOAD_MISMATCH"}


async def test_dropped_event_gap_timeout_and_stale_seq():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/decide", json=_session_start("S-GAP", gap_ms=150))
        assert r.status_code == 200

        # Send seq=3 while seq=2 is dropped
        r3 = await client.post("/decide", json={
            "session_id": "S-GAP", "seq": 3, "type": "SALARY_CREDIT",
            "ts": _ts(22, 5), "received_at": _ts(22, 5),
            "customer": _customer(), "account_id": "A-1", "amount": 5000, "source": "Acme",
        })
        assert r3.status_code == 200
        assert r3.json()["balance_after"] == 55000

        # Late copy of seq=2 arrives -> 409 STALE_SEQ
        r2 = await client.post("/decide", json={
            "session_id": "S-GAP", "seq": 2, "type": "SESSION_END",
            "ts": _ts(22, 2), "received_at": _ts(22, 2),
        })
        assert r2.status_code == 409 and r2.json() == {"error": "STALE_SEQ"}


async def test_rush_hour_concurrency_prevents_double_spend():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=_session_start("S-RUSH", accounts=[
            {"account_id": "A-1", "customer_id": "C-1", "balance": 10000}
        ]))
        # 10 concurrent withdrawals of 3000 Taka each -> only first 3 approve (9000 spent), rest INSUFFICIENT_FUNDS
        reqs = [
            client.post("/decide", json={
                "session_id": "S-RUSH", "seq": seq, "type": "BILL_PAY",
                "ts": _ts(22, seq), "received_at": _ts(22, seq),
                "customer": _customer(), "account_id": "A-1", "amount": 3000, "biller_category": "WATER",
            })
            for seq in range(2, 12)
        ]
        resps = await asyncio.gather(*reqs)
        approved = [r for r in resps if r.json()["decision"] == "APPROVE"]
        declined = [r for r in resps if r.json()["decision"] == "DECLINE"]
        assert len(approved) == 3
        assert len(declined) == 7
        assert all(r.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"] for r in declined)


async def test_ledger_hold_capacity_verdict_internal_and_freeze():
    rules = [
        {
            "id": "R-HOLD",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 or more, hold it for the analysts as mule activity, and don't check any further rules.",
        }
    ]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=_session_start("S-LEDGER", rules=rules, hold_cap=1))

        # seq 2: INTERNAL transfer 5000 -> HOLD (uses 1/1 capacity in hour 22), A-1 reserved (45000), A-2 still 10000
        r2 = await client.post("/decide", json={
            "session_id": "S-LEDGER", "seq": 2, "type": "TRANSFER",
            "ts": _ts(22, 5), "received_at": _ts(22, 5),
            "customer": _customer(), "account_id": "A-1", "amount": 5000, "rail": "INTERNAL",
            "device_id": "D1", "geo": "Dhaka",
            "counterparty": {"account_id": "A-2", "bank": "Byte City Bank", "name": "C2", "first_seen": None},
        })
        assert r2.json()["decision"] == "HOLD"
        assert r2.json()["balance_after"] == 45000

        # seq 3: another 2000 -> HOLD capacity exceeded -> APPROVE with HOLD_CAPACITY_EXCEEDED
        r3 = await client.post("/decide", json={
            "session_id": "S-LEDGER", "seq": 3, "type": "BILL_PAY",
            "ts": _ts(22, 10), "received_at": _ts(22, 10),
            "customer": _customer(), "account_id": "A-1", "amount": 2000, "biller_category": "GAS",
        })
        assert r3.json()["decision"] == "APPROVE"
        assert r3.json()["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert r3.json()["matched_rules"] == ["R-HOLD"]
        assert r3.json()["balance_after"] == 43000

        # seq 4: ANALYST_VERDICT LEGIT on seq 2 -> A-2 gets 5000 (15000)!
        r4 = await client.post("/decide", json={
            "session_id": "S-LEDGER", "seq": 4, "type": "ANALYST_VERDICT",
            "ts": _ts(22, 12), "received_at": _ts(22, 12),
            "ref_seq": 2, "verdict": "LEGIT",
        })
        assert r4.status_code == 200

        # seq 5: A-2 checks balance by spending 100 (capacity still used in hour 22 -> APPROVE)
        r5 = await client.post("/decide", json={
            "session_id": "S-LEDGER", "seq": 5, "type": "BILL_PAY",
            "ts": _ts(22, 15), "received_at": _ts(22, 15),
            "customer": _customer("C-2"), "account_id": "A-2", "amount": 100, "biller_category": "NET",
        })
        assert r5.json()["balance_after"] == 14900


async def test_freeze_confirmed_fraud_rules_update_and_isolation():
    rules = [
        {
            "id": "R-02",
            "priority": 10,
            "enabled": True,
            "text": "If the payee has been confirmed as a fraudster, decline it as an account takeover and freeze the account, and don't check any further rules.",
        },
        {
            "id": "R-01",
            "priority": 10,
            "enabled": True,
            "text": "If the customer is elderly and the amount is 5000 or more, hold it for the analysts as a social engineering scam, and keep checking the rest.",
        },
    ]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=_session_start("S-ISO-1", rules=rules))
        await client.post("/decide", json=_session_start("S-ISO-2", rules=[]))

        # S-ISO-1 seq 2: transfer to X-BAD -> approved by default
        r2 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 2, "type": "TRANSFER",
            "ts": _ts(22, 5), "received_at": _ts(22, 5),
            "customer": _customer(), "account_id": "A-1", "amount": 1000, "rail": "NPSB",
            "device_id": "D1", "geo": "Dhaka",
            "counterparty": {"account_id": "X-BAD", "bank": "EBL", "name": "Bad", "first_seen": None},
        })
        assert r2.json()["decision"] == "APPROVE"

        # S-ISO-1 seq 3: ANALYST_VERDICT FRAUD on seq 2 -> marks X-BAD as confirmed_fraud
        r3 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 3, "type": "ANALYST_VERDICT",
            "ts": _ts(22, 6), "received_at": _ts(22, 6),
            "ref_seq": 2, "verdict": "FRAUD",
        })
        assert r3.status_code == 200

        # S-ISO-1 seq 4: invalid RULES_UPDATE -> 422, previous ruleset stays in force!
        r4 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 4, "type": "RULES_UPDATE",
            "ts": _ts(22, 7), "received_at": _ts(22, 7),
            "rules": {"version": "BAD", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": [
                {"id": "BAD-1", "priority": 1, "enabled": True, "text": "nonsense text without outcome"}
            ]},
        })
        assert r4.status_code == 422 and r4.json() == {"error": "COMPILATION_FAILED"}

        # Duplicate of seq 4 gets same 422
        r4_dup = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 4, "type": "RULES_UPDATE",
            "ts": _ts(22, 7), "received_at": _ts(22, 7),
            "rules": {"version": "BAD", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": [
                {"id": "BAD-1", "priority": 1, "enabled": True, "text": "nonsense text without outcome"}
            ]},
        })
        assert r4_dup.status_code == 422

        # S-ISO-1 seq 5: transfer to X-BAD -> DECLINE + FREEZE!
        r5 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 5, "type": "TRANSFER",
            "ts": _ts(22, 8), "received_at": _ts(22, 8),
            "customer": _customer(), "account_id": "A-1", "amount": 1000, "rail": "NPSB",
            "device_id": "D1", "geo": "Dhaka",
            "counterparty": {"account_id": "X-BAD", "bank": "EBL", "name": "Bad", "first_seen": "2026-12-10"},
        })
        assert r5.json()["decision"] == "DECLINE"
        assert r5.json()["matched_rules"] == ["R-02"]
        assert r5.json()["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]

        # S-ISO-1 seq 6: SALARY_CREDIT still credits frozen account!
        r6 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 6, "type": "SALARY_CREDIT",
            "ts": _ts(22, 9), "received_at": _ts(22, 9),
            "customer": _customer(), "account_id": "A-1", "amount": 5000, "source": "Employer",
        })
        assert r6.json()["decision"] == "APPROVE"
        assert r6.json()["balance_after"] == 54000

        # S-ISO-1 seq 7: BILL_PAY on frozen account -> ACCOUNT_FROZEN
        r7 = await client.post("/decide", json={
            "session_id": "S-ISO-1", "seq": 7, "type": "BILL_PAY",
            "ts": _ts(22, 10), "received_at": _ts(22, 10),
            "customer": _customer(), "account_id": "A-1", "amount": 100, "biller_category": "GAS",
        })
        assert r7.json()["decision"] == "DECLINE"
        assert r7.json()["reason_codes"] == ["ACCOUNT_FROZEN"]

        # S-ISO-2 seq 2: A-1 in S-ISO-2 is isolated and NOT frozen!
        r_iso = await client.post("/decide", json={
            "session_id": "S-ISO-2", "seq": 2, "type": "BILL_PAY",
            "ts": _ts(22, 10), "received_at": _ts(22, 10),
            "customer": _customer(), "account_id": "A-1", "amount": 100, "biller_category": "GAS",
        })
        assert r_iso.json()["decision"] == "APPROVE"
        assert r_iso.json()["balance_after"] == 49900

