from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import Any

from app.compiler import CompilationError, compile_ruleset
from app.engine import evaluate_ruleset
from app.models import (
    DHAKA_TZ,
    MONEY_IN_TYPES,
    MONEY_OUT_TYPES,
    ValidationError,
    parse_timestamp,
    validate_event_body,
)

ACK_BODY: dict[str, Any] = {
    "decision": "ACK",
    "reason_codes": ["NONE"],
    "matched_rules": [],
    "actions": [],
}


def canonical_payload(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class NightSession:
    def __init__(self, session_id: str, config: dict[str, Any]) -> None:
        self.session_id = session_id
        self.hold_capacity_per_hour: int = config["hold_capacity_per_hour"]
        self.gap_timeout_s: float = config["gap_timeout_ms"] / 1000.0

        self.balances: dict[str, int] = {
            acc["account_id"]: acc["balance"] for acc in config["accounts"]
        }
        self.frozen_accounts: set[str] = set()
        self.confirmed_fraud_payees: set[str] = set()
        self.holds_used: dict[tuple[int, int, int, int], int] = {}
        self.open_holds: dict[int, dict[str, Any]] = {}

        self.history: list[tuple[datetime, dict[str, Any]]] = []
        self.events_by_seq: dict[int, dict[str, Any]] = {}

        # Ruleset active for this session; if SESSION_START compilation fails,
        # night exists with config.rules.default and empty rules list.
        self.compiled_ruleset: dict[str, Any] = {
            "version": config["rules"]["version"],
            "default": config["rules"]["default"],
            "rules": [],
        }

        # Sequencing & idempotency state
        self.next_seq: int = 1
        self.completed: dict[int, tuple[str, int, dict[str, Any]]] = {}
        self.skipped: set[int] = set()
        self.pending: dict[int, tuple[str, dict[str, Any], asyncio.Future[tuple[int, dict[str, Any]]]]] = {}
        self.missing_since: dict[int, float] = {}
        self.gap_task: asyncio.Task[None] | None = None
        self.gap_deadline: float | None = None

    def _cancel_gap_timer(self) -> None:
        if self.gap_task is not None:
            self.gap_task.cancel()
            self.gap_task = None
            self.gap_deadline = None

    def _schedule_gap_timer(self, deadline: float) -> None:
        if self.gap_task is not None and self.gap_deadline == deadline:
            return
        self._cancel_gap_timer()
        self.gap_deadline = deadline
        loop = asyncio.get_running_loop()

        async def _timer() -> None:
            try:
                delay = deadline - loop.time()
                if delay > 0:
                    await asyncio.sleep(delay)
                self.gap_task = None
                self.gap_deadline = None
                self._drain()
            except asyncio.CancelledError:
                pass

        self.gap_task = loop.create_task(_timer())

    async def handle_event(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        # Validate event fields + account existence (400 errors do not touch seq state)
        validate_event_body(event, event["type"], session_accounts=self.balances)

        seq: int = event["seq"]
        canon = canonical_payload(event)

        if seq in self.completed:
            stored_canon, status, body = self.completed[seq]
            if canon != stored_canon:
                raise ValidationError(409, "PAYLOAD_MISMATCH")
            return status, body

        if seq in self.skipped or seq < self.next_seq:
            raise ValidationError(409, "STALE_SEQ")

        if seq in self.pending:
            pending_canon, _, pending_fut = self.pending[seq]
            if canon != pending_canon:
                raise ValidationError(409, "PAYLOAD_MISMATCH")
            return await pending_fut

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[int, dict[str, Any]]] = loop.create_future()
        self.pending[seq] = (canon, event, fut)

        if seq > self.next_seq:
            now = loop.time()
            for k in range(self.next_seq, seq):
                if k not in self.pending and k not in self.skipped and k not in self.completed:
                    self.missing_since.setdefault(k, now)

        self._drain()
        return await fut

    def _drain(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            if self.next_seq in self.pending:
                canon, ev, fut = self.pending.pop(self.next_seq)
                self.missing_since.pop(self.next_seq, None)
                status, body = self._process_in_order(ev)
                self.completed[self.next_seq] = (canon, status, body)
                if not fut.done():
                    fut.set_result((status, body))
                self.next_seq += 1
            elif self.pending:
                now = loop.time()
                detected = self.missing_since.setdefault(self.next_seq, now)
                deadline = detected + self.gap_timeout_s
                if now >= deadline - 1e-6:
                    self.skipped.add(self.next_seq)
                    self.missing_since.pop(self.next_seq, None)
                    self.next_seq += 1
                else:
                    self._schedule_gap_timer(deadline)
                    break
            else:
                self._cancel_gap_timer()
                break

    def _process_in_order(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ev_type: str = event["type"]
        seq: int = event["seq"]
        ts = parse_timestamp(event["ts"])

        if ev_type == "SESSION_START":
            try:
                self.compiled_ruleset = compile_ruleset(event["config"]["rules"])
            except CompilationError:
                return 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, dict(ACK_BODY)

        if ev_type == "RULES_UPDATE":
            try:
                self.compiled_ruleset = compile_ruleset(event["rules"])
            except CompilationError:
                return 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, dict(ACK_BODY)

        if ev_type == "SESSION_END":
            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, dict(ACK_BODY)

        if ev_type == "ANALYST_VERDICT":
            ref_seq: int = event["ref_seq"]
            verdict: str = event["verdict"]
            ref_ev = self.events_by_seq.get(ref_seq)
            if ref_ev is not None and ref_ev["type"] == "TRANSFER" and verdict == "FRAUD":
                self.confirmed_fraud_payees.add(ref_ev["counterparty"]["account_id"])

            hold_info = self.open_holds.pop(ref_seq, None)
            if hold_info is not None:
                if verdict == "FRAUD":
                    self.balances[hold_info["account_id"]] += hold_info["amount"]
                elif verdict == "LEGIT":
                    if hold_info["type"] == "TRANSFER" and hold_info["rail"] == "INTERNAL":
                        self.balances[hold_info["counterparty_account_id"]] += hold_info["amount"]

            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, dict(ACK_BODY)

        if ev_type in MONEY_IN_TYPES:
            account_id: str = event["account_id"]
            amount: int = event["amount"]
            self.balances[account_id] += amount
            balance_after = self.balances[account_id]
            resp = {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": balance_after,
                "explanation": f"APPROVE incoming {ev_type} of {amount} Taka.",
            }
            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, resp

        if ev_type in MONEY_OUT_TYPES:
            account_id = event["account_id"]
            amount = event["amount"]

            # Step 2: Frozen account
            if account_id in self.frozen_accounts:
                resp = {
                    "decision": "DECLINE",
                    "reason_codes": ["ACCOUNT_FROZEN"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": self.balances[account_id],
                    "explanation": f"DECLINE because account {account_id} is frozen (ACCOUNT_FROZEN).",
                }
                self.events_by_seq[seq] = event
                self.history.append((ts, event))
                return 200, resp

            # Step 3: Funds
            if self.balances[account_id] < amount:
                resp = {
                    "decision": "DECLINE",
                    "reason_codes": ["INSUFFICIENT_FUNDS"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": self.balances[account_id],
                    "explanation": f"DECLINE due to insufficient funds on {account_id} (available={self.balances[account_id]}, amount={amount}).",
                }
                self.events_by_seq[seq] = event
                self.history.append((ts, event))
                return 200, resp

            # Step 4: Rule engine
            decision, reason_codes, matched_rules, should_freeze, facts_dict = evaluate_ruleset(
                self.compiled_ruleset,
                event,
                ts,
                self.balances,
                self.confirmed_fraud_payees,
                self.history,
            )

            # Step 5: Hold capacity
            if decision == "HOLD":
                ts_dhaka = ts.astimezone(DHAKA_TZ)
                hour_key = (ts_dhaka.year, ts_dhaka.month, ts_dhaka.day, ts_dhaka.hour)
                used = self.holds_used.get(hour_key, 0)
                if used >= self.hold_capacity_per_hour:
                    decision = "APPROVE"
                    reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
                else:
                    self.holds_used[hour_key] = used + 1

            # Step 6: Freeze
            actions: list[dict[str, str]] = []
            if decision == "DECLINE" and should_freeze:
                actions = [{"type": "FREEZE", "account_id": account_id}]
                self.frozen_accounts.add(account_id)

            # Step 7: Apply and store
            if decision == "APPROVE":
                self.balances[account_id] -= amount
                if ev_type == "TRANSFER" and event["rail"] == "INTERNAL":
                    self.balances[event["counterparty"]["account_id"]] += amount
            elif decision == "HOLD":
                self.balances[account_id] -= amount
                self.open_holds[seq] = {
                    "account_id": account_id,
                    "amount": amount,
                    "type": ev_type,
                    "rail": event.get("rail"),
                    "counterparty_account_id": event.get("counterparty", {}).get("account_id"),
                }

            balance_after = self.balances[account_id]
            facts_str = ", ".join(
                f"{k}={json.dumps(v)}" for k, v in facts_dict.items()
            )
            if matched_rules:
                explanation = (
                    f"{decision} by {', '.join(matched_rules)} ({', '.join(reason_codes)})"
                    + (f"; facts: {facts_str}." if facts_str else ".")
                )
            else:
                explanation = (
                    f"{decision} by default ({', '.join(reason_codes)})"
                    + (f"; facts: {facts_str}." if facts_str else ".")
                )

            resp = {
                "decision": decision,
                "reason_codes": reason_codes,
                "matched_rules": matched_rules,
                "actions": actions,
                "balance_after": balance_after,
                "facts": facts_dict,
                "explanation": explanation,
            }
            self.events_by_seq[seq] = event
            self.history.append((ts, event))
            return 200, resp

        # Non-money events (LOGIN, DEVICE_CHANGE, SIM_SWAP, PASSWORD_RESET, BENEFICIARY_ADD)
        self.events_by_seq[seq] = event
        self.history.append((ts, event))
        return 200, dict(ACK_BODY)


class SessionManager:
    def __init__(self) -> None:
        self.sessions: dict[str, NightSession] = {}

    def reset(self) -> None:
        for s in self.sessions.values():
            s._cancel_gap_timer()
        self.sessions.clear()

    async def dispatch(self, event: dict[str, Any], session_id: str, ev_type: str) -> tuple[int, dict[str, Any]]:
        if ev_type == "SESSION_START":
            if session_id not in self.sessions:
                # Validate SESSION_START config before creating session
                validate_event_body(event, "SESSION_START", session_accounts=None)
                session = NightSession(session_id, event["config"])
                self.sessions[session_id] = session
                return await session.handle_event(event)
            return await self.sessions[session_id].handle_event(event)

        session = self.sessions.get(session_id)
        if session is None:
            raise ValidationError(400, "UNKNOWN_SESSION")
        return await session.handle_event(event)
