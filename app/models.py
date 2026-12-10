from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Any

DHAKA_TZ = timezone(timedelta(hours=6))

EVENT_TYPES = frozenset({
    "ANALYST_VERDICT",
    "BENEFICIARY_ADD",
    "BILL_PAY",
    "CARD_TXN",
    "DEVICE_CHANGE",
    "LOGIN",
    "MFS_CASHOUT",
    "PASSWORD_RESET",
    "REMITTANCE_IN",
    "RULES_UPDATE",
    "SALARY_CREDIT",
    "SESSION_END",
    "SESSION_START",
    "SIM_SWAP",
    "TRANSFER",
})

MONEY_IN_TYPES = frozenset({"SALARY_CREDIT", "REMITTANCE_IN"})
MONEY_OUT_TYPES = frozenset({"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"})
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

SEGMENTS = frozenset({"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"})
AGE_BANDS = frozenset({"18-25", "26-35", "36-45", "46-59", "60+"})
RAILS = frozenset({"NPSB", "BEFTN", "RTGS", "INTERNAL"})
ENTRY_MODES = frozenset({"ONLINE", "POS"})
VERDICTS = frozenset({"FRAUD", "LEGIT"})

DECISIONS = frozenset({"APPROVE", "HOLD", "DECLINE"})
REASONS = frozenset({
    "ACCOUNT_TAKEOVER",
    "MULE_ACTIVITY",
    "SOCIAL_ENGINEERING_SCAM",
    "CARD_TESTING",
    "DORMANT_REACTIVATION",
    "NONE",
})

_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ValidationError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def is_int(v: Any) -> bool:
    return type(v) is int


def is_bool(v: Any) -> bool:
    return type(v) is bool


def is_nonempty_str(v: Any) -> bool:
    return type(v) is str and len(v) > 0


def parse_timestamp(v: Any) -> datetime:
    if type(v) is not str or not _TS_RE.match(v):
        raise ValidationError(400, "INVALID_FIELD")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError as exc:
        raise ValidationError(400, "INVALID_FIELD") from exc
    if dt.tzinfo is None:
        raise ValidationError(400, "INVALID_FIELD")
    return dt


def parse_date_str(v: Any) -> date:
    if type(v) is not str or not _DATE_RE.match(v):
        raise ValidationError(400, "INVALID_FIELD")
    try:
        return date.fromisoformat(v)
    except ValueError as exc:
        raise ValidationError(400, "INVALID_FIELD") from exc


def require_field(obj: dict[str, Any], key: str) -> Any:
    if key not in obj or obj[key] is None:
        raise ValidationError(400, "MISSING_FIELD")
    return obj[key]


def require_str(obj: dict[str, Any], key: str, nonempty: bool = True) -> str:
    val = require_field(obj, key)
    if type(val) is not str or (nonempty and len(val) == 0):
        raise ValidationError(400, "INVALID_FIELD")
    return val


def require_int(obj: dict[str, Any], key: str, min_val: int | None = None) -> int:
    val = require_field(obj, key)
    if not is_int(val):
        raise ValidationError(400, "INVALID_FIELD")
    if min_val is not None and val < min_val:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def require_bool(obj: dict[str, Any], key: str) -> bool:
    val = require_field(obj, key)
    if not is_bool(val):
        raise ValidationError(400, "INVALID_FIELD")
    return val


def require_dict(obj: dict[str, Any], key: str) -> dict[str, Any]:
    val = require_field(obj, key)
    if type(val) is not dict:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def require_enum(obj: dict[str, Any], key: str, allowed: frozenset[str]) -> str:
    val = require_str(obj, key, nonempty=True)
    if val not in allowed:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def validate_customer(event: dict[str, Any]) -> None:
    cust = require_dict(event, "customer")
    require_str(cust, "id")
    require_enum(cust, "segment", SEGMENTS)
    require_enum(cust, "age_band", AGE_BANDS)
    require_int(cust, "account_age_days", min_val=0)
    require_int(cust, "last_active_days", min_val=0)
    require_int(cust, "avg_monthly_out", min_val=0)
    require_str(cust, "home_geo")


def validate_rules_obj(rules: Any) -> None:
    if type(rules) is not dict:
        raise ValidationError(400, "INVALID_FIELD")
    require_str(rules, "version")
    default = require_dict(rules, "default")
    require_enum(default, "decision", DECISIONS)
    require_enum(default, "reason", REASONS)
    rule_list = require_field(rules, "rules")
    if type(rule_list) is not list:
        raise ValidationError(400, "INVALID_FIELD")
    for r in rule_list:
        if type(r) is not dict:
            raise ValidationError(400, "INVALID_FIELD")
        require_str(r, "id")
        require_int(r, "priority")
        require_bool(r, "enabled")
        require_str(r, "text")


def validate_envelope(event: Any) -> tuple[str, int, str, datetime, datetime]:
    if type(event) is not dict:
        raise ValidationError(400, "MALFORMED_JSON")

    session_id = require_str(event, "session_id")
    seq = require_int(event, "seq", min_val=1)
    ev_type = require_str(event, "type")
    if ev_type not in EVENT_TYPES:
        raise ValidationError(400, "UNKNOWN_TYPE")

    ts = parse_timestamp(require_field(event, "ts"))
    received_at = parse_timestamp(require_field(event, "received_at"))
    return session_id, seq, ev_type, ts, received_at


def validate_event_body(event: dict[str, Any], ev_type: str, session_accounts: dict[str, int] | None = None) -> None:
    if ev_type == "SESSION_START":
        if event["seq"] != 1:
            raise ValidationError(400, "INVALID_FIELD")
        cfg = require_dict(event, "config")
        parse_timestamp(require_field(cfg, "night_start"))
        parse_timestamp(require_field(cfg, "night_end"))
        require_int(cfg, "hold_capacity_per_hour", min_val=0)
        require_int(cfg, "gap_timeout_ms", min_val=0)
        accounts = require_field(cfg, "accounts")
        if type(accounts) is not list:
            raise ValidationError(400, "INVALID_FIELD")
        for acc in accounts:
            if type(acc) is not dict:
                raise ValidationError(400, "INVALID_FIELD")
            require_str(acc, "account_id")
            require_str(acc, "customer_id")
            require_int(acc, "balance", min_val=0)
        rules = require_field(cfg, "rules")
        validate_rules_obj(rules)
        return

    if ev_type == "SESSION_END":
        return

    if ev_type == "RULES_UPDATE":
        rules = require_field(event, "rules")
        validate_rules_obj(rules)
        return

    if ev_type == "ANALYST_VERDICT":
        require_int(event, "ref_seq", min_val=1)
        require_enum(event, "verdict", VERDICTS)
        return

    # All remaining event types require customer
    validate_customer(event)

    if ev_type == "SIM_SWAP":
        return

    if ev_type == "LOGIN":
        require_str(event, "device_id")
        require_str(event, "geo")
        require_bool(event, "success")
        return

    if ev_type == "DEVICE_CHANGE":
        require_str(event, "old_device_id")
        require_str(event, "new_device_id")
        return

    if ev_type == "PASSWORD_RESET":
        require_str(event, "device_id")
        require_str(event, "method")
        return

    if ev_type == "BENEFICIARY_ADD":
        ben = require_dict(event, "beneficiary")
        require_str(ben, "account_id")
        require_str(ben, "bank")
        require_str(ben, "name")
        return

    # Money events
    account_id = require_str(event, "account_id")
    require_int(event, "amount", min_val=1)

    if session_accounts is not None and account_id not in session_accounts:
        raise ValidationError(400, "UNKNOWN_ACCOUNT")

    if ev_type == "SALARY_CREDIT":
        require_str(event, "source")
    elif ev_type == "REMITTANCE_IN":
        require_str(event, "source_country")
    elif ev_type == "BILL_PAY":
        require_str(event, "biller_category")
    elif ev_type == "MFS_CASHOUT":
        require_str(event, "agent_id")
        require_str(event, "geo")
        if "memo" in event and event["memo"] is not None and type(event["memo"]) is not str:
            raise ValidationError(400, "INVALID_FIELD")
    elif ev_type == "CARD_TXN":
        require_str(event, "card_id")
        merchant = require_dict(event, "merchant")
        require_str(merchant, "id")
        require_str(merchant, "category")
        require_str(merchant, "country")
        require_enum(event, "entry_mode", ENTRY_MODES)
    elif ev_type == "TRANSFER":
        rail = require_enum(event, "rail", RAILS)
        require_str(event, "device_id")
        require_str(event, "geo")
        cp = require_dict(event, "counterparty")
        cp_acc = require_str(cp, "account_id")
        require_str(cp, "bank")
        require_str(cp, "name")
        if "first_seen" not in cp:
            raise ValidationError(400, "MISSING_FIELD")
        if cp["first_seen"] is not None:
            parse_date_str(cp["first_seen"])
        if "memo" in event and event["memo"] is not None and type(event["memo"]) is not str:
            raise ValidationError(400, "INVALID_FIELD")
        if rail == "INTERNAL" and session_accounts is not None and cp_acc not in session_accounts:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")
