from __future__ import annotations

from datetime import date, datetime
from typing import Any

from app.models import DHAKA_TZ, MONEY_OUT_TYPES

BUILTIN_FACTS = frozenset({
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
})

EVENT_FIELDS = frozenset({
    "event.type",
    "event.amount",
    "event.account_id",
    "event.customer.id",
    "event.customer.segment",
    "event.customer.age_band",
    "event.customer.account_age_days",
    "event.customer.last_active_days",
    "event.customer.avg_monthly_out",
    "event.customer.home_geo",
    "event.geo",
    "event.device_id",
    "event.rail",
    "event.memo",
    "event.counterparty.account_id",
    "event.counterparty.bank",
    "event.counterparty.name",
    "event.counterparty.first_seen",
    "event.agent_id",
    "event.card_id",
    "event.merchant.id",
    "event.merchant.category",
    "event.merchant.country",
    "event.entry_mode",
    "event.biller_category",
    "event.source",
    "event.source_country",
    "event.success",
    "event.old_device_id",
    "event.new_device_id",
    "event.method",
    "event.beneficiary.account_id",
    "event.beneficiary.bank",
    "event.beneficiary.name",
    "event.ref_seq",
    "event.verdict",
})

ALL_FEATURES = frozenset({
    "f.agents_90m",
    "f.bills_20m",
    "f.card_30m",
    "f.card_cnt_5m",
    "f.card_count_10m",
    "f.card_max_120m",
    "f.card_max_30m",
    "f.card_txn_15m",
    "f.cash_count_60m",
    "f.cash_max_45m",
    "f.cashouts_10m",
    "f.cp_senders_30m",
    "f.cust_amt_60m",
    "f.dev_big_60m",
    "f.dev_fail_30m",
    "f.dev_people_60m",
    "f.devices_60m",
    "f.failed_25m",
    "f.failed_logins_20m",
    "f.failed_logins_30m",
    "f.failed_logins_45m",
    "f.failed_logins_60m",
    "f.last_memo",
    "f.last_out_memo",
    "f.last_reset_method",
    "f.mins_since_device_change",
    "f.mins_since_fail",
    "f.mins_since_login",
    "f.mins_since_out",
    "f.mins_since_reset",
    "f.mins_since_sim_swap",
    "f.new_device",
    "f.out_cnt_60m",
    "f.out_count_10m",
    "f.out_count_15m",
    "f.out_count_20m",
    "f.out_count_25m",
    "f.out_count_30m",
    "f.out_new_sum_90m",
    "f.out_sum_30m_inc",
    "f.out_sum_15m",
    "f.out_sum_30m",
    "f.out_sum_60m",
    "f.out_sum_90m",
    "f.payers_60m",
    "f.senders_15m",
    "f.senders_to_cp_60m",
    "f.small_card_10m",
    "f.tr_max_60m",
})

ALL_KEYWORDS = BUILTIN_FACTS | EVENT_FIELDS | ALL_FEATURES


def get_nested(obj: dict[str, Any], dotted: str) -> Any:
    cur: Any = obj
    for part in dotted.split("."):
        if type(cur) is not dict or part not in cur:
            return None
        cur = cur[part]
        if cur is None:
            return None
    return cur


def _key_value(event: dict[str, Any], key_path: str) -> Any:
    return get_nested(event, key_path)


def _same_typed_key(a: Any, b: Any) -> bool:
    return a is not None and b is not None and type(a) is type(b) and a == b


def _typed_distinct_key(v: Any) -> tuple[type, Any]:
    return (type(v), v)


def compute_builtin_fact(
    name: str,
    event: dict[str, Any],
    ts: datetime,
    balances: dict[str, int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[datetime, dict[str, Any]]],
) -> Any:
    ev_type = event["type"]
    is_money_out = ev_type in MONEY_OUT_TYPES

    if name == "account.balance":
        if not is_money_out:
            return None
        return balances.get(event["account_id"])

    if name == "txn.hour":
        if not is_money_out:
            return None
        return ts.astimezone(DHAKA_TZ).hour

    if name == "txn.geo_is_home":
        if not is_money_out:
            return None
        geo = event.get("geo")
        home_geo = get_nested(event, "customer.home_geo")
        if geo is None or home_geo is None:
            return None
        return geo == home_geo

    if name == "txn.amount_pct_of_monthly_avg":
        if not is_money_out:
            return None
        amount = event.get("amount")
        avg_out = get_nested(event, "customer.avg_monthly_out")
        if type(amount) is not int or type(avg_out) is not int:
            return None
        return (amount * 100) // max(1, avg_out)

    if ev_type != "TRANSFER":
        if name in (
            "counterparty.is_new",
            "counterparty.first_seen_days",
            "counterparty.confirmed_fraud",
            "counterparty.mins_since_beneficiary_add",
        ):
            return None

    if name == "counterparty.is_new":
        cp = event.get("counterparty")
        if type(cp) is not dict or "first_seen" not in cp:
            return None
        return cp["first_seen"] is None

    if name == "counterparty.first_seen_days":
        cp = event.get("counterparty")
        if type(cp) is not dict or cp.get("first_seen") is None:
            return None
        fs_date = date.fromisoformat(cp["first_seen"])
        cur_date = ts.astimezone(DHAKA_TZ).date()
        return (cur_date - fs_date).days

    if name == "counterparty.confirmed_fraud":
        cp_acc = get_nested(event, "counterparty.account_id")
        if cp_acc is None:
            return None
        return cp_acc in confirmed_fraud_payees

    if name == "counterparty.mins_since_beneficiary_add":
        cust_id = get_nested(event, "customer.id")
        cp_acc = get_nested(event, "counterparty.account_id")
        if cust_id is None or cp_acc is None:
            return None
        latest_ts: datetime | None = None
        for h_ts, h_ev in history:
            if h_ev["type"] == "BENEFICIARY_ADD":
                if (
                    get_nested(h_ev, "customer.id") == cust_id
                    and get_nested(h_ev, "beneficiary.account_id") == cp_acc
                ):
                    latest_ts = h_ts
        if latest_ts is None:
            return None
        return int((ts - latest_ts).total_seconds()) // 60

    return None


def _in_window(h_ts: datetime, ts: datetime, window_mins: int) -> bool:
    diff = (ts - h_ts).total_seconds()
    return 0 <= diff <= window_mins * 60


def compute_feature(
    name: str,
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
) -> Any:
    if name not in ALL_FEATURES:
        return None

    # Dispatch by feature definition from Rule Language Section 2
    if name == "f.agents_90m":
        return _distinct_in_window(event, ts, history, {"MFS_CASHOUT"}, "account_id", "agent_id", 90, include_current=True)
    if name == "f.bills_20m":
        return _count_in_window(event, ts, history, {"BILL_PAY"}, "account_id", 20)
    if name == "f.card_30m":
        return _count_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 30)
    if name == "f.card_cnt_5m":
        return _count_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 5)
    if name == "f.card_count_10m":
        return _count_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 10)
    if name == "f.card_max_120m":
        return _max_amount_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 120, include_current=True)
    if name == "f.card_max_30m":
        return _max_amount_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 30, include_current=False)
    if name == "f.card_txn_15m":
        return _count_in_window(event, ts, history, {"CARD_TXN"}, "card_id", 15)
    if name == "f.cash_count_60m":
        return _count_in_window(event, ts, history, {"MFS_CASHOUT"}, "customer.id", 60)
    if name == "f.cash_max_45m":
        return _max_amount_in_window(event, ts, history, {"MFS_CASHOUT"}, "account_id", 45, include_current=False)
    if name == "f.cashouts_10m":
        return _count_in_window(event, ts, history, {"MFS_CASHOUT"}, "account_id", 10)
    if name == "f.cp_senders_30m":
        return _distinct_in_window(event, ts, history, {"TRANSFER"}, "counterparty.account_id", "account_id", 30, include_current=True)
    if name == "f.cust_amt_60m":
        return _sum_amount_in_window(event, ts, history, {"TRANSFER", "LOGIN"}, "customer.id", 60, include_current=False)
    if name == "f.dev_big_60m":
        return _count_in_window(
            event, ts, history, {"TRANSFER", "MFS_CASHOUT"}, "device_id", 60,
            predicate=lambda e: type(e.get("amount")) is int and e["amount"] >= 10000,
        )
    if name == "f.dev_fail_30m":
        return _count_in_window(
            event, ts, history, {"LOGIN"}, "device_id", 30,
            predicate=lambda e: e.get("success") is False,
        )
    if name == "f.dev_people_60m":
        return _distinct_in_window(event, ts, history, {"LOGIN", "TRANSFER"}, "device_id", "customer.id", 60, include_current=False)
    if name == "f.devices_60m":
        return _distinct_in_window(event, ts, history, {"LOGIN"}, "customer.id", "device_id", 60, include_current=False)
    if name == "f.failed_25m":
        return _count_in_window(
            event, ts, history, {"LOGIN"}, "customer.id", 25,
            predicate=lambda e: e.get("success") is False,
        )
    if name.startswith("f.failed_logins_") and name.endswith("m"):
        win = int(name[len("f.failed_logins_"):-1])
        return _count_in_window(
            event, ts, history, {"LOGIN"}, "customer.id", win,
            predicate=lambda e: e.get("success") is False,
        )
    if name == "f.last_memo":
        return _latest_field(event, history, {"TRANSFER"}, "account_id", "memo")
    if name == "f.last_out_memo":
        return _latest_field(event, history, {"TRANSFER", "MFS_CASHOUT"}, "account_id", "memo")
    if name == "f.last_reset_method":
        return _latest_field(event, history, {"PASSWORD_RESET"}, "customer.id", "method")
    if name == "f.mins_since_device_change":
        return _mins_since(event, ts, history, {"DEVICE_CHANGE"}, "customer.id")
    if name == "f.mins_since_fail":
        return _mins_since(event, ts, history, {"LOGIN"}, "customer.id", predicate=lambda e: e.get("success") is False)
    if name == "f.mins_since_login":
        return _mins_since(event, ts, history, {"LOGIN"}, "customer.id", predicate=lambda e: e.get("success") is True)
    if name == "f.mins_since_out":
        return _mins_since(event, ts, history, MONEY_OUT_TYPES, "account_id")
    if name == "f.mins_since_reset":
        return _mins_since(event, ts, history, {"PASSWORD_RESET"}, "customer.id")
    if name == "f.mins_since_sim_swap":
        return _mins_since(event, ts, history, {"SIM_SWAP"}, "customer.id")
    if name == "f.new_device":
        return _latest_field(event, history, {"DEVICE_CHANGE"}, "customer.id", "new_device_id")
    if name == "f.out_cnt_60m":
        return _count_in_window(event, ts, history, MONEY_OUT_TYPES, "account_id", 60)
    if name.startswith("f.out_count_") and name.endswith("m"):
        win = int(name[len("f.out_count_"):-1])
        return _count_in_window(event, ts, history, MONEY_OUT_TYPES, "account_id", win)
    if name == "f.out_new_sum_90m":
        return _sum_amount_in_window(
            event, ts, history, {"TRANSFER"}, "account_id", 90, include_current=False,
            predicate=lambda e: get_nested(e, "counterparty.first_seen") is None,
        )
    if name == "f.out_sum_30m_inc":
        return _sum_amount_in_window(event, ts, history, MONEY_OUT_TYPES, "account_id", 30, include_current=True)
    if name.startswith("f.out_sum_") and name.endswith("m"):
        win = int(name[len("f.out_sum_"):-1])
        return _sum_amount_in_window(event, ts, history, MONEY_OUT_TYPES, "account_id", win, include_current=False)
    if name == "f.payers_60m":
        return _distinct_in_window(event, ts, history, {"TRANSFER"}, "counterparty.account_id", "account_id", 60, include_current=False)
    if name == "f.senders_15m":
        return _distinct_in_window(event, ts, history, {"TRANSFER"}, "counterparty.account_id", "account_id", 15, include_current=True)
    if name == "f.senders_to_cp_60m":
        return _distinct_in_window(event, ts, history, {"TRANSFER"}, "counterparty.account_id", "account_id", 60, include_current=True)
    if name == "f.small_card_10m":
        return _count_in_window(
            event, ts, history, {"CARD_TXN"}, "card_id", 10,
            predicate=lambda e: type(e.get("amount")) is int and e["amount"] <= 100,
        )
    if name == "f.tr_max_60m":
        return _max_amount_in_window(event, ts, history, {"TRANSFER"}, "account_id", 60, include_current=False)

    return None


def _count_in_window(
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    window_mins: int,
    predicate: Any = None,
) -> int | None:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    cnt = 0
    for h_ts, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            if _in_window(h_ts, ts, window_mins):
                if predicate is None or predicate(h_ev):
                    cnt += 1
    return cnt


def _sum_amount_in_window(
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    window_mins: int,
    include_current: bool,
    predicate: Any = None,
) -> int | None:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    total = 0
    for h_ts, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            if _in_window(h_ts, ts, window_mins):
                if predicate is None or predicate(h_ev):
                    amt = h_ev.get("amount")
                    if type(amt) is int:
                        total += amt
    if include_current and event["type"] in types:
        if predicate is None or predicate(event):
            amt = event.get("amount")
            if type(amt) is int:
                total += amt
    return total


def _max_amount_in_window(
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    window_mins: int,
    include_current: bool,
) -> int | None:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    best: int | None = None
    for h_ts, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            if _in_window(h_ts, ts, window_mins):
                amt = h_ev.get("amount")
                if type(amt) is int:
                    best = amt if best is None or amt > best else best
    if include_current and event["type"] in types:
        amt = event.get("amount")
        if type(amt) is int:
            best = amt if best is None or amt > best else best
    return best


def _distinct_in_window(
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    distinct_field: str,
    window_mins: int,
    include_current: bool,
) -> int | None:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    seen: set[tuple[type, Any]] = set()
    for h_ts, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            if _in_window(h_ts, ts, window_mins):
                v = get_nested(h_ev, distinct_field)
                if v is not None:
                    seen.add(_typed_distinct_key(v))
    if include_current and event["type"] in types:
        v = get_nested(event, distinct_field)
        if v is not None:
            seen.add(_typed_distinct_key(v))
    return len(seen)


def _latest_field(
    event: dict[str, Any],
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    field_path: str,
) -> Any:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    latest_ev: dict[str, Any] | None = None
    for _, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            latest_ev = h_ev
    if latest_ev is None:
        return None
    return get_nested(latest_ev, field_path)


def _mins_since(
    event: dict[str, Any],
    ts: datetime,
    history: list[tuple[datetime, dict[str, Any]]],
    types: frozenset[str] | set[str],
    key_path: str,
    predicate: Any = None,
) -> int | None:
    cur_key = _key_value(event, key_path)
    if cur_key is None:
        return None
    latest_ts: datetime | None = None
    for h_ts, h_ev in history:
        if h_ev["type"] in types and _same_typed_key(_key_value(h_ev, key_path), cur_key):
            if predicate is None or predicate(h_ev):
                latest_ts = h_ts
    if latest_ts is None:
        return None
    return int((ts - latest_ts).total_seconds()) // 60
