from __future__ import annotations

import unicodedata
from datetime import datetime
from typing import Any

from app.facts import (
    ALL_FEATURES,
    BUILTIN_FACTS,
    compute_builtin_fact,
    compute_feature,
    get_nested,
)


def extract_facts_from_condition(cond: dict[str, Any], out: set[str]) -> None:
    if "fact" in cond:
        out.add(cond["fact"])
    elif "all" in cond:
        for c in cond["all"]:
            extract_facts_from_condition(c, out)
    elif "any" in cond:
        for c in cond["any"]:
            extract_facts_from_condition(c, out)
    elif "not" in cond:
        extract_facts_from_condition(cond["not"], out)


def resolve_fact(
    fact_name: str,
    event: dict[str, Any],
    ts: datetime,
    balances: dict[str, int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[datetime, dict[str, Any]]],
    computed_cache: dict[str, Any],
) -> Any:
    if fact_name in computed_cache:
        return computed_cache[fact_name]

    val: Any
    if fact_name.startswith("event."):
        path = fact_name[len("event."):]
        val = get_nested(event, path)
    elif fact_name in BUILTIN_FACTS:
        val = compute_builtin_fact(fact_name, event, ts, balances, confirmed_fraud_payees, history)
    elif fact_name in ALL_FEATURES:
        val = compute_feature(fact_name, event, ts, history)
    else:
        # Unknown fact not defined in keyword table counts as missing
        val = None

    computed_cache[fact_name] = val
    return val


def _strict_eq(a: Any, b: Any) -> bool:
    return a is not None and b is not None and type(a) is type(b) and a == b


def _is_valid_json_scalar(v: Any) -> bool:
    return type(v) in (str, int, bool)


def eval_leaf(fact_val: Any, op: str, target: Any) -> bool:
    if op == "is_missing":
        return fact_val is None

    if fact_val is None:
        return False

    if op == "eq":
        return _strict_eq(fact_val, target)

    if op == "neq":
        if not _is_valid_json_scalar(fact_val) or not _is_valid_json_scalar(target):
            return False
        if type(fact_val) is not type(target):
            return False
        return fact_val != target

    if op in ("gt", "gte", "lt", "lte"):
        if type(fact_val) is not int or type(target) is not int:
            return False
        if op == "gt":
            return fact_val > target
        if op == "gte":
            return fact_val >= target
        if op == "lt":
            return fact_val < target
        return fact_val <= target

    if op == "in":
        if not _is_valid_json_scalar(fact_val) or type(target) is not list:
            return False
        return any(_strict_eq(fact_val, el) for el in target)

    if op == "not_in":
        if not _is_valid_json_scalar(fact_val) or type(target) is not list:
            return False
        return not any(_strict_eq(fact_val, el) for el in target)

    if op == "contains_any":
        if type(fact_val) is not str or type(target) is not list:
            return False
        norm_fact = unicodedata.normalize("NFC", fact_val).lower()
        for el in target:
            if type(el) is str:
                norm_el = unicodedata.normalize("NFC", el).lower()
                if norm_el in norm_fact:
                    return True
        return False

    return False


def eval_condition(
    cond: dict[str, Any],
    event: dict[str, Any],
    ts: datetime,
    balances: dict[str, int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[datetime, dict[str, Any]]],
    computed_cache: dict[str, Any],
) -> bool:
    if "fact" in cond:
        val = resolve_fact(
            cond["fact"], event, ts, balances, confirmed_fraud_payees, history, computed_cache
        )
        return eval_leaf(val, cond["op"], cond.get("value"))

    if "all" in cond:
        return all(
            eval_condition(c, event, ts, balances, confirmed_fraud_payees, history, computed_cache)
            for c in cond["all"]
        )

    if "any" in cond:
        return any(
            eval_condition(c, event, ts, balances, confirmed_fraud_payees, history, computed_cache)
            for c in cond["any"]
        )

    if "not" in cond:
        return not eval_condition(
            cond["not"], event, ts, balances, confirmed_fraud_payees, history, computed_cache
        )

    return False


_DECISION_SEVERITY = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def evaluate_ruleset(
    compiled_ruleset: dict[str, Any],
    event: dict[str, Any],
    ts: datetime,
    balances: dict[str, int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[datetime, dict[str, Any]]],
) -> tuple[str, list[str], list[str], bool, dict[str, Any]]:
    """
    Returns (decision, reason_codes, matched_rules, should_freeze, facts_dict).
    """
    enabled_rules = [r for r in compiled_ruleset["rules"] if r["enabled"]]
    enabled_rules.sort(key=lambda r: (r["priority"], r["id"]))

    referenced: set[str] = set()
    for r in enabled_rules:
        extract_facts_from_condition(r["when"], referenced)

    computed_cache: dict[str, Any] = {}
    facts_dict: dict[str, Any] = {}
    for fname in referenced:
        if fname in BUILTIN_FACTS or fname in ALL_FEATURES:
            facts_dict[fname] = resolve_fact(
                fname, event, ts, balances, confirmed_fraud_payees, history, computed_cache
            )

    matched_rules: list[str] = []
    matched_outcomes: list[dict[str, Any]] = []

    for r in enabled_rules:
        if eval_condition(
            r["when"], event, ts, balances, confirmed_fraud_payees, history, computed_cache
        ):
            matched_rules.append(r["id"])
            matched_outcomes.append(r["then"])
            if r["stop"]:
                break

    if not matched_outcomes:
        default = compiled_ruleset["default"]
        return default["decision"], [default["reason"]], [], False, facts_dict

    final_decision = max(
        (o["decision"] for o in matched_outcomes),
        key=lambda d: _DECISION_SEVERITY[d],
    )

    reason_codes: list[str] = []
    for o in matched_outcomes:
        rc = o["reason"]
        if rc != "NONE" and rc not in reason_codes:
            reason_codes.append(rc)
    if not reason_codes:
        reason_codes = ["NONE"]

    should_freeze = (
        final_decision == "DECLINE"
        and any(o["decision"] == "DECLINE" and o.get("freeze", False) for o in matched_outcomes)
    )

    return final_decision, reason_codes, matched_rules, should_freeze, facts_dict
