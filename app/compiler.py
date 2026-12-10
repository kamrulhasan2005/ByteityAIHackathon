from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any

from app.facts import ALL_KEYWORDS

# ---------------------------------------------------------------------------
# Outcome parsing (Rule Language §1.7)
# ---------------------------------------------------------------------------

_REASON_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bas\s+(?:an?\s+)?account\s+takeover\b", re.I), "ACCOUNT_TAKEOVER"),
    (re.compile(r"\bas\s+(?:an?\s+)?mule\s+activity\b", re.I), "MULE_ACTIVITY"),
    (re.compile(r"\bas\s+(?:an?\s+)?social\s+engineering\s+scam\b", re.I), "SOCIAL_ENGINEERING_SCAM"),
    (re.compile(r"\bas\s+(?:an?\s+)?card\s+testing\b", re.I), "CARD_TESTING"),
    (re.compile(r"\bas\s+(?:an?\s+)?dormant\s+reactivation\b", re.I), "DORMANT_REACTIVATION"),
    (re.compile(r"\bwith\s+no\s+fraud\s+reason\b", re.I), "NONE"),
]

_STOP_TRUE_RE = re.compile(
    r"\b(?:don't|do\s+not)\s+check\s+(?:any\s+)?further\s+rules\b", re.I
)
_STOP_FALSE_RE = re.compile(
    r"\bkeep\s+checking\s+the\s+rest\b", re.I
)
_FREEZE_RE = re.compile(r"\bfreeze\s+the\s+account\b", re.I)

_DECISION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bapprove\s+it\b|\bapprove\b", re.I), "APPROVE"),
    (re.compile(r"\bhold\s+it(?:\s+for\s+the\s+analysts)?\b|\bhold\b", re.I), "HOLD"),
    (re.compile(r"\bdecline\s+it\b|\bdecline\b", re.I), "DECLINE"),
]


class CompilationError(Exception):
    pass


def _mask_quotes(text: str) -> tuple[str, list[str]]:
    """Replace double-quoted strings with __STR_i__ placeholders."""
    strings: list[str] = []
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                elif text[j] == '"':
                    break
                else:
                    buf.append(text[j])
                    j += 1
            if j >= n:
                # Unclosed quote fallback
                out.append(text[i:])
                break
            idx = len(strings)
            strings.append("".join(buf))
            out.append(f"__STR_{idx}__")
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out), strings


def _restore_str(token: str, strings: list[str]) -> str:
    m = re.fullmatch(r"__STR_(\d+)__", token.strip())
    if m:
        return strings[int(m.group(1))]
    return token


def _parse_outcome(outcome_text: str) -> dict[str, Any]:
    decision: str | None = None
    for pat, dec in _DECISION_PATTERNS:
        if pat.search(outcome_text):
            decision = dec
            break
    if decision is None:
        raise CompilationError(f"Cannot parse decision from outcome: {outcome_text!r}")

    reason: str | None = None
    for pat, rc in _REASON_PATTERNS:
        if pat.search(outcome_text):
            reason = rc
            break
    if reason is None:
        raise CompilationError(f"Cannot parse reason from outcome: {outcome_text!r}")

    freeze = bool(_FREEZE_RE.search(outcome_text)) and decision == "DECLINE"

    stop: bool | None = None
    if _STOP_TRUE_RE.search(outcome_text):
        stop = True
    elif _STOP_FALSE_RE.search(outcome_text):
        stop = False
    else:
        raise CompilationError(f"Cannot parse stop flag from outcome: {outcome_text!r}")

    then_obj: dict[str, Any] = {"decision": decision, "reason": reason}
    if freeze:
        then_obj["freeze"] = True
    else:
        then_obj["freeze"] = False
    return {"then": then_obj, "stop": stop}


def _split_condition_and_outcome(masked: str) -> tuple[str, str]:
    text = masked.strip()
    # Check if stop sentence is at the end after a period: e.g. "... . Once that matches, don't check any further rules."
    trailing_stop = ""
    m_trail = re.search(
        r"\.\s*(?:Once\s+that\s+matches,\s*|When\s+it\s+matches,\s*|If\s+it\s+matches,\s*|After\s+that,\s*)?"
        r"((?:don't|do\s+not)\s+check\s+(?:any\s+)?further\s+rules|keep\s+checking\s+the\s+rest)\.?\s*$",
        text,
        re.I,
    )
    if m_trail:
        trailing_stop = " " + m_trail.group(1)
        text = text[: m_trail.start()].strip()
    else:
        text = text.rstrip(".").strip()

    # Case 1: Starts with "If ..." -> "If <cond>, then <outcome>" or "If <cond>, <outcome>"
    if re.match(r"^if\b", text, re.I):
        rest = re.sub(r"^if\b\s*", "", text, count=1, flags=re.I)
        # Look for ", then " or " then "
        m_then = re.search(r",\s*then\s+", rest, re.I)
        if m_then:
            cond_part = rest[: m_then.start()].strip()
            out_part = rest[m_then.end():].strip() + trailing_stop
            return cond_part, out_part
        # Look for ", (approve|hold|decline) (it|the ...)\b"
        m_out = re.search(
            r",\s*((?:approve|hold|decline)\s+(?:it|the\s+(?:event|payment|transaction|transfer))\b.*)$",
            rest,
            re.I,
        )
        if m_out:
            cond_part = rest[: m_out.start()].strip()
            out_part = m_out.group(1).strip() + trailing_stop
            return cond_part, out_part

    # Case 2: Outcome first -> "<outcome_head> when/if <cond>[, and <stop>]"
    # If trailing stop wasn't after a period, check ", and don't check..." / ", and keep checking..." at the very end
    if not trailing_stop:
        m_end_stop = re.search(
            r"(?:,\s*(?:and\s+)?|\s+and\s+)((?:don't|do\s+not)\s+check\s+(?:any\s+)?further\s+rules|keep\s+checking\s+the\s+rest)\s*$",
            text,
            re.I,
        )
        if m_end_stop and re.match(r"^(?:approve|hold|decline)\b", text, re.I):
            # Only strip trailing stop if outcome doesn't already have stop inside the head
            head_check = text[: m_end_stop.start()]
            if not (_STOP_TRUE_RE.search(head_check) or _STOP_FALSE_RE.search(head_check)):
                trailing_stop = " " + m_end_stop.group(1)
                text = head_check.strip()

    m_when = re.search(r"\s+(?:when|if)\s+", text, re.I)
    if m_when and re.match(r"^(?:approve|hold|decline)\b", text, re.I):
        out_part = text[: m_when.start()].strip() + trailing_stop
        cond_part = text[m_when.end():].strip()
        return cond_part, out_part

    # Case 3: Fallback search for ", then "
    m_then = re.search(r"(?:,\s*|\s+)then\s+", text, re.I)
    if m_then:
        return text[: m_then.start()].strip(), text[m_then.end():].strip() + trailing_stop

    raise CompilationError(f"Cannot split condition and outcome in: {masked!r}")


# ---------------------------------------------------------------------------
# Condition tree parser (all, any, not, leaves)
# ---------------------------------------------------------------------------

def _split_top_level_items(s: str, sep_word: str | None = None) -> list[str]:
    """
    Split a spoken list like "A, B, and C" or "A, B and C" or "A, B, or C"
    respecting parentheses and protected list clauses.
    """
    # Protect "(...)" and list literals like "one of these: A, B, C" / "one of A, B or C"
    items: list[str] = []
    depth = 0
    i = 0
    start = 0
    n = len(s)

    # First, mark spans of value-lists that shouldn't be split on commas / and / or
    protected_spans: list[tuple[int, int]] = []
    for m in re.finditer(
        r"\b(?:is\s+one\s+of(?:\s+these|\s+the\s+following)?|is\s+none\s+of(?:\s+these|\s+the\s+following)?|contains\s+any\s+of\s+these,\s*ignoring\s+case)\s*:?\s*"
        r"(?:an\s+empty\s+list(?:\s+of\s+values)?(?:,\s*which\s+is\s+(?:never|always)\s+true)?|"
        r"[^.;]+?(?=\s*(?:,\s*(?:and|or)\s+(?:the|it|this|both|either|all|any)|$)))",
        s,
        re.I,
    ):
        protected_spans.append((m.start(), m.end()))

    def _in_protected(pos: int) -> bool:
        return any(a <= pos < b for a, b in protected_spans)

    group_depth = 0
    while i < n:
        ch = s[i]
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue

        if depth == 0 and not _in_protected(i):
            rem = s[i:]
            if re.match(r"^both\b", rem, re.I) and (i == 0 or not s[i - 1].isalnum()):
                prev = s[:i].rstrip()
                if not re.search(r"on\s+top\s+of$", prev, re.I):
                    group_depth += 1
                    i += 4
                    continue
            if re.match(r"^either\b", rem, re.I) and (i == 0 or not s[i - 1].isalnum()):
                group_depth += 1
                i += 6
                continue
            m_sep = None
            if sep_word == "and":
                m_sep = re.match(
                    r"^(?:,\s*and\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?|,\s*|\s+and\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?)",
                    rem,
                    re.I,
                )
            elif sep_word == "or":
                m_sep = re.match(r"^(?:,\s*or\s+|,\s*|\s+or\s+)", rem, re.I)
            else:
                m_sep = re.match(
                    r"^(?:,\s*(?:and|or)\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?|,\s*|\s+(?:and|or)\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?)",
                    rem,
                    re.I,
                )
            if m_sep:
                # Don't split inside "X or more" / "X or less" / "at least X" / "no more than X"
                before = s[start:i].strip()
                after = s[i + m_sep.end():].strip()
                if re.match(r"^(?:more|less)\b", after, re.I) and re.search(r"-?\d+(?:\s+(?:Taka|minutes?|mins?|days?|times?|percent|%))?(?:\s+ago)?$", before, re.I):
                    i += 1
                    continue
                # Don't split inside "ignoring case: ..." or "missing or null"
                if re.search(r"\bmissing$", before, re.I) and re.match(r"^null\b", after, re.I):
                    i += 1
                    continue
                if re.search(r"\bignoring\s+case\b", before, re.I):
                    i += 1
                    continue
                if group_depth > 0 and not rem.startswith(","):
                    group_depth -= 1
                    i += m_sep.end()
                    continue
                if before:
                    items.append(before)
                i += m_sep.end()
                start = i
                continue
        i += 1

    tail = s[start:].strip()
    if tail:
        items.append(tail)
    return items


def _find_top_level_connective(s: str) -> tuple[str | None, list[str]]:
    """
    Detect top-level boolean grouping in s.
    Returns (op, parts) where op in ("all", "any", None).
    """
    # Check if top-level has " and " or " or " outside protected spans and parens
    # First check explicit "either ... or ..." or "both ... and ..." at top level?
    # Note: a sentence like "A and either B or C" has top-level "and" connecting "A" and "either B or C"!
    # So we must track nesting of "both" / "either" / "all of these:" / "any one of these:" / "N things:"!
    depth = 0
    group_depth = 0
    protected_spans: list[tuple[int, int]] = []
    for m in re.finditer(
        r"\b(?:is\s+one\s+of(?:\s+these|\s+the\s+following)?|is\s+none\s+of(?:\s+these|\s+the\s+following)?|contains\s+any\s+of\s+these,\s*ignoring\s+case)\s*:?\s*"
        r"(?:an\s+empty\s+list(?:\s+of\s+values)?(?:,\s*which\s+is\s+(?:never|always)\s+true)?|"
        r"[^.;]+?(?=\s*(?:,\s*(?:and|or)\s+(?:the|it|this|both|either|all|any)|$)))",
        s,
        re.I,
    ):
        protected_spans.append((m.start(), m.end()))

    def _in_prot(pos: int) -> bool:
        return any(a <= pos < b for a, b in protected_spans)

    # Scan for top-level "and" vs "or"
    splits_and: list[tuple[int, int]] = []
    splits_or: list[tuple[int, int]] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "(":
            depth += 1
            i += 1
            continue
        if s[i] == ")":
            depth = max(0, depth - 1)
            i += 1
            continue

        if depth == 0 and not _in_prot(i):
            rem = s[i:]
            # Track "both ... and", "either ... or"
            if re.match(r"^both\b", rem, re.I) and (i == 0 or not s[i - 1].isalnum()):
                # Make sure it's not "on top of both of those"
                prev = s[:i].rstrip()
                if not re.search(r"on\s+top\s+of$", prev, re.I):
                    group_depth += 1
                    i += 4
                    continue
            if re.match(r"^either\b", rem, re.I) and (i == 0 or not s[i - 1].isalnum()):
                group_depth += 1
                i += 6
                continue
            if re.match(r"^(?:all\s+of\s+(?:these|the\s+following)|any(?:\s+one)?\s+of\s+(?:these|the\s+following)|at\s+least\s+one\s+of\s+(?:these|the\s+following)|(?:two|three|four|five|six|\d+)\s+things(?:\s+come\s+together|\s+hold|\s+are\s+true)?)\s*:", rem, re.I):
                # Everything after ":" is inside this group!
                # So no further splits outside this group exist.
                break

            m_and = re.match(
                r"^(?:,\s*and\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?|\s+and\s+(?:on\s+top\s+of\s+(?:both\s+of\s+those|that)\s+)?)",
                rem,
                re.I,
            )
            if m_and:
                before = s[:i].rstrip()
                after = s[i + m_and.end():].lstrip()
                # Ignore "and freeze" (should already be stripped) or "and" inside "both X and Y"
                if group_depth > 0:
                    group_depth -= 1
                    i += m_and.end()
                    continue
                splits_and.append((i, i + m_and.end()))
                i += m_and.end()
                continue

            m_or = re.match(r"^(?:,\s*or\s+|\s+or\s+)", rem, re.I)
            if m_or:
                before = s[:i].rstrip()
                after = s[i + m_or.end():].lstrip()
                if re.match(r"^(?:more|less)\b", after, re.I) and re.search(r"-?\d+(?:\s+(?:Taka|minutes?|mins?|days?|times?|percent|%))?(?:\s+ago)?$", before, re.I):
                    i += m_or.end()
                    continue
                if re.search(r"\bmissing$", before, re.I) and re.match(r"^null\b", after, re.I):
                    i += m_or.end()
                    continue
                if group_depth > 0:
                    group_depth -= 1
                    i += m_or.end()
                    continue
                splits_or.append((i, i + m_or.end()))
                i += m_or.end()
                continue
        i += 1

    if splits_and and not splits_or:
        parts = []
        prev_idx = 0
        for a, b in splits_and:
            parts.append(s[prev_idx:a].strip())
            prev_idx = b
        parts.append(s[prev_idx:].strip())
        return "all", [p for p in parts if p]

    if splits_or and not splits_and:
        parts = []
        prev_idx = 0
        for a, b in splits_or:
            parts.append(s[prev_idx:a].strip())
            prev_idx = b
        parts.append(s[prev_idx:].strip())
        return "any", [p for p in parts if p]

    return None, [s]


def _parse_condition(text: str, strings: list[str]) -> dict[str, Any]:
    s = text.strip().rstrip(".").strip()
    # Strip trailing ", which is always true" / ", which is never true"
    if re.fullmatch(r"(?:all\s+of\s+)?an\s+empty\s+list\s+of\s+conditions(?:\s+are\s+met)?(?:,\s*which\s+is\s+always\s+true)?", s, re.I):
        return {"all": []}
    if re.fullmatch(r"(?:any|one)\s+of\s+an\s+empty\s+list\s+of\s+conditions(?:\s+is\s+met)?(?:,\s*which\s+is\s+never\s+true)?", s, re.I):
        return {"any": []}

    # Check top-level AND / OR splits FIRST (e.g. "A and either B or C", "it is not the case that A and B")
    op, parts = _find_top_level_connective(s)
    if op is not None and len(parts) > 1:
        return {op: [_parse_condition(p, strings) for p in parts]}

    # Check "it is not the case that ..."
    m_not = re.match(r"^it\s+is\s+not\s+the\s+case\s+that\s+(.+)$", s, re.I)
    if m_not:
        return {"not": _parse_condition(m_not.group(1), strings)}

    # Check "all of these: ..." / "three things come together: ..."
    m_all_colon = re.match(
        r"^(?:all\s+of\s+(?:these|the\s+following)|(?:two|three|four|five|six|\d+)\s+things(?:\s+come\s+together|\s+hold|\s+are\s+true)?)\s*:\s*(.+)$",
        s,
        re.I,
    )
    if m_all_colon:
        items = _split_top_level_items(m_all_colon.group(1), sep_word="and")
        if not items:
            return {"all": []}
        return {"all": [_parse_condition(it, strings) for it in items]}

    # Check "any one of these: ..." / "any of these: ..."
    m_any_colon = re.match(
        r"^(?:any(?:\s+one)?\s+of\s+(?:these|the\s+following)|at\s+least\s+one\s+of\s+(?:these|the\s+following))\s*:\s*(.+)$",
        s,
        re.I,
    )
    if m_any_colon:
        items = _split_top_level_items(m_any_colon.group(1), sep_word="or")
        if not items:
            return {"any": []}
        return {"any": [_parse_condition(it, strings) for it in items]}

    # Check "both ... and ..."
    m_both = re.match(r"^both\s+(.+)$", s, re.I)
    if m_both:
        items = _split_top_level_items(m_both.group(1), sep_word="and")
        if len(items) > 1:
            return {"all": [_parse_condition(it, strings) for it in items]}

    # Check "either ... or ..."
    m_either = re.match(r"^either\s+(.+)$", s, re.I)
    if m_either:
        items = _split_top_level_items(m_either.group(1), sep_word="or")
        if len(items) > 1:
            return {"any": [_parse_condition(it, strings) for it in items]}

    # Otherwise it's a leaf condition
    return _parse_leaf(s, strings)


# ---------------------------------------------------------------------------
# Leaf parsing: Fact + Operator + Value
# ---------------------------------------------------------------------------

_EVENT_TYPE_PHRASES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bincoming\s+remittance\b|\bremittance\s+in\b", re.I), "REMITTANCE_IN"),
    (re.compile(r"\bsalary\s+credit\b", re.I), "SALARY_CREDIT"),
    (re.compile(r"\banalyst\s+verdict\b", re.I), "ANALYST_VERDICT"),
    (re.compile(r"\bbeneficiary\s+add(?:ed)?\b|\badded\s+a\s+beneficiary\b", re.I), "BENEFICIARY_ADD"),
    (re.compile(r"\bpassword\s+reset\b", re.I), "PASSWORD_RESET"),
    (re.compile(r"\bdevice\s+change\b", re.I), "DEVICE_CHANGE"),
    (re.compile(r"\bsim\s+swap\b", re.I), "SIM_SWAP"),
    (re.compile(r"\bmfs\s+cash-?out\b", re.I), "MFS_CASHOUT"),
    (re.compile(r"\bcard\s+payment\b|\bcard\s+transaction\b", re.I), "CARD_TXN"),
    (re.compile(r"\bbill\s+payment\b", re.I), "BILL_PAY"),
    (re.compile(r"\blogin\b|\blog\s+in\b", re.I), "LOGIN"),
    (re.compile(r"\btransfer\b", re.I), "TRANSFER"),
]

_ENUM_PHRASES: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "event.rail": [
        (re.compile(r"\bNPSB\b", re.I), "NPSB"),
        (re.compile(r"\bBEFTN\b", re.I), "BEFTN"),
        (re.compile(r"\bRTGS\b", re.I), "RTGS"),
        (re.compile(r"\bINTERNAL\b|\binternal\b", re.I), "INTERNAL"),
    ],
    "event.customer.segment": [
        (re.compile(r"\bSTUDENT\b|\bstudents?\b", re.I), "STUDENT"),
        (re.compile(r"\bSALARIED\b|\bsalaried\b", re.I), "SALARIED"),
        (re.compile(r"\bBUSINESS\b|\bbusiness\b", re.I), "BUSINESS"),
        (re.compile(r"\bELDERLY\b|\belderly\b", re.I), "ELDERLY"),
        (re.compile(r"\bEXPAT_FAMILY\b|\bexpat\s+famil(?:y|ies)\b", re.I), "EXPAT_FAMILY"),
        (re.compile(r"\bGENERAL\b|\bgeneral\b", re.I), "GENERAL"),
    ],
    "event.customer.age_band": [
        (re.compile(r"\b18-25\b|18\s+to\s+25", re.I), "18-25"),
        (re.compile(r"\b26-35\b|26\s+to\s+35", re.I), "26-35"),
        (re.compile(r"\b36-45\b|36\s+to\s+45", re.I), "36-45"),
        (re.compile(r"\b46-59\b|46\s+to\s+59", re.I), "46-59"),
        (re.compile(r"\b60\+\b|aged\s+60\s+or\s+more|60\s+or\s+older", re.I), "60+"),
    ],
    "event.entry_mode": [
        (re.compile(r"\bONLINE\b|\bonline\b", re.I), "ONLINE"),
        (re.compile(r"\bPOS\b|\bpoint\s+of\s+sale\b", re.I), "POS"),
    ],
    "event.verdict": [
        (re.compile(r"\bFRAUD\b|\bfraud\b", re.I), "FRAUD"),
        (re.compile(r"\bLEGIT\b|\blegit(?:imate)?\b", re.I), "LEGIT"),
    ],
}


def _parse_typed_literal(raw: str, strings: list[str], fact_hint: str | None = None) -> Any:
    t = raw.strip().rstrip(".").strip()
    t = re.sub(r"^(?:the\s+value\s+)", "", t, flags=re.I).strip()

    m_type_str = re.fullmatch(r"(?:the\s+)?string\s+(__STR_\d+__)", t, re.I)
    if m_type_str:
        return _restore_str(m_type_str.group(1), strings)

    m_type_num = re.fullmatch(r"(?:the\s+)?(?:number|integer)\s+(-?\d+)", t, re.I)
    if m_type_num:
        return int(m_type_num.group(1))

    m_str = re.fullmatch(r"__STR_\d+__", t)
    if m_str:
        return _restore_str(t, strings)

    if re.fullmatch(r"true", t, re.I):
        return True
    if re.fullmatch(r"false", t, re.I):
        return False
    if re.fullmatch(r"null", t, re.I):
        return None

    m_int = re.fullmatch(r"(-?\d+)(?:\s*(?:Taka|minutes?|mins?|days?|times?|percent|%))?", t, re.I)
    if m_int:
        return int(m_int.group(1))

    if fact_hint in _ENUM_PHRASES:
        for pat, val in _ENUM_PHRASES[fact_hint]:
            if pat.search(t):
                return val

    if fact_hint == "event.type":
        for pat, val in _EVENT_TYPE_PHRASES:
            if pat.search(t):
                return val

    # Check if plain enum appears even without exact match
    for pat, val in _EVENT_TYPE_PHRASES:
        if fact_hint == "event.type" and pat.search(t):
            return val

    # Fallback bare enum word (uppercase token like NPSB, GROCERY, BD)
    m_bare = re.fullmatch(r"[A-Z0-9_+-]+", t)
    if m_bare:
        return t

    raise CompilationError(f"Cannot parse literal {raw!r} (fact={fact_hint})")


def _parse_literal_list(raw: str, strings: list[str], fact_hint: str | None = None) -> list[Any]:
    t = raw.strip().rstrip(".").strip()
    if re.search(r"\ban\s+empty\s+list\b", t, re.I):
        return []
    # Split by commas, "and", "or"
    parts = re.split(r"\s*(?:,\s*(?:and|or)\s+|,\s*|\s+(?:and|or)\s+)\s*", t, flags=re.I)
    return [_parse_typed_literal(p, strings, fact_hint=fact_hint) for p in parts if p.strip()]


def _extract_boundary_op_and_num(phrase: str) -> tuple[str, int] | None:
    """Match 'X or more', 'at least X', 'X or less', 'no more than X', 'more than X', 'less than X', etc."""
    patterns = [
        (re.compile(r"\bat\s+least\s+(-?\d+)\b", re.I), "gte"),
        (re.compile(r"\b(-?\d+)(?:\s*(?:Taka|minutes?|mins?|days?|times?|percent|%))?\s+or\s+more\b", re.I), "gte"),
        (re.compile(r"\bno\s+more\s+than\s+(-?\d+)\b", re.I), "lte"),
        (re.compile(r"\bat\s+most\s+(-?\d+)\b", re.I), "lte"),
        (re.compile(r"\b(-?\d+)(?:\s*(?:Taka|minutes?|mins?|days?|times?|percent|%))?\s+(?:ago\s+)?or\s+less\b", re.I), "lte"),
        (re.compile(r"\bmore\s+than\s+(-?\d+)\b", re.I), "gt"),
        (re.compile(r"\bgreater\s+than\s+(-?\d+)\b", re.I), "gt"),
        (re.compile(r"\bless\s+than\s+(-?\d+)\b", re.I), "lt"),
        (re.compile(r"\bfewer\s+than\s+(-?\d+)\b", re.I), "lt"),
        (re.compile(r"\bexactly\s+(-?\d+)\b", re.I), "eq"),
    ]
    for pat, op in patterns:
        m = pat.search(phrase)
        if m:
            return op, int(m.group(1))
    return None


def _identify_fact(phrase: str) -> str | None:
    """
    Map an English fact description (from Rule Language §2) to its exact keyword.
    Returns None if it's an unknown/undefined concept (which becomes __unknown__).
    """
    p = phrase.lower()
    # Strip trailing "equals", "is", etc. if passed raw
    p = re.sub(r"\s+", " ", p).strip()

    # 1. Built-in facts
    if ("available balance" in p or "could still spend" in p or ("balance" in p and "account" in p)):
        return "account.balance"
    if "hour" in p and ("dhaka" in p or "clock" in p or "event happened" in p or "transaction" in p):
        return "txn.hour"
    if ("home city" in p or "home district" in p or "usual city" in p or "home geo" in p or "txn.geo_is_home" in p):
        if "whether" in p or "matches" in p or "same as" in p or "was made in" in p or "geo is" in p or "is the customer" in p:
            return "txn.geo_is_home"
        return "event.customer.home_geo"
    if "percentage" in p or "pct" in p or ("average monthly outgoing" in p and ("amount" in p or "ratio" in p or "percent" in p)):
        if "percent" in p or "pct" in p or "ratio" in p or "floor" in p or "100" in p:
            return "txn.amount_pct_of_monthly_avg"
    if "never paid" in p or ("payee" in p and "new" in p and "sum" not in p and "first_seen" not in p):
        return "counterparty.is_new"
    if ("how many days" in p or "days ago" in p or "number of days" in p or "days since" in p) and ("first paid" in p or "payee" in p):
        return "counterparty.first_seen_days"
    if "confirmed" in p and "fraud" in p and ("payee" in p or "counterparty" in p):
        return "counterparty.confirmed_fraud"
    if ("minutes" in p or "mins" in p) and "beneficiary" in p:
        return "counterparty.mins_since_beneficiary_add"

    # 2. Features (f.*)
    # Extract window number if present
    m_win = re.search(
        r"\b(?:in\s+(?:the\s+)?|last\s+|past\s+|within\s+(?:the\s+)?|during\s+(?:the\s+)?)(\d+)\s+minutes?\b",
        p,
    )
    win = int(m_win.group(1)) if m_win else None

    # mins_since_*
    if ("minutes" in p or "mins" in p) and ("since" in p or "ago" in p or "passed" in p):
        if "sim swap" in p or "sim was swapped" in p or "sim card" in p:
            return "f.mins_since_sim_swap"
        if "device change" in p or "moved the account" in p or "changed device" in p:
            return "f.mins_since_device_change"
        if "password reset" in p or "reset" in p:
            return "f.mins_since_reset"
        if "failed" in p and ("login" in p or "log in" in p):
            return "f.mins_since_fail"
        if ("successful" in p or "worked" in p or "succeeded" in p) and ("login" in p or "log in" in p):
            return "f.mins_since_login"
        if "outgoing payment" in p or ("transfer" in p and "bill payment" in p):
            return "f.mins_since_out"

    # latest earlier string features
    if "latest" in p or "last" in p or "most recent" in p or "earlier" in p:
        if "memo" in p:
            if "mfs" in p or "cash-out" in p or "outgoing" in p:
                return "f.last_out_memo"
            if "transfer" in p:
                return "f.last_memo"
        if "method" in p and ("reset" in p or "password" in p):
            return "f.last_reset_method"
        if "new device" in p or ("device" in p and "after the change" in p):
            if "latest" in p or "last" in p or "earlier" in p or "most recent" in p:
                return "f.new_device"

    # Windowed features
    if win is not None:
        inc_curr = any(
            kw in p
            for kw in (
                "current event also counts",
                "including this",
                "including the current",
                "also counts",
                "counting this",
                "with this one",
                "this transfer also counts",
            )
        )
        has_count_word = bool(re.search(r"\b(?:count|number|times)\b", p))

        # Outgoing payments sum / count (must check BEFORE individual MFS/bill/card checks because description lists all 4!)
        if "outgoing payment" in p or ("mfs cash-out" in p and "card payment" in p and "bill payment" in p):
            if "sum" in p or "total" in p:
                if win == 30 and inc_curr:
                    return "f.out_sum_30m_inc"
                if win in (15, 30, 60, 90):
                    return f"f.out_sum_{win}m"
                return None
            if win == 60:
                return "f.out_cnt_60m"
            if win in (10, 15, 20, 25, 30):
                return f"f.out_count_{win}m"
            return None

        # MFS cash-outs
        if ("different" in p or "distinct" in p or "unique" in p) and "agent" in p:
            return "f.agents_90m" if win == 90 else None
        if ("largest" in p or "maximum" in p or "max" in p) and ("mfs" in p or "cash-out" in p):
            return "f.cash_max_45m" if win == 45 else None
        if "mfs" in p or "cash-out" in p:
            if "customer" in p and win == 60:
                return "f.cash_count_60m"
            if "account" in p and win == 10:
                return "f.cashouts_10m"
            return None

        # Bill payments
        if "bill payment" in p:
            return "f.bills_20m" if win == 20 else None

        # Card payments
        if ("card payment" in p or "card" in p) and ("largest" in p or "maximum" in p or "max" in p):
            if win == 120:
                return "f.card_max_120m"
            if win == 30:
                return "f.card_max_30m"
            return None
        if "card payment" in p or "same card" in p:
            if ("at most 100" in p or "100 taka or less" in p or "small" in p) and win == 10:
                return "f.small_card_10m"
            if win == 5:
                return "f.card_cnt_5m"
            if win == 10:
                return "f.card_count_10m"
            if win == 15:
                return "f.card_txn_15m"
            if win == 30:
                return "f.card_30m"
            return None

        # Payee senders (distinct sending accounts to same payee)
        if ("different" in p or "distinct" in p or "unique" in p) and ("payee" in p or "same payee" in p):
            if win == 15:
                return "f.senders_15m"
            if win == 30:
                return "f.cp_senders_30m"
            if win == 60:
                return "f.senders_to_cp_60m" if inc_curr else "f.payers_60m"
            return None

        # Device features
        if "device" in p:
            if ("different" in p or "distinct" in p or "unique" in p) and "customer" in p and ("login" in p or "log in" in p) and "transfer" not in p:
                return "f.devices_60m" if win == 60 else None
            if ("different" in p or "distinct" in p or "unique" in p) and ("same device" in p or "of the device" in p):
                return "f.dev_people_60m" if win == 60 else None
            if ("at least 10000" in p or "10000 taka or more" in p or "10000 or more" in p or "big" in p):
                return "f.dev_big_60m" if win == 60 else None
            if "fail" in p and ("same device" in p or "of the device" in p):
                return "f.dev_fail_30m" if win == 30 else None

        # Failed logins of same customer
        if "fail" in p and ("login" in p or "log in" in p):
            if win == 25:
                return "f.failed_25m"
            if win in (20, 30, 45, 60):
                return f"f.failed_logins_{win}m"
            return None

        # Customer transfer/login amount sum
        if ("sum" in p or "total" in p) and "customer" in p and ("login" in p or "log in" in p) and win == 60:
            return "f.cust_amt_60m"

        # Transfers max / new sum
        if ("largest" in p or "maximum" in p or "max" in p) and "transfer" in p and "mfs" not in p and win == 60:
            return "f.tr_max_60m"
        if ("sum" in p or "total" in p) and "transfer" in p and ("new" in p or "never paid" in p or "first_seen" in p) and win == 90:
            return "f.out_new_sum_90m"
        _ = has_count_word

    # 3. Event fields (event.*)
    if "event type" in p or "type of event" in p or "type of this event" in p:
        return "event.type"
    if "amount" in p and "monthly" not in p and "sum" not in p and "largest" not in p:
        return "event.amount"
    if "rail" in p:
        return "event.rail"
    if "memo" in p:
        return "event.memo"
    if "segment" in p:
        return "event.customer.segment"
    if "age band" in p or "age_band" in p:
        return "event.customer.age_band"
    if "account age" in p or "opened" in p and "days" in p:
        return "event.customer.account_age_days"
    if "last active" in p or ("days" in p and "active" in p):
        return "event.customer.last_active_days"
    if "average monthly outgoing" in p or "avg_monthly_out" in p:
        return "event.customer.avg_monthly_out"
    if "home city" in p or "home district" in p or "usual city" in p or "home geo" in p:
        return "event.customer.home_geo"
    if "customer" in p and ("id" in p or p.strip() == "the customer"):
        return "event.customer.id"
    if "customer's own account" in p or "sender's account" in p or "sender account" in p:
        return "event.account_id"
    if "beneficiary" in p:
        if "bank" in p:
            return "event.beneficiary.bank"
        if "name" in p:
            return "event.beneficiary.name"
        if "account" in p:
            return "event.beneficiary.account_id"
    if "payee" in p or "counterparty" in p:
        if "first_seen" in p or "date" in p and "first paid" in p:
            return "event.counterparty.first_seen"
        if "bank" in p:
            return "event.counterparty.bank"
        if "name" in p:
            return "event.counterparty.name"
        if "account" in p:
            return "event.counterparty.account_id"
    if "merchant" in p:
        if "category" in p or "sells" in p:
            return "event.merchant.category"
        if "country" in p:
            return "event.merchant.country"
        return "event.merchant.id"
    if "entry mode" in p or "how the card was used" in p:
        return "event.entry_mode"
    if "biller" in p or "kind of bill" in p:
        return "event.biller_category"
    if "source country" in p or "where the remittance came from" in p:
        return "event.source_country"
    if "salary" in p and ("who paid" in p or "source" in p):
        return "event.source"
    if "agent" in p:
        return "event.agent_id"
    if "card" in p and ("used" in p or "id" in p):
        return "event.card_id"
    if "old device" in p or "device before" in p:
        return "event.old_device_id"
    if "new device" in p or "device after" in p:
        return "event.new_device_id"
    if "device" in p:
        return "event.device_id"
    if "method" in p or "how the password was reset" in p:
        return "event.method"
    if "whether the login worked" in p or "login succeeded" in p or "success" in p:
        return "event.success"
    if "verdict" in p:
        return "event.verdict"
    if "ref_seq" in p or "seq of the earlier event" in p:
        return "event.ref_seq"
    if "geo" in p or "city" in p or "district" in p or "where this event was made" in p or "location" in p:
        return "event.geo"

    return None


def _parse_leaf(leaf: str, strings: list[str]) -> dict[str, Any]:
    s = leaf.strip().rstrip(".").strip()
    p = s.lower()

    # --- Shorthand 1: SIM swap / reset / device change / fail / login / out / beneficiary add / account age / last active ---
    m_ago = _extract_boundary_op_and_num(s)
    if m_ago and ("minutes ago" in p or "mins ago" in p or "minutes have passed" in p or "minutes since" in p or "had passed" in p):
        op, val = m_ago
        if "sim" in p and "swap" in p:
            return {"fact": "f.mins_since_sim_swap", "op": op, "value": val}
        if "device" in p and ("change" in p or "moved" in p):
            return {"fact": "f.mins_since_device_change", "op": op, "value": val}
        if "password" in p and "reset" in p:
            return {"fact": "f.mins_since_reset", "op": op, "value": val}
        if "beneficiary" in p:
            return {"fact": "counterparty.mins_since_beneficiary_add", "op": op, "value": val}
        if "fail" in p and ("login" in p or "log in" in p):
            return {"fact": "f.mins_since_fail", "op": op, "value": val}
        if "login" in p or "log in" in p:
            return {"fact": "f.mins_since_login", "op": op, "value": val}
        if "outgoing" in p:
            return {"fact": "f.mins_since_out", "op": op, "value": val}

    if m_ago and ("days ago" in p or "days since" in p or "days old" in p):
        op, val = m_ago
        if "opened" in p or "account age" in p or "account was opened" in p:
            return {"fact": "event.customer.account_age_days", "op": op, "value": val}
        if "last active" in p or "inactive" in p:
            return {"fact": "event.customer.last_active_days", "op": op, "value": val}
        if "first paid" in p:
            return {"fact": "counterparty.first_seen_days", "op": op, "value": val}

    has_explicit_op = bool(
        re.search(
            r"\b(?:equals|is\s+equal\s+to|is\s+not\s+equal\s+to|is\s+something\s+other\s+than|"
            r"does\s+not\s+equal|is\s+one\s+of|is\s+none\s+of|is\s+missing|is\s+null|"
            r"contains\s+any\s+of|is\s+true|is\s+false|the\s+number|the\s+string)\b",
            p,
        )
    )

    # --- Shorthand 2: "transfer to a payee they/this customer has never paid before" ---
    if not has_explicit_op and (("never paid" in p and "payee" in p) or re.search(r"\bpayee\s+is\s+new\b", p)):
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}

    # --- Shorthand 3: confirmed fraudster ---
    if not has_explicit_op and ("confirmed" in p and "fraud" in p and "payee" in p):
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}

    # --- Shorthand 4: failed logins / outgoing payments / etc. in W minutes ---
    if m_ago and ("in the" in p or "in the last" in p or "in the past" in p) and "minutes" in p:
        op, val = m_ago
        fact = _identify_fact(s)
        if fact:
            return {"fact": fact, "op": op, "value": val}
        return {"fact": "__unknown__", "op": op, "value": val}

    # --- Shorthand 5: "sent by RTGS/NPSB/BEFTN/INTERNAL" ---
    m_rail = re.search(r"\b(?:sent\s+(?:by|via|over)|over\s+the\s+rail|rail\s+is)\s+(NPSB|BEFTN|RTGS|INTERNAL)\b", s, re.I)
    if m_rail and not has_explicit_op:
        return {"fact": "event.rail", "op": "eq", "value": m_rail.group(1).upper()}

    # --- Shorthand 6: "the event is a <event_type>" / "it's a <event_type>" ---
    if not has_explicit_op and re.match(r"^(?:it(?:'s|\s+is)\s+an?\s+|(?:this|the)\s+event\s+is\s+an?\s+)", p):
        for pat, etype in _EVENT_TYPE_PHRASES:
            if pat.search(s):
                return {"fact": "event.type", "op": "eq", "value": etype}

    # --- Shorthand 7: "customer is elderly/student/..." or "aged 60 or more" ---
    if not has_explicit_op and (
        re.match(r"^(?:the\s+)?customer\s+(?:is\s+(?:an?\s+)?|belongs\s+to\s+)(elderly|student|salaried|business|general|expat\s+famil(?:y|ies))\b", p)
        or re.fullmatch(r"(?:an?\s+)?(?:elderly|student|salaried|business)\s+customers?", p)
    ):
        for pat, seg in _ENUM_PHRASES["event.customer.segment"]:
            if pat.search(s):
                return {"fact": "event.customer.segment", "op": "eq", "value": seg}
    if not has_explicit_op and re.search(r"\b(?:customer(?:'s)?\s+)?age\s+band\b|\baged\s+(?:18-25|26-35|36-45|46-59|60\+|60\s+or\s+more)", p):
        for pat, ab in _ENUM_PHRASES["event.customer.age_band"]:
            if pat.search(s):
                return {"fact": "event.customer.age_band", "op": "eq", "value": ab}

    # --- Shorthand 7b: card entry mode ---
    if not has_explicit_op and re.search(r"\b(?:card\s+was\s+used|used|card\s+payment\s+is)\s+(?:online|at\s+a\s+point\s+of\s+sale|POS)\b", p):
        for pat, em in _ENUM_PHRASES["event.entry_mode"]:
            if pat.search(s):
                return {"fact": "event.entry_mode", "op": "eq", "value": em}

    # --- Shorthand 8: "login failed" / "login worked/succeeded" ---
    if re.fullmatch(r"(?:the\s+)?login\s+(?:failed|did\s+not\s+work)", p):
        return {"fact": "event.success", "op": "eq", "value": False}
    if re.fullmatch(r"(?:the\s+)?login\s+(?:worked|succeeded)", p):
        return {"fact": "event.success", "op": "eq", "value": True}

    # --- Shorthand 9: "geo is (the customer's )?home" ---
    if not has_explicit_op and re.search(r"\b(?:made\s+(?:at|in|from)|geo\s+is)\s+(?:the\s+customer(?:'s)?\s+)?(?:home\s+(?:city|district|geo)|usual\s+(?:city|district))\b", p):
        return {"fact": "txn.geo_is_home", "op": "eq", "value": True}

    # --- Standard operator splits (longest / most specific first) ---
    # 1. is_missing
    m_miss = re.match(r"^(.+?)\s+is\s+(?:missing(?:\s+or\s+null)?|null\s+or\s+missing)$", s, re.I)
    if m_miss:
        fact = _identify_fact(m_miss.group(1)) or "__unknown__"
        return {"fact": fact, "op": "is_missing", "value": None}

    # 2. contains_any
    m_ca = re.match(r"^(.+?)\s+contains\s+any\s+of\s+(?:these|the\s+following)(?:,\s*ignoring\s+case)?\s*:?\s*(.+)$", s, re.I)
    if m_ca:
        fact = _identify_fact(m_ca.group(1)) or "__unknown__"
        vals = _parse_literal_list(m_ca.group(2), strings, fact_hint=fact)
        return {"fact": fact, "op": "contains_any", "value": vals}

    # 3. in / not_in
    m_nin = re.match(r"^(.+?)\s+is\s+none\s+of(?:\s+these|\s+the\s+following)?\s*:?\s*(.+)$", s, re.I)
    if m_nin:
        fact = _identify_fact(m_nin.group(1)) or "__unknown__"
        vals = _parse_literal_list(m_nin.group(2), strings, fact_hint=fact)
        return {"fact": fact, "op": "not_in", "value": vals}

    m_in = re.match(r"^(.+?)\s+is\s+(?:one\s+of(?:\s+these|\s+the\s+following)?|in)\s*:?\s*(.+)$", s, re.I)
    if m_in:
        fact = _identify_fact(m_in.group(1)) or "__unknown__"
        vals = _parse_literal_list(m_in.group(2), strings, fact_hint=fact)
        return {"fact": fact, "op": "in", "value": vals}

    # 4. neq
    m_neq = re.match(r"^(.+?)\s+(?:is\s+not\s+equal\s+to|is\s+something\s+other\s+than|does\s+not\s+equal|!=)\s+(.+)$", s, re.I)
    if m_neq:
        fact = _identify_fact(m_neq.group(1)) or "__unknown__"
        val = _parse_typed_literal(m_neq.group(2), strings, fact_hint=fact)
        return {"fact": fact, "op": "neq", "value": val}

    # 5. Numeric boundaries: "<fact> is <boundary>" or "<fact> <boundary>"
    m_num_split = re.match(
        r"^(.+?)\s+(?:is\s+|was\s+|equals\s+)?((?:at\s+least|no\s+more\s+than|at\s+most|more\s+than|greater\s+than|less\s+than|fewer\s+than)\s+-?\d+.*|-?\d+(?:\s*(?:Taka|minutes?|mins?|days?|times?|percent|%))?\s+or\s+(?:more|less).*)$",
        s,
        re.I,
    )
    if m_num_split:
        b = _extract_boundary_op_and_num(m_num_split.group(2))
        if b:
            fact = _identify_fact(m_num_split.group(1)) or "__unknown__"
            return {"fact": fact, "op": b[0], "value": b[1]}

    # 6. eq ("<fact> equals <val>" / "<fact> is <val>")
    # Try unambiguous operators first so "is" inside fact names ("whether the payee is new") doesn't steal the split.
    m_eq = re.match(r"^(.+?)\s+(?:is\s+equal\s+to|equals|==|=)\s+(.+)$", s, re.I)
    if not m_eq:
        m_eq = re.match(r"^(.+)\s+(?:is|was)\s+(.+)$", s, re.I)
    if m_eq:
        fact = _identify_fact(m_eq.group(1)) or "__unknown__"
        val = _parse_typed_literal(m_eq.group(2), strings, fact_hint=fact)
        return {"fact": fact, "op": "eq", "value": val}

    # Fallback: if we identify a boolean fact directly without "is true"
    fact = _identify_fact(s)
    if fact in ("counterparty.is_new", "counterparty.confirmed_fraud", "txn.geo_is_home", "event.success"):
        return {"fact": fact, "op": "eq", "value": True}

    raise CompilationError(f"Cannot parse leaf condition: {s!r}")


# ---------------------------------------------------------------------------
# Public compilation entrypoint (deterministic + optional LLM fallback)
# ---------------------------------------------------------------------------

def compile_rule_text(text: str) -> dict[str, Any]:
    masked, strings = _mask_quotes(text)
    cond_part, out_part = _split_condition_and_outcome(masked)
    outcome = _parse_outcome(out_part)
    when = _parse_condition(cond_part, strings)
    return {
        "when": when,
        "then": outcome["then"],
        "stop": outcome["stop"],
    }


def _try_llm_compile_rule(rule: dict[str, Any]) -> dict[str, Any] | None:
    """Optional LLM fallback if GEMINI_API_KEY or OPENAI_API_KEY is set."""
    gemini_key = os.environ.get("GEMINI_API_KEY")
    if not gemini_key:
        return None
    prompt = (
        "Compile this Night Watch fraud rule text into JSON with keys: "
        '"when" (condition AST using fact/op/value, all, any, not), '
        '"then" ({"decision": "APPROVE|HOLD|DECLINE", "reason": "...", "freeze": bool}), '
        '"stop" (bool). Allowed keywords: '
        + ", ".join(sorted(ALL_KEYWORDS))
        + f"\nRule text: {rule['text']}\nReturn ONLY valid JSON."
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0},
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        txt = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(txt)
        if "when" in parsed and "then" in parsed and "stop" in parsed:
            return parsed
    except Exception:
        return None
    return None


def compile_ruleset(ruleset: dict[str, Any]) -> dict[str, Any]:
    compiled_rules: list[dict[str, Any]] = []
    for r in ruleset["rules"]:
        if not r["enabled"]:
            compiled_rules.append({
                "id": r["id"],
                "priority": r["priority"],
                "enabled": False,
                "when": {"all": []},
                "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
                "stop": False,
            })
            continue

        try:
            c = compile_rule_text(r["text"])
        except CompilationError:
            llm_c = _try_llm_compile_rule(r)
            if llm_c is None:
                raise
            c = llm_c

        compiled_rules.append({
            "id": r["id"],
            "priority": r["priority"],
            "enabled": True,
            "when": c["when"],
            "then": c["then"],
            "stop": c["stop"],
        })

    return {
        "version": ruleset["version"],
        "default": ruleset["default"],
        "rules": compiled_rules,
    }
