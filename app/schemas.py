from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)


class CustomerBlock(StrictBaseModel):
    id: StrictStr
    segment: Literal["STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"]
    age_band: Literal["18-25", "26-35", "36-45", "46-59", "60+"]
    account_age_days: StrictInt = Field(ge=0)
    last_active_days: StrictInt = Field(ge=0)
    avg_monthly_out: StrictInt = Field(ge=0)
    home_geo: StrictStr


class CounterpartyBlock(StrictBaseModel):
    account_id: StrictStr
    bank: StrictStr
    name: StrictStr
    first_seen: StrictStr | None = None


class BeneficiaryBlock(StrictBaseModel):
    account_id: StrictStr
    bank: StrictStr
    name: StrictStr


class MerchantBlock(StrictBaseModel):
    id: StrictStr
    category: StrictStr
    country: StrictStr


class AccountConfig(StrictBaseModel):
    account_id: StrictStr
    customer_id: StrictStr
    balance: StrictInt = Field(ge=0)


class DefaultOutcome(StrictBaseModel):
    decision: Literal["APPROVE", "HOLD", "DECLINE"]
    reason: Literal[
        "ACCOUNT_TAKEOVER",
        "MULE_ACTIVITY",
        "SOCIAL_ENGINEERING_SCAM",
        "CARD_TESTING",
        "DORMANT_REACTIVATION",
        "NONE",
    ]


class RuleItem(StrictBaseModel):
    id: StrictStr
    priority: StrictInt
    enabled: StrictBool
    text: StrictStr


class RulesetConfig(StrictBaseModel):
    version: StrictStr
    default: DefaultOutcome
    rules: list[RuleItem]


class SessionConfig(StrictBaseModel):
    night_start: StrictStr
    night_end: StrictStr
    hold_capacity_per_hour: StrictInt = Field(ge=0)
    gap_timeout_ms: StrictInt = Field(ge=0)
    accounts: list[AccountConfig]
    rules: RulesetConfig


EventTypeLiteral = Literal[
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
]


class DecideEventRequest(StrictBaseModel):
    session_id: StrictStr
    seq: StrictInt = Field(ge=1)
    type: EventTypeLiteral
    ts: StrictStr
    received_at: StrictStr

    # Optional type-specific fields
    config: SessionConfig | None = None
    rules: RulesetConfig | None = None
    customer: CustomerBlock | None = None
    account_id: StrictStr | None = None
    amount: StrictInt | None = Field(default=None, ge=1)
    rail: Literal["NPSB", "BEFTN", "RTGS", "INTERNAL"] | None = None
    device_id: StrictStr | None = None
    geo: StrictStr | None = None
    memo: StrictStr | None = None
    counterparty: CounterpartyBlock | None = None
    beneficiary: BeneficiaryBlock | None = None
    merchant: MerchantBlock | None = None
    agent_id: StrictStr | None = None
    card_id: StrictStr | None = None
    entry_mode: Literal["ONLINE", "POS"] | None = None
    biller_category: StrictStr | None = None
    source: StrictStr | None = None
    source_country: StrictStr | None = None
    success: StrictBool | None = None
    old_device_id: StrictStr | None = None
    new_device_id: StrictStr | None = None
    method: StrictStr | None = None
    ref_seq: StrictInt | None = Field(default=None, ge=1)
    verdict: Literal["FRAUD", "LEGIT"] | None = None

    model_config = ConfigDict(
        extra="allow",
        strict=True,
        json_schema_extra={
            "examples": [
                {
                    "session_id": "S-014",
                    "seq": 1,
                    "ts": "2026-12-10T22:30:00+06:00",
                    "received_at": "2026-12-10T22:30:00+06:00",
                    "type": "SESSION_START",
                    "config": {
                        "night_start": "2026-12-10T22:30:00+06:00",
                        "night_end": "2026-12-11T04:00:00+06:00",
                        "hold_capacity_per_hour": 5,
                        "gap_timeout_ms": 1500,
                        "accounts": [
                            {"account_id": "A-113", "customer_id": "C-113", "balance": 80000}
                        ],
                        "rules": {
                            "version": "R-1",
                            "default": {"decision": "APPROVE", "reason": "NONE"},
                            "rules": [
                                {
                                    "id": "R-ATO-02",
                                    "priority": 10,
                                    "enabled": True,
                                    "text": "If the customer's SIM was swapped 60 minutes ago or less, and it's a transfer to a payee they have never paid before, and on top of both of those either the amount is 50000 Taka or more or the account has already sent 1 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 10 minutes before this one, then decline it as an account takeover, freeze the account, and don't check any further rules.",
                                }
                            ],
                        },
                    },
                }
            ]
        },
    )


class HealthResponse(BaseModel):
    status: str = "ok"


class ActionItem(BaseModel):
    type: Literal["FREEZE"]
    account_id: str


class DecideResponse(BaseModel):
    decision: Literal["APPROVE", "HOLD", "DECLINE", "ACK"]
    reason_codes: list[str]
    matched_rules: list[str]
    actions: list[ActionItem]
    balance_after: int | None = None
    facts: dict[str, Any] | None = None
    explanation: str | None = None


class ErrorResponse(BaseModel):
    error: str
