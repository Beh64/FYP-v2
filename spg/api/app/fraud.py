"""Fraud engine: features -> weighted rules -> score 0-100 -> band. Reasons are kept for analysts and merchants only."""
import operator
from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import kv
from .models import FraudRule, Payment, ReviewCase, RiskAssessment, now

OPS = {">": operator.gt, ">=": operator.ge, "<": operator.lt, "<=": operator.le, "==": operator.eq}
FIELDS = {
    "amount_cents": "Amount (cents)",
    "card_velocity_10m": "Payments with the same card in the last 10 minutes",
    "card_velocity_24h": "Payments with the same card in the last 24 hours",
    "email_velocity_24h": "Payments with the same email in the last 24 hours",
    "ip_velocity_10m": "Payments from the same IP address in the last 10 minutes",
    "country_mismatch": "Card country differs from IP country (1 = yes)",
    "new_card": "Card not seen before for this shopper (1 = yes)",
}
REASON = {
    "amount_cents": "Amount is S${v:,.2f}",
    "card_velocity_10m": "Card used {n} times in 10 minutes",
    "card_velocity_24h": "Card used {n} times in 24 hours",
    "email_velocity_24h": "Email used {n} times in 24 hours",
    "ip_velocity_10m": "IP address used {n} times in 10 minutes",
    "country_mismatch": "Card and IP are in different countries",
    "new_card": "Card not seen before for this shopper",
}
DEFAULT_RULES = [  # (name, field, op, value, points)
    ("Large amount", "amount_cents", ">", 100000, 30),
    ("Card velocity (10 min)", "card_velocity_10m", ">", 3, 30),
    ("Card velocity (24 h)", "card_velocity_24h", ">", 6, 20),
    ("Email velocity (24 h)", "email_velocity_24h", ">", 5, 15),
    ("IP velocity (10 min)", "ip_velocity_10m", ">", 5, 15),
    ("Country mismatch", "country_mismatch", "==", 1, 20),
    ("New card", "new_card", "==", 1, 10),
]
BANDS = [(85, "BLOCK"), (60, "HOLD"), (40, "STEP_UP"), (0, "ALLOW")]


def band_for(score: int) -> str:
    return next(b for lo, b in BANDS if score >= lo)


def rules_for(db: Session, merchant_id: str, include_drafts: bool = False) -> list[FraudRule]:
    ok = ("ACTIVE", "DRAFT") if include_drafts else ("ACTIVE",)
    return list(db.scalars(select(FraudRule).where(or_(FraudRule.merchant_id == merchant_id, FraudRule.merchant_id.is_(None)),
                                                   FraudRule.status.in_(ok))))


def reason_text(rule: FraudRule, f: dict) -> str:
    v = f.get(rule.field, 0)
    txt = REASON[rule.field].format(v=v / 100 if rule.field == "amount_cents" else v, n=int(v) + 1)
    return f"{txt} (+{rule.points})"


def evaluate(rules: list[FraudRule], f: dict) -> tuple[int, list[dict]]:
    total, why = 0, []
    for r in rules:
        if r.field in f and OPS[r.op](f[r.field], r.value):
            total += r.points
            why.append({"rule_id": r.id, "rule": r.name, "points": r.points, "text": reason_text(r, f)})
    return min(100, total), why


def gather_features(db: Session, p: Payment) -> dict:
    fp, em, ip = p.card_fingerprint, (p.email or "-").lower(), p.ip or "-"  # fp is None for QR payments: no card, no card counters
    who = Payment.email == p.email
    if p.user_id:
        who = who | (Payment.user_id == p.user_id)
    seen = db.scalars(select(Payment.id).where(Payment.card_fingerprint == fp, Payment.status == "SUCCEEDED", who).limit(1)).first() if fp else True
    return {
        "amount_cents": p.amount_cents,
        "card_velocity_10m": kv.count(f"vel:card:{fp}", 600) if fp else 0,
        "card_velocity_24h": kv.count(f"vel:card:{fp}", 86400) if fp else 0,
        "email_velocity_24h": kv.count(f"vel:email:{em}", 86400),
        "ip_velocity_10m": kv.count(f"vel:ip:{ip}", 600),
        "country_mismatch": int(bool(p.card_country) and p.card_country != p.ip_country),
        "new_card": int(seen is None),
    }


def assess(db: Session, p: Payment) -> RiskAssessment:
    f = gather_features(db, p)
    score, why = evaluate(rules_for(db, p.merchant_id), f)
    ra = RiskAssessment(payment_id=p.id, score=score, band=band_for(score), reasons=why, features=f)
    db.add(ra)
    # count this attempt for future payments (after scoring, so a payment never counts itself)
    if p.card_fingerprint:
        kv.add(f"vel:card:{p.card_fingerprint}")
    kv.add(f"vel:email:{(p.email or '-').lower()}")
    kv.add(f"vel:ip:{p.ip or '-'}", 86400)
    return ra


def backtest(db: Session, merchant_id: str, days: int = 30) -> dict:
    """Replay the stored features of recent payments with ACTIVE+DRAFT rules and compare with ACTIVE rules only."""
    since = now() - timedelta(days=days)
    live, proposed = rules_for(db, merchant_id), rules_for(db, merchant_id, include_drafts=True)
    rows = db.execute(select(RiskAssessment, Payment).join(Payment, Payment.id == RiskAssessment.payment_id)
                      .where(Payment.merchant_id == merchant_id, RiskAssessment.created_at >= since)).all()
    rejected = {c.payment_id for c in db.scalars(select(ReviewCase).where(ReviewCase.status == "REJECTED"))}
    more_held = more_blocked = caught = 0
    for ra, p in rows:
        old, new = band_for(evaluate(live, ra.features)[0]), band_for(evaluate(proposed, ra.features)[0])
        rank = {"ALLOW": 0, "STEP_UP": 1, "HOLD": 2, "BLOCK": 3}
        if rank[new] > rank[old]:
            if new == "HOLD":
                more_held += 1
            if new == "BLOCK":
                more_blocked += 1
            if p.id in rejected and old in ("ALLOW", "STEP_UP"):
                caught += 1
    return {"days": days, "payments_replayed": len(rows), "more_held": more_held, "more_blocked": more_blocked, "known_fraud_caught": caught}
