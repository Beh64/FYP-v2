"""Merchant dashboard API (role MERCHANT): overview, transactions, refunds, API keys, webhooks, fraud rules, security health."""
import csv, io, secrets
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from spgcommon.crypto import seal, sha256_hex, unseal
from .. import audit, config, deps, fraud, payments
from ..db import get_db
from ..models import (ApiKey, FraudRule, Merchant, Payment, PaymentEvent, Refund, RiskAssessment, User, WebhookDelivery,
                      WebhookEndpoint, now)
from ..security import Auth, new_id
from ..webhooks import url_ok

router = APIRouter(prefix="/api/merchant", tags=["merchant"])
M = Auth("MERCHANT")


def merchant_of(db: Session, user: User) -> Merchant:
    return db.get(Merchant, user.merchant_id)


def risk_map(db: Session, ids: list[str]) -> dict:
    out = {}
    for ra in db.scalars(select(RiskAssessment).where(RiskAssessment.payment_id.in_(ids))) if ids else []:
        out[ra.payment_id] = ra
    return out


def row(p: Payment, ra: RiskAssessment | None) -> dict:
    d = payments.payment_dict(p)
    d.update(time=p.created_at.isoformat(timespec="seconds"), email=p.email, risk=ra.score if ra else None, band=ra.band if ra else None,
             card_label=f"•••• {p.card_last4}" if p.card_last4 else ("QR" if p.method == "QR" else "-"))
    return d


def health(db: Session, m: Merchant) -> list[dict]:
    team = db.scalars(select(User).where(User.merchant_id == m.id)).all()
    mfa_on = sum(1 for u in team if u.mfa_enrolled)
    items = [{"ok": mfa_on == len(team), "text": f"MFA is on for {mfa_on}/{len(team)} team members"}]
    live = [k for k in db.scalars(select(ApiKey).where(ApiKey.merchant_id == m.id, ApiKey.mode == "LIVE", ApiKey.status == "ACTIVE"))]
    for k in live:
        age = (now() - k.created_at).days
        items.append({"ok": age < 90, "text": f"Live API key {k.id[:14]}… is {age} days old" + ("" if age < 90 else ": rotate it")})
    eps = db.scalars(select(WebhookEndpoint).where(WebhookEndpoint.merchant_id == m.id, WebhookEndpoint.status == "ACTIVE")).all()
    items.append({"ok": bool(eps), "text": "A webhook endpoint is set up" if eps else "No webhook endpoint yet: you will not get payment updates"})
    failed = db.scalar(select(func.count()).select_from(WebhookDelivery).join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
                       .where(WebhookEndpoint.merchant_id == m.id, WebhookDelivery.status == "FAILED"))
    items.append({"ok": not failed, "text": "All webhooks were delivered" if not failed else f"{failed} webhook deliveries failed"})
    fl = db.scalar(select(func.count()).select_from(audit.AuditEvent).where(audit.AuditEvent.action == "auth.login_failed", audit.AuditEvent.target.in_([u.id for u in team]),
                                                                      audit.AuditEvent.ts >= (now() - timedelta(hours=24)).isoformat(timespec="seconds")))
    items.append({"ok": not fl, "text": "No failed logins in 24 h" if not fl else f"{fl} failed logins in 24 h"})
    return items


@router.get("/overview")
def overview(days: int = 7, db: Session = Depends(get_db), user: User = Depends(M)):
    m = merchant_of(db, user)
    since = now() - timedelta(days=days)
    ps = db.scalars(select(Payment).where(Payment.merchant_id == m.id, Payment.created_at >= since)).all()
    ras = db.scalars(select(RiskAssessment).join(Payment, Payment.id == RiskAssessment.payment_id).where(Payment.merchant_id == m.id, RiskAssessment.created_at >= since)).all()
    recent = db.scalars(select(Payment).where(Payment.merchant_id == m.id).order_by(Payment.created_at.desc()).limit(8)).all()
    rm = risk_map(db, [p.id for p in recent])
    items = health(db, m)
    return {"merchant": {"id": m.id, "name": m.name, "status": m.status}, "days": days,
            "kpis": {"volume_cents": sum(p.amount_cents - p.refunded_cents for p in ps if p.status in ("SUCCEEDED", "REFUNDED") or p.refunded_cents),
                     "payments": len(ps), "held": sum(p.status == "HELD" for p in ps), "blocked": sum(p.status == "BLOCKED" for p in ps),
                     "stepup_rate": round(100 * sum(r.band == "STEP_UP" for r in ras) / len(ras), 1) if ras else 0.0,
                     "security_score": round(100 * sum(i["ok"] for i in items) / len(items))},
            "recent": [row(p, rm.get(p.id)) for p in recent], "health": items}


@router.get("/transactions")
def transactions(status: str = "", q: str = "", limit: int = 100, db: Session = Depends(get_db), user: User = Depends(M)):
    stmt = select(Payment).where(Payment.merchant_id == user.merchant_id).order_by(Payment.created_at.desc()).limit(min(limit, 500))
    if status:
        stmt = stmt.where(Payment.status == status)
    if q:
        stmt = stmt.where(Payment.id.contains(q) | Payment.order_ref.contains(q) | Payment.email.contains(q))
    ps = db.scalars(stmt).all()
    rm = risk_map(db, [p.id for p in ps])
    return [row(p, rm.get(p.id)) for p in ps]


def own(db: Session, user: User, pid: str) -> Payment:
    p = db.get(Payment, pid)
    if not p or p.merchant_id != user.merchant_id:
        raise HTTPException(404, "Payment not found.")
    return p


@router.get("/transactions/{pid}")
def transaction(pid: str, db: Session = Depends(get_db), user: User = Depends(M)):
    p = own(db, user, pid)
    ra = risk_map(db, [p.id]).get(p.id)
    return {**row(p, ra), "reasons": ra.reasons if ra else [], "refund_mfa_cents": config.REFUND_MFA_CENTS,
            "events": [{"from": e.from_status, "to": e.to_status, "actor": e.actor, "note": e.note, "ts": e.ts.isoformat(timespec="seconds")}
                       for e in db.scalars(select(PaymentEvent).where(PaymentEvent.payment_id == p.id).order_by(PaymentEvent.id))],
            "refunds": [{"id": r.id, "amount_cents": r.amount_cents, "status": r.status, "at": r.created_at.isoformat(timespec="seconds")}
                        for r in db.scalars(select(Refund).where(Refund.payment_id == p.id))]}


@router.get("/transactions.csv")
def export_csv(db: Session = Depends(get_db), user: User = Depends(M)):
    """Masked export: no email, no card number; only the last four digits."""
    ps = db.scalars(select(Payment).where(Payment.merchant_id == user.merchant_id).order_by(Payment.created_at.desc())).all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["payment_id", "created", "order_ref", "amount", "currency", "status", "method", "card_last4"])
    for p in ps:
        w.writerow([p.id, p.created_at.isoformat(timespec="seconds"), p.order_ref, f"{p.amount_cents / 100:.2f}", p.currency, p.status, p.method or "", p.card_last4 or ""])
    audit.record(db, f"user:{user.id}", "export.csv", user.merchant_id, {"rows": len(ps)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="transactions.csv"'})


class RefundBody(BaseModel):
    amount_cents: int | None = None
    mfa_code: str = ""


@router.post("/transactions/{pid}/refund")
def refund(pid: str, body: RefundBody, db: Session = Depends(get_db), user: User = Depends(M)):
    p = own(db, user, pid)
    amount = body.amount_cents if body.amount_cents is not None else p.amount_cents - p.refunded_cents
    # A large refund is a sensitive action: ask for a fresh code once the refunds on this payment reach S$500 in total,
    # so splitting one large refund into small ones does not avoid the check.
    if isinstance(amount, int) and p.refunded_cents + amount >= config.REFUND_MFA_CENTS:
        deps.require_mfa(db, user, body.mfa_code)
    r = payments.refund(db, p, body.amount_cents, f"user:{user.id}")
    return {"id": r.id, "status": r.status}


@router.post("/ledger/verify")
def ledger_verify(db: Session = Depends(get_db), user: User = Depends(M)):
    return audit.verify_chain(db)


# ------------------------------------------------------------------ API keys
class KeyBody(BaseModel):
    name: str
    mode: str = "SANDBOX"
    mfa_code: str = ""


class MfaBody(BaseModel):
    mfa_code: str = ""


def make_key(db: Session, m: Merchant, name: str, mode: str) -> tuple[ApiKey, str]:
    prefix = "pk_live_" if mode == "LIVE" else "pk_test_"
    secret = ("sk_live_" if mode == "LIVE" else "sk_test_") + secrets.token_urlsafe(30)
    k = ApiKey(id=prefix + secrets.token_hex(6), merchant_id=m.id, name=name[:80] or "API key", mode=mode, secret_hash=sha256_hex(secret))
    db.add(k)
    return k, secret


@router.get("/api-keys")
def list_keys(db: Session = Depends(get_db), user: User = Depends(M)):
    return [{"id": k.id, "name": k.name, "mode": k.mode, "status": k.status, "created": k.created_at.isoformat(timespec="seconds"),
             "last_used": k.last_used_at.isoformat(timespec="seconds") if k.last_used_at else None}
            for k in db.scalars(select(ApiKey).where(ApiKey.merchant_id == user.merchant_id).order_by(ApiKey.created_at.desc()))]


@router.post("/api-keys")
def create_key(body: KeyBody, db: Session = Depends(get_db), user: User = Depends(M)):
    m = merchant_of(db, user)
    if body.mode not in ("SANDBOX", "LIVE"):
        raise HTTPException(422, "Mode must be SANDBOX or LIVE.")
    if body.mode == "LIVE":
        if m.status != "ACTIVE":
            raise HTTPException(403, "Live keys need an approved merchant account.")
        deps.require_mfa(db, user, body.mfa_code)
    k, secret = make_key(db, m, body.name, body.mode)
    audit.record(db, f"user:{user.id}", "apikey.created", k.id, {"mode": body.mode})
    db.commit()
    return {"id": k.id, "secret": secret, "note": "Store the secret now. SPG keeps only a hash and cannot show it again."}


@router.post("/api-keys/{kid}/revoke")
def revoke_key(kid: str, body: MfaBody, db: Session = Depends(get_db), user: User = Depends(M)):
    k = db.get(ApiKey, kid)
    if not k or k.merchant_id != user.merchant_id:
        raise HTTPException(404, "Key not found.")
    if k.mode == "LIVE":
        deps.require_mfa(db, user, body.mfa_code)
    k.status = "REVOKED"
    audit.record(db, f"user:{user.id}", "apikey.revoked", k.id, {})
    db.commit()
    return {"ok": True}


@router.post("/api-keys/{kid}/rotate")
def rotate_key(kid: str, body: MfaBody, db: Session = Depends(get_db), user: User = Depends(M)):
    old = db.get(ApiKey, kid)
    if not old or old.merchant_id != user.merchant_id or old.status != "ACTIVE":
        raise HTTPException(404, "Key not found.")
    if old.mode == "LIVE":
        deps.require_mfa(db, user, body.mfa_code)
    old.status = "REVOKED"
    k, secret = make_key(db, merchant_of(db, user), old.name, old.mode)
    audit.record(db, f"user:{user.id}", "apikey.rotated", k.id, {"replaces": old.id})
    db.commit()
    return {"id": k.id, "secret": secret, "note": "Store the secret now. The old key no longer works."}


# ------------------------------------------------------------------ webhooks
class HookBody(BaseModel):
    url: str


@router.get("/webhooks")
def list_hooks(db: Session = Depends(get_db), user: User = Depends(M)):
    return [{"id": e.id, "url": e.url, "status": e.status} for e in
            db.scalars(select(WebhookEndpoint).where(WebhookEndpoint.merchant_id == user.merchant_id, WebhookEndpoint.status == "ACTIVE"))]


@router.post("/webhooks")
def add_hook(body: HookBody, db: Session = Depends(get_db), user: User = Depends(M)):
    ok, why = url_ok(body.url)
    if not ok:
        raise HTTPException(422, why)
    secret = "whsec_" + secrets.token_urlsafe(24)
    e = WebhookEndpoint(id=new_id("we"), merchant_id=user.merchant_id, url=body.url, secret_sealed=seal(config.SEALING_SECRET, secret.encode()))
    db.add(e)
    audit.record(db, f"user:{user.id}", "webhook.created", e.id, {"url": body.url})
    db.commit()
    return {"id": e.id, "secret": secret}


def own_hook(db: Session, user: User, hid: str) -> WebhookEndpoint:
    e = db.get(WebhookEndpoint, hid)
    if not e or e.merchant_id != user.merchant_id:
        raise HTTPException(404, "Endpoint not found.")
    return e


@router.delete("/webhooks/{hid}")
def delete_hook(hid: str, db: Session = Depends(get_db), user: User = Depends(M)):
    own_hook(db, user, hid).status = "DELETED"
    audit.record(db, f"user:{user.id}", "webhook.deleted", hid, {})
    db.commit()
    return {"ok": True}


@router.post("/webhooks/{hid}/reveal")
def reveal(hid: str, body: MfaBody, db: Session = Depends(get_db), user: User = Depends(M)):
    e = own_hook(db, user, hid)
    deps.require_mfa(db, user, body.mfa_code)
    audit.record(db, f"user:{user.id}", "webhook.secret_revealed", hid, {})
    db.commit()
    return {"secret": unseal(config.SEALING_SECRET, e.secret_sealed).decode()}


@router.post("/webhooks/{hid}/test")
def test_hook(hid: str, db: Session = Depends(get_db), user: User = Depends(M)):
    e = own_hook(db, user, hid)
    import json, time, uuid
    payload = json.dumps({"id": "evt_" + uuid.uuid4().hex[:16], "type": "test.event", "created": int(time.time()), "data": {"message": "Hello from SPG"}})
    db.add(WebhookDelivery(id=new_id("whd"), endpoint_id=e.id, event_type="test.event", payload=payload))
    db.commit()
    return {"queued": True}


@router.get("/webhooks/deliveries")
def deliveries(db: Session = Depends(get_db), user: User = Depends(M)):
    rows = db.execute(select(WebhookDelivery, WebhookEndpoint).join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
                      .where(WebhookEndpoint.merchant_id == user.merchant_id).order_by(WebhookDelivery.created_at.desc()).limit(50)).all()
    return [{"id": d.id, "event": d.event_type, "url": e.url, "status": d.status, "attempts": d.attempts, "last": d.last_status,
             "next_attempt": d.next_attempt_at.isoformat(timespec="seconds") if d.status == "PENDING" else None,
             "created": d.created_at.isoformat(timespec="seconds")} for d, e in rows]


# ------------------------------------------------------------------ fraud rules
class RuleBody(BaseModel):
    name: str
    field: str
    op: str
    value: float
    points: int


def check_rule(b: RuleBody):
    if b.field not in fraud.FIELDS or b.op not in fraud.OPS or not (1 <= b.points <= 100) or not b.name.strip():
        raise HTTPException(422, "Check the rule: name, field, comparison and points (1 to 100).")


@router.get("/rules")
def rules(db: Session = Depends(get_db), user: User = Depends(M)):
    since = now() - timedelta(days=7)
    hits: dict[str, int] = {}
    for ra in db.scalars(select(RiskAssessment).join(Payment, Payment.id == RiskAssessment.payment_id).where(Payment.merchant_id == user.merchant_id, RiskAssessment.created_at >= since)):
        for r in ra.reasons:
            hits[r["rule_id"]] = hits.get(r["rule_id"], 0) + 1
    def d(r: FraudRule):
        return {"id": r.id, "name": r.name, "field": r.field, "op": r.op, "value": r.value, "points": r.points, "status": r.status, "version": r.version,
                "hits": hits.get(r.id, 0), "default": r.merchant_id is None}
    allr = db.scalars(select(FraudRule).where((FraudRule.merchant_id == user.merchant_id) | FraudRule.merchant_id.is_(None)).order_by(FraudRule.merchant_id.desc(), FraudRule.name))
    return {"rules": [d(r) for r in allr], "fields": fraud.FIELDS, "bands": [{"from": lo, "band": b} for lo, b in reversed(fraud.BANDS)]}


@router.post("/rules")
def add_rule(body: RuleBody, db: Session = Depends(get_db), user: User = Depends(M)):
    check_rule(body)
    r = FraudRule(id=new_id("rule"), merchant_id=user.merchant_id, name=body.name.strip(), field=body.field, op=body.op, value=body.value, points=body.points, status="DRAFT")
    db.add(r)
    audit.record(db, f"user:{user.id}", "rule.created", r.id, {"name": r.name})
    db.commit()
    return {"id": r.id}


def own_rule(db: Session, user: User, rid: str) -> FraudRule:
    r = db.get(FraudRule, rid)
    if not r or r.merchant_id != user.merchant_id:
        raise HTTPException(404, "Rule not found (SPG default rules can only be changed by an administrator).")
    return r


@router.patch("/rules/{rid}")
def edit_rule(rid: str, body: RuleBody, db: Session = Depends(get_db), user: User = Depends(M)):
    check_rule(body)
    r = own_rule(db, user, rid)
    r.name, r.field, r.op, r.value, r.points, r.version = body.name.strip(), body.field, body.op, body.value, body.points, r.version + 1
    if r.status == "ACTIVE":
        r.status = "DRAFT"  # a changed rule must be activated again with MFA
    audit.record(db, f"user:{user.id}", "rule.edited", r.id, {"version": r.version})
    db.commit()
    return {"ok": True}


@router.delete("/rules/{rid}")
def delete_rule(rid: str, db: Session = Depends(get_db), user: User = Depends(M)):
    r = own_rule(db, user, rid)
    r.status = "OFF"
    audit.record(db, f"user:{user.id}", "rule.turned_off", r.id, {})
    db.commit()
    return {"ok": True}


@router.post("/rules/backtest")
def backtest(db: Session = Depends(get_db), user: User = Depends(M)):
    return fraud.backtest(db, user.merchant_id)


@router.post("/rules/{rid}/activate")
def activate(rid: str, body: MfaBody, db: Session = Depends(get_db), user: User = Depends(M)):
    r = own_rule(db, user, rid)
    deps.require_mfa(db, user, body.mfa_code)
    r.status, r.updated_at = "ACTIVE", now()
    audit.record(db, f"user:{user.id}", "rule.activated", r.id, {"version": r.version})
    db.commit()
    return {"ok": True}


@router.get("/team")
def team(db: Session = Depends(get_db), user: User = Depends(M)):
    return [{"name": u.name, "email": u.email, "mfa": u.mfa_enrolled, "status": u.status}
            for u in db.scalars(select(User).where(User.merchant_id == user.merchant_id))]
