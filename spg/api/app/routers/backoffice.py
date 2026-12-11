"""Back office API: fraud analyst review console and administrator tools."""
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit, deps, fraud, keys, payments, security
from ..db import get_db
from ..models import (AuditEvent, FraudRule, KybApplication, Merchant, MfaFactor, Payment, ReviewCase, RiskAssessment, User, UserSession, WebhookDelivery, now)
from ..security import Auth

router = APIRouter(prefix="/api/backoffice", tags=["backoffice"])
STAFF = Auth("ANALYST", "ADMIN")
ADMIN = Auth("ADMIN")


# ------------------------------------------------------------------ analyst
@router.get("/reviews")
def reviews(status: str = "OPEN", sort: str = "score", db: Session = Depends(get_db), user: User = Depends(STAFF)):
    rows = db.execute(select(ReviewCase, Payment, Merchant).join(Payment, Payment.id == ReviewCase.payment_id).join(Merchant, Merchant.id == Payment.merchant_id)
                      .where(ReviewCase.status == status)).all()
    out = []
    for c, p, m in rows:
        ra = db.scalars(select(RiskAssessment).where(RiskAssessment.payment_id == p.id).order_by(RiskAssessment.id.desc())).first()
        same = db.scalar(select(func.count()).select_from(Payment).where(Payment.card_fingerprint == p.card_fingerprint, Payment.id != p.id)) if p.card_fingerprint else 0
        out.append({"case_id": c.id, "payment_id": p.id, "merchant": m.name, "amount_cents": p.amount_cents, "card": f"•••• {p.card_last4}" if p.card_last4 else "QR",
                    "score": ra.score if ra else 0, "reasons": [r["text"] for r in (ra.reasons if ra else [])], "same_card": same,
                    "created": c.created_at.isoformat(timespec="seconds"), "status": c.status, "decision_reason": c.reason})
    out.sort(key=lambda r: -(r["amount_cents"] if sort == "amount" else r["score"]))
    return out


class Decision(BaseModel):
    approve: bool
    reason: str


@router.post("/reviews/{case_id}/decision")
def decide(case_id: str, body: Decision, db: Session = Depends(get_db), user: User = Depends(STAFF)):
    if len(body.reason.strip()) < 5:
        raise HTTPException(422, "A written reason is required.")
    case = db.get(ReviewCase, case_id)
    if not case:
        raise HTTPException(404, "Case not found.")
    # Lock the payment, then the case (always in this order), and read both again. A second analyst deciding at the same
    # moment waits here and then sees that the case is already decided, so two decisions can never both apply.
    db.get(Payment, case.payment_id, with_for_update=True, populate_existing=True)
    case = db.get(ReviewCase, case_id, with_for_update=True, populate_existing=True)
    payments.decide_review(db, case, body.approve, user, body.reason.strip())
    return {"ok": True, "status": db.get(Payment, case.payment_id).status}


# ------------------------------------------------------------------ administrator
@router.get("/merchants")
def merchants(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    out = []
    for m in db.scalars(select(Merchant).order_by(Merchant.created_at.desc())):
        k = db.scalars(select(KybApplication).where(KybApplication.merchant_id == m.id)).first()
        out.append({"id": m.id, "name": m.name, "uen": m.uen, "status": m.status, "submitted": m.created_at.strftime("%d %b"),
                    "checks": k.checks if k else {}})
    return out


class Act(BaseModel):
    action: str  # approve reject suspend reinstate
    mfa_code: str = ""


@router.post("/merchants/{mid}/action")
def merchant_action(mid: str, body: Act, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    m = db.get(Merchant, mid)
    if not m:
        raise HTTPException(404, "Merchant not found.")
    new = {"approve": "ACTIVE", "reject": "REJECTED", "suspend": "SUSPENDED", "reinstate": "ACTIVE"}.get(body.action)
    if not new:
        raise HTTPException(422, "Unknown action.")
    deps.require_mfa(db, user, body.mfa_code)
    audit.record(db, f"user:{user.id}", f"merchant.{body.action}", m.id, {"from": m.status})
    m.status = new
    for k in db.scalars(select(KybApplication).where(KybApplication.merchant_id == m.id)):
        k.status, k.reviewed_by = ("APPROVED" if new == "ACTIVE" else new), user.id
    owner = db.scalars(select(User).where(User.merchant_id == m.id)).first()
    if owner:
        security.queue_email(db, owner.email, f"Your SPG merchant account: {new.lower()}", f"Your merchant account {m.name} is now {new}.")
    db.commit()
    return {"ok": True, "status": new}


@router.get("/users")
def users(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    return [{"id": u.id, "email": u.email, "name": u.name, "role": u.role, "status": u.status, "mfa": u.mfa_enrolled}
            for u in db.scalars(select(User).order_by(User.created_at))]


class UserAct(BaseModel):
    status: str
    mfa_code: str = ""


@router.post("/users/{uid}/status")
def user_status(uid: str, body: UserAct, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    u = db.get(User, uid)
    if not u or body.status not in ("ACTIVE", "DISABLED") or u.id == user.id:
        raise HTTPException(422, "Cannot change that user.")
    deps.require_mfa(db, user, body.mfa_code)
    u.status, u.locked_until, u.failed_logins = body.status, None, 0
    audit.record(db, f"user:{user.id}", "user.status", u.id, {"status": body.status})
    db.commit()
    return {"ok": True}


class MfaReset(BaseModel):
    mfa_code: str = ""


@router.post("/users/{uid}/reset-mfa")
def reset_mfa(uid: str, body: MfaReset, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    """For someone who lost both the phone and the recovery codes: remove their second factor, sign them out everywhere and
    let them set up a new one at the next sign-in (password still needed). The administrator confirms with an authenticator code."""
    u = db.get(User, uid)
    if not u or u.id == user.id:
        raise HTTPException(422, "Cannot change that user.")
    deps.require_mfa(db, user, body.mfa_code)
    for f in db.scalars(select(MfaFactor).where(MfaFactor.user_id == u.id)):
        db.delete(f)
    for s in db.scalars(select(UserSession).where(UserSession.user_id == u.id, UserSession.revoked == False)):  # noqa: E712
        s.revoked = True
    u.mfa_enrolled, u.locked_until, u.failed_logins = False, None, 0
    audit.record(db, f"user:{user.id}", "user.mfa_reset", u.id, {})
    security.queue_email(db, u.email, "Your SPG authenticator was reset",
                         "An administrator reset the second factor on your SPG account. Sign in with your password and you will be asked to set up a new authenticator app. "
                         "If you did not ask for this, contact support.")
    db.commit()
    return {"ok": True}


@router.get("/audit")
def audit_log(q: str = "", limit: int = 100, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    stmt = select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(min(limit, 500))
    if q:
        stmt = stmt.where(AuditEvent.actor.contains(q) | AuditEvent.action.contains(q) | AuditEvent.target.contains(q))
    return [{"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action, "target": e.target, "detail": e.detail,
             "prev_hash": e.prev_hash, "hash": e.hash} for e in db.scalars(stmt)]


@router.post("/audit/verify")
def audit_verify(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    return audit.verify_chain(db)


@router.get("/keys")
def key_list(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    return keys.list_keys(db)


class KeyAct(BaseModel):
    purpose: str
    version: str = ""
    mfa_code: str = ""


@router.post("/keys/rotate")
def key_rotate(body: KeyAct, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    deps.require_mfa(db, user, body.mfa_code)
    try:
        v = keys.rotate(db, body.purpose)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.record(db, f"user:{user.id}", "key.rotated", body.purpose, {"new_version": v})
    db.commit()
    return {"version": v}


@router.post("/keys/revoke")
def key_revoke(body: KeyAct, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    deps.require_mfa(db, user, body.mfa_code)
    try:
        keys.revoke(db, body.purpose, body.version)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.record(db, f"user:{user.id}", "key.revoked", body.purpose, {"version": body.version})
    db.commit()
    return {"ok": True}


@router.get("/default-rules")
def default_rules(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    return {"rules": [{"id": r.id, "name": r.name, "field": r.field, "op": r.op, "value": r.value, "points": r.points, "status": r.status, "version": r.version}
                      for r in db.scalars(select(FraudRule).where(FraudRule.merchant_id.is_(None)).order_by(FraudRule.name))], "fields": fraud.FIELDS}


class RuleEdit(BaseModel):
    value: float
    points: int
    status: str
    mfa_code: str = ""


@router.post("/default-rules/{rid}")
def edit_default(rid: str, body: RuleEdit, db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    r = db.get(FraudRule, rid)
    if not r or r.merchant_id is not None or body.status not in ("ACTIVE", "OFF") or not (1 <= body.points <= 100):
        raise HTTPException(422, "Cannot change that rule.")
    deps.require_mfa(db, user, body.mfa_code)
    r.value, r.points, r.status, r.version, r.updated_at = body.value, body.points, body.status, r.version + 1, now()
    audit.record(db, f"user:{user.id}", "rule.default_changed", r.id, {"points": r.points, "value": r.value, "status": r.status})
    db.commit()
    return {"ok": True}


@router.get("/health")
def system_health(db: Session = Depends(get_db), user: User = Depends(ADMIN)):
    day = (now() - timedelta(hours=24)).isoformat(timespec="seconds")
    return {"api_p95_ms": round(deps.p95(deps.LATENCY) * 1000), "fraud_p95_ms": round(deps.p95(deps.SCORING) * 1000),
            "webhook_backlog": db.scalar(select(func.count()).select_from(WebhookDelivery).where(WebhookDelivery.status == "PENDING")),
            "unknown_payments": db.scalar(select(func.count()).select_from(Payment).where(Payment.status == "UNKNOWN")),
            "failed_logins_24h": db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == "auth.login_failed", AuditEvent.ts >= day)),
            "uptime_minutes": int((__import__("time").time() - deps.STARTED) / 60)}
