"""Merchant API (/v1). Requests are signed: SPG-Key (key id), SPG-Timestamp, SPG-Signature = HMAC-SHA256(key, timestamp + "." + body),
where key = SHA-256(secret) as hex. SPG stores only that hash, never the secret."""
import json
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from spgcommon.crypto import check_signature, sha256_hex
from .. import config, kv, payments
from ..db import get_db
from ..models import ApiKey, IdempotencyKey, Merchant, Payment, now

router = APIRouter(prefix="/v1", tags=["merchant-api"])


class Caller:
    def __init__(self, merchant: Merchant, key: ApiKey):
        self.merchant, self.key = merchant, key


async def authenticate(request: Request, db: Session = Depends(get_db)) -> Caller:
    kid = request.headers.get("spg-key", "")
    key = db.get(ApiKey, kid)
    body = await request.body()
    if not key or key.status != "ACTIVE" or not check_signature(key.secret_hash.encode(), request.headers.get("spg-timestamp", ""), body,
                                                                 request.headers.get("spg-signature", "")):
        raise HTTPException(401, "Invalid API key, timestamp or signature.")
    m = db.get(Merchant, key.merchant_id)
    if m.status not in ("ACTIVE", "PENDING") or (key.mode == "LIVE" and m.status != "ACTIVE"):
        raise HTTPException(403, "This merchant account cannot take payments.")
    if not kv.hit(f"rl:api:{key.id}", 120, 60):
        raise HTTPException(429, "Too many requests.")
    key.last_used_at = now()
    return Caller(m, key)


@router.post("/payments", status_code=201)
async def create(request: Request, db: Session = Depends(get_db), c: Caller = Depends(authenticate),
                 idempotency_key: str | None = Header(default=None)):
    raw = await request.body()
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, "Body must be JSON.")
    if idempotency_key:
        rec = db.get(IdempotencyKey, f"{c.merchant.id}:{idempotency_key}")
        if rec:
            if rec.request_hash != sha256_hex(raw):
                raise HTTPException(422, "This Idempotency-Key was already used with a different request.")
            return json.loads(rec.response)
    p = payments.create_payment(db, c.merchant, c.key.mode, body)
    out = {**payments.payment_dict(p), "checkout_url": f"{config.PUBLIC_URL}/checkout/{p.id}?t={payments.checkout_token(p)}"}
    if idempotency_key:
        db.add(IdempotencyKey(id=f"{c.merchant.id}:{idempotency_key}", request_hash=sha256_hex(raw), response=json.dumps(out)))
    db.commit()
    return out


def own(db: Session, c: Caller, pid: str) -> Payment:
    p = db.get(Payment, pid)
    if not p or p.merchant_id != c.merchant.id:
        raise HTTPException(404, "Payment not found.")
    return p


@router.get("/payments/{pid}")
def get_one(pid: str, db: Session = Depends(get_db), c: Caller = Depends(authenticate)):
    return payments.payment_dict(own(db, c, pid))


@router.get("/payments")
def list_all(limit: int = 50, db: Session = Depends(get_db), c: Caller = Depends(authenticate)):
    rows = db.scalars(select(Payment).where(Payment.merchant_id == c.merchant.id).order_by(Payment.created_at.desc()).limit(min(limit, 200)))
    return {"data": [payments.payment_dict(p) for p in rows]}


@router.post("/payments/{pid}/refund")
async def refund(pid: str, request: Request, db: Session = Depends(get_db), c: Caller = Depends(authenticate)):
    p = own(db, c, pid)
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    r = payments.refund(db, p, body.get("amount_cents"), f"merchant:{c.merchant.id}")
    return {"id": r.id, "status": r.status, "amount_cents": r.amount_cents, "payment": payments.payment_dict(p)}
