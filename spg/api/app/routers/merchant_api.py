"""Merchant API (/v1). Requests are signed: SPG-Key (key id), SPG-Timestamp, SPG-Signature =
HMAC-SHA256(key, timestamp + "." + METHOD + "." + path-with-query + "." + body), where key = SHA-256(secret) as hex.
The signature covers the method and URL, so a signed GET cannot be turned into a signed refund, and an exact copy of a signed
POST is refused for the whole 5-minute window. SPG stores only the SHA-256 of the secret, never the secret itself."""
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
    target = request.url.path + ("?" + request.url.query if request.url.query else "")
    signed = f"{request.method}.{target}.".encode() + body
    sig = request.headers.get("spg-signature", "")
    if not key or key.status != "ACTIVE" or not check_signature(key.secret_hash.encode(), request.headers.get("spg-timestamp", ""), signed, sig):
        raise HTTPException(401, "Invalid API key, timestamp or signature.")
    if request.method != "GET" and not kv.first_time("replay:" + sig, 600):  # a copied POST is refused; reads are harmless to repeat
        raise HTTPException(401, "This signed request was already used.")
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
    out = {**payments.payment_dict(p), "checkout_url": f"{config.PUBLIC_URL}/checkout/{p.id}?t={payments.checkout_token(p, config.CHECKOUT_MINUTES)}"}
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
    try:
        body = json.loads(raw) if raw else {}
    except ValueError:
        raise HTTPException(400, "Body must be JSON.")
    r = payments.refund(db, p, body.get("amount_cents"), f"merchant:{c.merchant.id}")
    return {"id": r.id, "status": r.status, "amount_cents": r.amount_cents, "payment": payments.payment_dict(p)}
