"""Merchant API (/v1). Requests are signed: SPG-Key (key id), SPG-Timestamp, SPG-Signature =
HMAC-SHA256(secret, timestamp + "." + METHOD + "." + path-with-query + "." + body) as hex.
The signature covers the method and URL, so a signed GET cannot be turned into a signed refund, and an exact copy of a signed
POST is refused for the whole 5-minute window. SPG stores the secret encrypted with the sealing secret (like TOTP secrets),
so a copy of the database alone cannot sign requests."""
import json
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from spgcommon.crypto import check_signature, sha256_hex, unseal
from .. import config, kv, payments
from ..db import get_db
from ..models import ApiKey, IdempotencyKey, Merchant, Payment, now

router = APIRouter(prefix="/v1", tags=["merchant-api"])


class Caller:
    def __init__(self, merchant: Merchant, key: ApiKey):
        self.merchant, self.key = merchant, key


async def read_body(request: Request) -> bytes:
    return await request.body()  # Starlette keeps it, so the handler can read it again


def authenticate(request: Request, body: bytes = Depends(read_body), db: Session = Depends(get_db)) -> Caller:
    """A plain (not async) function, so FastAPI runs it on a worker thread: its database reads never hold up the event loop."""
    kid = request.headers.get("spg-key", "")
    key = db.get(ApiKey, kid)
    target = request.url.path + ("?" + request.url.query if request.url.query else "")
    signed = f"{request.method}.{target}.".encode() + body
    sig = request.headers.get("spg-signature", "")
    if not key or key.status != "ACTIVE" or not check_signature(unseal(config.SEALING_SECRET, key.secret_sealed), request.headers.get("spg-timestamp", ""), signed, sig):
        raise HTTPException(401, "Invalid API key, timestamp or signature.")
    if request.method != "GET" and not kv.first_time("replay:" + sig, 600, request.headers.get("spg-timestamp")):  # a copied POST is refused; reads are harmless to repeat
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
    if not isinstance(body, dict):
        raise HTTPException(422, "Body must be a JSON object.")
    # The database work runs on a worker thread. Here it can wait for a lock held by another request (same
    # Idempotency-Key); waiting on the event loop would stop that other request from ever finishing.
    return await run_in_threadpool(_create, db, c, body, raw, idempotency_key)


def _create(db: Session, c: Caller, body: dict, raw: bytes, idempotency_key: str | None) -> dict:
    mine = None
    if idempotency_key is not None:
        if not (1 <= len(idempotency_key) <= 64):
            raise HTTPException(422, "Idempotency-Key must be 1 to 64 characters.")
        rid = f"{c.merchant.id}:{idempotency_key}"
        rec = db.get(IdempotencyKey, rid)
        if not rec:
            # Reserve the key before creating the payment. The primary key makes a second request with the same key wait
            # for this one and then fail its insert, so it reads the stored answer instead of creating a second payment.
            mine = IdempotencyKey(id=rid, request_hash=sha256_hex(raw), response="")
            db.add(mine)
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                mine, rec = None, db.get(IdempotencyKey, rid)
        if rec:
            if rec.request_hash != sha256_hex(raw):
                raise HTTPException(422, "This Idempotency-Key was already used with a different request.")
            if not rec.response:
                raise HTTPException(409, "A request with this Idempotency-Key is still being processed. Retry shortly.")
            return json.loads(rec.response)
    p = payments.create_payment(db, c.merchant, c.key.mode, body)
    out = {**payments.payment_dict(p), "checkout_url": f"{config.PUBLIC_URL}/checkout/{p.id}?t={payments.checkout_token(p, config.CHECKOUT_MINUTES)}"}
    if mine:
        mine.response = json.dumps(out)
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
    if not isinstance(body, dict):
        raise HTTPException(422, "Body must be a JSON object.")
    # On a worker thread: the refund locks the payment row and waits for the bank (see _create).
    r = await run_in_threadpool(payments.refund, db, p, body.get("amount_cents"), f"merchant:{c.merchant.id}")
    return {"id": r.id, "status": r.status, "amount_cents": r.amount_cents, "payment": payments.payment_dict(p)}
