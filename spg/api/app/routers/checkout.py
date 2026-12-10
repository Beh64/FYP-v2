"""Hosted checkout: everything the shopper's browser calls. The signed checkout token (t) proves the link came from the merchant's server."""
import time
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, deps, kv, payments, security
from ..db import get_db
from ..models import Merchant, Payment, QrToken, Receipt, SavedCard, User, now
from ..security import client_ip, optional_user

router = APIRouter(prefix="/api", tags=["checkout"])


def load(db: Session, pid: str, t: str, lock: bool = False) -> Payment:
    p = db.get(Payment, pid, with_for_update=lock)  # lock=True: SELECT ... FOR UPDATE, so two clicks cannot both pay
    if not p:
        raise HTTPException(404, "Payment not found.")
    payments.check_checkout_token(p, t)
    return p


def view(db: Session, p: Payment, user: User | None) -> dict:
    title, msg = payments.CUSTOMER_MESSAGE[p.status]
    m = db.get(Merchant, p.merchant_id)
    out = {"id": p.id, "merchant": m.name, "amount_cents": p.amount_cents, "currency": p.currency, "order_ref": p.order_ref,
           "description": p.description, "status": p.status, "title": title, "message": msg, "method": p.method,
           "vault_url": config.VAULT_PUBLIC_URL, "bank_url": config.BANK_PUBLIC_URL, "return_url": p.success_url or p.cancel_url,
           "cancel_url": p.cancel_url, "email": p.email or (user.email if user else ""),
           "card": f"{p.card_brand} •••• {p.card_last4}" if p.card_last4 else None, "auth_code": p.auth_code,
           "user": {"email": user.email, "name": user.name, "role": user.role} if user else None,
           "saved_cards": []}
    if user and user.role == "CUSTOMER":
        out["saved_cards"] = [{"id": c.id, "label": f"{c.brand} •••• {c.last4}", "exp": c.exp}
                              for c in db.scalars(select(SavedCard).where(SavedCard.user_id == user.id))]
    if p.status == "PENDING_STEPUP":
        out["stepup"] = {"kind": p.stepup_kind, "expires_in": max(0, int((p.stepup_expires - now()).total_seconds())),
                         "tries_left": max(0, 3 - p.stepup_tries), "email": security.mask_email(p.email or "")}
    if p.status == "PENDING_QR":
        q = db.scalars(select(QrToken).where(QrToken.payment_id == p.id, QrToken.state == "OPEN").order_by(QrToken.created_at.desc())).first()
        if q and q.expires_at > now():
            url = f"{config.BANK_PUBLIC_URL}/bank/qr/{payments.qr_token_for(q.id)}"
            out["qr"] = {"svg": payments.qr_svg(url), "url": url, "expires_in": max(0, int((q.expires_at - now()).total_seconds()))}
        else:
            out["qr_expired"] = True  # the page offers "Get a new QR code"
    if p.status in ("SUCCEEDED", "REFUNDED"):
        r = db.scalars(select(Receipt).where(Receipt.payment_id == p.id)).first()
        if r:
            out["receipt"] = {"number": r.number, "body": r.body, "signature": r.signature, "key_id": r.key_id}
    return out


@router.get("/checkout/{pid}")
def get_checkout(pid: str, t: str, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, t)
    payments.expire_stale(db)
    db.refresh(p)
    return view(db, p, user)


class Pay(BaseModel):
    t: str
    email: str
    method: str = "CARD"
    card_token: str = ""
    saved_card_id: str = ""
    save_card: bool = False


@router.post("/checkout/{pid}/pay")
def pay(pid: str, body: Pay, request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, body.t, lock=True)
    if not kv.hit(f"rl:pay:{client_ip(request)}", 30, 600):
        raise HTTPException(429, "Too many attempts. Please wait a few minutes.")
    if body.method not in ("CARD", "QR"):
        raise HTTPException(422, "Choose card or QR.")
    import re
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", body.email.strip()):
        raise HTTPException(422, "Enter an email address for your receipt.")
    saved = None
    if body.saved_card_id:
        saved = db.get(SavedCard, body.saved_card_id)
        if not saved or not user or saved.user_id != user.id:
            raise HTTPException(403, "That saved card is not available.")
    started = time.perf_counter()
    payments.submit(db, p, method=body.method, email=body.email, user=user, ip=client_ip(request), ip_country=deps.ip_country(request),
                    card_token=body.card_token, saved_card=saved, save_card=body.save_card)
    deps.SCORING.append(time.perf_counter() - started)
    return view(db, p, user)


class Code(BaseModel):
    t: str
    code: str = ""


@router.post("/checkout/{pid}/stepup")
def stepup(pid: str, body: Code, request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, body.t, lock=True)
    payments.verify_stepup(db, p, body.code, user)
    return view(db, p, user)


@router.post("/checkout/{pid}/stepup/resend")
def stepup_resend(pid: str, body: Code, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, body.t, lock=True)
    payments.resend_stepup(db, p, user)
    return view(db, p, user)


@router.post("/checkout/{pid}/qr/refresh")
def qr_refresh(pid: str, body: Code, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, body.t, lock=True)
    if p.status != "PENDING_QR":
        raise HTTPException(409, "There is no QR code to refresh.")
    payments.create_qr(db, p)
    db.commit()
    return view(db, p, user)


@router.post("/checkout/{pid}/cancel")
def cancel(pid: str, body: Code, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    p = load(db, pid, body.t, lock=True)
    if p.status in ("CREATED", "PENDING_STEPUP", "PENDING_QR"):
        payments.transition(db, p, "EXPIRED", "shopper", "cancelled")
        db.commit()
    return view(db, p, user)


@router.get("/checkout/{pid}/receipt.pdf")
def receipt_pdf(pid: str, t: str, db: Session = Depends(get_db)):
    p = load(db, pid, t)
    r = db.scalars(select(Receipt).where(Receipt.payment_id == p.id)).first()
    if not r:
        raise HTTPException(404, "No receipt yet.")
    return Response(payments.receipt_pdf(r), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{r.number}.pdf"'})


# ------------------------------------------------------------------ QR / bank
@router.get("/qr/{token}")
def qr_lookup(token: str, db: Session = Depends(get_db)):
    info = payments.qr_info(db, token)
    if not info:
        raise HTTPException(404, "Unknown QR code.")
    return info


class BankCallback(BaseModel):
    payload: dict
    signature: str


@router.post("/bank/callback")
def bank_callback(body: BankCallback, db: Session = Depends(get_db)):
    payments.qr_callback(db, body.payload, body.signature)
    return {"ok": True}
