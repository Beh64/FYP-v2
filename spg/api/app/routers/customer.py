"""Customer portal API (role CUSTOMER): payments, receipts, saved cards, security status, report a problem."""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import audit, payments, security
from ..db import get_db
from ..models import Merchant, Payment, Receipt, SavedCard, User
from ..security import Auth

router = APIRouter(prefix="/api/customer", tags=["customer"])
C = Auth("CUSTOMER")


def mine(user: User):
    """Payments made while signed in. Guest payments made with the same email only count once the email is verified,
    otherwise anyone could register with someone else's address and read their payments."""
    return or_(Payment.user_id == user.id, Payment.email == user.email) if user.email_verified else (Payment.user_id == user.id)


def owns(user: User, p: Payment) -> bool:
    return p.user_id == user.id or (user.email_verified and p.email == user.email)


@router.get("/payments")
def my_payments(q: str = "", status: str = "", db: Session = Depends(get_db), user: User = Depends(C)):
    stmt = select(Payment, Merchant, Receipt).join(Merchant, Merchant.id == Payment.merchant_id).outerjoin(Receipt, Receipt.payment_id == Payment.id)\
        .where(mine(user), Payment.status != "CREATED").order_by(Payment.created_at.desc()).limit(100)
    if status:
        stmt = stmt.where(Payment.status == status)
    if q:
        stmt = stmt.where(Merchant.name.contains(q) | Payment.id.contains(q) | Payment.order_ref.contains(q))
    return [{"id": p.id, "date": p.created_at.isoformat(timespec="seconds"), "merchant": m.name, "amount_cents": p.amount_cents, "status": p.status,
             "card": f"•••• {p.card_last4}" if p.card_last4 else "QR", "receipt": r.number if r else None}
            for p, m, r in db.execute(stmt)]


@router.get("/receipts/{number}")
def receipt(number: str, db: Session = Depends(get_db), user: User = Depends(C)):
    r = db.get(Receipt, number)
    p = db.get(Payment, r.payment_id) if r else None
    if not r or not owns(user, p):
        raise HTTPException(404, "Receipt not found.")
    return {"number": r.number, "body": r.body, "signature": r.signature, "key_id": r.key_id}


@router.get("/receipts/{number}/pdf")
def receipt_pdf(number: str, db: Session = Depends(get_db), user: User = Depends(C)):
    r = receipt(number, db, user) and db.get(Receipt, number)
    return Response(payments.receipt_pdf(r), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{number}.pdf"'})


@router.get("/cards")
def cards(db: Session = Depends(get_db), user: User = Depends(C)):
    return [{"id": c.id, "brand": c.brand, "last4": c.last4, "exp": c.exp} for c in db.scalars(select(SavedCard).where(SavedCard.user_id == user.id))]


@router.delete("/cards/{cid}")
def delete_card(cid: str, db: Session = Depends(get_db), user: User = Depends(C)):
    c = db.get(SavedCard, cid)
    if not c or c.user_id != user.id:
        raise HTTPException(404, "Card not found.")
    db.delete(c)
    audit.record(db, f"user:{user.id}", "card.removed", cid, {})
    db.commit()
    return {"ok": True}


@router.get("/security")
def sec(db: Session = Depends(get_db), user: User = Depends(C)):
    return {"totp": bool(security.totp_for(user.id, db)), "recovery_left": security.recovery_left(db, user.id), "passkey": "optional, not set up"}


class Report(BaseModel):
    note: str = ""


@router.post("/payments/{pid}/report")
def report(pid: str, body: Report, db: Session = Depends(get_db), user: User = Depends(C)):
    p = db.get(Payment, pid)
    if not p or not owns(user, p):
        raise HTTPException(404, "Payment not found.")
    frozen = 0
    for c in db.scalars(select(SavedCard).where(SavedCard.user_id == user.id, SavedCard.fingerprint == p.card_fingerprint)):
        db.delete(c)
        frozen += 1
    audit.record(db, f"user:{user.id}", "payment.reported", p.id, {"note": body.note[:200], "saved_cards_removed": frozen})
    payments.emit_event(db, p.merchant_id, "payment.reported", p)
    owner = db.scalars(select(User).where(User.merchant_id == p.merchant_id, User.role == "MERCHANT")).first()
    if owner:
        security.queue_email(db, owner.email, f"A customer reported payment {p.id}", f"A customer says they do not recognise payment {p.id}. Please check it in your dashboard.")
    db.commit()
    return {"ok": True, "saved_cards_removed": frozen}
