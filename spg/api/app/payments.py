"""Payment orchestration: state machine, fraud decision, step-up, vault/acquirer calls, QR, refunds, receipts, webhooks."""
import base64, hashlib, hmac, io, json, secrets, time, uuid
from datetime import timedelta

import qrcode, qrcode.image.svg
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from spgcommon.crypto import PinnedKey, b64, ec_verify, hmac_hex, sha256_hex, sign_body, unseal
from . import audit, config, fraud, keys, security, vaultclient
from .models import (to_epoch, Merchant, Payment, PaymentEvent, QrToken, Receipt, Refund, ReviewCase, SavedCard, User, WebhookDelivery,
                     WebhookEndpoint, now)

TRANSITIONS = {
    "CREATED": {"PENDING_STEPUP", "PENDING_QR", "PROCESSING", "HELD", "BLOCKED", "EXPIRED"},
    "PENDING_STEPUP": {"PROCESSING", "PENDING_QR", "HELD", "EXPIRED"},
    "PENDING_QR": {"SUCCEEDED", "FAILED", "EXPIRED"},
    "PROCESSING": {"SUCCEEDED", "FAILED", "UNKNOWN"},
    "UNKNOWN": {"SUCCEEDED", "FAILED"},
    "HELD": {"PROCESSING", "PENDING_QR", "BLOCKED", "EXPIRED"},
    "SUCCEEDED": {"REFUNDED"},
}
EVENT_FOR = {"SUCCEEDED": "payment.succeeded", "FAILED": "payment.failed", "HELD": "payment.held", "BLOCKED": "payment.blocked",
             "REFUNDED": "payment.refunded", "UNKNOWN": "payment.unknown", "EXPIRED": "payment.expired"}
CUSTOMER_MESSAGE = {  # what the shopper is told: what happened and what to do next, never why it was flagged
    "SUCCEEDED": ("Payment successful", "Your payment went through."),
    "HELD": ("Payment under review", "We are checking this payment. You will get an email when it is decided. You do not need to pay again."),
    "BLOCKED": ("Payment could not be completed", "This payment cannot be completed. Please try another payment method or contact the merchant."),
    "FAILED": ("Payment declined", "The payment was declined. Please try another card."),
    "UNKNOWN": ("Still confirming your payment", "We have not heard back from the bank yet. Please do not pay again. We will email you the result."),
    "EXPIRED": ("Payment expired", "This payment session expired. Please start again from the shop."),
    "REFUNDED": ("Payment refunded", "This payment has been refunded."),
    "CREATED": ("Ready to pay", ""), "PENDING_STEPUP": ("Additional verification required", ""),
    "PENDING_QR": ("Waiting for the bank", ""), "PROCESSING": ("Processing your payment", ""),
}


def pid() -> str:
    return "pay_" + secrets.token_hex(6)


def money(c: int) -> str:
    return f"S${c / 100:,.2f}"


# ------------------------------------------------------------------ state machine
def transition(db: Session, p: Payment, to: str, actor: str, note: str = "") -> None:
    if to not in TRANSITIONS.get(p.status, set()):
        raise HTTPException(409, f"A payment cannot move from {p.status} to {to}.")
    audit.record(db, actor, f"payment.{to.lower()}", p.id, {"from": p.status, "note": note})  # audit first, same transaction
    db.add(PaymentEvent(payment_id=p.id, from_status=p.status, to_status=to, actor=actor, note=note))
    p.status = to
    if to in EVENT_FOR:
        emit_event(db, p.merchant_id, EVENT_FOR[to], p)
    db.flush()


def payment_dict(p: Payment) -> dict:
    return {"id": p.id, "order_ref": p.order_ref, "description": p.description, "amount_cents": p.amount_cents, "currency": p.currency,
            "refunded_cents": p.refunded_cents, "status": p.status, "method": p.method, "mode": p.mode,
            "card": {"brand": p.card_brand, "last4": p.card_last4} if p.card_last4 else None,
            "failure_reason": p.failure_reason, "created": to_epoch(p.created_at)}


# ------------------------------------------------------------------ webhooks (signed, retried by spg-worker)
def emit_event(db: Session, merchant_id: str, etype: str, p: Payment | None, data: dict | None = None):
    payload = json.dumps({"id": "evt_" + uuid.uuid4().hex[:16], "type": etype, "created": int(time.time()),
                          "data": payment_dict(p) if p else (data or {})}, separators=(",", ":"))
    for ep in db.scalars(select(WebhookEndpoint).where(WebhookEndpoint.merchant_id == merchant_id, WebhookEndpoint.status == "ACTIVE")):
        db.add(WebhookDelivery(id="whd_" + secrets.token_hex(6), endpoint_id=ep.id, event_type=etype, payload=payload))


def webhook_headers(ep: WebhookEndpoint, body: str) -> dict:
    secret = unseal(config.SEALING_SECRET, ep.secret_sealed)
    ts = int(time.time())
    return {"Content-Type": "application/json", "SPG-Signature": f"t={ts},v1={sign_body(secret, ts, body.encode())}"}


# ------------------------------------------------------------------ checkout session token (signed, bound to payment and expiry)
def checkout_token(p: Payment, minutes: int = 120) -> str:
    """Signed link that binds the payment and its amount. The first link a merchant gets lasts config.CHECKOUT_MINUTES (the URS says 30);
    the link emailed after a review approval keeps the longer default, because it is sent long after the original session."""
    kid, key = vaultclient.keyring.active()
    exp = int(time.time()) + minutes * 60
    return f"{exp}.{kid}.{hmac_hex(key, f'{p.id}.{p.amount_cents}.{exp}'.encode())}"


def check_checkout_token(p: Payment, token: str) -> None:
    try:
        exp, kid, sig = token.split(".")
        key = vaultclient.keyring.get(kid)
        good = key and int(exp) > time.time() and secrets.compare_digest(sig, hmac_hex(key, f"{p.id}.{p.amount_cents}.{exp}".encode()))
    except Exception:
        good = False
    if not good:
        raise HTTPException(403, "This checkout link is not valid or has expired.")


def create_payment(db: Session, merchant: Merchant, mode: str, body: dict) -> Payment:
    amount = body.get("amount_cents")
    if not isinstance(amount, int) or not (100 <= amount <= 5_000_000):
        raise HTTPException(422, "amount_cents must be a whole number between 100 and 5,000,000.")
    if (body.get("currency") or "SGD") != "SGD":
        raise HTTPException(422, "Only SGD is supported.")
    for f in ("success_url", "cancel_url"):  # shown to the shopper as links, so only web addresses are allowed
        if body.get(f) and not str(body[f]).startswith(("https://", "http://")):
            raise HTTPException(422, f"{f} must start with https:// (or http:// in the sandbox).")
    p = Payment(id=pid(), merchant_id=merchant.id, mode=mode, amount_cents=amount, currency="SGD",
                order_ref=str(body.get("order_ref", ""))[:80], description=str(body.get("description", ""))[:200],
                success_url=str(body.get("success_url", ""))[:300], cancel_url=str(body.get("cancel_url", ""))[:300])
    db.add(p)
    db.flush()
    audit.record(db, f"merchant:{merchant.id}", "payment.created", p.id, {"amount_cents": amount, "mode": mode})
    db.add(PaymentEvent(payment_id=p.id, to_status="CREATED", actor=f"merchant:{merchant.id}"))
    return p


# ------------------------------------------------------------------ submit -> fraud decision
def submit(db: Session, p: Payment, *, method: str, email: str, user: User | None, ip: str, ip_country: str,
           card_token: str | None = None, saved_card: SavedCard | None = None, save_card: bool = False) -> Payment:
    if p.status != "CREATED":
        raise HTTPException(409, "This payment has already been submitted.")
    if db.get(Merchant, p.merchant_id).status not in ("ACTIVE", "PENDING"):  # suspended or rejected after the payment was created
        raise HTTPException(409, "This merchant cannot take payments right now. Please return to the shop.")
    if method == "CARD":
        token = saved_card.token if saved_card else card_token
        if not token:
            raise HTTPException(422, "Enter your card details first.")
        info = vaultclient.call("/internal/card_info", {"token": token})
        if not saved_card:  # a token typed in at the checkout is single-use and short-lived; only saved cards are reused
            used = db.scalars(select(Payment.id).where(Payment.card_token == token, Payment.id != p.id).limit(1)).first()
            if used or time.time() - info.get("created", 0) > config.CARD_TOKEN_MINUTES * 60:
                raise HTTPException(422, "Please enter your card details again.")
        p.card_token, p.card_last4, p.card_brand = token, info["last4"], info["brand"]
        p.card_fingerprint, p.card_country = info["fingerprint"], info["country"]
        p.save_card = bool(save_card and user and not saved_card)
    p.method, p.email, p.ip, p.ip_country = method, email.strip().lower(), ip, ip_country
    p.user_id = user.id if user and user.role == "CUSTOMER" else None
    try:
        ra = fraud.assess(db, p)
    except Exception:  # if scoring itself fails, the payment is held for a person to look at, never waved through
        hold(db, p, "fraud scoring failed")
        db.commit()
        return p
    audit.record(db, "system", "risk.assessed", p.id, {"score": ra.score, "band": ra.band})
    if ra.band == "BLOCK":
        transition(db, p, "BLOCKED", "fraud-engine", f"score {ra.score}")
    elif ra.band == "HOLD":
        hold(db, p, f"score {ra.score}")
    elif ra.band == "STEP_UP":
        issue_stepup(db, p, user)
    else:
        proceed(db, p)
    db.commit()
    if p.status == "PROCESSING":
        run_authorisation(db, p)
    return p


def proceed(db: Session, p: Payment):
    """Payment passed the checks: card payments go to the acquirer, QR payments get a QR code."""
    if p.method == "QR":
        create_qr(db, p)
        if p.status != "PENDING_QR":
            transition(db, p, "PENDING_QR", "system")
    else:
        transition(db, p, "PROCESSING", "system")


def hold(db: Session, p: Payment, note: str):
    transition(db, p, "HELD", "fraud-engine", note)
    if not db.scalars(select(ReviewCase).where(ReviewCase.payment_id == p.id)).first():
        db.add(ReviewCase(id="case_" + secrets.token_hex(5), payment_id=p.id))
    if p.email:
        security.queue_email(db, p.email, "Your payment is under review",
                             f"Your payment of {money(p.amount_cents)} is under review. We will email you when it is decided. You do not need to pay again.")


# ------------------------------------------------------------------ step-up
def issue_stepup(db: Session, p: Payment, user: User | None):
    p.stepup_tries, p.stepup_expires = 0, now() + timedelta(seconds=config.STEPUP_SECONDS)
    if user and user.role == "CUSTOMER" and security.totp_for(user.id, db):
        p.stepup_kind, p.stepup_hash = "TOTP", None
    else:
        code = f"{secrets.randbelow(10**6):06d}"
        p.stepup_kind, p.stepup_hash = "EMAIL", sha256_hex(f"{p.id}:{code}")
        security.queue_email(db, p.email, "Your SPG verification code",
                             f"Your verification code is {code}. It works for {config.STEPUP_SECONDS // 60} minutes. If you did not make this payment, ignore this email.")
    transition(db, p, "PENDING_STEPUP", "fraud-engine", "step-up required")


def resend_stepup(db: Session, p: Payment, user: User | None):
    if p.status != "PENDING_STEPUP" or p.stepup_kind != "EMAIL":
        raise HTTPException(409, "A new code cannot be sent for this payment.")
    code = f"{secrets.randbelow(10**6):06d}"
    p.stepup_hash, p.stepup_expires = sha256_hex(f"{p.id}:{code}"), now() + timedelta(seconds=config.STEPUP_SECONDS)
    security.queue_email(db, p.email, "Your SPG verification code", f"Your verification code is {code}.")
    db.commit()


def verify_stepup(db: Session, p: Payment, code: str, user: User | None) -> Payment:
    if p.status != "PENDING_STEPUP":
        raise HTTPException(409, "This payment is not waiting for a code.")
    if p.stepup_expires < now() or p.stepup_tries >= 3:
        hold(db, p, "step-up expired or tries used up")
        db.commit()
        return p
    p.stepup_tries += 1
    if p.stepup_kind == "TOTP":
        good = bool(user and user.id == p.user_id and security.check_mfa(db, user, code))
    else:
        good = secrets.compare_digest(sha256_hex(f"{p.id}:{(code or '').strip()}"), p.stepup_hash or "")
    audit.record(db, f"payment:{p.id}", "stepup.ok" if good else "stepup.failed", p.id, {"try": p.stepup_tries})
    if good:
        proceed(db, p)
    elif p.stepup_tries >= 3:
        hold(db, p, "3 wrong step-up codes")
    db.commit()
    if p.status == "PROCESSING":
        run_authorisation(db, p)
    return p


# ------------------------------------------------------------------ card authorisation through the vault
def run_authorisation(db: Session, p: Payment):
    try:
        res = vaultclient.call("/internal/authorise", {"token": p.card_token, "amount_cents": p.amount_cents, "currency": p.currency,
                                                       "payment_ref": p.id, "nonce": secrets.token_hex(8)}, timeout=30)
    except HTTPException:
        res = {"status": "UNKNOWN"}
    apply_acquirer_result(db, p, res)


def apply_acquirer_result(db: Session, p: Payment, res: dict):
    db.refresh(p, with_for_update=True)  # lock the row: an analyst or the worker may be changing this payment right now
    st = res.get("status")
    if p.status not in ("PROCESSING", "UNKNOWN"):
        return
    if st == "APPROVED":
        succeed(db, p, res.get("auth_code"))
    elif st == "DECLINED":
        p.failure_reason = res.get("reason") or "Declined"
        transition(db, p, "FAILED", "acquirer", p.failure_reason)
    elif p.status == "PROCESSING":
        transition(db, p, "UNKNOWN", "system", "no reliable answer from the acquirer")
        if p.email:
            security.queue_email(db, p.email, "We are still confirming your payment", "Please do not pay again. We will email you the result.")
    db.commit()


def succeed(db: Session, p: Payment, auth_code: str | None):
    p.auth_code = auth_code
    transition(db, p, "SUCCEEDED", "acquirer" if p.method == "CARD" else "bank", f"auth {auth_code}" if auth_code else "")
    r = issue_receipt(db, p)
    if p.save_card and p.user_id and p.card_token:
        info = vaultclient.call("/internal/card_info", {"token": p.card_token})
        db.add(SavedCard(id="sc_" + secrets.token_hex(5), user_id=p.user_id, token=p.card_token, last4=info["last4"], brand=info["brand"],
                         exp=info["exp"], fingerprint=info["fingerprint"]))
    if p.email:
        security.queue_email(db, p.email, f"Receipt {r.number}",
                             f"Thank you. Your payment of {money(p.amount_cents)} was successful.\nReceipt: {r.number}\nCheck it at {config.PUBLIC_URL}/verify\n"
                             f"If you do not recognise this payment, report it: {config.PUBLIC_URL}/customer (sign in, then press Report next to the payment).")


# ------------------------------------------------------------------ signed receipts
def issue_receipt(db: Session, p: Payment) -> Receipt:
    audit.lock(db)  # numbers come from a count: take the global lock first so two payments cannot pick the same number
    n = db.scalar(select(func.count()).select_from(Receipt)) + 1
    number = f"SPG-R-{n:06d}"
    kv, key = keys.active_receipt_key(db)
    m = db.get(Merchant, p.merchant_id)
    body = json.dumps({"receipt": number, "payment_id": p.id, "merchant": m.name, "order_ref": p.order_ref, "amount_cents": p.amount_cents,
                       "currency": p.currency, "method": p.method, "card": f"{p.card_brand} ****{p.card_last4}" if p.card_last4 else "QR",
                       "auth_code": p.auth_code, "issued_at": now().isoformat(timespec="seconds"), "key_id": kv.id},
                      sort_keys=True, separators=(",", ":"))
    r = Receipt(number=number, payment_id=p.id, body=body, signature=b64(key.sign(body.encode())), key_id=kv.id)
    db.add(r)
    audit.record(db, "system", "receipt.issued", p.id, {"receipt": number, "key_id": kv.id})
    return r


def receipt_pdf(r: Receipt, status: str = "") -> bytes:
    from fpdf import FPDF
    d = json.loads(r.body)
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "SPG payment receipt", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    for label, val in [("Receipt", d["receipt"]), ("Merchant", d["merchant"]), ("Order", d["order_ref"] or "-"),
                       ("Amount", f"{d['currency']} {d['amount_cents'] / 100:,.2f}"), ("Paid with", d["card"]),
                       ("Authorisation code", d["auth_code"] or "-"), ("Issued", d["issued_at"])]:
        pdf.cell(50, 8, label)
        pdf.cell(0, 8, str(val), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(0, 7, f"Ed25519 signature (key {r.key_id})", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 8)
    pdf.multi_cell(0, 4, r.signature, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, "Signed text (paste it with the signature at the Verify page):", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 7)
    pdf.multi_cell(0, 4, r.body, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


# ------------------------------------------------------------------ QR payments
def qr_token_for(qr_id: str) -> str:
    """The secret token in the QR link: the id plus an HMAC only this server can compute. It is never stored."""
    key = hashlib.sha256(b"spg-qr:" + config.SEALING_SECRET.encode()).digest()
    return qr_id + "_" + base64.urlsafe_b64encode(hmac.new(key, qr_id.encode(), hashlib.sha256).digest()).decode().rstrip("=")[:32]


def create_qr(db: Session, p: Payment) -> QrToken:
    for t in db.scalars(select(QrToken).where(QrToken.payment_id == p.id, QrToken.state == "OPEN")):
        t.state = "EXPIRED"
    qr_id = "qr" + secrets.token_hex(8)
    t = QrToken(id=qr_id, token_hash=sha256_hex(qr_token_for(qr_id)), payment_id=p.id, expires_at=now() + timedelta(seconds=config.QR_SECONDS))
    db.add(t)
    p.updated_at = now()  # a fresh code restarts the 30-minute wait
    audit.record(db, "system", "qr.created", p.id, {})
    return t


def find_qr(db: Session, token: str, lock: bool = False) -> QrToken | None:
    stmt = select(QrToken).where(QrToken.token_hash == sha256_hex(token))
    return db.scalars(stmt.with_for_update() if lock else stmt).first()


def qr_svg(url: str) -> str:
    img = qrcode.make(url, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=1)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode()


bank_key = PinnedKey(config.ACQUIRER_PUBLIC_KEY_FILE)


def qr_callback(db: Session, payload: dict, signature: str):
    try:
        key_ok = ec_verify(bank_key.pem(), payload, signature)
    except RuntimeError:
        raise HTTPException(503, "The bank's public key is not installed.")
    if not key_ok:
        audit.record(db, "bank", "qr.callback_rejected", payload.get("token", "")[:12], {"why": "bad signature"})
        db.commit()
        raise HTTPException(401, "bad signature")
    if abs(time.time() - int(payload.get("ts", 0))) > 300:
        raise HTTPException(400, "callback is too old")
    t = find_qr(db, str(payload.get("token", "")), lock=True)  # locked: two callbacks cannot both succeed
    if not t or t.state != "OPEN" or t.expires_at < now():
        raise HTTPException(409, "The QR code is used, expired or unknown.")
    p = db.get(Payment, t.payment_id, with_for_update=True, populate_existing=True)  # the worker may be expiring it right now
    if p.status != "PENDING_QR":
        raise HTTPException(409, "This payment is no longer waiting for the bank.")
    if payload.get("payment_ref") != p.id or payload.get("amount_cents") != p.amount_cents:
        raise HTTPException(409, "The confirmation does not match the payment.")
    t.state = "USED"
    if payload.get("status") == "APPROVED":
        succeed(db, p, "QR" + secrets.token_hex(2).upper())
    else:
        p.failure_reason = "Declined in the bank app"
        transition(db, p, "FAILED", "bank", p.failure_reason)
    db.commit()


def qr_info(db: Session, token: str) -> dict | None:
    t = find_qr(db, token)
    if not t:
        return None
    p = db.get(Payment, t.payment_id)
    state = t.state
    if state == "OPEN" and t.expires_at < now():
        state = "EXPIRED"
    return {"state": state, "merchant": db.get(Merchant, p.merchant_id).name, "amount_cents": p.amount_cents, "payment_ref": p.id,
            "expires_in": max(0, int((t.expires_at - now()).total_seconds()))}


# ------------------------------------------------------------------ refunds
def refund(db: Session, p: Payment, amount: int | None, actor: str) -> Refund:
    db.refresh(p, with_for_update=True)  # lock the payment row so two refunds cannot both pass the amount check
    if p.status != "SUCCEEDED":
        raise HTTPException(409, "Only a successful payment can be refunded.")
    if amount is None:
        amount = p.amount_cents - p.refunded_cents
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0 or p.refunded_cents + amount > p.amount_cents:
        raise HTTPException(422, "The refund is more than what is left of the payment.")
    if p.method == "CARD":
        res = vaultclient.call("/internal/refund", {"payment_ref": p.id, "amount_cents": amount, "nonce": secrets.token_hex(8)})
        ok = res["status"] == "REFUNDED"
    else:
        ok = True  # the simulated bank has no refund call for QR; the ledger records it
    r = Refund(id="re_" + secrets.token_hex(5), payment_id=p.id, amount_cents=amount, status="REFUNDED" if ok else "FAILED", created_by=actor)
    db.add(r)
    if not ok:
        audit.record(db, actor, "refund.failed", p.id, {"amount_cents": amount})
        db.commit()
        raise HTTPException(502, "The acquirer did not accept the refund.")
    p.refunded_cents += amount
    audit.record(db, actor, "refund.created", p.id, {"amount_cents": amount})
    if p.refunded_cents == p.amount_cents:
        transition(db, p, "REFUNDED", actor, f"refund {money(amount)}")
    else:
        emit_event(db, p.merchant_id, "payment.partially_refunded", p)
    if p.email:
        security.queue_email(db, p.email, "Your payment was refunded", f"{money(amount)} was refunded for payment {p.id}.")
    db.commit()
    return r


# ------------------------------------------------------------------ analyst decision
def decide_review(db: Session, case: ReviewCase, approve: bool, analyst: User, reason: str):
    p = db.get(Payment, case.payment_id)
    if case.status != "OPEN" or p.status != "HELD":  # the caller has locked both rows, so this check cannot go stale
        raise HTTPException(409, "This case is already decided.")
    audit.record(db, f"user:{analyst.id}", "review.approve" if approve else "review.reject", p.id, {"reason": reason})
    case.status, case.analyst_id, case.reason, case.decided_at = ("APPROVED" if approve else "REJECTED"), analyst.id, reason, now()
    if approve:
        proceed(db, p)
    else:
        transition(db, p, "BLOCKED", f"user:{analyst.id}", reason)
    if p.email:
        if approve and p.status == "PENDING_QR":  # the shopper left the page long ago: send the way back to a fresh QR code
            msg = ("Your payment passed review. Open this link to get a fresh QR code and finish paying (it works for "
                   f"{config.QR_PAYMENT_MINUTES} minutes):\n{config.PUBLIC_URL}/checkout/{p.id}?t={checkout_token(p)}")
        elif approve:
            msg = "Your payment passed review and is being processed."
        else:
            msg = "Your payment could not be completed. Please try another payment method."
        security.queue_email(db, p.email, "Your payment was " + ("approved" if approve else "not completed"), msg)
    db.commit()
    if p.status == "PROCESSING":
        run_authorisation(db, p)


# ------------------------------------------------------------------ background tidy-up (called by spg-worker)
def reconcile_unknown(db: Session):
    """Ask the acquirer for the real result of payments stuck in UNKNOWN (or in PROCESSING after a crash)."""
    t = now()
    stuck = list(db.scalars(select(Payment.id).where(
        ((Payment.status == "UNKNOWN") & (Payment.updated_at < t - timedelta(seconds=config.RECONCILE_AFTER))) |
        ((Payment.status == "PROCESSING") & (Payment.updated_at < t - timedelta(seconds=config.RECONCILE_AFTER * 3))))))
    db.commit()
    for pid in stuck:
        try:
            res = vaultclient.call("/internal/status", {"payment_ref": pid, "nonce": secrets.token_hex(8)})
        except HTTPException:
            continue
        p = db.get(Payment, pid, with_for_update=True, populate_existing=True)  # lock and read again before changing it
        if p.status not in ("PROCESSING", "UNKNOWN"):
            db.commit()
            continue
        if p.status == "PROCESSING":
            transition(db, p, "UNKNOWN", "worker", "recovering after an interruption")
        if res["status"] in ("APPROVED", "DECLINED"):
            apply_acquirer_result(db, p, {"status": res["status"], "auth_code": res.get("auth_code"), "reason": "Declined"})
        elif res["status"] == "NOT_FOUND":
            p.failure_reason = "The acquirer has no record of this payment"
            transition(db, p, "FAILED", "worker", p.failure_reason)
        db.commit()


def locked(stmt):
    """SELECT ... FOR UPDATE that reads fresh values: rows another transaction changed meanwhile are re-checked or skipped."""
    return stmt.with_for_update().execution_options(populate_existing=True)


def expire_stale(db: Session):
    """Called by spg-worker and when a checkout page loads. Every row it changes is locked first, so the two cannot clash
    with each other or with an analyst decision. Each step commits on its own, so no step waits while holding another's locks."""
    t = now()
    for q in db.scalars(locked(select(QrToken).where(QrToken.state == "OPEN", QrToken.expires_at < t))):
        q.state = "EXPIRED"  # the code dies after 5 minutes; the payment itself keeps waiting and the shopper can ask for a new code
    db.commit()
    for p in db.scalars(locked(select(Payment).where(Payment.status == "PENDING_STEPUP", Payment.stepup_expires < t))):
        hold(db, p, "step-up expired")
    db.commit()
    for p in db.scalars(locked(select(Payment).where(Payment.status == "PENDING_QR", Payment.updated_at < t - timedelta(minutes=config.QR_PAYMENT_MINUTES)))):
        transition(db, p, "EXPIRED", "system", "no QR payment within the waiting time")
    db.commit()
    for p in db.scalars(locked(select(Payment).where(Payment.status == "HELD", Payment.updated_at < t - timedelta(days=config.HELD_REVIEW_DAYS)))):
        case = db.scalars(select(ReviewCase).where(ReviewCase.payment_id == p.id, ReviewCase.status == "OPEN")).first()
        if case:
            case.status, case.reason, case.decided_at = "EXPIRED", f"no decision within {config.HELD_REVIEW_DAYS} days", t
        transition(db, p, "EXPIRED", "system", f"no review decision within {config.HELD_REVIEW_DAYS} days")
        if p.email:
            security.queue_email(db, p.email, "Your payment expired",
                                 f"Your payment of {money(p.amount_cents)} was not decided within {config.HELD_REVIEW_DAYS} days, so it has expired and nothing was charged. "
                                 "You can try again with the merchant.")
    db.commit()
    for p in db.scalars(locked(select(Payment).where(Payment.status == "CREATED", Payment.created_at < t - timedelta(hours=2)))):
        transition(db, p, "EXPIRED", "system", "never submitted")
    db.commit()
