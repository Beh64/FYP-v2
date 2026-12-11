import re, secrets
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from spgcommon.crypto import sha256_hex
from .. import audit, config, kv, security
from ..db import get_db
from ..models import KybApplication, Merchant, PasswordReset, User, UserSession, now
from ..security import Auth, client_ip, new_id

router = APIRouter(prefix="/api/auth", tags=["auth"])
GENERIC = "Email, password or code is not correct."


PRIVACY_NOTICE_VERSION = "2026-12 (sandbox)"


class Register(BaseModel):
    email: str
    password: str
    name: str
    role: str = "CUSTOMER"
    business_name: str = ""
    uen: str = ""
    accept_privacy: bool = False   # the person ticked "I have read the privacy notice"


class Login(BaseModel):
    email: str
    password: str


class Code(BaseModel):
    code: str = ""
    recovery_code: str = ""


def user_dict(u: User, db: Session) -> dict:
    m = db.get(Merchant, u.merchant_id) if u.merchant_id else None
    return {"id": u.id, "email": u.email, "name": u.name, "role": u.role, "email_verified": u.email_verified,
            "merchant": {"id": m.id, "name": m.name, "status": m.status} if m else None}


def enrol_payload(db: Session, u: User) -> dict:
    f = security.totp_for(u.id, db, confirmed=False)
    if not f:
        secret = security.new_totp(db, u)
        db.commit()
    else:
        from spgcommon.crypto import unseal
        secret = unseal(config.SEALING_SECRET, f.secret).decode()
    import qrcode, qrcode.image.svg, io
    buf = io.BytesIO()
    qrcode.make(security.totp_uri(u, secret), image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=1).save(buf)
    return {"secret": secret, "uri": security.totp_uri(u, secret), "qr_svg": buf.getvalue().decode()}


def notify_locked(db: Session, u: User):
    """Tell the account owner that five wrong tries locked the account, so a stranger guessing at it does not go unnoticed."""
    security.queue_email(db, u.email, "Your SPG account is locked",
                         f"There were {security.LOCK_AFTER} failed sign-in attempts on your SPG account, so it is locked for {security.LOCK_MINUTES} minutes.\n"
                         f"If this was you, wait and try again. If it was not you, reset your password now: {config.PUBLIC_URL}/forgot")


def send_verification(db: Session, u: User):
    """Email a link that proves the address belongs to this person. Until then guest payments made with that address stay hidden."""
    raw = secrets.token_urlsafe(24)
    db.add(PasswordReset(id=sha256_hex(raw), purpose="VERIFY", user_id=u.id, expires_at=now() + timedelta(hours=24)))
    security.queue_email(db, u.email, "Confirm your email for SPG", f"Open this link to confirm your email address: {config.PUBLIC_URL}/verify-email?token={raw}")


class Token(BaseModel):
    token: str


@router.post("/verify-email")
def verify_email(body: Token, db: Session = Depends(get_db)):
    pr = db.get(PasswordReset, sha256_hex(body.token))
    if not pr or pr.purpose != "VERIFY" or pr.used or pr.expires_at < now():
        raise HTTPException(400, "This link is not valid or has expired.")
    u = db.get(User, pr.user_id)
    u.email_verified, pr.used = True, True
    audit.record(db, f"user:{u.id}", "email.verified", u.id, {})
    db.commit()
    return {"ok": True}


@router.post("/verify-email/resend")
def resend_verification(db: Session = Depends(get_db), user: User = Depends(Auth())):
    if user.email_verified:
        return {"ok": True}
    if not kv.hit(f"rl:verify:{user.id}", 3, 3600):
        raise HTTPException(429, "Too many requests.")
    send_verification(db, user)
    db.commit()
    return {"ok": True}


@router.post("/register")
def register(body: Register, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(body.name.strip()) < 2:
        raise HTTPException(422, "Enter your name and a valid email address.")
    if body.role not in ("CUSTOMER", "MERCHANT"):
        raise HTTPException(422, "Choose customer or merchant.")
    if body.accept_privacy is not True:
        raise HTTPException(422, "Please read and accept the privacy notice to create an account.")
    security.check_password_policy(body.password, email)
    if not kv.hit(f"rl:register:{client_ip(request)}", 10, 3600):
        raise HTTPException(429, "Too many sign-up attempts. Try again later.")
    if db.scalars(select(User).where(User.email == email)).first():
        raise HTTPException(409, "An account with this email may already exist. Try signing in.")
    merchant_id = None
    if body.role == "MERCHANT":
        uen = body.uen.strip().upper()
        if len(body.business_name.strip()) < 2 or re.search(r"[<>&\"]", body.business_name + body.name):
            raise HTTPException(422, "Enter your business name and your name without the characters < > & or quotes.")
        ok_uen = bool(re.fullmatch(r"\d{8,9}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z]", uen))
        if not ok_uen:
            raise HTTPException(422, "Enter a valid UEN, for example 201912345K.")
        if db.scalars(select(Merchant).where(Merchant.uen == uen)).first():
            raise HTTPException(409, "A business with this UEN is already registered. Contact support if this is your business.")
        m = Merchant(id=new_id("mer"), name=body.business_name.strip(), uen=uen)
        db.add(m)
        db.flush()
        db.add(KybApplication(id=new_id("kyb"), merchant_id=m.id, checks={"uen_format": True, "sanctions_screen": "clear", "owner_name_match": "to review"}))
        merchant_id = m.id
    u = User(id=new_id("usr"), email=email, name=body.name.strip(), password_hash=security.ph.hash(body.password), role=body.role, merchant_id=merchant_id)
    db.add(u)
    db.flush()
    audit.record(db, f"user:{u.id}", "user.registered", u.id, {"role": u.role})
    audit.record(db, f"user:{u.id}", "privacy.accepted", u.id, {"notice": PRIVACY_NOTICE_VERSION})  # consent with its timestamp
    send_verification(db, u)
    raw = security.start_session(db, u, "ENROL", request)
    db.commit()
    security.set_cookie(response, raw, "ENROL")
    return {"next": "enrol", **enrol_payload(db, u)}


@router.post("/login")
def login(body: Login, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not kv.hit(f"rl:login:{ip}", 20, 600):
        raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
    u = db.scalars(select(User).where(User.email == body.email.strip().lower())).first()
    locked = bool(u and u.locked_until and u.locked_until > now())
    good = security.verify_password(u, body.password)
    if not good or locked or u.status != "ACTIVE":
        if u and not locked and u.status == "ACTIVE":
            u.failed_logins += 1
            if u.failed_logins >= security.LOCK_AFTER:
                u.locked_until, u.failed_logins = now() + timedelta(minutes=security.LOCK_MINUTES), 0
                audit.record(db, "system", "auth.locked", u.id, {"minutes": security.LOCK_MINUTES})
                notify_locked(db, u)
        audit.record(db, "anonymous", "auth.login_failed", (u.id if u else "unknown"), {"ip": ip})
        db.commit()
        raise HTTPException(401, GENERIC)
    stage = "PASSWORD" if u.mfa_enrolled else "ENROL"  # failed_logins is NOT reset here: wrong codes at step 2 must keep counting
    raw = security.start_session(db, u, stage, request)
    db.commit()
    security.set_cookie(response, raw, stage)
    return {"next": "mfa" if u.mfa_enrolled else "enrol", **({} if u.mfa_enrolled else enrol_payload(db, u))}


@router.post("/login/mfa")
def login_mfa(body: Code, request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(Auth(stage="PASSWORD"))):
    if user.locked_until and user.locked_until > now():  # locked accounts cannot keep guessing codes with an old half-signed-in session
        request.state.session.revoked = True
        db.commit()
        raise HTTPException(401, GENERIC)
    if not kv.hit(f"rl:mfa:{user.id}", 10, 600):
        raise HTTPException(429, "Too many attempts. Sign in again in a few minutes.")
    used_recovery = False
    ok = security.check_mfa(db, user, body.code) if body.code else False
    if not ok and body.recovery_code:
        ok = used_recovery = security.use_recovery_code(db, user, body.recovery_code)
    if not ok:
        user.failed_logins += 1
        if user.failed_logins >= security.LOCK_AFTER:
            user.locked_until, user.failed_logins = now() + timedelta(minutes=security.LOCK_MINUTES), 0
            request.state.session.revoked = True  # the password step must be passed again, which the lock now blocks
            audit.record(db, "system", "auth.locked", user.id, {})
            notify_locked(db, user)
        audit.record(db, "anonymous", "auth.mfa_failed", user.id, {})
        db.commit()
        raise HTTPException(401, GENERIC)
    request.state.session.revoked = True
    user.failed_logins = 0
    raw = security.start_session(db, user, "FULL", request)
    audit.record(db, f"user:{user.id}", "auth.login", user.id, {"recovery_code": used_recovery})
    db.commit()
    security.set_cookie(response, raw, "FULL")
    out = {"user": user_dict(user, db), "recovery_left": security.recovery_left(db, user.id)}
    if used_recovery:
        out["must_reset_mfa"] = True
    return out


@router.get("/enrol")
def enrol(db: Session = Depends(get_db), user: User = Depends(Auth(stage="ENROL"))):
    p = enrol_payload(db, user)
    db.commit()
    return p


@router.post("/enrol/confirm")
def enrol_confirm(body: Code, request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(Auth(stage="ENROL"))):
    f = security.totp_for(user.id, db, confirmed=False)
    if not f or not security.check_totp(db, f, body.code):
        raise HTTPException(401, "That code is not correct. Check the time on your phone and try again.")
    for old in db.scalars(select(security.MfaFactor).where(security.MfaFactor.user_id == user.id, security.MfaFactor.type == "TOTP", security.MfaFactor.confirmed == True)):  # noqa
        db.delete(old)
    f.confirmed, user.mfa_enrolled = True, True
    codes = security.new_recovery_codes(db, user)
    request.state.session.revoked = True
    raw = security.start_session(db, user, "FULL", request)
    audit.record(db, f"user:{user.id}", "mfa.enrolled", user.id, {})
    db.commit()
    security.set_cookie(response, raw, "FULL")
    return {"user": user_dict(user, db), "recovery_codes": codes}


@router.get("/security")
def security_status(db: Session = Depends(get_db), user: User = Depends(Auth())):
    return {"totp": bool(security.totp_for(user.id, db)), "recovery_left": security.recovery_left(db, user.id), "passkey": "optional, not set up"}


@router.post("/recovery-codes")
def regenerate_codes(body: Code, db: Session = Depends(get_db), user: User = Depends(Auth())):
    if not security.check_mfa(db, user, body.code):
        raise HTTPException(403, "Enter a valid authenticator code.")
    codes = security.new_recovery_codes(db, user)
    audit.record(db, f"user:{user.id}", "mfa.recovery_regenerated", user.id, {})
    db.commit()
    return {"recovery_codes": codes}


@router.post("/mfa/reset")
def reset_mfa(body: Code, db: Session = Depends(get_db), user: User = Depends(Auth())):
    """Start a new authenticator enrolment (used after a recovery code was needed). Needs a recovery code or current code."""
    if not (security.check_mfa(db, user, body.code) or security.use_recovery_code(db, user, body.recovery_code)):
        raise HTTPException(403, "Enter a valid code to confirm.")
    p = enrol_payload(db, user)
    audit.record(db, f"user:{user.id}", "mfa.reset_started", user.id, {})
    db.commit()
    return p


@router.post("/mfa/reset/confirm")
def reset_mfa_confirm(body: Code, db: Session = Depends(get_db), user: User = Depends(Auth())):
    f = security.totp_for(user.id, db, confirmed=False)
    if not f or not security.check_totp(db, f, body.code):
        raise HTTPException(401, "That code is not correct.")
    for old in db.scalars(select(security.MfaFactor).where(security.MfaFactor.user_id == user.id, security.MfaFactor.type == "TOTP", security.MfaFactor.confirmed == True)):  # noqa
        db.delete(old)
    f.confirmed = True
    codes = security.new_recovery_codes(db, user)
    audit.record(db, f"user:{user.id}", "mfa.reset_done", user.id, {})
    db.commit()
    return {"recovery_codes": codes}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    s, u = security.load_session(request, db)
    if s:
        s.revoked = True
        db.commit()
    response.delete_cookie(security.COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(request: Request, db: Session = Depends(get_db)):
    s, u = security.load_session(request, db)
    if not s:
        return {"user": None}
    return {"user": user_dict(u, db) if s.stage == "FULL" else None, "stage": s.stage}


class Forgot(BaseModel):
    email: str


@router.post("/password/forgot")
def forgot(body: Forgot, request: Request, db: Session = Depends(get_db)):
    if not kv.hit(f"rl:forgot:{client_ip(request)}", 5, 3600):
        raise HTTPException(429, "Too many requests.")
    u = db.scalars(select(User).where(User.email == body.email.strip().lower())).first()
    if u:
        raw = secrets.token_urlsafe(24)
        db.add(PasswordReset(id=sha256_hex(raw), purpose="RESET", user_id=u.id, expires_at=now() + timedelta(minutes=30)))
        security.queue_email(db, u.email, "Reset your SPG password", f"Open this link within 30 minutes: {config.PUBLIC_URL}/reset?token={raw}")
        audit.record(db, "anonymous", "password.reset_requested", u.id, {})
        db.commit()
    return {"ok": True, "message": "If that email has an account, a reset link is on its way."}


class Reset(BaseModel):
    token: str
    password: str


@router.post("/password/reset")
def reset(body: Reset, db: Session = Depends(get_db)):
    pr = db.get(PasswordReset, sha256_hex(body.token))
    if not pr or pr.purpose != "RESET" or pr.used or pr.expires_at < now():
        raise HTTPException(400, "This reset link is not valid or has expired.")
    u = db.get(User, pr.user_id)
    security.check_password_policy(body.password, u.email)
    u.password_hash, pr.used, u.failed_logins, u.locked_until = security.ph.hash(body.password), True, 0, None
    u.email_verified = True  # only the owner of the mailbox could have used this link
    for s in db.scalars(select(UserSession).where(UserSession.user_id == u.id)):
        s.revoked = True
    audit.record(db, f"user:{u.id}", "password.reset", u.id, {})
    db.commit()
    return {"ok": True}


@router.get("/sessions")
def sessions(request: Request, db: Session = Depends(get_db), user: User = Depends(Auth())):
    cur = request.state.session.id
    rows = db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked == False, UserSession.expires_at > now(), UserSession.stage == "FULL").order_by(UserSession.last_seen.desc()))  # noqa
    return [{"id": s.id[:16], "ip": s.ip, "user_agent": s.user_agent, "created": s.created_at.isoformat(timespec="seconds"),
             "last_seen": s.last_seen.isoformat(timespec="seconds"), "current": s.id == cur} for s in rows]


@router.delete("/sessions")
def revoke_other_sessions(request: Request, db: Session = Depends(get_db), user: User = Depends(Auth())):
    """Sign out everywhere except this device."""
    n = 0
    for s in db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked == False, UserSession.id != request.state.session.id)):  # noqa: E712
        s.revoked = True
        n += 1
    audit.record(db, f"user:{user.id}", "session.revoked_all", user.id, {"count": n})
    db.commit()
    return {"ok": True, "signed_out": n}


@router.delete("/sessions/{sid}")
def revoke_session(sid: str, db: Session = Depends(get_db), user: User = Depends(Auth())):
    for s in db.scalars(select(UserSession).where(UserSession.user_id == user.id)):
        if s.id.startswith(sid):
            s.revoked = True
    audit.record(db, f"user:{user.id}", "session.revoked", user.id, {})
    db.commit()
    return {"ok": True}
