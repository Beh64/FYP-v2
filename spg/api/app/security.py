"""Passwords (Argon2id), TOTP, recovery codes, cookie sessions, role checks and CSRF protection."""
import re, secrets, time
from datetime import timedelta

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from spgcommon.crypto import seal, sha256_hex, unseal
from . import config
from .db import get_db
from .models import Email, MfaFactor, User, UserSession, now

ph = PasswordHasher()  # Argon2id
COOKIE = "spg_sid"
LOCK_AFTER, LOCK_MINUTES = 5, 15
DUMMY_HASH = ph.hash("not-a-real-password")


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def check_password_policy(pw: str, email: str):
    if len(pw) < 12:
        raise HTTPException(422, "Use a password of at least 12 characters.")
    if pw.lower() == email.lower() or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d|\W", pw):
        raise HTTPException(422, "Mix letters with numbers or symbols, and do not use your email.")


def verify_password(user: User | None, pw: str) -> bool:
    """Always does one hash check so a wrong email takes as long as a wrong password."""
    try:
        return ph.verify(user.password_hash if user else DUMMY_HASH, pw) and user is not None
    except VerifyMismatchError:
        return False
    except Exception:
        return False


# ------------------------------------------------------------------ MFA
def totp_for(user_id: str, db: Session, confirmed: bool = True) -> MfaFactor | None:
    return db.scalars(select(MfaFactor).where(MfaFactor.user_id == user_id, MfaFactor.type == "TOTP",
                                              MfaFactor.confirmed == confirmed).order_by(MfaFactor.created_at.desc())).first()


def new_totp(db: Session, user: User) -> str:
    for f in db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.type == "TOTP", MfaFactor.confirmed == False)):  # noqa
        db.delete(f)
    secret = pyotp.random_base32()
    db.add(MfaFactor(id=new_id("mfa"), user_id=user.id, type="TOTP", secret=seal(config.SEALING_SECRET, secret.encode()), confirmed=False))
    return secret


def totp_uri(user: User, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="SPG")


def check_totp(db: Session, factor: MfaFactor, code: str) -> bool:
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return False
    t = pyotp.TOTP(unseal(config.SEALING_SECRET, factor.secret).decode())
    now_ts = int(time.time())  # Unix time is always UTC; never use naive datetime.timestamp() here
    for off in (-1, 0, 1):
        step = now_ts // 30 + off
        if secrets.compare_digest(t.at(step * 30), code) and step > factor.last_step:
            # A code works once. One conditional UPDATE: of two requests with the same code, only one changes the row.
            won = db.execute(update(MfaFactor).where(MfaFactor.id == factor.id, MfaFactor.last_step < step)
                             .values(last_step=step).execution_options(synchronize_session=False)).rowcount == 1
            set_committed_value(factor, "last_step", step)  # keep the loaded object in step without writing again
            return won
    return False


def new_recovery_codes(db: Session, user: User) -> list[str]:
    for f in db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.type == "RECOVERY")):
        db.delete(f)
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(8)]
    for c in codes:
        db.add(MfaFactor(id=new_id("rec"), user_id=user.id, type="RECOVERY", secret=sha256_hex(c)))
    return codes


def use_recovery_code(db: Session, user: User, code: str) -> bool:
    h = sha256_hex((code or "").strip().lower())
    f = db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.type == "RECOVERY", MfaFactor.secret == h, MfaFactor.used == False)).first()  # noqa
    if not f:
        return False
    # Same idea: only the request whose UPDATE changes the row may use the code.
    won = db.execute(update(MfaFactor).where(MfaFactor.id == f.id, MfaFactor.used == False)  # noqa: E712
                     .values(used=True).execution_options(synchronize_session=False)).rowcount == 1
    set_committed_value(f, "used", True)
    return won


def check_mfa(db: Session, user: User, code: str) -> bool:
    f = totp_for(user.id, db)
    return bool(f and check_totp(db, f, code))


def recovery_left(db: Session, user_id: str) -> int:
    return len(db.scalars(select(MfaFactor).where(MfaFactor.user_id == user_id, MfaFactor.type == "RECOVERY", MfaFactor.used == False)).all())  # noqa


# ------------------------------------------------------------------ sessions
def start_session(db: Session, user: User, stage: str, request: Request) -> str:
    raw = secrets.token_urlsafe(32)
    hours = config.SESSION_HOURS if stage == "FULL" else 1
    db.add(UserSession(id=sha256_hex(raw), user_id=user.id, stage=stage, ip=client_ip(request), user_agent=(request.headers.get("user-agent") or "")[:200],
                       expires_at=now() + timedelta(hours=hours)))
    return raw


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for") if config.TRUST_PROXY else None
    return (fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")) or ""


def load_session(request: Request, db: Session):
    raw = request.cookies.get(COOKIE)
    if not raw:
        return None, None
    s = db.get(UserSession, sha256_hex(raw))
    if not s or s.revoked or s.expires_at < now():
        return None, None
    if s.stage == "FULL" and s.last_seen < now() - timedelta(minutes=config.SESSION_IDLE_MINUTES):
        return None, None  # nobody has used this session for too long
    user = db.get(User, s.user_id)
    if not user or user.status != "ACTIVE":
        return None, None
    if request.headers.get("x-background") != "1" and (now() - s.last_seen).total_seconds() > 30:
        # The person is doing something. Screens that refresh themselves (the review console) send X-Background and do not count.
        # Saved here because most GET requests never commit; at most one write every 30 seconds per session.
        s.last_seen = now()
        db.commit()
    return s, user


class Auth:
    """Dependency: `Depends(Auth("ADMIN"))` allows only fully signed-in (password + MFA) users with that role."""

    def __init__(self, *roles: str, stage: str = "FULL"):
        self.roles, self.stage = roles, stage

    def __call__(self, request: Request, db: Session = Depends(get_db)):
        s, user = load_session(request, db)
        if not s or s.stage != self.stage:
            raise HTTPException(401, "Please sign in.")
        if self.roles and user.role not in self.roles:
            raise HTTPException(403, "You do not have access to this page.")
        request.state.session, request.state.user = s, user
        return user


def optional_user(request: Request, db: Session = Depends(get_db)):
    s, user = load_session(request, db)
    return user if s and s.stage == "FULL" else None


def set_cookie(response, raw: str, stage: str):
    response.set_cookie(COOKIE, raw, httponly=True, samesite="lax", secure=config.SECURE_COOKIES,
                        max_age=(config.SESSION_HOURS if stage == "FULL" else 1) * 3600, path="/")


def queue_email(db: Session, to: str, subject: str, body: str):
    db.add(Email(to=to, subject=subject, body=body))


def mask_email(e: str) -> str:
    a, _, d = e.partition("@")
    return a[:1] + "***@" + d
