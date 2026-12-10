"""spg_db tables (see the ER diagram in the Technical Documentation)."""
from datetime import datetime, timezone
from sqlalchemy import JSON, BigInteger, Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def now():
    """Naive UTC, so SQLite and Postgres behave the same."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_epoch(dt: datetime) -> int:
    """Seconds since 1970 for one of our naive-UTC datetimes. (dt.timestamp() would read it as LOCAL time and be hours off.)"""
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def _t():  # timezone-aware timestamps stored as UTC
    return mapped_column(default=now)


class Merchant(Base):
    __tablename__ = "merchants"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    uen: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(12), default="PENDING")  # PENDING ACTIVE SUSPENDED REJECTED
    created_at: Mapped[datetime] = _t()


class KybApplication(Base):
    __tablename__ = "kyb_applications"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    merchant_id: Mapped[str] = mapped_column(ForeignKey("merchants.id"))
    checks: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(12), default="PENDING")
    reviewed_by: Mapped[str | None] = mapped_column(String(30), nullable=True)
    submitted_at: Mapped[datetime] = _t()


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    email: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(12))  # CUSTOMER MERCHANT ANALYST ADMIN
    merchant_id: Mapped[str | None] = mapped_column(ForeignKey("merchants.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(10), default="ACTIVE")  # ACTIVE LOCKED DISABLED
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(nullable=True)
    mfa_enrolled: Mapped[bool] = mapped_column(Boolean, default=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)  # proven by clicking the emailed link
    created_at: Mapped[datetime] = _t()


class MfaFactor(Base):
    __tablename__ = "mfa_factors"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    type: Mapped[str] = mapped_column(String(10))  # TOTP RECOVERY
    secret: Mapped[str] = mapped_column(String(300))  # TOTP: sealed secret. RECOVERY: SHA-256 of the code
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=True)
    last_step: Mapped[int] = mapped_column(BigInteger, default=0)  # TOTP time step last accepted (no replay)
    created_at: Mapped[datetime] = _t()


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA-256 of the cookie value
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    stage: Mapped[str] = mapped_column(String(10))  # PASSWORD (needs MFA) ENROL (needs MFA setup) FULL
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = _t()
    last_seen: Mapped[datetime] = _t()
    expires_at: Mapped[datetime]
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class PasswordReset(Base):
    __tablename__ = "password_resets"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA-256 of the emailed token
    purpose: Mapped[str] = mapped_column(String(8), default="RESET")  # RESET (new password) or VERIFY (confirm email)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime]
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)  # the public key id, e.g. pk_test_ab12
    merchant_id: Mapped[str] = mapped_column(ForeignKey("merchants.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    mode: Mapped[str] = mapped_column(String(8))  # SANDBOX LIVE
    secret_hash: Mapped[str] = mapped_column(String(64))  # SHA-256 of the secret; the HMAC key is that hash
    status: Mapped[str] = mapped_column(String(8), default="ACTIVE")
    created_at: Mapped[datetime] = _t()
    last_used_at: Mapped[datetime | None] = mapped_column(nullable=True)


class WebhookEndpoint(Base):
    __tablename__ = "webhook_endpoints"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    merchant_id: Mapped[str] = mapped_column(ForeignKey("merchants.id"), index=True)
    url: Mapped[str] = mapped_column(String(300))
    secret_sealed: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(8), default="ACTIVE")
    created_at: Mapped[datetime] = _t()


class FraudRule(Base):
    __tablename__ = "fraud_rules"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    merchant_id: Mapped[str | None] = mapped_column(ForeignKey("merchants.id"), nullable=True, index=True)  # null: SPG default
    name: Mapped[str] = mapped_column(String(80))
    field: Mapped[str] = mapped_column(String(30))
    op: Mapped[str] = mapped_column(String(4))
    value: Mapped[float]
    points: Mapped[int]
    status: Mapped[str] = mapped_column(String(8), default="DRAFT")  # ACTIVE DRAFT OFF
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = _t()


class Payment(Base):
    __tablename__ = "payments"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    merchant_id: Mapped[str] = mapped_column(ForeignKey("merchants.id"), index=True)
    mode: Mapped[str] = mapped_column(String(8), default="SANDBOX")
    order_ref: Mapped[str] = mapped_column(String(80), default="")
    description: Mapped[str] = mapped_column(String(200), default="")
    amount_cents: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3), default="SGD")
    refunded_cents: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="CREATED", index=True)
    method: Mapped[str | None] = mapped_column(String(5), nullable=True)  # CARD QR
    email: Mapped[str | None] = mapped_column(String(200), nullable=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    card_token: Mapped[str | None] = mapped_column(String(40), nullable=True)
    card_last4: Mapped[str | None] = mapped_column(String(4), nullable=True)
    card_brand: Mapped[str | None] = mapped_column(String(20), nullable=True)
    card_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    card_country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    ip: Mapped[str] = mapped_column(String(64), default="")
    ip_country: Mapped[str] = mapped_column(String(2), default="SG")
    auth_code: Mapped[str | None] = mapped_column(String(20), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    success_url: Mapped[str] = mapped_column(String(300), default="")
    cancel_url: Mapped[str] = mapped_column(String(300), default="")
    stepup_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stepup_kind: Mapped[str | None] = mapped_column(String(6), nullable=True)  # EMAIL TOTP
    stepup_expires: Mapped[datetime | None] = mapped_column(nullable=True)
    stepup_tries: Mapped[int] = mapped_column(Integer, default=0)
    save_card: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _t()
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


class PaymentEvent(Base):
    __tablename__ = "payment_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), index=True)
    from_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    to_status: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(40))
    note: Mapped[str] = mapped_column(String(200), default="")
    ts: Mapped[datetime] = _t()


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), index=True)
    score: Mapped[int]
    band: Mapped[str] = mapped_column(String(8))  # ALLOW STEP_UP HOLD BLOCK
    reasons: Mapped[list] = mapped_column(JSON)
    features: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = _t()


class Refund(Base):
    __tablename__ = "refunds"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), index=True)
    amount_cents: Mapped[int]
    status: Mapped[str] = mapped_column(String(10))  # REFUNDED FAILED
    created_by: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[datetime] = _t()


class Receipt(Base):
    __tablename__ = "receipts"
    number: Mapped[str] = mapped_column(String(20), primary_key=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), unique=True)
    body: Mapped[str] = mapped_column(Text)       # canonical JSON that was signed
    signature: Mapped[str] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(String(30))
    issued_at: Mapped[datetime] = _t()


class ReviewCase(Base):
    __tablename__ = "review_cases"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), unique=True)
    status: Mapped[str] = mapped_column(String(10), default="OPEN")  # OPEN APPROVED REJECTED
    analyst_id: Mapped[str | None] = mapped_column(String(30), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(400), nullable=True)
    created_at: Mapped[datetime] = _t()
    decided_at: Mapped[datetime | None] = mapped_column(nullable=True)


class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("webhook_endpoints.id"), index=True)
    event_type: Mapped[str] = mapped_column(String(40))
    payload: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(10), default="PENDING", index=True)  # PENDING DELIVERED FAILED
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = _t()
    last_status: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = _t()


class QrToken(Base):
    """A QR code. The database keeps only id and token_hash. The token in the QR link is rebuilt from the id with a server
    secret (payments.qr_token_for), so a copy of the database cannot be used to open a live QR link."""
    __tablename__ = "qr_tokens"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.id"), index=True)
    expires_at: Mapped[datetime]
    state: Mapped[str] = mapped_column(String(10), default="OPEN")  # OPEN USED EXPIRED
    created_at: Mapped[datetime] = _t()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(80), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class SavedCard(Base):
    __tablename__ = "saved_cards"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token: Mapped[str] = mapped_column(String(40))
    last4: Mapped[str] = mapped_column(String(4))
    brand: Mapped[str] = mapped_column(String(20))
    exp: Mapped[str] = mapped_column(String(5))
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = _t()


class KeyVersion(Base):
    __tablename__ = "key_versions"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)  # e.g. rcpt-v1, hmac-v2
    purpose: Mapped[str] = mapped_column(String(20))  # RECEIPT_SIGNING SERVICE_HMAC
    status: Mapped[str] = mapped_column(String(8))  # ACTIVE RETIRED REVOKED
    public_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    sealed_private: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = _t()
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)


class Email(Base):
    __tablename__ = "emails"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    to: Mapped[str] = mapped_column(String(200))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(8), default="QUEUED")  # QUEUED SENT FAILED
    created_at: Mapped[datetime] = _t()


class IdempotencyKey(Base):
    __tablename__ = "idempotency_keys"
    id: Mapped[str] = mapped_column(String(120), primary_key=True)  # merchant_id:key
    request_hash: Mapped[str] = mapped_column(String(64))
    response: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = _t()
